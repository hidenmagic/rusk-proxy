use crate::config::{GeoIpRule, IpBanConfig, RateLimitConfig, SecurityConfig, WafConfig, WafRuleException};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use http::HeaderMap;
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanEntry {
    pub ip: String,
    pub reason: String,
    pub banned_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>, // None = permanent
    pub source: String,                    // "manual" | "auto_rate_limit" | "auto_waf"
}

#[derive(Debug, Clone)]
pub enum SecurityVerdict {
    Allow,
    Block {
        status: u16,
        category: &'static str,
        rule: String,
        message: String,
    },
    Detect {
        rule: String,
    },
}

struct RateEntry {
    window_start: Instant,
    count: u64,
    exceed_strikes: u64,
}

struct WafRule {
    name: &'static str,
    regex: Regex,
}

struct CompiledWaf {
    config: WafConfig,
    sqli: Vec<WafRule>,
    xss: Vec<WafRule>,
    traversal: Vec<WafRule>,
    cmd: Vec<WafRule>,
    bots: Vec<WafRule>,
    custom: Vec<(String, Regex)>,
}

impl CompiledWaf {
    fn from_config(cfg: WafConfig) -> Self {
        let sqli = vec![
            rule("SQLi:UNION_SELECT", r"(?i)\bunion\s+(all\s+)?select\b"),
            rule("SQLi:OR_TAUTOLOGY", r"(?i)('|%27)\s*(or|and)\s+('?\d+'?\s*=\s*'?\d+'?|true)"),
            rule("SQLi:COMMENT_INJECT", r"(?i)(;\s*--|/\*.*?\*/|;\s*(drop|delete|insert|update|alter)\s+)"),
            rule("SQLi:SLEEP_BENCH", r"(?i)\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\("),
            rule("SQLi:INFO_SCHEMA", r"(?i)\binformation_schema\b"),
        ];
        let xss = vec![
            rule("XSS:SCRIPT_TAG", r"(?i)<\s*script\b"),
            rule("XSS:JS_PROTO", r"(?i)javascript\s*:"),
            rule("XSS:EVENT_HANDLER", r"(?i)\bon(error|load|click|mouseover|focus|submit|animationstart)\s*="),
            rule("XSS:IFRAME_SVG", r"(?i)<\s*(iframe|object|embed|svg)\b[^>]*on"),
            rule("XSS:DOCUMENT_COOKIE", r"(?i)document\s*\.\s*(cookie|domain|write)"),
        ];
        let traversal = vec![
            rule("LFI:DOT_DOT", r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.%2e/|%2e%2e%5c)"),
            rule("LFI:SENSITIVE_FILE", r"(?i)(/etc/passwd|/etc/shadow|/proc/self/|win\.ini|boot\.ini|\.env\b)"),
        ];
        let cmd = vec![
            rule("RCE:SHELL_PIPE", r"(?i)(;|\||&&|\$\(|`)\s*(cat|ls|id|whoami|uname|curl|wget|nc|bash|sh|python|perl)\b"),
            rule("RCE:LOG4J", r"(?i)\$\{\s*jndi\s*:"),
        ];
        let bots = vec![
            rule("BOT:SCANNER_UA", r"(?i)(sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster|wpscan|zgrab|hydra)"),
        ];
        let custom = cfg
            .custom_block_patterns
            .iter()
            .filter_map(|p| Regex::new(p).ok().map(|r| (p.clone(), r)))
            .collect();

        Self {
            config: cfg,
            sqli,
            xss,
            traversal,
            cmd,
            bots,
            custom,
        }
    }
}

fn rule(name: &'static str, pattern: &str) -> WafRule {
    WafRule {
        name,
        regex: Regex::new(pattern).expect("invalid built-in WAF regex"),
    }
}

pub struct SecurityEngine {
    waf: RwLock<CompiledWaf>,
    rate_limit_cfg: RwLock<RateLimitConfig>,
    ip_ban_cfg: RwLock<IpBanConfig>,
    allow_nets: RwLock<Vec<IpNet>>,
    deny_nets: RwLock<Vec<IpNet>>,
    geoip_nets: RwLock<Vec<(IpNet, String)>>,
    geoip_reader: RwLock<Option<Arc<maxminddb::Reader<Vec<u8>>>>>,
    rate_buckets: DashMap<IpAddr, RateEntry>,
    waf_strikes: DashMap<IpAddr, (Instant, u64)>,
    conn_counts: DashMap<IpAddr, u64>,
    bans: DashMap<String, BanEntry>,
    ban_store_path: PathBuf,
}

impl SecurityEngine {
    pub fn new(cfg: &SecurityConfig, ban_store_path: PathBuf) -> Self {
        let allow_nets = parse_nets(&cfg.ip_ban.allowlist);
        let deny_nets = parse_nets(&cfg.ip_ban.denylist);
        let geoip_nets = parse_geoip_rules(&cfg.ip_ban.geoip_rules);
        let geoip_reader = load_mmdb(&cfg.ip_ban.geoip_mmdb_path);
        let engine = Self {
            waf: RwLock::new(CompiledWaf::from_config(cfg.waf.clone())),
            rate_limit_cfg: RwLock::new(cfg.rate_limit.clone()),
            ip_ban_cfg: RwLock::new(cfg.ip_ban.clone()),
            allow_nets: RwLock::new(allow_nets),
            deny_nets: RwLock::new(deny_nets),
            geoip_nets: RwLock::new(geoip_nets),
            geoip_reader: RwLock::new(geoip_reader),
            rate_buckets: DashMap::new(),
            waf_strikes: DashMap::new(),
            conn_counts: DashMap::new(),
            bans: DashMap::new(),
            ban_store_path,
        };
        engine.load_bans();
        engine
    }

    pub fn reload_config(&self, cfg: &SecurityConfig) {
        if let Ok(mut w) = self.waf.write() {
            *w = CompiledWaf::from_config(cfg.waf.clone());
        }
        if let Ok(mut rl) = self.rate_limit_cfg.write() {
            *rl = cfg.rate_limit.clone();
        }
        if let Ok(mut ib) = self.ip_ban_cfg.write() {
            *ib = cfg.ip_ban.clone();
        }
        if let Ok(mut an) = self.allow_nets.write() {
            *an = parse_nets(&cfg.ip_ban.allowlist);
        }
        if let Ok(mut dn) = self.deny_nets.write() {
            *dn = parse_nets(&cfg.ip_ban.denylist);
        }
        if let Ok(mut gn) = self.geoip_nets.write() {
            *gn = parse_geoip_rules(&cfg.ip_ban.geoip_rules);
        }
        if let Ok(mut gr) = self.geoip_reader.write() {
            *gr = load_mmdb(&cfg.ip_ban.geoip_mmdb_path);
        }
    }

    pub fn ip_ban_config(&self) -> IpBanConfig {
        self.ip_ban_cfg.read().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn update_ip_ban_config(&self, cfg: IpBanConfig) {
        if let Ok(mut an) = self.allow_nets.write() {
            *an = parse_nets(&cfg.allowlist);
        }
        if let Ok(mut dn) = self.deny_nets.write() {
            *dn = parse_nets(&cfg.denylist);
        }
        if let Ok(mut gn) = self.geoip_nets.write() {
            *gn = parse_geoip_rules(&cfg.geoip_rules);
        }
        if let Ok(mut gr) = self.geoip_reader.write() {
            *gr = load_mmdb(&cfg.geoip_mmdb_path);
        }
        if let Ok(mut ib) = self.ip_ban_cfg.write() {
            *ib = cfg;
        }
    }

    pub fn mmdb_loaded(&self) -> bool {
        self.geoip_reader
            .read()
            .map(|r| r.is_some())
            .unwrap_or(false)
    }

    pub fn resolve_country(&self, ip: IpAddr, headers: &HeaderMap) -> Option<String> {
        for hdr in ["cf-ipcountry", "x-country-code", "geoip-country-code", "x-appengine-country"] {
            if let Some(val) = headers.get(hdr).and_then(|v| v.to_str().ok()) {
                let code = val.trim().to_uppercase();
                if code.len() == 2 && code != "XX" {
                    return Some(code);
                }
            }
        }
        if let Ok(nets) = self.geoip_nets.read() {
            for (net, country) in nets.iter() {
                if net.contains(&ip) {
                    return Some(country.clone());
                }
            }
        }
        if let Ok(guard) = self.geoip_reader.read() {
            if let Some(reader) = guard.as_ref() {
                if let Ok(country) = reader.lookup::<maxminddb::geoip2::Country>(ip) {
                    if let Some(iso) = country.country.and_then(|c| c.iso_code) {
                        return Some(iso.to_uppercase());
                    }
                }
            }
        }
        None
    }

    pub fn check_country_ban(&self, ip: IpAddr, country: Option<&str>) -> Option<String> {
        if self.is_allowlisted(ip) {
            return None;
        }
        let code = country?.to_uppercase();
        let cfg = self.ip_ban_config();
        if !cfg.enabled {
            return None;
        }
        if cfg
            .blocked_countries
            .iter()
            .any(|c| c.trim().eq_ignore_ascii_case(&code))
        {
            return Some(format!("Country blocked: {}", code));
        }
        None
    }

    pub fn waf_config(&self) -> WafConfig {
        self.waf.read().map(|w| w.config.clone()).unwrap_or_default()
    }

    pub fn update_waf_config(&self, cfg: WafConfig) {
        if let Ok(mut w) = self.waf.write() {
            *w = CompiledWaf::from_config(cfg);
        }
    }

    pub fn rate_limit_config(&self) -> RateLimitConfig {
        self.rate_limit_cfg.read().map(|r| r.clone()).unwrap_or_default()
    }

    pub fn update_rate_limit_config(&self, cfg: RateLimitConfig) {
        if let Ok(mut r) = self.rate_limit_cfg.write() {
            *r = cfg;
        }
    }

    pub fn is_allowlisted(&self, ip: IpAddr) -> bool {
        self.allow_nets
            .read()
            .map(|nets| nets.iter().any(|n| n.contains(&ip)))
            .unwrap_or(false)
    }

    pub fn check_ip_ban(&self, ip: IpAddr) -> Option<String> {
        let enabled = self.ip_ban_cfg.read().map(|c| c.enabled).unwrap_or(true);
        if !enabled || self.is_allowlisted(ip) {
            return None;
        }
        if let Ok(nets) = self.deny_nets.read() {
            if nets.iter().any(|n| n.contains(&ip)) {
                return Some("Static denylist CIDR".to_string());
            }
        }
        let key = ip.to_string();
        if let Some(entry) = self.bans.get(&key) {
            if let Some(exp) = entry.expires_at {
                if Utc::now() > exp {
                    drop(entry);
                    self.bans.remove(&key);
                    self.save_bans();
                    return None;
                }
            }
            return Some(entry.reason.clone());
        }
        None
    }

    pub fn check_rate_limit(&self, ip: IpAddr) -> SecurityVerdict {
        let cfg = self.rate_limit_config();
        if !cfg.enabled || self.is_allowlisted(ip) {
            return SecurityVerdict::Allow;
        }
        let window = Duration::from_secs(cfg.window_secs.max(1));
        let now = Instant::now();
        let mut entry = self.rate_buckets.entry(ip).or_insert(RateEntry {
            window_start: now,
            count: 0,
            exceed_strikes: 0,
        });
        if now.duration_since(entry.window_start) >= window {
            entry.window_start = now;
            entry.count = 0;
        }
        entry.count += 1;
        if entry.count > cfg.requests_per_window {
            entry.exceed_strikes += 1;
            let strikes = entry.exceed_strikes;
            drop(entry);
            if cfg.ban_on_exceed_count > 0 && strikes >= cfg.ban_on_exceed_count {
                self.ban_ip(
                    ip.to_string(),
                    format!("Rate limit exceeded {} times", strikes),
                    Some(cfg.ban_duration_secs),
                    "auto_rate_limit".to_string(),
                );
                return SecurityVerdict::Block {
                    status: 403,
                    category: "ip_ban",
                    rule: "AUTO_BAN_RATE_LIMIT".to_string(),
                    message: "IP temporarily banned due to repeated rate limit violations".to_string(),
                };
            }
            return SecurityVerdict::Block {
                status: 429,
                category: "rate_limit",
                rule: format!("RATE_LIMIT:{}/{}s", cfg.requests_per_window, cfg.window_secs),
                message: "Too Many Requests".to_string(),
            };
        }
        SecurityVerdict::Allow
    }

    pub fn try_acquire_conn(&self, ip: IpAddr) -> bool {
        let max_c = self.rate_limit_config().max_conns_per_ip;
        if max_c == 0 || self.is_allowlisted(ip) {
            return true;
        }
        let mut entry = self.conn_counts.entry(ip).or_insert(0);
        if *entry >= max_c {
            return false;
        }
        *entry += 1;
        true
    }

    pub fn release_conn(&self, ip: IpAddr) {
        if let Some(mut entry) = self.conn_counts.get_mut(&ip) {
            if *entry > 0 {
                *entry -= 1;
            }
            if *entry == 0 {
                drop(entry);
                self.conn_counts.remove(&ip);
            }
        }
    }

    pub fn record_waf_strike(&self, ip: IpAddr, rule: &str) -> bool {
        let cfg = self.waf_config();
        if cfg.auto_ban_threshold == 0 || self.is_allowlisted(ip) {
            return false;
        }
        let window = Duration::from_secs(cfg.auto_ban_window_secs.max(1));
        let now = Instant::now();
        let mut entry = self.waf_strikes.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            entry.0 = now;
            entry.1 = 0;
        }
        entry.1 += 1;
        let strikes = entry.1;
        drop(entry);
        if strikes >= cfg.auto_ban_threshold {
            self.ban_ip(
                ip.to_string(),
                format!("WAF auto-ban after {} violations (last: {})", strikes, rule),
                Some(cfg.auto_ban_duration_secs),
                "auto_waf".to_string(),
            );
            self.waf_strikes.remove(&ip);
            return true;
        }
        false
    }

    pub fn add_waf_rule_exception(&self, ex: WafRuleException) {
        if let Ok(mut w) = self.waf.write() {
            let exists = w
                .config
                .rule_exceptions
                .iter()
                .any(|e| e.rule == ex.rule && e.path_prefix == ex.path_prefix);
            if !exists {
                w.config.rule_exceptions.push(ex);
            }
        }
    }

    pub fn inspect_waf(
        &self,
        _method: &str,
        uri_path_and_query: &str,
        headers: &HeaderMap,
        body_preview: &str,
    ) -> SecurityVerdict {
        let guard = match self.waf.read() {
            Ok(g) => g,
            Err(_) => return SecurityVerdict::Allow,
        };
        if !guard.config.enabled {
            return SecurityVerdict::Allow;
        }
        if guard
            .config
            .exception_paths
            .iter()
            .any(|p| !p.trim().is_empty() && uri_path_and_query.starts_with(p.trim()))
        {
            return SecurityVerdict::Allow;
        }

        let is_rule_exempt = |rule_name: &str| -> bool {
            guard.config.rule_exceptions.iter().any(|ex| {
                (ex.rule == "*" || ex.rule.eq_ignore_ascii_case(rule_name))
                    && !ex.path_prefix.trim().is_empty()
                    && uri_path_and_query.starts_with(ex.path_prefix.trim())
            })
        };

        let mut matched_rule: Option<String> = None;

        if uri_path_and_query.len() > guard.config.max_uri_length {
            matched_rule = Some("WAF:MAX_URI_LENGTH".to_string());
        } else if headers.len() > guard.config.max_header_count {
            matched_rule = Some("WAF:MAX_HEADER_COUNT".to_string());
        }

        let ua = headers
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        if matched_rule.is_none() && guard.config.block_bad_bots && !ua.is_empty() {
            if let Some(r) = guard.bots.iter().find(|r| r.regex.is_match(ua)) {
                matched_rule = Some(r.name.to_string());
            }
        }

        // Anti-evasion normalization: double URL-decode + strip null bytes + strip inline SQL comments
        let referer = headers
            .get(http::header::REFERER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let decoded_uri = normalize_anti_evasion(uri_path_and_query);
        let decoded_body = normalize_anti_evasion(body_preview);
        let targets = [
            uri_path_and_query,
            decoded_uri.as_str(),
            referer,
            body_preview,
            decoded_body.as_str(),
        ];

        if matched_rule.is_none() && guard.config.block_sqli {
            matched_rule = match_rules(&guard.sqli, &targets);
        }
        if matched_rule.is_none() && guard.config.block_xss {
            matched_rule = match_rules(&guard.xss, &targets);
        }
        if matched_rule.is_none() && guard.config.block_path_traversal {
            matched_rule = match_rules(&guard.traversal, &targets);
        }
        if matched_rule.is_none() && guard.config.block_cmd_injection {
            matched_rule = match_rules(&guard.cmd, &targets);
        }
        if matched_rule.is_none() && !guard.custom.is_empty() {
            for (pat, re) in &guard.custom {
                if targets.iter().any(|t| !t.is_empty() && re.is_match(t)) {
                    matched_rule = Some(format!("CUSTOM:{}", pat));
                    break;
                }
            }
        }

        if let Some(rule_name) = matched_rule {
            if is_rule_exempt(&rule_name) {
                return SecurityVerdict::Allow;
            }
            if guard.config.mode.eq_ignore_ascii_case("detect") {
                SecurityVerdict::Detect { rule: rule_name }
            } else {
                SecurityVerdict::Block {
                    status: 403,
                    category: "waf",
                    rule: rule_name.clone(),
                    message: format!("Request blocked by WAF ({})", rule_name),
                }
            }
        } else {
            SecurityVerdict::Allow
        }
    }

    pub fn ban_ip(&self, ip: String, reason: String, duration_secs: Option<u64>, source: String) -> BanEntry {
        let now = Utc::now();
        let expires_at = duration_secs.and_then(|s| {
            if s == 0 {
                None
            } else {
                Some(now + chrono::Duration::seconds(s as i64))
            }
        });
        let entry = BanEntry {
            ip: ip.clone(),
            reason,
            banned_at: now,
            expires_at,
            source,
        };
        self.bans.insert(ip, entry.clone());
        self.save_bans();
        entry
    }

    pub fn unban_ip(&self, ip: &str) -> bool {
        let removed = self.bans.remove(ip).is_some();
        if removed {
            self.save_bans();
        }
        removed
    }

    pub fn list_bans(&self) -> Vec<BanEntry> {
        let now = Utc::now();
        let mut expired = Vec::new();
        let mut active = Vec::new();
        for item in self.bans.iter() {
            if let Some(exp) = item.expires_at {
                if now > exp {
                    expired.push(item.key().clone());
                    continue;
                }
            }
            active.push(item.value().clone());
        }
        for k in expired {
            self.bans.remove(&k);
        }
        active.sort_by(|a, b| b.banned_at.cmp(&a.banned_at));
        active
    }

    fn load_bans(&self) {
        if let Ok(content) = fs::read_to_string(&self.ban_store_path) {
            if let Ok(list) = serde_json::from_str::<Vec<BanEntry>>(&content) {
                let now = Utc::now();
                for entry in list {
                    if let Some(exp) = entry.expires_at {
                        if now > exp {
                            continue;
                        }
                    }
                    self.bans.insert(entry.ip.clone(), entry);
                }
            }
        }
    }

    fn save_bans(&self) {
        if let Some(parent) = self.ban_store_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let list: Vec<BanEntry> = self.bans.iter().map(|i| i.value().clone()).collect();
        if let Ok(json) = serde_json::to_string_pretty(&list) {
            let _ = fs::write(&self.ban_store_path, json);
        }
    }

    pub fn cleanup_stale_buckets(&self) {
        let window_secs = self.rate_limit_config().window_secs.max(1);
        let max_age = Duration::from_secs(window_secs * 3);
        let now = Instant::now();
        self.rate_buckets
            .retain(|_, v| now.duration_since(v.window_start) < max_age);
        let _ = self.list_bans(); // prunes expired bans
    }
}

fn match_rules(rules: &[WafRule], targets: &[&str]) -> Option<String> {
    for r in rules {
        if targets.iter().any(|t| !t.is_empty() && r.regex.is_match(t)) {
            return Some(r.name.to_string());
        }
    }
    None
}

fn parse_nets(list: &[String]) -> Vec<IpNet> {
    list.iter()
        .filter_map(|s| {
            s.parse::<IpNet>()
                .ok()
                .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
        })
        .collect()
}

fn parse_geoip_rules(rules: &[GeoIpRule]) -> Vec<(IpNet, String)> {
    rules
        .iter()
        .filter_map(|r| {
            let net = r
                .cidr
                .parse::<IpNet>()
                .ok()
                .or_else(|| r.cidr.parse::<IpAddr>().ok().map(IpNet::from))?;
            Some((net, r.country.trim().to_uppercase()))
        })
        .collect()
}

fn load_mmdb(path: &str) -> Option<Arc<maxminddb::Reader<Vec<u8>>>> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    match maxminddb::Reader::open_readfile(trimmed) {
        Ok(reader) => {
            info!(path = %trimmed, "Loaded GeoIP MMDB database");
            Some(Arc::new(reader))
        }
        Err(e) => {
            warn!(path = %trimmed, error = %e, "Failed to load GeoIP MMDB database");
            None
        }
    }
}

fn normalize_anti_evasion(input: &str) -> String {
    static SQL_COMMENT_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re_comment = SQL_COMMENT_RE.get_or_init(|| Regex::new(r"/\*.*?\*/").expect("valid sql comment regex"));
    // Double URL-decode to catch %2527 -> %27 -> '
    let once = percent_decode_basic(input);
    let twice = percent_decode_basic(&once);
    // Strip null bytes & inline SQL comments (e.g. UN/**/ION -> UNION)
    let no_null = twice.replace('\0', "");
    re_comment.replace_all(&no_null, "").into_owned()
}

fn percent_decode_basic(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waf_blocks_sqli_and_honors_exception_paths() {
        let mut cfg = SecurityConfig::default();
        cfg.waf.exception_paths = vec!["/webhook/".into()];
        let engine = SecurityEngine::new(&cfg, PathBuf::from("/tmp/rusk_ut_bans.json"));
        let headers = HeaderMap::new();

        match engine.inspect_waf("GET", "/?id=1%27%20OR%201=1", &headers, "") {
            SecurityVerdict::Block { status, .. } => assert_eq!(status, 403),
            _ => panic!("expected SQLi to be blocked"),
        }
        match engine.inspect_waf("GET", "/webhook/stripe?id=1%27%20OR%201=1", &headers, "") {
            SecurityVerdict::Allow => {}
            _ => panic!("expected exception path to bypass WAF"),
        }
    }

    #[test]
    fn rate_limit_blocks_after_threshold() {
        let mut cfg = SecurityConfig::default();
        cfg.ip_ban.allowlist = vec![];
        cfg.rate_limit.requests_per_window = 2;
        cfg.rate_limit.window_secs = 60;
        cfg.rate_limit.ban_on_exceed_count = 0;
        let engine = SecurityEngine::new(&cfg, PathBuf::from("/tmp/rusk_ut_rl_bans.json"));
        let ip: IpAddr = "198.51.100.10".parse().unwrap();

        assert!(matches!(engine.check_rate_limit(ip), SecurityVerdict::Allow));
        assert!(matches!(engine.check_rate_limit(ip), SecurityVerdict::Allow));
        assert!(matches!(engine.check_rate_limit(ip), SecurityVerdict::Block { status: 429, .. }));
    }

    #[test]
    fn waf_anti_evasion_and_rule_exception() {
        let mut cfg = SecurityConfig::default();
        cfg.waf.rule_exceptions = vec![WafRuleException {
            rule: "XSS:SCRIPT_TAG".into(),
            path_prefix: "/admin/cms/".into(),
        }];
        let engine = SecurityEngine::new(&cfg, PathBuf::from("/tmp/rusk_ut_ev_bans.json"));
        let headers = HeaderMap::new();

        // Double-encoded SQLi + inline comment bypass attempt must be blocked
        match engine.inspect_waf("GET", "/?q=UN/**/ION%2520SELECT%201", &headers, "") {
            SecurityVerdict::Block { status: 403, .. } => {}
            other => panic!("expected anti-evasion block, got {:?}", other),
        }
        // Specific rule exempted on /admin/cms/
        assert!(matches!(
            engine.inspect_waf("POST", "/admin/cms/save", &headers, "<script>ok</script>"),
            SecurityVerdict::Allow
        ));
        // But SQLi on /admin/cms/ must still be blocked
        assert!(matches!(
            engine.inspect_waf("POST", "/admin/cms/save", &headers, "1' OR 1=1"),
            SecurityVerdict::Block { status: 403, .. }
        ));
    }
}
