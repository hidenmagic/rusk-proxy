use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    /// "none" | "peer" | "git"
    #[serde(default = "default_sync_mode")]
    pub mode: String,
    #[serde(default)]
    pub auto_sync: bool,
    #[serde(default = "default_sync_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_true")]
    pub preserve_local_dashboard: bool,
    #[serde(default = "default_true")]
    pub sync_applications: bool,
    #[serde(default)]
    pub peer_url: String,
    #[serde(default)]
    pub peer_api_key: String,
    #[serde(default)]
    pub git_repo_url: String,
    #[serde(default = "default_git_branch")]
    pub git_branch: String,
    #[serde(default = "default_git_config_path")]
    pub git_config_path: String,
    #[serde(default)]
    pub git_token: String,
    #[serde(default)]
    pub binary_update_url: String,
    #[serde(default)]
    pub binary_update_sha256: String,
    #[serde(default)]
    pub binary_source_dir: String,
    #[serde(default)]
    pub auto_restart_on_update: bool,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            mode: default_sync_mode(),
            auto_sync: false,
            interval_secs: default_sync_interval(),
            preserve_local_dashboard: true,
            sync_applications: true,
            peer_url: String::new(),
            peer_api_key: String::new(),
            git_repo_url: String::new(),
            git_branch: default_git_branch(),
            git_config_path: default_git_config_path(),
            git_token: String::new(),
            binary_update_url: String::new(),
            binary_update_sha256: String::new(),
            binary_source_dir: String::new(),
            auto_restart_on_update: false,
        }
    }
}

fn default_sync_mode() -> String {
    "none".to_string()
}
fn default_sync_interval() -> u64 {
    60
}
fn default_git_branch() -> String {
    "main".to_string()
}
fn default_git_config_path() -> String {
    "config.toml".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K8sConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ingress_class")]
    pub ingress_class: String,
    /// Namespaces to watch (empty = all namespaces)
    #[serde(default)]
    pub namespaces: Vec<String>,
    /// Target frontend name to attach discovered ACLs/use_backend rules (empty = all HTTP/HTTPS frontends)
    #[serde(default)]
    pub target_frontend: String,
    #[serde(default = "default_k8s_poll")]
    pub poll_interval_secs: u64,
}

impl Default for K8sConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ingress_class: default_ingress_class(),
            namespaces: Vec::new(),
            target_frontend: String::new(),
            poll_interval_secs: default_k8s_poll(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub dashboard: DashboardConfig,
    #[serde(default)]
    pub global: GlobalConfig,
    #[serde(default)]
    pub listeners: Vec<ListenerConfig>,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub backends: Vec<BackendConfig>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    #[serde(default)]
    pub k8s: K8sConfig,
    #[serde(default)]
    pub sync: SyncConfig,
}

impl Config {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = fs::read_to_string(path.as_ref())
            .with_context(|| format!("Failed to read config file: {}", path.as_ref().display()))?;
        let cfg: Config = toml::from_str(&content)
            .with_context(|| format!("Failed to parse TOML config: {}", path.as_ref().display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        self.validate()?;
        let toml_str = toml::to_string_pretty(self)
            .context("Failed to serialize configuration to TOML")?;
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        fs::write(path.as_ref(), toml_str)
            .with_context(|| format!("Failed to write config file: {}", path.as_ref().display()))?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.dashboard.enabled {
            self.dashboard
                .bind
                .parse::<SocketAddr>()
                .with_context(|| format!("Invalid dashboard bind address: {}", self.dashboard.bind))?;
        }
        for l in &self.listeners {
            l.bind
                .parse::<SocketAddr>()
                .with_context(|| format!("Invalid listener '{}' bind address: {}", l.name, l.bind))?;
            if !matches!(l.protocol.as_str(), "http" | "https" | "tcp" | "udp") {
                anyhow::bail!(
                    "Listener '{}' has unsupported protocol '{}' (expected 'http', 'https', 'tcp', or 'udp')",
                    l.name,
                    l.protocol
                );
            }
            if let Some(ref db) = l.default_backend {
                if !db.is_empty() && !self.backends.iter().any(|b| &b.name == db) {
                    anyhow::bail!(
                        "Frontend '{}' default_backend references unknown backend '{}'",
                        l.name,
                        db
                    );
                }
            }
            for rule in &l.use_backend_rules {
                if !self.backends.iter().any(|b| b.name == rule.backend) {
                    anyhow::bail!(
                        "Frontend '{}' use_backend references unknown backend '{}'",
                        l.name,
                        rule.backend
                    );
                }
            }
        }
        for b in &self.backends {
            if b.servers.is_empty() {
                anyhow::bail!("Backend '{}' must define at least one server", b.name);
            }
            for s in &b.servers {
                url::Url::parse(&s.url)
                    .with_context(|| format!("Invalid backend server URL '{}' in '{}'", s.url, b.name))?;
            }
        }
        for r in &self.routes {
            if !self.backends.iter().any(|b| b.name == r.backend) {
                anyhow::bail!(
                    "Route '{}' references unknown backend '{}'",
                    r.name,
                    r.backend
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OidcConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub issuer_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub redirect_url: String,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_dashboard_bind")]
    pub bind: String,
    #[serde(default)]
    pub auth_token: String,
    #[serde(default = "default_admin_user")]
    pub admin_user: String,
    #[serde(default)]
    pub admin_password: String,
    #[serde(default)]
    pub oidc: OidcConfig,
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: default_dashboard_bind(),
            auth_token: String::new(),
            admin_user: default_admin_user(),
            admin_password: String::new(),
            oidc: OidcConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default = "default_true")]
    pub on_backend_down: bool,
    #[serde(default = "default_true")]
    pub on_waf_block: bool,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            webhook_url: String::new(),
            on_backend_down: true,
            on_waf_block: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalConfig {
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
    #[serde(default = "default_request_timeout")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_true")]
    pub trust_x_forwarded_for: bool,
    #[serde(default = "default_true")]
    pub enable_hsts: bool,
    #[serde(default = "default_true")]
    pub enable_gzip: bool,
    /// Path to store dynamically managed IP bans (optional persistence)
    #[serde(default = "default_ban_store")]
    pub ban_store_path: String,
    /// Slow-client header read timeout in seconds
    #[serde(default = "default_header_timeout")]
    pub header_timeout_secs: u64,
    /// Enable safe in-memory HTTP GET cache (never caches Authorization/Cookie/Set-Cookie/private)
    #[serde(default)]
    pub cache_enabled: bool,
    /// Default HTTP cache TTL in seconds
    #[serde(default = "default_cache_ttl")]
    pub cache_ttl_secs: u64,
    #[serde(default)]
    pub alerts: AlertConfig,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: default_max_body(),
            request_timeout_secs: default_request_timeout(),
            trust_x_forwarded_for: true,
            enable_hsts: true,
            enable_gzip: true,
            ban_store_path: default_ban_store(),
            header_timeout_secs: default_header_timeout(),
            cache_enabled: false,
            cache_ttl_secs: default_cache_ttl(),
            alerts: AlertConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclRule {
    pub name: String,
    /// HAProxy criterion: hdr(host), hdr_end(host), hdr_beg(host), hdr_sub(host), hdr_reg(host),
    /// path, path_beg, path_end, path_sub, path_reg, method, src
    pub criterion: String,
    /// One or more values (OR'd together, just like HAProxy)
    #[serde(default)]
    pub values: Vec<String>,
    /// Case-insensitive match (-i)
    #[serde(default = "default_true")]
    pub ignore_case: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UseBackendRule {
    pub backend: String,
    /// Boolean expression using ACL names, `!`, `&&`/space (AND), `||`/`or` (OR)
    pub condition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderRule {
    /// "set" or "del"
    pub action: String,
    pub name: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteRule {
    /// Optional prefix to strip before forwarding to upstream (e.g. "/api")
    #[serde(default)]
    pub strip_prefix: String,
    /// Optional regex pattern to replace in path
    #[serde(default)]
    pub match_regex: String,
    /// Replacement string for match_regex
    #[serde(default)]
    pub replace_with: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerConfig {
    pub name: String,
    pub bind: String,
    pub protocol: String, // "http", "https", or "tcp"
    #[serde(default = "default_mode_http")]
    pub mode: String, // "http" | "tcp"
    #[serde(default)]
    pub redirect_to_https: bool,
    #[serde(default = "default_https_port")]
    pub https_port: u16,
    #[serde(default = "default_true")]
    pub enable_http2: bool,
    #[serde(default)]
    pub enable_http3: bool,
    /// HAProxy-style ACL definitions for this frontend
    #[serde(default)]
    pub acls: Vec<AclRule>,
    /// HAProxy-style `use_backend <backend> if <condition>` rules (evaluated top-to-bottom)
    #[serde(default)]
    pub use_backend_rules: Vec<UseBackendRule>,
    /// HAProxy-style `default_backend <backend>` fallback for this frontend
    #[serde(default)]
    pub default_backend: Option<String>,
    /// HAProxy-style `http-request set-header / del-header`
    #[serde(default)]
    pub request_headers: Vec<HeaderRule>,
    /// HAProxy-style `http-response set-header / del-header`
    #[serde(default)]
    pub response_headers: Vec<HeaderRule>,
    /// Path rewrite rules applied before forwarding to upstream
    #[serde(default)]
    pub rewrites: Vec<RewriteRule>,
    /// Optional HTTP method allowlist (e.g. ["GET", "POST"]); empty = allow all
    #[serde(default)]
    pub allowed_methods: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    #[serde(default = "default_true")]
    pub auto_self_signed: bool,
    #[serde(default = "default_acme_dir")]
    pub acme_cache_dir: String,
    #[serde(default)]
    pub certificates: Vec<CertificateConfig>,
    #[serde(default)]
    pub acme: AcmeConfig,
    /// Explicit SNI binding: domain -> certificate domain key
    #[serde(default)]
    pub bindings: HashMap<String, String>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            auto_self_signed: true,
            acme_cache_dir: default_acme_dir(),
            certificates: Vec::new(),
            acme: AcmeConfig::default(),
            bindings: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateConfig {
    pub domain: String,
    pub cert_path: String,
    pub key_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub email: String,
    #[serde(default = "default_acme_url")]
    pub directory_url: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default = "default_renew_days")]
    pub renew_before_days: u64,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            email: String::new(),
            directory_url: default_acme_url(),
            domains: Vec::new(),
            renew_before_days: default_renew_days(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecurityConfig {
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub ip_ban: IpBanConfig,
    #[serde(default)]
    pub waf: WafConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_rate_requests")]
    pub requests_per_window: u64,
    #[serde(default = "default_rate_window")]
    pub window_secs: u64,
    #[serde(default = "default_ban_exceed")]
    pub ban_on_exceed_count: u64,
    #[serde(default = "default_ban_duration")]
    pub ban_duration_secs: u64,
    /// Maximum concurrent connections allowed per IP (0 = unlimited)
    #[serde(default)]
    pub max_conns_per_ip: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_window: default_rate_requests(),
            window_secs: default_rate_window(),
            ban_on_exceed_count: default_ban_exceed(),
            ban_duration_secs: default_ban_duration(),
            max_conns_per_ip: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoIpRule {
    pub cidr: String,
    pub country: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpBanConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowlist: Vec<String>,
    #[serde(default)]
    pub denylist: Vec<String>,
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default)]
    pub geoip_rules: Vec<GeoIpRule>,
    /// Optional path to MaxMind GeoLite2-Country.mmdb file for automatic IP -> Country lookup
    #[serde(default)]
    pub geoip_mmdb_path: String,
}

impl Default for IpBanConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allowlist: vec!["127.0.0.1/32".into(), "::1/128".into()],
            denylist: Vec::new(),
            blocked_countries: Vec::new(),
            geoip_rules: Vec::new(),
            geoip_mmdb_path: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafRuleException {
    /// Rule name (e.g. "XSS:SCRIPT_TAG" or "*" for all rules)
    pub rule: String,
    /// Path prefix where this rule is exempted (e.g. "/admin/cms/")
    pub path_prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_waf_mode")]
    pub mode: String, // "block" | "detect"
    #[serde(default = "default_true")]
    pub block_sqli: bool,
    #[serde(default = "default_true")]
    pub block_xss: bool,
    #[serde(default = "default_true")]
    pub block_path_traversal: bool,
    #[serde(default = "default_true")]
    pub block_cmd_injection: bool,
    #[serde(default = "default_true")]
    pub block_bad_bots: bool,
    #[serde(default = "default_max_uri")]
    pub max_uri_length: usize,
    #[serde(default = "default_max_headers")]
    pub max_header_count: usize,
    #[serde(default)]
    pub custom_block_patterns: Vec<String>,
    /// Path prefixes exempted from ALL WAF inspection (e.g. ["/webhook/stripe"])
    #[serde(default)]
    pub exception_paths: Vec<String>,
    /// Fine-grained rule exceptions: exempt only a specific rule on a specific path prefix
    #[serde(default)]
    pub rule_exceptions: Vec<WafRuleException>,
    /// Auto-ban IP after N WAF violations inside window (0 = disabled)
    #[serde(default = "default_waf_autoban_threshold")]
    pub auto_ban_threshold: u64,
    /// Sliding window for WAF auto-ban strikes (seconds)
    #[serde(default = "default_waf_autoban_window")]
    pub auto_ban_window_secs: u64,
    /// Ban duration when auto-banned by WAF (seconds)
    #[serde(default = "default_waf_autoban_duration")]
    pub auto_ban_duration_secs: u64,
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: default_waf_mode(),
            block_sqli: true,
            block_xss: true,
            block_path_traversal: true,
            block_cmd_injection: true,
            block_bad_bots: true,
            max_uri_length: default_max_uri(),
            max_header_count: default_max_headers(),
            custom_block_patterns: Vec::new(),
            exception_paths: Vec::new(),
            rule_exceptions: Vec::new(),
            auto_ban_threshold: default_waf_autoban_threshold(),
            auto_ban_window_secs: default_waf_autoban_window(),
            auto_ban_duration_secs: default_waf_autoban_duration(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendConfig {
    pub name: String,
    #[serde(default = "default_algorithm")]
    pub algorithm: String, // round_robin | least_conn | weighted | ip_hash
    pub servers: Vec<ServerConfig>,
    #[serde(default)]
    pub healthcheck: HealthcheckConfig,
    /// Optional cookie name for sticky sessions (e.g. "RUSK_STICKY")
    #[serde(default)]
    pub sticky_cookie: Option<String>,
    /// Number of retries on upstream connect/502/503 errors
    #[serde(default)]
    pub max_retries: u32,
    /// Passive healthcheck consecutive failure threshold before opening circuit
    #[serde(default = "default_passive_threshold")]
    pub passive_fail_threshold: u32,
    /// Circuit breaker open duration in seconds
    #[serde(default = "default_circuit_open")]
    pub circuit_open_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub url: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default)]
    pub maintenance: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthcheckConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_hc_type")]
    pub r#type: String, // http | tcp
    #[serde(default = "default_hc_path")]
    pub path: String,
    #[serde(default = "default_hc_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_hc_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_hc_threshold")]
    pub healthy_threshold: u32,
    #[serde(default = "default_hc_threshold")]
    pub unhealthy_threshold: u32,
    #[serde(default = "default_expected_status")]
    pub expected_status: Vec<u16>,
}

impl Default for HealthcheckConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            r#type: default_hc_type(),
            path: default_hc_path(),
            interval_secs: default_hc_interval(),
            timeout_secs: default_hc_timeout(),
            healthy_threshold: default_hc_threshold(),
            unhealthy_threshold: default_hc_threshold(),
            expected_status: default_expected_status(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    pub name: String,
    #[serde(default = "default_wildcard")]
    pub host: String,
    #[serde(default = "default_root")]
    pub path_prefix: String,
    pub backend: String,
    #[serde(default)]
    pub strip_prefix: bool,
}

fn default_true() -> bool {
    true
}
fn default_dashboard_bind() -> String {
    "127.0.0.1:9090".to_string()
}
fn default_admin_user() -> String {
    "admin".to_string()
}
fn default_mode_http() -> String {
    "http".to_string()
}
fn default_max_body() -> usize {
    10 * 1024 * 1024
}
fn default_request_timeout() -> u64 {
    30
}
fn default_header_timeout() -> u64 {
    10
}
fn default_cache_ttl() -> u64 {
    60
}
fn default_ban_store() -> String {
    "data/bans.json".to_string()
}
fn default_https_port() -> u16 {
    443
}
fn default_acme_dir() -> String {
    "data/acme".to_string()
}
fn default_acme_url() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_string()
}
fn default_renew_days() -> u64 {
    30
}
fn default_rate_requests() -> u64 {
    120
}
fn default_rate_window() -> u64 {
    60
}
fn default_ban_exceed() -> u64 {
    3
}
fn default_ban_duration() -> u64 {
    600
}
fn default_waf_mode() -> String {
    "block".to_string()
}
fn default_waf_autoban_threshold() -> u64 {
    5
}
fn default_waf_autoban_window() -> u64 {
    300
}
fn default_waf_autoban_duration() -> u64 {
    3600
}
fn default_max_uri() -> usize {
    2048
}
fn default_max_headers() -> usize {
    100
}
fn default_algorithm() -> String {
    "round_robin".to_string()
}
fn default_weight() -> u32 {
    1
}
fn default_passive_threshold() -> u32 {
    3
}
fn default_circuit_open() -> u64 {
    30
}
fn default_hc_type() -> String {
    "http".to_string()
}
fn default_hc_path() -> String {
    "/health".to_string()
}
fn default_hc_interval() -> u64 {
    10
}
fn default_hc_timeout() -> u64 {
    3
}
fn default_hc_threshold() -> u32 {
    2
}
fn default_expected_status() -> Vec<u16> {
    vec![200, 204]
}
fn default_wildcard() -> String {
    "*".to_string()
}
fn default_root() -> String {
    "/".to_string()
}
fn default_ingress_class() -> String {
    "rusk".to_string()
}
fn default_k8s_poll() -> u64 {
    15
}
