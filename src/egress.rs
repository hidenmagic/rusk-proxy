//! Standalone Internet Control / Egress Gateway module for Rusk Proxy.
//!
//! Completely separate from the inbound Reverse Proxy engine (`src/proxy/`).
//! Provides:
//! 1. HTTP & HTTPS `CONNECT` Forward Proxy (no SSL MITM; safe for pinned apps)
//! 2. Lightweight UDP DNS Filter (blocks matching domains with NXDOMAIN)
//! 3. Per-device policies (IP/CIDR, block internet, allow/block domains, time windows)
//! 4. Per-device stats & egress access logs

use anyhow::{Context, Result};
use chrono::{DateTime, Local, Timelike, Utc};
use dashmap::DashMap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::AbortHandle;
use tracing::{error, info};

const MAX_EGRESS_LOGS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Enable HTTP/HTTPS CONNECT Forward Proxy
    #[serde(default = "default_true")]
    pub proxy_enabled: bool,
    #[serde(default = "default_proxy_bind")]
    pub proxy_bind: String,
    /// Enable UDP DNS Filter
    #[serde(default = "default_true")]
    pub dns_enabled: bool,
    #[serde(default = "default_dns_bind")]
    pub dns_bind: String,
    /// Upstream DNS resolver used for allowed domains (host:port)
    #[serde(default = "default_upstream_dns")]
    pub upstream_dns: String,
    /// Global domain allowlist (highest priority; overrides blocklists)
    #[serde(default)]
    pub global_allow_domains: Vec<String>,
    /// Global domain blocklist (supports exact & suffix match, e.g. "facebook.com")
    #[serde(default)]
    pub global_block_domains: Vec<String>,
    /// Per-device policies matched by IP or CIDR
    #[serde(default)]
    pub devices: Vec<DevicePolicy>,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            proxy_enabled: true,
            proxy_bind: default_proxy_bind(),
            dns_enabled: true,
            dns_bind: default_dns_bind(),
            upstream_dns: default_upstream_dns(),
            global_allow_domains: Vec::new(),
            global_block_domains: Vec::new(),
            devices: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_proxy_bind() -> String {
    "0.0.0.0:3128".to_string()
}
fn default_dns_bind() -> String {
    "0.0.0.0:53".to_string()
}
fn default_upstream_dns() -> String {
    "1.1.1.1:53".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePolicy {
    pub name: String,
    /// IPv4/IPv6 or CIDR (e.g. "192.168.50.10" or "192.168.50.0/24")
    pub ip_or_cidr: String,
    #[serde(default = "default_group")]
    pub group: String,
    /// Completely block all Internet access for this device
    #[serde(default)]
    pub block_internet: bool,
    /// Extra domains blocked for this device
    #[serde(default)]
    pub block_domains: Vec<String>,
    /// Domains allowed for this device (overrides global blocklist)
    #[serde(default)]
    pub allow_domains: Vec<String>,
    /// Optional block schedule in local time "HH:MM-HH:MM" (e.g. "08:00-17:30")
    /// When set, `block_domains` (and `block_internet` if enabled) apply only inside this window.
    #[serde(default)]
    pub block_schedule: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_group() -> String {
    "Default".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct EgressLogEntry {
    pub timestamp: DateTime<Utc>,
    pub client_ip: String,
    pub device_name: String,
    /// "http" | "https" | "dns"
    pub protocol: String,
    pub domain: String,
    /// "allow" | "block"
    pub action: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceStat {
    pub ip: String,
    pub device_name: String,
    pub group: String,
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub last_domain: String,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct CounterEntry {
    total: u64,
    blocked: u64,
    last_domain: String,
    last_seen: DateTime<Utc>,
}

struct CompiledEgress {
    cfg: EgressConfig,
    device_nets: Vec<(Option<IpNet>, DevicePolicy)>,
}

impl CompiledEgress {
    fn from_config(cfg: EgressConfig) -> Self {
        let device_nets = cfg
            .devices
            .iter()
            .map(|d| {
                let net = parse_ip_or_cidr(&d.ip_or_cidr);
                (net, d.clone())
            })
            .collect();
        Self { cfg, device_nets }
    }
}

type EgressSocketSig = (bool, bool, String, bool, String);

pub struct EgressManager {
    compiled: RwLock<CompiledEgress>,
    logs: RwLock<VecDeque<EgressLogEntry>>,
    stats: DashMap<String, CounterEntry>,
    running: Mutex<(Option<EgressSocketSig>, Vec<AbortHandle>)>,
}

impl EgressManager {
    pub fn new(cfg: &EgressConfig) -> Self {
        Self {
            compiled: RwLock::new(CompiledEgress::from_config(cfg.clone())),
            logs: RwLock::new(VecDeque::with_capacity(MAX_EGRESS_LOGS)),
            stats: DashMap::new(),
            running: Mutex::new((None, Vec::new())),
        }
    }

    pub fn config(&self) -> EgressConfig {
        self.compiled
            .read()
            .map(|c| c.cfg.clone())
            .unwrap_or_default()
    }

    pub fn update_policy(&self, cfg: &EgressConfig) {
        if let Ok(mut g) = self.compiled.write() {
            *g = CompiledEgress::from_config(cfg.clone());
        }
    }

    fn socket_sig(cfg: &EgressConfig) -> EgressSocketSig {
        (
            cfg.enabled,
            cfg.proxy_enabled,
            cfg.proxy_bind.clone(),
            cfg.dns_enabled,
            cfg.dns_bind.clone(),
        )
    }

    /// Hot-reloads policy immediately and restarts proxy/DNS listeners only if bind/enabled changed.
    pub async fn apply_config(self: &Arc<Self>, cfg: &EgressConfig) -> Result<()> {
        self.update_policy(cfg);
        let new_sig = Self::socket_sig(cfg);

        let old_handles = {
            let mut guard = self.running.lock().expect("egress manager poisoned");
            if guard.0.as_ref() == Some(&new_sig) {
                return Ok(());
            }
            guard.0 = Some(new_sig);
            std::mem::take(&mut guard.1)
        };

        let had_old = !old_handles.is_empty();
        for h in old_handles {
            h.abort();
        }
        if had_old && cfg.enabled {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }

        if !cfg.enabled {
            info!("Egress Internet Control module disabled");
            return Ok(());
        }

        let mut new_handles = Vec::new();
        if cfg.proxy_enabled {
            let addr: SocketAddr = cfg
                .proxy_bind
                .parse()
                .with_context(|| format!("Invalid egress proxy_bind: {}", cfg.proxy_bind))?;
            let mgr = Arc::clone(self);
            new_handles.push(
                tokio::spawn(async move {
                    if let Err(e) = run_forward_proxy(addr, mgr).await {
                        error!(bind = %addr, error = %e, "Egress Forward Proxy stopped with error");
                    }
                })
                .abort_handle(),
            );
        }

        if cfg.dns_enabled {
            let addr: SocketAddr = cfg
                .dns_bind
                .parse()
                .with_context(|| format!("Invalid egress dns_bind: {}", cfg.dns_bind))?;
            let mgr = Arc::clone(self);
            new_handles.push(
                tokio::spawn(async move {
                    if let Err(e) = run_dns_filter(addr, mgr).await {
                        error!(bind = %addr, error = %e, "Egress DNS Filter stopped with error");
                    }
                })
                .abort_handle(),
            );
        }

        let mut guard = self.running.lock().expect("egress manager poisoned");
        guard.1 = new_handles;
        Ok(())
    }

    pub fn evaluate(&self, client_ip: IpAddr, domain: &str) -> (bool, String, String, String) {
        let now = Local::now();
        let now_mins = (now.hour() * 60 + now.minute()) as u16;
        self.evaluate_at(client_ip, domain, now_mins)
    }

    /// Returns `(allowed, reason, device_name, group)`.
    pub fn evaluate_at(
        &self,
        client_ip: IpAddr,
        domain: &str,
        now_mins: u16,
    ) -> (bool, String, String, String) {
        let clean_dom = normalize_domain(domain);
        let guard = match self.compiled.read() {
            Ok(g) => g,
            Err(_) => return (true, "allow".to_string(), client_ip.to_string(), "Default".to_string()),
        };

        let matched_device = guard.device_nets.iter().find(|(net, d)| {
            d.enabled && net.map(|n| n.contains(&client_ip)).unwrap_or(false)
        });

        let (dev_name, dev_group) = matched_device
            .map(|(_, d)| (d.name.clone(), d.group.clone()))
            .unwrap_or_else(|| (client_ip.to_string(), "Unregistered".to_string()));

        // 1. Device-specific allowlist (highest priority)
        if let Some((_, dev)) = matched_device {
            if dev
                .allow_domains
                .iter()
                .any(|p| domain_matches(&clean_dom, p))
            {
                return (true, "device_allowlist".to_string(), dev_name, dev_group);
            }
        }

        // 2. Global allowlist
        if guard
            .cfg
            .global_allow_domains
            .iter()
            .any(|p| domain_matches(&clean_dom, p))
        {
            return (true, "global_allowlist".to_string(), dev_name, dev_group);
        }

        // 3. Device-specific block rules (optionally scoped by time window)
        if let Some((_, dev)) = matched_device {
            let in_window = if dev.block_schedule.trim().is_empty() {
                true
            } else {
                is_in_schedule(&dev.block_schedule, now_mins)
            };
            if in_window {
                if dev.block_internet {
                    return (
                        false,
                        format!("Thiết bị '{}' bị khoá Internet", dev.name),
                        dev_name,
                        dev_group,
                    );
                }
                if dev
                    .block_domains
                    .iter()
                    .any(|p| domain_matches(&clean_dom, p))
                {
                    return (
                        false,
                        format!("Chặn theo rule thiết bị '{}'", dev.name),
                        dev_name,
                        dev_group,
                    );
                }
            }
        }

        // 4. Global blocklist
        if guard
            .cfg
            .global_block_domains
            .iter()
            .any(|p| domain_matches(&clean_dom, p))
        {
            return (
                false,
                format!("Chặn theo danh sách toàn cục ({})", clean_dom),
                dev_name,
                dev_group,
            );
        }

        (true, "allow".to_string(), dev_name, dev_group)
    }

    pub fn record(&self, client_ip: IpAddr, protocol: &str, domain: &str, allowed: bool, reason: &str, device_name: &str) {
        let ip_str = client_ip.to_string();
        let now = Utc::now();
        let mut entry = self.stats.entry(ip_str.clone()).or_insert(CounterEntry {
            total: 0,
            blocked: 0,
            last_domain: String::new(),
            last_seen: now,
        });
        entry.total += 1;
        if !allowed {
            entry.blocked += 1;
        }
        entry.last_domain = domain.to_string();
        entry.last_seen = now;
        drop(entry);

        if let Ok(mut logs) = self.logs.write() {
            if logs.len() >= MAX_EGRESS_LOGS {
                logs.pop_back();
            }
            logs.push_front(EgressLogEntry {
                timestamp: now,
                client_ip: ip_str,
                device_name: device_name.to_string(),
                protocol: protocol.to_string(),
                domain: domain.to_string(),
                action: if allowed { "allow" } else { "block" }.to_string(),
                reason: reason.to_string(),
            });
        }
    }

    pub fn list_logs(&self, q: Option<&str>, action: Option<&str>, limit: usize) -> Vec<EgressLogEntry> {
        let Ok(logs) = self.logs.read() else {
            return Vec::new();
        };
        let q_low = q.unwrap_or("").trim().to_lowercase();
        let act = action.unwrap_or("").trim().to_lowercase();
        logs.iter()
            .filter(|e| {
                if !act.is_empty() && e.action != act {
                    return false;
                }
                if !q_low.is_empty() {
                    let hit = e.client_ip.to_lowercase().contains(&q_low)
                        || e.device_name.to_lowercase().contains(&q_low)
                        || e.domain.to_lowercase().contains(&q_low)
                        || e.reason.to_lowercase().contains(&q_low);
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn clear_logs(&self) -> usize {
        if let Ok(mut logs) = self.logs.write() {
            let n = logs.len();
            logs.clear();
            return n;
        }
        0
    }

    pub fn list_device_stats(&self) -> Vec<DeviceStat> {
        let compiled = self.compiled.read().ok();
        let mut out: Vec<DeviceStat> = self
            .stats
            .iter()
            .map(|kv| {
                let ip_str = kv.key().clone();
                let ip_parsed = ip_str.parse::<IpAddr>().ok();
                let (device_name, group) = match (ip_parsed, &compiled) {
                    (Some(ip), Some(c)) => c
                        .device_nets
                        .iter()
                        .find(|(net, d)| d.enabled && net.map(|n| n.contains(&ip)).unwrap_or(false))
                        .map(|(_, d)| (d.name.clone(), d.group.clone()))
                        .unwrap_or_else(|| (ip_str.clone(), "Unregistered".to_string())),
                    _ => (ip_str.clone(), "Unregistered".to_string()),
                };
                DeviceStat {
                    ip: ip_str,
                    device_name,
                    group,
                    total_requests: kv.total,
                    blocked_requests: kv.blocked,
                    last_domain: kv.last_domain.clone(),
                    last_seen: kv.last_seen,
                }
            })
            .collect();
        out.sort_by(|a, b| b.total_requests.cmp(&a.total_requests));
        out
    }

    pub fn status_summary(&self) -> serde_json::Value {
        let cfg = self.config();
        let total_devices_seen = self.stats.len();
        let total_blocked: u64 = self.stats.iter().map(|e| e.blocked).sum();
        let total_requests: u64 = self.stats.iter().map(|e| e.total).sum();
        serde_json::json!({
            "enabled": cfg.enabled,
            "proxy_enabled": cfg.proxy_enabled,
            "proxy_bind": cfg.proxy_bind,
            "dns_enabled": cfg.dns_enabled,
            "dns_bind": cfg.dns_bind,
            "upstream_dns": cfg.upstream_dns,
            "devices_seen": total_devices_seen,
            "total_requests": total_requests,
            "total_blocked": total_blocked,
        })
    }
}

fn parse_ip_or_cidr(s: &str) -> Option<IpNet> {
    let trimmed = s.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Some(net);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(IpNet::from(ip));
    }
    None
}

pub fn normalize_domain(raw: &str) -> String {
    let s = raw.trim().trim_end_matches('.').to_lowercase();
    let s = s.strip_prefix("*.").unwrap_or(&s);
    // Strip port if present (e.g. "facebook.com:443" -> "facebook.com")
    if let Some((host, _)) = s.rsplit_once(':') {
        if !host.contains(']') {
            return host.to_string();
        }
    }
    s.to_string()
}

pub fn domain_matches(domain: &str, pattern: &str) -> bool {
    let d = normalize_domain(domain);
    let p = normalize_domain(pattern);
    if p.is_empty() || d.is_empty() {
        return false;
    }
    if d == p {
        return true;
    }
    d.len() > p.len() && d.ends_with(&p) && d.as_bytes()[d.len() - p.len() - 1] == b'.'
}

pub fn is_in_schedule(schedule: &str, now_mins: u16) -> bool {
    let parts: Vec<&str> = schedule.trim().split('-').collect();
    if parts.len() != 2 {
        return false;
    }
    let parse_hhmm = |s: &str| -> Option<u16> {
        let mut it = s.trim().split(':');
        let h: u16 = it.next()?.parse().ok()?;
        let m: u16 = it.next()?.parse().ok()?;
        if h > 23 || m > 59 {
            return None;
        }
        Some(h * 60 + m)
    };
    let (Some(start), Some(end)) = (parse_hhmm(parts[0]), parse_hhmm(parts[1])) else {
        return false;
    };
    if start <= end {
        now_mins >= start && now_mins <= end
    } else {
        // Overnight window (e.g. "22:00-06:00")
        now_mins >= start || now_mins <= end
    }
}

// ============================================================================
// 1. HTTP & HTTPS CONNECT Forward Proxy
// ============================================================================

async fn run_forward_proxy(addr: SocketAddr, mgr: Arc<EgressManager>) -> Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("Failed to bind Egress Forward Proxy on {}", addr))?;
    info!(bind = %addr, "Egress Forward Proxy (HTTP/HTTPS CONNECT) started");
    loop {
        let (stream, peer) = listener.accept().await?;
        let mgr_c = Arc::clone(&mgr);
        tokio::spawn(async move {
            let _ = handle_forward_conn(stream, peer.ip(), mgr_c).await;
        });
    }
}

async fn handle_forward_conn(
    stream: TcpStream,
    client_ip: IpAddr,
    mgr: Arc<EgressManager>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut request_line)).await??;
    if n == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];

    // Read headers until blank line
    let mut raw_headers = Vec::new();
    let mut host_hdr = String::new();
    loop {
        let mut line = String::new();
        let bytes = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line)).await??;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if line.to_lowercase().starts_with("host:") {
            host_hdr = line[5..].trim().to_string();
        }
        if !line.to_lowercase().starts_with("proxy-connection:") {
            raw_headers.push(line);
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let domain = normalize_domain(target);
        let (allowed, reason, dev_name, _) = mgr.evaluate(client_ip, &domain);
        mgr.record(client_ip, "https", &domain, allowed, &reason, &dev_name);

        let mut client_stream = reader.into_inner();
        if !allowed {
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nBlocked by Rusk Egress Control: {}\r\n",
                reason
            );
            let _ = client_stream.write_all(resp.as_bytes()).await;
            return Ok(());
        }

        let connect_addr = if target.contains(':') {
            target.to_string()
        } else {
            format!("{}:443", target)
        };
        let mut upstream = match tokio::time::timeout(
            Duration::from_secs(10),
            TcpStream::connect(&connect_addr),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => {
                let _ = client_stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(());
            }
        };
        client_stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
        return Ok(());
    }

    // Standard HTTP forward proxy request (e.g. GET http://example.com/path HTTP/1.1)
    let (domain, connect_addr, origin_path) = if let Ok(parsed) = url::Url::parse(target) {
        let host = parsed.host_str().unwrap_or("").to_string();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let pq = match parsed.query() {
            Some(q) => format!("{}?{}", parsed.path(), q),
            None => parsed.path().to_string(),
        };
        (host.clone(), format!("{}:{}", host, port), pq)
    } else {
        let host = normalize_domain(&host_hdr);
        (host.clone(), format!("{}:80", host), target.to_string())
    };

    let (allowed, reason, dev_name, _) = mgr.evaluate(client_ip, &domain);
    mgr.record(client_ip, "http", &domain, allowed, &reason, &dev_name);
    let mut client_stream = reader.into_inner();
    if !allowed {
        let body = format!("Blocked by Rusk Egress Control: {}\n", reason);
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client_stream.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    let mut upstream = match tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(&connect_addr),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => {
            let _ = client_stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    let mut req_buf = format!("{} {} HTTP/1.1\r\n", method, origin_path);
    for h in raw_headers {
        req_buf.push_str(&h);
    }
    req_buf.push_str("Connection: close\r\n\r\n");
    upstream.write_all(req_buf.as_bytes()).await?;
    let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
    Ok(())
}

// ============================================================================
// 2. Lightweight UDP DNS Filter
// ============================================================================

async fn run_dns_filter(addr: SocketAddr, mgr: Arc<EgressManager>) -> Result<()> {
    let socket = Arc::new(
        UdpSocket::bind(addr)
            .await
            .with_context(|| format!("Failed to bind Egress DNS Filter on {}", addr))?,
    );
    info!(bind = %addr, "Egress DNS Filter started");
    let mut buf = [0u8; 4096];
    loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        let query = buf[..len].to_vec();
        let sock_c = Arc::clone(&socket);
        let mgr_c = Arc::clone(&mgr);
        tokio::spawn(async move {
            let Some(domain) = parse_dns_question_domain(&query) else {
                return;
            };
            let (allowed, reason, dev_name, _) = mgr_c.evaluate(peer.ip(), &domain);
            mgr_c.record(peer.ip(), "dns", &domain, allowed, &reason, &dev_name);

            if !allowed {
                let resp = build_dns_nxdomain(&query);
                let _ = sock_c.send_to(&resp, peer).await;
                return;
            }

            let upstream_addr = mgr_c.config().upstream_dns;
            if let Ok(up) = UdpSocket::bind("0.0.0.0:0").await {
                if up.send_to(&query, &upstream_addr).await.is_ok() {
                    let mut rbuf = [0u8; 4096];
                    if let Ok(Ok((rlen, _))) =
                        tokio::time::timeout(Duration::from_secs(3), up.recv_from(&mut rbuf)).await
                    {
                        let _ = sock_c.send_to(&rbuf[..rlen], peer).await;
                    }
                }
            }
        });
    }
}

/// Extracts the first queried domain name from a raw DNS query packet.
pub fn parse_dns_question_domain(packet: &[u8]) -> Option<String> {
    if packet.len() < 13 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < packet.len() {
        let len = packet[pos] as usize;
        if len == 0 {
            break;
        }
        // Reject compression pointers in question name
        if (len & 0xC0) != 0 {
            return None;
        }
        pos += 1;
        if pos + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos..pos + len]).ok()?;
        labels.push(label.to_lowercase());
        pos += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

/// Builds a minimal RFC 1035 NXDOMAIN (RCODE=3) response matching the query header & question.
pub fn build_dns_nxdomain(query: &[u8]) -> Vec<u8> {
    let mut resp = query.to_vec();
    if resp.len() < 12 {
        return resp;
    }
    // QR=1 (response), preserve OPCODE & RD
    resp[2] = (resp[2] & 0x79) | 0x80;
    // RA=1, RCODE=3 (NXDOMAIN)
    resp[3] = 0x83;
    // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    resp[6..12].fill(0);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_suffix_matching_works() {
        assert!(domain_matches("facebook.com", "facebook.com"));
        assert!(domain_matches("www.facebook.com", "facebook.com"));
        assert!(domain_matches("M.FACEBOOK.COM:443", "*.facebook.com"));
        assert!(!domain_matches("myfacebook.com", "facebook.com"));
    }

    #[test]
    fn schedule_window_handles_day_and_overnight() {
        assert!(is_in_schedule("08:00-17:30", 9 * 60));
        assert!(!is_in_schedule("08:00-17:30", 19 * 60));
        assert!(is_in_schedule("22:00-06:00", 23 * 60));
        assert!(is_in_schedule("22:00-06:00", 2 * 60));
        assert!(!is_in_schedule("22:00-06:00", 12 * 60));
    }

    #[test]
    fn dns_question_parse_and_nxdomain_response() {
        // Minimal query for "example.com"
        let mut pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.push(7);
        pkt.extend_from_slice(b"example");
        pkt.push(3);
        pkt.extend_from_slice(b"com");
        pkt.push(0);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        assert_eq!(parse_dns_question_domain(&pkt).as_deref(), Some("example.com"));
        let resp = build_dns_nxdomain(&pkt);
        assert_eq!(&resp[0..2], &[0x12, 0x34]); // TX ID preserved
        assert_eq!(resp[2] & 0x80, 0x80); // QR = 1
        assert_eq!(resp[3] & 0x0F, 0x03); // RCODE = NXDOMAIN
    }

    #[test]
    fn device_policy_priority_order() {
        let cfg = EgressConfig {
            enabled: true,
            global_block_domains: vec!["facebook.com".to_string(), "tiktok.com".to_string()],
            global_allow_domains: vec!["docs.rs".to_string()],
            devices: vec![DevicePolicy {
                name: "Boss PC".to_string(),
                ip_or_cidr: "192.168.50.10".to_string(),
                group: "VIP".to_string(),
                block_internet: false,
                block_domains: vec![],
                allow_domains: vec!["facebook.com".to_string()],
                block_schedule: String::new(),
                enabled: true,
            }],
            ..Default::default()
        };
        let mgr = EgressManager::new(&cfg);
        let boss: IpAddr = "192.168.50.10".parse().unwrap();
        let staff: IpAddr = "192.168.50.25".parse().unwrap();

        assert!(mgr.evaluate_at(boss, "www.facebook.com", 600).0);
        assert!(!mgr.evaluate_at(boss, "tiktok.com", 600).0);
        assert!(!mgr.evaluate_at(staff, "www.facebook.com", 600).0);
        assert!(mgr.evaluate_at(staff, "docs.rs", 600).0);
    }
}
