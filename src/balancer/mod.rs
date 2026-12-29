use crate::alerts::send_webhook_alert;
use crate::config::{BackendConfig, Config, HealthcheckConfig};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};
use url::Url;

pub struct UpstreamServer {
    pub url: String,
    pub host_port: String,
    #[allow(dead_code)]
    pub is_tls: bool,
    pub weight: u32,
    pub maintenance: AtomicBool,
    pub healthy: AtomicBool,
    pub active_conns: AtomicU64,
    pub total_requests: AtomicU64,
    pub consecutive_ok: AtomicU32,
    pub consecutive_fail: AtomicU32,
    pub passive_fails: AtomicU32,
    /// Unix epoch seconds until which the circuit breaker stays open (0 = closed)
    pub circuit_open_until: AtomicU64,
    pub last_latency_ms: AtomicU64,
    pub last_check: RwLock<Option<DateTime<Utc>>>,
    pub last_error: RwLock<Option<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpstreamStatus {
    pub url: String,
    pub weight: u32,
    pub maintenance: bool,
    pub healthy: bool,
    pub circuit_open: bool,
    pub active_conns: u64,
    pub total_requests: u64,
    pub last_latency_ms: u64,
    pub last_check: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendStatus {
    pub name: String,
    pub algorithm: String,
    pub sticky_cookie: Option<String>,
    pub max_retries: u32,
    pub healthcheck_enabled: bool,
    pub healthcheck_type: String,
    pub healthcheck_path: String,
    pub healthy_count: usize,
    pub total_count: usize,
    pub servers: Vec<UpstreamStatus>,
}

pub struct BackendPool {
    pub name: String,
    pub algorithm: String,
    pub healthcheck: HealthcheckConfig,
    pub sticky_cookie: Option<String>,
    pub max_retries: u32,
    pub passive_fail_threshold: u32,
    pub circuit_open_secs: u64,
    pub servers: Vec<Arc<UpstreamServer>>,
    rr_cursor: AtomicUsize,
}

impl BackendPool {
    pub fn from_config(cfg: &BackendConfig) -> Self {
        let servers = cfg
            .servers
            .iter()
            .map(|s| {
                let parsed = Url::parse(&s.url).expect("validated url");
                let is_tls = parsed.scheme() == "https";
                let port = parsed
                    .port_or_known_default()
                    .unwrap_or(if is_tls { 443 } else { 80 });
                let host = parsed.host_str().unwrap_or("127.0.0.1");
                let host_port = format!("{}:{}", host, port);
                Arc::new(UpstreamServer {
                    url: s.url.trim_end_matches('/').to_string(),
                    host_port,
                    is_tls,
                    weight: s.weight.max(1),
                    maintenance: AtomicBool::new(s.maintenance),
                    healthy: AtomicBool::new(true),
                    active_conns: AtomicU64::new(0),
                    total_requests: AtomicU64::new(0),
                    consecutive_ok: AtomicU32::new(0),
                    consecutive_fail: AtomicU32::new(0),
                    passive_fails: AtomicU32::new(0),
                    circuit_open_until: AtomicU64::new(0),
                    last_latency_ms: AtomicU64::new(0),
                    last_check: RwLock::new(None),
                    last_error: RwLock::new(None),
                })
            })
            .collect();
        Self {
            name: cfg.name.clone(),
            algorithm: cfg.algorithm.clone(),
            healthcheck: cfg.healthcheck.clone(),
            sticky_cookie: cfg.sticky_cookie.clone().filter(|s| !s.trim().is_empty()),
            max_retries: cfg.max_retries,
            passive_fail_threshold: cfg.passive_fail_threshold,
            circuit_open_secs: cfg.circuit_open_secs.max(5),
            servers,
            rr_cursor: AtomicUsize::new(0),
        }
    }

    pub fn select(&self) -> Option<Arc<UpstreamServer>> {
        self.select_for(None, None)
    }

    pub fn select_for(
        &self,
        client_ip: Option<IpAddr>,
        sticky_url: Option<&str>,
    ) -> Option<Arc<UpstreamServer>> {
        if self.servers.is_empty() {
            return None;
        }
        let now_epoch = Utc::now().timestamp().max(0) as u64;
        let available: Vec<&Arc<UpstreamServer>> = self
            .servers
            .iter()
            .filter(|s| {
                !s.maintenance.load(Ordering::Relaxed)
                    && s.healthy.load(Ordering::Relaxed)
                    && s.circuit_open_until.load(Ordering::Relaxed) <= now_epoch
            })
            .collect();

        let non_maint: Vec<&Arc<UpstreamServer>> = self
            .servers
            .iter()
            .filter(|s| !s.maintenance.load(Ordering::Relaxed))
            .collect();

        // Fallback to non-maintenance servers if all are unhealthy/circuit-open
        let candidates: Vec<&Arc<UpstreamServer>> = if !available.is_empty() {
            available
        } else if !non_maint.is_empty() {
            non_maint
        } else {
            return None;
        };

        // 1. Sticky session cookie match
        let chosen = if let Some(target_url) = sticky_url {
            candidates.iter().find(|s| s.url == target_url).copied()
        } else {
            None
        }
        .or_else(|| match self.algorithm.as_str() {
            "ip_hash" => {
                let hash = fnv1a_ip(client_ip);
                let idx = (hash as usize) % candidates.len();
                candidates.get(idx).copied()
            }
            "least_conn" => candidates
                .iter()
                .min_by_key(|s| s.active_conns.load(Ordering::Relaxed))
                .copied(),
            "weighted" => {
                let total_weight: u64 = candidates.iter().map(|s| s.weight as u64).sum();
                if total_weight == 0 {
                    candidates.first().copied()
                } else {
                    let mut pick = (self.rr_cursor.fetch_add(1, Ordering::Relaxed) as u64) % total_weight;
                    let mut selected = candidates[0];
                    for s in &candidates {
                        if pick < s.weight as u64 {
                            selected = s;
                            break;
                        }
                        pick -= s.weight as u64;
                    }
                    Some(selected)
                }
            }
            _ => {
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % candidates.len();
                candidates.get(idx).copied()
            }
        })?;

        chosen.active_conns.fetch_add(1, Ordering::Relaxed);
        chosen.total_requests.fetch_add(1, Ordering::Relaxed);
        Some(Arc::clone(chosen))
    }

    pub fn record_passive_success(&self, server: &UpstreamServer) {
        server.passive_fails.store(0, Ordering::Relaxed);
        server.circuit_open_until.store(0, Ordering::Relaxed);
    }

    pub fn record_passive_failure(&self, server: &UpstreamServer, err: &str) {
        if let Ok(mut le) = server.last_error.write() {
            *le = Some(err.to_string());
        }
        // threshold == 0 disables passive circuit breaking
        if self.passive_fail_threshold == 0 {
            return;
        }
        let fails = server.passive_fails.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= self.passive_fail_threshold {
            let until = (Utc::now().timestamp().max(0) as u64) + self.circuit_open_secs;
            server.circuit_open_until.store(until, Ordering::Relaxed);
            warn!(
                backend = %self.name,
                server = %server.url,
                open_secs = self.circuit_open_secs,
                "Passive healthcheck opened circuit breaker"
            );
        }
    }

    pub fn status(&self) -> BackendStatus {
        let now_epoch = Utc::now().timestamp().max(0) as u64;
        let servers: Vec<UpstreamStatus> = self
            .servers
            .iter()
            .map(|s| UpstreamStatus {
                url: s.url.clone(),
                weight: s.weight,
                maintenance: s.maintenance.load(Ordering::Relaxed),
                healthy: s.healthy.load(Ordering::Relaxed),
                circuit_open: s.circuit_open_until.load(Ordering::Relaxed) > now_epoch,
                active_conns: s.active_conns.load(Ordering::Relaxed),
                total_requests: s.total_requests.load(Ordering::Relaxed),
                last_latency_ms: s.last_latency_ms.load(Ordering::Relaxed),
                last_check: s.last_check.read().ok().and_then(|v| *v),
                last_error: s.last_error.read().ok().and_then(|v| v.clone()),
            })
            .collect();
        let healthy_count = servers
            .iter()
            .filter(|s| s.healthy && !s.maintenance && !s.circuit_open)
            .count();
        BackendStatus {
            name: self.name.clone(),
            algorithm: self.algorithm.clone(),
            sticky_cookie: self.sticky_cookie.clone(),
            max_retries: self.max_retries,
            healthcheck_enabled: self.healthcheck.enabled,
            healthcheck_type: self.healthcheck.r#type.clone(),
            healthcheck_path: self.healthcheck.path.clone(),
            healthy_count,
            total_count: servers.len(),
            servers,
        }
    }
}

fn fnv1a_ip(ip: Option<IpAddr>) -> u64 {
    let bytes = ip.map(|a| a.to_string()).unwrap_or_default();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in bytes.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

pub struct ConnGuard(pub Arc<UpstreamServer>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct BalancerManager {
    pools: RwLock<HashMap<String, Arc<BackendPool>>>,
}

impl BalancerManager {
    pub fn new(backends: &[BackendConfig]) -> Self {
        let map = build_pools(backends);
        Self {
            pools: RwLock::new(map),
        }
    }

    pub fn reload(&self, backends: &[BackendConfig]) {
        let map = build_pools(backends);
        if let Ok(mut guard) = self.pools.write() {
            *guard = map;
        }
    }

    pub fn get_pool(&self, name: &str) -> Option<Arc<BackendPool>> {
        self.pools.read().ok()?.get(name).cloned()
    }

    pub fn all_pools(&self) -> Vec<Arc<BackendPool>> {
        self.pools
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn statuses(&self) -> Vec<BackendStatus> {
        let mut list: Vec<BackendStatus> = self.all_pools().into_iter().map(|p| p.status()).collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }
}

fn build_pools(backends: &[BackendConfig]) -> HashMap<String, Arc<BackendPool>> {
    backends
        .iter()
        .map(|b| (b.name.clone(), Arc::new(BackendPool::from_config(b))))
        .collect()
}

pub fn spawn_healthchecks(manager: Arc<BalancerManager>, config: Arc<RwLock<Config>>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        let mut last_runs: HashMap<String, Instant> = HashMap::new();

        loop {
            tick.tick().await;
            let pools = manager.all_pools();
            let now = Instant::now();

            for pool in pools {
                if !pool.healthcheck.enabled {
                    continue;
                }
                let interval = Duration::from_secs(pool.healthcheck.interval_secs.max(1));
                let due = last_runs
                    .get(&pool.name)
                    .map(|t| now.duration_since(*t) >= interval)
                    .unwrap_or(true);
                if !due {
                    continue;
                }
                last_runs.insert(pool.name.clone(), now);

                let hc = pool.healthcheck.clone();
                let pool_name = pool.name.clone();
                for server in pool.servers.clone() {
                    let hc = hc.clone();
                    let pool_name = pool_name.clone();
                    let cfg_ref = Arc::clone(&config);
                    tokio::spawn(async move {
                        let start = Instant::now();
                        let res = check_server(&server, &hc).await;
                        let elapsed_ms = start.elapsed().as_millis() as u64;
                        server.last_latency_ms.store(elapsed_ms, Ordering::Relaxed);
                        if let Ok(mut lc) = server.last_check.write() {
                            *lc = Some(Utc::now());
                        }

                        match res {
                            Ok(()) => {
                                server.consecutive_fail.store(0, Ordering::Relaxed);
                                let ok_count = server.consecutive_ok.fetch_add(1, Ordering::Relaxed) + 1;
                                if let Ok(mut err) = server.last_error.write() {
                                    *err = None;
                                }
                                if !server.healthy.load(Ordering::Relaxed)
                                    && ok_count >= hc.healthy_threshold.max(1)
                                {
                                    server.healthy.store(true, Ordering::Relaxed);
                                    info!(backend = %pool_name, server = %server.url, "Backend server is now HEALTHY");
                                    if let Ok(c) = cfg_ref.read() {
                                        if c.global.alerts.on_backend_down {
                                            send_webhook_alert(
                                                c.global.alerts.clone(),
                                                "Backend Recovered".to_string(),
                                                format!("{} ({}) is now HEALTHY", pool_name, server.url),
                                                "info",
                                            );
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                server.consecutive_ok.store(0, Ordering::Relaxed);
                                let fail_count = server.consecutive_fail.fetch_add(1, Ordering::Relaxed) + 1;
                                if let Ok(mut err) = server.last_error.write() {
                                    *err = Some(e.clone());
                                }
                                debug!(backend = %pool_name, server = %server.url, error = %e, "Healthcheck failed");
                                if server.healthy.load(Ordering::Relaxed)
                                    && fail_count >= hc.unhealthy_threshold.max(1)
                                {
                                    server.healthy.store(false, Ordering::Relaxed);
                                    warn!(backend = %pool_name, server = %server.url, error = %e, "Backend server marked UNHEALTHY");
                                    if let Ok(c) = cfg_ref.read() {
                                        if c.global.alerts.on_backend_down {
                                            send_webhook_alert(
                                                c.global.alerts.clone(),
                                                "Backend DOWN".to_string(),
                                                format!("{} ({}) marked UNHEALTHY: {}", pool_name, server.url, e),
                                                "critical",
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
    });
}

async fn check_server(server: &UpstreamServer, hc: &HealthcheckConfig) -> Result<(), String> {
    let timeout = Duration::from_secs(hc.timeout_secs.max(1));
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(&server.host_port)
            .await
            .map_err(|e| format!("TCP connect failed: {}", e))?;

        if hc.r#type.eq_ignore_ascii_case("tcp") {
            return Ok(());
        }

        let path = if hc.path.starts_with('/') {
            hc.path.clone()
        } else {
            format!("/{}", hc.path)
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: RuskProxy-Healthcheck/1.0\r\nConnection: close\r\n\r\n",
            path, server.host_port
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("Write failed: {}", e))?;

        let mut buf = [0u8; 512];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("Read failed: {}", e))?;
        if n == 0 {
            return Err("Empty response".to_string());
        }
        let resp = String::from_utf8_lossy(&buf[..n]);
        let status_line = resp.lines().next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("Invalid HTTP status line: {}", status_line))?;

        let expected = if hc.expected_status.is_empty() {
            vec![200, 204]
        } else {
            hc.expected_status.clone()
        };
        if expected.contains(&status_code) {
            Ok(())
        } else {
            Err(format!("Unexpected status code: {}", status_code))
        }
    })
    .await
    .map_err(|_| "Healthcheck timed out".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HealthcheckConfig, ServerConfig};

    fn make_backend(algo: &str, maint_first: bool, threshold: u32) -> BackendConfig {
        BackendConfig {
            name: "test_be".to_string(),
            algorithm: algo.to_string(),
            servers: vec![
                ServerConfig {
                    url: "http://127.0.0.1:9001".to_string(),
                    weight: 1,
                    maintenance: maint_first,
                },
                ServerConfig {
                    url: "http://127.0.0.1:9002".to_string(),
                    weight: 2,
                    maintenance: false,
                },
            ],
            healthcheck: HealthcheckConfig::default(),
            sticky_cookie: None,
            max_retries: 0,
            passive_fail_threshold: threshold,
            circuit_open_secs: 30,
            send_proxy_protocol: String::new(),
        }
    }

    #[test]
    fn maintenance_mode_and_ip_hash_selection() {
        let pool = BackendPool::from_config(&make_backend("round_robin", true, 3));
        for _ in 0..5 {
            let s = pool.select().unwrap();
            assert_eq!(s.url, "http://127.0.0.1:9002");
        }

        let pool_hash = BackendPool::from_config(&make_backend("ip_hash", false, 3));
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let first = pool_hash.select_for(Some(ip), None).unwrap().url.clone();
        for _ in 0..5 {
            assert_eq!(pool_hash.select_for(Some(ip), None).unwrap().url, first);
        }
    }

    #[test]
    fn passive_threshold_zero_never_opens_circuit() {
        let pool = BackendPool::from_config(&make_backend("round_robin", false, 0));
        let s = pool.select().unwrap();
        pool.record_passive_failure(&s, "502");
        pool.record_passive_failure(&s, "502");
        assert_eq!(s.circuit_open_until.load(Ordering::Relaxed), 0);
    }
}
