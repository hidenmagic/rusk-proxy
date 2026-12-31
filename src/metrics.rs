use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};
use sysinfo::System;

const MAX_EVENTS: usize = 300;
const MAX_LOGS: usize = 300;
const HISTORY_POINTS: usize = 3600; // Up to 1 hour at 1-second resolution
const LATENCY_SAMPLES: usize = 1000;
const IP_RATE_WINDOW_SECS: u64 = 60;

struct IpCounter {
    total_requests: u64,
    blocked_requests: u64,
    country: Option<String>,
    last_seen: DateTime<Utc>,
    recent_timestamps: VecDeque<Instant>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpTrafficStat {
    pub ip: String,
    pub total_requests: u64,
    pub req_per_min: u64,
    pub req_per_sec: f64,
    pub blocked_requests: u64,
    pub country: Option<String>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityEvent {
    pub timestamp: DateTime<Utc>,
    pub client_ip: String,
    pub category: String, // "waf" | "rate_limit" | "ip_ban" | "redirect"
    pub action: String,   // "blocked" | "detected" | "banned"
    pub rule: String,
    pub method: String,
    pub path: String,
    pub host: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessLogEntry {
    pub timestamp: DateTime<Utc>,
    pub client_ip: String,
    pub protocol: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub latency_ms: f64,
    pub backend: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsPoint {
    pub timestamp: DateTime<Utc>,
    pub rps: u64,
    pub blocked_per_sec: u64,
    pub avg_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub uptime_secs: u64,
    pub total_requests: u64,
    pub active_connections: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub waf_blocked: u64,
    pub waf_detected: u64,
    pub rate_limited: u64,
    pub banned_blocked: u64,
    pub redirects_https: u64,
    pub proto_h1: u64,
    pub proto_h2: u64,
    pub proto_h3: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub avg_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub p99_latency_ms: f64,
    pub error_rate_pct: f64,
    pub cpu_usage_pct: f64,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub current_rps: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BreakdownRow {
    pub name: String,
    pub requests: u64,
    pub s2xx: u64,
    pub s3xx: u64,
    pub s4xx: u64,
    pub s5xx: u64,
    pub error_rate_pct: f64,
    pub avg_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub last_seen: DateTime<Utc>,
}

struct ScopedStat {
    requests: u64,
    s2xx: u64,
    s3xx: u64,
    s4xx: u64,
    s5xx: u64,
    latency_sum_us: u64,
    samples: VecDeque<u64>,
    last_seen: DateTime<Utc>,
}

impl ScopedStat {
    fn new(now: DateTime<Utc>) -> Self {
        Self {
            requests: 0,
            s2xx: 0,
            s3xx: 0,
            s4xx: 0,
            s5xx: 0,
            latency_sum_us: 0,
            samples: VecDeque::with_capacity(128),
            last_seen: now,
        }
    }

    fn record(&mut self, status: u16, latency_us: u64, now: DateTime<Utc>) {
        self.requests += 1;
        match status {
            200..=299 => self.s2xx += 1,
            300..=399 => self.s3xx += 1,
            400..=499 => self.s4xx += 1,
            500..=599 => self.s5xx += 1,
            _ => {}
        }
        self.latency_sum_us += latency_us;
        if self.samples.len() >= 128 {
            self.samples.pop_front();
        }
        self.samples.push_back(latency_us);
        self.last_seen = now;
    }

    fn to_row(&self, name: String) -> BreakdownRow {
        let errs = self.s4xx + self.s5xx;
        let error_rate_pct = if self.requests > 0 {
            (((errs as f64) * 100.0 / (self.requests as f64)) * 100.0).round() / 100.0
        } else {
            0.0
        };
        let avg_latency_ms = if self.requests > 0 {
            ((self.latency_sum_us as f64 / self.requests as f64 / 1000.0) * 100.0).round() / 100.0
        } else {
            0.0
        };
        let p95_latency_ms = if self.samples.is_empty() {
            0.0
        } else {
            let mut sorted: Vec<u64> = self.samples.iter().copied().collect();
            sorted.sort_unstable();
            let idx = ((sorted.len() as f64 * 0.95).ceil() as usize)
                .saturating_sub(1)
                .min(sorted.len() - 1);
            ((sorted[idx] as f64 / 1000.0) * 100.0).round() / 100.0
        };
        BreakdownRow {
            name,
            requests: self.requests,
            s2xx: self.s2xx,
            s3xx: self.s3xx,
            s4xx: self.s4xx,
            s5xx: self.s5xx,
            error_rate_pct,
            avg_latency_ms,
            p95_latency_ms,
            last_seen: self.last_seen,
        }
    }
}


pub struct Metrics {
    started_at: Instant,
    pub total_requests: AtomicU64,
    pub active_connections: AtomicU64,
    pub status_2xx: AtomicU64,
    pub status_3xx: AtomicU64,
    pub status_4xx: AtomicU64,
    pub status_5xx: AtomicU64,
    pub waf_blocked: AtomicU64,
    pub waf_detected: AtomicU64,
    pub rate_limited: AtomicU64,
    pub banned_blocked: AtomicU64,
    pub redirects_https: AtomicU64,
    pub proto_h1: AtomicU64,
    pub proto_h2: AtomicU64,
    pub proto_h3: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    latency_sum_us: AtomicU64,
    latency_count: AtomicU64,

    // Per-second delta tracking
    last_requests: AtomicU64,
    last_blocked: AtomicU64,
    last_latency_sum_us: AtomicU64,
    last_latency_count: AtomicU64,

    events: RwLock<VecDeque<SecurityEvent>>,
    logs: RwLock<VecDeque<AccessLogEntry>>,
    history: RwLock<VecDeque<MetricsPoint>>,
    latency_samples: RwLock<VecDeque<u64>>,
    sys: RwLock<System>,
    cpu_pct: AtomicU64, // stored as pct * 100
    mem_used_mb: AtomicU64,
    mem_total_mb: AtomicU64,
    ip_stats: DashMap<String, IpCounter>,
    backend_stats: DashMap<String, ScopedStat>,
    domain_stats: DashMap<String, ScopedStat>,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            total_requests: AtomicU64::new(0),
            active_connections: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            waf_blocked: AtomicU64::new(0),
            waf_detected: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
            banned_blocked: AtomicU64::new(0),
            redirects_https: AtomicU64::new(0),
            proto_h1: AtomicU64::new(0),
            proto_h2: AtomicU64::new(0),
            proto_h3: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            last_requests: AtomicU64::new(0),
            last_blocked: AtomicU64::new(0),
            last_latency_sum_us: AtomicU64::new(0),
            last_latency_count: AtomicU64::new(0),
            events: RwLock::new(VecDeque::with_capacity(MAX_EVENTS)),
            logs: RwLock::new(VecDeque::with_capacity(MAX_LOGS)),
            history: RwLock::new(VecDeque::with_capacity(HISTORY_POINTS)),
            latency_samples: RwLock::new(VecDeque::with_capacity(LATENCY_SAMPLES)),
            sys: RwLock::new(System::new()),
            cpu_pct: AtomicU64::new(0),
            mem_used_mb: AtomicU64::new(0),
            mem_total_mb: AtomicU64::new(0),
            ip_stats: DashMap::new(),
            backend_stats: DashMap::new(),
            domain_stats: DashMap::new(),
        }
    }

    pub fn record_ip_request(&self, ip: &str, country: Option<String>, blocked: bool) {
        let now_inst = Instant::now();
        let cutoff = Duration::from_secs(IP_RATE_WINDOW_SECS);
        let mut entry = self.ip_stats.entry(ip.to_string()).or_insert(IpCounter {
            total_requests: 0,
            blocked_requests: 0,
            country: None,
            last_seen: Utc::now(),
            recent_timestamps: VecDeque::new(),
        });
        entry.total_requests += 1;
        if blocked {
            entry.blocked_requests += 1;
        }
        if country.is_some() {
            entry.country = country;
        }
        entry.last_seen = Utc::now();
        while let Some(front) = entry.recent_timestamps.front() {
            if now_inst.duration_since(*front) > cutoff {
                entry.recent_timestamps.pop_front();
            } else {
                break;
            }
        }
        if entry.recent_timestamps.len() < 10_000 {
            entry.recent_timestamps.push_back(now_inst);
        }
    }

    pub fn top_ips(&self, limit: usize) -> Vec<IpTrafficStat> {
        let now_inst = Instant::now();
        let cutoff = Duration::from_secs(IP_RATE_WINDOW_SECS);
        let mut list: Vec<IpTrafficStat> = self
            .ip_stats
            .iter()
            .map(|item| {
                let c = item.value();
                let req_per_min = c
                    .recent_timestamps
                    .iter()
                    .filter(|t| now_inst.duration_since(**t) <= cutoff)
                    .count() as u64;
                let req_per_sec = ((req_per_min as f64 / IP_RATE_WINDOW_SECS as f64) * 100.0).round() / 100.0;
                IpTrafficStat {
                    ip: item.key().clone(),
                    total_requests: c.total_requests,
                    req_per_min,
                    req_per_sec,
                    blocked_requests: c.blocked_requests,
                    country: c.country.clone(),
                    last_seen: c.last_seen,
                }
            })
            .collect();
        list.sort_by(|a, b| {
            b.req_per_min
                .cmp(&a.req_per_min)
                .then_with(|| b.total_requests.cmp(&a.total_requests))
        });
        list.truncate(limit);
        list
    }

    pub fn record_protocol(&self, proto: &str) {
        match proto {
            "HTTP/3" => {
                self.proto_h3.fetch_add(1, Ordering::Relaxed);
            }
            "HTTP/2" | "HTTP/2.0" => {
                self.proto_h2.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.proto_h1.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_status(&self, status: u16) {
        match status {
            200..=299 => self.status_2xx.fetch_add(1, Ordering::Relaxed),
            300..=399 => self.status_3xx.fetch_add(1, Ordering::Relaxed),
            400..=499 => self.status_4xx.fetch_add(1, Ordering::Relaxed),
            500..=599 => self.status_5xx.fetch_add(1, Ordering::Relaxed),
            _ => 0,
        };
    }

    pub fn record_latency_us(&self, us: u64) {
        self.latency_sum_us.fetch_add(us, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.latency_samples.write() {
            if guard.len() >= LATENCY_SAMPLES {
                guard.pop_front();
            }
            guard.push_back(us);
        }
    }

    fn percentiles_ms(&self) -> (f64, f64) {
        let Ok(guard) = self.latency_samples.read() else {
            return (0.0, 0.0);
        };
        if guard.is_empty() {
            return (0.0, 0.0);
        }
        let mut sorted: Vec<u64> = guard.iter().copied().collect();
        sorted.sort_unstable();
        let n = sorted.len();
        let p95 = sorted[((n as f64 * 0.95).ceil() as usize).saturating_sub(1).min(n - 1)];
        let p99 = sorted[((n as f64 * 0.99).ceil() as usize).saturating_sub(1).min(n - 1)];
        let to_ms = |us: u64| ((us as f64 / 1000.0) * 100.0).round() / 100.0;
        (to_ms(p95), to_ms(p99))
    }

    pub fn push_event(&self, event: SecurityEvent) {
        if let Ok(mut guard) = self.events.write() {
            if guard.len() >= MAX_EVENTS {
                guard.pop_back();
            }
            guard.push_front(event);
        }
    }

    pub fn push_log(&self, entry: AccessLogEntry) {
        if let Ok(mut guard) = self.logs.write() {
            if guard.len() >= MAX_LOGS {
                guard.pop_back();
            }
            guard.push_front(entry);
        }
    }

    pub fn clear_events(&self) -> usize {
        if let Ok(mut guard) = self.events.write() {
            let n = guard.len();
            guard.clear();
            return n;
        }
        0
    }

    pub fn clear_logs(&self) -> usize {
        if let Ok(mut guard) = self.logs.write() {
            let n = guard.len();
            guard.clear();
            return n;
        }
        0
    }

    /// Evicts stale IP counters (> 15m idle) and enforces upper bounds on in-memory DashMaps.
    pub fn cleanup_stale(&self) {
        const IP_TTL_SECS: i64 = 900;
        const MAX_IP_ENTRIES: usize = 10_000;
        const MAX_SCOPED_ENTRIES: usize = 1_000;

        let cutoff = Utc::now() - chrono::Duration::seconds(IP_TTL_SECS);
        self.ip_stats.retain(|_, v| v.last_seen >= cutoff);
        if self.ip_stats.len() > MAX_IP_ENTRIES {
            let mut entries: Vec<(String, DateTime<Utc>)> = self
                .ip_stats
                .iter()
                .map(|kv| (kv.key().clone(), kv.value().last_seen))
                .collect();
            entries.sort_by_key(|(_, ts)| *ts);
            let remove_count = entries.len() - MAX_IP_ENTRIES;
            for (k, _) in entries.into_iter().take(remove_count) {
                self.ip_stats.remove(&k);
            }
        }

        if self.backend_stats.len() > MAX_SCOPED_ENTRIES {
            let mut entries: Vec<(String, DateTime<Utc>)> = self
                .backend_stats
                .iter()
                .map(|kv| (kv.key().clone(), kv.value().last_seen))
                .collect();
            entries.sort_by_key(|(_, ts)| *ts);
            let remove_count = entries.len() - MAX_SCOPED_ENTRIES;
            for (k, _) in entries.into_iter().take(remove_count) {
                self.backend_stats.remove(&k);
            }
        }

        if self.domain_stats.len() > MAX_SCOPED_ENTRIES {
            let mut entries: Vec<(String, DateTime<Utc>)> = self
                .domain_stats
                .iter()
                .map(|kv| (kv.key().clone(), kv.value().last_seen))
                .collect();
            entries.sort_by_key(|(_, ts)| *ts);
            let remove_count = entries.len() - MAX_SCOPED_ENTRIES;
            for (k, _) in entries.into_iter().take(remove_count) {
                self.domain_stats.remove(&k);
            }
        }
    }

    pub fn record_breakdown(&self, backend: &str, domain: &str, status: u16, latency_us: u64) {
        let now = Utc::now();
        let bkey = if backend.is_empty() { "-" } else { backend };
        self.backend_stats
            .entry(bkey.to_string())
            .or_insert_with(|| ScopedStat::new(now))
            .record(status, latency_us, now);
        let dkey = normalize_host_key(domain);
        self.domain_stats
            .entry(dkey)
            .or_insert_with(|| ScopedStat::new(now))
            .record(status, latency_us, now);
    }

    pub fn breakdown_summary(&self) -> (Vec<BreakdownRow>, Vec<BreakdownRow>) {
        let mut backends: Vec<BreakdownRow> = self
            .backend_stats
            .iter()
            .map(|kv| kv.value().to_row(kv.key().clone()))
            .collect();
        backends.sort_by(|a, b| b.requests.cmp(&a.requests));
        backends.truncate(50);

        let mut domains: Vec<BreakdownRow> = self
            .domain_stats
            .iter()
            .map(|kv| kv.value().to_row(kv.key().clone()))
            .collect();
        domains.sort_by(|a, b| b.requests.cmp(&a.requests));
        domains.truncate(50);

        (backends, domains)
    }

    pub fn sample_tick(&self) {
        let total = self.total_requests.load(Ordering::Relaxed);
        let prev_total = self.last_requests.swap(total, Ordering::Relaxed);
        let rps = total.saturating_sub(prev_total);

        let blocked_now = self.waf_blocked.load(Ordering::Relaxed)
            + self.rate_limited.load(Ordering::Relaxed)
            + self.banned_blocked.load(Ordering::Relaxed);
        let prev_blocked = self.last_blocked.swap(blocked_now, Ordering::Relaxed);
        let blocked_per_sec = blocked_now.saturating_sub(prev_blocked);

        let lat_sum = self.latency_sum_us.load(Ordering::Relaxed);
        let lat_cnt = self.latency_count.load(Ordering::Relaxed);
        let prev_lat_sum = self.last_latency_sum_us.swap(lat_sum, Ordering::Relaxed);
        let prev_lat_cnt = self.last_latency_count.swap(lat_cnt, Ordering::Relaxed);
        let d_sum = lat_sum.saturating_sub(prev_lat_sum);
        let d_cnt = lat_cnt.saturating_sub(prev_lat_cnt);
        let avg_latency_ms = if d_cnt > 0 {
            (d_sum as f64 / d_cnt as f64) / 1000.0
        } else {
            0.0
        };

        let point = MetricsPoint {
            timestamp: Utc::now(),
            rps,
            blocked_per_sec,
            avg_latency_ms: (avg_latency_ms * 100.0).round() / 100.0,
        };

        if let Ok(mut guard) = self.history.write() {
            if guard.len() >= HISTORY_POINTS {
                guard.pop_front();
            }
            guard.push_back(point);
        }

        // Refresh host CPU & RAM once per tick
        if let Ok(mut sys) = self.sys.write() {
            sys.refresh_cpu_usage();
            sys.refresh_memory();
            let cpu = (sys.global_cpu_usage() as f64 * 100.0).round() as u64;
            self.cpu_pct.store(cpu, Ordering::Relaxed);
            self.mem_used_mb.store(sys.used_memory() / (1024 * 1024), Ordering::Relaxed);
            self.mem_total_mb.store(sys.total_memory() / (1024 * 1024), Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let total = self.total_requests.load(Ordering::Relaxed);
        let s5 = self.status_5xx.load(Ordering::Relaxed);
        let lat_sum = self.latency_sum_us.load(Ordering::Relaxed);
        let lat_cnt = self.latency_count.load(Ordering::Relaxed);
        let avg_latency_ms = if lat_cnt > 0 {
            ((lat_sum as f64 / lat_cnt as f64) / 1000.0 * 100.0).round() / 100.0
        } else {
            0.0
        };
        let (p95_latency_ms, p99_latency_ms) = self.percentiles_ms();
        let error_rate_pct = if total > 0 {
            ((s5 as f64 / total as f64) * 10000.0).round() / 100.0
        } else {
            0.0
        };
        let current_rps = self
            .history
            .read()
            .ok()
            .and_then(|h| h.back().map(|p| p.rps))
            .unwrap_or(0);

        MetricsSnapshot {
            uptime_secs: self.started_at.elapsed().as_secs(),
            total_requests: total,
            active_connections: self.active_connections.load(Ordering::Relaxed),
            status_2xx: self.status_2xx.load(Ordering::Relaxed),
            status_3xx: self.status_3xx.load(Ordering::Relaxed),
            status_4xx: self.status_4xx.load(Ordering::Relaxed),
            status_5xx: s5,
            waf_blocked: self.waf_blocked.load(Ordering::Relaxed),
            waf_detected: self.waf_detected.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            banned_blocked: self.banned_blocked.load(Ordering::Relaxed),
            redirects_https: self.redirects_https.load(Ordering::Relaxed),
            proto_h1: self.proto_h1.load(Ordering::Relaxed),
            proto_h2: self.proto_h2.load(Ordering::Relaxed),
            proto_h3: self.proto_h3.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            avg_latency_ms,
            p95_latency_ms,
            p99_latency_ms,
            error_rate_pct,
            cpu_usage_pct: self.cpu_pct.load(Ordering::Relaxed) as f64 / 100.0,
            mem_used_mb: self.mem_used_mb.load(Ordering::Relaxed),
            mem_total_mb: self.mem_total_mb.load(Ordering::Relaxed),
            current_rps,
        }
    }

    pub fn recent_events(&self, limit: usize) -> Vec<SecurityEvent> {
        self.events
            .read()
            .map(|g| g.iter().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<AccessLogEntry> {
        self.logs
            .read()
            .map(|g| g.iter().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    pub fn history(&self, range_secs: usize) -> Vec<MetricsPoint> {
        let clamped = range_secs.clamp(10, HISTORY_POINTS);
        let all: Vec<MetricsPoint> = self
            .history
            .read()
            .map(|g| {
                let len = g.len();
                let start = len.saturating_sub(clamped);
                g.iter().skip(start).cloned().collect()
            })
            .unwrap_or_default();

        // Downsample to <= 60 points for smooth SVG rendering on wide ranges
        let target_points = 60;
        if all.len() <= target_points {
            return all;
        }
        let chunk_size = (all.len() + target_points - 1) / target_points;
        all.chunks(chunk_size)
            .map(|chunk| {
                let count = chunk.len() as f64;
                let rps_avg = (chunk.iter().map(|p| p.rps as f64).sum::<f64>() / count).round() as u64;
                let blk_avg = (chunk.iter().map(|p| p.blocked_per_sec as f64).sum::<f64>() / count).round() as u64;
                let lat_avg = ((chunk.iter().map(|p| p.avg_latency_ms).sum::<f64>() / count) * 100.0).round() / 100.0;
                MetricsPoint {
                    timestamp: chunk[chunk.len() - 1].timestamp,
                    rps: rps_avg,
                    blocked_per_sec: blk_avg,
                    avg_latency_ms: lat_avg,
                }
            })
            .collect()
    }

    pub fn render_prometheus(&self, backends_healthy: usize, backends_total: usize, active_bans: usize) -> String {
        let s = self.snapshot();
        format!(
            "# HELP rusk_uptime_seconds Proxy uptime in seconds\n\
# TYPE rusk_uptime_seconds gauge\n\
rusk_uptime_seconds {}\n\
# HELP rusk_requests_total Total HTTP/H2/H3 requests\n\
# TYPE rusk_requests_total counter\n\
rusk_requests_total {}\n\
# HELP rusk_active_connections Currently active client connections\n\
# TYPE rusk_active_connections gauge\n\
rusk_active_connections {}\n\
# HELP rusk_status_total HTTP responses by status class\n\
# TYPE rusk_status_total counter\n\
rusk_status_total{{class=\"2xx\"}} {}\n\
rusk_status_total{{class=\"3xx\"}} {}\n\
rusk_status_total{{class=\"4xx\"}} {}\n\
rusk_status_total{{class=\"5xx\"}} {}\n\
# HELP rusk_protocol_requests_total Requests by HTTP protocol version\n\
# TYPE rusk_protocol_requests_total counter\n\
rusk_protocol_requests_total{{protocol=\"http1\"}} {}\n\
rusk_protocol_requests_total{{protocol=\"http2\"}} {}\n\
rusk_protocol_requests_total{{protocol=\"http3\"}} {}\n\
# HELP rusk_security_blocks_total Requests blocked by security engine\n\
# TYPE rusk_security_blocks_total counter\n\
rusk_security_blocks_total{{type=\"waf\"}} {}\n\
rusk_security_blocks_total{{type=\"rate_limit\"}} {}\n\
rusk_security_blocks_total{{type=\"ip_ban\"}} {}\n\
rusk_waf_detected_total {}\n\
rusk_https_redirects_total {}\n\
rusk_bytes_in_total {}\n\
rusk_bytes_out_total {}\n\
rusk_avg_latency_ms {}\n\
rusk_p95_latency_ms {}\n\
rusk_p99_latency_ms {}\n\
rusk_error_rate_percent {}\n\
rusk_node_cpu_percent {}\n\
rusk_node_memory_used_mb {}\n\
rusk_node_memory_total_mb {}\n\
rusk_current_rps {}\n\
rusk_backends_healthy {}\n\
rusk_backends_total {}\n\
rusk_active_bans {}\n",
            s.uptime_secs,
            s.total_requests,
            s.active_connections,
            s.status_2xx,
            s.status_3xx,
            s.status_4xx,
            s.status_5xx,
            s.proto_h1,
            s.proto_h2,
            s.proto_h3,
            s.waf_blocked,
            s.rate_limited,
            s.banned_blocked,
            s.waf_detected,
            s.redirects_https,
            s.bytes_in,
            s.bytes_out,
            s.avg_latency_ms,
            s.p95_latency_ms,
            s.p99_latency_ms,
            s.error_rate_pct,
            s.cpu_usage_pct,
            s.mem_used_mb,
            s.mem_total_mb,
            s.current_rps,
            backends_healthy,
            backends_total,
            active_bans,
        )
    }
}

fn normalize_host_key(domain: &str) -> String {
    let trimmed = domain.trim().to_lowercase();
    if trimmed.is_empty() {
        return "-".to_string();
    }
    // Preserve bracketed IPv6 literal (e.g. "[::1]:8080" -> "[::1]")
    if let Some(end) = trimmed.find(']') {
        return trimmed[..=end].to_string();
    }
    trimmed.split(':').next().unwrap_or(&trimmed).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_host_key_handles_ipv4_ipv6_and_empty() {
        assert_eq!(normalize_host_key("API.Example.COM:443"), "api.example.com");
        assert_eq!(normalize_host_key("example.com"), "example.com");
        assert_eq!(normalize_host_key("[::1]:8080"), "[::1]");
        assert_eq!(normalize_host_key("[2001:DB8::1]:443"), "[2001:db8::1]");
        assert_eq!(normalize_host_key("   "), "-");
    }

    #[test]
    fn breakdown_stats_and_clear_apis() {
        let m = Metrics::new();
        m.record_breakdown("be_a", "app.two.vn:443", 200, 10_000);
        m.record_breakdown("be_a", "app.two.vn", 502, 50_000);
        m.record_breakdown("be_a", "[::1]:8080", 200, 20_000);
        let (backends, domains) = m.breakdown_summary();
        assert_eq!(backends.len(), 1);
        assert_eq!(backends[0].name, "be_a");
        assert_eq!(backends[0].requests, 3);
        assert_eq!(backends[0].s2xx, 2);
        assert_eq!(backends[0].s5xx, 1);
        assert_eq!(backends[0].error_rate_pct, 33.33);
        assert!(domains.iter().any(|d| d.name == "app.two.vn" && d.requests == 2));
        assert!(domains.iter().any(|d| d.name == "[::1]" && d.requests == 1));

        m.push_event(SecurityEvent {
            timestamp: Utc::now(),
            client_ip: "203.0.113.1".to_string(),
            category: "waf".to_string(),
            action: "blocked".to_string(),
            rule: "sqli".to_string(),
            method: "GET".to_string(),
            path: "/".to_string(),
            host: "app.two.vn".to_string(),
        });
        assert_eq!(m.clear_events(), 1);
        assert_eq!(m.clear_events(), 0);
        assert_eq!(m.recent_events(10).len(), 0);

        // Stale IP cleanup keeps fresh entries and evicts old entries
        m.record_ip_request("198.51.100.1", None, false);
        m.record_ip_request("198.51.100.2", None, false);
        if let Some(mut old) = m.ip_stats.get_mut("198.51.100.1") {
            old.last_seen = Utc::now() - chrono::Duration::seconds(1800);
        }
        m.cleanup_stale();
        assert!(m.ip_stats.get("198.51.100.1").is_none());
        assert!(m.ip_stats.get("198.51.100.2").is_some());
    }
}
