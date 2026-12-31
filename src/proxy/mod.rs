mod acl;

use crate::alerts::send_webhook_alert;
use crate::balancer::ConnGuard;
use crate::config::{HeaderRule, ListenerConfig, RewriteRule, RouteConfig};
use crate::metrics::{AccessLogEntry, SecurityEvent};
use crate::security::SecurityVerdict;
use crate::state::AppState;
use anyhow::{Context, Result};
use bytes::{Buf, Bytes};
use chrono::Utc;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use regex::Regex;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

pub type ProxyBody = Full<Bytes>;
pub type RespBody = http_body_util::combinators::BoxBody<Bytes, hyper::Error>;
type HttpClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, ProxyBody>;

const STREAM_BUFFER_LIMIT_BYTES: u64 = 2 * 1024 * 1024; // Stream responses > 2 MiB or unknown length directly

fn full_body(bytes: Bytes) -> RespBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

/// Bind a TCP listener with SO_REUSEADDR (+ SO_REUSEPORT on Unix) for seamless binary handovers.
fn bind_tcp_reuseport(addr: SocketAddr) -> Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(4096)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

/// Encode HAProxy PROXY Protocol v1 text header (TCP4 / TCP6).
pub fn encode_proxy_v1(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let proto = match (src.ip(), dst.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => "TCP4",
        (IpAddr::V6(_), IpAddr::V6(_)) => "TCP6",
        _ => "UNKNOWN",
    };
    if proto == "UNKNOWN" {
        return b"PROXY UNKNOWN\r\n".to_vec();
    }
    format!(
        "PROXY {} {} {} {} {}\r\n",
        proto,
        src.ip(),
        dst.ip(),
        src.port(),
        dst.port()
    )
    .into_bytes()
}

/// Encode HAProxy PROXY Protocol v2 binary header (IPv4 / IPv6).
pub fn encode_proxy_v2(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    const SIG: [u8; 12] = [
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
    ];
    let mut buf = Vec::with_capacity(52);
    buf.extend_from_slice(&SIG);
    buf.push(0x21); // version 2, PROXY command
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            buf.push(0x11); // AF_INET | STREAM
            buf.extend_from_slice(&12u16.to_be_bytes());
            buf.extend_from_slice(&s.ip().octets());
            buf.extend_from_slice(&d.ip().octets());
            buf.extend_from_slice(&s.port().to_be_bytes());
            buf.extend_from_slice(&d.port().to_be_bytes());
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            buf.push(0x21); // AF_INET6 | STREAM
            buf.extend_from_slice(&36u16.to_be_bytes());
            buf.extend_from_slice(&s.ip().octets());
            buf.extend_from_slice(&d.ip().octets());
            buf.extend_from_slice(&s.port().to_be_bytes());
            buf.extend_from_slice(&d.port().to_be_bytes());
        }
        _ => {
            buf.push(0x00); // UNSPEC
            buf.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    buf
}

fn build_upstream_client() -> HttpClient {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(Duration::from_secs(10)));

    let https = HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(
            #[allow(deprecated)]
            rustls::crypto::ring::default_provider(),
        )
        .expect("valid TLS provider")
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http);

    Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(60))
        .build(https)
}

type ListenerSig = (String, String, String, bool, bool);

struct ActiveListener {
    sig: ListenerSig,
    handles: Vec<tokio::task::AbortHandle>,
}

/// Manages live reverse-proxy listener tasks so [[listeners]] can be hot-reloaded without restart.
pub struct ListenerManager {
    client: Arc<HttpClient>,
    active: std::sync::Mutex<std::collections::HashMap<String, ActiveListener>>,
}

impl Default for ListenerManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ListenerManager {
    pub fn new() -> Self {
        Self {
            client: Arc::new(build_upstream_client()),
            active: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn listener_sig(l: &ListenerConfig) -> ListenerSig {
        (
            l.bind.clone(),
            l.protocol.to_lowercase(),
            l.mode.to_lowercase(),
            l.enable_http2,
            l.enable_http3,
        )
    }

    /// Reconciles running listener tasks with `state.current_config().listeners`.
    /// Returns `(started_count, stopped_count)`.
    pub async fn reload_listeners(&self, state: &AppState) -> Result<(usize, usize)> {
        let desired = state.current_config().listeners;
        // Validate all bind addresses up front before aborting anything
        for l in &desired {
            l.bind
                .parse::<SocketAddr>()
                .with_context(|| format!("Invalid bind addr for listener '{}': {}", l.name, l.bind))?;
        }

        let desired_map: std::collections::HashMap<String, ListenerConfig> = desired
            .into_iter()
            .map(|l| (l.name.clone(), l))
            .collect();

        let mut to_stop = Vec::new();
        let mut to_start = Vec::new();

        {
            let mut active = self.active.lock().expect("listener manager poisoned");
            // Remove listeners that no longer exist or whose socket signature changed
            let keys: Vec<String> = active.keys().cloned().collect();
            for key in keys {
                match desired_map.get(&key) {
                    Some(l) if active[&key].sig == Self::listener_sig(l) => {}
                    _ => {
                        if let Some(removed) = active.remove(&key) {
                            to_stop.push((key, removed));
                        }
                    }
                }
            }
            for (name, l) in &desired_map {
                if !active.contains_key(name) {
                    to_start.push(l.clone());
                }
            }
        }

        let stopped = to_stop.len();
        for (name, removed) in to_stop {
            for h in removed.handles {
                h.abort();
            }
            info!(listener = %name, bind = %removed.sig.0, "Stopped listener for hot-reload");
        }

        // Brief pause so aborted sockets release ports cleanly before rebinding
        if stopped > 0 && !to_start.is_empty() {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }

        let started = to_start.len();
        for listener in to_start {
            let sig = Self::listener_sig(&listener);
            let name = listener.name.clone();
            let handles = spawn_single_listener(listener, state.clone(), Arc::clone(&self.client))?;
            let mut active = self.active.lock().expect("listener manager poisoned");
            active.insert(name, ActiveListener { sig, handles });
        }

        Ok((started, stopped))
    }
}

fn spawn_single_listener(
    listener: ListenerConfig,
    state: AppState,
    client: Arc<HttpClient>,
) -> Result<Vec<tokio::task::AbortHandle>> {
    let addr: SocketAddr = listener
        .bind
        .parse()
        .with_context(|| format!("Invalid bind addr: {}", listener.bind))?;
    let mut handles = Vec::new();

    if listener.protocol == "udp" || listener.mode.eq_ignore_ascii_case("udp") {
        let udp_state = state.clone();
        let udp_cfg = listener.clone();
        let udp_name = listener.name.clone();
        handles.push(
            tokio::spawn(async move {
                if let Err(e) = run_udp_listener(addr, udp_cfg, udp_state).await {
                    error!(listener = %udp_name, error = %e, "UDP proxy listener crashed");
                }
            })
            .abort_handle(),
        );
    } else if listener.protocol == "tcp" || listener.mode.eq_ignore_ascii_case("tcp") {
        let tcp_state = state.clone();
        let tcp_cfg = listener.clone();
        let tcp_name = listener.name.clone();
        handles.push(
            tokio::spawn(async move {
                if let Err(e) = run_tcp_listener(addr, tcp_cfg, tcp_state).await {
                    error!(listener = %tcp_name, error = %e, "TCP proxy listener crashed");
                }
            })
            .abort_handle(),
        );
    } else if listener.protocol == "https" {
        let h2_state = state.clone();
        let h2_client = Arc::clone(&client);
        let h2_cfg = listener.clone();
        let h2_name = listener.name.clone();
        handles.push(
            tokio::spawn(async move {
                if let Err(e) = run_https_listener(addr, h2_cfg, h2_state, h2_client).await {
                    error!(listener = %h2_name, error = %e, "HTTPS listener crashed");
                }
            })
            .abort_handle(),
        );

        if listener.enable_http3 {
            let h3_state = state.clone();
            let h3_client = Arc::clone(&client);
            let h3_cfg = listener.clone();
            handles.push(
                tokio::spawn(async move {
                    if let Err(e) = run_http3_listener(addr, h3_cfg, h3_state, h3_client).await {
                        error!(error = %e, "HTTP/3 (QUIC) listener failed");
                    }
                })
                .abort_handle(),
            );
        }
    } else {
        let http_state = state.clone();
        let http_client = Arc::clone(&client);
        let http_cfg = listener.clone();
        handles.push(
            tokio::spawn(async move {
                if let Err(e) = run_http_listener(addr, http_cfg, http_state, http_client).await {
                    error!(error = %e, "HTTP listener crashed");
                }
            })
            .abort_handle(),
        );
    }
    Ok(handles)
}

pub async fn spawn_listeners(state: AppState) -> Result<()> {
    state.listeners.reload_listeners(&state).await?;
    Ok(())
}

async fn run_http_listener(
    addr: SocketAddr,
    cfg: ListenerConfig,
    state: AppState,
    client: Arc<HttpClient>,
) -> Result<()> {
    let listener = bind_tcp_reuseport(addr)?;
    info!(name = %cfg.name, bind = %addr, redirect = cfg.redirect_to_https, reuseport = true, "HTTP listener started");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                warn!(error = %e, "TCP accept error");
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let state = state.clone();
        let client = Arc::clone(&client);
        let cfg = cfg.clone();

        tokio::spawn(async move {
            let metrics_conn = Arc::clone(&state.metrics);
            metrics_conn.active_connections.fetch_add(1, Ordering::Relaxed);
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let state = state.clone();
                let client = Arc::clone(&client);
                let cfg = cfg.clone();
                async move {
                    if is_websocket_upgrade(req.headers()) {
                        return Ok::<_, hyper::Error>(handle_websocket_upgrade(req, peer.ip(), false, &cfg, &state).await);
                    }
                    let proto = match req.version() {
                        Version::HTTP_2 => "HTTP/2",
                        Version::HTTP_3 => "HTTP/3",
                        _ => "HTTP/1.1",
                    };
                    let (parts, body) = req.into_parts();
                    let body_bytes = match collect_limited_body(body, state.current_config().global.max_body_bytes).await {
                        Ok(b) => b,
                        Err(resp) => return Ok::<_, hyper::Error>(resp),
                    };
                    let resp = handle_proxy_request(
                        parts.method,
                        parts.uri,
                        parts.headers,
                        body_bytes,
                        peer.ip(),
                        proto,
                        false,
                        &cfg,
                        &state,
                        &client,
                    )
                    .await;
                    Ok::<_, hyper::Error>(resp)
                }
            });

            if let Err(e) = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(io, svc)
                .await
            {
                debug!(peer = %peer, error = %e, "HTTP connection closed with error");
            }
            metrics_conn.active_connections.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

async fn run_https_listener(
    addr: SocketAddr,
    cfg: ListenerConfig,
    state: AppState,
    client: Arc<HttpClient>,
) -> Result<()> {
    let tls_cfg = state.tls.server_config(cfg.enable_http2)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = bind_tcp_reuseport(addr)?;
    info!(
        name = %cfg.name,
        bind = %addr,
        http2 = cfg.enable_http2,
        http3 = cfg.enable_http3,
        reuseport = true,
        "HTTPS listener started"
    );

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                warn!(error = %e, "TCP accept error");
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let acceptor = acceptor.clone();
        let state = state.clone();
        let client = Arc::clone(&client);
        let cfg = cfg.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    debug!(peer = %peer, error = %e, "TLS handshake failed");
                    return;
                }
            };
            let alpn_h2 = tls_stream
                .get_ref()
                .1
                .alpn_protocol()
                .map(|p| p == b"h2")
                .unwrap_or(false);

            let metrics_conn = Arc::clone(&state.metrics);
            metrics_conn.active_connections.fetch_add(1, Ordering::Relaxed);
            let io = TokioIo::new(tls_stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let state = state.clone();
                let client = Arc::clone(&client);
                let cfg = cfg.clone();
                async move {
                    if is_websocket_upgrade(req.headers()) {
                        return Ok::<_, hyper::Error>(handle_websocket_upgrade(req, peer.ip(), true, &cfg, &state).await);
                    }
                    let proto = if alpn_h2 || req.version() == Version::HTTP_2 {
                        "HTTP/2"
                    } else {
                        "HTTP/1.1"
                    };
                    let (parts, body) = req.into_parts();
                    let body_bytes = match collect_limited_body(body, state.current_config().global.max_body_bytes).await {
                        Ok(b) => b,
                        Err(resp) => return Ok::<_, hyper::Error>(resp),
                    };
                    let resp = handle_proxy_request(
                        parts.method,
                        parts.uri,
                        parts.headers,
                        body_bytes,
                        peer.ip(),
                        proto,
                        true,
                        &cfg,
                        &state,
                        &client,
                    )
                    .await;
                    Ok::<_, hyper::Error>(resp)
                }
            });

            if let Err(e) = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(io, svc)
                .await
            {
                debug!(peer = %peer, error = %e, "HTTPS connection closed with error");
            }
            metrics_conn.active_connections.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

async fn run_http3_listener(
    addr: SocketAddr,
    cfg: ListenerConfig,
    state: AppState,
    client: Arc<HttpClient>,
) -> Result<()> {
    let rustls_cfg = state.tls.quic_server_config()?;
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_cfg)
        .context("Failed to create QUIC TLS config")?;
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let endpoint = quinn::Endpoint::server(server_config, addr)
        .with_context(|| format!("Failed to bind UDP socket for HTTP/3 at {}", addr))?;

    info!(name = %cfg.name, bind = %addr, "HTTP/3 (QUIC/UDP) listener started");

    while let Some(incoming) = endpoint.accept().await {
        let state = state.clone();
        let client = Arc::clone(&client);
        let cfg = cfg.clone();
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    debug!(error = %e, "QUIC handshake failed");
                    return;
                }
            };
            let peer_ip = conn.remote_address().ip();
            let mut h3_conn = match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await {
                Ok(c) => c,
                Err(e) => {
                    debug!(error = %e, "H3 connection setup failed");
                    return;
                }
            };

            loop {
                match h3_conn.accept().await {
                    Ok(Some(resolver)) => {
                        let state = state.clone();
                        let client = Arc::clone(&client);
                        let cfg = cfg.clone();
                        tokio::spawn(async move {
                            let (req, mut stream) = match resolver.resolve_request().await {
                                Ok(pair) => pair,
                                Err(e) => {
                                    debug!(error = %e, "H3 resolve request failed");
                                    return;
                                }
                            };
                            let (parts, _) = req.into_parts();
                            let max_bytes = state.current_config().global.max_body_bytes;
                            let mut body_buf = Vec::new();
                            while let Ok(Some(mut chunk)) = stream.recv_data().await {
                                let remaining = chunk.remaining();
                                if body_buf.len() + remaining > max_bytes {
                                    let _ = send_h3_response(
                                        &mut stream,
                                        text_response(StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large"),
                                    )
                                    .await;
                                    return;
                                }
                                let bytes = chunk.copy_to_bytes(remaining);
                                body_buf.extend_from_slice(&bytes);
                            }

                            let resp = handle_proxy_request(
                                parts.method,
                                parts.uri,
                                parts.headers,
                                Bytes::from(body_buf),
                                peer_ip,
                                "HTTP/3",
                                true,
                                &cfg,
                                &state,
                                &client,
                            )
                            .await;
                            let _ = send_h3_response(&mut stream, resp).await;
                        });
                    }
                    Ok(None) => break,
                    Err(e) => {
                        debug!(error = %e, "H3 accept error");
                        break;
                    }
                }
            }
        });
    }
    Ok(())
}

async fn send_h3_response<S>(stream: &mut h3::server::RequestStream<S, Bytes>, resp: Response<RespBody>) -> Result<()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let (parts, body) = resp.into_parts();
    let head = Response::from_parts(parts, ());
    stream.send_response(head).await?;
    let bytes = body
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    if !bytes.is_empty() {
        stream.send_data(bytes).await?;
    }
    stream.finish().await?;
    Ok(())
}

async fn collect_limited_body(
    body: Incoming,
    max_bytes: usize,
) -> Result<Bytes, Response<RespBody>> {
    let collected = body
        .collect()
        .await
        .map_err(|_| text_response(StatusCode::BAD_REQUEST, "Failed to read request body"))?;
    let bytes = collected.to_bytes();
    if bytes.len() > max_bytes {
        return Err(text_response(StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large"));
    }
    Ok(bytes)
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_proxy_request(
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body_bytes: Bytes,
    peer_ip: IpAddr,
    protocol: &str,
    is_https: bool,
    listener_cfg: &ListenerConfig,
    state: &AppState,
    client: &HttpClient,
) -> Response<RespBody> {
    let start = Instant::now();
    let cfg = state.current_config();
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);
    state.metrics.record_protocol(protocol);
    state.metrics.bytes_in.fetch_add(body_bytes.len() as u64, Ordering::Relaxed);

    let client_ip = resolve_client_ip(peer_ip, &headers, cfg.global.trust_x_forwarded_for);
    let country = state.security.resolve_country(client_ip, &headers);
    let host = extract_host(&headers, &uri);
    let path = uri.path().to_string();
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    // 1. Always serve Let's Encrypt ACME HTTP-01 challenge before redirects/WAF
    if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
        if let Some(key_auth) = state.acme_challenges.get(token) {
            state.metrics.record_status(200);
            state.metrics.record_ip_request(&client_ip.to_string(), country.clone(), false);
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(full_body(Bytes::from(key_auth.value().clone())))
                .unwrap();
        }
    }

    // 2. IP Ban check
    if let Some(reason) = state.security.check_ip_ban(client_ip) {
        state.metrics.banned_blocked.fetch_add(1, Ordering::Relaxed);
        state.metrics.record_status(403);
        state.metrics.record_ip_request(&client_ip.to_string(), country.clone(), true);
        state.metrics.push_event(SecurityEvent {
            timestamp: Utc::now(),
            client_ip: client_ip.to_string(),
            category: "ip_ban".to_string(),
            action: "blocked".to_string(),
            rule: reason,
            method: method.to_string(),
            path: path_and_query.clone(),
            host: host.clone(),
        });
        return text_response(StatusCode::FORBIDDEN, "403 Forbidden - IP Banned");
    }

    // 2b. Country / GeoIP Ban check
    if let Some(reason) = state.security.check_country_ban(client_ip, country.as_deref()) {
        state.metrics.banned_blocked.fetch_add(1, Ordering::Relaxed);
        state.metrics.record_status(403);
        state.metrics.record_ip_request(&client_ip.to_string(), country.clone(), true);
        state.metrics.push_event(SecurityEvent {
            timestamp: Utc::now(),
            client_ip: client_ip.to_string(),
            category: "geo_ban".to_string(),
            action: "blocked".to_string(),
            rule: reason,
            method: method.to_string(),
            path: path_and_query.clone(),
            host: host.clone(),
        });
        return text_response(StatusCode::FORBIDDEN, "403 Forbidden - Country Blocked");
    }

    // 3. HTTP -> HTTPS redirect
    if !is_https && listener_cfg.redirect_to_https {
        let host_no_port = host.split(':').next().unwrap_or(&host);
        let target = if listener_cfg.https_port == 443 {
            format!("https://{}{}", host_no_port, path_and_query)
        } else {
            format!("https://{}:{}{}", host_no_port, listener_cfg.https_port, path_and_query)
        };
        state.metrics.redirects_https.fetch_add(1, Ordering::Relaxed);
        state.metrics.record_status(301);
        return Response::builder()
            .status(StatusCode::MOVED_PERMANENTLY)
            .header(header::LOCATION, target)
            .body(full_body(Bytes::from_static(b"Redirecting to HTTPS")))
            .unwrap();
    }

    // 4. Rate Limit check
    if let SecurityVerdict::Block {
        status,
        category,
        rule,
        message,
    } = state.security.check_rate_limit(client_ip)
    {
        if category == "ip_ban" {
            state.metrics.banned_blocked.fetch_add(1, Ordering::Relaxed);
        } else {
            state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
        }
        state.metrics.record_status(status);
        state.metrics.record_ip_request(&client_ip.to_string(), country.clone(), true);
        state.metrics.push_event(SecurityEvent {
            timestamp: Utc::now(),
            client_ip: client_ip.to_string(),
            category: category.to_string(),
            action: if category == "ip_ban" { "banned" } else { "blocked" }.to_string(),
            rule,
            method: method.to_string(),
            path: path_and_query.clone(),
            host: host.clone(),
        });
        return text_response(
            StatusCode::from_u16(status).unwrap_or(StatusCode::TOO_MANY_REQUESTS),
            &message,
        );
    }

    // 5. WAF inspection (skip allowlisted IPs so Allowlist truly means "never blocked")
    let preview_len = body_bytes.len().min(8192);
    let body_preview = String::from_utf8_lossy(&body_bytes[..preview_len]);
    let waf_verdict = if state.security.is_allowlisted(client_ip) {
        SecurityVerdict::Allow
    } else {
        state
            .security
            .inspect_waf(method.as_str(), &path_and_query, &headers, &body_preview)
    };
    match waf_verdict {
        SecurityVerdict::Block {
            status,
            category,
            rule,
            message,
        } => {
            state.metrics.waf_blocked.fetch_add(1, Ordering::Relaxed);
            state.metrics.record_status(status);
            state.metrics.record_ip_request(&client_ip.to_string(), country.clone(), true);
            let auto_banned = state.security.record_waf_strike(client_ip, &rule);
            if cfg.global.alerts.on_waf_block {
                send_webhook_alert(
                    cfg.global.alerts.clone(),
                    if auto_banned { "WAF Auto-Banned IP" } else { "WAF Blocked Request" }.to_string(),
                    format!("{} triggered {} on {} {}", client_ip, rule, method, path_and_query),
                    if auto_banned { "critical" } else { "warning" },
                );
            }
            state.metrics.push_event(SecurityEvent {
                timestamp: Utc::now(),
                client_ip: client_ip.to_string(),
                category: category.to_string(),
                action: "blocked".to_string(),
                rule,
                method: method.to_string(),
                path: path_and_query.clone(),
                host: host.clone(),
            });
            return text_response(
                StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN),
                &message,
            );
        }
        SecurityVerdict::Detect { rule } => {
            state.metrics.waf_detected.fetch_add(1, Ordering::Relaxed);
            state.metrics.push_event(SecurityEvent {
                timestamp: Utc::now(),
                client_ip: client_ip.to_string(),
                category: "waf".to_string(),
                action: "detected".to_string(),
                rule,
                method: method.to_string(),
                path: path_and_query.clone(),
                host: host.clone(),
            });
        }
        SecurityVerdict::Allow => {}
    }

    state.metrics.record_ip_request(&client_ip.to_string(), country.clone(), false);

    // 6. Routing: HAProxy-style Frontend ACLs -> use_backend -> default_backend -> legacy routes
    let live_frontend = cfg
        .listeners
        .iter()
        .find(|l| l.name == listener_cfg.name)
        .unwrap_or(listener_cfg);

    // 5a. Safe in-memory HTTP cache lookup (when enabled)
    let cache_key = format!("{}|{}|{}", method, host, path_and_query);
    if cfg.global.cache_enabled && crate::cache::HttpCache::is_request_cacheable(method.as_str(), &headers) {
        if let Some(hit) = state.cache.get(&cache_key) {
            let mut resp = Response::builder()
                .status(hit.status)
                .header(HeaderName::from_static("x-cache"), HeaderValue::from_static("HIT"))
                .header(HeaderName::from_static("x-proxy-by"), HeaderValue::from_static("RuskProxy"));
            if let Some(ct) = hit.content_type {
                resp = resp.header(header::CONTENT_TYPE, ct);
            }
            if let Some(ce) = hit.content_encoding {
                resp = resp.header(header::CONTENT_ENCODING, ce);
            }
            state.metrics.record_status(hit.status.as_u16());
            return resp.body(full_body(hit.body)).unwrap();
        }
    }

    // 5b. Per-IP concurrent connection limit
    if !state.security.try_acquire_conn(client_ip) {
        state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
        state.metrics.record_status(429);
        return text_response(StatusCode::TOO_MANY_REQUESTS, "429 Too Many Concurrent Connections");
    }
    struct IpConnGuard<'a> {
        sec: &'a crate::security::SecurityEngine,
        ip: IpAddr,
    }
    impl<'a> Drop for IpConnGuard<'a> {
        fn drop(&mut self) {
            self.sec.release_conn(self.ip);
        }
    }
    let _ip_conn_guard = IpConnGuard {
        sec: &state.security,
        ip: client_ip,
    };

    // 5c. HTTP method restriction per frontend
    if !live_frontend.allowed_methods.is_empty()
        && !live_frontend
            .allowed_methods
            .iter()
            .any(|m| m.trim().eq_ignore_ascii_case(method.as_str()))
    {
        state.metrics.record_status(405);
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "405 Method Not Allowed");
    }

    let (backend_name, strip_prefix, route_prefix) = if let Some(bname) =
        acl::resolve_frontend_backend(live_frontend, &method, &host, &path, &headers, client_ip)
    {
        (bname.to_string(), false, "/".to_string())
    } else if let Some(route) = match_route(&cfg.routes, &host, &path) {
        (route.backend.clone(), route.strip_prefix, route.path_prefix.clone())
    } else {
        state.metrics.record_status(404);
        let accept = headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        return default_proxy_page(&host, &path, accept);
    };

    let pool = match state.balancer.get_pool(&backend_name) {
        Some(p) => p,
        None => {
            state.metrics.record_status(502);
            return text_response(StatusCode::BAD_GATEWAY, "502 Bad Gateway - Backend pool missing");
        }
    };

    // Sticky session cookie lookup
    let sticky_target = pool.sticky_cookie.as_deref().and_then(|cookie_name| {
        let hdr = headers.get(header::COOKIE)?.to_str().ok()?;
        for part in hdr.split(';') {
            let p = part.trim();
            if let Some(val) = p.strip_prefix(&format!("{}=", cookie_name)) {
                return Some(val.to_string());
            }
        }
        None
    });

    // Build base rewritten path & outgoing headers once
    let mut forward_pq = if strip_prefix && route_prefix != "/" {
        let stripped = path_and_query
            .strip_prefix(&route_prefix)
            .unwrap_or(&path_and_query);
        if stripped.is_empty() {
            "/".to_string()
        } else if stripped.starts_with('/') {
            stripped.to_string()
        } else {
            format!("/{}", stripped)
        }
    } else {
        path_and_query.clone()
    };
    forward_pq = apply_rewrites(forward_pq, &live_frontend.rewrites);

    let mut base_out_headers = headers.clone();
    strip_hop_by_hop(&mut base_out_headers);
    // Preserve original Host (required for HAProxy/Nginx vHost routing behind Rusk Proxy).
    // For HTTP/2 requests where Host header is absent, populate it from :authority (`host`).
    if !base_out_headers.contains_key(header::HOST) && !host.is_empty() {
        if let Ok(val) = HeaderValue::from_str(&host) {
            base_out_headers.insert(header::HOST, val);
        }
    }
    base_out_headers.insert(
        HeaderName::from_static("x-real-ip"),
        HeaderValue::from_str(&client_ip.to_string()).unwrap_or_else(|_| HeaderValue::from_static("unknown")),
    );
    let xff = match headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        Some(existing) => format!("{}, {}", existing, client_ip),
        None => client_ip.to_string(),
    };
    if let Ok(val) = HeaderValue::from_str(&xff) {
        base_out_headers.insert(HeaderName::from_static("x-forwarded-for"), val);
    }
    base_out_headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(if is_https { "https" } else { "http" }),
    );
    if !host.is_empty() {
        if let Ok(val) = HeaderValue::from_str(&host) {
            base_out_headers.insert(HeaderName::from_static("x-forwarded-host"), val);
        }
    }
    apply_header_rules(&mut base_out_headers, &live_frontend.request_headers);

    let timeout = Duration::from_secs(cfg.global.request_timeout_secs.max(1));
    let accepts_gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_lowercase().contains("gzip"))
        .unwrap_or(false);

    // Retry loop with passive healthcheck & circuit breaker
    let max_attempts = (pool.max_retries + 1).min(4);
    let mut final_resp: Option<Response<RespBody>> = None;
    let mut used_server_url = String::new();

    for attempt in 0..max_attempts {
        let sticky_hint = if attempt == 0 {
            sticky_target.as_deref()
        } else {
            None
        };
        let Some(server) = pool.select_for(Some(client_ip), sticky_hint) else {
            state.metrics.record_status(503);
            return text_response(StatusCode::SERVICE_UNAVAILABLE, "503 Service Unavailable - No upstream servers");
        };
        let _conn_guard = ConnGuard(Arc::clone(&server));
        used_server_url = server.url.clone();

        let target_url = format!("{}{}", server.url, forward_pq);
        let Ok(target_uri) = target_url.parse::<Uri>() else {
            state.metrics.record_status(502);
            return text_response(StatusCode::BAD_GATEWAY, "502 Bad Gateway - Invalid upstream URL");
        };

        let mut upstream_req = Request::builder().method(method.clone()).uri(target_uri);
        if let Some(hdrs) = upstream_req.headers_mut() {
            *hdrs = base_out_headers.clone();
        }
        let Ok(upstream_req) = upstream_req.body(Full::new(body_bytes.clone())) else {
            state.metrics.record_status(500);
            return text_response(StatusCode::INTERNAL_SERVER_ERROR, "Failed to build upstream request");
        };

        match tokio::time::timeout(timeout, client.request(upstream_req)).await {
            Ok(Ok(upstream_resp)) => {
                let code = upstream_resp.status().as_u16();
                if matches!(code, 502 | 503) && attempt + 1 < max_attempts {
                    pool.record_passive_failure(&server, &format!("HTTP {}", code));
                    continue;
                }
                if code >= 502 {
                    pool.record_passive_failure(&server, &format!("HTTP {}", code));
                } else {
                    pool.record_passive_success(&server);
                }

                let (mut resp_parts, resp_body) = upstream_resp.into_parts();
                strip_hop_by_hop(&mut resp_parts.headers);

                // Stream large / unknown-length / SSE / gRPC responses directly through BoxBody (zero full-body buffering)
                let content_len = resp_parts
                    .headers
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok());
                let ctype_low = resp_parts
                    .headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_lowercase();
                let is_streaming_type = ctype_low.contains("text/event-stream")
                    || ctype_low.contains("application/grpc");
                let can_buffer_for_opt = !is_streaming_type
                    && matches!(content_len, Some(n) if n <= STREAM_BUFFER_LIMIT_BYTES);

                if let Some(ref cookie_name) = pool.sticky_cookie {
                    if let Ok(val) = HeaderValue::from_str(&format!(
                        "{}={}; Path=/; HttpOnly; SameSite=Lax",
                        cookie_name, server.url
                    )) {
                        resp_parts.headers.append(header::SET_COOKIE, val);
                    }
                }

                if can_buffer_for_opt {
                    let mut bytes = resp_body
                        .collect()
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();

                    if cfg.global.enable_gzip && accepts_gzip && bytes.len() >= 512
                        && !resp_parts.headers.contains_key(header::CONTENT_ENCODING)
                        && is_compressible(&resp_parts.headers)
                    {
                        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
                        if encoder.write_all(&bytes).is_ok() {
                            if let Ok(gz) = encoder.finish() {
                                if gz.len() < bytes.len() {
                                    bytes = Bytes::from(gz);
                                    resp_parts.headers.insert(
                                        header::CONTENT_ENCODING,
                                        HeaderValue::from_static("gzip"),
                                    );
                                    resp_parts.headers.insert(
                                        header::CONTENT_LENGTH,
                                        HeaderValue::from_str(&bytes.len().to_string()).unwrap(),
                                    );
                                    resp_parts.headers.insert(
                                        header::VARY,
                                        HeaderValue::from_static("Accept-Encoding"),
                                    );
                                }
                            }
                        }
                    }

                    if cfg.global.cache_enabled
                        && crate::cache::HttpCache::is_request_cacheable(method.as_str(), &headers)
                        && crate::cache::HttpCache::is_response_cacheable(resp_parts.status, &resp_parts.headers, bytes.len())
                    {
                        state.cache.insert(
                            cache_key.clone(),
                            crate::cache::CachedResponse {
                                status: resp_parts.status,
                                content_type: resp_parts.headers.get(header::CONTENT_TYPE).cloned(),
                                content_encoding: resp_parts.headers.get(header::CONTENT_ENCODING).cloned(),
                                body: bytes.clone(),
                                stored_at: Instant::now(),
                                ttl: Duration::from_secs(cfg.global.cache_ttl_secs.max(1)),
                            },
                        );
                        resp_parts.headers.insert(
                            HeaderName::from_static("x-cache"),
                            HeaderValue::from_static("MISS"),
                        );
                    }

                    state.metrics.bytes_out.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    final_resp = Some(Response::from_parts(resp_parts, full_body(bytes)));
                } else {
                    if let Some(n) = content_len {
                        state.metrics.bytes_out.fetch_add(n, Ordering::Relaxed);
                    }
                    final_resp = Some(Response::from_parts(resp_parts, resp_body.boxed()));
                }
                break;
            }
            Ok(Err(e)) => {
                pool.record_passive_failure(&server, &e.to_string());
                warn!(backend = %backend_name, server = %server.url, attempt = attempt + 1, error = %e, "Upstream request failed");
                if attempt + 1 == max_attempts {
                    final_resp = Some(text_response(StatusCode::BAD_GATEWAY, &format!("502 Bad Gateway: {}", e)));
                }
            }
            Err(_) => {
                pool.record_passive_failure(&server, "Gateway Timeout");
                if attempt + 1 == max_attempts {
                    final_resp = Some(text_response(StatusCode::GATEWAY_TIMEOUT, "504 Gateway Timeout"));
                }
            }
        }
    }

    let mut final_resp = final_resp.unwrap_or_else(|| text_response(StatusCode::BAD_GATEWAY, "502 Bad Gateway"));

    // Apply HAProxy-style response headers + security/HTTP3 headers
    let resp_headers = final_resp.headers_mut();
    apply_header_rules(resp_headers, &live_frontend.response_headers);
    resp_headers.insert(
        HeaderName::from_static("x-proxy-by"),
        HeaderValue::from_static("RuskProxy"),
    );
    if is_https {
        if cfg.global.enable_hsts {
            resp_headers.insert(
                header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=31536000; includeSubDomains"),
            );
        }
        if listener_cfg.enable_http3 {
            let port = listener_cfg
                .bind
                .parse::<SocketAddr>()
                .map(|a| a.port())
                .unwrap_or(443);
            if let Ok(val) = HeaderValue::from_str(&format!("h3=\":{}\"; ma=86400", port)) {
                resp_headers.insert(HeaderName::from_static("alt-svc"), val);
            }
        }
    }

    let status_code = final_resp.status().as_u16();
    let elapsed_us = start.elapsed().as_micros() as u64;
    let latency_ms = ((elapsed_us as f64 / 1000.0) * 100.0).round() / 100.0;
    state.metrics.record_status(status_code);
    state.metrics.record_latency_us(elapsed_us);
    state.metrics.record_breakdown(&backend_name, &host, status_code, elapsed_us);
    state.metrics.push_log(AccessLogEntry {
        timestamp: Utc::now(),
        client_ip: client_ip.to_string(),
        protocol: protocol.to_string(),
        method: method.to_string(),
        host,
        path: path_and_query,
        status: status_code,
        latency_ms,
        backend: format!("{} -> {}", backend_name, used_server_url),
    });

    final_resp
}

fn match_route<'a>(routes: &'a [RouteConfig], host: &str, path: &str) -> Option<&'a RouteConfig> {
    let host_no_port = host.split(':').next().unwrap_or(host).to_lowercase();
    let mut best: Option<(&RouteConfig, usize)> = None;

    for r in routes {
        let r_host = r.host.to_lowercase();
        let host_ok = r_host == "*"
            || r_host == host_no_port
            || r_host
                .strip_prefix("*.")
                .map(|s| host_no_port.ends_with(s) && host_no_port.len() > s.len())
                .unwrap_or(false);
        let path_ok = path.starts_with(&r.path_prefix);
        if host_ok && path_ok {
            let specificity = (if r_host != "*" { 1000 } else { 0 }) + r.path_prefix.len();
            if best.map(|(_, s)| specificity > s).unwrap_or(true) {
                best = Some((r, specificity));
            }
        }
    }
    best.map(|(r, _)| r)
}

fn resolve_client_ip(peer_ip: IpAddr, headers: &HeaderMap, trust_xff: bool) -> IpAddr {
    if trust_xff {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next() {
                if let Ok(ip) = first.trim().parse::<IpAddr>() {
                    return ip;
                }
            }
        }
    }
    peer_ip
}

fn extract_host(headers: &HeaderMap, uri: &Uri) -> String {
    if let Some(h) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        return h.to_string();
    }
    if let Some(auth) = uri.authority() {
        return auth.to_string();
    }
    "localhost".to_string()
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let hop = [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    for h in hop {
        headers.remove(h);
    }
}

fn default_proxy_page(host: &str, path: &str, accept: &str) -> Response<RespBody> {
    if !accept.is_empty() && !accept.contains("text/html") && !accept.contains("*/*") {
        return text_response(
            StatusCode::NOT_FOUND,
            &format!("Rusk Proxy: No backend configured for {}{}", host, path),
        );
    }
    if let Ok(custom_html) = std::fs::read_to_string("data/default.html") {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(HeaderName::from_static("x-proxy-by"), HeaderValue::from_static("RuskProxy"))
            .body(full_body(Bytes::from(custom_html)))
            .unwrap();
    }
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Rusk Proxy — Default Page</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0b0f19;
      color: #e5e7eb;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }}
    .card {{
      background: #111827;
      border: 1px solid #243047;
      border-radius: 16px;
      padding: 40px 44px;
      max-width: 520px;
      width: 100%;
      text-align: center;
      box-shadow: 0 18px 50px rgba(0,0,0,.45);
    }}
    .dot {{
      display: inline-block; width: 10px; height: 10px; border-radius: 50%;
      background: #22c55e; box-shadow: 0 0 12px #22c55e; margin-right: 8px;
    }}
    .brand {{ font-size: 14px; color: #94a3b8; margin-bottom: 18px; font-weight: 600; letter-spacing: .04em; text-transform: uppercase; }}
    h1 {{ font-size: 28px; margin-bottom: 10px; color: #f8fafc; }}
    p {{ font-size: 14px; color: #94a3b8; line-height: 1.6; }}
    .meta {{
      margin-top: 22px; background: #0b0f19; border: 1px solid #243047;
      border-radius: 10px; padding: 12px 14px; font-family: ui-monospace, Menlo, monospace;
      font-size: 12px; color: #7dd3fc; word-break: break-all;
    }}
    .hint {{ margin-top: 18px; font-size: 12px; color: #64748b; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="brand"><span class="dot"></span>Rusk Proxy is Running</div>
    <h1>Chưa cấu hình Backend</h1>
    <p>Rusk Proxy đang hoạt động bình thường nhưng hiện chưa có ACL, Route hoặc <code>default_backend</code> nào khớp với domain/đường dẫn này.</p>
    <div class="meta">{host}{path}</div>
    <div class="hint">Tuỳ biến trang này bằng cách đặt file <code>data/default.html</code> hoặc cấu hình <code>default_backend</code> trong Dashboard.</div>
  </div>
</body>
</html>"#,
        host = esc(host),
        path = esc(path)
    );
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HeaderName::from_static("x-proxy-by"), HeaderValue::from_static("RuskProxy"))
        .body(full_body(Bytes::from(html)))
        .unwrap()
}

fn text_response(status: StatusCode, msg: &str) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(Bytes::from(msg.to_string())))
        .unwrap()
}

#[allow(dead_code)]
fn error_page_response(status: StatusCode, msg: &str, accept: &str, custom_dir: &str) -> Response<RespBody> {
    if !accept.contains("text/html") {
        return text_response(status, msg);
    }
    if !custom_dir.trim().is_empty() {
        let path = std::path::Path::new(custom_dir.trim()).join(format!("{}.html", status.as_u16()));
        if let Ok(html) = std::fs::read_to_string(path) {
            return Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .body(full_body(Bytes::from(html)))
                .unwrap();
        }
    }
    let code = status.as_u16();
    let title = status.canonical_reason().unwrap_or("Error");
    let html = format!(
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{code} {title}</title>\
<style>body{{background:#0b0f19;color:#e5e7eb;font-family:-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}}\
.box{{background:#111827;border:1px solid #243047;border-radius:14px;padding:36px 44px;max-width:460px;text-align:center}}\
.code{{font-size:56px;font-weight:800;color:#38bdf8;margin:0}}.msg{{color:#94a3b8;font-size:14px;margin-top:10px}}.ft{{margin-top:20px;font-size:11px;color:#475569}}</style></head>\
<body><div class='box'><div class='code'>{code}</div><h2>{title}</h2><div class='msg'>{msg}</div><div class='ft'>Protected by Rusk Proxy</div></div></body></html>"
    );
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(full_body(Bytes::from(html)))
        .unwrap()
}

fn apply_header_rules(headers: &mut HeaderMap, rules: &[HeaderRule]) {
    for r in rules {
        let Ok(name) = HeaderName::from_bytes(r.name.trim().as_bytes()) else {
            continue;
        };
        if r.action.eq_ignore_ascii_case("del") || r.action.eq_ignore_ascii_case("remove") {
            headers.remove(&name);
        } else if let Ok(val) = HeaderValue::from_str(&r.value) {
            headers.insert(name, val);
        }
    }
}

fn apply_rewrites(mut path_and_query: String, rules: &[RewriteRule]) -> String {
    for r in rules {
        if !r.strip_prefix.is_empty() && path_and_query.starts_with(&r.strip_prefix) {
            let stripped = &path_and_query[r.strip_prefix.len()..];
            path_and_query = if stripped.is_empty() {
                "/".to_string()
            } else if stripped.starts_with('/') {
                stripped.to_string()
            } else {
                format!("/{}", stripped)
            };
        }
        if !r.match_regex.is_empty() {
            if let Ok(re) = Regex::new(&r.match_regex) {
                path_and_query = re.replace(&path_and_query, r.replace_with.as_str()).into_owned();
            }
        }
    }
    path_and_query
}

fn is_compressible(headers: &HeaderMap) -> bool {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    if ct.starts_with("application/grpc") {
        return false;
    }
    ct.contains("text/")
        || ct.contains("application/json")
        || ct.contains("application/javascript")
        || ct.contains("application/xml")
        || ct.contains("image/svg+xml")
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let has_upgrade = headers
        .get(header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_lowercase().contains("upgrade"))
        .unwrap_or(false);
    has_upgrade && headers.contains_key(header::UPGRADE)
}

async fn handle_websocket_upgrade(
    mut req: Request<Incoming>,
    peer_ip: IpAddr,
    is_https: bool,
    listener_cfg: &ListenerConfig,
    state: &AppState,
) -> Response<RespBody> {
    let cfg = state.current_config();
    let client_ip = resolve_client_ip(peer_ip, req.headers(), cfg.global.trust_x_forwarded_for);
    let country = state.security.resolve_country(client_ip, req.headers());
    let host = extract_host(req.headers(), req.uri());
    let path = req.uri().path().to_string();
    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    if let Some(reason) = state.security.check_ip_ban(client_ip) {
        state.metrics.banned_blocked.fetch_add(1, Ordering::Relaxed);
        state.metrics.record_status(403);
        state.metrics.record_ip_request(&client_ip.to_string(), country.clone(), true);
        state.metrics.push_event(SecurityEvent {
            timestamp: Utc::now(),
            client_ip: client_ip.to_string(),
            category: "ip_ban".to_string(),
            action: "blocked".to_string(),
            rule: reason,
            method: req.method().to_string(),
            path: pq.clone(),
            host: host.clone(),
        });
        return text_response(StatusCode::FORBIDDEN, "403 Forbidden - IP Banned");
    }

    if let Some(reason) = state.security.check_country_ban(client_ip, country.as_deref()) {
        state.metrics.banned_blocked.fetch_add(1, Ordering::Relaxed);
        state.metrics.record_status(403);
        state.metrics.record_ip_request(&client_ip.to_string(), country.clone(), true);
        state.metrics.push_event(SecurityEvent {
            timestamp: Utc::now(),
            client_ip: client_ip.to_string(),
            category: "geo_ban".to_string(),
            action: "blocked".to_string(),
            rule: reason,
            method: req.method().to_string(),
            path: pq.clone(),
            host: host.clone(),
        });
        return text_response(StatusCode::FORBIDDEN, "403 Forbidden - Country Blocked");
    }

    if let SecurityVerdict::Block {
        status,
        category,
        rule,
        message,
    } = state.security.check_rate_limit(client_ip)
    {
        if category == "ip_ban" {
            state.metrics.banned_blocked.fetch_add(1, Ordering::Relaxed);
        } else {
            state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
        }
        state.metrics.record_status(status);
        state.metrics.record_ip_request(&client_ip.to_string(), country.clone(), true);
        state.metrics.push_event(SecurityEvent {
            timestamp: Utc::now(),
            client_ip: client_ip.to_string(),
            category: category.to_string(),
            action: if category == "ip_ban" { "banned" } else { "blocked" }.to_string(),
            rule,
            method: req.method().to_string(),
            path: pq.clone(),
            host: host.clone(),
        });
        return text_response(
            StatusCode::from_u16(status).unwrap_or(StatusCode::TOO_MANY_REQUESTS),
            &message,
        );
    }

    let live_frontend = cfg
        .listeners
        .iter()
        .find(|l| l.name == listener_cfg.name)
        .unwrap_or(listener_cfg);

    let backend_name = if let Some(b) = acl::resolve_frontend_backend(
        live_frontend,
        req.method(),
        &host,
        &path,
        req.headers(),
        client_ip,
    ) {
        b.to_string()
    } else if let Some(route) = match_route(&cfg.routes, &host, &path) {
        route.backend.clone()
    } else {
        return text_response(StatusCode::NOT_FOUND, "404 Not Found - No matching ACL/route");
    };

    let Some(pool) = state.balancer.get_pool(&backend_name) else {
        return text_response(StatusCode::BAD_GATEWAY, "502 Bad Gateway - Backend pool missing");
    };
    let Some(server) = pool.select() else {
        return text_response(StatusCode::SERVICE_UNAVAILABLE, "503 Service Unavailable");
    };
    let conn_guard = ConnGuard(Arc::clone(&server));

    let mut upstream = match TcpStream::connect(&server.host_port).await {
        Ok(s) => s,
        Err(e) => return text_response(StatusCode::BAD_GATEWAY, &format!("502 WebSocket connect failed: {}", e)),
    };

    // Build raw HTTP/1.1 upgrade handshake (sanitize CR/LF to prevent header injection)
    let sanitize = |s: &str| s.replace(['\r', '\n'], "");
    let mut raw_req = format!("{} {} HTTP/1.1\r\n", req.method(), sanitize(&pq));
    raw_req.push_str(&format!("Host: {}\r\n", sanitize(&host)));
    for (k, v) in req.headers() {
        if k == header::HOST {
            continue;
        }
        if let Ok(vs) = v.to_str() {
            raw_req.push_str(&format!("{}: {}\r\n", k, sanitize(vs)));
        }
    }
    raw_req.push_str(&format!(
        "X-Real-IP: {}\r\nX-Forwarded-Proto: {}\r\n\r\n",
        client_ip,
        if is_https { "https" } else { "http" }
    ));

    if upstream.write_all(raw_req.as_bytes()).await.is_err() {
        return text_response(StatusCode::BAD_GATEWAY, "502 WebSocket handshake write failed");
    }

    // Read upstream response headers
    let mut resp_buf = vec![0u8; 4096];
    let n = match upstream.read(&mut resp_buf).await {
        Ok(n) if n > 0 => n,
        _ => return text_response(StatusCode::BAD_GATEWAY, "502 WebSocket handshake read failed"),
    };
    resp_buf.truncate(n);
    let resp_text = String::from_utf8_lossy(&resp_buf);
    if !resp_text.starts_with("HTTP/1.1 101") {
        return text_response(StatusCode::BAD_GATEWAY, "502 Upstream rejected WebSocket upgrade");
    }

    let mut builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
    for line in resp_text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            builder = builder.header(k.trim(), v.trim());
        }
    }

    // Spawn bidirectional pipe after client upgrade finishes
    tokio::spawn(async move {
        let _guard = conn_guard;
        match hyper::upgrade::on(&mut req).await {
            Ok(upgraded) => {
                let mut client_io = TokioIo::new(upgraded);
                let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await;
            }
            Err(e) => {
                debug!(error = %e, "WebSocket client upgrade failed");
            }
        }
    });

    builder.body(full_body(Bytes::new())).unwrap()
}

/// HAProxy `mode tcp` L4 proxy listener
async fn run_tcp_listener(
    addr: SocketAddr,
    cfg: ListenerConfig,
    state: AppState,
) -> Result<()> {
    let listener = bind_tcp_reuseport(addr)?;
    info!(name = %cfg.name, bind = %addr, default_backend = ?cfg.default_backend, reuseport = true, "TCP proxy (mode tcp) listener started");

    loop {
        let (mut inbound, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                warn!(error = %e, "TCP accept error");
                continue;
            }
        };
        let state = state.clone();
        let cfg = cfg.clone();

        tokio::spawn(async move {
            if let Some(reason) = state.security.check_ip_ban(peer.ip()) {
                state.metrics.banned_blocked.fetch_add(1, Ordering::Relaxed);
                state.metrics.push_event(SecurityEvent {
                    timestamp: Utc::now(),
                    client_ip: peer.ip().to_string(),
                    category: "ip_ban".to_string(),
                    action: "blocked".to_string(),
                    rule: reason,
                    method: "TCP".to_string(),
                    path: cfg.bind.clone(),
                    host: cfg.name.clone(),
                });
                return;
            }
            let live_cfg = state.current_config();
            let backend_name = live_cfg
                .listeners
                .iter()
                .find(|l| l.name == cfg.name)
                .and_then(|l| l.default_backend.clone())
                .or(cfg.default_backend.clone());
            let Some(bname) = backend_name else {
                warn!(listener = %cfg.name, "TCP listener has no default_backend configured");
                return;
            };
            let Some(pool) = state.balancer.get_pool(&bname) else {
                return;
            };
            let Some(server) = pool.select() else {
                return;
            };
            let _guard = ConnGuard(Arc::clone(&server));
            let proxy_proto = live_cfg
                .backends
                .iter()
                .find(|b| b.name == bname)
                .map(|b| b.send_proxy_protocol.trim().to_lowercase())
                .unwrap_or_default();
            state.metrics.active_connections.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut outbound) = TcpStream::connect(&server.host_port).await {
                if proxy_proto == "v1" || proxy_proto == "v2" {
                    // Per HAProxy PROXY protocol spec, dst is the local frontend address the client connected to
                    let dst = inbound.local_addr().unwrap_or(addr);
                    let hdr = if proxy_proto == "v2" {
                        encode_proxy_v2(peer, dst)
                    } else {
                        encode_proxy_v1(peer, dst)
                    };
                    if let Err(e) = outbound.write_all(&hdr).await {
                        warn!(backend = %bname, error = %e, "Failed to write PROXY protocol header");
                        state.metrics.active_connections.fetch_sub(1, Ordering::Relaxed);
                        return;
                    }
                }
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            }
            state.metrics.active_connections.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

/// L4 Raw UDP proxy listener with per-client NAT session mapping (DNS, WireGuard, SNMP, Syslog, etc.)
async fn run_udp_listener(
    addr: SocketAddr,
    cfg: ListenerConfig,
    state: AppState,
) -> Result<()> {
    let listener_sock = Arc::new(tokio::net::UdpSocket::bind(addr).await?);
    info!(name = %cfg.name, bind = %addr, default_backend = ?cfg.default_backend, "UDP proxy (mode udp) listener started");

    let sessions: Arc<dashmap::DashMap<SocketAddr, (Arc<tokio::net::UdpSocket>, Arc<std::sync::Mutex<Instant>>)>> =
        Arc::new(dashmap::DashMap::new());
    let idle_timeout = Duration::from_secs(60);

    let mut buf = vec![0u8; 65535];
    loop {
        let (len, client_addr) = match listener_sock.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(e) => {
                warn!(error = %e, "UDP recv_from error");
                continue;
            }
        };

        if let Some(reason) = state.security.check_ip_ban(client_addr.ip()) {
            state.metrics.banned_blocked.fetch_add(1, Ordering::Relaxed);
            state.metrics.push_event(SecurityEvent {
                timestamp: Utc::now(),
                client_ip: client_addr.ip().to_string(),
                category: "ip_ban".to_string(),
                action: "blocked".to_string(),
                rule: reason,
                method: "UDP".to_string(),
                path: cfg.bind.clone(),
                host: cfg.name.clone(),
            });
            continue;
        }
        state.metrics.bytes_in.fetch_add(len as u64, Ordering::Relaxed);

        let upstream_sock = if let Some(existing) = sessions.get(&client_addr) {
            if let Ok(mut t) = existing.1.lock() {
                *t = Instant::now();
            }
            Arc::clone(&existing.0)
        } else {
            let live_cfg = state.current_config();
            let backend_name = live_cfg
                .listeners
                .iter()
                .find(|l| l.name == cfg.name)
                .and_then(|l| l.default_backend.clone())
                .or_else(|| cfg.default_backend.clone());
            let Some(bname) = backend_name else {
                continue;
            };
            let Some(pool) = state.balancer.get_pool(&bname) else {
                continue;
            };
            let Some(server) = pool.select_for(Some(client_addr.ip()), None) else {
                continue;
            };

            let bind_local = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            let Ok(sock) = tokio::net::UdpSocket::bind(bind_local).await else {
                continue;
            };
            if sock.connect(&server.host_port).await.is_err() {
                continue;
            }
            let sock = Arc::new(sock);
            let last_seen = Arc::new(std::sync::Mutex::new(Instant::now()));
            sessions.insert(client_addr, (Arc::clone(&sock), Arc::clone(&last_seen)));
            state.metrics.active_connections.fetch_add(1, Ordering::Relaxed);

            // Spawn reply forwarding task with idle expiration
            let rx_sock = Arc::clone(&sock);
            let tx_sock = Arc::clone(&listener_sock);
            let sess_map = Arc::clone(&sessions);
            let metrics_bg = Arc::clone(&state.metrics);
            let last_bg = Arc::clone(&last_seen);
            tokio::spawn(async move {
                let mut rbuf = vec![0u8; 65535];
                loop {
                    match tokio::time::timeout(Duration::from_secs(10), rx_sock.recv(&mut rbuf)).await {
                        Ok(Ok(n)) => {
                            if let Ok(mut t) = last_bg.lock() {
                                *t = Instant::now();
                            }
                            let _ = tx_sock.send_to(&rbuf[..n], client_addr).await;
                            metrics_bg.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
                        }
                        Ok(Err(_)) => break,
                        Err(_) => {
                            let expired = last_bg
                                .lock()
                                .map(|t| t.elapsed() >= idle_timeout)
                                .unwrap_or(true);
                            if expired {
                                break;
                            }
                        }
                    }
                }
                sess_map.remove(&client_addr);
                metrics_bg.active_connections.fetch_sub(1, Ordering::Relaxed);
            });
            sock
        };

        let _ = upstream_sock.send(&buf[..len]).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_proxy_protocol_v1_ipv4_and_ipv6() {
        let src: SocketAddr = "203.0.113.10:54321".parse().unwrap();
        let dst: SocketAddr = "10.0.0.5:443".parse().unwrap();
        let hdr = encode_proxy_v1(src, dst);
        assert_eq!(String::from_utf8(hdr).unwrap(), "PROXY TCP4 203.0.113.10 10.0.0.5 54321 443\r\n");

        let s6: SocketAddr = "[2001:db8::1]:1234".parse().unwrap();
        let d6: SocketAddr = "[2001:db8::2]:80".parse().unwrap();
        let hdr6 = encode_proxy_v1(s6, d6);
        assert_eq!(String::from_utf8(hdr6).unwrap(), "PROXY TCP6 2001:db8::1 2001:db8::2 1234 80\r\n");
    }

    #[test]
    fn encodes_proxy_protocol_v2_ipv4_and_ipv6() {
        let src: SocketAddr = "203.0.113.10:54321".parse().unwrap();
        let dst: SocketAddr = "10.0.0.5:443".parse().unwrap();
        let hdr = encode_proxy_v2(src, dst);
        assert_eq!(hdr.len(), 28); // 12 sig + 1 ver/cmd + 1 fam/proto + 2 len + 12 addrs
        assert_eq!(hdr[12], 0x21);
        assert_eq!(hdr[13], 0x11);
        assert_eq!(&hdr[14..16], &12u16.to_be_bytes());
        assert_eq!(&hdr[16..20], &[203, 0, 113, 10]);
        assert_eq!(&hdr[20..24], &[10, 0, 0, 5]);

        let s6: SocketAddr = "[2001:db8::1]:1234".parse().unwrap();
        let d6: SocketAddr = "[2001:db8::2]:80".parse().unwrap();
        let hdr6 = encode_proxy_v2(s6, d6);
        assert_eq!(hdr6.len(), 52); // 16 + 36
        assert_eq!(hdr6[13], 0x21);
        assert_eq!(&hdr6[14..16], &36u16.to_be_bytes());
    }
}
