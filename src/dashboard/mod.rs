use crate::alerts::send_webhook_alert;
use crate::apikeys::CreateApiKeyRequest;
use crate::approvals::CreateProposalRequest;
use crate::apps::ApplicationInput;
use crate::audit;
use crate::config::{
    AcmeConfig, AlertConfig, BackendConfig, Config, IpBanConfig, ListenerConfig, RateLimitConfig,
    RouteConfig, WafConfig, WafRuleException,
};
use crate::importer;
use crate::nodes::{HeartbeatRequest, RegisterNodeRequest};
use crate::state::AppState;
use crate::tls::request_acme_cert_now;
use crate::users::{CreateUserRequest, UpdateUserRequest};
use anyhow::Result;
use std::sync::Arc;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{delete, get, post};
use axum::Router;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tracing::{error, info, warn};

const INDEX_HTML: &str = include_str!("index.html");

#[derive(Deserialize)]
struct BanRequest {
    ip: String,
    #[serde(default = "default_ban_reason")]
    reason: String,
    /// Seconds (0 or omitted = permanent)
    duration_secs: Option<u64>,
}

fn default_ban_reason() -> String {
    "Manual ban from dashboard".to_string()
}

#[derive(Deserialize)]
struct BindCertRequest {
    domain: String,
    cert_domain: String,
}

#[derive(Deserialize)]
struct UploadP12Request {
    domain: String,
    p12_base64: String,
    #[serde(default)]
    password: String,
}

#[derive(Deserialize)]
struct UploadCertRequest {
    domain: String,
    cert_pem: String,
    key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RoutingPayload {
    listeners: Vec<ListenerConfig>,
    routes: Vec<RouteConfig>,
    backends: Vec<BackendConfig>,
}

#[derive(Deserialize)]
struct AcmeIssueRequest {
    domain: Option<String>,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct ImportPreviewRequest {
    #[serde(default = "default_auto")]
    format: String,
    content: String,
}

#[derive(Deserialize)]
struct ImportApplyRequest {
    #[serde(default = "default_auto")]
    format: String,
    content: String,
    /// "merge" or "replace"
    #[serde(default = "default_merge")]
    mode: String,
}

fn default_auto() -> String {
    "auto".to_string()
}
fn default_merge() -> String {
    "merge".to_string()
}

#[derive(Deserialize)]
struct HistoryQuery {
    range: Option<usize>,
}

#[derive(Deserialize)]
struct LogFilterQuery {
    q: Option<String>,
    status: Option<String>, // e.g. "2xx", "4xx", "5xx", "403"
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct SettingsUpdateRequest {
    dashboard_bind: Option<String>,
    admin_user: Option<String>,
    admin_password: Option<String>,
    auth_token: Option<String>,
    max_body_bytes: Option<usize>,
    request_timeout_secs: Option<u64>,
    header_timeout_secs: Option<u64>,
    trust_x_forwarded_for: Option<bool>,
    enable_hsts: Option<bool>,
    enable_gzip: Option<bool>,
    cache_enabled: Option<bool>,
    cache_ttl_secs: Option<u64>,
    ban_store_path: Option<String>,
    auto_self_signed: Option<bool>,
    acme_cache_dir: Option<String>,
    oidc_enabled: Option<bool>,
    oidc_issuer_url: Option<String>,
    oidc_client_id: Option<String>,
    oidc_client_secret: Option<String>,
    oidc_redirect_url: Option<String>,
    oidc_allowed_domains: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct RawConfigQuery {
    download: Option<String>,
}

#[derive(Deserialize)]
struct RawConfigUpdateRequest {
    content: String,
}

#[derive(Deserialize)]
struct BackupBundle {
    config_toml: String,
    #[serde(default)]
    applications: Vec<ApplicationInput>,
}

#[derive(Deserialize)]
struct SetupAdminRequest {
    username: String,
    password: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    full_name: String,
}

#[derive(Deserialize)]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

#[derive(Clone)]
struct SessionInfo {
    user_id: Option<String>,
    username: String,
    role: String,
    expires_at: i64,
}

static SESSIONS: std::sync::OnceLock<dashmap::DashMap<String, SessionInfo>> = std::sync::OnceLock::new();
static LOGIN_FAILS: std::sync::OnceLock<dashmap::DashMap<String, (u32, i64)>> = std::sync::OnceLock::new();

fn sessions() -> &'static dashmap::DashMap<String, SessionInfo> {
    SESSIONS.get_or_init(dashmap::DashMap::new)
}

fn login_fails() -> &'static dashmap::DashMap<String, (u32, i64)> {
    LOGIN_FAILS.get_or_init(dashmap::DashMap::new)
}

fn generate_session_token() -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes).expect("CSPRNG failure");
    let mut hex = String::with_capacity(68);
    hex.push_str("rk_");
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:02x}", b);
    }
    hex
}

fn constant_eq(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() || a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let cookie_hdr = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie_hdr.split(';') {
        let part = part.trim();
        if let Some(val) = part.strip_prefix(&format!("{}=", name)) {
            return Some(val);
        }
    }
    None
}

#[derive(Serialize)]
struct OverviewResponse {
    metrics: crate::metrics::MetricsSnapshot,
    listeners: Vec<crate::config::ListenerConfig>,
    routes: Vec<crate::config::RouteConfig>,
    backends_healthy: usize,
    backends_total: usize,
    active_bans: usize,
    total_apps: usize,
    expiring_certs: Vec<crate::tls::CertInfo>,
    recent_changes: Vec<crate::audit::AuditEvent>,
    waf_enabled: bool,
    waf_mode: String,
    rate_limit_enabled: bool,
    acme_enabled: bool,
}

pub fn spawn_dashboard(state: AppState) -> Result<()> {
    let cfg = state.current_config();
    if !cfg.dashboard.enabled {
        return Ok(());
    }
    let addr: SocketAddr = cfg.dashboard.bind.parse()?;
    if !addr.ip().is_loopback()
        && cfg.dashboard.admin_password.is_empty()
        && cfg.dashboard.auth_token.is_empty()
    {
        warn!(
            bind = %addr,
            "SECURITY WARNING: Dashboard is bound to a non-loopback address WITHOUT admin_password or auth_token!"
        );
    }

    let protected = Router::new()
        .route("/metrics", get(api_prometheus))
        .route("/api/overview", get(api_overview))
        .route("/api/metrics/history", get(api_history))
        .route("/api/backends", get(api_backends))
        .route("/api/events", get(api_events).delete(api_clear_events))
        .route("/api/logs", get(api_logs).delete(api_clear_logs))
        .route("/api/logs/export", get(api_export_logs))
        .route("/api/api-keys", get(api_list_api_keys).post(api_create_api_key))
        .route("/api/api-keys/{id}", delete(api_revoke_api_key))
        .route("/api/backup/export", get(api_backup_export))
        .route("/api/backup/restore", post(api_backup_restore))
        .route("/api/bans", get(api_list_bans).post(api_add_ban))
        .route("/api/bans/{ip}", delete(api_remove_ban))
        .route("/api/ip-stats", get(api_ip_stats))
        .route("/api/geo-ban", get(api_get_geo_ban).put(api_update_geo_ban))
        .route("/api/routing", get(api_get_routing).put(api_update_routing))
        .route("/api/routing/conflicts", get(api_routing_conflicts))
        .route("/api/applications", get(api_list_apps).post(api_create_app))
        .route("/api/applications/import", post(api_import_apps))
        .route("/api/applications/{id}", get(api_get_app).put(api_update_app).delete(api_delete_app))
        .route("/api/applications/{id}/clone", post(api_clone_app))
        .route("/api/applications/{id}/export", get(api_export_app))
        .route("/api/import/preview", post(api_import_preview))
        .route("/api/import/apply", post(api_import_apply))
        .route("/api/alerts", get(api_get_alerts).put(api_update_alerts))
        .route("/api/alerts/test", post(api_test_alert))
        .route("/api/waf", get(api_get_waf).put(api_update_waf))
        .route("/api/waf/exceptions", post(api_add_waf_exception))
        .route("/api/rate-limit", get(api_get_rl).put(api_update_rl))
        .route("/api/tls", get(api_list_tls).post(api_upload_tls))
        .route("/api/tls/import-p12", post(api_import_p12))
        .route("/api/tls/bindings", get(api_list_tls_bindings).post(api_set_tls_binding))
        .route("/api/tls/bindings/{domain}", delete(api_delete_tls_binding))
        .route("/api/tls/purge-expired", post(api_purge_expired_tls))
        .route("/api/tls/{domain}", delete(api_delete_tls))
        .route("/api/tls/acme", get(api_get_acme).put(api_update_acme))
        .route("/api/tls/acme/issue", post(api_issue_acme))
        .route("/api/users", get(api_list_users).post(api_create_user))
        .route("/api/users/{id}", axum::routing::put(api_update_user).delete(api_delete_user))
        .route("/api/auth/change-password", post(api_change_password))
        .route("/api/audit", get(api_list_audit))
        .route("/api/config", get(api_get_config))
        .route("/api/config/raw", get(api_get_raw_config).put(api_put_raw_config))
        .route("/api/settings", get(api_get_settings).put(api_update_settings))
        .route("/api/config/backups", get(api_list_backups))
        .route("/api/config/backups/{name}/diff", get(api_backup_diff))
        .route("/api/config/rollback/{name}", post(api_rollback_config))
        .route("/api/config/reload", post(api_reload_config))
        .route("/api/config/proposals", get(api_list_proposals).post(api_create_proposal))
        .route("/api/config/proposals/{id}/approve", post(api_approve_proposal))
        .route("/api/config/proposals/{id}/reject", post(api_reject_proposal))
        .route("/api/cache/stats", get(api_cache_stats))
        .route("/api/cache/purge", post(api_cache_purge))
        .route("/api/nodes", get(api_list_nodes))
        .route("/api/nodes/register", post(api_register_node))
        .route("/api/nodes/{id}/heartbeat", post(api_node_heartbeat))
        .route("/api/nodes/{id}", delete(api_delete_node))
        .route("/api/firmware/status", get(api_firmware_status))
        .route("/api/firmware/config", axum::routing::put(api_firmware_save_config))
        .route("/api/firmware/check", post(api_firmware_check))
        .route("/api/firmware/update", post(api_firmware_update))
        .route("/api/firmware/log", get(api_firmware_log))
        .route("/api/egress/status", get(api_egress_status))
        .route("/api/egress/config", get(api_egress_get_config).put(api_egress_save_config))
        .route("/api/egress/devices", get(api_egress_devices))
        .route("/api/egress/logs", get(api_egress_logs).delete(api_egress_clear_logs))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth_middleware,
        ));

    let app = Router::new()
        .route("/", get(index))
        .route("/docs", get(api_docs_html))
        .route("/api/openapi.json", get(api_openapi_json))
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/setup-admin", post(api_setup_admin))
        .route("/api/login", post(api_login))
        .route("/api/logout", post(api_logout))
        .merge(protected)
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state);

    tokio::spawn(async move {
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                info!(bind = %addr, "Monitoring Dashboard started");
                if let Err(e) = axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                {
                    error!(error = %e, "Dashboard server failed");
                }
            }
            Err(e) => {
                error!(bind = %addr, error = %e, "Failed to bind Dashboard listener");
            }
        }
    });
    Ok(())
}

async fn require_auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let required = auth_required(&state);
    let sess = current_session(&state, req.headers());
    if required && sess.is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let is_mutation = matches!(method.as_str(), "POST" | "PUT" | "DELETE" | "PATCH");
    let role = sess
        .as_ref()
        .map(|s| s.role.clone())
        .unwrap_or_else(|| "admin".to_string());
    let actor = sess
        .as_ref()
        .map(|s| s.username.clone())
        .unwrap_or_else(|| "local-dev".to_string());
    let client_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    // Strict RBAC: `viewer` is read-only everywhere (except changing own password)
    if required && is_mutation && path != "/api/auth/change-password" && role == "viewer" {
        state.audit.record(
            &actor,
            &role,
            &client_ip,
            format!("{} {}", method, path),
            &path,
            "denied",
            "Viewer role cannot mutate configuration",
        );
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Tài khoản viewer chỉ có quyền xem (read-only)." })),
        )
            .into_response();
    }

    // Admin-only routes: rollback & user management
    if required && path.starts_with("/api/config/rollback") && role != "admin" {
        state.audit.record(
            &actor,
            &role,
            &client_ip,
            format!("{} {}", method, path),
            &path,
            "denied",
            "Admin role required for config rollback",
        );
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Chỉ tài khoản admin mới được rollback cấu hình." })),
        )
            .into_response();
    }

    let resp = next.run(req).await;
    if is_mutation {
        let status_code = resp.status().as_u16();
        let st = if status_code < 400 { "success" } else { "failed" };
        state.audit.record(
            actor,
            role,
            client_ip,
            format!("{} {}", method, path),
            path,
            st,
            format!("HTTP {}", status_code),
        );
    }
    resp
}

fn backup_dir() -> std::path::PathBuf {
    std::path::PathBuf::from("data/backups")
}

fn save_config_with_backup(state: &AppState, cfg: &Config) -> Result<()> {
    if state.config_path.exists() {
        let _ = audit::backup_config_file(&state.config_path, &backup_dir());
    }
    cfg.save(&state.config_path)
}

async fn api_list_audit(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.audit.list(200))
}

async fn api_list_backups() -> impl IntoResponse {
    Json(audit::list_backups(&backup_dir()))
}

async fn api_backup_diff(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let backup_path = match audit::resolve_backup_path(&backup_dir(), &name) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let old_text = std::fs::read_to_string(&backup_path).unwrap_or_default();
    let cur_text = std::fs::read_to_string(&state.config_path).unwrap_or_default();
    let old_lines: Vec<&str> = old_text.lines().collect();
    let cur_lines: Vec<&str> = cur_text.lines().collect();
    let mut diff_lines = Vec::new();
    let max_len = old_lines.len().max(cur_lines.len());
    for i in 0..max_len {
        match (old_lines.get(i), cur_lines.get(i)) {
            (Some(o), Some(c)) if o != c => {
                diff_lines.push(format!("- {}: {}", i + 1, o));
                diff_lines.push(format!("+ {}: {}", i + 1, c));
            }
            (Some(o), None) => diff_lines.push(format!("- {}: {}", i + 1, o)),
            (None, Some(c)) => diff_lines.push(format!("+ {}: {}", i + 1, c)),
            _ => {}
        }
    }
    Json(json!({
        "backup": name,
        "changed_lines": diff_lines.len(),
        "diff": diff_lines,
    }))
    .into_response()
}

async fn api_cache_stats(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.cache.stats())
}

async fn api_cache_purge(State(state): State<AppState>) -> impl IntoResponse {
    let cleared = state.cache.purge_all();
    Json(json!({ "purged": cleared }))
}

async fn api_list_nodes(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.nodes.list())
}

async fn api_register_node(
    State(state): State<AppState>,
    Json(req): Json<RegisterNodeRequest>,
) -> impl IntoResponse {
    match state.nodes.register(req) {
        Ok(n) => (StatusCode::CREATED, Json(n)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_node_heartbeat(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<HeartbeatRequest>,
) -> impl IntoResponse {
    match state.nodes.heartbeat(&id, req) {
        Ok(n) => Json(n).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_delete_node(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    match state.nodes.remove(&id) {
        Ok(removed) => Json(json!({ "deleted": removed, "id": id })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_openapi_json() -> impl IntoResponse {
    Json(json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Rusk Proxy Management API",
            "version": "0.1.0",
            "description": "REST API for HAProxy-style Reverse Proxy, ACLs, Load Balancing, TLS/ACME, WAF, RBAC, Applications, Cache, Nodes & Audit Logs."
        },
        "components": {
            "securitySchemes": {
                "apiKey": { "type": "apiKey", "in": "header", "name": "X-API-Key" },
                "bearerAuth": { "type": "http", "scheme": "bearer" }
            }
        },
        "security": [{ "apiKey": [] }, { "bearerAuth": [] }],
        "paths": {
            "/metrics": { "get": { "summary": "Prometheus metrics export" } },
            "/api/overview": { "get": { "summary": "Dashboard KPIs, P95/P99 latency, CPU/RAM, expiring certs, recent audit" } },
            "/api/metrics/history": { "get": { "summary": "Time-series RPS & latency (?range=60|300|900|1800|3600)" } },
            "/api/applications": { "get": { "summary": "List apps" }, "post": { "summary": "Create app" } },
            "/api/applications/{id}/clone": { "post": { "summary": "Clone application" } },
            "/api/routing": { "get": { "summary": "Get frontends/ACLs/backends" }, "put": { "summary": "Save & apply routing" } },
            "/api/routing/conflicts": { "get": { "summary": "Detect routing & bind conflicts" } },
            "/api/import/preview": { "post": { "summary": "Preview HAProxy/Nginx import" } },
            "/api/import/apply": { "post": { "summary": "Apply HAProxy/Nginx import (merge/replace)" } },
            "/api/backends": { "get": { "summary": "Backend pool health & circuit breaker status" } },
            "/api/waf": { "get": { "summary": "Get WAF config" }, "put": { "summary": "Update WAF config" } },
            "/api/rate-limit": { "get": { "summary": "Get rate limit config" }, "put": { "summary": "Update rate limit config" } },
            "/api/geo-ban": { "get": { "summary": "Get GeoIP & CIDR rules" }, "put": { "summary": "Update GeoIP & CIDR rules" } },
            "/api/bans": { "get": { "summary": "List IP bans" }, "post": { "summary": "Ban IP" } },
            "/api/bans/{ip}": { "delete": { "summary": "Unban IP" } },
            "/api/tls": { "get": { "summary": "List TLS certs & expiry" }, "post": { "summary": "Upload PEM cert/key" } },
            "/api/tls/acme": { "get": { "summary": "Get ACME Let's Encrypt config" }, "put": { "summary": "Save ACME config" } },
            "/api/tls/acme/issue": { "post": { "summary": "Issue/renew Let's Encrypt cert now" } },
            "/api/cache/stats": { "get": { "summary": "HTTP cache hit/miss stats" } },
            "/api/cache/purge": { "post": { "summary": "Purge all HTTP cache entries" } },
            "/api/nodes": { "get": { "summary": "List registered proxy nodes" } },
            "/api/nodes/register": { "post": { "summary": "Register proxy node" } },
            "/api/nodes/{id}/heartbeat": { "post": { "summary": "Report node heartbeat" } },
            "/api/users": { "get": { "summary": "List RBAC users (admin)" }, "post": { "summary": "Create RBAC user (admin)" } },
            "/api/api-keys": { "get": { "summary": "List API keys (admin)" }, "post": { "summary": "Create API key (admin)" } },
            "/api/audit": { "get": { "summary": "Persistent audit log events" } },
            "/api/logs": { "get": { "summary": "Search & filter access logs (?q=&status=)" } },
            "/api/logs/export": { "get": { "summary": "Export access logs as CSV" } },
            "/api/config/backups": { "get": { "summary": "List config.toml snapshots" } },
            "/api/config/backups/{name}/diff": { "get": { "summary": "Diff snapshot against active config" } },
            "/api/config/rollback/{name}": { "post": { "summary": "Rollback config (admin)" } },
            "/api/backup/export": { "get": { "summary": "Export full backup bundle (admin)" } },
            "/api/backup/restore": { "post": { "summary": "Restore full backup bundle (admin)" } }
        }
    }))
}

async fn api_docs_html() -> Html<&'static str> {
    Html(r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Rusk Proxy API Docs</title>
<style>body{background:#0b0f19;color:#e5e7eb;font-family:-apple-system,sans-serif;max-width:960px;margin:0 auto;padding:24px}
a{color:#38bdf8}pre,code{font-family:ui-monospace,monospace;font-size:12px}
.card{background:#111827;border:1px solid #243047;border-radius:10px;padding:14px;margin-bottom:10px}
.m{display:inline-block;min-width:58px;font-weight:700;color:#22c55e}</style></head>
<body><h1>Rusk Proxy — OpenAPI 3.0.3</h1>
<p>Raw JSON spec: <a href="/api/openapi.json">/api/openapi.json</a> · Back to <a href="/">Dashboard</a></p>
<div id="list">Loading...</div>
<script>
fetch('/api/openapi.json').then(r=>r.json()).then(spec=>{
  const out = [];
  for (const [path, ops] of Object.entries(spec.paths)) {
    for (const [method, info] of Object.entries(ops)) {
      out.push(`<div class="card"><span class="m">${method.toUpperCase()}</span> <code>${path}</code><div style="color:#94a3b8;font-size:13px;margin-top:4px">${info.summary||''}</div></div>`);
    }
  }
  document.getElementById('list').innerHTML = out.join('');
});
</script></body></html>"#)
}

async fn api_rollback_config(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let backup_path = match audit::resolve_backup_path(&backup_dir(), &name) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response();
        }
    };
    let restored_cfg = match Config::load(&backup_path) {
        Ok(c) => c,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": format!("Backup không hợp lệ: {}", e) }))).into_response();
        }
    };
    // Snapshot current config before rolling back
    let _ = audit::backup_config_file(&state.config_path, &backup_dir());
    if let Err(e) = restored_cfg.save(&state.config_path) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    state.security.reload_config(&restored_cfg.security);
    state.balancer.reload(&restored_cfg.backends);
    state.tls.replace_bindings(&restored_cfg.tls.bindings);
    if let Ok(mut guard) = state.config.write() {
        *guard = restored_cfg;
    }
    let _ = state.listeners.reload_listeners(&state).await;
    info!(backup = %name, "Configuration rolled back successfully");
    Json(json!({
        "status": "rolled_back",
        "backup": name,
        "restart_required": false,
    }))
    .into_response()
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    if is_api {
        h.insert("cache-control", HeaderValue::from_static("no-store"));
    }
    resp
}

fn current_session(state: &AppState, headers: &HeaderMap) -> Option<SessionInfo> {
    let dash = state.current_config().dashboard;
    if let Some(api_key_hdr) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        if let Some(k) = state.api_keys.verify(api_key_hdr.trim()) {
            return Some(SessionInfo {
                user_id: None,
                username: format!("apikey:{}", k.name),
                role: k.role,
                expires_at: chrono::Utc::now().timestamp() + 3600,
            });
        }
    }
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(bearer) = auth.strip_prefix("Bearer ") {
            if let Some(k) = state.api_keys.verify(bearer.trim()) {
                return Some(SessionInfo {
                    user_id: None,
                    username: format!("apikey:{}", k.name),
                    role: k.role,
                    expires_at: chrono::Utc::now().timestamp() + 3600,
                });
            }
        }
    }
    if !dash.auth_token.is_empty() {
        if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
            let bearer = format!("Bearer {}", dash.auth_token);
            if constant_eq(auth, &bearer) || constant_eq(auth, &dash.auth_token) {
                return Some(SessionInfo {
                    user_id: None,
                    username: "token-admin".to_string(),
                    role: "admin".to_string(),
                    expires_at: chrono::Utc::now().timestamp() + 3600,
                });
            }
        }
    }
    if let Some(tok) = extract_cookie(headers, "rusk_session") {
        let now = chrono::Utc::now().timestamp();
        if let Some(info) = sessions().get(tok) {
            if info.expires_at > now {
                if let Some(ref uid) = info.user_id {
                    // Ensure user wasn't deactivated/deleted since login
                    let pub_u = state.users.get_public_by_id(uid)?;
                    return Some(SessionInfo {
                        user_id: Some(pub_u.user_id),
                        username: pub_u.username,
                        role: pub_u.role,
                        expires_at: info.expires_at,
                    });
                }
                return Some(info.value().clone());
            }
            drop(info);
            sessions().remove(tok);
        }
    }
    None
}

fn auth_required(state: &AppState) -> bool {
    let dash = state.current_config().dashboard;
    state.users.count() > 0 || !dash.auth_token.is_empty() || !dash.admin_password.is_empty()
}

fn check_auth(state: &AppState, headers: &HeaderMap) -> bool {
    if !auth_required(state) {
        return true;
    }
    current_session(state, headers).is_some()
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> bool {
    if !auth_required(state) {
        return true;
    }
    current_session(state, headers)
        .map(|s| s.role == "admin")
        .unwrap_or(false)
}

async fn api_prometheus(State(state): State<AppState>) -> impl IntoResponse {
    let backends = state.balancer.statuses();
    let healthy: usize = backends.iter().map(|b| b.healthy_count).sum();
    let total: usize = backends.iter().map(|b| b.total_count).sum();
    let bans = state.security.list_bans().len();
    let body = state.metrics.render_prometheus(healthy, total, bans);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}

async fn api_auth_status(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let dash = state.current_config().dashboard;
    let required = auth_required(&state);
    let sess = current_session(&state, &headers);
    let user = sess
        .as_ref()
        .and_then(|s| s.user_id.as_deref().and_then(|id| state.users.get_public_by_id(id)));
    Json(json!({
        "auth_required": required,
        "authenticated": if required { sess.is_some() } else { true },
        "needs_initial_setup": state.users.count() == 0 && dash.admin_password.is_empty() && dash.auth_token.is_empty(),
        "admin_user": dash.admin_user,
        "role": sess.as_ref().map(|s| s.role.clone()).unwrap_or_else(|| if required { "guest".to_string() } else { "admin".to_string() }),
        "username": sess.as_ref().map(|s| s.username.clone()).unwrap_or_else(|| "local-dev".to_string()),
        "user": user,
    }))
}

async fn api_setup_admin(
    State(state): State<AppState>,
    Json(req): Json<SetupAdminRequest>,
) -> impl IntoResponse {
    let dash = state.current_config().dashboard;
    if state.users.count() > 0 || !dash.admin_password.is_empty() || !dash.auth_token.is_empty() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Hệ thống đã có tài khoản Admin." })),
        )
            .into_response();
    }
    let created = match state.users.create_user(CreateUserRequest {
        username: req.username,
        email: req.email,
        full_name: if req.full_name.trim().is_empty() {
            "System Administrator".to_string()
        } else {
            req.full_name
        },
        role: "admin".to_string(),
        password: req.password,
        active: true,
    }) {
        Ok(u) => u,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response();
        }
    };
    let token = generate_session_token();
    let exp = chrono::Utc::now().timestamp() + 86400;
    sessions().insert(
        token.clone(),
        SessionInfo {
            user_id: Some(created.user_id.clone()),
            username: created.username.clone(),
            role: created.role.clone(),
            expires_at: exp,
        },
    );
    let cookie = format!("rusk_session={}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400", token);
    (
        StatusCode::CREATED,
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "status": "ok", "user": created })),
    )
        .into_response()
}

async fn api_login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<LoginRequest>,
) -> impl IntoResponse {
    let ip_key = peer.ip().to_string();
    let now = chrono::Utc::now().timestamp();
    if let Some(entry) = login_fails().get(&ip_key) {
        let (count, locked_until) = *entry.value();
        if count >= 5 && now < locked_until {
            let wait = locked_until - now;
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": format!("Tài khoản tạm khoá {}s do đăng nhập sai quá nhiều lần.", wait) })),
            )
                .into_response();
        }
    }

    let mut sess_info: Option<SessionInfo> = None;

    // 1. Check UserStore (OP_report-style PBKDF2 accounts)
    if let Some(pub_u) = state.users.authenticate(&req.username, &req.password) {
        sess_info = Some(SessionInfo {
            user_id: Some(pub_u.user_id),
            username: pub_u.username,
            role: pub_u.role,
            expires_at: now + 86400,
        });
    } else {
        // 2. Fallback to config.toml admin_password / auth_token
        let dash = state.current_config().dashboard;
        let pass_ok = !dash.admin_password.is_empty()
            && constant_eq(&req.username, &dash.admin_user)
            && constant_eq(&req.password, &dash.admin_password);
        let token_ok = !dash.auth_token.is_empty() && constant_eq(&req.password, &dash.auth_token);
        if pass_ok || token_ok {
            sess_info = Some(SessionInfo {
                user_id: None,
                username: dash.admin_user,
                role: "admin".to_string(),
                expires_at: now + 86400,
            });
        }
    }

    let Some(info) = sess_info else {
        state.audit.record(
            req.username.trim().to_string(),
            "guest",
            &ip_key,
            "LOGIN",
            "/api/login",
            "failed",
            "Invalid credentials or locked account",
        );
        let mut entry = login_fails().entry(ip_key.clone()).or_insert((0, 0));
        if now >= entry.1 && entry.0 >= 5 {
            entry.0 = 0;
        }
        entry.0 += 1;
        if entry.0 >= 5 {
            entry.1 = now + 300;
            warn!(ip = %ip_key, "Dashboard login locked for 5 minutes after repeated failures");
        }
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Sai tài khoản hoặc mật khẩu (hoặc tài khoản đã bị khoá)" })),
        )
            .into_response();
    };

    login_fails().remove(&ip_key);
    let token = generate_session_token();
    let role = info.role.clone();
    let uname = info.username.clone();
    state.audit.record(
        &uname,
        &role,
        &ip_key,
        "LOGIN",
        "/api/login",
        "success",
        "Dashboard login successful",
    );
    sessions().insert(token.clone(), info);
    let cookie = format!("rusk_session={}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400", token);
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "status": "ok", "username": uname, "role": role })),
    )
        .into_response()
}

async fn api_list_users(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ admin mới được quản lý tài khoản." }))).into_response();
    }
    Json(state.users.list_public()).into_response()
}

async fn api_create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateUserRequest>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ admin mới được tạo tài khoản." }))).into_response();
    }
    match state.users.create_user(req) {
        Ok(u) => (StatusCode::CREATED, Json(u)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ admin mới được sửa tài khoản." }))).into_response();
    }
    match state.users.update_user(&id, req) {
        Ok(u) => Json(u).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ admin mới được xoá tài khoản." }))).into_response();
    }
    let actor = current_session(&state, &headers).and_then(|s| s.user_id);
    match state.users.delete_user(&id, actor.as_deref()) {
        Ok(()) => Json(json!({ "deleted": true, "user_id": id })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordRequest>,
) -> impl IntoResponse {
    let Some(uid) = current_session(&state, &headers).and_then(|s| s.user_id) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Tài khoản này không hỗ trợ đổi mật khẩu qua UserStore." }))).into_response();
    };
    match state.users.change_own_password(&uid, &req.current_password, &req.new_password) {
        Ok(()) => Json(json!({ "changed": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_logout(headers: HeaderMap) -> impl IntoResponse {
    if let Some(tok) = extract_cookie(&headers, "rusk_session") {
        sessions().remove(tok);
    }
    let cookie = "rusk_session=; Path=/; HttpOnly; Max-Age=0".to_string();
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "status": "logged_out" })),
    )
}

async fn api_get_alerts(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.current_config().global.alerts)
}

async fn api_update_alerts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(alerts): Json<AlertConfig>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    let mut cfg = state.current_config();
    cfg.global.alerts = alerts.clone();
    if let Err(e) = save_config_with_backup(&state, &cfg) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    if let Ok(mut guard) = state.config.write() {
        *guard = cfg;
    }
    Json(alerts).into_response()
}

async fn api_test_alert(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    let alerts = state.current_config().global.alerts;
    if alerts.webhook_url.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Chưa nhập Webhook URL" }))).into_response();
    }
    send_webhook_alert(
        alerts,
        "Test Alert".to_string(),
        "Thông báo thử nghiệm từ Rusk Proxy Dashboard".to_string(),
        "info",
    );
    Json(json!({ "status": "sent" })).into_response()
}

async fn index() -> Response {
    // Allow hot-swapping dashboard UI without rebuilding/restarting when data/dashboard/index.html exists
    if let Ok(disk_html) = tokio::fs::read_to_string("data/dashboard/index.html").await {
        return (
            [(header::CACHE_CONTROL, "no-store")],
            Html(disk_html),
        )
            .into_response();
    }
    Html(INDEX_HTML).into_response()
}

async fn api_clear_events(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ tài khoản admin mới được xoá Security Events." }))).into_response();
    }
    let cleared = state.metrics.clear_events();
    Json(json!({ "status": "cleared", "cleared": cleared })).into_response()
}

async fn api_clear_logs(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ tài khoản admin mới được xoá Access Logs." }))).into_response();
    }
    let cleared = state.metrics.clear_logs();
    Json(json!({ "status": "cleared", "cleared": cleared })).into_response()
}

async fn api_overview(State(state): State<AppState>) -> Json<OverviewResponse> {
    let cfg = state.current_config();
    let backends = state.balancer.statuses();
    let backends_healthy: usize = backends.iter().map(|b| b.healthy_count).sum();
    let backends_total: usize = backends.iter().map(|b| b.total_count).sum();
    let waf = state.security.waf_config();
    let rl = state.security.rate_limit_config();
    let expiring_certs: Vec<_> = state
        .tls
        .list_certificates()
        .into_iter()
        .filter(|c| matches!(c.expiry_status.as_str(), "warning" | "critical" | "expired"))
        .collect();
    let recent_changes = state.audit.list(8);

    Json(OverviewResponse {
        metrics: state.metrics.snapshot(),
        listeners: cfg.listeners,
        routes: cfg.routes,
        backends_healthy,
        backends_total,
        active_bans: state.security.list_bans().len(),
        total_apps: state.apps.list().len(),
        expiring_certs,
        recent_changes,
        waf_enabled: waf.enabled,
        waf_mode: waf.mode,
        rate_limit_enabled: rl.enabled,
        acme_enabled: cfg.tls.acme.enabled,
    })
}

async fn api_routing_conflicts(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.current_config();
    let mut conflicts: Vec<serde_json::Value> = Vec::new();
    let mut seen_binds: std::collections::HashMap<String, String> = std::collections::HashMap::new();

    for l in &cfg.listeners {
        if let Some(prev) = seen_binds.insert(l.bind.clone(), l.name.clone()) {
            conflicts.push(json!({
                "severity": "error",
                "type": "duplicate_bind",
                "message": format!("Frontend '{}' và '{}' trùng địa chỉ bind '{}'", prev, l.name, l.bind)
            }));
        }
        let mut seen_conds: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (i, r) in l.use_backend_rules.iter().enumerate() {
            let cond_key = r.condition.trim().to_lowercase();
            if !seen_conds.insert(cond_key.clone()) {
                conflicts.push(json!({
                    "severity": "warning",
                    "type": "duplicate_condition",
                    "message": format!("Frontend '{}' rule #{} trùng điều kiện '{}'", l.name, i + 1, r.condition)
                }));
            }
            if !cfg.backends.iter().any(|b| b.name == r.backend) {
                conflicts.push(json!({
                    "severity": "error",
                    "type": "missing_backend",
                    "message": format!("Frontend '{}' rule #{} trỏ tới backend không tồn tại '{}'", l.name, i + 1, r.backend)
                }));
            }
        }
    }
    Json(json!({ "conflicts": conflicts, "count": conflicts.len() }))
}

async fn api_list_apps(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.apps.list())
}

async fn api_get_app(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    match state.apps.get(&id) {
        Some(a) => Json(a).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "Không tìm thấy ứng dụng" }))).into_response(),
    }
}

async fn api_create_app(State(state): State<AppState>, Json(input): Json<ApplicationInput>) -> impl IntoResponse {
    match state.apps.create(input) {
        Ok(a) => (StatusCode::CREATED, Json(a)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_update_app(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(input): Json<ApplicationInput>,
) -> impl IntoResponse {
    match state.apps.update(&id, input) {
        Ok(a) => Json(a).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_clone_app(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    match state.apps.clone_app(&id) {
        Ok(a) => (StatusCode::CREATED, Json(a)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_delete_app(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    match state.apps.delete(&id) {
        Ok(removed) => Json(json!({ "deleted": removed, "id": id })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_export_app(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    match state.apps.get(&id) {
        Some(a) => Json(json!([a])).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "Không tìm thấy ứng dụng" }))).into_response(),
    }
}

async fn api_import_apps(
    State(state): State<AppState>,
    Json(items): Json<Vec<ApplicationInput>>,
) -> impl IntoResponse {
    match state.apps.import_json(items) {
        Ok(created) => (StatusCode::CREATED, Json(json!({ "imported": created.len(), "apps": created }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_history(
    State(state): State<AppState>,
    Query(q): Query<HistoryQuery>,
) -> impl IntoResponse {
    let range = q.range.unwrap_or(60);
    Json(state.metrics.history(range))
}

async fn api_backends(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.balancer.statuses())
}

async fn api_events(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.metrics.recent_events(100))
}

async fn api_logs(
    State(state): State<AppState>,
    Query(filter): Query<LogFilterQuery>,
) -> impl IntoResponse {
    let limit = filter.limit.unwrap_or(150).min(300);
    let q = filter.q.unwrap_or_default().trim().to_lowercase();
    let st = filter.status.unwrap_or_default().trim().to_lowercase();

    let list: Vec<_> = state
        .metrics
        .recent_logs(300)
        .into_iter()
        .filter(|l| {
            let match_q = q.is_empty()
                || l.client_ip.to_lowercase().contains(&q)
                || l.path.to_lowercase().contains(&q)
                || l.host.to_lowercase().contains(&q)
                || l.backend.to_lowercase().contains(&q)
                || l.method.to_lowercase().contains(&q);
            let match_st = if st.is_empty() {
                true
            } else if st == "2xx" {
                (200..300).contains(&l.status)
            } else if st == "3xx" {
                (300..400).contains(&l.status)
            } else if st == "4xx" {
                (400..500).contains(&l.status)
            } else if st == "5xx" {
                (500..600).contains(&l.status)
            } else {
                l.status.to_string() == st
            };
            match_q && match_st
        })
        .take(limit)
        .collect();
    Json(list)
}

async fn api_export_logs(State(state): State<AppState>) -> impl IntoResponse {
    let logs = state.metrics.recent_logs(300);
    let mut csv = String::from("timestamp,client_ip,protocol,method,host,path,status,latency_ms,backend\n");
    for l in logs {
        csv.push_str(&format!(
            "{},{},{},{},{},\"{}\",{},{},\"{}\"\n",
            l.timestamp.to_rfc3339(),
            l.client_ip,
            l.protocol,
            l.method,
            l.host,
            l.path.replace('"', "'"),
            l.status,
            l.latency_ms,
            l.backend.replace('"', "'")
        ));
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"rusk-access-logs.csv\""),
        ],
        csv,
    )
}

async fn api_list_api_keys(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ admin mới được quản lý API Keys." }))).into_response();
    }
    Json(state.api_keys.list()).into_response()
}

async fn api_create_api_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateApiKeyRequest>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ admin mới được tạo API Key." }))).into_response();
    }
    match state.api_keys.create(req) {
        Ok((meta, raw_key)) => (
            StatusCode::CREATED,
            Json(json!({ "key": meta, "secret": raw_key })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_revoke_api_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ admin mới được thu hồi API Key." }))).into_response();
    }
    match state.api_keys.revoke(&id) {
        Ok(removed) => Json(json!({ "revoked": removed, "id": id })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_backup_export(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ admin mới được export backup." }))).into_response();
    }
    let config_toml = std::fs::read_to_string(&state.config_path).unwrap_or_default();
    let applications = state.apps.list();
    let bans = state.security.list_bans();
    Json(json!({
        "exported_at": chrono::Utc::now(),
        "config_toml": config_toml,
        "applications": applications,
        "bans": bans,
    }))
    .into_response()
}

async fn api_backup_restore(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(bundle): Json<BackupBundle>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ admin mới được restore backup." }))).into_response();
    }
    let parsed: Config = match toml::from_str(&bundle.config_toml) {
        Ok(c) => c,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": format!("config.toml không hợp lệ: {}", e) }))).into_response(),
    };
    if let Err(e) = save_config_with_backup(&state, &parsed) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response();
    }
    state.security.reload_config(&parsed.security);
    state.balancer.reload(&parsed.backends);
    state.tls.replace_bindings(&parsed.tls.bindings);
    if let Ok(mut g) = state.config.write() {
        *g = parsed;
    }
    let _ = state.listeners.reload_listeners(&state).await;
    let imported_apps = state.apps.import_json(bundle.applications).map(|v| v.len()).unwrap_or(0);
    Json(json!({
        "status": "restored",
        "apps_imported": imported_apps,
        "restart_required": false,
    }))
    .into_response()
}

async fn api_list_bans(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.security.list_bans())
}

async fn api_add_ban(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BanRequest>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    if req.ip.trim().parse::<std::net::IpAddr>().is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid IP address" })),
        )
            .into_response();
    }
    let entry = state.security.ban_ip(
        req.ip.trim().to_string(),
        req.reason,
        req.duration_secs,
        "manual".to_string(),
    );
    (StatusCode::CREATED, Json(entry)).into_response()
}

async fn api_remove_ban(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ip): Path<String>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    let removed = state.security.unban_ip(&ip);
    Json(json!({ "removed": removed, "ip": ip })).into_response()
}

async fn api_ip_stats(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.metrics.top_ips(50))
}

async fn api_get_geo_ban(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.security.ip_ban_config();
    Json(json!({
        "enabled": cfg.enabled,
        "allowlist": cfg.allowlist,
        "denylist": cfg.denylist,
        "blocked_countries": cfg.blocked_countries,
        "geoip_rules": cfg.geoip_rules,
        "geoip_mmdb_path": cfg.geoip_mmdb_path,
        "mmdb_loaded": state.security.mmdb_loaded(),
    }))
}

async fn api_update_geo_ban(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut cfg): Json<IpBanConfig>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    cfg.blocked_countries = cfg
        .blocked_countries
        .into_iter()
        .map(|c| c.trim().to_uppercase())
        .filter(|c| !c.is_empty())
        .collect();
    state.security.update_ip_ban_config(cfg.clone());
    let mut updated = state.current_config();
    updated.security.ip_ban = cfg.clone();
    if let Err(e) = save_config_with_backup(&state, &updated) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    if let Ok(mut guard) = state.config.write() {
        *guard = updated;
    }
    Json(cfg).into_response()
}

async fn api_get_routing(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.current_config();
    Json(RoutingPayload {
        listeners: cfg.listeners,
        routes: cfg.routes,
        backends: cfg.backends,
    })
}

async fn api_update_routing(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RoutingPayload>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    let old_cfg = state.current_config();
    let listeners_changed =
        serde_json::to_string(&old_cfg.listeners).ok() != serde_json::to_string(&payload.listeners).ok();
    let mut new_cfg = old_cfg;
    new_cfg.listeners = payload.listeners;
    new_cfg.routes = payload.routes;
    new_cfg.backends = payload.backends;

    if let Err(e) = save_config_with_backup(&state, &new_cfg) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    state.balancer.reload(&new_cfg.backends);
    if let Ok(mut guard) = state.config.write() {
        *guard = new_cfg;
    }
    let listener_reload = state.listeners.reload_listeners(&state).await;
    Json(json!({
        "status": "saved",
        "listeners_changed": listeners_changed,
        "listeners_reloaded": listener_reload.ok(),
        "restart_required": false,
    }))
    .into_response()
}

async fn api_get_acme(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.current_config();
    Json(json!({
        "config": cfg.tls.acme,
        "statuses": state.tls.list_acme_statuses(),
    }))
}

async fn api_update_acme(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(acme_cfg): Json<AcmeConfig>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    let mut new_cfg = state.current_config();
    new_cfg.tls.acme = acme_cfg.clone();
    if let Err(e) = save_config_with_backup(&state, &new_cfg) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    if let Ok(mut guard) = state.config.write() {
        *guard = new_cfg;
    }
    Json(json!({ "status": "saved", "config": acme_cfg })).into_response()
}

async fn api_issue_acme(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AcmeIssueRequest>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    let acme_cfg = state.current_config().tls.acme;
    if acme_cfg.email.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Hãy cấu hình email Let's Encrypt trước." })),
        )
            .into_response();
    }
    let domains: Vec<String> = if let Some(d) = req.domain.filter(|s| !s.trim().is_empty()) {
        vec![d.trim().to_string()]
    } else {
        acme_cfg.domains.clone()
    };
    if domains.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Chưa có domain nào trong cấu hình Let's Encrypt." })),
        )
            .into_response();
    }

    let tls = Arc::clone(&state.tls);
    let challenges = Arc::clone(&state.acme_challenges);
    let force = req.force;
    for domain in domains.clone() {
        let acme_cfg = acme_cfg.clone();
        let tls = Arc::clone(&tls);
        let challenges = Arc::clone(&challenges);
        tokio::spawn(async move {
            if let Err(e) = request_acme_cert_now(&acme_cfg, &domain, &tls, &challenges, force).await {
                error!(domain = %domain, error = %e, "Manual ACME issuance failed");
            }
        });
    }
    Json(json!({
        "status": "started",
        "domains": domains,
    }))
    .into_response()
}

async fn api_add_waf_exception(
    State(state): State<AppState>,
    Json(ex): Json<WafRuleException>,
) -> impl IntoResponse {
    if ex.rule.trim().is_empty() || ex.path_prefix.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Cần nhập rule và path_prefix." }))).into_response();
    }
    state.security.add_waf_rule_exception(ex.clone());
    let mut cfg = state.current_config();
    cfg.security.waf = state.security.waf_config();
    if let Err(e) = save_config_with_backup(&state, &cfg) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    if let Ok(mut g) = state.config.write() {
        *g = cfg;
    }
    (StatusCode::CREATED, Json(ex)).into_response()
}

async fn api_get_waf(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.security.waf_config())
}

async fn api_update_waf(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(cfg): Json<WafConfig>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    state.security.update_waf_config(cfg.clone());
    let mut updated = state.current_config();
    updated.security.waf = cfg.clone();
    if let Err(e) = save_config_with_backup(&state, &updated) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    if let Ok(mut c) = state.config.write() {
        *c = updated;
    }
    Json(cfg).into_response()
}

async fn api_get_rl(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.security.rate_limit_config())
}

async fn api_update_rl(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(cfg): Json<RateLimitConfig>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    state.security.update_rate_limit_config(cfg.clone());
    let mut updated = state.current_config();
    updated.security.rate_limit = cfg.clone();
    if let Err(e) = save_config_with_backup(&state, &updated) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    if let Ok(mut c) = state.config.write() {
        *c = updated;
    }
    Json(cfg).into_response()
}

async fn api_import_p12(
    State(state): State<AppState>,
    Json(req): Json<UploadP12Request>,
) -> impl IntoResponse {
    use base64::Engine;
    let cleaned = req.p12_base64.trim();
    let b64 = cleaned
        .split_once(",")
        .map(|(_, rest)| rest)
        .unwrap_or(cleaned);
    let p12_bytes = match base64::engine::general_purpose::STANDARD.decode(b64) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Base64 không hợp lệ: {}", e) })),
            )
                .into_response();
        }
    };
    match state
        .tls
        .import_p12_bytes(&req.domain, &p12_bytes, &req.password)
    {
        Ok(info) => (StatusCode::CREATED, Json(info)).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_list_tls_bindings(State(state): State<AppState>) -> impl IntoResponse {
    let mut list: Vec<_> = state
        .tls
        .list_bindings()
        .into_iter()
        .map(|(domain, cert_domain)| json!({ "domain": domain, "cert_domain": cert_domain }))
        .collect();
    list.sort_by(|a, b| a["domain"].as_str().cmp(&b["domain"].as_str()));
    Json(list)
}

async fn api_set_tls_binding(
    State(state): State<AppState>,
    Json(req): Json<BindCertRequest>,
) -> impl IntoResponse {
    let domain = req.domain.trim().to_lowercase();
    let cert_domain = req.cert_domain.trim().to_lowercase();
    if domain.is_empty() || cert_domain.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Cần nhập cả domain và chứng chỉ." }))).into_response();
    }
    if let Err(e) = state.tls.set_binding(&domain, &cert_domain) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response();
    }
    let mut cfg = state.current_config();
    cfg.tls.bindings.insert(domain.clone(), cert_domain.clone());
    if let Err(e) = save_config_with_backup(&state, &cfg) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    if let Ok(mut g) = state.config.write() {
        *g = cfg;
    }
    (StatusCode::CREATED, Json(json!({ "domain": domain, "cert_domain": cert_domain }))).into_response()
}

async fn api_delete_tls_binding(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> impl IntoResponse {
    let removed = state.tls.remove_binding(&domain);
    let mut cfg = state.current_config();
    let removed_cfg = cfg.tls.bindings.remove(&domain.to_lowercase()).is_some();
    if removed_cfg {
        let _ = save_config_with_backup(&state, &cfg);
        if let Ok(mut g) = state.config.write() {
            *g = cfg;
        }
    }
    Json(json!({ "removed": removed || removed_cfg, "domain": domain })).into_response()
}

async fn api_list_tls(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.tls.list_certificates())
}

async fn api_upload_tls(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UploadCertRequest>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    match state
        .tls
        .load_manual_pem_strings(&req.domain, &req.cert_pem, &req.key_pem)
    {
        Ok(()) => (
            StatusCode::CREATED,
            Json(json!({ "status": "ok", "domain": req.domain })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_delete_tls(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(domain): Path<String>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    let removed = state.tls.remove_certificate(&domain);
    // Also clean from config.toml (tls.acme.domains & tls.certificates) so it won't reload on restart
    let mut cfg = state.current_config();
    let d_low = domain.to_lowercase();
    let before_acme = cfg.tls.acme.domains.len();
    let before_manual = cfg.tls.certificates.len();
    cfg.tls.acme.domains.retain(|d| d.to_lowercase() != d_low);
    cfg.tls.certificates.retain(|c| c.domain.to_lowercase() != d_low);
    let config_changed = cfg.tls.acme.domains.len() != before_acme
        || cfg.tls.certificates.len() != before_manual;
    if config_changed {
        let _ = save_config_with_backup(&state, &cfg);
        if let Ok(mut g) = state.config.write() {
            *g = cfg;
        }
    }
    Json(json!({ "removed": removed || config_changed, "domain": domain })).into_response()
}

async fn api_purge_expired_tls(State(state): State<AppState>) -> impl IntoResponse {
    let removed = state.tls.remove_expired_certificates();
    if !removed.is_empty() {
        let mut cfg = state.current_config();
        let lower: std::collections::HashSet<String> =
            removed.iter().map(|d| d.to_lowercase()).collect();
        cfg.tls.acme.domains.retain(|d| !lower.contains(&d.to_lowercase()));
        cfg.tls.certificates.retain(|c| !lower.contains(&c.domain.to_lowercase()));
        let _ = save_config_with_backup(&state, &cfg);
        if let Ok(mut g) = state.config.write() {
            *g = cfg;
        }
    }
    Json(json!({ "removed": removed, "count": removed.len() })).into_response()
}

async fn api_get_settings(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.current_config();
    Json(json!({
        "dashboard_bind": cfg.dashboard.bind,
        "admin_user": cfg.dashboard.admin_user,
        "admin_password_set": !cfg.dashboard.admin_password.is_empty(),
        "auth_token_set": !cfg.dashboard.auth_token.is_empty(),
        "max_body_bytes": cfg.global.max_body_bytes,
        "request_timeout_secs": cfg.global.request_timeout_secs,
        "header_timeout_secs": cfg.global.header_timeout_secs,
        "trust_x_forwarded_for": cfg.global.trust_x_forwarded_for,
        "enable_hsts": cfg.global.enable_hsts,
        "enable_gzip": cfg.global.enable_gzip,
        "cache_enabled": cfg.global.cache_enabled,
        "cache_ttl_secs": cfg.global.cache_ttl_secs,
        "ban_store_path": cfg.global.ban_store_path,
        "auto_self_signed": cfg.tls.auto_self_signed,
        "acme_cache_dir": cfg.tls.acme_cache_dir,
        "oidc_enabled": cfg.dashboard.oidc.enabled,
        "oidc_issuer_url": cfg.dashboard.oidc.issuer_url,
        "oidc_client_id": cfg.dashboard.oidc.client_id,
        "oidc_client_secret_set": !cfg.dashboard.oidc.client_secret.is_empty(),
        "oidc_redirect_url": cfg.dashboard.oidc.redirect_url,
        "oidc_allowed_domains": cfg.dashboard.oidc.allowed_domains,
    }))
}

async fn api_update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SettingsUpdateRequest>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Chỉ tài khoản admin mới được thay đổi cấu hình hệ thống." })),
        )
            .into_response();
    }
    let mut cfg = state.current_config();
    let old_bind = cfg.dashboard.bind.clone();

    if let Some(v) = req.dashboard_bind.filter(|s| !s.trim().is_empty()) {
        cfg.dashboard.bind = v.trim().to_string();
    }
    if let Some(v) = req.admin_user.filter(|s| !s.trim().is_empty()) {
        cfg.dashboard.admin_user = v.trim().to_string();
    }
    if let Some(v) = req.admin_password.filter(|s| !s.is_empty()) {
        cfg.dashboard.admin_password = v;
    }
    if let Some(v) = req.auth_token.filter(|s| !s.is_empty()) {
        cfg.dashboard.auth_token = v;
    }
    if let Some(v) = req.max_body_bytes {
        cfg.global.max_body_bytes = v;
    }
    if let Some(v) = req.request_timeout_secs {
        cfg.global.request_timeout_secs = v.max(1);
    }
    if let Some(v) = req.header_timeout_secs {
        cfg.global.header_timeout_secs = v.max(1);
    }
    if let Some(v) = req.trust_x_forwarded_for {
        cfg.global.trust_x_forwarded_for = v;
    }
    if let Some(v) = req.enable_hsts {
        cfg.global.enable_hsts = v;
    }
    if let Some(v) = req.enable_gzip {
        cfg.global.enable_gzip = v;
    }
    if let Some(v) = req.cache_enabled {
        cfg.global.cache_enabled = v;
    }
    if let Some(v) = req.cache_ttl_secs {
        cfg.global.cache_ttl_secs = v.max(1);
    }
    if let Some(v) = req.ban_store_path.filter(|s| !s.trim().is_empty()) {
        cfg.global.ban_store_path = v.trim().to_string();
    }
    if let Some(v) = req.auto_self_signed {
        cfg.tls.auto_self_signed = v;
    }
    if let Some(v) = req.acme_cache_dir.filter(|s| !s.trim().is_empty()) {
        cfg.tls.acme_cache_dir = v.trim().to_string();
    }
    if let Some(v) = req.oidc_enabled {
        cfg.dashboard.oidc.enabled = v;
    }
    if let Some(v) = req.oidc_issuer_url {
        cfg.dashboard.oidc.issuer_url = v.trim().to_string();
    }
    if let Some(v) = req.oidc_client_id {
        cfg.dashboard.oidc.client_id = v.trim().to_string();
    }
    if let Some(v) = req.oidc_client_secret.filter(|s| !s.is_empty()) {
        cfg.dashboard.oidc.client_secret = v;
    }
    if let Some(v) = req.oidc_redirect_url {
        cfg.dashboard.oidc.redirect_url = v.trim().to_string();
    }
    if let Some(v) = req.oidc_allowed_domains {
        cfg.dashboard.oidc.allowed_domains = v;
    }

    let restart_required = old_bind != cfg.dashboard.bind;
    if let Err(e) = save_config_with_backup(&state, &cfg) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response();
    }
    if let Ok(mut guard) = state.config.write() {
        *guard = cfg;
    }
    Json(json!({
        "status": "saved",
        "restart_required": restart_required,
    }))
    .into_response()
}

async fn api_get_raw_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RawConfigQuery>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Chỉ tài khoản admin mới được xem/export config.toml thô." })),
        )
            .into_response();
    }
    let content = std::fs::read_to_string(&state.config_path).unwrap_or_default();
    let is_dl = q.download.as_deref() == Some("1") || q.download.as_deref() == Some("true");
    if is_dl {
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/toml; charset=utf-8"),
                (header::CONTENT_DISPOSITION, "attachment; filename=\"config.toml\""),
            ],
            content,
        )
            .into_response();
    }
    Json(json!({
        "path": state.config_path.display().to_string(),
        "content": content,
    }))
    .into_response()
}

async fn api_put_raw_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RawConfigUpdateRequest>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Chỉ tài khoản admin mới được ghi đè config.toml." })),
        )
            .into_response();
    }
    let parsed: Config = match toml::from_str(&req.content) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Lỗi cú pháp TOML: {}", e) })),
            )
                .into_response();
        }
    };
    if let Err(e) = parsed.validate() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("Cấu hình không hợp lệ: {}", e) })),
        )
            .into_response();
    }
    if state.config_path.exists() {
        let _ = audit::backup_config_file(&state.config_path, &backup_dir());
    }
    if let Err(e) = std::fs::write(&state.config_path, &req.content) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    state.security.reload_config(&parsed.security);
    state.balancer.reload(&parsed.backends);
    state.tls.replace_bindings(&parsed.tls.bindings);
    if let Ok(mut guard) = state.config.write() {
        *guard = parsed;
    }
    let _ = state.listeners.reload_listeners(&state).await;
    info!("Raw config.toml updated and reloaded from dashboard");
    Json(json!({ "status": "saved", "restart_required": false })).into_response()
}

async fn api_get_config(State(state): State<AppState>) -> impl IntoResponse {
    let mut safe = state.current_config();
    if !safe.dashboard.admin_password.is_empty() {
        safe.dashboard.admin_password = "***REDACTED***".to_string();
    }
    if !safe.dashboard.auth_token.is_empty() {
        safe.dashboard.auth_token = "***REDACTED***".to_string();
    }
    if !safe.dashboard.oidc.client_secret.is_empty() {
        safe.dashboard.oidc.client_secret = "***REDACTED***".to_string();
    }
    Json(safe)
}

async fn api_list_proposals(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.approvals.list())
}

async fn api_create_proposal(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateProposalRequest>,
) -> impl IntoResponse {
    let author = current_session(&state, &headers)
        .map(|s| s.username)
        .unwrap_or_else(|| "local-dev".to_string());
    match state.approvals.create(author, req) {
        Ok(p) => (StatusCode::CREATED, Json(p)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_approve_proposal(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ admin mới được duyệt proposal." }))).into_response();
    }
    let reviewer = current_session(&state, &headers)
        .map(|s| s.username)
        .unwrap_or_else(|| "admin".to_string());
    let proposal = match state.approvals.mark_reviewed(&id, reviewer, "approved") {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    if let Ok(parsed) = toml::from_str::<Config>(&proposal.config_toml) {
        if save_config_with_backup(&state, &parsed).is_ok() {
            state.security.reload_config(&parsed.security);
            state.balancer.reload(&parsed.backends);
            state.tls.replace_bindings(&parsed.tls.bindings);
            if let Ok(mut g) = state.config.write() {
                *g = parsed;
            }
            let _ = state.listeners.reload_listeners(&state).await;
        }
    }
    Json(json!({ "status": "approved_and_deployed", "proposal": proposal })).into_response()
}

async fn api_reject_proposal(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ admin mới được từ chối proposal." }))).into_response();
    }
    let reviewer = current_session(&state, &headers)
        .map(|s| s.username)
        .unwrap_or_else(|| "admin".to_string());
    match state.approvals.mark_reviewed(&id, reviewer, "rejected") {
        Ok(p) => Json(p).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_reload_config(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    match Config::load(&state.config_path) {
        Ok(new_cfg) => {
            state.security.reload_config(&new_cfg.security);
            state.balancer.reload(&new_cfg.backends);
            state.tls.replace_bindings(&new_cfg.tls.bindings);
            if let Ok(mut guard) = state.config.write() {
                *guard = new_cfg;
            }
            let (started, stopped) = state.listeners.reload_listeners(&state).await.unwrap_or((0, 0));
            info!(started = started, stopped = stopped, "Configuration reloaded from {}", state.config_path.display());
            Json(json!({ "status": "reloaded", "listeners_started": started, "listeners_stopped": stopped })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_import_preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ImportPreviewRequest>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    let result = importer::parse_config(&req.content, &req.format);
    Json(result).into_response()
}

async fn api_import_apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ImportApplyRequest>,
) -> impl IntoResponse {
    if !check_auth(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response();
    }
    let parsed = importer::parse_config(&req.content, &req.format);
    if parsed.listeners.is_empty() && parsed.backends.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Không có frontend/backend hợp lệ để import", "warnings": parsed.warnings })),
        )
            .into_response();
    }

    let mut cfg = state.current_config();
    if req.mode.eq_ignore_ascii_case("replace") {
        cfg.listeners = parsed.listeners.clone();
        cfg.backends = parsed.backends.clone();
        cfg.routes.clear();
    } else {
        for b in parsed.backends.clone() {
            cfg.backends.retain(|existing| existing.name != b.name);
            cfg.backends.push(b);
        }
        for l in parsed.listeners.clone() {
            cfg.listeners.retain(|existing| existing.name != l.name);
            cfg.listeners.push(l);
        }
    }

    if let Err(e) = save_config_with_backup(&state, &cfg) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string(), "warnings": parsed.warnings })),
        )
            .into_response();
    }
    state.balancer.reload(&cfg.backends);
    if let Ok(mut guard) = state.config.write() {
        *guard = cfg;
    }
    let _ = state.listeners.reload_listeners(&state).await;

    Json(json!({
        "status": "imported",
        "format": parsed.format,
        "mode": req.mode,
        "listeners_imported": parsed.listeners.len(),
        "backends_imported": parsed.backends.len(),
        "warnings": parsed.warnings,
        "restart_required": false,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct FirmwareConfigRequest {
    manifest_url: String,
    channel: String,
    package_kind: String,
}

#[derive(Deserialize)]
struct FirmwareUpdateRequest {
    #[serde(default)]
    kind: Option<String>,
}

async fn api_firmware_status(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.current_config().firmware;
    Json(json!({
        "config": cfg,
        "status": state.firmware.status(),
    }))
}

async fn api_firmware_save_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FirmwareConfigRequest>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ tài khoản admin mới được cấu hình Firmware." }))).into_response();
    }
    let mut cfg = state.current_config();
    cfg.firmware.manifest_url = req.manifest_url.trim().to_string();
    cfg.firmware.channel = match req.channel.trim().to_lowercase().as_str() {
        "beta" => "beta".to_string(),
        _ => "stable".to_string(),
    };
    cfg.firmware.package_kind = match req.package_kind.trim().to_lowercase().as_str() {
        "deb" => "deb".to_string(),
        "rpm" => "rpm".to_string(),
        "bin" => "bin".to_string(),
        _ => "auto".to_string(),
    };
    if let Err(e) = save_config_with_backup(&state, &cfg) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response();
    }
    if let Ok(mut g) = state.config.write() {
        *g = cfg;
    }
    Json(json!({ "status": "saved" })).into_response()
}

async fn api_firmware_check(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.current_config().firmware;
    match state.firmware.check_updates(&cfg).await {
        Ok(st) => Json(st).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_firmware_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FirmwareUpdateRequest>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Chỉ tài khoản admin mới được chạy cập nhật Firmware." }))).into_response();
    }
    let cfg = state.current_config().firmware;
    let kind = req.kind.as_deref().unwrap_or(&cfg.package_kind);
    match state.firmware.queue_update(Some(kind)) {
        Ok(payload) => {
            info!(version = %payload["version"], kind = %payload["kind"], "Firmware update queued via update.req");
            Json(json!({
                "status": "queued",
                "request": payload,
                "message": "Đã gửi yêu cầu cập nhật cho rusk-proxy-updater.service. Đang theo dõi log..."
            })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_firmware_log(State(state): State<AppState>) -> impl IntoResponse {
    let (log, pending) = state.firmware.read_log();
    Json(json!({ "log": log, "pending": pending }))
}

// ============================================================================
// Standalone Internet Control / Egress APIs
// ============================================================================

#[derive(Deserialize)]
struct EgressLogQuery {
    q: Option<String>,
    action: Option<String>,
    limit: Option<usize>,
}

async fn api_egress_status(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.egress.status_summary())
}

async fn api_egress_get_config(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.egress.config())
}

async fn api_egress_save_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(next_egress): Json<crate::egress::EgressConfig>,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Chỉ tài khoản admin mới được cấu hình Kiểm soát Internet." })),
        )
            .into_response();
    }
    if next_egress.proxy_enabled && next_egress.proxy_bind.parse::<SocketAddr>().is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("proxy_bind không hợp lệ: {}", next_egress.proxy_bind) })),
        )
            .into_response();
    }
    if next_egress.dns_enabled && next_egress.dns_bind.parse::<SocketAddr>().is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("dns_bind không hợp lệ: {}", next_egress.dns_bind) })),
        )
            .into_response();
    }
    let mut cfg = state.current_config();
    cfg.egress = next_egress.clone();
    if let Err(e) = save_config_with_backup(&state, &cfg) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response();
    }
    if let Ok(mut g) = state.config.write() {
        *g = cfg;
    }
    if let Err(e) = state.egress.apply_config(&next_egress).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    Json(json!({ "status": "saved", "summary": state.egress.status_summary() })).into_response()
}

async fn api_egress_devices(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.egress.list_device_stats())
}

async fn api_egress_logs(
    State(state): State<AppState>,
    Query(q): Query<EgressLogQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(200).min(500);
    Json(state.egress.list_logs(q.q.as_deref(), q.action.as_deref(), limit))
}

async fn api_egress_clear_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !require_admin(&state, &headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Chỉ tài khoản admin mới được xoá log Internet." })),
        )
            .into_response();
    }
    let cleared = state.egress.clear_logs();
    Json(json!({ "status": "cleared", "cleared": cleared })).into_response()
}
