use crate::audit;
use crate::config::{Config, SyncConfig};
use crate::state::AppState;
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http_body_util::{BodyExt, Empty};
use hyper::header::{AUTHORIZATION, USER_AGENT};
use hyper::Request;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use ring::digest::{Context as ShaContext, SHA256};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::process::Command;
use tracing::{error, info, warn};

const SYNC_REPO_DIR: &str = "data/sync/repo";
const BACKUP_DIR: &str = "data/backups";
const MAX_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024; // 128 MiB limit for binary download

#[derive(Debug, Clone, Serialize)]
pub struct SyncStatus {
    pub running: bool,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_sync_source: String,
    pub last_sync_ok: Option<bool>,
    pub last_sync_message: String,
    pub last_config_sha256: String,
    pub total_syncs: u64,
    pub last_binary_update_at: Option<DateTime<Utc>>,
    pub last_binary_message: String,
}

impl Default for SyncStatus {
    fn default() -> Self {
        Self {
            running: false,
            last_sync_at: None,
            last_sync_source: String::new(),
            last_sync_ok: None,
            last_sync_message: "Chưa thực hiện đồng bộ lần nào.".to_string(),
            last_config_sha256: String::new(),
            total_syncs: 0,
            last_binary_update_at: None,
            last_binary_message: String::new(),
        }
    }
}

#[derive(Clone, Default)]
pub struct SyncManager {
    inner: Arc<RwLock<SyncStatus>>,
}

impl SyncManager {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(SyncStatus::default())),
        }
    }

    pub fn status(&self) -> SyncStatus {
        self.inner.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn set_running(&self, flag: bool) {
        if let Ok(mut g) = self.inner.write() {
            g.running = flag;
        }
    }

    fn record_sync(&self, source: &str, ok: bool, message: String, sha256: Option<String>) {
        if let Ok(mut g) = self.inner.write() {
            g.running = false;
            g.last_sync_at = Some(Utc::now());
            g.last_sync_source = source.to_string();
            g.last_sync_ok = Some(ok);
            g.last_sync_message = message;
            if let Some(h) = sha256 {
                g.last_config_sha256 = h;
            }
            if ok {
                g.total_syncs += 1;
            }
        }
    }

    fn record_binary_update(&self, message: String) {
        if let Ok(mut g) = self.inner.write() {
            g.running = false;
            g.last_binary_update_at = Some(Utc::now());
            g.last_binary_message = message;
        }
    }
}

#[derive(Deserialize)]
struct PeerExportBundle {
    config_toml: String,
    #[serde(default)]
    applications: Option<Vec<crate::apps::ApplicationInput>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncResult {
    pub status: String,
    pub source: String,
    pub changed: bool,
    pub sha256: String,
    pub apps_imported: usize,
    pub message: String,
    pub restart_required: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BinaryUpdateResult {
    pub status: String,
    pub mode: String,
    pub sha256: String,
    pub exe_path: String,
    pub message: String,
    pub restarting: bool,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut ctx = ShaContext::new(&SHA256);
    ctx.update(data);
    let digest = ctx.finish();
    let mut out = String::with_capacity(digest.as_ref().len() * 2);
    for b in digest.as_ref() {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn validate_http_url(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{} không được để trống.", label);
    }
    let lower = trimmed.to_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        bail!("{} phải bắt đầu bằng http:// hoặc https://", label);
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

fn validate_relative_path(raw: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(PathBuf::from("config.toml"));
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        bail!("git_config_path phải là đường dẫn tương đối trong repo.");
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            bail!("git_config_path không được chứa '..' hoặc đường dẫn gốc.");
        }
    }
    Ok(p.to_path_buf())
}

async fn http_get_bytes(url: &str, bearer_token: Option<&str>, timeout_secs: u64) -> Result<Bytes> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let https = HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(provider)
        .expect("valid TLS provider")
        .https_or_http()
        .enable_http1()
        .build();
    let client: Client<_, Empty<Bytes>> = Client::builder(TokioExecutor::new()).build(https);

    let mut req = Request::builder()
        .method("GET")
        .uri(url)
        .header(USER_AGENT, "rusk-proxy-sync/0.1");
    if let Some(tok) = bearer_token {
        let t = tok.trim();
        if !t.is_empty() {
            req = req.header(AUTHORIZATION, format!("Bearer {}", t));
        }
    }
    let req = req.body(Empty::new()).context("Không tạo được HTTP request")?;
    let resp = tokio::time::timeout(Duration::from_secs(timeout_secs), client.request(req))
        .await
        .context("Hết thời gian kết nối khi tải từ nguồn sync")?
        .context("Lỗi kết nối tới nguồn sync")?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.into_body().collect().await.ok().map(|c| c.to_bytes()).unwrap_or_default();
        let snippet = String::from_utf8_lossy(&body);
        bail!("Nguồn sync trả mã HTTP {}: {}", status.as_u16(), snippet.chars().take(200).collect::<String>());
    }
    let bytes = resp
        .into_body()
        .collect()
        .await
        .context("Lỗi đọc dữ liệu từ nguồn sync")?
        .to_bytes();
    if bytes.len() > MAX_DOWNLOAD_BYTES {
        bail!("Dữ liệu tải về vượt giới hạn {} MB", MAX_DOWNLOAD_BYTES / (1024 * 1024));
    }
    Ok(bytes)
}

fn apply_config_toml(
    state: &AppState,
    raw_toml: &str,
    preserve_local_dashboard: bool,
    apps_json: Option<Vec<crate::apps::ApplicationInput>>,
    source: &str,
) -> Result<SyncResult> {
    let mut next_cfg: Config =
        toml::from_str(raw_toml).context("Cấu hình tải về không phải TOML hợp lệ")?;

    let current = state.current_config();
    if preserve_local_dashboard {
        next_cfg.dashboard = current.dashboard.clone();
    }
    // Never overwrite local sync credentials from remote config
    next_cfg.sync = current.sync.clone();

    next_cfg.validate().context("Cấu hình tải về không hợp lệ")?;

    let serialized = toml::to_string_pretty(&next_cfg).context("Không thể serialize TOML")?;
    let new_hash = sha256_hex(serialized.as_bytes());
    let current_toml = std::fs::read_to_string(&state.config_path).unwrap_or_default();
    let old_hash = sha256_hex(current_toml.as_bytes());
    let listeners_changed = serde_json::to_string(&next_cfg.listeners).ok()
        != serde_json::to_string(&current.listeners).ok();

    let mut apps_imported = 0usize;
    if let Some(apps_val) = apps_json {
        if let Ok(list) = state.apps.import_json(apps_val) {
            apps_imported = list.len();
        }
    }

    let changed = new_hash != old_hash;
    if changed {
        let _ = audit::backup_config_file(&state.config_path, Path::new(BACKUP_DIR));
        next_cfg.save(&state.config_path)?;
        state.security.reload_config(&next_cfg.security);
        state.balancer.reload(&next_cfg.backends);
        state.tls.replace_bindings(&next_cfg.tls.bindings);
        if let Ok(mut guard) = state.config.write() {
            *guard = next_cfg;
        }
    }

    let message = if changed {
        if listeners_changed {
            format!("Đã cập nhật cấu hình từ {} (đã backup bản cũ). Cần restart để áp dụng listener mới.", source)
        } else {
            format!("Đã cập nhật & hot-reload cấu hình từ {} (đã backup bản cũ).", source)
        }
    } else {
        format!("Cấu hình đã khớp mới nhất với {} (không có thay đổi).", source)
    };

    state.sync.record_sync(source, true, message.clone(), Some(new_hash.clone()));
    info!(source = %source, changed = changed, apps = apps_imported, "Config sync completed");

    Ok(SyncResult {
        status: "ok".to_string(),
        source: source.to_string(),
        changed,
        sha256: new_hash,
        apps_imported,
        message,
        restart_required: changed && listeners_changed,
    })
}

pub async fn pull_config_from_peer(state: &AppState, cfg: &SyncConfig) -> Result<SyncResult> {
    let base_url = validate_http_url(&cfg.peer_url, "Peer URL")?;
    let endpoint = if base_url.ends_with("/api/backup/export") {
        base_url
    } else {
        format!("{}/api/backup/export", base_url)
    };
    state.sync.set_running(true);
    let token = if cfg.peer_api_key.trim().is_empty() {
        None
    } else {
        Some(cfg.peer_api_key.as_str())
    };
    let bytes = match http_get_bytes(&endpoint, token, 30).await {
        Ok(b) => b,
        Err(e) => {
            state.sync.record_sync("peer", false, e.to_string(), None);
            return Err(e);
        }
    };
    let bundle: PeerExportBundle = match serde_json::from_slice(&bytes) {
        Ok(b) => b,
        Err(e) => {
            let err = anyhow::anyhow!("Phản hồi từ Peer không đúng định dạng backup bundle: {}", e);
            state.sync.record_sync("peer", false, err.to_string(), None);
            return Err(err);
        }
    };
    let apps = if cfg.sync_applications {
        bundle.applications
    } else {
        None
    };
    match apply_config_toml(state, &bundle.config_toml, cfg.preserve_local_dashboard, apps, "peer") {
        Ok(res) => Ok(res),
        Err(e) => {
            state.sync.record_sync("peer", false, e.to_string(), None);
            Err(e)
        }
    }
}

fn inject_git_token(repo_url: &str, token: &str) -> String {
    let tok = token.trim();
    if tok.is_empty() {
        return repo_url.to_string();
    }
    if let Some(rest) = repo_url.strip_prefix("https://") {
        if !rest.contains('@') {
            return format!("https://oauth2:{}@{}", tok, rest);
        }
    }
    repo_url.to_string()
}

pub async fn pull_config_from_git(state: &AppState, cfg: &SyncConfig) -> Result<SyncResult> {
    let repo_url = cfg.git_repo_url.trim();
    if repo_url.is_empty() {
        bail!("Chưa cấu hình Git Repo URL.");
    }
    if !(repo_url.starts_with("https://")
        || repo_url.starts_with("http://")
        || repo_url.starts_with("git@")
        || repo_url.starts_with("ssh://")
        || repo_url.starts_with("file://"))
    {
        bail!("Git Repo URL không hợp lệ (hỗ trợ https://, http://, git@, ssh://, file://).");
    }
    let branch = if cfg.git_branch.trim().is_empty() {
        "main"
    } else {
        cfg.git_branch.trim()
    };
    let rel_path = validate_relative_path(&cfg.git_config_path)?;
    let repo_dir = PathBuf::from(SYNC_REPO_DIR);
    let authed_url = inject_git_token(repo_url, &cfg.git_token);

    state.sync.set_running(true);
    let git_step: Result<String> = async {
        if repo_dir.join(".git").exists() {
            let out = Command::new("git")
                .args(["-C", SYNC_REPO_DIR, "fetch", "--depth", "1", "origin", branch])
                .env("GIT_TERMINAL_PROMPT", "0")
                .output()
                .await
                .context("Không chạy được lệnh git (hãy cài git trên server)")?;
            if !out.status.success() {
                bail!("git fetch thất bại: {}", String::from_utf8_lossy(&out.stderr).trim());
            }
            let out2 = Command::new("git")
                .args(["-C", SYNC_REPO_DIR, "reset", "--hard", "FETCH_HEAD"])
                .output()
                .await
                .context("Không chạy được git reset")?;
            if !out2.status.success() {
                bail!("git reset thất bại: {}", String::from_utf8_lossy(&out2.stderr).trim());
            }
        } else {
            if let Some(parent) = repo_dir.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let out = Command::new("git")
                .args([
                    "clone",
                    "--depth",
                    "1",
                    "--branch",
                    branch,
                    &authed_url,
                    SYNC_REPO_DIR,
                ])
                .env("GIT_TERMINAL_PROMPT", "0")
                .output()
                .await
                .context("Không chạy được lệnh git (hãy cài git trên server)")?;
            if !out.status.success() {
                // Scrub token from error message if present
                let mut msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
                if !cfg.git_token.trim().is_empty() {
                    msg = msg.replace(cfg.git_token.trim(), "***");
                }
                bail!("git clone thất bại: {}", msg);
            }
        }
        let target = repo_dir.join(&rel_path);
        std::fs::read_to_string(&target)
            .with_context(|| format!("Không tìm thấy file '{}' trong repo Git", rel_path.display()))
    }
    .await;

    let raw_toml = match git_step {
        Ok(s) => s,
        Err(e) => {
            state.sync.record_sync("git", false, e.to_string(), None);
            return Err(e);
        }
    };

    match apply_config_toml(state, &raw_toml, cfg.preserve_local_dashboard, None, "git") {
        Ok(res) => Ok(res),
        Err(e) => {
            state.sync.record_sync("git", false, e.to_string(), None);
            Err(e)
        }
    }
}

fn atomic_replace_binary(new_bytes: &[u8], expected_sha256: &str) -> Result<(String, PathBuf)> {
    let actual_sha = sha256_hex(new_bytes);
    let expected = expected_sha256.trim().to_lowercase();
    if !expected.is_empty() && actual_sha != expected {
        bail!(
            "SHA-256 không khớp! Mong đợi: {}, thực tế: {}",
            expected,
            actual_sha
        );
    }
    if new_bytes.len() < 1024 * 100 {
        bail!("File binary quá nhỏ ({} bytes) — huỷ cập nhật để đảm bảo an toàn.", new_bytes.len());
    }

    let exe_path = std::env::current_exe().context("Không xác định được đường dẫn binary hiện tại")?;
    let tmp_path = exe_path.with_extension("new");
    let bak_path = exe_path.with_extension("bak");

    std::fs::write(&tmp_path, new_bytes)
        .with_context(|| format!("Không ghi được file tạm {} (kiểm tra quyền ghi)", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(&tmp_path, perms)?;
    }

    let _ = std::fs::copy(&exe_path, &bak_path);
    std::fs::rename(&tmp_path, &exe_path)
        .with_context(|| format!("Không thể thay thế binary {}", exe_path.display()))?;

    Ok((actual_sha, exe_path))
}

pub async fn update_binary_from_url(
    state: &AppState,
    url: &str,
    expected_sha256: &str,
    auto_restart: bool,
) -> Result<BinaryUpdateResult> {
    let clean_url = validate_http_url(url, "Binary Update URL")?;
    state.sync.set_running(true);
    let bytes = match http_get_bytes(&clean_url, None, 180).await {
        Ok(b) => b,
        Err(e) => {
            state.sync.record_binary_update(format!("Lỗi tải binary: {}", e));
            return Err(e);
        }
    };
    let (sha, exe_path) = match atomic_replace_binary(&bytes, expected_sha256) {
        Ok(v) => v,
        Err(e) => {
            state.sync.record_binary_update(format!("Lỗi thay binary: {}", e));
            return Err(e);
        }
    };
    let msg = if auto_restart {
        format!("Đã cập nhật binary {} (SHA-256: {}...). Đang thoát để systemd khởi động lại.", exe_path.display(), &sha[..12])
    } else {
        format!("Đã cập nhật binary {} (SHA-256: {}...). Hãy restart service để áp dụng.", exe_path.display(), &sha[..12])
    };
    state.sync.record_binary_update(msg.clone());
    info!(exe = %exe_path.display(), sha256 = %sha, auto_restart = auto_restart, "Binary updated");
    if auto_restart {
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(800)).await;
            std::process::exit(0);
        });
    }
    Ok(BinaryUpdateResult {
        status: "updated".to_string(),
        mode: "url".to_string(),
        sha256: sha,
        exe_path: exe_path.display().to_string(),
        message: msg,
        restarting: auto_restart,
    })
}

pub async fn update_binary_from_git_source(
    state: &AppState,
    source_dir: &str,
    branch: &str,
    auto_restart: bool,
) -> Result<BinaryUpdateResult> {
    let dir = source_dir.trim();
    if dir.is_empty() {
        bail!("Chưa cấu hình thư mục source Git (binary_source_dir).");
    }
    let src_path = Path::new(dir);
    if !src_path.join("Cargo.toml").exists() {
        bail!("Thư mục '{}' không chứa Cargo.toml.", dir);
    }
    let target_branch = if branch.trim().is_empty() { "main" } else { branch.trim() };
    state.sync.set_running(true);

    let build_res: Result<Vec<u8>> = async {
        let out = Command::new("git")
            .args(["-C", dir, "pull", "--ff-only", "origin", target_branch])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .await
            .context("Không chạy được git pull")?;
        if !out.status.success() {
            bail!("git pull thất bại: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        let build = Command::new("cargo")
            .args(["build", "--release"])
            .current_dir(src_path)
            .output()
            .await
            .context("Không chạy được cargo build --release (hãy đảm bảo cargo có trong PATH)")?;
        if !build.status.success() {
            let err_txt = String::from_utf8_lossy(&build.stderr);
            let tail: String = err_txt.chars().rev().take(400).collect::<String>().chars().rev().collect();
            bail!("cargo build --release thất bại: {}", tail.trim());
        }
        let built_bin = src_path.join("target/release/rusk-proxy");
        std::fs::read(&built_bin)
            .with_context(|| format!("Không đọc được binary đã build tại {}", built_bin.display()))
    }
    .await;

    let bytes = match build_res {
        Ok(b) => b,
        Err(e) => {
            state.sync.record_binary_update(format!("Lỗi build từ Git: {}", e));
            return Err(e);
        }
    };
    let (sha, exe_path) = match atomic_replace_binary(&bytes, "") {
        Ok(v) => v,
        Err(e) => {
            state.sync.record_binary_update(format!("Lỗi thay binary: {}", e));
            return Err(e);
        }
    };
    let msg = if auto_restart {
        format!("Đã pull Git, build release & thay binary {} (SHA-256: {}...). Đang thoát để systemd restart.", exe_path.display(), &sha[..12])
    } else {
        format!("Đã pull Git, build release & thay binary {} (SHA-256: {}...). Hãy restart service để áp dụng.", exe_path.display(), &sha[..12])
    };
    state.sync.record_binary_update(msg.clone());
    info!(exe = %exe_path.display(), sha256 = %sha, auto_restart = auto_restart, "Binary rebuilt & updated from Git");
    if auto_restart {
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(800)).await;
            std::process::exit(0);
        });
    }
    Ok(BinaryUpdateResult {
        status: "updated".to_string(),
        mode: "git".to_string(),
        sha256: sha,
        exe_path: exe_path.display().to_string(),
        message: msg,
        restarting: auto_restart,
    })
}

pub fn spawn_sync_scheduler(state: AppState) {
    tokio::spawn(async move {
        loop {
            let cfg = state.current_config().sync;
            let interval = cfg.interval_secs.max(30);
            tokio::time::sleep(Duration::from_secs(interval)).await;

            let cfg = state.current_config().sync;
            if !cfg.auto_sync {
                continue;
            }
            match cfg.mode.as_str() {
                "peer" if !cfg.peer_url.trim().is_empty() => {
                    if let Err(e) = pull_config_from_peer(&state, &cfg).await {
                        warn!(error = %e, "Auto peer config sync failed");
                    }
                }
                "git" if !cfg.git_repo_url.trim().is_empty() => {
                    if let Err(e) = pull_config_from_git(&state, &cfg).await {
                        error!(error = %e, "Auto git config sync failed");
                    }
                }
                _ => {}
            }
        }
    });
}
