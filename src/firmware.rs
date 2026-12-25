use crate::config::FirmwareConfig;
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http_body_util::{BodyExt, Empty};
use hyper::header::{LOCATION, USER_AGENT};
use hyper::Request;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const UPDATE_REQ_PATH: &str = "data/update.req";
const UPDATE_LOG_PATH: &str = "data/update.log";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestArtifact {
    pub filename: String,
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub changelog: String,
    #[serde(default)]
    pub artifacts: HashMap<String, ManifestArtifact>,
}

fn default_channel() -> String {
    "stable".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct FirmwareState {
    pub current_version: String,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub update_available: bool,
    pub latest: Option<ReleaseManifest>,
    pub request_pending: bool,
}

impl Default for FirmwareState {
    fn default() -> Self {
        Self {
            current_version: CURRENT_VERSION.to_string(),
            last_checked_at: None,
            last_error: None,
            update_available: false,
            latest: None,
            request_pending: Path::new(UPDATE_REQ_PATH).exists(),
        }
    }
}

#[derive(Clone, Default)]
pub struct FirmwareManager {
    inner: Arc<RwLock<FirmwareState>>,
}

impl FirmwareManager {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(FirmwareState::default())),
        }
    }

    pub fn status(&self) -> FirmwareState {
        let mut s = self.inner.read().map(|g| g.clone()).unwrap_or_default();
        s.request_pending = Path::new(UPDATE_REQ_PATH).exists();
        s
    }

    pub async fn check_updates(&self, cfg: &FirmwareConfig) -> Result<FirmwareState> {
        let url = cfg.manifest_url.trim();
        if url.is_empty() {
            bail!("Chưa cấu hình Manifest URL.");
        }
        let res = fetch_json_follow_redirects(url, 5).await;
        match res {
            Ok(bytes) => {
                let manifest: ReleaseManifest = serde_json::from_slice(&bytes)
                    .context("manifest.json không đúng định dạng JSON")?;
                let avail = is_newer_version(&manifest.version, CURRENT_VERSION);
                if let Ok(mut g) = self.inner.write() {
                    g.last_checked_at = Some(Utc::now());
                    g.last_error = None;
                    g.update_available = avail;
                    g.latest = Some(manifest);
                    g.request_pending = Path::new(UPDATE_REQ_PATH).exists();
                }
                Ok(self.status())
            }
            Err(e) => {
                if let Ok(mut g) = self.inner.write() {
                    g.last_checked_at = Some(Utc::now());
                    g.last_error = Some(e.to_string());
                }
                Err(e)
            }
        }
    }

    pub fn queue_update(&self, kind_override: Option<&str>) -> Result<serde_json::Value> {
        let state = self.status();
        let manifest = state
            .latest
            .ok_or_else(|| anyhow::anyhow!("Hãy bấm 'Check for updates' trước khi cập nhật."))?;

        let (kind, artifact) = pick_artifact(&manifest, kind_override)
            .ok_or_else(|| anyhow::anyhow!("Không tìm thấy artifact phù hợp trong manifest.json."))?;

        if artifact.sha256.trim().len() != 64 {
            bail!("Artifact trong manifest.json thiếu SHA-256 hợp lệ (64 ký tự hex).");
        }
        let req_json = serde_json::json!({
            "version": manifest.version,
            "kind": kind,
            "url": artifact.url,
            "sha256": artifact.sha256.trim().to_lowercase(),
            "requested_at": Utc::now().to_rfc3339(),
        });
        let p = Path::new(UPDATE_REQ_PATH);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(p, serde_json::to_string_pretty(&req_json)?)
            .context("Không ghi được file trigger data/update.req")?;
        if let Ok(mut g) = self.inner.write() {
            g.request_pending = true;
        }
        Ok(req_json)
    }

    pub fn read_log(&self) -> (String, bool) {
        let pending = Path::new(UPDATE_REQ_PATH).exists();
        let text = std::fs::read_to_string(UPDATE_LOG_PATH).unwrap_or_default();
        // Return last ~16 KB to keep dashboard polling fast
        let tail = if text.len() > 16_384 {
            text[text.len() - 16_384..].to_string()
        } else {
            text
        };
        (tail, pending)
    }
}

fn pick_artifact(manifest: &ReleaseManifest, kind_override: Option<&str>) -> Option<(String, ManifestArtifact)> {
    let preferred = kind_override.unwrap_or("auto");
    if preferred != "auto" {
        let key = match preferred {
            "deb" => "linux-x86_64-deb",
            "rpm" => "linux-x86_64-rpm",
            _ => "linux-x86_64-bin",
        };
        if let Some(a) = manifest.artifacts.get(key) {
            return Some((preferred.to_string(), a.clone()));
        }
    }
    // Auto-select binary (works across Ubuntu/CentOS without dpkg/rpm lock conflicts)
    if let Some(a) = manifest.artifacts.get("linux-x86_64-bin") {
        return Some(("bin".to_string(), a.clone()));
    }
    if let Some(a) = manifest.artifacts.get("linux-x86_64-deb") {
        return Some(("deb".to_string(), a.clone()));
    }
    if let Some(a) = manifest.artifacts.get("linux-x86_64-rpm") {
        return Some(("rpm".to_string(), a.clone()));
    }
    None
}

fn parse_ver(v: &str) -> (u64, u64, u64) {
    let clean = v.trim().trim_start_matches('v').split('-').next().unwrap_or("0");
    let mut parts = clean.split('.').map(|s| s.parse::<u64>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

pub fn is_newer_version(remote: &str, current: &str) -> bool {
    parse_ver(remote) > parse_ver(current)
}

async fn fetch_json_follow_redirects(initial_url: &str, max_redirects: usize) -> Result<Bytes> {
    let lower = initial_url.to_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        bail!("Manifest URL phải bắt đầu bằng http:// hoặc https://");
    }
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let https = HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(provider)
        .expect("valid TLS provider")
        .https_or_http()
        .enable_http1()
        .build();
    let client: Client<_, Empty<Bytes>> = Client::builder(TokioExecutor::new()).build(https);

    let mut current = initial_url.to_string();
    for _ in 0..=max_redirects {
        let req = Request::builder()
            .method("GET")
            .uri(&current)
            .header(USER_AGENT, format!("rusk-proxy/{}", CURRENT_VERSION))
            .body(Empty::new())
            .context("Không tạo được HTTP request tới manifest URL")?;
        let resp = tokio::time::timeout(Duration::from_secs(15), client.request(req))
            .await
            .context("Timeout khi kiểm tra cập nhật")?
            .context("Lỗi kết nối tới manifest URL")?;
        let status = resp.status();
        if status.is_redirection() {
            if let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
                current = if loc.starts_with("http://") || loc.starts_with("https://") {
                    loc.to_string()
                } else {
                    url::Url::parse(&current)?.join(loc)?.to_string()
                };
                continue;
            }
        }
        if !status.is_success() {
            bail!("Manifest URL trả mã HTTP {}", status.as_u16());
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .context("Lỗi đọc nội dung manifest.json")?
            .to_bytes();
        if body.len() > 1024 * 1024 {
            bail!("manifest.json quá lớn (> 1 MB)");
        }
        return Ok(body);
    }
    bail!("Quá nhiều redirect khi tải manifest.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions() {
        assert!(is_newer_version("0.1.1", "0.1.0"));
        assert!(is_newer_version("v0.2.0", "0.1.9"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.0.9", "0.1.0"));
    }
}
