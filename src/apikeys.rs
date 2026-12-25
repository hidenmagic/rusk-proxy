use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub name: String,
    pub role: String, // "admin" | "operator" | "viewer"
    pub prefix: String,
    pub key_hash: String, // sha256 hex
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicApiKey {
    pub id: String,
    pub name: String,
    pub role: String,
    pub prefix: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

impl From<&ApiKeyRecord> for PublicApiKey {
    fn from(r: &ApiKeyRecord) -> Self {
        Self {
            id: r.id.clone(),
            name: r.name.clone(),
            role: r.role.clone(),
            prefix: r.prefix.clone(),
            created_at: r.created_at,
            last_used_at: r.last_used_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateApiKeyRequest {
    pub name: String,
    #[serde(default = "default_viewer")]
    pub role: String,
}

fn default_viewer() -> String {
    "viewer".to_string()
}

pub struct ApiKeyStore {
    file_path: PathBuf,
    keys: RwLock<Vec<ApiKeyRecord>>,
}

impl ApiKeyStore {
    pub fn new(file_path: PathBuf) -> Self {
        let keys = fs::read_to_string(&file_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<ApiKeyRecord>>(&s).ok())
            .unwrap_or_default();
        Self {
            file_path,
            keys: RwLock::new(keys),
        }
    }

    pub fn list(&self) -> Vec<PublicApiKey> {
        self.keys
            .read()
            .map(|g| g.iter().map(PublicApiKey::from).collect())
            .unwrap_or_default()
    }

    pub fn create(&self, req: CreateApiKeyRequest) -> Result<(PublicApiKey, String)> {
        let name = req.name.trim().to_string();
        if name.is_empty() {
            anyhow::bail!("Tên API key không được để trống.");
        }
        let role = match req.role.trim().to_lowercase().as_str() {
            "admin" => "admin".to_string(),
            "operator" => "operator".to_string(),
            "viewer" => "viewer".to_string(),
            other => anyhow::bail!("Role không hợp lệ: {}", other),
        };
        let raw_key = gen_token("rk_live_", 24);
        let prefix = raw_key.chars().take(14).collect::<String>();
        let rec = ApiKeyRecord {
            id: gen_token("key-", 4),
            name,
            role,
            prefix,
            key_hash: sha256_hex(&raw_key),
            created_at: Utc::now(),
            last_used_at: None,
        };
        let pub_k = PublicApiKey::from(&rec);
        let mut guard = self.keys.write().expect("apikey store poisoned");
        guard.push(rec);
        save_keys(&self.file_path, &guard)?;
        Ok((pub_k, raw_key))
    }

    pub fn verify(&self, candidate: &str) -> Option<PublicApiKey> {
        if candidate.is_empty() || !candidate.starts_with("rk_live_") {
            return None;
        }
        let hash = sha256_hex(candidate);
        let mut guard = self.keys.write().ok()?;
        let rec = guard.iter_mut().find(|k| k.key_hash == hash)?;
        rec.last_used_at = Some(Utc::now());
        let pub_k = PublicApiKey::from(&*rec);
        let _ = save_keys(&self.file_path, &guard);
        Some(pub_k)
    }

    pub fn revoke(&self, id: &str) -> Result<bool> {
        let mut guard = self.keys.write().expect("apikey store poisoned");
        let before = guard.len();
        guard.retain(|k| k.id != id);
        let removed = guard.len() != before;
        if removed {
            save_keys(&self.file_path, &guard)?;
        }
        Ok(removed)
    }
}

fn sha256_hex(s: &str) -> String {
    let d = digest::digest(&digest::SHA256, s.as_bytes());
    to_hex(d.as_ref())
}

fn gen_token(prefix: &str, byte_len: usize) -> String {
    let rng = SystemRandom::new();
    let mut b = vec![0u8; byte_len];
    let _ = rng.fill(&mut b);
    format!("{}{}", prefix, to_hex(&b))
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

fn save_keys(path: &PathBuf, list: &[ApiKeyRecord]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_string_pretty(list).context("Failed to serialize api keys")?;
    fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_hash_and_verify_round_trip() {
        let path = PathBuf::from("/tmp/rusk_ut_apikeys.json");
        let _ = fs::remove_file(&path);
        let store = ApiKeyStore::new(path.clone());
        let (meta, raw) = store
            .create(CreateApiKeyRequest {
                name: "ci".into(),
                role: "operator".into(),
            })
            .unwrap();
        assert!(raw.starts_with("rk_live_"));
        assert_eq!(store.verify(&raw).unwrap().role, "operator");
        assert!(store.verify("rk_live_invalid").is_none());
        assert!(store.revoke(&meta.id).unwrap());
        let _ = fs::remove_file(&path);
    }
}
