use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::fs;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::RwLock;
use tracing::{info, warn};

const PBKDF2_ITERS: u32 = 100_000;
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub user_id: String,
    pub username: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub full_name: String,
    /// "admin" | "operator" | "viewer"
    pub role: String,
    pub password_hash: String,
    #[serde(default = "default_true")]
    pub active: bool,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicUser {
    pub user_id: String,
    pub username: String,
    pub email: Option<String>,
    pub full_name: String,
    pub role: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

impl From<&UserRecord> for PublicUser {
    fn from(u: &UserRecord) -> Self {
        Self {
            user_id: u.user_id.clone(),
            username: u.username.clone(),
            email: u.email.clone(),
            full_name: u.full_name.clone(),
            role: u.role.clone(),
            active: u.active,
            created_at: u.created_at,
            last_login_at: u.last_login_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub full_name: String,
    #[serde(default = "default_viewer")]
    pub role: String,
    pub password: String,
    #[serde(default = "default_true")]
    pub active: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserRequest {
    pub full_name: Option<String>,
    pub email: Option<String>,
    pub role: Option<String>,
    pub active: Option<bool>,
    pub password: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_viewer() -> String {
    "viewer".to_string()
}

pub struct UserStore {
    file_path: PathBuf,
    users: RwLock<Vec<UserRecord>>,
}

impl UserStore {
    pub fn new(file_path: PathBuf) -> Self {
        let loaded = load_users(&file_path);
        Self {
            file_path,
            users: RwLock::new(loaded),
        }
    }

    pub fn count(&self) -> usize {
        self.users.read().map(|u| u.len()).unwrap_or(0)
    }

    pub fn bootstrap_admin(&self, username: &str, password: &str) {
        let clean_pass = password.trim();
        if clean_pass.is_empty() || self.count() > 0 {
            return;
        }
        let clean_user = if username.trim().is_empty() {
            "admin".to_string()
        } else {
            username.trim().to_lowercase()
        };
        let rec = UserRecord {
            user_id: gen_user_id(),
            username: clean_user.clone(),
            email: None,
            full_name: "System Administrator".to_string(),
            role: "admin".to_string(),
            password_hash: hash_password(clean_pass),
            active: true,
            created_at: Utc::now(),
            last_login_at: None,
        };
        if let Ok(mut guard) = self.users.write() {
            guard.push(rec);
            if let Err(e) = save_users(&self.file_path, &guard) {
                warn!(error = %e, "Failed to persist bootstrapped admin user");
            } else {
                info!(username = %clean_user, path = %self.file_path.display(), "Bootstrapped initial admin user");
            }
        }
    }

    pub fn list_public(&self) -> Vec<PublicUser> {
        self.users
            .read()
            .map(|g| g.iter().map(PublicUser::from).collect())
            .unwrap_or_default()
    }

    pub fn get_public_by_id(&self, user_id: &str) -> Option<PublicUser> {
        self.users
            .read()
            .ok()?
            .iter()
            .find(|u| u.user_id == user_id && u.active)
            .map(PublicUser::from)
    }

    pub fn authenticate(&self, identifier: &str, password: &str) -> Option<PublicUser> {
        let key = identifier.trim().to_lowercase();
        let mut guard = self.users.write().ok()?;
        let rec = guard.iter_mut().find(|u| {
            u.username.to_lowercase() == key
                || u.email
                    .as_deref()
                    .map(|e| e.to_lowercase() == key)
                    .unwrap_or(false)
        })?;
        if !rec.active || !verify_password(password, &rec.password_hash) {
            return None;
        }
        rec.last_login_at = Some(Utc::now());
        let pub_user = PublicUser::from(&*rec);
        let _ = save_users(&self.file_path, &guard);
        Some(pub_user)
    }

    pub fn create_user(&self, req: CreateUserRequest) -> Result<PublicUser> {
        let username = req.username.trim().to_lowercase();
        if username.len() < 2 || username.len() > 80 {
            anyhow::bail!("Username phải từ 2 đến 80 ký tự.");
        }
        if req.password.len() < 6 {
            anyhow::bail!("Mật khẩu phải có ít nhất 6 ký tự.");
        }
        let role = normalize_role(&req.role)?;
        let email = req
            .email
            .map(|e| e.trim().to_lowercase())
            .filter(|e| !e.is_empty());

        let mut guard = self.users.write().expect("user store poisoned");
        if guard.iter().any(|u| {
            u.username.to_lowercase() == username
                || (email.is_some() && u.email.as_deref().map(|e| e.to_lowercase()) == email)
        }) {
            anyhow::bail!("Username hoặc Email đã tồn tại.");
        }
        let rec = UserRecord {
            user_id: gen_user_id(),
            username: username.clone(),
            email,
            full_name: if req.full_name.trim().is_empty() {
                username
            } else {
                req.full_name.trim().to_string()
            },
            role,
            password_hash: hash_password(&req.password),
            active: req.active,
            created_at: Utc::now(),
            last_login_at: None,
        };
        let pub_user = PublicUser::from(&rec);
        guard.push(rec);
        save_users(&self.file_path, &guard)?;
        Ok(pub_user)
    }

    pub fn update_user(&self, user_id: &str, req: UpdateUserRequest) -> Result<PublicUser> {
        let mut guard = self.users.write().expect("user store poisoned");
        let idx = guard
            .iter()
            .position(|u| u.user_id == user_id)
            .ok_or_else(|| anyhow::anyhow!("Không tìm thấy user."))?;

        if let Some(ref next_role) = req.role {
            let role = normalize_role(next_role)?;
            if guard[idx].role == "admin" && role != "admin" {
                let active_admins = guard
                    .iter()
                    .filter(|u| u.role == "admin" && u.active)
                    .count();
                if active_admins <= 1 {
                    anyhow::bail!("Không thể hạ quyền Admin cuối cùng của hệ thống.");
                }
            }
            guard[idx].role = role;
        }
        if let Some(active) = req.active {
            if !active && guard[idx].role == "admin" && guard[idx].active {
                let active_admins = guard
                    .iter()
                    .filter(|u| u.role == "admin" && u.active)
                    .count();
                if active_admins <= 1 {
                    anyhow::bail!("Không thể khoá Admin cuối cùng của hệ thống.");
                }
            }
            guard[idx].active = active;
        }
        if let Some(name) = req.full_name {
            guard[idx].full_name = name.trim().to_string();
        }
        if let Some(email) = req.email {
            let clean = email.trim().to_lowercase();
            guard[idx].email = if clean.is_empty() { None } else { Some(clean) };
        }
        if let Some(pass) = req.password {
            if !pass.is_empty() {
                if pass.len() < 6 {
                    anyhow::bail!("Mật khẩu mới phải có ít nhất 6 ký tự.");
                }
                guard[idx].password_hash = hash_password(&pass);
            }
        }
        let pub_user = PublicUser::from(&guard[idx]);
        save_users(&self.file_path, &guard)?;
        Ok(pub_user)
    }

    pub fn delete_user(&self, user_id: &str, actor_id: Option<&str>) -> Result<()> {
        if actor_id == Some(user_id) {
            anyhow::bail!("Không thể tự xoá chính tài khoản đang đăng nhập.");
        }
        let mut guard = self.users.write().expect("user store poisoned");
        let idx = guard
            .iter()
            .position(|u| u.user_id == user_id)
            .ok_or_else(|| anyhow::anyhow!("Không tìm thấy user."))?;
        if guard[idx].role == "admin" && guard[idx].active {
            let active_admins = guard
                .iter()
                .filter(|u| u.role == "admin" && u.active)
                .count();
            if active_admins <= 1 {
                anyhow::bail!("Không thể xoá Admin cuối cùng của hệ thống.");
            }
        }
        guard.remove(idx);
        save_users(&self.file_path, &guard)?;
        Ok(())
    }

    pub fn change_own_password(
        &self,
        user_id: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<()> {
        if new_password.len() < 6 {
            anyhow::bail!("Mật khẩu mới phải có ít nhất 6 ký tự.");
        }
        let mut guard = self.users.write().expect("user store poisoned");
        let rec = guard
            .iter_mut()
            .find(|u| u.user_id == user_id)
            .ok_or_else(|| anyhow::anyhow!("Không tìm thấy user."))?;
        if !verify_password(current_password, &rec.password_hash) {
            anyhow::bail!("Mật khẩu hiện tại không đúng.");
        }
        rec.password_hash = hash_password(new_password);
        save_users(&self.file_path, &guard)?;
        Ok(())
    }

    /// Emergency CLI reset: sets a new password and unlocks the user (creates as admin if missing).
    pub fn reset_password_cli(&self, username: &str, new_password: &str) -> Result<PublicUser> {
        let clean_user = username.trim().to_lowercase();
        if clean_user.len() < 2 {
            anyhow::bail!("Username phải có ít nhất 2 ký tự.");
        }
        if new_password.len() < 6 {
            anyhow::bail!("Mật khẩu mới phải có ít nhất 6 ký tự.");
        }
        let mut guard = self.users.write().expect("user store poisoned");
        if let Some(rec) = guard.iter_mut().find(|u| u.username.to_lowercase() == clean_user) {
            rec.password_hash = hash_password(new_password);
            rec.active = true;
            let pub_u = PublicUser::from(&*rec);
            save_users(&self.file_path, &guard)?;
            return Ok(pub_u);
        }
        let rec = UserRecord {
            user_id: gen_user_id(),
            username: clean_user.clone(),
            email: None,
            full_name: clean_user,
            role: "admin".to_string(),
            password_hash: hash_password(new_password),
            active: true,
            created_at: Utc::now(),
            last_login_at: None,
        };
        let pub_u = PublicUser::from(&rec);
        guard.push(rec);
        save_users(&self.file_path, &guard)?;
        Ok(pub_u)
    }
}

fn normalize_role(role: &str) -> Result<String> {
    match role.trim().to_lowercase().as_str() {
        "admin" => Ok("admin".to_string()),
        "operator" | "manager" => Ok("operator".to_string()),
        "viewer" => Ok("viewer".to_string()),
        other => anyhow::bail!("Role không hợp lệ '{}' (chọn admin / operator / viewer).", other),
    }
}

fn hash_password(password: &str) -> String {
    let rng = SystemRandom::new();
    let mut salt = [0u8; SALT_LEN];
    rng.fill(&mut salt).expect("CSPRNG failure");
    let mut out = [0u8; HASH_LEN];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERS).unwrap(),
        &salt,
        password.as_bytes(),
        &mut out,
    );
    format!(
        "pbkdf2_sha256${}${}${}",
        PBKDF2_ITERS,
        to_hex(&salt),
        to_hex(&out)
    )
}

fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters) = parts[1].parse::<u32>() else {
        return false;
    };
    let Some(iters_nz) = NonZeroU32::new(iters) else {
        return false;
    };
    let (Some(salt), Some(expected)) = (from_hex(parts[2]), from_hex(parts[3])) else {
        return false;
    };
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters_nz,
        &salt,
        password.as_bytes(),
        &expected,
    )
    .is_ok()
}

fn gen_user_id() -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 5];
    let _ = rng.fill(&mut bytes);
    format!("usr-{}", to_hex(&bytes))
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let s = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
        let val = u8::from_str_radix(s, 16).ok()?;
        out.push(val);
        i += 2;
    }
    Some(out)
}

fn load_users(path: &PathBuf) -> Vec<UserRecord> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&content).unwrap_or_default()
}

fn save_users(path: &PathBuf, users: &[UserRecord]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_string_pretty(users).context("Failed to serialize users")?;
    fs::write(&tmp, data).context("Failed to write users.json.tmp")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).context("Failed to replace users.json")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_password_hash_and_verify() {
        let hashed = hash_password("SuperSecret!234");
        assert!(hashed.starts_with("pbkdf2_sha256$"));
        assert!(verify_password("SuperSecret!234", &hashed));
        assert!(!verify_password("WrongPassword", &hashed));
    }
}
