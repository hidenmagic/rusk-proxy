use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

const MAX_AUDIT_MEM: usize = 500;
const MAX_BACKUPS: usize = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub role: String,
    pub client_ip: String,
    pub action: String,
    pub target: String,
    pub status: String, // "success" | "failed" | "denied"
    pub details: String,
}

pub struct AuditLog {
    file_path: PathBuf,
    recent: RwLock<VecDeque<AuditEvent>>,
}

impl AuditLog {
    pub fn new(file_path: PathBuf) -> Self {
        let mut recent = VecDeque::with_capacity(MAX_AUDIT_MEM);
        if let Ok(content) = fs::read_to_string(&file_path) {
            for line in content.lines().rev().take(MAX_AUDIT_MEM) {
                if let Ok(ev) = serde_json::from_str::<AuditEvent>(line) {
                    recent.push_back(ev);
                }
            }
        }
        Self {
            file_path,
            recent: RwLock::new(recent),
        }
    }

    pub fn record(
        &self,
        actor: impl Into<String>,
        role: impl Into<String>,
        client_ip: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        status: impl Into<String>,
        details: impl Into<String>,
    ) {
        let ev = AuditEvent {
            timestamp: Utc::now(),
            actor: actor.into(),
            role: role.into(),
            client_ip: client_ip.into(),
            action: action.into(),
            target: target.into(),
            status: status.into(),
            details: details.into(),
        };

        if let Some(parent) = self.file_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        if let Ok(line) = serde_json::to_string(&ev) {
            if let Ok(mut file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.file_path)
            {
                let _ = writeln!(file, "{}", line);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&self.file_path, fs::Permissions::from_mode(0o600));
                }
            }
        }

        if let Ok(mut guard) = self.recent.write() {
            if guard.len() >= MAX_AUDIT_MEM {
                guard.pop_back();
            }
            guard.push_front(ev);
        }
    }

    pub fn list(&self, limit: usize) -> Vec<AuditEvent> {
        self.recent
            .read()
            .map(|g| g.iter().take(limit).cloned().collect())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupInfo {
    pub name: String,
    pub size_bytes: u64,
    pub created_at: DateTime<Utc>,
}

/// Snapshot current config file into `data/backups/config-<timestamp>.toml`.
pub fn backup_config_file(config_path: &Path, backup_dir: &Path) -> Result<String> {
    if !config_path.exists() {
        anyhow::bail!("Config file does not exist: {}", config_path.display());
    }
    fs::create_dir_all(backup_dir)?;
    let ts = Utc::now().format("%Y%m%d-%H%M%S-%3f");
    let name = format!("config-{}.toml", ts);
    let dest = backup_dir.join(&name);
    fs::copy(config_path, &dest)
        .with_context(|| format!("Failed to backup {} to {}", config_path.display(), dest.display()))?;

    // Prune older snapshots beyond MAX_BACKUPS
    let mut list = list_backups(backup_dir);
    if list.len() > MAX_BACKUPS {
        for old in list.drain(MAX_BACKUPS..) {
            let _ = fs::remove_file(backup_dir.join(old.name));
        }
    }
    Ok(name)
}

pub fn list_backups(backup_dir: &Path) -> Vec<BackupInfo> {
    let Ok(entries) = fs::read_dir(backup_dir) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("config-") || !name.ends_with(".toml") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            let created_at = meta
                .modified()
                .ok()
                .map(DateTime::<Utc>::from)
                .unwrap_or_else(Utc::now);
            list.push(BackupInfo {
                name,
                size_bytes: meta.len(),
                created_at,
            });
        }
    }
    list.sort_by(|a, b| b.name.cmp(&a.name));
    list
}

/// Safely resolve a backup filename inside `backup_dir` (prevents path traversal).
pub fn resolve_backup_path(backup_dir: &Path, name: &str) -> Result<PathBuf> {
    if !name.starts_with("config-")
        || !name.ends_with(".toml")
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
    {
        anyhow::bail!("Invalid backup name");
    }
    let path = backup_dir.join(name);
    if !path.exists() {
        anyhow::bail!("Backup '{}' not found", name);
    }
    Ok(path)
}
