use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Application {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_env")]
    pub environment: String, // "production" | "staging" | "development"
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub backend_pool: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct ApplicationInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_env")]
    pub environment: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub backend_pool: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_env() -> String {
    "production".to_string()
}
fn default_true() -> bool {
    true
}

pub struct ApplicationStore {
    file_path: PathBuf,
    apps: RwLock<Vec<Application>>,
}

impl ApplicationStore {
    pub fn new(file_path: PathBuf) -> Self {
        let apps = fs::read_to_string(&file_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<Application>>(&s).ok())
            .unwrap_or_default();
        Self {
            file_path,
            apps: RwLock::new(apps),
        }
    }

    pub fn list(&self) -> Vec<Application> {
        self.apps
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn get(&self, id: &str) -> Option<Application> {
        self.apps.read().ok()?.iter().find(|a| a.id == id).cloned()
    }

    pub fn create(&self, input: ApplicationInput) -> Result<Application> {
        let name = input.name.trim().to_string();
        if name.is_empty() {
            anyhow::bail!("Tên ứng dụng không được để trống.");
        }
        let now = Utc::now();
        let app = Application {
            id: gen_app_id(),
            name,
            description: input.description.trim().to_string(),
            environment: input.environment.trim().to_lowercase(),
            domains: input.domains.into_iter().map(|d| d.trim().to_lowercase()).filter(|d| !d.is_empty()).collect(),
            backend_pool: input.backend_pool.trim().to_string(),
            owner: input.owner.trim().to_string(),
            tags: input.tags.into_iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect(),
            enabled: input.enabled,
            created_at: now,
            updated_at: now,
        };
        let mut guard = self.apps.write().expect("apps lock poisoned");
        guard.push(app.clone());
        save_apps(&self.file_path, &guard)?;
        Ok(app)
    }

    pub fn update(&self, id: &str, input: ApplicationInput) -> Result<Application> {
        let mut guard = self.apps.write().expect("apps lock poisoned");
        let app = guard
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| anyhow::anyhow!("Không tìm thấy ứng dụng."))?;
        if !input.name.trim().is_empty() {
            app.name = input.name.trim().to_string();
        }
        app.description = input.description.trim().to_string();
        app.environment = input.environment.trim().to_lowercase();
        app.domains = input.domains.into_iter().map(|d| d.trim().to_lowercase()).filter(|d| !d.is_empty()).collect();
        app.backend_pool = input.backend_pool.trim().to_string();
        app.owner = input.owner.trim().to_string();
        app.tags = input.tags.into_iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
        app.enabled = input.enabled;
        app.updated_at = Utc::now();
        let cloned = app.clone();
        save_apps(&self.file_path, &guard)?;
        Ok(cloned)
    }

    pub fn clone_app(&self, id: &str) -> Result<Application> {
        let mut guard = self.apps.write().expect("apps lock poisoned");
        let src = guard
            .iter()
            .find(|a| a.id == id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("Không tìm thấy ứng dụng để clone."))?;
        let now = Utc::now();
        let cloned = Application {
            id: gen_app_id(),
            name: format!("{} (Copy)", src.name),
            created_at: now,
            updated_at: now,
            ..src
        };
        guard.push(cloned.clone());
        save_apps(&self.file_path, &guard)?;
        Ok(cloned)
    }

    pub fn delete(&self, id: &str) -> Result<bool> {
        let mut guard = self.apps.write().expect("apps lock poisoned");
        let before = guard.len();
        guard.retain(|a| a.id != id);
        let removed = guard.len() != before;
        if removed {
            save_apps(&self.file_path, &guard)?;
        }
        Ok(removed)
    }

    pub fn import_json(&self, items: Vec<ApplicationInput>) -> Result<Vec<Application>> {
        let mut created = Vec::new();
        for item in items {
            created.push(self.create(item)?);
        }
        Ok(created)
    }
}

fn gen_app_id() -> String {
    let rng = SystemRandom::new();
    let mut b = [0u8; 4];
    let _ = rng.fill(&mut b);
    format!("app-{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3])
}

fn save_apps(path: &PathBuf, list: &[Application]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_string_pretty(list).context("Failed to serialize applications")?;
    fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}
