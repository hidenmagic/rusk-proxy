use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyNode {
    pub id: String,
    pub hostname: String,
    pub group: String,
    #[serde(default)]
    pub labels: Vec<String>,
    pub os: String,
    pub agent_version: String,
    pub proxy_version: String,
    pub config_version: String,
    pub status: String, // "healthy" | "degraded" | "offline"
    #[serde(default)]
    pub maintenance: bool,
    pub last_heartbeat: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterNodeRequest {
    pub id: String,
    pub hostname: String,
    #[serde(default = "default_group")]
    pub group: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub agent_version: String,
    #[serde(default)]
    pub proxy_version: String,
    #[serde(default)]
    pub config_version: String,
}

#[derive(Debug, Deserialize)]
pub struct HeartbeatRequest {
    #[serde(default = "default_healthy")]
    pub status: String,
    pub config_version: Option<String>,
    pub maintenance: Option<bool>,
}

fn default_group() -> String {
    "default".to_string()
}
fn default_healthy() -> String {
    "healthy".to_string()
}

pub struct NodeRegistry {
    file_path: PathBuf,
    nodes: RwLock<Vec<ProxyNode>>,
}

impl NodeRegistry {
    pub fn new(file_path: PathBuf) -> Self {
        let nodes = fs::read_to_string(&file_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<ProxyNode>>(&s).ok())
            .unwrap_or_default();
        Self {
            file_path,
            nodes: RwLock::new(nodes),
        }
    }

    pub fn list(&self) -> Vec<ProxyNode> {
        let now = Utc::now();
        self.nodes
            .read()
            .map(|g| {
                g.iter()
                    .map(|n| {
                        let mut c = n.clone();
                        if (now - n.last_heartbeat).num_seconds() > 90 {
                            c.status = "offline".to_string();
                        }
                        c
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn register(&self, req: RegisterNodeRequest) -> Result<ProxyNode> {
        let id = req.id.trim().to_string();
        if id.is_empty() {
            anyhow::bail!("Node id không được để trống.");
        }
        let node = ProxyNode {
            id: id.clone(),
            hostname: req.hostname.trim().to_string(),
            group: req.group.trim().to_string(),
            labels: req.labels,
            os: req.os,
            agent_version: req.agent_version,
            proxy_version: req.proxy_version,
            config_version: req.config_version,
            status: "healthy".to_string(),
            maintenance: false,
            last_heartbeat: Utc::now(),
        };
        let mut guard = self.nodes.write().expect("node registry poisoned");
        guard.retain(|n| n.id != id);
        guard.push(node.clone());
        save_nodes(&self.file_path, &guard)?;
        Ok(node)
    }

    pub fn heartbeat(&self, id: &str, req: HeartbeatRequest) -> Result<ProxyNode> {
        let mut guard = self.nodes.write().expect("node registry poisoned");
        let n = guard
            .iter_mut()
            .find(|n| n.id == id)
            .ok_or_else(|| anyhow::anyhow!("Không tìm thấy node '{}'", id))?;
        n.status = req.status;
        if let Some(cv) = req.config_version {
            n.config_version = cv;
        }
        if let Some(m) = req.maintenance {
            n.maintenance = m;
        }
        n.last_heartbeat = Utc::now();
        let cloned = n.clone();
        save_nodes(&self.file_path, &guard)?;
        Ok(cloned)
    }

    pub fn remove(&self, id: &str) -> Result<bool> {
        let mut guard = self.nodes.write().expect("node registry poisoned");
        let before = guard.len();
        guard.retain(|n| n.id != id);
        let removed = guard.len() != before;
        if removed {
            save_nodes(&self.file_path, &guard)?;
        }
        Ok(removed)
    }
}

fn save_nodes(path: &PathBuf, list: &[ProxyNode]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(list)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}
