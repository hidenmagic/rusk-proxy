use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigProposal {
    pub id: String,
    pub summary: String,
    pub author: String,
    pub config_toml: String,
    /// "pending" | "approved" | "rejected"
    pub status: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub reviewed_by: Option<String>,
    #[serde(default)]
    pub reviewed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
pub struct CreateProposalRequest {
    pub summary: String,
    pub config_toml: String,
}

pub struct ApprovalStore {
    file_path: PathBuf,
    proposals: RwLock<Vec<ConfigProposal>>,
}

impl ApprovalStore {
    pub fn new(file_path: PathBuf) -> Self {
        let proposals = fs::read_to_string(&file_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<ConfigProposal>>(&s).ok())
            .unwrap_or_default();
        Self {
            file_path,
            proposals: RwLock::new(proposals),
        }
    }

    pub fn list(&self) -> Vec<ConfigProposal> {
        self.proposals
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn create(&self, author: String, req: CreateProposalRequest) -> Result<ConfigProposal> {
        if req.summary.trim().is_empty() {
            anyhow::bail!("Tóm tắt thay đổi không được để trống.");
        }
        // Validate TOML syntax before accepting into queue
        let _: crate::config::Config = toml::from_str(&req.config_toml)
            .context("config_toml không hợp lệ (lỗi cú pháp TOML)")?;
        let p = ConfigProposal {
            id: gen_id(),
            summary: req.summary.trim().to_string(),
            author,
            config_toml: req.config_toml,
            status: "pending".to_string(),
            created_at: Utc::now(),
            reviewed_by: None,
            reviewed_at: None,
        };
        let mut guard = self.proposals.write().expect("approvals lock poisoned");
        guard.insert(0, p.clone());
        save_proposals(&self.file_path, &guard)?;
        Ok(p)
    }

    pub fn mark_reviewed(&self, id: &str, reviewer: String, status: &str) -> Result<ConfigProposal> {
        let mut guard = self.proposals.write().expect("approvals lock poisoned");
        let p = guard
            .iter_mut()
            .find(|x| x.id == id)
            .ok_or_else(|| anyhow::anyhow!("Không tìm thấy proposal '{}'", id))?;
        if p.status != "pending" {
            anyhow::bail!("Proposal '{}' đã được xử lý ({})", id, p.status);
        }
        p.status = status.to_string();
        p.reviewed_by = Some(reviewer);
        p.reviewed_at = Some(Utc::now());
        let cloned = p.clone();
        save_proposals(&self.file_path, &guard)?;
        Ok(cloned)
    }
}

fn gen_id() -> String {
    let rng = SystemRandom::new();
    let mut b = [0u8; 4];
    let _ = rng.fill(&mut b);
    format!("chg-{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3])
}

fn save_proposals(path: &PathBuf, list: &[ConfigProposal]) -> Result<()> {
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
