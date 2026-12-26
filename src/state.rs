use crate::apikeys::ApiKeyStore;
use crate::approvals::ApprovalStore;
use crate::apps::ApplicationStore;
use crate::audit::AuditLog;
use crate::balancer::BalancerManager;
use crate::cache::HttpCache;
use crate::config::Config;
use crate::egress::EgressManager;
use crate::firmware::FirmwareManager;
use crate::metrics::Metrics;
use crate::nodes::NodeRegistry;
use crate::proxy::ListenerManager;
use crate::security::SecurityEngine;
use crate::tls::TlsManager;
use crate::users::UserStore;
use dashmap::DashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

#[derive(Clone)]
pub struct AppState {
    pub config_path: PathBuf,
    pub config: Arc<RwLock<Config>>,
    pub metrics: Arc<Metrics>,
    pub security: Arc<SecurityEngine>,
    pub balancer: Arc<BalancerManager>,
    pub tls: Arc<TlsManager>,
    /// ACME HTTP-01 challenge responses: token -> key_authorization
    pub acme_challenges: Arc<DashMap<String, String>>,
    /// OP_report-style RBAC user accounts store (data/users.json)
    pub users: Arc<UserStore>,
    /// Persistent append-only audit log (data/audit.jsonl)
    pub audit: Arc<AuditLog>,
    /// Application CRUD store (data/applications.json)
    pub apps: Arc<ApplicationStore>,
    /// Hashed RBAC API keys (data/api_keys.json)
    pub api_keys: Arc<ApiKeyStore>,
    /// Safe in-memory HTTP GET cache
    pub cache: Arc<HttpCache>,
    /// Centralized Proxy Node registry (data/nodes.json)
    pub nodes: Arc<NodeRegistry>,
    /// Config change approval workflow store (data/approvals.json)
    pub approvals: Arc<ApprovalStore>,
    /// OPNsense-style firmware check & updater trigger manager
    pub firmware: Arc<FirmwareManager>,
    /// Live reverse-proxy listener manager (hot-reload [[listeners]] without restart)
    pub listeners: Arc<ListenerManager>,
    /// Standalone Internet Control / Egress module (Forward Proxy + DNS Filter)
    pub egress: Arc<EgressManager>,
}

impl AppState {
    pub fn current_config(&self) -> Config {
        self.config.read().expect("config lock poisoned").clone()
    }
}
