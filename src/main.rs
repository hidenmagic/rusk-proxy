#![recursion_limit = "256"]

mod alerts;
mod apikeys;
mod approvals;
mod apps;
mod audit;
mod balancer;
mod cache;
mod config;
mod dashboard;
mod firmware;
mod importer;
#[cfg(feature = "k8s")]
mod k8s;
mod metrics;
mod nodes;
mod proxy;
mod security;
mod state;
mod tls;
mod users;

use anyhow::Result;
use balancer::{spawn_healthchecks, BalancerManager};
use clap::Parser;
use config::Config;
use dashmap::DashMap;
use metrics::Metrics;
use security::SecurityEngine;
use state::AppState;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tls::{spawn_acme_manager, TlsManager};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "rusk-proxy", about = "HAProxy-like Reverse Proxy in Rust")]
struct Cli {
    /// Path to TOML configuration file
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,

    /// Validate configuration and exit
    #[arg(long)]
    validate: bool,

    /// Reset password (and unlock) for a user in data/users.json, then exit
    #[arg(long)]
    reset_password: Option<String>,

    /// New password to set when using --reset-password
    #[arg(long)]
    new_password: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("rusk_proxy=info,warn")),
        )
        .init();

    // Install ring crypto provider for rustls before any TLS/QUIC usage
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();

    if let Some(username) = cli.reset_password {
        let new_pass = match cli.new_password {
            Some(p) => p,
            None => anyhow::bail!("Hãy truyền thêm --new-password <MAT_KHAU_MOI>"),
        };
        let store = users::UserStore::new(PathBuf::from("data/users.json"));
        let u = store.reset_password_cli(&username, &new_pass)?;
        println!(
            "Đã đặt lại mật khẩu & mở khoá tài khoản '{}' (role: {}).",
            u.username, u.role
        );
        return Ok(());
    }

    let cfg = Config::load(&cli.config)?;

    if cli.validate {
        println!("Configuration '{}' is valid.", cli.config.display());
        return Ok(());
    }

    info!(config = %cli.config.display(), version = env!("CARGO_PKG_VERSION"), "Starting Rusk Proxy");

    let metrics = Arc::new(Metrics::new());
    let security = Arc::new(SecurityEngine::new(
        &cfg.security,
        PathBuf::from(&cfg.global.ban_store_path),
    ));
    let balancer = Arc::new(BalancerManager::new(&cfg.backends));
    let tls_manager = Arc::new(TlsManager::new(&cfg.tls)?);
    let acme_challenges = Arc::new(DashMap::new());
    let users = Arc::new(users::UserStore::new(PathBuf::from("data/users.json")));
    // Bootstrap initial admin from config.toml if users.json is empty
    users.bootstrap_admin(&cfg.dashboard.admin_user, &cfg.dashboard.admin_password);
    let audit = Arc::new(audit::AuditLog::new(PathBuf::from("data/audit.jsonl")));
    let apps = Arc::new(apps::ApplicationStore::new(PathBuf::from("data/applications.json")));
    let api_keys = Arc::new(apikeys::ApiKeyStore::new(PathBuf::from("data/api_keys.json")));
    let http_cache = Arc::new(cache::HttpCache::new());
    let nodes = Arc::new(nodes::NodeRegistry::new(PathBuf::from("data/nodes.json")));
    let approvals = Arc::new(approvals::ApprovalStore::new(PathBuf::from("data/approvals.json")));
    let firmware_mgr = Arc::new(firmware::FirmwareManager::new());
    let listener_mgr = Arc::new(proxy::ListenerManager::new());

    let state = AppState {
        config_path: cli.config,
        config: Arc::new(RwLock::new(cfg.clone())),
        metrics: Arc::clone(&metrics),
        security: Arc::clone(&security),
        balancer: Arc::clone(&balancer),
        tls: Arc::clone(&tls_manager),
        acme_challenges: Arc::clone(&acme_challenges),
        users: Arc::clone(&users),
        audit: Arc::clone(&audit),
        apps: Arc::clone(&apps),
        api_keys: Arc::clone(&api_keys),
        cache: Arc::clone(&http_cache),
        nodes: Arc::clone(&nodes),
        approvals: Arc::clone(&approvals),
        firmware: Arc::clone(&firmware_mgr),
        listeners: Arc::clone(&listener_mgr),
    };

    // Background metrics sampler (1s tick)
    let metrics_bg = Arc::clone(&metrics);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            metrics_bg.sample_tick();
        }
    });

    // Background cleanup for rate-limit buckets, expired bans, metrics maps & auth caches
    let security_bg = Arc::clone(&security);
    let metrics_cleanup = Arc::clone(&metrics);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            security_bg.cleanup_stale_buckets();
            metrics_cleanup.cleanup_stale();
            dashboard::cleanup_auth_caches();
        }
    });

    // Background active healthchecks
    spawn_healthchecks(balancer, Arc::clone(&state.config));

    // Background Let's Encrypt ACME manager
    spawn_acme_manager(cfg.tls.acme.clone(), Arc::clone(&tls_manager), acme_challenges);

    // Background TLS certificate expiry monitor (30 / 14 / 7 days webhook alerts)
    tls::spawn_tls_expiry_monitor(tls_manager, Arc::clone(&state.config));

    // Background Kubernetes Service & Ingress auto-discovery (when compiled with --features k8s)
    #[cfg(feature = "k8s")]
    k8s::spawn_k8s_watcher(state.clone());

    // Dashboard & Admin API
    dashboard::spawn_dashboard(state.clone())?;

    // Reverse proxy listeners (HTTP, HTTPS/H2, HTTP/3 QUIC)
    proxy::spawn_listeners(state).await?;

    info!("Rusk Proxy is running. Press Ctrl+C (or send SIGTERM) to stop.");
    wait_for_shutdown_signal().await;
    info!("Shutdown signal received — draining active connections (max 5s)...");
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < drain_deadline {
        let active = metrics.active_connections.load(std::sync::atomic::Ordering::Relaxed);
        if active == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    info!("Shutting down Rusk Proxy cleanly.");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to register SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = sigterm.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
