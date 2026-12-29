use crate::config::{
    AclRule, BackendConfig, HealthcheckConfig, ServerConfig, UseBackendRule,
};
use crate::state::AppState;
use anyhow::Result;
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::networking::v1::Ingress;
use kube::api::ListParams;
use kube::{Api, Client};
use std::collections::HashMap;
use std::time::Duration;
use tracing::{info, warn};

const K8S_PREFIX: &str = "k8s_";

/// Spawn background Kubernetes Service & Ingress auto-discovery watcher.
/// Discovered backends & ACL rules use the `k8s_` prefix so manual config is never overwritten.
pub fn spawn_k8s_watcher(state: AppState) {
    let k8s_cfg = state.current_config().k8s;
    if !k8s_cfg.enabled {
        return;
    }
    tokio::spawn(async move {
        let client = match Client::try_default().await {
            Ok(c) => c,
            Err(e) => {
                warn!(error = %e, "Failed to initialize Kubernetes client (in-cluster/kubeconfig)");
                return;
            }
        };
        info!(
            ingress_class = %k8s_cfg.ingress_class,
            namespaces = ?k8s_cfg.namespaces,
            "Kubernetes auto-discovery watcher started"
        );
        let interval_secs = k8s_cfg.poll_interval_secs.max(5);
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        loop {
            ticker.tick().await;
            if let Err(e) = sync_once(&client, &state).await {
                warn!(error = %e, "Kubernetes sync cycle failed");
            }
        }
    });
}

async fn sync_once(client: &Client, state: &AppState) -> Result<()> {
    let cfg = state.current_config();
    let k8s_cfg = &cfg.k8s;
    let lp = ListParams::default();

    let mut discovered_backends: HashMap<String, BackendConfig> = HashMap::new();
    let mut discovered_acls: Vec<AclRule> = Vec::new();
    let mut discovered_rules: Vec<UseBackendRule> = Vec::new();

    // 1. Discover Services annotated with `rusk.io/enabled: "true"`
    let svc_list: Vec<Service> = if k8s_cfg.namespaces.is_empty() {
        let api: Api<Service> = Api::all(client.clone());
        api.list(&lp).await?.items
    } else {
        let mut out = Vec::new();
        for ns in &k8s_cfg.namespaces {
            let api: Api<Service> = Api::namespaced(client.clone(), ns);
            out.extend(api.list(&lp).await?.items);
        }
        out
    };

    for svc in svc_list {
        let meta = svc.metadata;
        let ann = match meta.annotations {
            Some(a) => a,
            None => continue,
        };
        if ann.get("rusk.io/enabled").map(|v| v.as_str()) != Some("true") {
            continue;
        }
        let Some(name) = meta.name else { continue };
        let ns = meta.namespace.unwrap_or_else(|| "default".to_string());
        let port = ann
            .get("rusk.io/port")
            .and_then(|p| p.parse::<u16>().ok())
            .or_else(|| {
                svc.spec
                    .as_ref()
                    .and_then(|s| s.ports.as_ref())
                    .and_then(|ps| ps.first())
                    .map(|p| p.port as u16)
            })
            .unwrap_or(80);
        let scheme = ann
            .get("rusk.io/scheme")
            .map(|s| s.as_str())
            .unwrap_or("http");
        let algorithm = ann
            .get("rusk.io/algorithm")
            .cloned()
            .unwrap_or_else(|| "round_robin".to_string());

        let pool_name = format!("{}{}_{}", K8S_PREFIX, ns, name);
        let url = format!("{}://{}.{}.svc.cluster.local:{}", scheme, name, ns, port);
        discovered_backends.insert(
            pool_name.clone(),
            BackendConfig {
                name: pool_name.clone(),
                algorithm,
                servers: vec![ServerConfig {
                    url,
                    weight: 1,
                    maintenance: false,
                }],
                healthcheck: HealthcheckConfig {
                    enabled: true,
                    r#type: "tcp".to_string(),
                    path: "/".to_string(),
                    interval_secs: 15,
                    timeout_secs: 3,
                    healthy_threshold: 2,
                    unhealthy_threshold: 2,
                    expected_status: vec![200, 204],
                },
                sticky_cookie: None,
                max_retries: 1,
                passive_fail_threshold: 3,
                circuit_open_secs: 20,
                send_proxy_protocol: String::new(),
            },
        );

        let host = ann.get("rusk.io/host").cloned().unwrap_or_default();
        let path = ann
            .get("rusk.io/path")
            .cloned()
            .unwrap_or_else(|| "/".to_string());

        let mut cond_parts = Vec::new();
        if !host.is_empty() {
            let acl_name = format!("{}host_{}_{}", K8S_PREFIX, ns, name);
            discovered_acls.push(AclRule {
                name: acl_name.clone(),
                criterion: "hdr(host)".to_string(),
                values: host.split(',').map(|s| s.trim().to_string()).collect(),
                ignore_case: true,
            });
            cond_parts.push(acl_name);
        }
        if path != "/" {
            let acl_name = format!("{}path_{}_{}", K8S_PREFIX, ns, name);
            discovered_acls.push(AclRule {
                name: acl_name.clone(),
                criterion: "path_beg".to_string(),
                values: vec![path],
                ignore_case: true,
            });
            cond_parts.push(acl_name);
        }
        if !cond_parts.is_empty() {
            discovered_rules.push(UseBackendRule {
                backend: pool_name,
                condition: cond_parts.join(" && "),
            });
        }
    }

    // 2. Discover Ingress resources matching `ingress_class`
    let ing_list: Vec<Ingress> = if k8s_cfg.namespaces.is_empty() {
        let api: Api<Ingress> = Api::all(client.clone());
        api.list(&lp).await?.items
    } else {
        let mut out = Vec::new();
        for ns in &k8s_cfg.namespaces {
            let api: Api<Ingress> = Api::namespaced(client.clone(), ns);
            out.extend(api.list(&lp).await?.items);
        }
        out
    };

    for ing in ing_list {
        let ns = ing.metadata.namespace.unwrap_or_else(|| "default".to_string());
        let ing_name = ing.metadata.name.unwrap_or_else(|| "ing".to_string());
        let spec = match ing.spec {
            Some(s) => s,
            None => continue,
        };
        let class_match = spec
            .ingress_class_name
            .as_deref()
            .map(|c| c == k8s_cfg.ingress_class)
            .unwrap_or(false)
            || ing
                .metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get("kubernetes.io/ingress.class"))
                .map(|c| c == &k8s_cfg.ingress_class)
                .unwrap_or(false);
        if !class_match {
            continue;
        }
        for (r_idx, rule) in spec.rules.unwrap_or_default().into_iter().enumerate() {
            let host = rule.host.unwrap_or_default();
            let Some(http_spec) = rule.http else { continue };
            for (p_idx, hp) in http_spec.paths.into_iter().enumerate() {
                let path = hp.path.unwrap_or_else(|| "/".to_string());
                let Some(svc_ref) = hp.backend.service else {
                    continue;
                };
                let port = svc_ref
                    .port
                    .as_ref()
                    .and_then(|p| p.number)
                    .unwrap_or(80) as u16;
                let pool_name = format!("{}{}_{}", K8S_PREFIX, ns, svc_ref.name);
                let url = format!("http://{}.{}.svc.cluster.local:{}", svc_ref.name, ns, port);
                discovered_backends.entry(pool_name.clone()).or_insert_with(|| BackendConfig {
                    name: pool_name.clone(),
                    algorithm: "round_robin".to_string(),
                    servers: vec![ServerConfig {
                        url,
                        weight: 1,
                        maintenance: false,
                    }],
                    healthcheck: HealthcheckConfig {
                        enabled: true,
                        r#type: "tcp".to_string(),
                        path: "/".to_string(),
                        interval_secs: 15,
                        timeout_secs: 3,
                        healthy_threshold: 2,
                        unhealthy_threshold: 2,
                        expected_status: vec![200, 204],
                    },
                    sticky_cookie: None,
                    max_retries: 1,
                    passive_fail_threshold: 3,
                    circuit_open_secs: 20,
                    send_proxy_protocol: String::new(),
                });

                let mut cond_parts = Vec::new();
                if !host.is_empty() {
                    let acl_name = format!("{}ing_h_{}_{}_{}_{}", K8S_PREFIX, ns, ing_name, r_idx, p_idx);
                    discovered_acls.push(AclRule {
                        name: acl_name.clone(),
                        criterion: "hdr(host)".to_string(),
                        values: vec![host.clone()],
                        ignore_case: true,
                    });
                    cond_parts.push(acl_name);
                }
                if path != "/" {
                    let acl_name = format!("{}ing_p_{}_{}_{}_{}", K8S_PREFIX, ns, ing_name, r_idx, p_idx);
                    discovered_acls.push(AclRule {
                        name: acl_name.clone(),
                        criterion: "path_beg".to_string(),
                        values: vec![path],
                        ignore_case: true,
                    });
                    cond_parts.push(acl_name);
                }
                if !cond_parts.is_empty() {
                    discovered_rules.push(UseBackendRule {
                        backend: pool_name,
                        condition: cond_parts.join(" && "),
                    });
                }
            }
        }
    }

    // Merge into live in-memory config & balancer (preserving all non-`k8s_` manual entries)
    let mut next_cfg = state.current_config();
    next_cfg.backends.retain(|b| !b.name.starts_with(K8S_PREFIX));
    next_cfg
        .backends
        .extend(discovered_backends.into_values());

    for l in &mut next_cfg.listeners {
        if l.protocol != "http" && l.protocol != "https" {
            continue;
        }
        if !k8s_cfg.target_frontend.is_empty() && l.name != k8s_cfg.target_frontend {
            continue;
        }
        l.acls.retain(|a| !a.name.starts_with(K8S_PREFIX));
        l.use_backend_rules
            .retain(|r| !r.backend.starts_with(K8S_PREFIX));
        l.acls.extend(discovered_acls.clone());
        l.use_backend_rules.extend(discovered_rules.clone());
    }

    state.balancer.reload(&next_cfg.backends);
    if let Ok(mut guard) = state.config.write() {
        *guard = next_cfg;
    }
    info!(
        rules = discovered_rules.len(),
        acls = discovered_acls.len(),
        "Synced Kubernetes Services & Ingresses"
    );
    Ok(())
}
