pub mod crypto;

use crate::config::{AcmeConfig, TlsConfig};
use anyhow::{Context, Result};
use dashmap::DashMap;
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus,
};
use rcgen::{generate_simple_self_signed, CertificateParams, DistinguishedName};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::Serialize;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::{error, info, warn};

#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub domain: String,
    pub source: String, // "manual" | "acme" | "self-signed"
    pub cert_path: Option<String>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub days_left: Option<i64>,
    pub expiry_status: String, // "ok" | "warning" | "critical" | "expired" | "unknown"
}

#[derive(Debug, Clone, Serialize)]
pub struct AcmeDomainStatus {
    pub domain: String,
    pub status: String, // "idle" | "requesting" | "valid" | "error"
    pub message: String,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug)]
struct CertEntry {
    certified_key: Arc<CertifiedKey>,
    info: CertInfo,
}

#[derive(Debug)]
struct DynamicCertResolver {
    certs: RwLock<Vec<(String, CertEntry)>>,
    /// Explicit domain -> cert_domain SNI bindings
    bindings: RwLock<HashMap<String, String>>,
    fallback: RwLock<Option<Arc<CertifiedKey>>>,
}

impl DynamicCertResolver {
    fn new() -> Self {
        Self {
            certs: RwLock::new(Vec::new()),
            bindings: RwLock::new(HashMap::new()),
            fallback: RwLock::new(None),
        }
    }

    fn set_binding(&self, domain: String, cert_domain: String) {
        if let Ok(mut b) = self.bindings.write() {
            b.insert(domain.trim().to_lowercase(), cert_domain.trim().to_lowercase());
        }
    }

    fn remove_binding(&self, domain: &str) -> bool {
        if let Ok(mut b) = self.bindings.write() {
            return b.remove(&domain.trim().to_lowercase()).is_some();
        }
        false
    }

    fn list_bindings(&self) -> HashMap<String, String> {
        self.bindings.read().map(|b| b.clone()).unwrap_or_default()
    }

    fn set_cert(&self, domain: String, certified_key: Arc<CertifiedKey>, info: CertInfo) {
        if let Ok(mut guard) = self.certs.write() {
            let key = domain.to_lowercase();
            guard.retain(|(d, _)| d != &key);
            guard.push((key, CertEntry { certified_key, info }));
        }
    }

    fn remove_cert(&self, domain: &str) -> bool {
        if let Ok(mut guard) = self.certs.write() {
            let before = guard.len();
            let key = domain.to_lowercase();
            guard.retain(|(d, _)| d != &key);
            return guard.len() != before;
        }
        false
    }

    fn set_fallback(&self, ck: Arc<CertifiedKey>) {
        if let Ok(mut guard) = self.fallback.write() {
            *guard = Some(ck);
        }
    }

    fn list(&self) -> Vec<CertInfo> {
        self.certs
            .read()
            .map(|g| g.iter().map(|(_, e)| e.info.clone()).collect())
            .unwrap_or_default()
    }
}

impl DynamicCertResolver {
    fn wildcard_matches(pattern: &str, name: &str) -> bool {
        if let Some(suffix) = pattern.strip_prefix("*.") {
            !suffix.is_empty()
                && name.ends_with(suffix)
                && name.len() > suffix.len()
                && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
        } else {
            false
        }
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name().map(|s| s.to_lowercase());
        if let Ok(guard) = self.certs.read() {
            if let Some(name) = sni.as_deref() {
                // 0. Explicit SNI binding (domain or *.domain -> chosen cert)
                if let Ok(bindings) = self.bindings.read() {
                    if let Some(target_cert) = bindings.get(name) {
                        if let Some((_, entry)) = guard.iter().find(|(d, _)| d == target_cert) {
                            return Some(Arc::clone(&entry.certified_key));
                        }
                    }
                    // Wildcard binding (e.g. "*.two.vn" -> "two.vn")
                    for (pattern, target_cert) in bindings.iter() {
                        if Self::wildcard_matches(pattern, name) {
                            if let Some((_, entry)) = guard.iter().find(|(d, _)| d == target_cert) {
                                return Some(Arc::clone(&entry.certified_key));
                            }
                        }
                    }
                }
                // 1. Exact match
                if let Some((_, entry)) = guard.iter().find(|(d, _)| d == name) {
                    return Some(Arc::clone(&entry.certified_key));
                }
                // 2. Wildcard cert match (*.example.com)
                for (d, entry) in guard.iter() {
                    if Self::wildcard_matches(d, name) {
                        return Some(Arc::clone(&entry.certified_key));
                    }
                }
            }
            if let Some((_, first)) = guard.first() {
                return Some(Arc::clone(&first.certified_key));
            }
        }
        self.fallback.read().ok().and_then(|g| g.clone())
    }
}

pub struct TlsManager {
    resolver: Arc<DynamicCertResolver>,
    acme_cache_dir: PathBuf,
    acme_statuses: DashMap<String, AcmeDomainStatus>,
}

impl TlsManager {
    pub fn new(cfg: &TlsConfig) -> Result<Self> {
        let resolver = Arc::new(DynamicCertResolver::new());
        let acme_cache_dir = PathBuf::from(&cfg.acme_cache_dir);

        // Load manual certificates
        for c in &cfg.certificates {
            match load_certified_key_from_files(&c.cert_path, &c.key_path) {
                Ok(ck) => {
                    info!(domain = %c.domain, cert = %c.cert_path, "Loaded manual TLS certificate");
                    let (expires_at, days_left, expiry_status) = parse_cert_expiry_from_file(&c.cert_path);
                    resolver.set_cert(
                        c.domain.clone(),
                        Arc::new(ck),
                        CertInfo {
                            domain: c.domain.clone(),
                            source: "manual".to_string(),
                            cert_path: Some(c.cert_path.clone()),
                            expires_at,
                            days_left,
                            expiry_status,
                        },
                    );
                }
                Err(e) => {
                    warn!(domain = %c.domain, error = %e, "Failed to load manual TLS certificate");
                }
            }
        }

        // Load cached ACME certificates if present
        if acme_cache_dir.exists() {
            if let Ok(entries) = fs::read_dir(&acme_cache_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        let domain = entry.file_name().to_string_lossy().to_string();
                        let cert_path = path.join("fullchain.pem");
                        let key_enc_path = path.join("privkey.pem.enc");
                        let key_path = path.join("privkey.pem");
                        let loaded = if cert_path.exists() && key_enc_path.exists() {
                            match (fs::read(&cert_path), fs::read(&key_enc_path)) {
                                (Ok(c_bytes), Ok(enc)) => crypto::decrypt_secret(&enc)
                                    .and_then(|k_bytes| load_certified_key_from_bytes(&c_bytes, &k_bytes)),
                                _ => Err(anyhow::anyhow!("Failed to read encrypted ACME cert/key")),
                            }
                        } else if cert_path.exists() && key_path.exists() {
                            load_certified_key_from_files(&cert_path, &key_path)
                        } else {
                            continue;
                        };
                        if let Ok(ck) = loaded {
                            info!(domain = %domain, "Loaded cached Let's Encrypt certificate");
                            let (expires_at, days_left, expiry_status) = parse_cert_expiry_from_file(&cert_path);
                            resolver.set_cert(
                                domain.clone(),
                                Arc::new(ck),
                                CertInfo {
                                    domain,
                                    source: "acme".to_string(),
                                    cert_path: Some(cert_path.to_string_lossy().to_string()),
                                    expires_at,
                                    days_left,
                                    expiry_status,
                                },
                            );
                        }
                    }
                }
            }
        }

        // Load explicit domain -> cert bindings from config.toml
        for (domain, cert_domain) in &cfg.bindings {
            resolver.set_binding(domain.clone(), cert_domain.clone());
        }

        // Generate self-signed fallback for local testing/default SNI
        if cfg.auto_self_signed {
            let ck = generate_self_signed_cert(&["localhost".to_string(), "127.0.0.1".to_string()])?;
            resolver.set_fallback(Arc::new(ck));
            if resolver.list().is_empty() {
                info!("Generated self-signed TLS certificate for localhost/127.0.0.1");
            }
        }

        Ok(Self {
            resolver,
            acme_cache_dir,
            acme_statuses: DashMap::new(),
        })
    }

    pub fn set_acme_status(&self, domain: &str, status: &str, message: impl Into<String>) {
        self.acme_statuses.insert(
            domain.to_string(),
            AcmeDomainStatus {
                domain: domain.to_string(),
                status: status.to_string(),
                message: message.into(),
                updated_at: chrono::Utc::now(),
            },
        );
    }

    pub fn list_acme_statuses(&self) -> Vec<AcmeDomainStatus> {
        let mut list: Vec<AcmeDomainStatus> = self
            .acme_statuses
            .iter()
            .map(|e| e.value().clone())
            .collect();
        list.sort_by(|a, b| a.domain.cmp(&b.domain));
        list
    }

    pub fn server_config(&self, enable_http2: bool) -> Result<rustls::ServerConfig> {
        #[allow(deprecated)]
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(self.resolver.clone());
        cfg.alpn_protocols = if enable_http2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        Ok(cfg)
    }

    pub fn quic_server_config(&self) -> Result<rustls::ServerConfig> {
        #[allow(deprecated)]
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(self.resolver.clone());
        cfg.alpn_protocols = vec![b"h3".to_vec()];
        cfg.max_early_data_size = u32::MAX;
        Ok(cfg)
    }

    pub fn load_manual_pem_strings(&self, domain: &str, cert_pem: &str, key_pem: &str) -> Result<()> {
        let ck = load_certified_key_from_bytes(cert_pem.as_bytes(), key_pem.as_bytes())?;
        let (expires_at, days_left, expiry_status) = parse_cert_expiry_from_bytes(cert_pem.as_bytes());
        self.resolver.set_cert(
            domain.to_string(),
            Arc::new(ck),
            CertInfo {
                domain: domain.to_string(),
                source: "manual".to_string(),
                cert_path: None,
                expires_at,
                days_left,
                expiry_status,
            },
        );
        Ok(())
    }

    /// Import a PKCS#12 (.p12 / .pfx) certificate bundle, load it live into memory,
    /// and persist it with AES-256-GCM encrypted private key at rest.
    pub fn import_p12_bytes(&self, domain: &str, p12_bytes: &[u8], password: &str) -> Result<CertInfo> {
        let domain = domain.trim().to_lowercase();
        if !is_valid_dns_domain(&domain) {
            anyhow::bail!("Tên domain không hợp lệ: {}", domain);
        }
        if p12_bytes.is_empty() {
            anyhow::bail!("File .p12/.pfx rỗng.");
        }

        // Write P12 to a private temp file (0600) and pass password via env var (never argv)
        let tmp_name = format!("rusk_p12_{}_{}.p12", std::process::id(), chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0));
        let tmp_path = std::env::temp_dir().join(tmp_name);
        fs::write(&tmp_path, p12_bytes).context("Failed to write temp PKCS#12 file")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }

        let run_openssl = |extra: &[&str]| {
            std::process::Command::new("openssl")
                .arg("pkcs12")
                .arg("-in")
                .arg(&tmp_path)
                .arg("-nodes")
                .arg("-passin")
                .arg("env:RUSK_P12_PASS")
                .args(extra)
                .env("RUSK_P12_PASS", password)
                .output()
        };

        let cert_out = run_openssl(&["-nokeys"])
            .or_else(|_| run_openssl(&["-legacy", "-nokeys"]))
            .context("Không gọi được openssl để đọc file .p12/.pfx")?;
        let cert_out = if cert_out.status.success() {
            cert_out
        } else {
            run_openssl(&["-legacy", "-nokeys"]).unwrap_or(cert_out)
        };

        let key_out = run_openssl(&["-nocerts"])
            .or_else(|_| run_openssl(&["-legacy", "-nocerts"]))
            .context("Không gọi được openssl để tách private key")?;
        let key_out = if key_out.status.success() {
            key_out
        } else {
            run_openssl(&["-legacy", "-nocerts"]).unwrap_or(key_out)
        };

        let _ = fs::remove_file(&tmp_path);

        if !cert_out.status.success() {
            let err = String::from_utf8_lossy(&cert_out.stderr);
            anyhow::bail!("Không đọc được certificate từ .p12/.pfx (kiểm tra mật khẩu): {}", err.trim());
        }
        if !key_out.status.success() {
            let err = String::from_utf8_lossy(&key_out.stderr);
            anyhow::bail!("Không tách được private key từ .p12/.pfx: {}", err.trim());
        }

        let ck = load_certified_key_from_bytes(&cert_out.stdout, &key_out.stdout)
            .context("Chứng chỉ hoặc private key trong .p12/.pfx không hợp lệ")?;
        let (expires_at, days_left, expiry_status) = parse_cert_expiry_from_bytes(&cert_out.stdout);

        // Persist cert + AES-256-GCM encrypted key so it survives restarts
        let domain_dir = self.acme_cache_dir.join(&domain);
        fs::create_dir_all(&domain_dir)?;
        let cert_path = domain_dir.join("fullchain.pem");
        let key_enc_path = domain_dir.join("privkey.pem.enc");
        fs::write(&cert_path, &cert_out.stdout)?;
        let enc_key = crypto::encrypt_secret(&key_out.stdout)?;
        fs::write(&key_enc_path, &enc_key)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_enc_path, fs::Permissions::from_mode(0o600));
        }

        let info = CertInfo {
            domain: domain.clone(),
            source: "p12".to_string(),
            cert_path: Some(cert_path.to_string_lossy().to_string()),
            expires_at,
            days_left,
            expiry_status,
        };
        self.resolver.set_cert(domain, Arc::new(ck), info.clone());
        Ok(info)
    }

    pub fn remove_certificate(&self, domain: &str) -> bool {
        let removed_mem = self.resolver.remove_cert(domain);
        let mut removed_disk = false;
        if is_valid_dns_domain(domain) {
            let domain_dir = self.acme_cache_dir.join(domain);
            if domain_dir.exists() && domain_dir.is_dir() {
                if fs::remove_dir_all(&domain_dir).is_ok() {
                    removed_disk = true;
                }
            }
        }
        self.acme_statuses.remove(domain);
        removed_mem || removed_disk
    }

    pub fn remove_expired_certificates(&self) -> Vec<String> {
        let expired: Vec<String> = self
            .resolver
            .list()
            .into_iter()
            .filter(|c| c.expiry_status == "expired" || c.days_left.map(|d| d < 0).unwrap_or(false))
            .map(|c| c.domain)
            .collect();
        for d in &expired {
            self.remove_certificate(d);
        }
        expired
    }

    pub fn set_binding(&self, domain: &str, cert_domain: &str) -> Result<()> {
        let key = cert_domain.trim().to_lowercase();
        let exists = self
            .resolver
            .certs
            .read()
            .map(|g| g.iter().any(|(d, _)| d == &key))
            .unwrap_or(false);
        if !exists {
            anyhow::bail!("Không tìm thấy chứng chỉ '{}'", cert_domain);
        }
        self.resolver.set_binding(domain.to_string(), key);
        Ok(())
    }

    pub fn remove_binding(&self, domain: &str) -> bool {
        self.resolver.remove_binding(domain)
    }

    pub fn list_bindings(&self) -> HashMap<String, String> {
        self.resolver.list_bindings()
    }

    pub fn replace_bindings(&self, bindings: &HashMap<String, String>) {
        if let Ok(mut b) = self.resolver.bindings.write() {
            b.clear();
            for (domain, cert_domain) in bindings {
                let d = domain.trim().to_lowercase();
                let c = cert_domain.trim().to_lowercase();
                if !d.is_empty() && !c.is_empty() {
                    b.insert(d, c);
                }
            }
        }
    }

    pub fn list_certificates(&self) -> Vec<CertInfo> {
        let mut list = self.resolver.list();
        if list.is_empty() && self.resolver.fallback.read().ok().and_then(|g| g.clone()).is_some() {
            list.push(CertInfo {
                domain: "localhost (fallback)".to_string(),
                source: "self-signed".to_string(),
                cert_path: None,
                expires_at: None,
                days_left: None,
                expiry_status: "ok".to_string(),
            });
        }
        list
    }

    pub fn acme_cache_dir(&self) -> &Path {
        &self.acme_cache_dir
    }
}

pub fn load_certified_key_from_files<P: AsRef<Path>>(
    cert_path: P,
    key_path: P,
) -> Result<CertifiedKey> {
    let cert_file = File::open(cert_path.as_ref())
        .with_context(|| format!("Failed to open cert file {}", cert_path.as_ref().display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .context("Failed to parse certificate PEM")?;
    if certs.is_empty() {
        anyhow::bail!("No certificates found in {}", cert_path.as_ref().display());
    }

    let key_file = File::open(key_path.as_ref())
        .with_context(|| format!("Failed to open key file {}", key_path.as_ref().display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("Failed to parse private key PEM")?
        .ok_or_else(|| anyhow::anyhow!("No private key found in {}", key_path.as_ref().display()))?;

    let signing_key = any_supported_type(&key)
        .map_err(|e| anyhow::anyhow!("Unsupported private key: {:?}", e))?;
    Ok(CertifiedKey::new(certs, signing_key))
}

pub fn load_certified_key_from_bytes(cert_pem: &[u8], key_pem: &[u8]) -> Result<CertifiedKey> {
    let mut cert_reader = BufReader::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .context("Failed to parse certificate PEM bytes")?;
    if certs.is_empty() {
        anyhow::bail!("No certificates found in PEM input");
    }

    let mut key_reader = BufReader::new(key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("Failed to parse private key PEM bytes")?
        .ok_or_else(|| anyhow::anyhow!("No private key found in PEM input"))?;

    let signing_key = any_supported_type(&key)
        .map_err(|e| anyhow::anyhow!("Unsupported private key: {:?}", e))?;
    Ok(CertifiedKey::new(certs, signing_key))
}

pub fn generate_self_signed_cert(domains: &[String]) -> Result<CertifiedKey> {
    let certified = generate_simple_self_signed(domains.to_vec())
        .context("Failed to generate self-signed certificate")?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();
    load_certified_key_from_bytes(cert_pem.as_bytes(), key_pem.as_bytes())
}

pub async fn request_acme_cert_now(
    acme_cfg: &AcmeConfig,
    domain: &str,
    tls_manager: &Arc<TlsManager>,
    challenges: &Arc<DashMap<String, String>>,
    force: bool,
) -> Result<()> {
    tls_manager.set_acme_status(domain, "requesting", "Đang yêu cầu chứng chỉ Let's Encrypt HTTP-01...");
    match ensure_acme_cert(acme_cfg, domain, tls_manager, challenges, force).await {
        Ok(()) => {
            tls_manager.set_acme_status(domain, "valid", "Chứng chỉ hợp lệ & đã kích hoạt");
            Ok(())
        }
        Err(e) => {
            tls_manager.set_acme_status(domain, "error", e.to_string());
            Err(e)
        }
    }
}

/// Spawn background ACME (Let's Encrypt) certificate issuance & renewal task.
pub fn spawn_acme_manager(
    acme_cfg: AcmeConfig,
    tls_manager: Arc<TlsManager>,
    challenges: Arc<DashMap<String, String>>,
) {
    if !acme_cfg.enabled || acme_cfg.domains.is_empty() {
        return;
    }
    tokio::spawn(async move {
        // Initial delay so HTTP-01 listener is bound first
        tokio::time::sleep(Duration::from_secs(3)).await;
        loop {
            for domain in &acme_cfg.domains {
                if let Err(e) = request_acme_cert_now(&acme_cfg, domain, &tls_manager, &challenges, false).await {
                    error!(domain = %domain, error = %e, "ACME certificate request failed");
                }
            }
            // Re-check every 12 hours
            tokio::time::sleep(Duration::from_secs(12 * 3600)).await;
        }
    });
}

async fn ensure_acme_cert(
    acme_cfg: &AcmeConfig,
    domain: &str,
    tls_manager: &Arc<TlsManager>,
    challenges: &Arc<DashMap<String, String>>,
    force: bool,
) -> Result<()> {
    if !is_valid_dns_domain(domain) {
        anyhow::bail!("Invalid DNS domain name for ACME: {}", domain);
    }
    let domain_dir = tls_manager.acme_cache_dir().join(domain);
    let cert_path = domain_dir.join("fullchain.pem");
    let key_path = domain_dir.join("privkey.pem");

    // If certificate exists and is newer than (90 - renew_before_days) days, skip renewal
    if !force && cert_path.exists() && key_path.exists() {
        if let Ok(meta) = fs::metadata(&cert_path) {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = modified.elapsed() {
                    let max_age_secs = (90u64.saturating_sub(acme_cfg.renew_before_days)) * 86400;
                    if age.as_secs() < max_age_secs {
                        info!(domain = %domain, "Cached ACME certificate still valid");
                        return Ok(());
                    }
                }
            }
        }
    }

    info!(domain = %domain, directory = %acme_cfg.directory_url, "Requesting Let's Encrypt certificate via HTTP-01");
    let contact = format!("mailto:{}", acme_cfg.email);
    let (account, _creds) = Account::create(
        &NewAccount {
            contact: &[contact.as_str()],
            terms_of_service_agreed: true,
            only_return_existing: false,
        },
        &acme_cfg.directory_url,
        None,
    )
    .await
    .context("Failed to create ACME account")?;

    let identifier = Identifier::Dns(domain.to_string());
    let mut order = account
        .new_order(&NewOrder {
            identifiers: &[identifier],
        })
        .await
        .context("Failed to create ACME order")?;

    let authorizations = order
        .authorizations()
        .await
        .context("Failed to fetch ACME authorizations")?;

    let mut active_tokens = Vec::new();
    for authz in authorizations {
        if matches!(authz.status, AuthorizationStatus::Valid) {
            continue;
        }
        let challenge = authz
            .challenges
            .iter()
            .find(|c| c.r#type == ChallengeType::Http01)
            .ok_or_else(|| anyhow::anyhow!("No HTTP-01 challenge offered for {}", domain))?;

        let key_auth = order.key_authorization(challenge);
        let token = challenge.token.clone();
        challenges.insert(token.clone(), key_auth.as_str().to_string());
        active_tokens.push(token);

        order
            .set_challenge_ready(&challenge.url)
            .await
            .context("Failed to notify ACME server challenge is ready")?;
    }

    // Poll until order is Ready or Invalid
    let mut ready = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let state = order.refresh().await.context("Failed to refresh ACME order")?;
        match state.status {
            OrderStatus::Ready | OrderStatus::Valid => {
                ready = true;
                break;
            }
            OrderStatus::Invalid => {
                for t in &active_tokens {
                    challenges.remove(t);
                }
                anyhow::bail!("ACME order became invalid for domain {}", domain);
            }
            _ => continue,
        }
    }

    for t in &active_tokens {
        challenges.remove(t);
    }
    if !ready {
        anyhow::bail!("Timed out waiting for ACME HTTP-01 validation for {}", domain);
    }

    let mut params = CertificateParams::new(vec![domain.to_string()])?;
    params.distinguished_name = DistinguishedName::new();
    let key_pair = rcgen::KeyPair::generate()?;
    let csr = params.serialize_request(&key_pair)?;

    order
        .finalize(csr.der())
        .await
        .context("Failed to finalize ACME order")?;

    let cert_chain_pem = loop {
        match order.certificate().await? {
            Some(pem) => break pem,
            None => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    };
    let priv_key_pem = key_pair.serialize_pem();

    fs::create_dir_all(&domain_dir)?;
    fs::write(&cert_path, &cert_chain_pem)?;
    // Encrypt private key at rest with AES-256-GCM
    let key_enc_path = domain_dir.join("privkey.pem.enc");
    let encrypted = crypto::encrypt_secret(priv_key_pem.as_bytes())?;
    fs::write(&key_enc_path, &encrypted)?;
    let _ = fs::remove_file(&key_path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&key_enc_path, fs::Permissions::from_mode(0o600));
    }

    let (expires_at, days_left, expiry_status) = parse_cert_expiry_from_bytes(cert_chain_pem.as_bytes());
    let ck = load_certified_key_from_bytes(cert_chain_pem.as_bytes(), priv_key_pem.as_bytes())?;
    tls_manager.resolver.set_cert(
        domain.to_string(),
        Arc::new(ck),
        CertInfo {
            domain: domain.to_string(),
            source: "acme".to_string(),
            cert_path: Some(cert_path.to_string_lossy().to_string()),
            expires_at,
            days_left,
            expiry_status,
        },
    );
    info!(domain = %domain, "Successfully issued and installed Let's Encrypt certificate");
    Ok(())
}

fn parse_cert_expiry_from_file<P: AsRef<Path>>(
    path: P,
) -> (Option<chrono::DateTime<chrono::Utc>>, Option<i64>, String) {
    let Ok(bytes) = fs::read(path.as_ref()) else {
        return (None, None, "unknown".to_string());
    };
    parse_cert_expiry_from_bytes(&bytes)
}

pub fn parse_cert_expiry_from_bytes(
    pem_bytes: &[u8],
) -> (Option<chrono::DateTime<chrono::Utc>>, Option<i64>, String) {
    let mut reader = BufReader::new(pem_bytes);
    let Ok(Some(first_cert)) = rustls_pemfile::certs(&mut reader).next().transpose() else {
        return (None, None, "unknown".to_string());
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(first_cert.as_ref()) else {
        return (None, None, "unknown".to_string());
    };
    let ts = cert.validity().not_after.timestamp();
    let Some(exp) = chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0) else {
        return (None, None, "unknown".to_string());
    };
    let days_left = (exp - chrono::Utc::now()).num_days();
    let status = if days_left < 0 {
        "expired"
    } else if days_left <= 7 {
        "critical"
    } else if days_left <= 30 {
        "warning"
    } else {
        "ok"
    };
    (Some(exp), Some(days_left), status.to_string())
}

/// Periodically check TLS certificate expiration and send deduplicated webhook alerts at 30 / 14 / 7 days.
pub fn spawn_tls_expiry_monitor(
    tls_manager: Arc<TlsManager>,
    config: Arc<RwLock<crate::config::Config>>,
) {
    tokio::spawn(async move {
        let sent_alerts: DashMap<(String, i64), ()> = DashMap::new();
        let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
        loop {
            interval.tick().await;
            let alerts_cfg = match config.read() {
                Ok(c) => c.global.alerts.clone(),
                Err(_) => continue,
            };
            if !alerts_cfg.enabled {
                continue;
            }
            for cert in tls_manager.list_certificates() {
                if let Some(days) = cert.days_left {
                    let threshold = if days <= 0 {
                        Some(0)
                    } else if days <= 7 {
                        Some(7)
                    } else if days <= 14 {
                        Some(14)
                    } else if days <= 30 {
                        Some(30)
                    } else {
                        None
                    };
                    if let Some(th) = threshold {
                        let key = (cert.domain.clone(), th);
                        if sent_alerts.contains_key(&key) {
                            continue;
                        }
                        sent_alerts.insert(key, ());
                        let severity = if th <= 7 { "critical" } else { "warning" };
                        crate::alerts::send_webhook_alert(
                            alerts_cfg.clone(),
                            "TLS Certificate Expiring".to_string(),
                            format!("Domain '{}' expires in {} day(s) (threshold: {}d)", cert.domain, days, th),
                            severity,
                        );
                    }
                }
            }
        }
    });
}

fn is_valid_dns_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || domain.contains("..") || domain.contains('/') || domain.contains('\\') {
        return false;
    }
    domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}
