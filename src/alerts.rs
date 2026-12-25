use crate::config::AlertConfig;
use bytes::Bytes;
use http::{header, Method, Request};
use http_body_util::Full;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::json;
use std::time::Duration;
use tracing::{debug, warn};

/// Fire-and-forget webhook alert (compatible with Slack/Discord/generic JSON).
pub fn send_webhook_alert(cfg: AlertConfig, title: String, message: String, severity: &'static str) {
    if !cfg.enabled || cfg.webhook_url.trim().is_empty() {
        return;
    }
    tokio::spawn(async move {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(Duration::from_secs(5)));
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(
                #[allow(deprecated)]
                rustls::crypto::ring::default_provider(),
            )
            .expect("valid TLS provider")
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);
        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build(https);

        let text = format!("[RuskProxy][{}] {}: {}", severity.to_uppercase(), title, message);
        let payload = json!({
            "text": text,       // Slack / generic
            "content": text,    // Discord
            "severity": severity,
            "title": title,
            "message": message,
        });
        let body = match serde_json::to_vec(&payload) {
            Ok(b) => b,
            Err(_) => return,
        };
        let req = match Request::builder()
            .method(Method::POST)
            .uri(cfg.webhook_url.trim())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
        {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "Invalid alert webhook URL");
                return;
            }
        };
        match tokio::time::timeout(Duration::from_secs(8), client.request(req)).await {
            Ok(Ok(resp)) => {
                debug!(status = %resp.status(), "Webhook alert delivered");
            }
            Ok(Err(e)) => {
                warn!(error = %e, "Failed to deliver webhook alert");
            }
            Err(_) => {
                warn!("Webhook alert timed out");
            }
        }
    });
}
