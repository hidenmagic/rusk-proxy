# Kiến trúc & Vận hành — Rusk Proxy

## 1. Tổng quan kiến trúc
Rusk Proxy là reverse proxy hiệu năng cao viết bằng **Rust** (single binary, tích hợp Control Plane & Data Plane):

- **Data Plane (`src/proxy/`)**: HTTP/1.1, HTTP/2 (ALPN), HTTP/3 (QUIC/UDP via `quinn`/`h3`), TCP proxy (`mode tcp`), WebSocket Upgrade, HAProxy-style ACLs (`hdr`, `path`, `method`, `src`), Header/Rewrite rules, Gzip compression, Safe In-Memory HTTP Cache.
- **Load Balancer (`src/balancer/`)**: `round_robin`, `least_conn`, `weighted`, `ip_hash`, Sticky Sessions (cookie), Active HTTP/TCP healthcheck, Passive healthcheck, Retry, Circuit Breaker, Maintenance mode.
- **TLS & Let's Encrypt (`src/tls/`)**: SNI + wildcard PEM loader, self-signed fallback, ACME HTTP-01 (`instant-acme`), X.509 expiry monitor (30/14/7-day alerts), **AES-256-GCM encryption at rest** cho private key (`data/.master.key` `0600`).
- **Security (`src/security/`)**: IP allow/deny/CIDR, Rate limit + auto-ban, Per-IP connection limit, GeoIP (header + CIDR + MaxMind `.mmdb`), HTTP method restriction, WAF (SQLi/XSS/LFI/RCE/BadBots + custom regex + exception paths).
- **Control Plane (`src/dashboard/`, `src/users.rs`, `src/apikeys.rs`, `src/audit.rs`, `src/apps.rs`, `src/nodes.rs`)**: RBAC (`admin`/`operator`/`viewer`), PBKDF2-SHA256 passwords, CSPRNG 256-bit sessions, hashed API keys (`rk_live_...`), brute-force lockout, append-only Audit Log (`data/audit.jsonl`), Config Backup/Diff/Rollback (`data/backups/`), Application CRUD, Node Registry, OpenAPI 3.0 (`/api/openapi.json`, `/docs`), Prometheus (`/metrics`).

## 2. Giới hạn bảo mật trước khi Publish
1. Không bind Dashboard (`9090`) trực tiếp ra Internet nếu chưa có HTTPS/TLS và allowlist IP.
2. Luôn tạo tài khoản `admin` mật khẩu mạnh (≥ 12 ký tự) ngay lần đầu chạy.
3. Sao lưu an toàn `data/.master.key` — mất file này sẽ không giải mã được private key ACME đã lưu (`privkey.pem.enc`).
4. Với cụm HA nhiều node, kết hợp `deploy/ha/keepalived.conf.example` (VRRP VIP) và `POST /api/nodes/register` + `heartbeat`.

## 3. Troubleshooting nhanh
- **Port 80/443 bị từ chối**: Trên Linux chạy `sudo setcap 'cap_net_bind_service=+ep' /usr/local/bin/rusk-proxy`. Trên macOS/dev dùng cổng `8080`/`8443`.
- **Kiểm tra lỗi cú pháp cấu hình**: `./target/release/rusk-proxy --config config.toml --validate`.
- **Rollback cấu hình lỗi**: Vào tab **Audit & Rollback** hoặc `POST /api/config/rollback/<name>` (admin).
- **Chạy unit tests**: `cargo test`.
