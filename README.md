# Rusk Proxy

Reverse proxy hiệu năng cao viết bằng **Rust**, lấy cảm hứng từ **HAProxy**, hỗ trợ:

- **IP Binding** linh hoạt cho từng listener (`0.0.0.0:8080`, `192.168.1.10:443`, ...)
- **SSL/TLS**: nạp chứng chỉ PEM thủ công (hỗ trợ SNI & wildcard `*.example.com`) + **Let's Encrypt (ACME HTTP-01)** tự động cấp & gia hạn + tự sinh self-signed fallback cho môi trường dev
- **HTTP → HTTPS Redirect** tự động (301) nhưng vẫn giữ đường dẫn `/.well-known/acme-challenge/` cho Let's Encrypt
- **HTTP/1.1, HTTP/2 (ALPN) & HTTP/3 (QUIC/UDP)** + tự động gắn header `Alt-Svc: h3=":port"; ma=86400`
- **Load Balancing & Active Healthcheck**: `round_robin`, `least_conn`, `weighted`, healthcheck định kỳ `http` / `tcp`
- **WAF (Web Application Firewall)**: phát hiện/chặn SQLi, XSS, Path Traversal/LFI, Command Injection/Log4j, Bad Bots/Scanners, giới hạn URI/Headers và custom regex rules (hỗ trợ chế độ `block` / `detect`)
- **Rate Limiting**: sliding window theo IP, tự động ban khi vượt ngưỡng nhiều lần
- **IP Ban Manager**: allowlist/denylist CIDR tĩnh + ban động (tạm thời hoặc vĩnh viễn) có lưu file JSON
- **Web Dashboard nhúng trực tiếp** trong binary (dark mode, biểu đồ RPS/Blocked real-time, quản lý backend, WAF, Rate Limit, IP Ban, TLS, Security Events, Access Logs & Hot Reload config)

## Chạy nhanh

```bash
# Kiểm tra cấu hình
cargo run -- --validate

# Chạy proxy (mặc định đọc config.toml)
cargo run -- --config config.toml

# Build bản release
cargo build --release
./target/release/rusk-proxy --config config.toml
```

## Cổng mặc định trong `config.toml`

| Dịch vụ | Địa chỉ | Ghi chú |
| --- | --- | --- |
| HTTP Listener | `0.0.0.0:8080` | Redirect sang HTTPS `:8443` + ACME HTTP-01 |
| HTTPS Listener | `0.0.0.0:8443` | HTTP/1.1, HTTP/2 (TCP) và HTTP/3 (QUIC/UDP) |
| Monitoring Dashboard | `127.0.0.1:9090` | Giao diện web & REST Admin API |

> Khi triển khai production, đổi cổng sang `80` / `443` và đặt `dashboard.auth_token` để bảo vệ các API thay đổi cấu hình.

## Tích hợp Kubernetes Auto-Discovery (`--features k8s`)

Rusk Proxy hỗ trợ tự động phát hiện `Service` và `Ingress` trong Kubernetes để tự sinh Backend Pool, ACL (`hdr(host)` / `path_beg`) và rule `use_backend` (tiền tố `k8s_`, không ghi đè rule tạo tay).

### 1. Build có bật feature `k8s`
```bash
cargo build --release --features k8s
```
*(Bản build thường không có `--features k8s` vẫn gọn nhẹ cho macOS / Ubuntu / Windows / Docker.)*

### 2. Bật `[k8s]` trong `config.toml`
```toml
[k8s]
enabled = true
ingress_class = "rusk"
namespaces = []            # Để trống = watch toàn bộ namespace; hoặc ["production", "staging"]
target_frontend = ""       # Để trống = gắn ACL/rule vào mọi frontend http/https
poll_interval_secs = 15
```

### 3. Triển khai lên cluster (kèm RBAC chỉ đọc)
```bash
kubectl apply -f deploy/k8s/rusk-proxy.yaml
kubectl -n rusk-proxy get pods,svc
```

### 4. Cách gắn Service hoặc Ingress
- **Cách A — Annotation trực tiếp trên `Service`**:
  ```yaml
  apiVersion: v1
  kind: Service
  metadata:
    name: my-api
    namespace: production
    annotations:
      rusk.io/enabled: "true"
      rusk.io/host: "api.example.com"
      rusk.io/path: "/api/"
      rusk.io/port: "8080"
      rusk.io/algorithm: "least_conn"
      rusk.io/scheme: "http"
  spec:
    selector:
      app: my-api
    ports:
      - port: 8080
  ```
- **Cách B — `Ingress` chuẩn Kubernetes (`ingressClassName: rusk`)**:
  ```yaml
  apiVersion: networking.k8s.io/v1
  kind: Ingress
  metadata:
    name: my-web-ingress
    namespace: production
  spec:
    ingressClassName: rusk
    rules:
      - host: app.example.com
        http:
          paths:
            - path: /
              pathType: Prefix
              backend:
                service:
                  name: my-web
                  port:
                    number: 80
  ```

### 5. Kiểm tra trên Dashboard
```bash
kubectl -n rusk-proxy port-forward svc/rusk-proxy-dashboard 9090:9090
```
- Tab **IP / Frontend / Backend**: kiểm tra các ACL và `use_backend` có tiền tố `k8s_`.
- Tab **Healthcheck**: theo dõi trạng thái các backend pool `k8s_<namespace>_<service>`.
