# Hướng dẫn triển khai Rusk Proxy

## 1. macOS
```bash
./run-macos.sh --release --open
```

## 2. Linux / Ubuntu / Debian (systemd)
```bash
chmod +x deploy/install-ubuntu.sh
sudo ./deploy/install-ubuntu.sh
```
Quản lý dịch vụ:
```bash
systemctl status rusk-proxy
journalctl -u rusk-proxy -f
sudo systemctl restart rusk-proxy
```
- Binary: `/usr/local/bin/rusk-proxy` (cấp `CAP_NET_BIND_SERVICE`, chạy user không phải root)
- Config: `/etc/rusk-proxy/config.toml`
- Data (ACME certs, `users.json`, `bans.json`): `/var/lib/rusk-proxy/data`

## 3. Windows
Mở PowerShell trong thư mục dự án:
```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\install-windows.ps1 -ConfigureFirewall
```
- Cài mặc định vào `C:\RuskProxy` kèm script `start.bat`.

## 4. Docker / Docker Compose
```bash
docker compose up -d --build
docker compose logs -f
```
- Dashboard được bind an toàn vào `127.0.0.1:9090`.
- Port HTTP/3 (QUIC) mở cả `8443/udp`.

## 5. Kubernetes (k8s)
1. Build & push image lên registry của bạn:
   ```bash
   docker build -t ghcr.io/your-org/rusk-proxy:latest .
   docker push ghcr.io/your-org/rusk-proxy:latest
   ```
2. Đổi `admin_password` và `image` trong `deploy/k8s/rusk-proxy.yaml`.
3. Triển khai:
   ```bash
   kubectl apply -f deploy/k8s/rusk-proxy.yaml
   kubectl -n rusk-proxy get pods,svc
   ```
4. Truy cập Dashboard an toàn qua port-forward:
   ```bash
   kubectl -n rusk-proxy port-forward svc/rusk-proxy-dashboard 9090:9090
   ```
