#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Rusk Proxy - Automated Installer for Linux / Ubuntu / Debian (systemd)
# Usage: sudo ./deploy/install-ubuntu.sh
# ==============================================================================

if [[ "${EUID}" -ne 0 ]]; then
  echo "[!] Hãy chạy script với quyền root: sudo ./deploy/install-ubuntu.sh"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
INSTALL_BIN="/usr/local/bin/rusk-proxy"
CONFIG_DIR="/etc/rusk-proxy"
DATA_DIR="/var/lib/rusk-proxy"
SERVICE_USER="rusk-proxy"
SERVICE_FILE="/etc/systemd/system/rusk-proxy.service"

echo "==> [1/5] Cài đặt gói phụ thuộc (build-essential, curl, pkg-config, libssl-dev, libcap2-bin)..."
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -y
  apt-get install -y --no-install-recommends build-essential curl pkg-config ca-certificates libcap2-bin
fi

echo "==> [2/5] Kiểm tra / cài đặt Rust toolchain..."
export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
  # shellcheck disable=SC1090
  source "$HOME/.cargo/env"
fi

echo "==> [3/5] Build Rusk Proxy bản release..."
cd "$PROJECT_DIR"
cargo build --release

echo "==> [4/5] Cài đặt binary, cấu hình & tạo user dịch vụ ($SERVICE_USER)..."
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

install -m 0755 "$PROJECT_DIR/target/release/rusk-proxy" "$INSTALL_BIN"
# Allow non-root binding to privileged ports 80/443 (TCP & UDP/HTTP3)
setcap 'cap_net_bind_service=+ep' "$INSTALL_BIN" || true

mkdir -p "$CONFIG_DIR" "$DATA_DIR/data/acme"
if [[ ! -f "$CONFIG_DIR/config.toml" ]]; then
  install -m 0660 "$PROJECT_DIR/config.toml" "$CONFIG_DIR/config.toml"
  echo "    Đã tạo $CONFIG_DIR/config.toml (giữ nguyên nếu đã tồn tại)."
fi
chown root:"$SERVICE_USER" "$CONFIG_DIR" "$CONFIG_DIR/config.toml"
chmod 0770 "$CONFIG_DIR"
chmod 0660 "$CONFIG_DIR/config.toml"
chown -R "$SERVICE_USER":"$SERVICE_USER" "$DATA_DIR"
chmod 0750 "$DATA_DIR"

echo "==> [5/5] Tạo & kích hoạt systemd service..."
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Rusk Proxy - HAProxy-like Reverse Proxy in Rust
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${DATA_DIR}
ExecStart=${INSTALL_BIN} --config ${CONFIG_DIR}/config.toml
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR} ${CONFIG_DIR}
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable rusk-proxy
systemctl restart rusk-proxy

echo
echo "==> Hoàn tất cài đặt Rusk Proxy!"
echo "    Trạng thái : systemctl status rusk-proxy"
echo "    Xem log    : journalctl -u rusk-proxy -f"
echo "    Cấu hình   : $CONFIG_DIR/config.toml"
echo "    Dữ liệu    : $DATA_DIR/data"
