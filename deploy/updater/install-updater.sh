#!/usr/bin/env bash
set -euo pipefail

# Install OPNsense-style privileged updater for Rusk Proxy (systemd.path)
if [[ "${EUID}" -ne 0 ]]; then
  echo "[!] Hãy chạy với sudo: sudo ./deploy/updater/install-updater.sh"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
install -d -m 0755 /usr/local/lib/rusk-proxy
install -m 0755 "$SCRIPT_DIR/rusk-proxy-updater.sh" /usr/local/lib/rusk-proxy/rusk-proxy-updater.sh
install -m 0644 "$SCRIPT_DIR/rusk-proxy-updater.service" /etc/systemd/system/rusk-proxy-updater.service
install -m 0644 "$SCRIPT_DIR/rusk-proxy-updater.path" /etc/systemd/system/rusk-proxy-updater.path

systemctl daemon-reload
systemctl enable --now rusk-proxy-updater.path

echo "==> Đã cài đặt Rusk Proxy Firmware Updater thành công!"
echo "    Trạng thái watcher: systemctl status rusk-proxy-updater.path"
echo "    Xem log cập nhật : journalctl -u rusk-proxy-updater.service -f"
