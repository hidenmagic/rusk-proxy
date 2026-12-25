#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Rusk Proxy - Privileged Firmware Updater (OPNsense-style)
# Triggered as root by rusk-proxy-updater.path when update.req exists.
# ==============================================================================

DATA_DIR="/var/lib/rusk-proxy/data"
REQ_FILE="${DATA_DIR}/update.req"
LOG_FILE="${DATA_DIR}/update.log"
TMP_DIR="$(mktemp -d /tmp/rusk-update.XXXXXX)"

cleanup() {
  rm -rf "$TMP_DIR"
  rm -f "$REQ_FILE"
  chown rusk-proxy:rusk-proxy "$LOG_FILE" 2>/dev/null || true
}
trap cleanup EXIT

log() {
  local line="[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] $*"
  echo "$line" | tee -a "$LOG_FILE"
}

if [[ ! -f "$REQ_FILE" ]]; then
  exit 0
fi

: > "$LOG_FILE"
chown rusk-proxy:rusk-proxy "$LOG_FILE" 2>/dev/null || true
log "=== Bắt đầu cập nhật Rusk Proxy (Firmware Updater) ==="

# Parse JSON request safely with python3
if ! command -v python3 >/dev/null 2>&1; then
  log "[ERROR] Thiếu python3 để đọc update.req"
  exit 1
fi

read -r VERSION URL SHA256 KIND < <(python3 - "$REQ_FILE" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    d = json.load(f)
print(
    d.get("version", "unknown"),
    d.get("url", ""),
    d.get("sha256", "").lower(),
    d.get("kind", "bin"),
)
PY
)

if [[ -z "$URL" || ( "$URL" != http://* && "$URL" != https://* ) ]]; then
  log "[ERROR] URL không hợp lệ: $URL"
  exit 1
fi
if [[ -z "$SHA256" || ${#SHA256} -ne 64 ]]; then
  log "[ERROR] Thiếu hoặc sai định dạng SHA-256 checksum (yêu cầu 64 ký tự hex)."
  exit 1
fi

log "Phiên bản đích: ${VERSION} | Loại: ${KIND}"
log "[1/5] Đang tải gói từ: ${URL}"

DL_FILE="${TMP_DIR}/package"
if [[ "$KIND" == "deb" ]]; then DL_FILE="${TMP_DIR}/rusk-proxy.deb"; fi
if [[ "$KIND" == "rpm" ]]; then DL_FILE="${TMP_DIR}/rusk-proxy.rpm"; fi

curl -fL --retry 2 --connect-timeout 15 --max-time 300 -o "$DL_FILE" "$URL"

log "[2/5] Kiểm tra SHA-256 checksum..."
ACTUAL_SHA="$(sha256sum "$DL_FILE" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
if [[ "$ACTUAL_SHA" != "$SHA256" ]]; then
  log "[ERROR] SHA-256 KHÔNG KHỚP! Mong đợi=${SHA256} Thực tế=${ACTUAL_SHA}"
  log "[ABORT] Huỷ cập nhật để đảm bảo an toàn."
  exit 1
fi
log "SHA-256 hợp lệ: ${ACTUAL_SHA}"

# Locate active binary path
ACTIVE_BIN="/usr/local/bin/rusk-proxy"
if [[ ! -x "$ACTIVE_BIN" && -x "/usr/bin/rusk-proxy" ]]; then
  ACTIVE_BIN="/usr/bin/rusk-proxy"
fi
BAK_BIN="${TMP_DIR}/rusk-proxy.bak"

log "[3/5] Sao lưu binary (${ACTIVE_BIN}) & config.toml..."
if [[ -f "$ACTIVE_BIN" ]]; then
  cp -f "$ACTIVE_BIN" "$BAK_BIN"
  cp -f "$ACTIVE_BIN" "${ACTIVE_BIN}.bak"
fi
if [[ -f "/etc/rusk-proxy/config.toml" ]]; then
  cp -f "/etc/rusk-proxy/config.toml" "/etc/rusk-proxy/config.toml.pre-update"
fi

log "[4/5] Đang cài đặt phiên bản mới (${KIND})..."
if [[ "$KIND" == "deb" ]]; then
  DEBIAN_FRONTEND=noninteractive dpkg -i "$DL_FILE" || apt-get install -f -y
elif [[ "$KIND" == "rpm" ]]; then
  dnf install -y "$DL_FILE" || rpm -Uvh --replacepkgs "$DL_FILE"
else
  chmod 0755 "$DL_FILE"
  mv -f "$DL_FILE" "$ACTIVE_BIN"
  if command -v setcap >/dev/null 2>&1; then
    setcap 'cap_net_bind_service=+ep' "$ACTIVE_BIN" || true
  fi
fi

log "[5/5] Khởi động lại rusk-proxy & kiểm tra sức khoẻ (15s)..."
systemctl restart rusk-proxy

HEALTHY=0
for i in $(seq 1 15); do
  sleep 1
  if systemctl is-active --quiet rusk-proxy; then
    # Verify dashboard port responds (from config.toml or default 9090)
    DASH_BIND="$(grep -E '^\s*bind\s*=' /etc/rusk-proxy/config.toml | head -n1 | sed -E 's/.*"([^"]+)".*/\1/' || true)"
    DASH_PORT="${DASH_BIND##*:}"
    if [[ -z "$DASH_PORT" || ! "$DASH_PORT" =~ ^[0-9]+$ ]]; then DASH_PORT="9090"; fi
    if curl -fsS --max-time 2 "http://127.0.0.1:${DASH_PORT}/api/auth/status" >/dev/null 2>&1; then
      HEALTHY=1
      break
    fi
  fi
done

if [[ "$HEALTHY" -eq 1 ]]; then
  log "[SUCCESS] Đã cập nhật Rusk Proxy lên phiên bản ${VERSION} thành công!"
  exit 0
fi

log "[ERROR] Healthcheck thất bại sau 15s! Đang TỰ ĐỘNG ROLLBACK về bản cũ..."
if [[ -f "$BAK_BIN" ]]; then
  install -m 0755 "$BAK_BIN" "$ACTIVE_BIN"
  if command -v setcap >/dev/null 2>&1; then
    setcap 'cap_net_bind_service=+ep' "$ACTIVE_BIN" || true
  fi
  systemctl restart rusk-proxy || true
  log "[ROLLBACK] Đã khôi phục binary cũ và khởi động lại rusk-proxy."
else
  log "[CRITICAL] Không tìm thấy file backup để rollback."
fi
exit 1
