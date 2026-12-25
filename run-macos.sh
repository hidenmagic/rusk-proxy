#!/usr/bin/env bash
set -euo pipefail

# Move to the project directory (works when launched from anywhere or Finder)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

# Load Rust toolchain environment if installed via rustup
if [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck disable=SC1090
  source "$HOME/.cargo/env"
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "[!] Không tìm thấy cargo/rustc. Hãy cài Rust trước bằng:"
  echo "    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
  exit 1
fi

CONFIG_PATH="config.toml"
MODE="start"
PROFILE="debug"
OPEN_DASHBOARD=false

usage() {
  cat <<EOF
Cách dùng: ./run-macos.sh [lệnh] [tùy chọn]

Lệnh:
  start       Chạy Rusk Proxy (mặc định)
  validate    Kiểm tra tính hợp lệ của file cấu hình
  build       Chỉ build binary

Tùy chọn:
  --release         Build & chạy bản release (tối ưu hiệu năng)
  --config <file>   Đường dẫn file cấu hình TOML (mặc định: config.toml)
  --open            Tự động mở Dashboard trên trình duyệt mặc định
  -h, --help        Hiển thị hướng dẫn này

Ví dụ:
  ./run-macos.sh
  ./run-macos.sh --release --open
  ./run-macos.sh validate --config config.toml
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    start|validate|build)
      MODE="$1"
      shift
      ;;
    --release)
      PROFILE="release"
      shift
      ;;
    --config)
      CONFIG_PATH="${2:-}"
      if [[ -z "$CONFIG_PATH" ]]; then
        echo "[!] Thiếu đường dẫn sau --config"
        exit 1
      fi
      shift 2
      ;;
    --open)
      OPEN_DASHBOARD=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[!] Tham số không hợp lệ: $1"
      usage
      exit 1
      ;;
  esac
done

if [[ ! -f "$CONFIG_PATH" ]]; then
  echo "[!] Không tìm thấy file cấu hình: $CONFIG_PATH"
  exit 1
fi

CARGO_BUILD_ARGS=()
BIN_PATH="target/debug/rusk-proxy"
if [[ "$PROFILE" == "release" ]]; then
  CARGO_BUILD_ARGS+=(--release)
  BIN_PATH="target/release/rusk-proxy"
fi

echo "==> Đang build Rusk Proxy ($PROFILE)..."
if [[ "$PROFILE" == "release" ]]; then
  cargo build --release
else
  cargo build
fi

if [[ "$MODE" == "build" ]]; then
  echo "==> Build hoàn tất: $SCRIPT_DIR/$BIN_PATH"
  exit 0
fi

if [[ "$MODE" == "validate" ]]; then
  "$BIN_PATH" --config "$CONFIG_PATH" --validate
  exit 0
fi

# Auto-stop any currently running rusk-proxy instance so new build/UI takes effect immediately
if pgrep -f "rusk-proxy" >/dev/null 2>&1; then
  echo "==> Phát hiện tiến trình rusk-proxy cũ đang chạy — đang khởi động lại..."
  pkill -f "rusk-proxy" >/dev/null 2>&1 || true
  sleep 1
  if pgrep -f "rusk-proxy" >/dev/null 2>&1; then
    pkill -9 -f "rusk-proxy" >/dev/null 2>&1 || true
    sleep 0.5
  fi
fi

# Extract dashboard URL from config if enabled
DASHBOARD_BIND="$(awk '
  /^\[dashboard\]/ { in_dash=1; next }
  /^\[/ { in_dash=0 }
  in_dash && /^bind[[:space:]]*=/ {
    gsub(/["[:space:]]/, "", $0)
    sub(/^bind=/, "", $0)
    print $0
    exit
  }
' "$CONFIG_PATH" || true)"

echo "==> Validate cấu hình: $CONFIG_PATH"
"$BIN_PATH" --config "$CONFIG_PATH" --validate

if [[ "$OPEN_DASHBOARD" == true && -n "$DASHBOARD_BIND" ]]; then
  (
    sleep 1.5
    open "http://${DASHBOARD_BIND}" >/dev/null 2>&1 || true
  ) &
fi

echo "==> Đang khởi chạy Rusk Proxy..."
if [[ -n "$DASHBOARD_BIND" ]]; then
  echo "    Dashboard: http://${DASHBOARD_BIND}"
fi
echo "    Nhấn Ctrl+C để dừng."
echo

exec "$BIN_PATH" --config "$CONFIG_PATH"
