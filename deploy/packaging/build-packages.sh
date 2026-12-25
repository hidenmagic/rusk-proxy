#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Rusk Proxy - Build .deb (apt) and .rpm (dnf) packages
# Usage:
#   ./deploy/packaging/build-packages.sh            # Build both .deb & .rpm
#   ./deploy/packaging/build-packages.sh --deb      # Build .deb only
#   ./deploy/packaging/build-packages.sh --rpm      # Build .rpm only
#   ./deploy/packaging/build-packages.sh --k8s      # Include --features k8s
#   ./deploy/packaging/build-packages.sh --docker   # Force build via Docker
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
DIST_DIR="$PROJECT_DIR/dist"

BUILD_DEB=0
BUILD_RPM=0
ENABLE_K8S=0
USE_DOCKER=0
DOCKER_IMAGE="${DOCKER_IMAGE:-rust:1-bookworm}"

for arg in "$@"; do
  case "$arg" in
    --deb) BUILD_DEB=1 ;;
    --rpm) BUILD_RPM=1 ;;
    --all) BUILD_DEB=1; BUILD_RPM=1 ;;
    --k8s) ENABLE_K8S=1 ;;
    --docker) USE_DOCKER=1 ;;
    -h|--help)
      sed -n '4,11p' "$0"
      exit 0
      ;;
    *)
      echo "[!] Tuỳ chọn không hợp lệ: $arg"
      exit 1
      ;;
  esac
done

if [ "$BUILD_DEB" -eq 0 ] && [ "$BUILD_RPM" -eq 0 ]; then
  BUILD_DEB=1
  BUILD_RPM=1
fi

OS_NAME="$(uname -s)"
if [ "$OS_NAME" != "Linux" ]; then
  USE_DOCKER=1
fi

mkdir -p "$DIST_DIR"

run_native_build() {
  cd "$PROJECT_DIR"
  export PATH="$HOME/.cargo/bin:$PATH"

  if ! command -v cargo >/dev/null 2>&1; then
    echo "[!] Không tìm thấy cargo. Hãy cài Rust trước."
    exit 1
  fi

  if [ "$BUILD_DEB" -eq 1 ] && ! cargo deb --version >/dev/null 2>&1; then
    echo "==> Đang cài cargo-deb..."
    cargo install cargo-deb --locked
  fi

  if [ "$BUILD_RPM" -eq 1 ] && ! cargo generate-rpm --version >/dev/null 2>&1; then
    echo "==> Đang cài cargo-generate-rpm..."
    cargo install cargo-generate-rpm --locked
  fi

  echo "==> Building release binary..."
  if [ "$ENABLE_K8S" -eq 1 ]; then
    cargo build --release --features k8s
  else
    cargo build --release
  fi

  if [ "$BUILD_DEB" -eq 1 ]; then
    echo "==> Đóng gói .deb..."
    cargo deb --no-build --output "$DIST_DIR"
  fi

  if [ "$BUILD_RPM" -eq 1 ]; then
    echo "==> Đóng gói .rpm..."
    cargo generate-rpm
    cp -f target/generate-rpm/*.rpm "$DIST_DIR/"
  fi
}

if [ "$USE_DOCKER" -eq 1 ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "[!] Đang chạy trên $OS_NAME và không tìm thấy Docker."
    echo "    Cài Docker Desktop hoặc chạy trực tiếp script này trên máy Linux (Ubuntu/Rocky/CentOS)."
    exit 1
  fi

  echo "==> Build gói Linux bằng Docker ($DOCKER_IMAGE)..."
  FEATURES_FLAG=""
  if [ "$ENABLE_K8S" -eq 1 ]; then
    FEATURES_FLAG="--features k8s"
  fi

  CONTAINER_CMD="set -euo pipefail; mkdir -p /src/dist"
  if [ "$BUILD_DEB" -eq 1 ]; then
    CONTAINER_CMD="$CONTAINER_CMD; command -v cargo-deb >/dev/null 2>&1 || cargo install cargo-deb --locked"
  fi
  if [ "$BUILD_RPM" -eq 1 ]; then
    CONTAINER_CMD="$CONTAINER_CMD; command -v cargo-generate-rpm >/dev/null 2>&1 || cargo install cargo-generate-rpm --locked"
  fi
  CONTAINER_CMD="$CONTAINER_CMD; cd /src; cargo build --release $FEATURES_FLAG"
  if [ "$BUILD_DEB" -eq 1 ]; then
    CONTAINER_CMD="$CONTAINER_CMD; cargo deb --no-build --output /src/dist"
  fi
  if [ "$BUILD_RPM" -eq 1 ]; then
    CONTAINER_CMD="$CONTAINER_CMD; cargo generate-rpm; cp -f target/generate-rpm/*.rpm /src/dist/"
  fi

  docker run --rm \
    -v "$PROJECT_DIR:/src" \
    -v "rusk-proxy-cargo-registry:/usr/local/cargo/registry" \
    -v "rusk-proxy-cargo-bin:/usr/local/cargo/bin" \
    -v "rusk-proxy-linux-target:/src/target" \
    -w /src \
    "$DOCKER_IMAGE" \
    bash -c "$CONTAINER_CMD"
else
  run_native_build
fi

echo
echo "==> Hoàn tất! Các gói đã xuất tại $DIST_DIR:"
ls -lh "$DIST_DIR"/*.deb "$DIST_DIR"/*.rpm 2>/dev/null || true
echo
echo "Cài trên Ubuntu/Debian:"
echo "  sudo apt install ./dist/rusk-proxy_*.deb"
echo "Cài trên CentOS/RHEL/Rocky/Fedora:"
echo "  sudo dnf install ./dist/rusk-proxy-*.rpm"
