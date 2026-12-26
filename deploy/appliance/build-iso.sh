#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Rusk Proxy - Bootable Ubuntu Autoinstall ISO Builder
# Runs on Linux (requires: xorriso, p7zip-full or bsdtar).
#
# Usage:
#   ./deploy/appliance/build-iso.sh \
#     --base-iso ubuntu-24.04-live-server-amd64.iso \
#     --deb dist/rusk-proxy_0.1.0-1_amd64.deb \
#     --out dist/rusk-proxy-appliance.iso
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

BASE_ISO=""
DEB_FILE=""
OUT_ISO="$PROJECT_DIR/dist/rusk-proxy-appliance.iso"
USER_DATA="$SCRIPT_DIR/user-data.example"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base-iso) BASE_ISO="$2"; shift 2 ;;
    --deb) DEB_FILE="$2"; shift 2 ;;
    --out) OUT_ISO="$2"; shift 2 ;;
    --user-data) USER_DATA="$2"; shift 2 ;;
    -h|--help) sed -n '4,12p' "$0"; exit 0 ;;
    *) echo "[!] Unknown option: $1"; exit 1 ;;
  esac
done

if [[ -z "$BASE_ISO" || ! -f "$BASE_ISO" ]]; then
  echo "[!] Please provide --base-iso <ubuntu-server-amd64.iso>"
  exit 1
fi
if [[ -z "$DEB_FILE" || ! -f "$DEB_FILE" ]]; then
  echo "[!] Please provide --deb <rusk-proxy_*.deb>"
  exit 1
fi
if ! command -v xorriso >/dev/null 2>&1; then
  echo "[!] Missing xorriso. Install with: sudo apt-get install -y xorriso"
  exit 1
fi

WORK="$(mktemp -d /tmp/rusk-iso.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/iso" "$WORK/nocloud" "$(dirname "$OUT_ISO")"

echo "==> [1/3] Extracting base Ubuntu ISO..."
xorriso -osirrox on -indev "$BASE_ISO" -extract / "$WORK/iso"
chmod -R u+w "$WORK/iso"

echo "==> [2/3] Injecting autoinstall config & Rusk Proxy package..."
mkdir -p "$WORK/iso/nocloud" "$WORK/iso/rusk/deploy/appliance" "$WORK/iso/rusk/deploy/updater"
cp -f "$USER_DATA" "$WORK/iso/nocloud/user-data"
touch "$WORK/iso/nocloud/meta-data"
cp -f "$DEB_FILE" "$WORK/iso/rusk/"
cp -f "$PROJECT_DIR"/deploy/appliance/*.sh "$WORK/iso/rusk/deploy/appliance/"
cp -f "$PROJECT_DIR"/deploy/updater/* "$WORK/iso/rusk/deploy/updater/"

# Enable autoinstall kernel parameter in GRUB config
if [[ -f "$WORK/iso/boot/grub/grub.cfg" ]]; then
  sed -i 's|---|autoinstall ds=nocloud\\;s=/cdrom/nocloud/ ---|g' "$WORK/iso/boot/grub/grub.cfg"
fi

echo "==> [3/3] Building bootable ISO: $OUT_ISO"
xorriso -as mkisofs \
  -r -V "RUSK_PROXY_APPLIANCE" \
  -o "$OUT_ISO" \
  -J -l \
  -iso-level 3 \
  -c boot.catalog \
  -b boot/grub/i386-pc/eltorito.img \
  -no-emul-boot -boot-load-size 4 -boot-info-table \
  --grub2-boot-info \
  -eltorito-alt-boot \
  -e EFI/boot/bootx64.efi \
  -no-emul-boot \
  "$WORK/iso"

echo "==> Done! Appliance ISO created at: $OUT_ISO"
ls -lh "$OUT_ISO"
