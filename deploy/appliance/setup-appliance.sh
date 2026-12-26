#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Rusk Proxy - Appliance Provisioning Script (Ubuntu / Debian)
# Configures:
#   1. Rusk Proxy package (.deb) + OPNsense-style firmware updater (systemd.path)
#   2. TTY1 Console Menu (rusk-console)
#   3. Default UFW firewall rules (22, 80, 443, 9090)
#   4. Optional 2-NIC Gateway/Router mode (ip_forward + NAT MASQUERADE + dnsmasq)
#
# Usage:
#   sudo ./deploy/appliance/setup-appliance.sh [--deb /path/to/rusk-proxy.deb]
#   sudo ./deploy/appliance/setup-appliance.sh --gateway --wan eth0 --lan eth1 --lan-cidr 192.168.50.1/24
# ==============================================================================

if [[ "${EUID}" -ne 0 ]]; then
  echo "[!] Run with sudo: sudo $0"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

DEB_PATH=""
GATEWAY_MODE=0
WAN_IF=""
LAN_IF=""
LAN_CIDR="192.168.50.1/24"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --deb) DEB_PATH="$2"; shift 2 ;;
    --gateway) GATEWAY_MODE=1; shift ;;
    --wan) WAN_IF="$2"; shift 2 ;;
    --lan) LAN_IF="$2"; shift 2 ;;
    --lan-cidr) LAN_CIDR="$2"; shift 2 ;;
    -h|--help) sed -n '4,14p' "$0"; exit 0 ;;
    *) echo "[!] Unknown option: $1"; exit 1 ;;
  esac
done

echo "==> [1/4] Installing base appliance packages..."
apt-get update -y
apt-get install -y --no-install-recommends curl ca-certificates python3 ufw iproute2 nftables

if [[ -n "$DEB_PATH" && -f "$DEB_PATH" ]]; then
  echo "==> Installing Rusk Proxy from .deb: $DEB_PATH"
  DEBIAN_FRONTEND=noninteractive dpkg -i "$DEB_PATH" || apt-get install -f -y
fi

echo "==> Installing privileged Firmware Updater (systemd.path)..."
if [[ -x "$PROJECT_DIR/deploy/updater/install-updater.sh" ]]; then
  "$PROJECT_DIR/deploy/updater/install-updater.sh"
fi

echo "==> [2/4] Installing TTY1 Console Menu..."
install -d -m 0755 /usr/local/lib/rusk-proxy
install -m 0755 "$SCRIPT_DIR/setup-appliance.sh" /usr/local/lib/rusk-proxy/setup-appliance.sh
install -m 0755 "$SCRIPT_DIR/rusk-console.sh" /usr/local/bin/rusk-console

# Show dashboard URL hint on SSH/TTY login
cat > /etc/profile.d/rusk-appliance.sh <<'EOF'
if [ -n "$PS1" ] && [ "$(tty 2>/dev/null)" = "/dev/tty1" ] && [ -x /usr/local/bin/rusk-console ]; then
  /usr/local/bin/rusk-console
fi
EOF
chmod 0644 /etc/profile.d/rusk-appliance.sh

echo "==> [3/4] Configuring default UFW firewall rules..."
ufw allow 22/tcp comment "SSH" || true
ufw allow 80/tcp comment "Rusk Proxy HTTP" || true
ufw allow 443/tcp comment "Rusk Proxy HTTPS" || true
ufw allow 443/udp comment "Rusk Proxy HTTP/3" || true
ufw allow 9090/tcp comment "Rusk Proxy Dashboard" || true
ufw --force enable || true

if [[ "$GATEWAY_MODE" -eq 1 ]]; then
  if [[ -z "$WAN_IF" || -z "$LAN_IF" ]]; then
    echo "[!] Gateway mode requires --wan <if> and --lan <if>"
    exit 1
  fi
  echo "==> [4/4] Configuring 2-NIC Gateway mode (WAN=$WAN_IF, LAN=$LAN_IF, CIDR=$LAN_CIDR)..."
  apt-get install -y --no-install-recommends dnsmasq

  LAN_IP="${LAN_CIDR%/*}"
  LAN_PREFIX="$(echo "$LAN_IP" | awk -F. '{print $1"."$2"."$3}')"

  # Static IP on LAN interface
  cat > "/etc/netplan/99-rusk-lan.yaml" <<EOF
network:
  version: 2
  ethernets:
    ${LAN_IF}:
      dhcp4: no
      addresses: [${LAN_CIDR}]
EOF
  chmod 0600 /etc/netplan/99-rusk-lan.yaml
  netplan apply || true

  # Enable IPv4 forwarding
  echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-rusk-gateway.conf
  sysctl --system >/dev/null

  # Persistent nftables NAT masquerade
  cat > /etc/nftables.d-rusk-nat.nft <<EOF
table ip rusk_nat {
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "${WAN_IF}" masquerade
  }
}
EOF
  if ! grep -q "nftables.d-rusk-nat.nft" /etc/nftables.conf 2>/dev/null; then
    echo 'include "/etc/nftables.d-rusk-nat.nft"' >> /etc/nftables.conf
  fi
  systemctl enable --now nftables || true
  nft -f /etc/nftables.d-rusk-nat.nft || true

  # Allow DHCP, DNS (53), Forward Proxy (3128) on LAN
  ufw allow in on "$LAN_IF" to any port 67 proto udp comment "DHCP" || true
  ufw allow in on "$LAN_IF" to any port 53 comment "DNS Filter" || true
  ufw allow in on "$LAN_IF" to any port 3128 proto tcp comment "Forward Proxy" || true
  ufw route allow in on "$LAN_IF" out on "$WAN_IF" comment "LAN to WAN NAT" || true

  # Configure dnsmasq for DHCP only (port=0 leaves DNS port 53 free for Rusk Proxy Egress DNS Filter)
  cat > /etc/dnsmasq.d/rusk-lan.conf <<EOF
interface=${LAN_IF}
bind-interfaces
port=0
dhcp-range=${LAN_PREFIX}.50,${LAN_PREFIX}.200,255.255.255.0,12h
dhcp-option=option:router,${LAN_IP}
dhcp-option=option:dns-server,${LAN_IP}
EOF
  systemctl enable --now dnsmasq
  systemctl restart dnsmasq

  echo "==> Gateway mode configured!"
  echo "    LAN Gateway & DNS : ${LAN_IP}"
  echo "    DHCP Range        : ${LAN_PREFIX}.50 - ${LAN_PREFIX}.200"
  echo "    Note: Enable 'Kiểm soát Internet' in Rusk Dashboard (proxy_bind=${LAN_IP}:3128, dns_bind=${LAN_IP}:53)."
else
  echo "==> [4/4] Skipping Gateway 2-NIC setup (pass --gateway --wan ... --lan ... to enable)."
fi

if systemctl list-unit-files | grep -q '^rusk-proxy.service'; then
  systemctl enable --now rusk-proxy || true
fi

echo "==> Rusk Proxy Appliance setup completed!"
echo "    Console menu: /usr/local/bin/rusk-console"
