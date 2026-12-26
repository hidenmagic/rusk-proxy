#!/usr/bin/env bash
# ==============================================================================
# Rusk Proxy Appliance - TTY1 Console Menu (OPNsense / pfSense style)
# Installed to /usr/local/bin/rusk-console and launched on local console.
# ==============================================================================

set -u

BIN="/usr/bin/rusk-proxy"
[[ -x "/usr/local/bin/rusk-proxy" ]] && BIN="/usr/local/bin/rusk-proxy"
CONFIG_FILE="/etc/rusk-proxy/config.toml"
DATA_DIR="/var/lib/rusk-proxy"

get_dash_port() {
  local bind port
  bind="$(grep -E '^\s*bind\s*=' "$CONFIG_FILE" 2>/dev/null | head -n1 | sed -E 's/.*"([^"]+)".*/\1/' || true)"
  port="${bind##*:}"
  if [[ -z "$port" || ! "$port" =~ ^[0-9]+$ ]]; then port="9090"; fi
  echo "$port"
}

show_banner() {
  local port ips status ver
  port="$(get_dash_port)"
  ips="$(hostname -I 2>/dev/null | awk '{for(i=1;i<=NF;i++) printf "%s  ", $i}' || true)"
  status="$(systemctl is-active rusk-proxy 2>/dev/null || echo 'unknown')"
  ver="$("$BIN" --help 2>/dev/null | head -n1 || echo 'Rusk Proxy')"
  clear
  echo "=================================================================="
  echo "   RUSK PROXY APPLIANCE  (${status})"
  echo "   ${ver}"
  echo "=================================================================="
  echo
  echo "  Interfaces & IP addresses:"
  ip -br -4 addr show scope global 2>/dev/null | awk '{printf "    %-12s %-18s %s\n", $1, $3, $2}' || true
  echo
  if [[ -n "$ips" ]]; then
    local first_ip
    first_ip="$(echo "$ips" | awk '{print $1}')"
    echo "  Dashboard URL : http://${first_ip}:${port}"
  else
    echo "  Dashboard URL : http://<IP>:${port}"
  fi
  echo "  Config file   : ${CONFIG_FILE}"
  echo
  echo "------------------------------------------------------------------"
  echo "  1) Set static IP / Gateway / DNS (netplan)"
  echo "  2) Reset Admin Dashboard password"
  echo "  3) Restart Rusk Proxy service"
  echo "  4) View live Rusk Proxy logs"
  echo "  5) Configure Gateway 2-NIC mode (NAT + DHCP)"
  echo "  6) Open shell"
  echo "  7) Reboot system"
  echo "  8) Power off system"
  echo "------------------------------------------------------------------"
}

configure_static_ip() {
  echo
  echo "Available interfaces:"
  ip -br link show | awk '{print "  - " $1 " (" $2 ")"}'
  read -r -p "Interface name (e.g. eth0 / enp1s0): " iface
  [[ -z "$iface" ]] && return
  read -r -p "IP/CIDR (e.g. 192.168.1.10/24): " ip_cidr
  read -r -p "Gateway (e.g. 192.168.1.1): " gw
  read -r -p "DNS servers (comma-separated, e.g. 1.1.1.1,8.8.8.8): " dns
  [[ -z "$ip_cidr" ]] && return

  local file="/etc/netplan/99-rusk-${iface}.yaml"
  sudo tee "$file" >/dev/null <<EOF
network:
  version: 2
  ethernets:
    ${iface}:
      dhcp4: no
      addresses: [${ip_cidr}]
EOF
  if [[ -n "$gw" ]]; then
    sudo tee -a "$file" >/dev/null <<EOF
      routes:
        - to: default
          via: ${gw}
EOF
  fi
  if [[ -n "$dns" ]]; then
    sudo tee -a "$file" >/dev/null <<EOF
      nameservers:
        addresses: [${dns}]
EOF
  fi
  sudo chmod 0600 "$file"
  sudo netplan apply && echo "Applied $file successfully." || echo "Failed to apply netplan."
  read -r -p "Press Enter to continue..." _
}

reset_admin_password() {
  echo
  read -r -p "Admin username [admin]: " user
  user="${user:-admin}"
  read -r -s -p "New password (min 6 chars): " pass1
  echo
  read -r -s -p "Confirm new password: " pass2
  echo
  if [[ "$pass1" != "$pass2" || ${#pass1} -lt 6 ]]; then
    echo "Passwords do not match or are shorter than 6 characters."
  else
    (cd "$DATA_DIR" && sudo -u rusk-proxy "$BIN" --reset-password "$user" --new-password "$pass1") && \
      sudo systemctl restart rusk-proxy
  fi
  read -r -p "Press Enter to continue..." _
}

configure_gateway_mode() {
  echo
  echo "Available interfaces:"
  ip -br link show | awk '{print "  - " $1 " (" $2 ")"}'
  read -r -p "WAN interface (connected to Modem): " wan
  read -r -p "LAN interface (connected to users): " lan
  read -r -p "LAN subnet IP [192.168.50.1/24]: " lan_cidr
  lan_cidr="${lan_cidr:-192.168.50.1/24}"
  if [[ -z "$wan" || -z "$lan" ]]; then
    echo "Cancelled."
  else
    sudo /usr/local/lib/rusk-proxy/setup-appliance.sh --gateway --wan "$wan" --lan "$lan" --lan-cidr "$lan_cidr"
  fi
  read -r -p "Press Enter to continue..." _
}

while true; do
  show_banner
  read -r -p "Select an option [1-8]: " choice
  case "$choice" in
    1) configure_static_ip ;;
    2) reset_admin_password ;;
    3) sudo systemctl restart rusk-proxy && sudo systemctl status rusk-proxy --no-pager -n 5; read -r -p "Press Enter..." _ ;;
    4) sudo journalctl -u rusk-proxy -f ;;
    5) configure_gateway_mode ;;
    6) exec "${SHELL:-/bin/bash}" ;;
    7) sudo reboot ;;
    8) sudo poweroff ;;
    *) ;;
  esac
done
