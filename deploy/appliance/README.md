# Rusk Proxy Appliance Guide

Bộ đóng gói **Rusk Proxy Appliance** giúp biến Mini PC (Intel N100/J4125), x86 router box (2–4 cổng LAN), server vật lý hoặc VM (ESXi/Proxmox/KVM) thành thiết bị Reverse Proxy / Gateway hoàn chỉnh kiểu OPNsense.

## 1. Các thành phần có sẵn

| File | Chức năng |
|---|---|
| `rusk-console.sh` | Menu TTY1 kiểu OPNsense (xem IP/URL Dashboard, đổi IP tĩnh, reset mật khẩu Admin, restart/logs, bật Gateway 2-NIC, reboot/shutdown) |
| `setup-appliance.sh` | Cài `.deb` + `rusk-proxy-updater.path` + TTY1 Console + mở `ufw` (`22`, `80`, `443`, `9090`) + tuỳ chọn **Gateway 2-NIC** (NAT + `dnsmasq` DHCP) |
| `user-data.example` | Mẫu Ubuntu Autoinstall tự động cài OS + Rusk Proxy không cần thao tác tay |
| `build-iso.sh` | Script tạo file USB bootable ISO (`rusk-proxy-appliance.iso`) trên máy Linux |

## 2. Cách 1 — Cài nhanh lên Ubuntu Server sẵn có (khuyên dùng)

```bash
# Chế độ Reverse Proxy / WAF
sudo ./deploy/appliance/setup-appliance.sh --deb dist/rusk-proxy_0.1.0-1_amd64.deb

# Chế độ Gateway 2-NIC kiểm soát Internet (WAN = eth0, LAN = eth1)
sudo ./deploy/appliance/setup-appliance.sh \
  --deb dist/rusk-proxy_0.1.0-1_amd64.deb \
  --gateway --wan eth0 --lan eth1 --lan-cidr 192.168.50.1/24
```

Sau khi cài xong, ở màn hình vật lý (TTY1) gõ hoặc đăng nhập sẽ tự hiện menu `rusk-console`.

## 3. Cách 2 — Tạo USB Bootable ISO cài lên phần cứng mới

1. Tạo bản sao `user-data.example` và thay **password hash** thật (`mkpasswd -m sha-512`).
2. Trên máy Linux (cài `xorriso`), chạy:
   ```bash
   ./deploy/appliance/build-iso.sh \
     --base-iso ubuntu-24.04-live-server-amd64.iso \
     --deb dist/rusk-proxy_0.1.0-1_amd64.deb \
     --user-data deploy/appliance/user-data.local \
     --out dist/rusk-proxy-appliance.iso
   ```
3. Ghi file `dist/rusk-proxy-appliance.iso` ra USB bằng **BalenaEtcher** hoặc `dd`, cắm vào thiết bị vật lý và boot.

## 4. Lưu ý khi bật Gateway 2-NIC
- `dnsmasq` được cấu hình `port=0` (chỉ cấp DHCP, nhường port `53` cho **Rusk Proxy Egress DNS Filter**).
- Sau khi vào Dashboard → tab **Kiểm soát Internet**, bật module và đặt:
  - `proxy_bind`: `192.168.50.1:3128`
  - `dns_bind`: `192.168.50.1:53`
