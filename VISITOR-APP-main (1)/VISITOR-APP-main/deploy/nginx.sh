#!/usr/bin/env bash
# Puts nginx in front of the app so staff can use http://SERVER_IP (no port number).
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo bash deploy/nginx.sh"; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"
dnf install -y nginx
cp "$SRC/deploy/nginx-visitors.conf" /etc/nginx/conf.d/visitors.conf
setsebool -P httpd_can_network_connect 1      # SELinux blocks nginx -> app by default
nginx -t
systemctl enable --now nginx
systemctl reload nginx
firewall-cmd --permanent --add-service=http && firewall-cmd --reload || echo "firewalld not running: open port 80 in your firewall yourself."
echo "Done. Open http://$(hostname -I | awk '{print $1}') from another PC."
