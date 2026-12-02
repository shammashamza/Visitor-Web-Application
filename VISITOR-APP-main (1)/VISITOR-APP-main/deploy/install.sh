#!/usr/bin/env bash
# Installs or updates the app in /opt/visitors and runs it as a service.
# Run from the app folder:  sudo bash deploy/install.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo bash deploy/install.sh"; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"
DEST=/opt/visitors

command -v node >/dev/null || { echo "Node.js is not installed. Run: dnf install -y nodejs   (on AlmaLinux 8/9 first run: dnf module enable -y nodejs:20)"; exit 1; }
command -v npm >/dev/null || dnf install -y nodejs-npm || dnf install -y npm || { echo "npm is missing and could not be installed."; exit 1; }
[ "$(node -p 'process.versions.node.split(".")[0]')" -ge 18 ] || { echo "Node.js 18 or newer is required."; exit 1; }
[ -f "$SRC/.env" ] || [ -f "$DEST/.env" ] || { echo "Create the settings file first:  cp .env.example .env  &&  nano .env"; exit 1; }

id visitors >/dev/null 2>&1 || useradd -r -m -d "$DEST" -s /sbin/nologin visitors
mkdir -p "$DEST"
cp -r "$SRC/public" "$SRC/server.js" "$SRC/daily-report-pdf.js" "$SRC/email-recipients.js" "$SRC/two-factor.js" "$SRC/usernames.js" "$SRC/package.json" "$DEST/"
[ -f "$SRC/.env" ] && cp -n "$SRC/.env" "$DEST/.env" || true   # never overwrite an existing .env

( cd "$DEST" && npm install --omit=dev )
chown -R visitors:visitors "$DEST"
chmod 600 "$DEST/.env"

cp "$SRC/deploy/visitors.service" /etc/systemd/system/visitors.service
systemctl daemon-reload
systemctl enable visitors
systemctl restart visitors
sleep 4
journalctl -u visitors -n 15 --no-pager
echo
echo "If the last line says 'Running on http://localhost:3000', the app is up."
