#!/usr/bin/env bash
# Installs PostgreSQL on AlmaLinux and creates the "visitors" database and user.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo bash deploy/setup-postgres.sh"; exit 1; }
cd /tmp

dnf module enable -y postgresql:16 || dnf module enable -y postgresql:15 || true
dnf install -y postgresql-server
[ -f /var/lib/pgsql/data/PG_VERSION ] || postgresql-setup --initdb

# AlmaLinux only allows "ident" logins from the same machine by default; switch to passwords.
sed -i 's/\(127\.0\.0\.1\/32 *\)ident/\1scram-sha-256/; s/\(::1\/128 *\)ident/\1scram-sha-256/' /var/lib/pgsql/data/pg_hba.conf
systemctl enable --now postgresql
systemctl restart postgresql

while true; do
  read -r -s -p "Choose a database password (letters and numbers only, 8+ characters): " PW; echo
  [[ "$PW" =~ ^[A-Za-z0-9]{8,}$ ]] && break
  echo "Use only letters and numbers, at least 8 characters."
done

PSQL="runuser -u postgres -- psql -v ON_ERROR_STOP=1"
if runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='visitors'" | grep -q 1; then
  $PSQL -c "ALTER USER visitors WITH PASSWORD '$PW';"
else
  $PSQL -c "CREATE USER visitors WITH PASSWORD '$PW';"
fi
runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_database WHERE datname='visitors'" | grep -q 1 \
  || $PSQL -c "CREATE DATABASE visitors OWNER visitors;"

echo
echo "Done. Put this line in your .env file:"
echo "DATABASE_URL=postgres://visitors:$PW@127.0.0.1:5432/visitors"
