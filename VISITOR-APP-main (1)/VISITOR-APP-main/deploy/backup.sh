#!/usr/bin/env bash
# Saves a compressed copy of the database and deletes copies older than 30 days.
set -euo pipefail
DIR=/var/backups/visitors
mkdir -p "$DIR"
cd /tmp
runuser -u postgres -- pg_dump visitors | gzip > "$DIR/visitors_$(date +%F).sql.gz"
find "$DIR" -name 'visitors_*.sql.gz' -mtime +30 -delete
