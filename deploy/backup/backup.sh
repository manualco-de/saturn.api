#!/bin/sh
set -euo pipefail

# One backup run: dump, encrypt, upload, prune. The dump is piped straight into age,
# so an unencrypted copy never touches disk. Any failing step stops the script.
: "${BACKUP_AGE_RECIPIENT:?set BACKUP_AGE_RECIPIENT}"
: "${BACKUP_REMOTE:?set BACKUP_REMOTE}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"

file_name="saturn-$(date -u +%Y%m%dT%H%M%SZ).dump.age"

pg_dump --format=custom --dbname=saturn \
  | age --recipient "$BACKUP_AGE_RECIPIENT" \
  | rclone rcat "$BACKUP_REMOTE/$file_name"

rclone delete "$BACKUP_REMOTE" --min-age "${RETENTION_DAYS}d" --include "saturn-*.dump.age"

echo "backup $file_name uploaded"
