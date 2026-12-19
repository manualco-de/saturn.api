#!/bin/sh
set -euo pipefail

# Runs backup.sh every day at BACKUP_HOUR (UTC). A failed backup is logged and retried the next day.
BACKUP_HOUR="${BACKUP_HOUR:-3}"

while true; do
  now=$(date -u +%s)
  next=$(date -u -d "$(date -u +%Y-%m-%d) $(printf '%02d' "$BACKUP_HOUR"):00:00" +%s)
  if [ "$next" -le "$now" ]; then
    next=$((next + 86400))
  fi
  sleep $((next - now))
  backup.sh || echo "backup failed" >&2
done
