#!/usr/bin/env bash
set -euo pipefail

# CRUXTRAP Honeynet - Database Backup
BACKUP_DIR="${BACKUP_DIR:-/opt/cruxtrap-backups}"
RETENTION_DAYS="${RETENTION_DAYS:-7}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="${BACKUP_DIR}/cruxtrap_db_${TIMESTAMP}.sql.gz"

mkdir -p "$BACKUP_DIR"

echo "=== CRUXTRAP Database Backup ==="
echo "Backing up to: $BACKUP_FILE"

docker compose exec -T postgres pg_dump -U cruxtrap cruxtrap | gzip > "$BACKUP_FILE"

echo "  ✓ Backup complete: $(du -h "$BACKUP_FILE" | cut -f1)"

# Cleanup old backups
find "$BACKUP_DIR" -name "cruxtrap_db_*.sql.gz" -mtime "+$RETENTION_DAYS" -delete
echo "  ✓ Old backups cleaned (retention: ${RETENTION_DAYS}d)"

echo "=== Done ==="
