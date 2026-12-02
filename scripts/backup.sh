#!/usr/bin/env bash
# Backup script for code production data
# Run via cron: 0 2 * * * /path/to/backup.sh

set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/var/backups/code}"
RETENTION_DAYS="${RETENTION_DAYS:-30}"
TIMESTAMP=$(date -u +"%Y%m%d-%H%M%S")
BACKUP_NAME="code-backup-${TIMESTAMP}"

# Config (set via env or secrets)
DATABASE_URL="${DATABASE_URL}"
STRIPE_SECRET_KEY="${STRIPE_SECRET_KEY}"
DATA_DIR="${CODE_DATA_DIR:-/var/lib/code}"
S3_BUCKET="${BACKUP_S3_BUCKET}"
S3_PREFIX="${BACKUP_S3_PREFIX:-code/}"

log() { echo "[$(date -u +"%Y-%m-%dT%H:%M:%SZ")] $*"; }

mkdir -p "${BACKUP_DIR}"

log "Starting backup: ${BACKUP_NAME}"

# 1. Backup SQLite database
if [[ -f "${DATA_DIR}/code.db" ]]; then
    log "Backing up SQLite database..."
    sqlite3 "${DATA_DIR}/code.db" ".backup '${BACKUP_DIR}/${BACKUP_NAME}.db'"
    gzip "${BACKUP_DIR}/${BACKUP_NAME}.db"
    log "Database backup complete: ${BACKUP_DIR}/${BACKUP_NAME}.db.gz"
else
    log "WARNING: Database not found at ${DATA_DIR}/code.db"
fi

# 2. Backup evidence bundles
if [[ -d "${DATA_DIR}/evidence" ]]; then
    log "Backing up evidence bundles..."
    tar -czf "${BACKUP_DIR}/${BACKUP_NAME}-evidence.tar.gz" -C "${DATA_DIR}" evidence/
    log "Evidence backup complete"
fi

# 3. Backup settings
if [[ -f "${DATA_DIR}/settings.json" ]]; then
    log "Backing up settings..."
    cp "${DATA_DIR}/settings.json" "${BACKUP_DIR}/${BACKUP_NAME}-settings.json"
fi

# 4. Backup attestation key
if [[ -f "${DATA_DIR}/attestation.key" ]]; then
    log "Backing up attestation key..."
    cp "${DATA_DIR}/attestation.key" "${BACKUP_DIR}/${BACKUP_NAME}-attestation.key"
fi

# 5. Create manifest
cat > "${BACKUP_DIR}/${BACKUP_NAME}-manifest.json" <<EOF
{
  "timestamp": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "version": "1.0",
  "components": {
    "database": "${BACKUP_NAME}.db.gz",
    "evidence": "${BACKUP_NAME}-evidence.tar.gz",
    "settings": "${BACKUP_NAME}-settings.json",
    "attestation_key": "${BACKUP_NAME}-attestation.key"
  },
  "retention_days": ${RETENTION_DAYS}
}
EOF

# 6. Upload to S3 (if configured)
if [[ -n "${S3_BUCKET}" ]] && command -v aws &> /dev/null; then
    log "Uploading to S3..."
    aws s3 cp "${BACKUP_DIR}/${BACKUP_NAME}.db.gz" "s3://${S3_BUCKET}/${S3_PREFIX}${BACKUP_NAME}.db.gz" --storage-class STANDARD_IA
    aws s3 cp "${BACKUP_DIR}/${BACKUP_NAME}-evidence.tar.gz" "s3://${S3_BUCKET}/${S3_PREFIX}${BACKUP_NAME}-evidence.tar.gz" --storage-class STANDARD_IA
    aws s3 cp "${BACKUP_DIR}/${BACKUP_NAME}-settings.json" "s3://${S3_BUCKET}/${S3_PREFIX}${BACKUP_NAME}-settings.json"
    aws s3 cp "${BACKUP_DIR}/${BACKUP_NAME}-attestation.key" "s3://${S3_BUCKET}/${S3_PREFIX}${BACKUP_NAME}-attestation.key"
    aws s3 cp "${BACKUP_DIR}/${BACKUP_NAME}-manifest.json" "s3://${S3_BUCKET}/${S3_PREFIX}${BACKUP_NAME}-manifest.json"
    log "S3 upload complete"
fi

# 7. Cleanup old local backups
log "Cleaning up backups older than ${RETENTION_DAYS} days..."
find "${BACKUP_DIR}" -name "code-backup-*" -type f -mtime +${RETENTION_DAYS} -delete

log "Backup completed: ${BACKUP_NAME}"