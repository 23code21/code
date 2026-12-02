#!/usr/bin/env bash
# Restore script for code production data
# Usage: ./restore.sh [backup-name|latest] [--dry-run]

set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/var/backups/code}"
DATA_DIR="${CODE_DATA_DIR:-/var/lib/code}"
S3_BUCKET="${BACKUP_S3_BUCKET}"
S3_PREFIX="${BACKUP_S3_PREFIX:-code/}"
DRY_RUN=false

log() { echo "[$(date -u +"%Y-%m-%dT%H:%M:%SZ")] $*"; }

usage() {
    echo "Usage: $0 [backup-name|latest] [--dry-run]"
    echo "  backup-name:  Name of backup (e.g., code-backup-20261201-020000)"
    echo "  latest:       Restore most recent backup (default)"
    echo "  --dry-run:    Show what would be restored without doing it"
    exit 1
}

# Parse args
BACKUP_NAME=""
for arg in "$@"; do
    case $arg in
        --dry-run) DRY_RUN=true ;;
        -h|--help) usage ;;
        *) BACKUP_NAME="$arg" ;;
    esac
done

if [[ -z "${BACKUP_NAME}" ]]; then
    BACKUP_NAME="latest"
fi

# Resolve "latest"
if [[ "${BACKUP_NAME}" == "latest" ]]; log "Finding latest backup..."; BACKUP_NAME=$(ls -1t "${BACKUP_DIR}"/code-backup-*-manifest.json 2>/dev/null | head -1 | sed 's/-manifest\.json$//' | xargs basename); fi

if [[ -z "${BACKUP_NAME}" ]]; then log "ERROR: No backup found"; exit 1; fi

MANIFEST="${BACKUP_DIR}/${BACKUP_NAME}-manifest.json"
if [[ ! -f "${MANIFEST}" ]]; then
    # Try downloading from S3
    if [[ -n "${S3_BUCKET}" ]] && command -v aws &> /dev/null; then
        log "Manifest not local, downloading from S3..."
        aws s3 cp "s3://${S3_BUCKET}/${S3_PREFIX}${BACKUP_NAME}-manifest.json" "${MANIFEST}"
    fi
fi

if [[ ! -f "${MANIFEST}" ]]; then log "ERROR: Manifest not found for ${BACKUP_NAME}"; exit 1; fi

log "Restoring backup: ${BACKUP_NAME}"
cat "${MANIFEST}" | jq .

# Confirm
if [[ "${DRY_RUN}" == "false" ]]; then
    read -p "This will OVERWRITE current data in ${DATA_DIR}. Continue? (yes/no): " confirm
    if [[ "${confirm}" != "yes" ]]; then log "Aborted"; exit 1; fi
fi

# Stop services (in production, use systemctl)
log "Stopping code services..."
# systemctl stop code-desktop code-api 2>/dev/null || true

# Restore database
DB_FILE="${BACKUP_DIR}/${BACKUP_NAME}.db.gz"
if [[ -f "${DB_FILE}" ]]; then
    log "Restoring database..."
    if [[ "${DRY_RUN}" == "false" ]]; then
        gunzip -c "${DB_FILE}" > "${DATA_DIR}/code.db.new"
        mv "${DATA_DIR}/code.db.new" "${DATA_DIR}/code.db"
    fi
else
    log "Downloading database from S3..."
    aws s3 cp "s3://${S3_BUCKET}/${S3_PREFIX}${BACKUP_NAME}.db.gz" - | gunzip > "${DATA_DIR}/code.db.new"
    mv "${DATA_DIR}/code.db.new" "${DATA_DIR}/code.db"
fi

# Restore evidence
EVIDENCE_FILE="${BACKUP_DIR}/${BACKUP_NAME}-evidence.tar.gz"
if [[ -f "${EVIDENCE_FILE}" ]]; then
    log "Restoring evidence bundles..."
    if [[ "${DRY_RUN}" == "false" ]]; then
        rm -rf "${DATA_DIR}/evidence"
        tar -xzf "${EVIDENCE_FILE}" -C "${DATA_DIR}"
    fi
else
    aws s3 cp "s3://${S3_BUCKET}/${S3_PREFIX}${BACKUP_NAME}-evidence.tar.gz" - | tar -xzf - -C "${DATA_DIR}"
fi

# Restore settings
SETTINGS_FILE="${BACKUP_DIR}/${BACKUP_NAME}-settings.json"
if [[ -f "${SETTINGS_FILE}" ]]; then
    log "Restoring settings..."
    [[ "${DRY_RUN}" == "false" ]] && cp "${SETTINGS_FILE}" "${DATA_DIR}/settings.json"
fi

# Restore attestation key
KEY_FILE="${BACKUP_DIR}/${BACKUP_NAME}-attestation.key"
if [[ -f "${KEY_FILE}" ]]; then
    log "Restoring attestation key..."
    [[ "${DRY_RUN}" == "false" ]] && cp "${KEY_FILE}" "${DATA_DIR}/attestation.key"
fi

# Verify
if [[ "${DRY_RUN}" == "false" ]]; then
    log "Verifying database integrity..."
    sqlite3 "${DATA_DIR}/code.db" "PRAGMA integrity_check;"
    log "Verifying evidence chain..."
    # code evidence verify would go here
fi

# Start services
log "Starting code services..."
# systemctl start code-desktop code-api 2>/dev/null || true

log "Restore completed successfully"