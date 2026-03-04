#!/bin/bash
# Simple PostgreSQL Backup Script for SentinelNG

BACKUP_DIR="/data/backups"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
DB_NAME="sentinel"
DB_USER="sentinel"
DB_HOST="postgres-service"
BACKUP_FILE="${BACKUP_DIR}/${DB_NAME}_backup_${TIMESTAMP}.sql"

echo "Starting SentinelNG database backup..."

# Ensure backup directory exists
mkdir -p ${BACKUP_DIR}

# Run pg_dump
# Note: PGPASSWORD should be set in the environment where this script runs
pg_dump -h ${DB_HOST} -U ${DB_USER} -F p -d ${DB_NAME} -f ${BACKUP_FILE}

if [ $? -eq 0 ]; then
    echo "Backup completed successfully: ${BACKUP_FILE}"
    
    # Optional: Keep only the last 7 days of backups
    find ${BACKUP_DIR} -name "${DB_NAME}_backup_*.sql" -type f -mtime +7 -delete
    echo "Old backups cleaned up."
else
    echo "Backup failed!"
    exit 1
fi
