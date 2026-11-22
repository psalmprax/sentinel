#!/usr/bin/env bash
# PostgreSQL backup for SentinelNG: custom-format dump plus a SHA-256 checksum file.
#   PGHOST=... PGUSER=... PGPASSWORD=... PGDATABASE=sentinel ./backup.sh /data/backups
set -euo pipefail
DEST="${1:-/data/backups}"
KEEP_DAYS="${KEEP_DAYS:-14}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
FILE="${DEST}/${PGDATABASE:-sentinel}_${STAMP}.dump"
mkdir -p "$DEST"
pg_dump --format=custom --no-owner --file="$FILE"
sha256sum "$FILE" > "$FILE.sha256"
echo "backup: $FILE ($(du -h "$FILE" | cut -f1)) sha256 $(cut -d' ' -f1 "$FILE.sha256")"
find "$DEST" -name '*.dump*' -type f -mtime +"$KEEP_DAYS" -delete
