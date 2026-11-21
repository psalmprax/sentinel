#!/usr/bin/env bash
# Restore drill: prove the latest backup restores and is complete, without touching production.
#
#   PGHOST=... PGUSER=... PGPASSWORD=... SOURCE_DB=sentinel ./restore_drill.sh /data/backups/sentinel_X.dump
#
# 1. verifies the checksum, 2. restores into a scratch database, 3. compares row counts of every table
# with the source, 4. verifies the audit log's hash chain in the restored copy, 5. drops the scratch
# database. Exit code 0 only if every check passes. Run it on a schedule (for example monthly) and keep
# the output as evidence for auditors.
set -euo pipefail
DUMP="$1"
SOURCE_DB="${SOURCE_DB:-sentinel}"
SCRATCH="sentinel_restore_drill_$(date -u +%Y%m%d%H%M%S)"
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "1/5 checksum"
( cd "$(dirname "$DUMP")" && sha256sum -c "$(basename "$DUMP").sha256" )

echo "2/5 restore into $SCRATCH"
createdb "$SCRATCH"
trap 'dropdb --if-exists "$SCRATCH" >/dev/null 2>&1 || true' EXIT
pg_restore --no-owner --dbname="$SCRATCH" "$DUMP"

echo "3/5 row counts"
count_rows() {
  psql -d "$1" -At -c "SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY 1" |
  while read -r t; do echo "$t $(psql -d "$1" -At -c "SELECT count(*) FROM \"$t\"")"; done
}
count_rows "$SOURCE_DB" > /tmp/drill_source.txt
count_rows "$SCRATCH" > /tmp/drill_restored.txt
if ! diff -u /tmp/drill_source.txt /tmp/drill_restored.txt; then
  echo "Row counts differ (expected if the source changed after the backup was taken; re-run against a quiet source to confirm)."
  [ "${STRICT_COUNTS:-1}" = "1" ] && exit 1
fi

echo "4/5 audit chain"
DATABASE_URL="postgresql://${PGUSER}:${PGPASSWORD}@${PGHOST:-localhost}:${PGPORT:-5432}/${SCRATCH}" \
  python3 "$HERE/verify_audit_chain.py"

echo "5/5 clean up"
echo "restore drill passed: $(wc -l < /tmp/drill_restored.txt) tables, backup $(basename "$DUMP")"
