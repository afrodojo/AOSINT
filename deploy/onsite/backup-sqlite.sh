#!/usr/bin/env bash
set -euo pipefail

DB_PATH="${AOSINT_DB_PATH:-/var/lib/aosint/aosint-onsite.db}"
BACKUP_DIR="${1:-/var/lib/aosint/backups}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"

if [ ! -f "$DB_PATH" ]; then
  echo "ERROR: Database not found at $DB_PATH" >&2
  exit 1
fi

mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="$BACKUP_DIR/aosint-onsite-$STAMP.db"

# Atomic online snapshot via Node 22+ built-in node:sqlite VACUUM INTO
node --input-type=module -e '
  import { DatabaseSync } from "node:sqlite";
  const [src, dst] = process.argv.slice(1);
  const db = new DatabaseSync(src);
  db.exec(`VACUUM INTO '\''${dst.replace(/'/g, "'\'''\''")}'\''`);
  db.close();
' "$DB_PATH" "$OUT_FILE"

chmod 600 "$OUT_FILE"
sha256sum "$OUT_FILE" > "$OUT_FILE.sha256"

# Prune snapshots older than RETENTION_DAYS
find "$BACKUP_DIR" -type f -name 'aosint-onsite-*.db*' -mtime +"$RETENTION_DAYS" -delete

echo "Created verified SQLite snapshot: $OUT_FILE"
cat "$OUT_FILE.sha256"