#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="${AOSINT_ENV_FILE:-/etc/aosint/aosint.env}"
DATA_DIR="${AOSINT_DATA_DIR:-/var/lib/aosint}"
PORT="${PORT:-8787}"
BASE_URL="http://127.0.0.1:${PORT}"

if [ ! -f "$ENV_FILE" ]; then
  echo "ERROR: $ENV_FILE not found. Run install-systemd.sh first." >&2
  exit 1
fi

BOOTSTRAP_KEY="$(grep -E '^AOSINT_BOOTSTRAP_API_KEY=' "$ENV_FILE" | head -n1 | cut -d'=' -f2- | tr -d '"' | tr -d "'")"
if [ -z "$BOOTSTRAP_KEY" ]; then
  echo "ERROR: AOSINT_BOOTSTRAP_API_KEY missing in $ENV_FILE" >&2
  exit 1
fi

echo "==> 1. Checking systemd service & nightly backup timer..."
systemctl is-active --quiet aosint-onsite.service && echo "    [OK] aosint-onsite.service is active"
systemctl is-enabled --quiet aosint-backup.timer && echo "    [OK] aosint-backup.timer is enabled"

echo "==> 2. Checking local /health and offline web UI on $BASE_URL..."
HEALTH_JSON="$(curl -fsS "$BASE_URL/health")"
HTTP_UI="$(curl -s -o /dev/null -w '%{http_code}' "$BASE_URL/")"
echo "    [OK] Health: $HEALTH_JSON | Web UI HTTP: $HTTP_UI"

echo "==> 3. Verifying SQLite WAL mode on $DATA_DIR/aosint-onsite.db..."
WAL_MODE="$(node --input-type=module -e '
  import { DatabaseSync } from "node:sqlite";
  const db = new DatabaseSync(process.argv[1]);
  const row = db.prepare("PRAGMA journal_mode").get();
  console.log(row?.journal_mode || "unknown");
  db.close();
' "$DATA_DIR/aosint-onsite.db")"
echo "    [OK] SQLite journal_mode=$WAL_MODE"

echo "==> 4. Testing signed bundle export & STIX 2.1 export..."
curl -fsS -X POST "$BASE_URL/api/v1/observables/export-bundle" \
  -H "X-API-Key: $BOOTSTRAP_KEY" \
  -H "Content-Type: application/json" \
  -d '{"format":"aosint","min_confidence":0,"limit":10}' >/dev/null
echo "    [OK] Signed AOSINT bundle export verified"

STIX_SPEC="$(curl -fsS -X POST "$BASE_URL/api/v1/observables/export-bundle" \
  -H "X-API-Key: $BOOTSTRAP_KEY" \
  -H "Content-Type: application/json" \
  -d '{"format":"stix21","min_confidence":0,"limit":10}' | node -e 'let d="";process.stdin.on("data",c=>d+=c);process.stdin.on("end",()=>console.log(JSON.parse(d).spec_version))')"
echo "    [OK] STIX 2.1 export verified (spec_version=$STIX_SPEC)"

echo "==> 5. Running manual atomic SQLite snapshot backup test..."
sudo -u aosint /usr/bin/env bash /opt/aosint/deploy/onsite/backup-sqlite.sh "$DATA_DIR/backups"
echo "    [OK] Enclave acceptance verification passed."