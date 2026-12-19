#!/usr/bin/env bash
set -euo pipefail

APP_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALL_DIR="/opt/aosint"
DATA_DIR="/var/lib/aosint"
CONF_DIR="/etc/aosint"

if ! command -v node >/dev/null 2>&1; then
  echo "ERROR: Node.js 22+ is required (for built-in node:sqlite)." >&2
  exit 1
fi

id -u aosint >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin aosint

mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$CONF_DIR"
cp -a "$APP_SRC/package.json" "$APP_SRC/pnpm-workspace.yaml" "$INSTALL_DIR/"
mkdir -p "$INSTALL_DIR/deploy" && cp -a "$APP_SRC/node_modules" "$APP_SRC/packages" "$APP_SRC/apps" "$INSTALL_DIR/" && cp -a "$APP_SRC/deploy/onsite" "$INSTALL_DIR/deploy/"

if [ ! -f "$CONF_DIR/aosint.env" ]; then
  cp "$APP_SRC/deploy/onsite/aosint.env.example" "$CONF_DIR/aosint.env"
  GENERATED_KEY="aosint_enclave_$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  GENERATED_PEPPER="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  sed -i "s|aosint_onsite_change_me_before_start|$GENERATED_KEY|g" "$CONF_DIR/aosint.env"
  sed -i "s|change-this-onsite-pepper-before-start|$GENERATED_PEPPER|g" "$CONF_DIR/aosint.env"
  echo "Generated initial bootstrap API key in $CONF_DIR/aosint.env:"
  grep '^AOSINT_BOOTSTRAP_API_KEY=' "$CONF_DIR/aosint.env"
fi

chown -R aosint:aosint "$INSTALL_DIR" "$DATA_DIR"
chmod 750 "$CONF_DIR"
chmod 640 "$CONF_DIR/aosint.env"
chown root:aosint "$CONF_DIR/aosint.env"

cp "$APP_SRC/deploy/onsite/aosint-onsite.service" /etc/systemd/system/aosint-onsite.service
systemctl daemon-reload
cp "$APP_SRC/deploy/onsite/aosint-backup.service" /etc/systemd/system/aosint-backup.service
cp "$APP_SRC/deploy/onsite/aosint-backup.timer" /etc/systemd/system/aosint-backup.timer
systemctl daemon-reload
systemctl enable --now aosint-onsite.service
systemctl enable --now aosint-backup.timer

echo "AOSINT onsite service active on port 8787. Check status with: systemctl status aosint-onsite"

