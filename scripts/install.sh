#!/usr/bin/env bash
# Caddy GUI installer for Linux (systemd) servers.
#
# Usage:
#   sudo bash install.sh --binary ./caddy-gui            # from a local build
#   sudo CADDY_GUI_REPO=owner/repo CADDY_GUI_VERSION=v0.1.0 bash install.sh
#   curl -fsSL https://raw.githubusercontent.com/owner/repo/main/scripts/install.sh \
#     | sudo CADDY_GUI_REPO=owner/repo CADDY_GUI_VERSION=v0.1.0 bash
#
# The script is idempotent: re-running upgrades the binary in place
# (keeping a timestamped backup) and preserves an existing env file.
# On a fresh install it also generates a random admin account (see below).
set -euo pipefail

BINARY_SRC=""
VERSION="${CADDY_GUI_VERSION:-}"
REPO="${CADDY_GUI_REPO:-}"

usage() {
  sed -n '2,12p' "${BASH_SOURCE[0]:-/dev/null}" 2>/dev/null || true
}

while [ $# -gt 0 ]; do
  case "$1" in
    --binary) BINARY_SRC="${2:?--binary needs a path}"; shift 2 ;;
    --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) BINARY_SRC="$1"; shift ;;
  esac
done

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root (try: sudo bash install.sh ...)"
[ "$(uname -s)" = "Linux" ] || die "only Linux is supported"
command -v systemctl >/dev/null 2>&1 || die "systemctl not found — a systemd-based distro is required"

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

# --- resolve the binary to install ---
if [ -n "$BINARY_SRC" ]; then
  [ -f "$BINARY_SRC" ] || die "binary not found: $BINARY_SRC"
elif [ -n "$VERSION" ]; then
  [ -n "$REPO" ] || die "set CADDY_GUI_REPO=owner/repo when installing a release version"
  ASSET="caddy-gui_linux_${ARCH}.tar.gz"
  URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
  log "Downloading ${URL}"
  curl -fsSL "$URL" -o "${TMPDIR_WORK}/${ASSET}"
  # Verify checksum when the release ships checksums.txt (recommended).
  if curl -fsSL "https://github.com/${REPO}/releases/download/${VERSION}/checksums.txt" -o "${TMPDIR_WORK}/checksums.txt" 2>/dev/null; then
    EXPECTED="$(awk -v f="$ASSET" '$2 == f {print $1}' "${TMPDIR_WORK}/checksums.txt" | head -n1)"
    if [ -n "$EXPECTED" ]; then
      ACTUAL="$(sha256sum "${TMPDIR_WORK}/${ASSET}" | awk '{print $1}')"
      [ "$EXPECTED" = "$ACTUAL" ] || die "checksum mismatch for ${ASSET} (expected ${EXPECTED}, got ${ACTUAL})"
      log "Checksum OK"
    fi
  else
    log "WARNING: no checksums.txt found for ${VERSION} — skipping verification"
  fi
  tar -xzf "${TMPDIR_WORK}/${ASSET}" -C "$TMPDIR_WORK"
  BINARY_SRC="${TMPDIR_WORK}/caddy-gui"
elif [ -x "./caddy-gui" ]; then
  BINARY_SRC="./caddy-gui"
else
  die "no binary source given. Build first (make build) or pass --binary PATH / --version vX.Y.Z with CADDY_GUI_REPO set."
fi

# --- install binary (keep a backup of the previous one) ---
DEST=/usr/local/bin/caddy-gui
if [ -f "$DEST" ]; then
  cp -a "$DEST" "${DEST}.bak.$(date +%Y%m%d%H%M%S)"
  log "Backed up previous binary"
fi
install -m 0755 "$BINARY_SRC" "$DEST"
log "Installed $DEST"

# --- directories and environment config (never overwrite an existing env file) ---
mkdir -p /var/lib/caddy-gui/certs /etc/caddy-gui
chmod 0600 /var/lib/caddy-gui/caddy-gui.db 2>/dev/null || true
# Caddy runs as user "caddy" and must be able to traverse the data directory
# and read uploaded certificate/key files (group-readable), while the GUI DB
# and admin credentials stay root-only.
if id caddy >/dev/null 2>&1; then
  chgrp caddy /var/lib/caddy-gui /var/lib/caddy-gui/certs 2>/dev/null || true
  chmod 0710 /var/lib/caddy-gui 2>/dev/null || true
  chmod 0750 /var/lib/caddy-gui/certs 2>/dev/null || true
  find /var/lib/caddy-gui/certs -maxdepth 1 -type f -name '*.key' -exec chgrp caddy {} + -exec chmod 0640 {} + 2>/dev/null || true
  find /var/lib/caddy-gui/certs -maxdepth 1 -type f -name '*.crt' -exec chgrp caddy {} + -exec chmod 0644 {} + 2>/dev/null || true
fi
ENV_FILE=/etc/caddy-gui/caddy-gui.env
if [ ! -f "$ENV_FILE" ]; then
  cat > "$ENV_FILE" <<'EOF'
# Caddy GUI configuration. Edit and restart: systemctl restart caddy-gui
# Default bind is loopback-only; access via SSH tunnel or TLS admin vhost.
CADDY_GUI_ADDR=127.0.0.1:8090
CADDY_GUI_DB=/var/lib/caddy-gui/caddy-gui.db
CADDY_GUI_CADDYFILE=/etc/caddy/Caddyfile
CADDY_GUI_CERT_DIR=/var/lib/caddy-gui/certs
# CADDY_GUI_LOG_DIR=/var/log/caddy
EOF
  log "Wrote default config $ENV_FILE"
else
  log "Keeping existing config $ENV_FILE"
fi

# --- systemd unit (keep in sync with deploy/caddy-gui.service) ---
cat > /etc/systemd/system/caddy-gui.service <<'EOF'
[Unit]
Description=Caddy GUI - web management for the local Caddy reverse proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# Root is required for apt/systemctl and for writing /etc/caddy/Caddyfile.
# The service only listens on the address in the env file (loopback by
# default) and requires login — never expose it directly to the internet.
User=root
WorkingDirectory=/var/lib/caddy-gui
EnvironmentFile=-/etc/caddy-gui/caddy-gui.env
ExecStart=/usr/local/bin/caddy-gui
Restart=on-failure
RestartSec=3
PrivateTmp=true
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable caddy-gui >/dev/null 2>&1 || true
systemctl restart caddy-gui
log "Service caddy-gui restarted"

# --- health check ---
ADDR="$(grep -E '^CADDY_GUI_ADDR=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true)"
ADDR="${ADDR:-127.0.0.1:8090}"
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS "http://${ADDR}/api/setup-status" >/dev/null 2>&1; then
    log "Health check OK (${ADDR})"
    break
  fi
  sleep 1
  if [ "$_" -eq 10 ]; then
    die "service did not become healthy — check: journalctl -u caddy-gui -n 50"
  fi
done

# --- first-run admin account -------------------------------------------------
# If no admin exists yet, generate a strong random password, create the
# account through the same bootstrap API the web UI uses, print the
# credentials once, and store them in a root-only file. The password never
# touches the env file or shell history.
expand_admin=0
if curl -fsS "http://${ADDR}/api/setup-status" 2>/dev/null | grep -q '"needs_bootstrap":true'; then
  ADMIN_USER="${CADDY_GUI_ADMIN_USER:-admin}"
  case "$ADMIN_USER" in
    ''|*[!A-Za-z0-9_.-]*) die "invalid CADDY_GUI_ADMIN_USER (allowed: [A-Za-z0-9_.-])" ;;
  esac
  ADMIN_PASSWORD="$(head -c 36 /dev/urandom | base64 | tr -d '\n')"
  # username/password charsets are JSON-safe by construction ([A-Za-z0-9_.-]
  # for the username is enforced by the operator; the password is base64).
  curl -fsS -X POST -H 'Content-Type: application/json' \
    -d "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASSWORD}\"}" \
    "http://${ADDR}/api/auth/bootstrap" >/dev/null
  CRED_FILE=/var/lib/caddy-gui/admin-credentials.txt
  ( umask 077; printf 'Caddy GUI admin credentials (generated by install.sh)\nusername: %s\npassword: %s\n\nCopy these credentials, sign in, change the password in Settings, then delete this file.\n' \
      "$ADMIN_USER" "$ADMIN_PASSWORD" > "$CRED_FILE" )
  chmod 600 "$CRED_FILE"
  expand_admin=1
  cat <<OUT

================================================================
Admin account created (save these credentials now):
  username: ${ADMIN_USER}
  password: ${ADMIN_PASSWORD}
Also stored in ${CRED_FILE} (mode 0600, root only).
Change the password after your first login, then delete that file.
================================================================
OUT
else
  log "An admin account already exists — keeping it (no new credentials generated)"
fi

PRIMARY_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
cat <<OUT

Caddy GUI is installed and running.

Next steps:
  1. Open an SSH tunnel from your workstation:
       ssh -L 8090:127.0.0.1:8090 root@${PRIMARY_IP:-your-server}
  2. Visit http://127.0.0.1:8090 and sign in with the credentials above.
  3. In Settings, optionally set an admin domain so Caddy proxies the GUI
     over HTTPS itself — no SSH tunnel needed afterwards.

Configuration: ${ENV_FILE}   Logs: journalctl -u caddy-gui -f
OUT
[ "$expand_admin" -eq 1 ] || true
