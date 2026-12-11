#!/usr/bin/env bash
# Removes the Caddy GUI service and binary.
# By default user data (database, uploaded certificates) is kept.
# Pass --purge to also remove /var/lib/caddy-gui and /etc/caddy-gui.
# This never touches Caddy itself or /etc/caddy/Caddyfile.
set -euo pipefail

PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

[ "$(id -u)" -eq 0 ] || { echo "error: must run as root" >&2; exit 1; }

systemctl disable --now caddy-gui 2>/dev/null || true
rm -f /etc/systemd/system/caddy-gui.service /usr/local/bin/caddy-gui
systemctl daemon-reload

if [ "$PURGE" -eq 1 ]; then
  rm -rf /var/lib/caddy-gui /etc/caddy-gui
  echo "Caddy GUI removed (including data and configuration)."
else
  echo "Caddy GUI removed. Data kept in /var/lib/caddy-gui and /etc/caddy-gui."
  echo "Re-run with --purge to delete them too."
fi
