#!/usr/bin/env bash
# Install a prebuilt Caddy binary with the Coraza WAF plugin from a caddy-gui
# GitHub Release (built by GitHub Actions). Avoids compiling Caddy + Coraza on
# the server, which can exhaust small VPS instances (e.g. 1 CPU / 1GB RAM).
#
# Usage:
#   sudo CADDY_GUI_REPO=owner/repo CADDY_GUI_VERSION=v0.2.0 bash install-waf.sh
#   curl -fsSL https://raw.githubusercontent.com/owner/repo/main/scripts/install-waf.sh \
#     | sudo CADDY_GUI_REPO=owner/repo CADDY_GUI_VERSION=v0.2.0 bash
#   sudo bash install-waf.sh --binary ./caddy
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
    --repo) REPO="${2:?--repo needs a value}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) echo "unexpected argument: $1" >&2; exit 2 ;;
  esac
done

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root (try: sudo ...)"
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
  NEW_BIN="$BINARY_SRC"
elif [ -n "$VERSION" ]; then
  [ -n "$REPO" ] || die "set CADDY_GUI_REPO=owner/repo when installing a release version"
  ASSET="caddy-waf_linux_${ARCH}.tar.gz"
  URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
  log "Downloading ${URL}"
  curl -fsSL "$URL" -o "${TMPDIR_WORK}/${ASSET}" || die "could not download ${URL}"
  curl -fsSL "https://github.com/${REPO}/releases/download/${VERSION}/checksums.txt" \
    -o "${TMPDIR_WORK}/checksums.txt" 2>/dev/null \
    || die "could not download checksums.txt for ${VERSION} — refusing to install an unverified binary"
  EXPECTED="$(awk -v f="$ASSET" '$2 == f {print $1}' "${TMPDIR_WORK}/checksums.txt" | head -n1)"
  [ -n "$EXPECTED" ] || die "no checksum entry for ${ASSET} in checksums.txt"
  ACTUAL="$(sha256sum "${TMPDIR_WORK}/${ASSET}" | awk '{print $1}')"
  [ "$EXPECTED" = "$ACTUAL" ] || die "checksum mismatch for ${ASSET} (expected ${EXPECTED}, got ${ACTUAL})"
  log "Checksum OK"
  tar -xzf "${TMPDIR_WORK}/${ASSET}" -C "$TMPDIR_WORK"
  NEW_BIN="${TMPDIR_WORK}/caddy"
else
  die "no binary source given. Pass --version vX.Y.Z with CADDY_GUI_REPO=owner/repo, or --binary PATH."
fi

[ -x "$NEW_BIN" ] || die "prebuilt caddy binary not found or not executable: $NEW_BIN"

# --- verify the binary before touching the running service ---
if ! "$NEW_BIN" list-modules 2>/dev/null | grep -qE 'http\.handlers\.waf|coraza'; then
  if ! "$NEW_BIN" build-info 2>/dev/null | grep -qi 'coraza-caddy'; then
    die "binary does not contain the Coraza WAF plugin"
  fi
fi
log "Coraza WAF plugin present ($("$NEW_BIN" version 2>/dev/null | head -n1))"

CADDYFILE="${CADDY_GUI_CADDYFILE:-/etc/caddy/Caddyfile}"
if [ -f "$CADDYFILE" ]; then
  log "Validating $CADDYFILE with the new binary"
  "$NEW_BIN" validate --config "$CADDYFILE" --adapter caddyfile >/dev/null \
    || die "new Caddy binary rejects the current config ($CADDYFILE) — nothing was changed"
fi

# --- install (keep a backup of the previous binary) ---
DEST=/usr/local/bin/caddy
BAK=""
if [ -f "$DEST" ]; then
  BAK="${DEST}.bak.$(date +%Y%m%d%H%M%S)"
  cp -a "$DEST" "$BAK"
  log "Backed up previous binary to $BAK"
fi
install -m 0755 "$NEW_BIN" "$DEST"
log "Installed $DEST"

rollback() {
  if [ -n "$BAK" ] && [ -f "$BAK" ]; then
    cp -a "$BAK" "$DEST"
    systemctl restart caddy >/dev/null 2>&1 || true
    log "Rolled back to previous Caddy binary ($BAK)"
  fi
}

# --- restart and wait for the admin API ---
if ! systemctl restart caddy; then
  rollback
  die "failed to restart caddy"
fi
ADMIN_API="${CADDY_GUI_ADMIN_API:-http://localhost:2019}"
for _ in $(seq 1 20); do
  if curl -fsS "${ADMIN_API}/config/" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
  if [ "$_" -eq 20 ]; then
    rollback
    die "Caddy admin API did not come back after restart — check: journalctl -u caddy -n 50"
  fi
done

log "Caddy with Coraza WAF is active at $DEST"
log "Verify with: caddy list-modules | grep http.handlers.waf"
