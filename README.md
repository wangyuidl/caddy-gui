# Caddy GUI

A web GUI to manage a local [Caddy](https://caddyserver.com) reverse proxy on a Linux server —
install and upgrade Caddy, manage virtual hosts, deploy third-party certificates, toggle the
Coraza WAF per site, and view logs/status, all without day-to-day SSH work.

One static Go binary (React UI embedded), one SQLite database, one systemd service.

## Features

- **Virtual hosts** — CRUD domains, upstreams (with inline quick-edit in the list), TLS mode, response headers. Every save goes through `caddy validate` → backup → atomic write → `systemctl reload`, with automatic rollback on failure.
- **TLS modes per vhost** — `Auto` (Let's Encrypt), `Internal` (Caddy CA), `Off` (plain HTTP), or `Custom` (your own certificate, see below).
- **Certificate holder** — store third-party certificates (e.g. Cloudflare Origin CA, commercial certs, wildcards) by pasting PEM or referencing files on disk; parse SANs/issuer/expiry, reuse one cert across many vhosts, deletion blocked while in use.
- **Install & upgrade Caddy from the UI** — apt repository on Debian/Ubuntu, generic binary + systemd unit everywhere else; upgrades validate the config with the new binary and roll back automatically on failure.
- **Coraza WAF** — per-vhost toggle (Blocking/DetectionOnly) with OWASP CRS. Builds a custom Caddy binary with xcaddy as a background job (streaming logs), swaps it in with backup/rollback.
- **Logs & status** — service health, version, plugin detection, journal tail (snapshot + live stream), per-vhost access logs.
- **Admin domain** — let Caddy itself proxy the GUI over HTTPS with Basic Auth, so after bootstrap you never need SSH for routine work.

## Architecture

```
Browser
   │  HTTPS (TLS terminated by Caddy)
   ▼
Caddy :443 ── admin vhost ── reverse_proxy ──▶ 127.0.0.1:8090
                                                    │
                                          caddy-gui (Go, systemd, root)
                                          ├─ REST API + embedded React UI
                                          ├─ SQLite: vhosts / certificates / users / jobs
                                          ├─ Caddyfile generator → validate → backup → reload
                                          └─ systemctl / apt / xcaddy job runner (SSE logs)
```

SQLite is the source of truth; the generated `/etc/caddy/Caddyfile` is a derived, auditable
artifact. Nothing reaches the running Caddy without passing `caddy validate` first.

## Quick install

Requires a systemd-based Linux server (x86_64/arm64) and root. Caddy itself is optional —
the GUI can install it afterwards.

**From a GitHub Release** (recommended, checksum-verified):

```bash
curl -fsSL https://raw.githubusercontent.com/wangyuidl/caddy-gui/main/scripts/install.sh \
  | sudo CADDY_GUI_REPO=wangyuidl/caddy-gui CADDY_GUI_VERSION=v0.1.0 bash
```

**From a locally built binary:**

```bash
sudo bash scripts/install.sh --binary ./caddy-gui
```

The installer is idempotent: it keeps a timestamped backup of the previous binary, creates
`/etc/caddy-gui/caddy-gui.env` only if absent, installs the systemd unit, and health-checks
the service before printing next steps. On a fresh install it also **generates a random admin
account** (username `admin`, override with `CADDY_GUI_ADMIN_USER`): the password is printed
once during installation and stored root-only in `/var/lib/caddy-gui/admin-credentials.txt` —
sign in, change it in Settings, then delete that file.

### Manual install from source

```bash
make build        # frontend (web/dist) + Go binary -> ./caddy-gui
sudo bash scripts/install.sh --binary ./caddy-gui
```

### Updating / uninstalling

```bash
# upgrade: re-run the installer with the new binary (or a new --version)
sudo bash scripts/install.sh --binary ./caddy-gui

# remove the service (keeps data), or add --purge to delete data/config too
sudo bash scripts/uninstall.sh [--purge]
```

## First run

1. Reach the GUI over an SSH tunnel (it binds to loopback by default):
   ```bash
   ssh -L 8090:127.0.0.1:8090 root@your-server
   ```
2. Open <http://127.0.0.1:8090> and sign in with the generated admin credentials (printed by
   the installer and saved to `/var/lib/caddy-gui/admin-credentials.txt`, mode `0600`). Change
   the password after first login and delete that file. If no account was generated (e.g. the
   binary was installed manually), the first-run page lets you create it instead.
3. Optional but recommended: in **Settings**, set an *admin domain* (e.g. `admin.example.com`,
   DNS pointing at this server). Caddy will obtain TLS for it and proxy the GUI with an extra
   Basic Auth layer — afterwards no SSH tunnel is needed for routine work.
4. In **Service**, install Caddy if it isn't present; then create your first vhost.

## Configuration

Runtime configuration comes from `/etc/caddy-gui/caddy-gui.env` (see
[`deploy/caddy-gui.env.example`](deploy/caddy-gui.env.example)); edit and restart with
`systemctl restart caddy-gui`. The same values can be set as CLI flags (they take precedence)
or environment variables.

| Variable | Default (Linux) | Meaning |
|---|---|---|
| `CADDY_GUI_ADDR` | `127.0.0.1:8090` | Listen address — keep loopback in production |
| `CADDY_GUI_DB` | `/var/lib/caddy-gui/caddy-gui.db` | SQLite database path |
| `CADDY_GUI_CADDYFILE` | `/etc/caddy/Caddyfile` | Managed Caddyfile |
| `CADDY_GUI_CERT_DIR` | `/var/lib/caddy-gui/certs` | Uploaded certificate/key files |
| `CADDY_GUI_LOG_DIR` | `/var/log/caddy` | Per-vhost access log directory |
| `CADDY_GUI_CADDY_BIN` | `caddy` | Caddy binary name/path |

## Usage notes

- **TLS modes:** `Auto` needs a public domain resolving to this server with ports 80/443
  reachable. `Internal` issues certs from Caddy's local CA (ideal for LAN) — clients must
  trust that CA. `Off` is plain HTTP, useful for tests or behind another TLS terminator.
  `_Custom_` renders `tls <cert> <key>` from the certificate holder.
- **Third-party certificates, e.g. Cloudflare Origin CA:** create the Origin Certificate in
  Cloudflare, paste cert + private key under **Certificates**, then set the vhost's TLS mode
  to Custom and pick it. Note an Origin CA cert is meant for the Cloudflare→origin leg
  (Full Strict); for direct browser-facing HTTPS use Let's Encrypt or a commercial cert.
- **WAF:** stock Caddy has no Coraza. Enabling WAF on a vhost before the custom binary is
  built stores the vhost but blocks applying; use **Service → Build Caddy with Coraza WAF**
  first. Builds run as background jobs with live logs and take a few minutes on small VPSs.
- **Upstreams quick-edit:** the pencil-free way — click *Edit* in the Upstreams column of the
  vhost list to change targets inline (same validate/apply pipeline, `Esc` cancels).

## Security model

- The GUI needs **root** (apt/`systemctl`/writing the Caddyfile), so it binds to **loopback
  by default** and must never be exposed plain-HTTP to the internet. Reach it via SSH tunnel
  or through Caddy's own admin vhost (TLS + Basic Auth + GUI login = three layers).
- Single admin account: bcrypt passwords, server-side sessions, `HttpOnly`/`SameSite` cookies,
  CSRF tokens on all mutations, login rate limiting. The private-key material of uploaded
  certificates is never returned by the API.
- There is **no arbitrary-shell endpoint**: every system command is a fixed template in code,
  and all user input (domains, upstreams, headers) is validated before it can reach a Caddyfile.
- Caddy's admin API stays on `localhost:2019`; the dashboard warns if the Caddyfile appears
  to expose it.

## Development

Requirements: Go ≥ 1.22, Node ≥ 18.

```bash
make dev        # backend with -skip-validate on :8090 (no systemd/apt side effects)
# in another terminal, for hot-reload UI development:
cd web && npm run dev   # Vite proxies /api to :8090

make test       # go test ./...
make vet
make linux      # cross-compile ./caddy-gui-linux-amd64 (ARCH=arm64 supported)
```

Releases are built by [`.github/workflows/release.yml`](.github/workflows/release.yml) on
version tags: pushing `v*` publishes `caddy-gui_linux_<arch>.tar.gz` assets plus a
`checksums.txt` (the format `scripts/install.sh` verifies).

## Troubleshooting

- **Service won't start:** `journalctl -u caddy-gui -n 50`. Most common causes: port already
  in use (check `CADDY_GUI_ADDR`), or `/var/lib/caddy-gui` not writable.
- **"not running as root" warnings:** install/upgrade/apply operations need root;
  the systemd unit already runs as root.
- **Reload fails after a change:** the GUI automatically restores the previous Caddyfile.
  Check `journalctl -u caddy -n 50` for Caddy's own error (often permissions on custom
  certificate/log paths — the `caddy` service user must be able to read them).
- **Let's Encrypt fails in LAN/dev:** ACME needs a public domain; use TLS mode *Internal*
  or *Off* there.
- **WAF build fails:** read the job log on the Service page; the previous binary stays
  active. Watch RAM on small instances (xcaddy linking can be memory-hungry).

## Project layout

```
main.go                  entrypoint (repo root so go:embed can reach web/dist)
internal/config/         configuration from flags/env
internal/store/          SQLite: vhosts, certificates, users, sessions, jobs, settings
internal/caddyfile/      pure Caddyfile renderer (unit-tested)
internal/sysops/         OS operations: detect, apply+rollback, install/upgrade/build
internal/jobs/           background jobs with SSE log streaming
internal/auth/           password hashing, tokens
internal/api/            REST/SSE handlers, session + CSRF middleware
web/                     React app (Vite) -> built into web/dist
scripts/                 install.sh / uninstall.sh
deploy/                  systemd unit + example env file
docs/superpowers/specs/  design spec
```
