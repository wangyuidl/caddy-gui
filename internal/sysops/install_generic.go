package sysops

import (
	"context"
	"fmt"

	"caddy-gui/internal/jobs"
)

// systemdUnit is modeled on the official Caddy service unit, adjusted for
// the binary installed at /usr/local/bin/caddy.
const systemdUnit = `[Unit]
Description=Caddy
Documentation=https://caddyserver.com/docs/
After=network.target network-online.target
Requires=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
Environment=XDG_DATA_HOME=/var/lib/caddy/data
Environment=XDG_CONFIG_HOME=/var/lib/caddy/config
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
PrivateTmp=true
ProtectSystem=full
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
`

// Install dispatches to the apt installer on Debian-like systems and to the
// generic binary installer everywhere else (RHEL/AlmaLinux, Fedora, ...).
func (s *Sys) Install(ctx context.Context, log jobs.Logger) error {
	if _, ok := LookPath("apt-get"); ok {
		return s.InstallAPT(ctx, log)
	}
	return s.InstallGeneric(ctx, log)
}

// InstallGeneric downloads the latest Caddy release binary from GitHub,
// installs the official-style systemd unit, and enables the service.
// It works on any systemd Linux distribution.
func (s *Sys) InstallGeneric(ctx context.Context, log jobs.Logger) error {
	ver, err := s.LatestVersion(ctx)
	if err != nil {
		return fmt.Errorf("find latest caddy version: %w", err)
	}
	arch := linuxArch()
	url := releaseTarballURL(ver, arch)
	log("Installing Caddy v" + ver + " from " + url)

	scripts := []string{
		"id caddy >/dev/null 2>&1 || useradd --system --home /var/lib/caddy --shell /usr/sbin/nologin caddy",
		fmt.Sprintf("mkdir -p /tmp/caddy-install && curl -fsSL %q -o /tmp/caddy-install/caddy.tar.gz && tar -xzf /tmp/caddy-install/caddy.tar.gz -C /tmp/caddy-install && install -m 0755 /tmp/caddy-install/caddy /usr/local/bin/caddy", url),
		"mkdir -p /var/lib/caddy /etc/caddy /var/log/caddy && chown caddy:caddy /var/lib/caddy /var/log/caddy",
		"cat > /etc/systemd/system/caddy.service <<'EOF'\n" + systemdUnit + "EOF",
		fmt.Sprintf("{ [ -f %s ] || printf '{\\n\\tadmin localhost:2019\\n}\\n' > %s; }", s.Cfg.CaddyfilePath, s.Cfg.CaddyfilePath),
		"systemctl daemon-reload && systemctl enable --now caddy",
	}
	for _, script := range scripts {
		if err := s.bash(ctx, log, script); err != nil {
			return err
		}
	}
	log("Caddy v" + ver + " installed via generic binary installer.")
	return nil
}
