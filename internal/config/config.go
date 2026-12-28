// Package config loads runtime configuration from flags and environment.
package config

import (
	"os"
	"runtime"
)

// Config holds all runtime paths/addresses for caddy-gui.
type Config struct {
	Addr          string // listen address, e.g. 127.0.0.1:8090
	DBPath        string
	CaddyfilePath string
	CaddyBin      string // "caddy" (resolved via PATH) or absolute path
	LogDir        string // per-vhost access log dir; empty disables log directive
	CertDir       string // uploaded certificate/key files live here
	AdminAPI      string // Caddy admin API base URL (localhost only)
	ReleaseRepo   string // GitHub repo hosting caddy-gui releases (owner/repo)
	SkipValidate  bool   // dev only: skip `caddy validate` during apply
	WebDir        string // dev only: serve frontend from disk instead of embedded FS
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// Default builds config from environment with OS-appropriate defaults.
func Default() Config {
	isLinux := runtime.GOOS == "linux"

	caddyfile := env("CADDY_GUI_CADDYFILE", "")
	if caddyfile == "" {
		if isLinux {
			caddyfile = "/etc/caddy/Caddyfile"
		} else {
			caddyfile = "Caddyfile"
		}
	}
	logDir := env("CADDY_GUI_LOG_DIR", "")
	if logDir == "" && isLinux {
		logDir = "/var/log/caddy"
	}
	certDir := env("CADDY_GUI_CERT_DIR", "")
	if certDir == "" {
		if isLinux {
			certDir = "/var/lib/caddy-gui/certs"
		} else {
			certDir = "data/certs"
		}
	}

	return Config{
		Addr:          env("CADDY_GUI_ADDR", "127.0.0.1:8090"),
		DBPath:        env("CADDY_GUI_DB", "data/caddy-gui.db"),
		CaddyfilePath: caddyfile,
		CaddyBin:      env("CADDY_GUI_CADDY_BIN", "caddy"),
		LogDir:        logDir,
		CertDir:       certDir,
		AdminAPI:      env("CADDY_GUI_ADMIN_API", "http://localhost:2019"),
		ReleaseRepo:   env("CADDY_GUI_REPO", "wangyuidl/caddy-gui"),
		SkipValidate:  os.Getenv("CADDY_GUI_SKIP_VALIDATE") == "1",
		WebDir:        os.Getenv("CADDY_GUI_WEB_DIR"),
	}
}
