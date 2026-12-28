// caddy-gui is a web GUI to manage a local Caddy reverse proxy:
// install/upgrade Caddy, CRUD vhosts, toggle Coraza WAF per vhost, and
// view logs/status — all through a safe validate→backup→reload pipeline.
package main

import (
	"context"
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"caddy-gui/internal/api"
	"caddy-gui/internal/config"
	"caddy-gui/internal/jobs"
	"caddy-gui/internal/store"
	"caddy-gui/internal/sysops"
)

//go:embed all:web/dist
var webFS embed.FS

func staticHandler(cfg config.Config) http.Handler {
	var fsys fs.FS
	if cfg.WebDir != "" {
		fsys = os.DirFS(cfg.WebDir)
	} else {
		sub, err := fs.Sub(webFS, "web/dist")
		if err != nil {
			log.Fatalf("embed web: %v", err)
		}
		fsys = sub
	}
	fileServer := http.FileServer(http.FS(fsys))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// SPA fallback: unknown paths without a file extension serve index.html.
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" {
			if _, err := fs.Stat(fsys, p); err != nil && !strings.Contains(p, ".") {
				r.URL.Path = "/"
			}
		}
		fileServer.ServeHTTP(w, r)
	})
}

func main() {
	cfg := config.Default()
	flag.StringVar(&cfg.Addr, "addr", cfg.Addr, "listen address (keep on loopback, e.g. 127.0.0.1:8090)")
	flag.StringVar(&cfg.DBPath, "db", cfg.DBPath, "SQLite database path")
	flag.StringVar(&cfg.CaddyfilePath, "caddyfile", cfg.CaddyfilePath, "path to the managed Caddyfile")
	flag.StringVar(&cfg.CaddyBin, "caddy-bin", cfg.CaddyBin, "caddy binary name or path")
	flag.StringVar(&cfg.LogDir, "log-dir", cfg.LogDir, "per-vhost access log directory (empty disables log blocks)")
	flag.StringVar(&cfg.CertDir, "cert-dir", cfg.CertDir, "directory for uploaded certificate/key files")
	flag.StringVar(&cfg.ReleaseRepo, "release-repo", cfg.ReleaseRepo, "GitHub repo hosting caddy-gui releases (owner/repo)")
	flag.BoolVar(&cfg.SkipValidate, "skip-validate", cfg.SkipValidate, "dev only: skip `caddy validate` when applying config")
	flag.StringVar(&cfg.WebDir, "web-dir", cfg.WebDir, "dev only: serve frontend from this directory instead of the embedded build")
	flag.Parse()

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	sys := sysops.New(cfg)
	jm := jobs.NewManager(st)
	srv := api.NewServer(cfg, st, sys, jm)

	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Handler(staticHandler(cfg)),
		ReadHeaderTimeout: 10 * time.Second,
	}

	if runtime.GOOS == "linux" && !isRoot() {
		log.Printf("WARNING: not running as root — install/upgrade/apply operations that need systemctl/apt will fail")
	}
	log.Printf("caddy-gui listening on %s (db=%s caddyfile=%s)", cfg.Addr, cfg.DBPath, cfg.CaddyfilePath)

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
		fmt.Println()
	}()

	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
}
