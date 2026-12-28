package api

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"caddy-gui/internal/config"
	"caddy-gui/internal/store"
	"caddy-gui/internal/sysops"
)

func TestBuildVHostStats(t *testing.T) {
	vhosts := []*store.VHost{
		{
			Enabled:    true,
			WAFEnabled: true,
			WAFMode:    "blocking",
			TLSMode:    "auto",
			Domains:    []string{"a.example.com", "b.example.com"},
			Upstreams:  []string{"127.0.0.1:3000"},
			Headers:    map[string]string{"X-Test": "1"},
		},
		{Enabled: false, WAFEnabled: true, WAFMode: "detection", TLSMode: "custom", Domains: []string{"c.example.com"}},
		{Enabled: true, TLSMode: "internal"},
		{Enabled: true, TLSMode: "off"},
		{Enabled: false},
	}
	st := buildVHostStats(vhosts)
	if st.Total != 5 || st.Enabled != 3 || st.Disabled != 2 {
		t.Fatalf("counts = total %d enabled %d disabled %d", st.Total, st.Enabled, st.Disabled)
	}
	if st.WAF != 2 || st.WAFBlocking != 1 || st.WAFDetection != 1 {
		t.Fatalf("waf counts = %d blocking %d detection %d", st.WAF, st.WAFBlocking, st.WAFDetection)
	}
	wantModes := map[string]int{"auto": 2, "internal": 1, "off": 1, "custom": 1}
	for mode, want := range wantModes {
		if got := st.TLSModes[mode]; got != want {
			t.Fatalf("tls mode %s = %d, want %d", mode, got, want)
		}
	}
	if st.Domains != 3 || st.Upstreams != 1 || st.Headers != 1 {
		t.Fatalf("details = domains %d upstreams %d headers %d", st.Domains, st.Upstreams, st.Headers)
	}
}

func TestBuildCertStats(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	certs := []*store.Certificate{
		{Source: "upload", NotAfter: now.Add(10 * 24 * time.Hour).Format(time.RFC3339)},
		{Source: "path", NotAfter: now.Add(60 * 24 * time.Hour).Format(time.RFC3339)},
		{Source: "upload", NotAfter: now.Add(-time.Hour).Format(time.RFC3339)},
		{Source: "path", NotAfter: "not-a-date"},
	}
	st := buildCertStats(certs, now)
	if st.Total != 4 || st.Upload != 2 || st.Path != 2 || st.ExpiringSoon != 1 || st.Expired != 1 {
		t.Fatalf("cert stats = %+v", st)
	}
}

func TestBuildSettingsStats(t *testing.T) {
	st := buildSettingsStats(map[string]string{}, 0)
	if !st.AdminBasicAuth || st.AdminConfigured || st.AdminDomain != "" || st.TLSEmail != "" {
		t.Fatalf("default settings stats = %+v", st)
	}
	st = buildSettingsStats(map[string]string{
		"tls_email":        "admin@example.com",
		"admin_domain":     "admin.example.com",
		"admin_basic_auth": "0",
	}, 1)
	if st.AdminBasicAuth || !st.AdminConfigured || st.AdminDomain != "admin.example.com" || st.TLSEmail != "admin@example.com" {
		t.Fatalf("configured settings stats = %+v", st)
	}
}

func TestBuildRuntimeStats(t *testing.T) {
	dir := t.TempDir()
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("# test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		Addr:          "127.0.0.1:8090",
		DBPath:        filepath.Join(dir, "gui.db"),
		CaddyfilePath: caddyfile,
		CaddyBin:      "caddy",
		LogDir:        filepath.Join(dir, "logs"),
		CertDir:       filepath.Join(dir, "certs"),
	}
	rt := buildRuntimeStats(cfg, sysops.DetectResult{})
	if rt.ListenAddr != cfg.Addr || rt.CaddyBinary != "caddy" || rt.CaddyfilePath != caddyfile ||
		rt.LogDir != cfg.LogDir || rt.CertDir != cfg.CertDir || rt.DBPath != cfg.DBPath {
		t.Fatalf("runtime stats = %+v", rt)
	}
	if rt.CaddyfileSize != int64(len("# test\n")) || rt.CaddyfileModifiedAt == "" {
		t.Fatalf("caddyfile metadata = size %d modified %q", rt.CaddyfileSize, rt.CaddyfileModifiedAt)
	}

	rt = buildRuntimeStats(cfg, sysops.DetectResult{BinaryPath: "/usr/bin/caddy"})
	if rt.CaddyBinary != "/usr/bin/caddy" {
		t.Fatalf("resolved binary = %q", rt.CaddyBinary)
	}
}
