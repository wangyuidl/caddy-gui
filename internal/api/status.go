package api

import (
	"net/http"
	"os"
	"time"

	"caddy-gui/internal/config"
	"caddy-gui/internal/store"
	"caddy-gui/internal/sysops"
)

type vhostStats struct {
	Total        int            `json:"total"`
	Enabled      int            `json:"enabled"`
	Disabled     int            `json:"disabled"`
	WAF          int            `json:"waf"`
	WAFBlocking  int            `json:"waf_blocking"`
	WAFDetection int            `json:"waf_detection"`
	TLSModes     map[string]int `json:"tls_modes"`
	Domains      int            `json:"domains"`
	Upstreams    int            `json:"upstreams"`
	Headers      int            `json:"headers"`
}

type certificateStats struct {
	Total        int `json:"total"`
	Upload       int `json:"upload"`
	Path         int `json:"path"`
	ExpiringSoon int `json:"expiring_soon"`
	Expired      int `json:"expired"`
}

type settingsStats struct {
	TLSEmail        string `json:"tls_email"`
	AdminDomain     string `json:"admin_domain"`
	AdminBasicAuth  bool   `json:"admin_basic_auth"`
	AdminConfigured bool   `json:"admin_configured"`
}

type runtimeStats struct {
	ListenAddr          string `json:"listen_addr"`
	CaddyBinary         string `json:"caddy_binary"`
	CaddyfilePath       string `json:"caddyfile_path"`
	CaddyfileModifiedAt string `json:"caddyfile_modified_at"`
	CaddyfileSize       int64  `json:"caddyfile_size"`
	LogDir              string `json:"log_dir"`
	CertDir             string `json:"cert_dir"`
	DBPath              string `json:"db_path"`
}

const certExpiryWindow = 30 * 24 * time.Hour

func buildVHostStats(vhosts []*store.VHost) vhostStats {
	st := vhostStats{TLSModes: map[string]int{"auto": 0, "internal": 0, "off": 0, "custom": 0}}
	for _, v := range vhosts {
		st.Total++
		if v.Enabled {
			st.Enabled++
		} else {
			st.Disabled++
		}
		if v.WAFEnabled {
			st.WAF++
			if v.WAFMode == "detection" {
				st.WAFDetection++
			} else {
				st.WAFBlocking++
			}
		}
		mode := v.TLSMode
		if mode == "" {
			mode = "auto"
		}
		st.TLSModes[mode]++
		st.Domains += len(v.Domains)
		st.Upstreams += len(v.Upstreams)
		st.Headers += len(v.Headers)
	}
	return st
}

func buildCertStats(certs []*store.Certificate, now time.Time) certificateStats {
	st := certificateStats{Total: len(certs)}
	for _, c := range certs {
		switch c.Source {
		case "upload":
			st.Upload++
		case "path":
			st.Path++
		}
		t, err := time.Parse(time.RFC3339, c.NotAfter)
		if err != nil {
			continue
		}
		if !t.After(now) {
			st.Expired++
		} else if !t.After(now.Add(certExpiryWindow)) {
			st.ExpiringSoon++
		}
	}
	return st
}

func buildSettingsStats(settings map[string]string, userCount int) settingsStats {
	return settingsStats{
		TLSEmail:        settings["tls_email"],
		AdminDomain:     settings["admin_domain"],
		AdminBasicAuth:  settings["admin_basic_auth"] != "0",
		AdminConfigured: userCount > 0,
	}
}

func buildRuntimeStats(cfg config.Config, det sysops.DetectResult) runtimeStats {
	caddyBin := det.BinaryPath
	if caddyBin == "" {
		caddyBin = cfg.CaddyBin
	}
	st := runtimeStats{
		ListenAddr:    cfg.Addr,
		CaddyBinary:   caddyBin,
		CaddyfilePath: cfg.CaddyfilePath,
		LogDir:        cfg.LogDir,
		CertDir:       cfg.CertDir,
		DBPath:        cfg.DBPath,
	}
	if fi, err := os.Stat(cfg.CaddyfilePath); err == nil {
		st.CaddyfileModifiedAt = fi.ModTime().UTC().Format(time.RFC3339)
		st.CaddyfileSize = fi.Size()
	}
	return st
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	det := s.Sys.Detect(r.Context())
	metrics := s.Sys.Metrics(r.Context())
	vhosts, _ := s.Store.ListVHosts()
	certs, _ := s.Store.ListCertificates()
	settings, _ := s.Store.GetAllSettings()
	userCount, _ := s.Store.CountUsers()
	writeJSON(w, http.StatusOK, map[string]any{
		"caddy":        det,
		"vhosts":       buildVHostStats(vhosts),
		"certificates": buildCertStats(certs, time.Now()),
		"settings":     buildSettingsStats(settings, userCount),
		"runtime":      buildRuntimeStats(s.Cfg, det),
		"system":       metrics,
	})
}
