package api

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"caddy-gui/internal/store"
)

type settingsReq struct {
	TLSEmail             *string `json:"tls_email"`
	AdminDomain          *string `json:"admin_domain"`
	AdminBasicAuth       *bool   `json:"admin_basic_auth"`
	TrustedProxiesManual *string `json:"trusted_proxies_manual"`
	TrustedProxiesAuto   *string `json:"trusted_proxies_auto"`
}

var cloudflareIPURLs = []string{
	"https://www.cloudflare.com/ips-v4/",
	"https://www.cloudflare.com/ips-v6/",
}

// parseTrustedProxies normalizes a whitespace/comma separated list of IPs or
// CIDRs for the global servers.trusted_proxies option.
func parseTrustedProxies(raw string) (string, error) {
	fields := strings.Fields(strings.ReplaceAll(raw, ",", " "))
	if len(fields) > 200 {
		return "", fmt.Errorf("too many entries")
	}
	for _, f := range fields {
		if _, _, err := net.ParseCIDR(f); err != nil && net.ParseIP(f) == nil {
			return "", fmt.Errorf("invalid CIDR or IP %q", f)
		}
	}
	return strings.Join(fields, " "), nil
}

// effectiveTrustedProxies returns the de-duplicated union of the manual and
// auto-maintained trusted proxy lists.
func effectiveTrustedProxies(manual, auto string) []string {
	seen := map[string]bool{}
	out := make([]string, 0)
	for _, raw := range []string{manual, auto} {
		for _, f := range strings.Fields(raw) {
			if !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	return out
}

// fetchCloudflareIPs downloads the current Cloudflare IPv4 + IPv6 ranges.
func fetchCloudflareIPs(ctx context.Context) (string, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	all := make([]string, 0, 40)
	seen := map[string]bool{}
	for _, u := range cloudflareIPURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", "caddy-gui trusted-proxies updater")
		resp, err := client.Do(req)
		if err != nil {
			return "", fmt.Errorf("fetch %s: %w", u, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if readErr != nil {
			return "", fmt.Errorf("read %s: %w", u, readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("fetch %s: unexpected status %s", u, resp.Status)
		}
		norm, err := parseTrustedProxies(string(body))
		if err != nil {
			return "", fmt.Errorf("parse %s: %w", u, err)
		}
		if norm == "" {
			return "", fmt.Errorf("parse %s: empty list", u)
		}
		for _, f := range strings.Fields(norm) {
			if !seen[f] {
				seen[f] = true
				all = append(all, f)
			}
		}
	}
	return strings.Join(all, " "), nil
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.Store.GetAllSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": settings})
}

func (s *Server) updateSettings(w http.ResponseWriter, r *http.Request) {
	var req settingsReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON")
		return
	}
	manualNorm, autoNorm := "", ""
	if req.TrustedProxiesManual != nil {
		norm, err := parseTrustedProxies(*req.TrustedProxiesManual)
		if err != nil {
			writeError(w, http.StatusBadRequest, "VALIDATION", "trusted_proxies_manual: "+err.Error())
			return
		}
		manualNorm = norm
	}
	if req.TrustedProxiesAuto != nil {
		norm, err := parseTrustedProxies(*req.TrustedProxiesAuto)
		if err != nil {
			writeError(w, http.StatusBadRequest, "VALIDATION", "trusted_proxies_auto: "+err.Error())
			return
		}
		autoNorm = norm
	}
	if req.TLSEmail != nil {
		if v := strings.TrimSpace(*req.TLSEmail); v != "" && !strings.Contains(v, "@") {
			writeError(w, http.StatusBadRequest, "VALIDATION", "tls_email must be a valid email")
			return
		}
		_ = s.Store.SetSetting("tls_email", strings.TrimSpace(*req.TLSEmail))
	}
	if req.AdminDomain != nil {
		v := strings.TrimSpace(*req.AdminDomain)
		if v != "" && !store.ValidDomain(v) {
			writeError(w, http.StatusBadRequest, "VALIDATION", "admin_domain is not a valid domain")
			return
		}
		// The admin domain must not collide with a managed vhost domain.
		if v != "" {
			vhosts, _ := s.Store.ListVHosts()
			for _, vh := range vhosts {
				for _, d := range vh.Domains {
					if strings.EqualFold(d, v) {
						writeError(w, http.StatusBadRequest, "VALIDATION", "admin_domain collides with vhost domain "+d)
						return
					}
				}
			}
		}
		_ = s.Store.SetSetting("admin_domain", v)
	}
	if req.AdminBasicAuth != nil {
		v := "0"
		if *req.AdminBasicAuth {
			v = "1"
		}
		_ = s.Store.SetSetting("admin_basic_auth", v)
	}
	if req.TrustedProxiesManual != nil {
		_ = s.Store.SetSetting("trusted_proxies_manual", manualNorm)
	}
	if req.TrustedProxiesAuto != nil {
		_ = s.Store.SetSetting("trusted_proxies_auto", autoNorm)
	}

	settings, _ := s.Store.GetAllSettings()
	resp := map[string]any{"settings": settings, "applied": true}
	if err := s.renderAndApply(r.Context()); err != nil {
		resp["applied"] = false
		resp["apply_error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

// updateTrustedProxiesFromCloudflare fetches the current Cloudflare IP ranges
// (IPv4 + IPv6), stores them as the auto list and re-applies the Caddyfile.
func (s *Server) updateTrustedProxiesFromCloudflare(w http.ResponseWriter, r *http.Request) {
	list, err := fetchCloudflareIPs(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "CLOUDFLARE_FETCH", err.Error())
		return
	}
	if err := s.Store.SetSetting("trusted_proxies_auto", list); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	_ = s.Store.SetSetting("trusted_proxies_auto_updated_at", time.Now().UTC().Format(time.RFC3339))
	settings, _ := s.Store.GetAllSettings()
	resp := map[string]any{
		"settings": settings,
		"count":    len(strings.Fields(list)),
		"applied":  true,
	}
	if err := s.renderAndApply(r.Context()); err != nil {
		resp["applied"] = false
		resp["apply_error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}
