package api

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"caddy-gui/internal/store"
)

type settingsReq struct {
	TLSEmail       *string `json:"tls_email"`
	AdminDomain    *string `json:"admin_domain"`
	AdminBasicAuth *bool   `json:"admin_basic_auth"`
	TrustedProxies *string `json:"trusted_proxies"`
}

// parseTrustedProxies normalizes a whitespace/comma separated list of IPs or
// CIDRs for the global servers.trusted_proxies option.
func parseTrustedProxies(raw string) (string, error) {
	fields := strings.Fields(strings.ReplaceAll(raw, ",", " "))
	if len(fields) > 100 {
		return "", fmt.Errorf("too many entries")
	}
	for _, f := range fields {
		if _, _, err := net.ParseCIDR(f); err != nil && net.ParseIP(f) == nil {
			return "", fmt.Errorf("invalid CIDR or IP %q", f)
		}
	}
	return strings.Join(fields, " "), nil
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
	trustedNorm := ""
	if req.TrustedProxies != nil {
		norm, err := parseTrustedProxies(*req.TrustedProxies)
		if err != nil {
			writeError(w, http.StatusBadRequest, "VALIDATION", "trusted_proxies: "+err.Error())
			return
		}
		trustedNorm = norm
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
	if req.TrustedProxies != nil {
		_ = s.Store.SetSetting("trusted_proxies", trustedNorm)
	}

	settings, _ := s.Store.GetAllSettings()
	resp := map[string]any{"settings": settings, "applied": true}
	if err := s.renderAndApply(r.Context()); err != nil {
		resp["applied"] = false
		resp["apply_error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}
