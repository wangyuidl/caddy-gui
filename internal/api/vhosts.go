package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"caddy-gui/internal/caddyfile"
	"caddy-gui/internal/store"
)

// renderCaddyfile builds the Caddyfile from the given store state. The admin
// account is passed separately because restore preserves the current account
// even though vhosts/certs/settings may come from a backup.
func (s *Server) renderCaddyfile(ctx context.Context, st *store.Store, adminUser *store.User) (string, error) {
	vhosts, err := st.ListVHosts()
	if err != nil {
		return "", err
	}
	// Guard: refuse to render WAF blocks the current binary cannot handle.
	needsWAF := false
	for _, v := range vhosts {
		if v.Enabled && v.WAFEnabled {
			needsWAF = true
		}
	}
	if needsWAF {
		det := s.Sys.Detect(ctx)
		if !det.HasCoraza {
			return "", fmt.Errorf("WAF_PLUGIN_MISSING: enabled vhosts use Coraza but the Caddy binary was not built with it; run the WAF build first (Service page)")
		}
	}

	// Custom-TLS certificates referenced by vhosts must exist.
	certList, err := st.ListCertificates()
	if err != nil {
		return "", err
	}
	certMap := map[int64]*store.Certificate{}
	for _, c := range certList {
		certMap[c.ID] = c
	}
	for _, v := range vhosts {
		if v.Enabled && v.TLSMode == "custom" {
			if v.CertID == nil {
				return "", fmt.Errorf("vhost %d: tls_mode=custom but no certificate assigned", v.ID)
			}
			if _, ok := certMap[*v.CertID]; !ok {
				return "", fmt.Errorf("vhost %d: certificate #%d not found", v.ID, *v.CertID)
			}
		}
	}

	settings, err := st.GetAllSettings()
	if err != nil {
		return "", err
	}
	in := caddyfile.Input{
		Certs:          certMap,
		VHosts:         vhosts,
		TLSEmail:       settings["tls_email"],
		LogDir:         s.Cfg.LogDir,
		BindAddr:       s.Cfg.Addr,
		AdminDomain:    settings["admin_domain"],
		AdminBasicAuth: settings["admin_basic_auth"] != "0",
		TrustedProxies: effectiveTrustedProxies(settings["trusted_proxies_manual"], settings["trusted_proxies_auto"]),
	}
	if in.AdminDomain != "" && adminUser != nil {
		in.AdminUser = adminUser.Username
		in.AdminHash = adminUser.PasswordHash
	}
	return caddyfile.Render(in), nil
}

// renderAndApply regenerates the Caddyfile from the DB and pushes it through
// the safe apply pipeline (validate → backup → rename → reload).
func (s *Server) renderAndApply(ctx context.Context) error {
	adminUser, _ := s.Store.FirstUser()
	rendered, err := s.renderCaddyfile(ctx, s.Store, adminUser)
	if err != nil {
		return err
	}
	return s.Sys.Apply(ctx, rendered)
}

// applyResult wraps a mutation response with the outcome of the apply step.
func (s *Server) applyResult(w http.ResponseWriter, status int, v *store.VHost, ctx context.Context) {
	resp := map[string]any{"vhost": v, "applied": true}
	if err := s.renderAndApply(ctx); err != nil {
		resp["applied"] = false
		resp["apply_error"] = err.Error()
	}
	writeJSON(w, status, resp)
}

// validateCertRef checks that a custom-TLS vhost points at a real certificate.
func (s *Server) validateCertRef(v *store.VHost) error {
	if v.TLSMode != "custom" {
		return nil
	}
	if _, err := s.Store.GetCertificate(*v.CertID); err != nil {
		return fmt.Errorf("cert_id: certificate not found")
	}
	return nil
}

func normalizeVHost(v *store.VHost) {
	for i := range v.Domains {
		v.Domains[i] = strings.ToLower(strings.TrimSpace(v.Domains[i]))
	}
	for i := range v.Upstreams {
		v.Upstreams[i] = strings.TrimSpace(v.Upstreams[i])
	}
	if v.WAFMode == "" {
		v.WAFMode = "blocking"
	}
	if v.TLSMode == "" {
		v.TLSMode = "auto"
	}
	if v.Headers == nil {
		v.Headers = map[string]string{}
	}
	if v.ProxyHeaders == nil {
		v.ProxyHeaders = map[string]string{}
	}
	if v.Domains == nil {
		v.Domains = []string{}
	}
	if v.Upstreams == nil {
		v.Upstreams = []string{}
	}
}

func (s *Server) listVHosts(w http.ResponseWriter, r *http.Request) {
	vhosts, err := s.Store.ListVHosts()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"vhosts": vhosts})
}

func (s *Server) getVHost(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
		return
	}
	v, err := s.Store.GetVHost(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "vhost not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"vhost": v})
}

func (s *Server) createVHost(w http.ResponseWriter, r *http.Request) {
	var v store.VHost
	if err := decodeJSON(r, &v); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON")
		return
	}
	normalizeVHost(&v)
	if err := store.ValidateVHost(&v); err != nil {
		writeError(w, http.StatusBadRequest, "VALIDATION", err.Error())
		return
	}
	if err := s.validateCertRef(&v); err != nil {
		writeError(w, http.StatusBadRequest, "VALIDATION", err.Error())
		return
	}
	created, err := s.Store.CreateVHost(&v)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	s.applyResult(w, http.StatusCreated, created, r.Context())
}

func (s *Server) updateVHost(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
		return
	}
	var v store.VHost
	if err := decodeJSON(r, &v); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON")
		return
	}
	v.ID = id
	normalizeVHost(&v)
	if err := store.ValidateVHost(&v); err != nil {
		writeError(w, http.StatusBadRequest, "VALIDATION", err.Error())
		return
	}
	if err := s.validateCertRef(&v); err != nil {
		writeError(w, http.StatusBadRequest, "VALIDATION", err.Error())
		return
	}
	updated, err := s.Store.UpdateVHost(&v)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	s.applyResult(w, http.StatusOK, updated, r.Context())
}

func (s *Server) deleteVHost(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
		return
	}
	if _, err := s.Store.GetVHost(id); err != nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "vhost not found")
		return
	}
	if err := s.Store.DeleteVHost(id); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	resp := map[string]any{"ok": true, "applied": true}
	if err := s.renderAndApply(r.Context()); err != nil {
		resp["applied"] = false
		resp["apply_error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

type toggleReq struct {
	Enabled *bool `json:"enabled"`
}

func (s *Server) toggleVHost(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
		return
	}
	v, err := s.Store.GetVHost(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "vhost not found")
		return
	}
	var req toggleReq
	_ = decodeJSON(r, &req)
	if req.Enabled != nil {
		v.Enabled = *req.Enabled
	} else {
		v.Enabled = !v.Enabled
	}
	updated, err := s.Store.UpdateVHost(v)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	s.applyResult(w, http.StatusOK, updated, r.Context())
}

func (s *Server) applyNow(w http.ResponseWriter, r *http.Request) {
	if err := s.renderAndApply(r.Context()); err != nil {
		writeError(w, http.StatusBadRequest, "APPLY_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "applied": true})
}
