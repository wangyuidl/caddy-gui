// Package api implements the REST + SSE HTTP API consumed by the web UI.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"

	"caddy-gui/internal/config"
	"caddy-gui/internal/jobs"
	"caddy-gui/internal/store"
	"caddy-gui/internal/sysops"
)

const sessionCookie = "caddy_gui_session"

// Server bundles dependencies for HTTP handlers.
type Server struct {
	Cfg   config.Config
	Store *store.Store
	Sys   *sysops.Sys
	Jobs  *jobs.Manager

	loginLimiter    *attemptLimiter
	passwordLimiter *attemptLimiter
	restoring       atomic.Bool
}

// NewServer creates a Server with all routes registered.
func NewServer(cfg config.Config, st *store.Store, sys *sysops.Sys, jm *jobs.Manager) *Server {
	return &Server{
		Cfg:             cfg,
		Store:           st,
		Sys:             sys,
		Jobs:            jm,
		loginLimiter:    newAttemptLimiter(rateLimitMaxFailures, rateLimitWindow, rateLimitMaxKeys),
		passwordLimiter: newAttemptLimiter(rateLimitMaxFailures, rateLimitWindow, rateLimitMaxKeys),
	}
}

// Handler returns the root HTTP handler.
func (s *Server) Handler(static http.Handler) http.Handler {
	mux := http.NewServeMux()

	// Public endpoints.
	mux.HandleFunc("GET /api/setup-status", s.setupStatus)
	mux.HandleFunc("POST /api/auth/bootstrap", s.bootstrap)
	mux.HandleFunc("POST /api/auth/login", s.login)

	// Authenticated endpoints.
	mux.Handle("POST /api/auth/logout", s.requireAuth(http.HandlerFunc(s.logout)))
	mux.Handle("GET /api/auth/me", s.requireAuth(http.HandlerFunc(s.me)))
	mux.Handle("POST /api/auth/change-password", s.requireAuth(http.HandlerFunc(s.changePassword)))

	mux.Handle("GET /api/vhosts", s.requireAuth(http.HandlerFunc(s.listVHosts)))
	mux.Handle("POST /api/vhosts", s.requireAuth(http.HandlerFunc(s.createVHost)))
	mux.Handle("GET /api/vhosts/{id}", s.requireAuth(http.HandlerFunc(s.getVHost)))
	mux.Handle("PUT /api/vhosts/{id}", s.requireAuth(http.HandlerFunc(s.updateVHost)))
	mux.Handle("DELETE /api/vhosts/{id}", s.requireAuth(http.HandlerFunc(s.deleteVHost)))
	mux.Handle("POST /api/vhosts/{id}/toggle", s.requireAuth(http.HandlerFunc(s.toggleVHost)))
	mux.Handle("POST /api/apply", s.requireAuth(http.HandlerFunc(s.applyNow)))

	mux.Handle("GET /api/certificates", s.requireAuth(http.HandlerFunc(s.listCertificates)))
	mux.Handle("POST /api/certificates", s.requireAuth(http.HandlerFunc(s.createCertificate)))
	mux.Handle("GET /api/certificates/{id}", s.requireAuth(http.HandlerFunc(s.getCertificate)))
	mux.Handle("PUT /api/certificates/{id}", s.requireAuth(http.HandlerFunc(s.updateCertificate)))
	mux.Handle("DELETE /api/certificates/{id}", s.requireAuth(http.HandlerFunc(s.deleteCertificate)))

	mux.Handle("GET /api/status", s.requireAuth(http.HandlerFunc(s.status)))
	mux.Handle("GET /api/service/status", s.requireAuth(http.HandlerFunc(s.serviceStatus)))
	mux.Handle("GET /api/service/check-update", s.requireAuth(http.HandlerFunc(s.checkUpdate)))
	mux.Handle("GET /api/service/check-waf-update", s.requireAuth(http.HandlerFunc(s.checkWAFUpdate)))
	mux.Handle("POST /api/service/install", s.requireAuth(http.HandlerFunc(s.installCaddy)))
	mux.Handle("POST /api/service/upgrade", s.requireAuth(http.HandlerFunc(s.upgradeCaddy)))
	mux.Handle("POST /api/service/build-waf", s.requireAuth(http.HandlerFunc(s.buildWAF)))
	mux.Handle("POST /api/service/update-waf", s.requireAuth(http.HandlerFunc(s.updateWAF)))
	mux.Handle("POST /api/service/reload", s.requireAuth(http.HandlerFunc(s.reloadCaddy)))
	mux.Handle("POST /api/service/restart", s.requireAuth(http.HandlerFunc(s.restartCaddy)))

	mux.Handle("GET /api/jobs", s.requireAuth(http.HandlerFunc(s.listJobs)))
	mux.Handle("GET /api/jobs/{id}", s.requireAuth(http.HandlerFunc(s.getJob)))
	mux.Handle("GET /api/jobs/{id}/stream", s.requireAuth(http.HandlerFunc(s.streamJob)))

	mux.Handle("GET /api/logs", s.requireAuth(http.HandlerFunc(s.logs)))
	mux.Handle("GET /api/logs/stream", s.requireAuth(http.HandlerFunc(s.streamLogs)))

	mux.Handle("GET /api/settings", s.requireAuth(http.HandlerFunc(s.getSettings)))
	mux.Handle("PUT /api/settings", s.requireAuth(http.HandlerFunc(s.updateSettings)))
	mux.Handle("POST /api/settings/trusted-proxies/update", s.requireAuth(http.HandlerFunc(s.updateTrustedProxiesFromCloudflare)))

	mux.Handle("GET /api/backup/download", s.requireAuth(http.HandlerFunc(s.downloadBackup)))
	mux.Handle("POST /api/backup/restore", s.requireAuth(http.HandlerFunc(s.restoreBackup)))

	mux.Handle("/", static)
	return mux
}

// ---- context helpers ----

type ctxKey int

const (
	ctxSession ctxKey = iota
	ctxUser
)

func sessionFrom(ctx context.Context) *store.Session {
	v, _ := ctx.Value(ctxSession).(*store.Session)
	return v
}

func userFrom(ctx context.Context) *store.User {
	v, _ := ctx.Value(ctxUser).(*store.User)
	return v
}

// requireAuth validates the session cookie; mutating requests additionally
// require the X-CSRF-Token header to match the session token.
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookie)
		if err != nil || cookie.Value == "" {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "not logged in")
			return
		}
		sess, err := s.Store.GetSession(cookie.Value)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "session expired")
			return
		}
		user, err := s.Store.GetUserByID(sess.UserID)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "user not found")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if s.restoring.Load() {
				writeError(w, http.StatusConflict, "MAINTENANCE", "a restore is in progress; try again when it finishes")
				return
			}
			if r.Header.Get("X-CSRF-Token") != sess.CSRFToken {
				writeError(w, http.StatusForbidden, "CSRF", "missing or invalid CSRF token")
				return
			}
		}
		ctx := context.WithValue(r.Context(), ctxSession, sess)
		ctx = context.WithValue(ctx, ctxUser, user)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	secure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ---- response helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{"code": code, "message": message},
	})
}

func writeErr(w http.ResponseWriter, status int, code string, err error) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{"code": code, "message": err.Error()},
	})
}

func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	return dec.Decode(v)
}

func parseID(r *http.Request) (int64, error) {
	var id int64
	_, err := fmt.Sscan(r.PathValue("id"), &id)
	return id, err
}
