package api

import (
	"net/http"
	"strings"
	"time"

	"caddy-gui/internal/auth"
	"caddy-gui/internal/store"
)

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) setupStatus(w http.ResponseWriter, r *http.Request) {
	n, err := s.Store.CountUsers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"needs_bootstrap": n == 0})
}

func (s *Server) bootstrap(w http.ResponseWriter, r *http.Request) {
	var req credentials
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || len(req.Password) < 8 {
		writeError(w, http.StatusBadRequest, "VALIDATION", "username required, password must be at least 8 characters")
		return
	}
	n, err := s.Store.CountUsers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	if n > 0 {
		writeError(w, http.StatusConflict, "ALREADY_SETUP", "admin account already exists")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "AUTH", err)
		return
	}
	user, err := s.Store.CreateUser(req.Username, hash)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	s.startSession(w, r, user.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"username": user.Username})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	const rateLimitMsg = "too many login attempts, try again later"
	ipKey := "ip:" + clientIP(r)
	if ok, wait := s.loginLimiter.check(ipKey); !ok {
		writeRateLimited(w, wait, rateLimitMsg)
		return
	}
	var req credentials
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON")
		return
	}
	username := strings.TrimSpace(req.Username)
	userKey := "user:" + username
	if ok, wait := s.loginLimiter.reserve(ipKey, userKey); !ok {
		writeRateLimited(w, wait, rateLimitMsg)
		return
	}
	user, err := s.Store.GetUserByUsername(username)
	valid := false
	if err != nil || user == nil {
		// Run bcrypt anyway so unknown usernames take the same time as wrong passwords.
		auth.CheckDummyPassword(req.Password)
	} else {
		valid = auth.CheckPassword(user.PasswordHash, req.Password)
	}
	if !valid {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid username or password")
		return
	}
	s.loginLimiter.reset(ipKey)
	s.loginLimiter.reset(userKey)
	s.startSession(w, r, user.ID)
	writeJSON(w, http.StatusOK, map[string]any{"username": user.Username})
}

// startSession creates a server-side session and sets the cookie. The CSRF
// token is returned to the client via /api/auth/me.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, userID int64) {
	token, _ := auth.NewToken()
	csrf, _ := auth.NewToken()
	sess := &store.Session{Token: token, UserID: userID, CSRFToken: csrf, ExpiresAt: time.Now().Add(7 * 24 * time.Hour)}
	_ = s.Store.CreateSession(sess)
	s.setSessionCookie(w, r, token, 7*24*60*60)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = s.Store.DeleteSession(c.Value)
	}
	s.setSessionCookie(w, r, "", -1)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	user := userFrom(r.Context())
	sess := sessionFrom(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"username":   user.Username,
		"csrf_token": sess.CSRFToken,
	})
}

type changePasswordReq struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	const rateLimitMsg = "too many password attempts, try again later"
	user := userFrom(r.Context())
	ipKey := "ip:" + clientIP(r)
	userKey := "user:" + user.Username
	if ok, wait := s.passwordLimiter.check(ipKey); !ok {
		writeRateLimited(w, wait, rateLimitMsg)
		return
	}
	if ok, wait := s.passwordLimiter.check(userKey); !ok {
		writeRateLimited(w, wait, rateLimitMsg)
		return
	}
	var req changePasswordReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON")
		return
	}
	if ok, wait := s.passwordLimiter.reserve(ipKey, userKey); !ok {
		writeRateLimited(w, wait, rateLimitMsg)
		return
	}
	if !auth.CheckPassword(user.PasswordHash, req.CurrentPassword) {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "current password is wrong")
		return
	}
	s.passwordLimiter.reset(ipKey)
	s.passwordLimiter.reset(userKey)
	if len(req.NewPassword) < 8 {
		writeError(w, http.StatusBadRequest, "VALIDATION", "new password must be at least 8 characters")
		return
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "AUTH", err)
		return
	}
	if err := s.Store.UpdatePasswordHash(user.ID, hash); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	// Re-render so the admin vhost basic_auth hash follows the new password.
	if err := s.renderAndApply(r.Context()); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "apply_error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
