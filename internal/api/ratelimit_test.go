package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"caddy-gui/internal/config"
	"caddy-gui/internal/store"
)

func TestAttemptLimiterSlidingWindowAndReset(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newAttemptLimiter(2, time.Minute, 100)
	l.now = func() time.Time { return now }

	if ok, _ := l.check("ip:1"); !ok {
		t.Fatal("fresh key should be allowed")
	}
	if len(l.tries) != 0 {
		t.Fatalf("check must not insert keys: %v", l.tries)
	}

	l.record("ip:1")
	l.record("ip:1")
	ok, wait := l.check("ip:1")
	if ok {
		t.Fatal("key at limit should be blocked")
	}
	if wait != time.Minute {
		t.Fatalf("wait = %v, want 1m", wait)
	}

	now = now.Add(30 * time.Second)
	if ok, wait = l.check("ip:1"); ok || wait != 30*time.Second {
		t.Fatalf("check at +30s = (%v, %v), want (false, 30s)", ok, wait)
	}

	now = now.Add(31 * time.Second)
	if ok, _ = l.check("ip:1"); !ok {
		t.Fatal("key should be allowed after window")
	}
	if _, exists := l.tries["ip:1"]; exists {
		t.Fatal("expired key should be pruned")
	}

	l.record("ip:1")
	l.record("ip:1")
	l.reset("ip:1")
	if ok, _ := l.check("ip:1"); !ok {
		t.Fatal("reset should clear failures")
	}
}

func TestAttemptLimiterBoundsKeys(t *testing.T) {
	now := time.Unix(2000, 0)
	l := newAttemptLimiter(5, time.Minute, 3)
	l.now = func() time.Time { return now }

	l.record("a")
	now = now.Add(time.Second)
	l.record("b")
	now = now.Add(time.Second)
	l.record("c")
	if len(l.tries) != 3 {
		t.Fatalf("len = %d, want 3", len(l.tries))
	}

	now = now.Add(time.Second)
	l.record("d")
	if len(l.tries) != 3 {
		t.Fatalf("len = %d, want 3", len(l.tries))
	}
	if _, ok := l.tries["a"]; ok {
		t.Fatal("oldest key should be evicted")
	}
	for _, key := range []string{"b", "c", "d"} {
		if _, ok := l.tries[key]; !ok {
			t.Fatalf("key %q missing", key)
		}
	}

	now = now.Add(2 * time.Minute)
	l.record("e")
	if len(l.tries) != 1 {
		t.Fatalf("expired keys not pruned: %v", l.tries)
	}
	if _, ok := l.tries["e"]; !ok {
		t.Fatal("new key missing")
	}
}

func TestAttemptLimiterReserve(t *testing.T) {
	now := time.Unix(3000, 0)
	l := newAttemptLimiter(2, time.Minute, 100)
	l.now = func() time.Time { return now }

	if ok, _ := l.reserve("ip:1", "user:admin"); !ok {
		t.Fatal("first reserve should be allowed")
	}
	if ok, _ := l.reserve("ip:1", "user:admin"); !ok {
		t.Fatal("second reserve should be allowed")
	}
	ok, wait := l.reserve("ip:1", "user:admin")
	if ok {
		t.Fatal("third reserve should be blocked")
	}
	if wait != time.Minute {
		t.Fatalf("wait = %v, want 1m", wait)
	}

	// Blocked reserve must not record any of its keys.
	l.record("user:other")
	l.record("user:other")
	if ok, _ := l.reserve("ip:2", "user:other"); ok {
		t.Fatal("reserve should be blocked by user key")
	}
	if _, exists := l.tries["ip:2"]; exists {
		t.Fatal("blocked reserve must not record ip key")
	}
}

func TestClientIP(t *testing.T) {
	tests := []struct {
		name   string
		remote string
		xff    string
		want   string
	}{
		{"direct ignores forwarded", "203.0.113.5:1234", "198.51.100.1", "203.0.113.5"},
		{"loopback uses forwarded", "127.0.0.1:1234", "198.51.100.7", "198.51.100.7"},
		{"loopback uses rightmost forwarded", "127.0.0.1:1234", "1.2.3.4, 198.51.100.7", "198.51.100.7"},
		{"loopback invalid forwarded falls back", "127.0.0.1:1234", "not-an-ip", "127.0.0.1"},
		{"loopback ipv6 remote", "[::1]:1234", "2001:db8::5", "2001:db8::5"},
		{"forwarded with port", "127.0.0.1:1234", "198.51.100.7:4321", "198.51.100.7"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
			req.RemoteAddr = tt.remote
			if tt.xff != "" {
				req.Header.Set("X-Forwarded-For", tt.xff)
			}
			if got := clientIP(req); got != tt.want {
				t.Fatalf("clientIP = %q, want %q", got, tt.want)
			}
		})
	}
}

const testPassword = "correct-horse-battery-staple"

func newAuthTestServer(t *testing.T) *Server {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("admin", string(hash)); err != nil {
		t.Fatal(err)
	}
	return NewServer(config.Config{}, st, nil, nil)
}

func postLogin(t *testing.T, s *Server, username, password, remote, xff string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(credentials{Username: username, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body))
	req.RemoteAddr = remote
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	s.login(rec, req)
	return rec
}

func assertRetryAfter(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	raw := rec.Header().Get("Retry-After")
	if raw == "" {
		t.Fatal("missing Retry-After header")
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs < 1 {
		t.Fatalf("invalid Retry-After %q", raw)
	}
}

func TestLoginRateLimitPerIP(t *testing.T) {
	s := newAuthTestServer(t)
	for i := 0; i < rateLimitMaxFailures; i++ {
		s.loginLimiter.record("ip:203.0.113.10")
	}
	rec := postLogin(t, s, "admin", testPassword, "203.0.113.10:5555", "")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	assertRetryAfter(t, rec)
	if !strings.Contains(rec.Body.String(), `"RATE_LIMIT"`) {
		t.Fatalf("body = %s", rec.Body.String())
	}

	rec = postLogin(t, s, "admin", testPassword, "203.0.113.11:5555", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("other IP status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}

func TestLoginRateLimitPerUsername(t *testing.T) {
	s := newAuthTestServer(t)
	for i := 0; i < rateLimitMaxFailures; i++ {
		s.loginLimiter.record("user:admin")
	}
	rec := postLogin(t, s, "admin", testPassword, "203.0.113.20:5555", "")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	assertRetryAfter(t, rec)
}

func TestLoginRateLimitUsesForwardedIPBehindLocalProxy(t *testing.T) {
	s := newAuthTestServer(t)
	for i := 0; i < rateLimitMaxFailures; i++ {
		s.loginLimiter.record("ip:203.0.113.7")
	}
	rec := postLogin(t, s, "admin", testPassword, "127.0.0.1:4444", "203.0.113.7")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	rec = postLogin(t, s, "admin", testPassword, "127.0.0.1:4444", "203.0.113.8")
	if rec.Code != http.StatusOK {
		t.Fatalf("other forwarded IP status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}

func TestLoginFailureRecordsBothBucketsAndSuccessResets(t *testing.T) {
	s := newAuthTestServer(t)
	rec := postLogin(t, s, "admin", "wrong-password", "198.51.100.1:1234", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if n := len(s.loginLimiter.tries["ip:198.51.100.1"]); n != 1 {
		t.Fatalf("ip failures = %d, want 1", n)
	}
	if n := len(s.loginLimiter.tries["user:admin"]); n != 1 {
		t.Fatalf("user failures = %d, want 1", n)
	}

	rec = postLogin(t, s, "admin", testPassword, "198.51.100.1:1234", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if _, ok := s.loginLimiter.tries["ip:198.51.100.1"]; ok {
		t.Fatal("ip bucket should be reset after success")
	}
	if _, ok := s.loginLimiter.tries["user:admin"]; ok {
		t.Fatal("user bucket should be reset after success")
	}
}

func TestLoginUnknownUserStillRecordsFailures(t *testing.T) {
	s := newAuthTestServer(t)
	rec := postLogin(t, s, "nobody", "wrong-password", "198.51.100.2:1234", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if n := len(s.loginLimiter.tries["ip:198.51.100.2"]); n != 1 {
		t.Fatalf("ip failures = %d, want 1", n)
	}
	if n := len(s.loginLimiter.tries["user:nobody"]); n != 1 {
		t.Fatalf("user failures = %d, want 1", n)
	}
}

func postChangePassword(t *testing.T, s *Server, user *store.User, current, next, remote string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(changePasswordReq{CurrentPassword: current, NewPassword: next})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", bytes.NewReader(body))
	req.RemoteAddr = remote
	req = req.WithContext(context.WithValue(req.Context(), ctxUser, user))
	rec := httptest.NewRecorder()
	s.changePassword(rec, req)
	return rec
}

func TestChangePasswordRateLimit(t *testing.T) {
	s := newAuthTestServer(t)
	user, err := s.Store.GetUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	const remote = "198.51.100.50:5555"

	rec := postChangePassword(t, s, user, "wrong-password", "new-password-123", remote)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if n := len(s.passwordLimiter.tries["ip:198.51.100.50"]); n != 1 {
		t.Fatalf("ip failures = %d, want 1", n)
	}
	if n := len(s.passwordLimiter.tries["user:admin"]); n != 1 {
		t.Fatalf("user failures = %d, want 1", n)
	}

	// A valid current password resets both buckets before the new-password validation.
	rec = postChangePassword(t, s, user, testPassword, "short", remote)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if _, ok := s.passwordLimiter.tries["ip:198.51.100.50"]; ok {
		t.Fatal("ip bucket should be reset after valid current password")
	}
	if _, ok := s.passwordLimiter.tries["user:admin"]; ok {
		t.Fatal("user bucket should be reset after valid current password")
	}

	for i := 0; i < rateLimitMaxFailures; i++ {
		s.passwordLimiter.record("ip:198.51.100.50")
	}
	rec = postChangePassword(t, s, user, testPassword, "new-password-123", remote)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	assertRetryAfter(t, rec)
}
