package api

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	rateLimitWindow      = 5 * time.Minute
	rateLimitMaxFailures = 10
	rateLimitMaxKeys     = 10000
)

// attemptLimiter is an in-memory, per-key sliding-window failure counter.
// Keys are only created when an attempt is recorded, so read-only checks do
// not grow the map.
type attemptLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	maxKeys int
	tries   map[string][]time.Time
	now     func() time.Time
}

func newAttemptLimiter(max int, window time.Duration, maxKeys int) *attemptLimiter {
	return &attemptLimiter{
		max:     max,
		window:  window,
		maxKeys: maxKeys,
		tries:   make(map[string][]time.Time),
		now:     time.Now,
	}
}

// check reports whether key is still allowed and, if not, how long until the
// next attempt can succeed. It does not record an attempt.
func (l *attemptLimiter) check(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.pruneKeyLocked(key, now)
	if blocked, wait := l.blockedWaitLocked(key, now); blocked {
		return false, wait
	}
	return true, 0
}

// reserve atomically checks all keys and, if allowed, records one attempt for
// each. Reserving before slow password verification prevents concurrent
// requests from racing past the limit.
func (l *attemptLimiter) reserve(keys ...string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for _, key := range keys {
		l.pruneKeyLocked(key, now)
	}
	var maxWait time.Duration
	blocked := false
	for _, key := range keys {
		if b, wait := l.blockedWaitLocked(key, now); b {
			blocked = true
			if wait > maxWait {
				maxWait = wait
			}
		}
	}
	if blocked {
		return false, maxWait
	}
	for _, key := range keys {
		l.ensureCapacityLocked(key, now)
		l.tries[key] = append(l.tries[key], now)
	}
	return true, 0
}

// record stores one failure for key, dropping expired timestamps first.
func (l *attemptLimiter) record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.pruneKeyLocked(key, now)
	l.ensureCapacityLocked(key, now)
	l.tries[key] = append(l.tries[key], now)
}

func (l *attemptLimiter) blockedWaitLocked(key string, now time.Time) (bool, time.Duration) {
	ts := l.tries[key]
	if len(ts) < l.max {
		return false, 0
	}
	idx := len(ts) - l.max
	wait := ts[idx].Add(l.window).Sub(now)
	if wait < 0 {
		wait = 0
	}
	return true, wait
}

func (l *attemptLimiter) ensureCapacityLocked(key string, now time.Time) {
	if _, ok := l.tries[key]; ok {
		return
	}
	if len(l.tries) < l.maxKeys {
		return
	}
	l.pruneExpiredLocked(now)
	if len(l.tries) >= l.maxKeys {
		l.evictOldestLocked()
	}
}

// reset clears all recorded failures for key.
func (l *attemptLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.tries, key)
}

func (l *attemptLimiter) pruneKeyLocked(key string, now time.Time) {
	ts, ok := l.tries[key]
	if !ok {
		return
	}
	cutoff := now.Add(-l.window)
	n := 0
	for _, t := range ts {
		if t.After(cutoff) {
			ts[n] = t
			n++
		}
	}
	if n == 0 {
		delete(l.tries, key)
		return
	}
	l.tries[key] = ts[:n]
}

func (l *attemptLimiter) pruneExpiredLocked(now time.Time) {
	for key := range l.tries {
		l.pruneKeyLocked(key, now)
	}
}

func (l *attemptLimiter) evictOldestLocked() {
	var oldestKey string
	var oldest time.Time
	for key, ts := range l.tries {
		if len(ts) == 0 {
			delete(l.tries, key)
			continue
		}
		last := ts[len(ts)-1]
		if oldestKey == "" || last.Before(oldest) {
			oldestKey, oldest = key, last
		}
	}
	if oldestKey != "" {
		delete(l.tries, oldestKey)
	}
}

func writeRateLimited(w http.ResponseWriter, retryAfter time.Duration, message string) {
	secs := int64((retryAfter + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
	writeError(w, http.StatusTooManyRequests, "RATE_LIMIT", message)
}

// clientIP returns the address used for rate limiting. X-Forwarded-For is
// honored only when the direct peer is loopback (Caddy's local admin vhost
// proxy); its right-most entry is used because only the last hop is trusted.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if fwd := forwardedIP(r.Header.Get("X-Forwarded-For")); fwd != "" {
			return fwd
		}
	}
	return host
}

func forwardedIP(header string) string {
	if header == "" {
		return ""
	}
	parts := strings.Split(header, ",")
	raw := strings.TrimSpace(parts[len(parts)-1])
	if raw == "" {
		return ""
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
	}
	return ""
}
