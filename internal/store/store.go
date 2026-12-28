// Package store persists vhosts, users, sessions, jobs and settings in SQLite.
package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// Certificate is a TLS certificate held by the GUI (aaPanel-style
// "certificate holder"): uploaded PEM files or paths already on disk.
// The private key material itself is never returned by the API.
type Certificate struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Domains   []string `json:"domains"` // SANs from the certificate
	Source    string   `json:"source"`  // upload | path
	CertPath  string   `json:"cert_path"`
	KeyPath   string   `json:"key_path"`
	Issuer    string   `json:"issuer"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

// VHost is one reverse-proxy site managed by the GUI.
type VHost struct {
	ID           int64             `json:"id"`
	Name         string            `json:"name"`
	Domains      []string          `json:"domains"`
	Upstreams    []string          `json:"upstreams"`
	TLSMode      string            `json:"tls_mode"` // auto | internal | off | custom
	CertID       *int64            `json:"cert_id,omitempty"`
	Enabled      bool              `json:"enabled"`
	WAFEnabled   bool              `json:"waf_enabled"`
	WAFMode      string            `json:"waf_mode"` // blocking | detection
	Headers      map[string]string `json:"headers"`
	ProxyHeaders map[string]string `json:"proxy_headers"` // reverse_proxy header_up
	Notes        string            `json:"notes"`
	SortOrder    int               `json:"sort_order"`
	CreatedAt    string            `json:"created_at"`
	UpdatedAt    string            `json:"updated_at"`
}

// User is the single GUI admin account.
type User struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"` // bcrypt, never exposed via API
}

// Session is a server-side login session.
type Session struct {
	Token     string
	UserID    int64
	CSRFToken string
	ExpiresAt time.Time
}

// JobRecord tracks a long-running operation (install/upgrade/build).
type JobRecord struct {
	ID         int64  `json:"id"`
	Type       string `json:"type"`
	Status     string `json:"status"` // running | success | failed
	Log        string `json:"log"`
	Error      string `json:"error,omitempty"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
}

// Store wraps the SQLite database.
type Store struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
	token TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL REFERENCES users(id),
	csrf_token TEXT NOT NULL,
	expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vhosts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL DEFAULT '',
	domains_json TEXT NOT NULL DEFAULT '[]',
	upstreams_json TEXT NOT NULL DEFAULT '[]',
	tls_mode TEXT NOT NULL DEFAULT 'auto',
	enabled INTEGER NOT NULL DEFAULT 1,
	waf_enabled INTEGER NOT NULL DEFAULT 0,
	waf_mode TEXT NOT NULL DEFAULT 'blocking',
	headers_json TEXT NOT NULL DEFAULT '{}',
	proxy_headers_json TEXT NOT NULL DEFAULT '{}',
	notes TEXT NOT NULL DEFAULT '',
	sort_order INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	type TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'running',
	log TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	started_at TEXT NOT NULL,
	finished_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS certificates (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL DEFAULT '',
	domains_json TEXT NOT NULL DEFAULT '[]',
	source TEXT NOT NULL DEFAULT 'upload',
	cert_path TEXT NOT NULL DEFAULT '',
	key_path TEXT NOT NULL DEFAULT '',
	issuer TEXT NOT NULL DEFAULT '',
	not_before TEXT NOT NULL DEFAULT '',
	not_after TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
`

// Open opens (creating if needed) the database at path and runs migrations.
func Open(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite + embedded GUI: single writer is fine
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	// Columns added after the first release (existing DBs need ALTER).
	if err := ensureColumn(db, "vhosts", "cert_id", "INTEGER"); err != nil {
		return nil, fmt.Errorf("migrate cert_id column: %w", err)
	}
	if err := ensureColumn(db, "vhosts", "proxy_headers_json", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return nil, fmt.Errorf("migrate proxy_headers_json column: %w", err)
	}
	// Move the legacy single trusted_proxies setting into the manual list.
	if _, err := db.Exec("INSERT OR IGNORE INTO settings(key, value) SELECT 'trusted_proxies_manual', value FROM settings WHERE key = 'trusted_proxies'"); err != nil {
		return nil, fmt.Errorf("migrate trusted_proxies setting: %w", err)
	}
	if _, err := db.Exec("DELETE FROM settings WHERE key = 'trusted_proxies'"); err != nil {
		return nil, fmt.Errorf("migrate trusted_proxies setting: %w", err)
	}
	// Any job left "running" from a previous process was interrupted.
	if _, err := db.Exec(`UPDATE jobs SET status='failed', error='interrupted by restart', finished_at=? WHERE status='running'`, now()); err != nil {
		return nil, fmt.Errorf("reset stale jobs: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// ensureColumn adds a column to a table if it does not exist yet.
func ensureColumn(db *sql.DB, table, column, decl string) error {
	rows, err := db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, decl))
	return err
}

func nullInt64(p *int64) sql.NullInt64 {
	if p == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: *p, Valid: true}
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// ---------- users & sessions ----------

func (s *Store) CountUsers() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(username, passwordHash string) (*User, error) {
	res, err := s.db.Exec(`INSERT INTO users(username, password_hash, created_at) VALUES(?,?,?)`, username, passwordHash, now())
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &User{ID: id, Username: username, PasswordHash: passwordHash}, nil
}

func (s *Store) GetUserByUsername(username string) (*User, error) {
	u := &User{}
	err := s.db.QueryRow(`SELECT id, username, password_hash FROM users WHERE username=?`, username).Scan(&u.ID, &u.Username, &u.PasswordHash)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s *Store) GetUserByID(id int64) (*User, error) {
	u := &User{}
	err := s.db.QueryRow(`SELECT id, username, password_hash FROM users WHERE id=?`, id).Scan(&u.ID, &u.Username, &u.PasswordHash)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s *Store) FirstUser() (*User, error) {
	u := &User{}
	err := s.db.QueryRow(`SELECT id, username, password_hash FROM users ORDER BY id LIMIT 1`).Scan(&u.ID, &u.Username, &u.PasswordHash)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s *Store) UpdatePasswordHash(userID int64, hash string) error {
	_, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE id=?`, hash, userID)
	return err
}

func (s *Store) CreateSession(sess *Session) error {
	_, err := s.db.Exec(`INSERT INTO sessions(token, user_id, csrf_token, expires_at) VALUES(?,?,?,?)`,
		sess.Token, sess.UserID, sess.CSRFToken, sess.ExpiresAt.Format(time.RFC3339))
	return err
}

func (s *Store) GetSession(token string) (*Session, error) {
	sess := &Session{Token: token}
	var exp string
	err := s.db.QueryRow(`SELECT user_id, csrf_token, expires_at FROM sessions WHERE token=?`, token).Scan(&sess.UserID, &sess.CSRFToken, &exp)
	if err != nil {
		return nil, err
	}
	t, err := time.Parse(time.RFC3339, exp)
	if err != nil {
		return nil, err
	}
	if time.Now().After(t) {
		_ = s.DeleteSession(token)
		return nil, sql.ErrNoRows
	}
	sess.ExpiresAt = t
	return sess, nil
}

func (s *Store) DeleteSession(token string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token=?`, token)
	return err
}

// ---------- vhosts ----------

const vhostCols = `id, name, domains_json, upstreams_json, tls_mode, enabled, waf_enabled, waf_mode, headers_json, proxy_headers_json, notes, sort_order, created_at, updated_at, cert_id`

func scanVHost(row interface{ Scan(...any) error }) (*VHost, error) {
	v := &VHost{}
	var domainsJSON, upstreamsJSON, headersJSON, proxyHeadersJSON string
	var enabled, wafEnabled int
	var certID sql.NullInt64
	err := row.Scan(&v.ID, &v.Name, &domainsJSON, &upstreamsJSON, &v.TLSMode, &enabled, &wafEnabled, &v.WAFMode, &headersJSON, &proxyHeadersJSON, &v.Notes, &v.SortOrder, &v.CreatedAt, &v.UpdatedAt, &certID)
	if err != nil {
		return nil, err
	}
	if certID.Valid {
		id := certID.Int64
		v.CertID = &id
	}
	_ = json.Unmarshal([]byte(domainsJSON), &v.Domains)
	_ = json.Unmarshal([]byte(upstreamsJSON), &v.Upstreams)
	_ = json.Unmarshal([]byte(headersJSON), &v.Headers)
	_ = json.Unmarshal([]byte(proxyHeadersJSON), &v.ProxyHeaders)
	v.Enabled = enabled != 0
	v.WAFEnabled = wafEnabled != 0
	if v.Domains == nil {
		v.Domains = []string{}
	}
	if v.Upstreams == nil {
		v.Upstreams = []string{}
	}
	if v.Headers == nil {
		v.Headers = map[string]string{}
	}
	if v.ProxyHeaders == nil {
		v.ProxyHeaders = map[string]string{}
	}
	return v, nil
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) ListVHosts() ([]*VHost, error) {
	rows, err := s.db.Query(`SELECT ` + vhostCols + ` FROM vhosts ORDER BY sort_order, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*VHost
	for rows.Next() {
		v, err := scanVHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if out == nil {
		out = []*VHost{}
	}
	return out, rows.Err()
}

func (s *Store) GetVHost(id int64) (*VHost, error) {
	return scanVHost(s.db.QueryRow(`SELECT `+vhostCols+` FROM vhosts WHERE id=?`, id))
}

func (s *Store) CreateVHost(v *VHost) (*VHost, error) {
	ts := now()
	v.CreatedAt, v.UpdatedAt = ts, ts
	res, err := s.db.Exec(`INSERT INTO vhosts(name, domains_json, upstreams_json, tls_mode, enabled, waf_enabled, waf_mode, headers_json, proxy_headers_json, notes, sort_order, created_at, updated_at, cert_id)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		v.Name, toJSON(v.Domains), toJSON(v.Upstreams), v.TLSMode, boolToInt(v.Enabled), boolToInt(v.WAFEnabled), v.WAFMode, toJSON(v.Headers), toJSON(v.ProxyHeaders), v.Notes, v.SortOrder, ts, ts, nullInt64(v.CertID))
	if err != nil {
		return nil, err
	}
	v.ID, _ = res.LastInsertId()
	return v, nil
}

func (s *Store) UpdateVHost(v *VHost) (*VHost, error) {
	v.UpdatedAt = now()
	_, err := s.db.Exec(`UPDATE vhosts SET name=?, domains_json=?, upstreams_json=?, tls_mode=?, enabled=?, waf_enabled=?, waf_mode=?, headers_json=?, proxy_headers_json=?, notes=?, sort_order=?, updated_at=?, cert_id=? WHERE id=?`,
		v.Name, toJSON(v.Domains), toJSON(v.Upstreams), v.TLSMode, boolToInt(v.Enabled), boolToInt(v.WAFEnabled), v.WAFMode, toJSON(v.Headers), toJSON(v.ProxyHeaders), v.Notes, v.SortOrder, v.UpdatedAt, nullInt64(v.CertID), v.ID)
	if err != nil {
		return nil, err
	}
	return v, nil
}

func (s *Store) DeleteVHost(id int64) error {
	_, err := s.db.Exec(`DELETE FROM vhosts WHERE id=?`, id)
	return err
}

// ---------- jobs ----------

func (s *Store) CreateJob(typ string) (*JobRecord, error) {
	res, err := s.db.Exec(`INSERT INTO jobs(type, status, started_at) VALUES(?, 'running', ?)`, typ, now())
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &JobRecord{ID: id, Type: typ, Status: "running", StartedAt: now()}, nil
}

func (s *Store) AppendJobLog(id int64, delta string) error {
	_, err := s.db.Exec(`UPDATE jobs SET log = log || ? WHERE id=?`, delta, id)
	return err
}

func (s *Store) FinishJob(id int64, status, errMsg string) error {
	_, err := s.db.Exec(`UPDATE jobs SET status=?, error=?, finished_at=? WHERE id=?`, status, errMsg, now(), id)
	return err
}

func (s *Store) GetJob(id int64) (*JobRecord, error) {
	j := &JobRecord{}
	err := s.db.QueryRow(`SELECT id, type, status, log, error, started_at, finished_at FROM jobs WHERE id=?`, id).Scan(&j.ID, &j.Type, &j.Status, &j.Log, &j.Error, &j.StartedAt, &j.FinishedAt)
	if err != nil {
		return nil, err
	}
	return j, nil
}

func (s *Store) ListJobs(limit int) ([]*JobRecord, error) {
	rows, err := s.db.Query(`SELECT id, type, status, error, started_at, finished_at FROM jobs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*JobRecord{}
	for rows.Next() {
		j := &JobRecord{}
		if err := rows.Scan(&j.ID, &j.Type, &j.Status, &j.Error, &j.StartedAt, &j.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ---------- settings ----------

func (s *Store) GetSetting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *Store) GetAllSettings() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}
