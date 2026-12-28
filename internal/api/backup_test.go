package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"caddy-gui/internal/config"
	"caddy-gui/internal/jobs"
	"caddy-gui/internal/store"
	"caddy-gui/internal/sysops"
)

type backupStubRunner struct{}

func (backupStubRunner) Run(context.Context, string, ...string) (string, error) { return "", nil }
func (backupStubRunner) Stream(context.Context, io.Writer, string, ...string) error {
	return nil
}

func makeSelfSignedCert(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestBuildBackupAndRestorePreservesAdmin(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{
		Addr:          "127.0.0.1:8090",
		DBPath:        filepath.Join(dir, "caddy-gui.db"),
		CaddyfilePath: filepath.Join(dir, "Caddyfile"),
		CaddyBin:      "caddy",
		CertDir:       filepath.Join(dir, "certs"),
		AdminAPI:      "http://127.0.0.1:1",
		SkipValidate:  true,
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sys := &sysops.Sys{Cfg: cfg, Runner: backupStubRunner{}}
	srv := NewServer(cfg, st, sys, jobs.NewManager(st))

	origFile := filepath.Join(dir, "orig-Caddyfile")
	if err := os.WriteFile(origFile, []byte("# old caddy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.CaddyfilePath, []byte("# old caddy\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	user, err := st.CreateUser("admin", "old-hash")
	if err != nil {
		t.Fatal(err)
	}
	sess := &store.Session{Token: "keep-token", UserID: user.ID, CSRFToken: "csrf", ExpiresAt: time.Now().Add(time.Hour)}
	if err := st.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	job, err := st.CreateJob("keep-job")
	if err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(cfg.CertDir, 0o750); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := makeSelfSignedCert(t)
	certPath := filepath.Join(cfg.CertDir, "1.crt")
	keyPath := filepath.Join(cfg.CertDir, "1.key")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := st.CreateCertificate(&store.Certificate{
		Name: "site cert", Domains: []string{"example.com"}, Source: "upload",
		CertPath: certPath, KeyPath: keyPath, Issuer: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.CreateVHost(&store.VHost{
		Name: "site", Domains: []string{"example.com"}, Upstreams: []string{"127.0.0.1:8080"},
		TLSMode: "custom", CertID: &cert.ID, Enabled: true, WAFMode: "blocking",
		Headers: map[string]string{}, ProxyHeaders: map[string]string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("tls_email", "admin@example.com"); err != nil {
		t.Fatal(err)
	}

	archive := filepath.Join(dir, "backup.tar.gz")
	if err := srv.buildBackupArchive(archive); err != nil {
		t.Fatalf("build backup: %v", err)
	}

	// Mutate live state after the backup was taken.
	if err := st.DeleteVHost(1); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteCertificate(cert.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(cfg.CertDir); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("tls_email", "changed@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdatePasswordHash(user.ID, "new-hash"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.CaddyfilePath, []byte("# broken caddy\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := srv.runRestore(context.Background(), func(string) {}, archive); err != nil {
		t.Fatalf("run restore: %v", err)
	}

	vhosts, err := st.ListVHosts()
	if err != nil {
		t.Fatal(err)
	}
	if len(vhosts) != 1 || vhosts[0].Name != "site" || len(vhosts[0].Domains) != 1 || vhosts[0].Domains[0] != "example.com" {
		t.Fatalf("restored vhosts = %+v", vhosts)
	}
	certs, err := st.ListCertificates()
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 || certs[0].CertPath != certPath || certs[0].KeyPath != keyPath {
		t.Fatalf("restored certificates = %+v", certs)
	}
	gotCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	gotKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCert) != string(certPEM) || string(gotKey) != string(keyPEM) {
		t.Fatal("restored certificate files do not match backup")
	}
	settings, _ := st.GetAllSettings()
	if settings["tls_email"] != "admin@example.com" {
		t.Fatalf("restored settings = %+v", settings)
	}
	curUser, err := st.GetUserByID(user.ID)
	if err != nil || curUser.PasswordHash != "new-hash" {
		t.Fatalf("admin account should be preserved, got %+v err=%v", curUser, err)
	}
	if _, err := st.GetSession(sess.Token); err != nil {
		t.Fatalf("session should be preserved: %v", err)
	}
	if gotJob, err := st.GetJob(job.ID); err != nil || gotJob.Type != "keep-job" {
		t.Fatalf("job should be preserved: %+v err=%v", gotJob, err)
	}
	caddyfile, err := os.ReadFile(cfg.CaddyfilePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(caddyfile), "example.com") {
		t.Fatalf("applied Caddyfile missing restored domain:\n%s", caddyfile)
	}
}

func TestRestoreInvalidArchiveDoesNotChangeState(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{
		Addr:          "127.0.0.1:8090",
		DBPath:        filepath.Join(dir, "caddy-gui.db"),
		CaddyfilePath: filepath.Join(dir, "Caddyfile"),
		CaddyBin:      "caddy",
		CertDir:       filepath.Join(dir, "certs"),
		SkipValidate:  true,
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewServer(cfg, st, &sysops.Sys{Cfg: cfg, Runner: backupStubRunner{}}, jobs.NewManager(st))
	if _, err := st.CreateUser("admin", "hash"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("tls_email", "keep@example.com"); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.tar.gz")
	if err := os.WriteFile(bad, []byte("not an archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := srv.runRestore(context.Background(), func(string) {}, bad); err == nil {
		t.Fatal("expected invalid archive error")
	}
	settings, _ := st.GetAllSettings()
	if settings["tls_email"] != "keep@example.com" {
		t.Fatalf("state changed after invalid restore: %+v", settings)
	}
	if _, err := os.Stat(cfg.CaddyfilePath); !os.IsNotExist(err) {
		t.Fatalf("Caddyfile should not be created on invalid restore: %v", err)
	}
}

func TestRestoreBackupRejectsWrongPassword(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{
		DBPath:        filepath.Join(dir, "caddy-gui.db"),
		CaddyfilePath: filepath.Join(dir, "Caddyfile"),
		CertDir:       filepath.Join(dir, "certs"),
		SkipValidate:  true,
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewServer(cfg, st, &sysops.Sys{Cfg: cfg, Runner: backupStubRunner{}}, jobs.NewManager(st))
	user, err := st.CreateUser("admin", "$2a$10$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidinvalid")
	if err != nil {
		t.Fatal(err)
	}
	var body strings.Builder
	body.WriteString("--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nwrong\r\n")
	body.WriteString("--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"b.tar.gz\"\r\nContent-Type: application/gzip\r\n\r\nabc\r\n--b--\r\n")
	req, err := http.NewRequest(http.MethodPost, "/api/backup/restore", strings.NewReader(body.String()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	req = req.WithContext(context.WithValue(req.Context(), ctxUser, user))
	rec := httptest.NewRecorder()
	srv.restoreBackup(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body=%s", rec.Code, rec.Body.String())
	}
	if srv.restoring.Load() {
		t.Fatal("restoring flag should be reset after rejected upload")
	}
}
