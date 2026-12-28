package sysops

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"caddy-gui/internal/config"
)

func TestNormalizeReleaseTag(t *testing.T) {
	tag, err := normalizeReleaseTag("")
	if err != nil || tag != "" {
		t.Fatalf("empty tag = %q, %v", tag, err)
	}
	tag, err = normalizeReleaseTag("0.2.4")
	if err != nil || tag != "v0.2.4" {
		t.Fatalf("bare version = %q, %v", tag, err)
	}
	tag, err = normalizeReleaseTag(" v0.2.4 ")
	if err != nil || tag != "v0.2.4" {
		t.Fatalf("v tag = %q, %v", tag, err)
	}
	for _, bad := range []string{"../evil", "v1/../../x", "v0.2.4;rm -rf", "latest", "v"} {
		if _, err := normalizeReleaseTag(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestParseReleaseChecksums(t *testing.T) {
	asset := "caddy-waf_linux_amd64.tar.gz"
	sum := strings.Repeat("a", 64)
	data := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  caddy-gui_linux_amd64.tar.gz\n" +
		sum + " *" + asset + "\n")
	got, err := parseReleaseChecksums(data, asset)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got != sum {
		t.Fatalf("got %q want %q", got, sum)
	}
	if _, err := parseReleaseChecksums(data, "missing.tar.gz"); err == nil {
		t.Fatal("expected missing asset error")
	}
	if _, err := parseReleaseChecksums([]byte("xyz  "+asset+"\n"), asset); err == nil {
		t.Fatal("expected invalid checksum error")
	}
}

func makeReleaseTarball(t *testing.T, files map[string]string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "release.tar.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}
		if name == "caddy" || name == "./caddy" {
			hdr.Mode = 0o755
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExtractCaddyFromTarball(t *testing.T) {
	tgz := makeReleaseTarball(t, map[string]string{
		"README.md": "docs",
		"./caddy":   "fake-waf-binary",
	})
	dst := filepath.Join(t.TempDir(), "caddy")
	if err := extractCaddyFromTarball(tgz, dst); err != nil {
		t.Fatalf("extract: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "fake-waf-binary" {
		t.Fatalf("extracted content = %q", b)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm()&0o111 == 0 {
			t.Fatalf("extracted binary is not executable: %v", st.Mode())
		}
	}

	empty := makeReleaseTarball(t, map[string]string{"README.md": "docs"})
	if err := extractCaddyFromTarball(empty, filepath.Join(t.TempDir(), "caddy")); err == nil {
		t.Fatal("expected missing caddy entry error")
	}
}

func TestVerifyFileSHA256(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asset")
	if err := os.WriteFile(path, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("hello"))
	if err := verifyFileSHA256(path, hex.EncodeToString(sum[:])); err != nil {
		t.Fatalf("valid checksum rejected: %v", err)
	}
	if err := verifyFileSHA256(path, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected mismatch error")
	}
}

func TestLatestWAFRelease(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/owner/repo/releases/latest":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tag_name":"v0.3.0"}`))
		case "/owner/repo/releases/download/v0.3.0/caddy-waf.json":
			_, _ = w.Write([]byte(`{"caddy_version":"2.11.9","coraza_version":"v2.7.1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	oldAPI, oldDL := githubAPIBase, githubDownloadBase
	githubAPIBase, githubDownloadBase = srv.URL, srv.URL
	defer func() { githubAPIBase, githubDownloadBase = oldAPI, oldDL }()

	s := &Sys{Cfg: config.Config{ReleaseRepo: "owner/repo"}}
	rel, err := s.LatestWAFRelease(context.Background())
	if err != nil {
		t.Fatalf("latest release: %v", err)
	}
	if rel.Tag != "v0.3.0" || rel.CaddyVersion != "2.11.9" || rel.CorazaVersion != "v2.7.1" {
		t.Fatalf("unexpected release: %+v", rel)
	}

	// Missing manifest is tolerated: the tag is still usable.
	githubDownloadBase = srv.URL + "/missing"
	rel, err = s.LatestWAFRelease(context.Background())
	if err != nil {
		t.Fatalf("latest release without manifest: %v", err)
	}
	if rel.Tag != "v0.3.0" || rel.CaddyVersion != "" {
		t.Fatalf("unexpected release without manifest: %+v", rel)
	}
}

func releaseTarballBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(content))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUpdateWAFFlow(t *testing.T) {
	arch := linuxArch()
	asset := fmt.Sprintf("caddy-waf_linux_%s.tar.gz", arch)
	tarData := releaseTarballBytes(t, map[string]string{"caddy": "fake-waf-binary"})
	sum := sha256.Sum256(tarData)
	checksums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), asset)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/owner/repo/releases/latest":
			_, _ = w.Write([]byte(`{"tag_name":"v0.3.0"}`))
		case "/owner/repo/releases/download/v0.3.0/caddy-waf.json":
			_, _ = w.Write([]byte(`{"caddy_version":"2.11.9","coraza_version":"v2.7.1"}`))
		case "/owner/repo/releases/download/v0.3.0/checksums.txt":
			_, _ = w.Write([]byte(checksums))
		case "/owner/repo/releases/download/v0.3.0/" + asset:
			_, _ = w.Write(tarData)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer adminSrv.Close()

	oldAPI, oldDL := githubAPIBase, githubDownloadBase
	githubAPIBase, githubDownloadBase = srv.URL, srv.URL
	defer func() { githubAPIBase, githubDownloadBase = oldAPI, oldDL }()

	dir := t.TempDir()
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("# test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	binName := "caddy"
	if runtime.GOOS == "windows" {
		binName = "caddy.exe"
	}
	binPath := filepath.Join(dir, binName)
	if err := os.WriteFile(binPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	s := &Sys{
		Cfg: config.Config{
			CaddyfilePath: caddyfile,
			CaddyBin:      binPath,
			AdminAPI:      adminSrv.URL,
			ReleaseRepo:   "owner/repo",
		},
		Runner: &fakeRunner{modulesOut: "http\nhttp.handlers.waf\n"},
	}
	rel, err := s.UpdateWAF(context.Background(), func(string) {}, "")
	if err != nil {
		t.Fatalf("update WAF: %v", err)
	}
	if rel.Tag != "v0.3.0" || rel.CaddyVersion != "2.11.9" || rel.CorazaVersion != "v2.7.1" {
		t.Fatalf("unexpected release metadata: %+v", rel)
	}
	backups, _ := filepath.Glob(binPath + ".bak.*")
	if len(backups) != 1 {
		t.Fatalf("expected one binary backup, got %v", backups)
	}
}

func TestInvalidReleaseRepo(t *testing.T) {
	s := &Sys{Cfg: config.Config{ReleaseRepo: "https://evil.example/repo"}}
	if _, err := s.ReleaseRepo(); err == nil {
		t.Fatal("expected invalid repo error")
	}
	s = &Sys{Cfg: config.Config{}}
	repo, err := s.ReleaseRepo()
	if err != nil || repo != defaultReleaseRepo {
		t.Fatalf("default repo = %q, %v", repo, err)
	}
}
