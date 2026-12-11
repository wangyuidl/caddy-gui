package sysops

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"caddy-gui/internal/config"
)

type fakeRunner struct {
	validateErr  bool
	reloadFails  int // number of initial reload calls that fail
	reloads      int
	modulesOut   string
	buildInfoOut string
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	joined := strings.Join(args, " ")
	switch {
	case strings.Contains(joined, "list-modules"):
		return f.modulesOut, nil
	case strings.Contains(joined, "build-info"):
		return f.buildInfoOut, nil
	case strings.Contains(joined, "validate"):
		if f.validateErr {
			return "Error: bad config at line 3", errFake
		}
		return "Valid configuration", nil
	case strings.Contains(joined, "reload"):
		f.reloads++
		if f.reloads <= f.reloadFails {
			return "failed to reload", errFake
		}
		return "", nil
	}
	return "", nil
}

func (f *fakeRunner) Stream(ctx context.Context, w io.Writer, name string, args ...string) error {
	return nil
}

var errFake = &fakeError{}

type fakeError struct{}

func (*fakeError) Error() string { return "fake failure" }

func testSys(t *testing.T, fr *fakeRunner) (*Sys, string) {
	t.Helper()
	dir := t.TempDir()
	// Use the test binary itself as a stand-in "caddy" for LookPath.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		CaddyfilePath: filepath.Join(dir, "Caddyfile"),
		CaddyBin:      self,
		AdminAPI:      "http://127.0.0.1:1",
	}
	return &Sys{Cfg: cfg, Runner: fr}, cfg.CaddyfilePath
}

func TestReleaseTarballURL(t *testing.T) {
	want := "https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz"
	if got := releaseTarballURL("2.11.9", "amd64"); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
	if got := releaseTarballURL("v2.11.9", "arm64"); !strings.HasSuffix(got, "/caddy_2.11.9_linux_arm64.tar.gz") {
		t.Fatalf("unexpected arm64 url: %s", got)
	}
}

func TestHasCorazaModule(t *testing.T) {
	ctx := context.Background()
	// coraza-caddy registers as http.handlers.waf in list-modules.
	s := &Sys{Runner: &fakeRunner{modulesOut: "http\nhttp.handlers.waf\nhttp.handlers.reverse_proxy\n"}}
	if !s.HasCorazaModule(ctx, "caddy") {
		t.Fatalf("http.handlers.waf not detected")
	}
	// Fallback: build-info dependency on coraza-caddy.
	s2 := &Sys{Runner: &fakeRunner{modulesOut: "http\n", buildInfoOut: "dep\tgithub.com/corazawaf/coraza-caddy/v2\tv2.6.2\n"}}
	if !s2.HasCorazaModule(ctx, "caddy") {
		t.Fatalf("build-info coraza-caddy not detected")
	}
	// Plain binary.
	s3 := &Sys{Runner: &fakeRunner{modulesOut: "http\nhttp.handlers.reverse_proxy\n"}}
	if s3.HasCorazaModule(ctx, "caddy") {
		t.Fatalf("plain binary reported as having coraza")
	}
}

func TestParseGoVersion(t *testing.T) {
	maj, min, patch, ok := parseGoVersion("go version go1.23.4 linux/amd64")
	if !ok || maj != 1 || min != 23 || patch != 4 {
		t.Fatalf("unexpected parse: %d.%d.%d ok=%v", maj, min, patch, ok)
	}
	if !goVersionLess(1, 23, 4, 1, 24, 0) || goVersionLess(1, 24, 0, 1, 23, 9) {
		t.Fatalf("version comparison wrong")
	}
}

func TestApplyValidatesAndWrites(t *testing.T) {
	fr := &fakeRunner{}
	s, path := testSys(t, fr)
	if err := os.WriteFile(path, []byte("# old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(context.Background(), "# new\n"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "# new\n" {
		t.Fatalf("caddyfile = %q, want new content", b)
	}
	matches, _ := filepath.Glob(path + ".bak.*")
	if len(matches) != 1 {
		t.Fatalf("expected one backup, got %v", matches)
	}
}

func TestApplyValidateFailureKeepsOldFile(t *testing.T) {
	fr := &fakeRunner{validateErr: true}
	s, path := testSys(t, fr)
	if err := os.WriteFile(path, []byte("# old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := s.Apply(context.Background(), "# broken\n")
	if err == nil {
		t.Fatal("expected validate error")
	}
	if !strings.Contains(err.Error(), "bad config") {
		t.Fatalf("error should include validate output, got: %v", err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "# old\n" {
		t.Fatalf("caddyfile changed despite validate failure: %q", b)
	}
}

func TestApplyCreatesLogDir(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("log dir creation is Linux-only")
	}
	fr := &fakeRunner{}
	s, path := testSys(t, fr)
	s.Cfg.SkipValidate = true
	s.Cfg.LogDir = filepath.Join(filepath.Dir(path), "logs")
	if err := s.Apply(context.Background(), "# x\n"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if st, err := os.Stat(s.Cfg.LogDir); err != nil || !st.IsDir() {
		t.Fatalf("log dir not created: %v", err)
	}
}

func TestApplyRollbackOnReloadFailure(t *testing.T) {
	if _, ok := LookPath("systemctl"); !ok {
		t.Skip("systemctl not available; reload path not exercised")
	}
	fr := &fakeRunner{reloadFails: 1}
	s, path := testSys(t, fr)
	if err := os.WriteFile(path, []byte("# old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := s.Apply(context.Background(), "# new\n")
	if err == nil {
		t.Fatal("expected reload failure")
	}
	b, _ := os.ReadFile(path)
	if string(b) != "# old\n" {
		t.Fatalf("expected rollback to old config, got %q (reloads=%d)", b, fr.reloads)
	}
}
