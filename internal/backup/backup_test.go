package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuildExtractRoundTrip(t *testing.T) {
	dir := t.TempDir()
	db := writeTestFile(t, dir, "caddy-gui.db", "fake-sqlite-db")
	cert := writeTestFile(t, dir, "1.crt", "cert-pem")
	key := writeTestFile(t, dir, "1.key", "key-pem")
	caddyfile := writeTestFile(t, dir, "Caddyfile", "# caddy\n")
	archive := filepath.Join(dir, "backup.tar.gz")
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	manifest, err := Build(archive, BuildInput{
		DBPath: db,
		Files: []InputFile{
			{Name: "certs/1.crt", Path: cert},
			{Name: "certs/1.key", Path: key},
			{Name: "Caddyfile", Path: caddyfile},
		},
		CreatedAt: now,
		Counts:    Counts{VHosts: 2, Certificates: 1, Settings: 3},
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if manifest.FormatVersion != FormatVersion || manifest.Counts.VHosts != 2 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	if manifest.Files["certs/1.key"] == "" || manifest.Files[DBName] == "" {
		t.Fatalf("missing checksums: %+v", manifest.Files)
	}

	out := filepath.Join(dir, "extracted")
	got, err := Extract(archive, out)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.CreatedAt != manifest.CreatedAt || got.Counts != manifest.Counts {
		t.Fatalf("manifest mismatch: got %+v want %+v", got, manifest)
	}
	for rel, want := range map[string]string{
		DBName:        "fake-sqlite-db",
		"certs/1.crt": "cert-pem",
		"certs/1.key": "key-pem",
		CaddyfileName: "# caddy\n",
	} {
		b, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if string(b) != want {
			t.Fatalf("%s = %q want %q", rel, b, want)
		}
	}
}

type tarEntry struct {
	name     string
	content  string
	typeflag byte
}

func writeRawArchive(t *testing.T, name string, entries []tarEntry) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.content)), Typeflag: tf}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg {
			if _, err := tw.Write([]byte(e.content)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func manifestBytes(t *testing.T, m Manifest) string {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestExtractRejectsBadChecksum(t *testing.T) {
	sum := sha256.Sum256([]byte("real"))
	m := Manifest{
		FormatVersion: FormatVersion,
		CreatedAt:     "2026-01-01T00:00:00Z",
		Files:         map[string]string{DBName: hex.EncodeToString(sum[:])},
	}
	archive := writeRawArchive(t, "bad.tar.gz", []tarEntry{
		{name: ManifestName, content: manifestBytes(t, m)},
		{name: DBName, content: "tampered"},
	})
	if _, err := Extract(archive, t.TempDir()); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("expected checksum error, got %v", err)
	}
}

func TestExtractRejectsUnsafeEntries(t *testing.T) {
	sum := sha256.Sum256([]byte("x"))
	good := Manifest{
		FormatVersion: FormatVersion,
		CreatedAt:     "2026-01-01T00:00:00Z",
		Files:         map[string]string{DBName: hex.EncodeToString(sum[:])},
	}
	manifest := manifestBytes(t, good)
	cases := []struct {
		name    string
		entries []tarEntry
	}{
		{
			name: "traversal",
			entries: []tarEntry{
				{name: ManifestName, content: manifest},
				{name: DBName, content: "x"},
				{name: "../evil", content: "bad"},
			},
		},
		{
			name: "symlink",
			entries: []tarEntry{
				{name: ManifestName, content: manifest},
				{name: DBName, content: "x"},
				{name: "certs/1.crt", content: "target", typeflag: tar.TypeSymlink},
			},
		},
		{
			name: "unexpected",
			entries: []tarEntry{
				{name: ManifestName, content: manifest},
				{name: DBName, content: "x"},
				{name: "run.sh", content: "rm -rf /"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			archive := writeRawArchive(t, "unsafe.tar.gz", tc.entries)
			if _, err := Extract(archive, t.TempDir()); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestExtractRejectsUnknownFormat(t *testing.T) {
	m := Manifest{
		FormatVersion: 99,
		CreatedAt:     "2026-01-01T00:00:00Z",
		Files:         map[string]string{DBName: "00"},
	}
	archive := writeRawArchive(t, "future.tar.gz", []tarEntry{
		{name: ManifestName, content: manifestBytes(t, m)},
		{name: DBName, content: "x"},
	})
	if _, err := Extract(archive, t.TempDir()); err == nil {
		t.Fatal("expected format version error")
	}
}
