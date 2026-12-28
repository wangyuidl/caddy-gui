// Package backup builds and validates caddy-gui configuration archives.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// FormatVersion is the current archive manifest format version.
	FormatVersion = 1

	ManifestName  = "manifest.json"
	DBName        = "caddy-gui.db"
	CaddyfileName = "Caddyfile"
	CertsDirName  = "certs"

	// MaxArchiveBytes caps both archive input and total extracted bytes.
	MaxArchiveBytes = 256 << 20
	// MaxFiles caps the number of entries extracted from an archive.
	MaxFiles = 5000
)

var certFileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Counts is informational metadata about the archived state.
type Counts struct {
	VHosts       int `json:"vhosts"`
	Certificates int `json:"certificates"`
	Settings     int `json:"settings"`
}

// Manifest describes the contents and checksums of a backup archive.
type Manifest struct {
	FormatVersion int               `json:"format_version"`
	CreatedAt     string            `json:"created_at"`
	Files         map[string]string `json:"files"` // archive path -> sha256 hex
	Counts        Counts            `json:"counts"`
}

// InputFile is one extra file (certificate or Caddyfile) to add to an archive.
type InputFile struct {
	Name string // archive-relative path: certs/<name> or Caddyfile
	Path string // source path on disk
}

// BuildInput describes the material used to create a backup archive.
type BuildInput struct {
	DBPath    string
	Files     []InputFile
	CreatedAt time.Time
	Counts    Counts
}

// ValidCertFileName reports whether name is an allowed certificate file name.
func ValidCertFileName(name string) bool {
	return certFileRe.MatchString(name)
}

func validArchivePath(name string) bool {
	if name == DBName || name == CaddyfileName {
		return true
	}
	if strings.HasPrefix(name, CertsDirName+"/") {
		return ValidCertFileName(strings.TrimPrefix(name, CertsDirName+"/"))
	}
	return false
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Build creates a .tar.gz backup archive at dst.
func Build(dst string, in BuildInput) (*Manifest, error) {
	if in.DBPath == "" {
		return nil, fmt.Errorf("database path is required")
	}
	if _, err := os.Stat(in.DBPath); err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	dbSum, err := hashFile(in.DBPath)
	if err != nil {
		return nil, fmt.Errorf("hash database: %w", err)
	}
	files := make([]InputFile, 0, len(in.Files))
	seen := map[string]bool{DBName: true}
	for _, f := range in.Files {
		if !validArchivePath(f.Name) {
			return nil, fmt.Errorf("invalid archive file name %q", f.Name)
		}
		if seen[f.Name] {
			return nil, fmt.Errorf("duplicate archive file name %q", f.Name)
		}
		seen[f.Name] = true
		if _, err := os.Stat(f.Path); err != nil {
			return nil, fmt.Errorf("file %s: %w", f.Name, err)
		}
		files = append(files, f)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })

	createdAt := in.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	manifest := &Manifest{
		FormatVersion: FormatVersion,
		CreatedAt:     createdAt.UTC().Format(time.RFC3339),
		Files:         map[string]string{DBName: dbSum},
		Counts:        in.Counts,
	}
	for _, f := range files {
		sum, err := hashFile(f.Path)
		if err != nil {
			return nil, fmt.Errorf("hash %s: %w", f.Name, err)
		}
		manifest.Files[f.Name] = sum
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	writeHeader := func(name string, size int64) error {
		return tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o600,
			Size:     size,
			ModTime:  createdAt,
			Typeflag: tar.TypeReg,
		})
	}
	writeBytes := func(name string, data []byte) error {
		if err := writeHeader(name, int64(len(data))); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	writeFile := func(name, srcPath string) error {
		f, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if err := writeHeader(name, st.Size()); err != nil {
			return err
		}
		_, err = io.Copy(tw, f)
		return err
	}

	var writeErr error
	if err := writeBytes(ManifestName, manifestBytes); err != nil {
		writeErr = err
	}
	if writeErr == nil {
		writeErr = writeFile(DBName, in.DBPath)
	}
	if writeErr == nil {
		for _, f := range files {
			if err := writeFile(f.Name, f.Path); err != nil {
				writeErr = err
				break
			}
		}
	}
	if err := tw.Close(); err != nil && writeErr == nil {
		writeErr = err
	}
	if err := gz.Close(); err != nil && writeErr == nil {
		writeErr = err
	}
	if err := out.Close(); err != nil && writeErr == nil {
		writeErr = err
	}
	if writeErr != nil {
		_ = os.Remove(dst)
		return nil, writeErr
	}
	return manifest, nil
}

// Extract validates archivePath and unpacks it into destDir. The archive must
// contain only regular files at allowlisted paths, with checksums matching
// manifest.json.
func Extract(archivePath, destDir string) (*Manifest, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > MaxArchiveBytes {
		return nil, fmt.Errorf("archive exceeds %d bytes", int64(MaxArchiveBytes))
	}

	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return nil, err
	}

	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	extracted := map[string]string{} // archive path -> sha256
	var total int64
	entryCount := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read archive: %w", err)
		}
		entryCount++
		if entryCount > MaxFiles {
			return nil, fmt.Errorf("archive has too many entries (max %d)", MaxFiles)
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("unsupported archive entry type for %q", hdr.Name)
		}
		name := hdr.Name
		if name == "" || strings.Contains(name, "\\") || strings.HasPrefix(name, "/") || path.Clean(name) != name || strings.HasPrefix(name, "../") {
			return nil, fmt.Errorf("unsafe archive path %q", name)
		}
		if name != ManifestName && !validArchivePath(name) {
			return nil, fmt.Errorf("unexpected archive entry %q", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate archive entry %q", name)
		}
		seen[name] = true
		if hdr.Size < 0 || hdr.Size > MaxArchiveBytes || total+hdr.Size > MaxArchiveBytes {
			return nil, fmt.Errorf("archive content exceeds %d bytes", int64(MaxArchiveBytes))
		}
		if strings.Contains(name, "/") {
			dir := filepath.Dir(filepath.Join(destDir, filepath.FromSlash(name)))
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, err
			}
		}
		dst := filepath.Join(destDir, filepath.FromSlash(name))
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(out, h), tr)
		closeErr := out.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if n != hdr.Size {
			return nil, fmt.Errorf("entry %q size mismatch", name)
		}
		total += n
		if name != ManifestName {
			extracted[name] = hex.EncodeToString(h.Sum(nil))
		}
	}

	manifestPath := filepath.Join(destDir, ManifestName)
	mb, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("missing %s: %w", ManifestName, err)
	}
	var manifest Manifest
	if err := json.Unmarshal(mb, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if manifest.FormatVersion != FormatVersion {
		return nil, fmt.Errorf("unsupported archive format version %d (supported: %d)", manifest.FormatVersion, FormatVersion)
	}
	if manifest.Files == nil {
		return nil, fmt.Errorf("manifest has no files map")
	}
	if _, ok := manifest.Files[DBName]; !ok {
		return nil, fmt.Errorf("manifest does not list %s", DBName)
	}
	for name, want := range manifest.Files {
		if !validArchivePath(name) {
			return nil, fmt.Errorf("manifest lists invalid path %q", name)
		}
		got, ok := extracted[name]
		if !ok {
			return nil, fmt.Errorf("archive is missing file %q", name)
		}
		if !strings.EqualFold(got, want) {
			return nil, fmt.Errorf("checksum mismatch for %q", name)
		}
	}
	for name := range extracted {
		if _, ok := manifest.Files[name]; !ok {
			return nil, fmt.Errorf("file %q is not listed in manifest", name)
		}
	}
	return &manifest, nil
}
