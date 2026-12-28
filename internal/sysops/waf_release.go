package sysops

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"caddy-gui/internal/jobs"
)

const defaultReleaseRepo = "wangyuidl/caddy-gui"

const maxWAFTarballBytes = 256 << 20 // 256 MiB safety cap for the release asset

var (
	releaseRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	releaseTagRe  = regexp.MustCompile(`^v[0-9][0-9A-Za-z._-]{0,63}$`)

	// Overridable in tests.
	githubAPIBase      = "https://api.github.com"
	githubDownloadBase = "https://github.com"

	releaseHTTPClient = &http.Client{Timeout: 10 * time.Minute}
)

// WAFRelease describes a caddy-gui GitHub release that ships a prebuilt Caddy
// binary with the Coraza WAF plugin.
type WAFRelease struct {
	Tag           string `json:"tag"`
	CaddyVersion  string `json:"caddy_version,omitempty"`
	CorazaVersion string `json:"coraza_version,omitempty"`
}

type wafManifest struct {
	CaddyVersion  string `json:"caddy_version"`
	CorazaVersion string `json:"coraza_version"`
}

// ReleaseRepo returns the configured GitHub repo hosting releases.
func (s *Sys) ReleaseRepo() (string, error) {
	repo := strings.TrimSpace(s.Cfg.ReleaseRepo)
	if repo == "" {
		repo = defaultReleaseRepo
	}
	if !releaseRepoRe.MatchString(repo) {
		return "", fmt.Errorf("invalid release repo %q (expected owner/repo)", repo)
	}
	return repo, nil
}

func normalizeReleaseTag(tag string) (string, error) {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return "", nil
	}
	if !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}
	if !releaseTagRe.MatchString(tag) {
		return "", fmt.Errorf("invalid release tag %q (expected e.g. v0.2.4)", tag)
	}
	return tag, nil
}

func wafReleaseAssetURL(repo, tag, asset string) string {
	return fmt.Sprintf("%s/%s/releases/download/%s/%s",
		strings.TrimRight(githubDownloadBase, "/"), repo, tag, asset)
}

func fetchReleaseBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "caddy-gui")
	resp, err := releaseHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", rawURL, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("GET %s: response exceeds %d bytes", rawURL, maxBytes)
	}
	return data, nil
}

func downloadReleaseFile(ctx context.Context, rawURL, dst string, maxBytes int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "caddy-gui")
	resp, err := releaseHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", rawURL, resp.Status)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(resp.Body, maxBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > maxBytes {
		return fmt.Errorf("GET %s: response exceeds %d bytes", rawURL, maxBytes)
	}
	return nil
}

// parseReleaseChecksums extracts the sha256 hex digest for asset from the
// `sha256sum`-style checksums.txt published with a release.
func parseReleaseChecksums(data []byte, asset string) (string, error) {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name != asset {
			continue
		}
		sum := strings.ToLower(fields[0])
		if len(sum) != 64 {
			return "", fmt.Errorf("invalid checksum for %s in checksums.txt", asset)
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return "", fmt.Errorf("invalid checksum for %s in checksums.txt", asset)
		}
		return sum, nil
	}
	return "", fmt.Errorf("no checksum entry for %s in checksums.txt", asset)
}

func verifyFileSHA256(path, expected string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("checksum mismatch for %s (expected %s, got %s)",
			filepath.Base(path), expected, actual)
	}
	return nil
}

// extractCaddyFromTarball writes the `caddy` entry of a release tarball to dst
// with executable permissions. Other entries are ignored.
func extractCaddyFromTarball(tarPath, dst string) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tarball: %w", err)
		}
		name := strings.TrimPrefix(filepath.ToSlash(hdr.Name), "./")
		if name != "caddy" {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("tarball entry caddy is not a regular file")
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		n, err := io.Copy(out, io.LimitReader(tr, maxWAFTarballBytes+1))
		if err != nil {
			out.Close()
			return fmt.Errorf("extract caddy: %w", err)
		}
		if n > maxWAFTarballBytes {
			out.Close()
			return fmt.Errorf("extract caddy: binary exceeds %d bytes", int64(maxWAFTarballBytes))
		}
		if err := out.Close(); err != nil {
			return fmt.Errorf("extract caddy: %w", err)
		}
		if err := os.Chmod(dst, 0o755); err != nil {
			return err
		}
		return nil
	}
	return fmt.Errorf("tarball does not contain a caddy binary")
}

func fetchWAFManifest(ctx context.Context, repo, tag string) (wafManifest, bool) {
	data, err := fetchReleaseBytes(ctx, wafReleaseAssetURL(repo, tag, "caddy-waf.json"), 256<<10)
	if err != nil {
		return wafManifest{}, false
	}
	var m wafManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return wafManifest{}, false
	}
	m.CaddyVersion = strings.TrimSpace(m.CaddyVersion)
	m.CorazaVersion = strings.TrimSpace(m.CorazaVersion)
	return m, true
}

// LatestWAFRelease queries GitHub for the newest caddy-gui release. The
// optional caddy-waf.json manifest supplies the bundled Caddy/Coraza versions.
func (s *Sys) LatestWAFRelease(ctx context.Context) (*WAFRelease, error) {
	repo, err := s.ReleaseRepo()
	if err != nil {
		return nil, err
	}
	apiURL := fmt.Sprintf("%s/repos/%s/releases/latest",
		strings.TrimRight(githubAPIBase, "/"), repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "caddy-gui")
	resp, err := releaseHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github api: %s", resp.Status)
	}
	var body struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return nil, err
	}
	tag, err := normalizeReleaseTag(body.TagName)
	if err != nil || tag == "" {
		return nil, fmt.Errorf("github api returned invalid release tag %q", body.TagName)
	}
	rel := &WAFRelease{Tag: tag}
	if m, ok := fetchWAFManifest(ctx, repo, tag); ok {
		rel.CaddyVersion = m.CaddyVersion
		rel.CorazaVersion = m.CorazaVersion
	}
	return rel, nil
}

// UpdateWAF downloads a prebuilt Caddy binary with the Coraza plugin from a
// caddy-gui GitHub Release, verifies its checksum, validates the current
// config, installs it, restarts Caddy, and rolls back on failure. An empty
// version picks the latest GitHub release.
func (s *Sys) UpdateWAF(ctx context.Context, log jobs.Logger, version string) (*WAFRelease, error) {
	repo, err := s.ReleaseRepo()
	if err != nil {
		return nil, err
	}
	tag, err := normalizeReleaseTag(version)
	if err != nil {
		return nil, err
	}

	rel := &WAFRelease{}
	if tag == "" {
		log("Looking up the latest caddy-gui release...")
		rel, err = s.LatestWAFRelease(ctx)
		if err != nil {
			return nil, fmt.Errorf("find latest WAF release: %w", err)
		}
		tag = rel.Tag
		log("Latest release: " + tag)
	} else {
		log("Using release: " + tag)
		if m, ok := fetchWAFManifest(ctx, repo, tag); ok {
			rel.CaddyVersion = m.CaddyVersion
			rel.CorazaVersion = m.CorazaVersion
		}
	}
	rel.Tag = tag
	if rel.CaddyVersion != "" || rel.CorazaVersion != "" {
		log(fmt.Sprintf("Release binaries: Caddy %s, Coraza %s", rel.CaddyVersion, rel.CorazaVersion))
	}

	asset := fmt.Sprintf("caddy-waf_linux_%s.tar.gz", linuxArch())
	tmpDir, err := os.MkdirTemp("", "caddy-waf-release-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	checksumURL := wafReleaseAssetURL(repo, tag, "checksums.txt")
	tarballURL := wafReleaseAssetURL(repo, tag, asset)
	checksumPath := filepath.Join(tmpDir, "checksums.txt")
	tarballPath := filepath.Join(tmpDir, asset)

	log("Downloading " + checksumURL)
	if err := downloadReleaseFile(ctx, checksumURL, checksumPath, 1<<20); err != nil {
		return nil, fmt.Errorf("download checksums: %w", err)
	}
	checksumData, err := os.ReadFile(checksumPath)
	if err != nil {
		return nil, fmt.Errorf("read checksums: %w", err)
	}
	expected, err := parseReleaseChecksums(checksumData, asset)
	if err != nil {
		return nil, err
	}

	log("Downloading " + tarballURL)
	if err := downloadReleaseFile(ctx, tarballURL, tarballPath, maxWAFTarballBytes); err != nil {
		return nil, fmt.Errorf("download %s: %w", asset, err)
	}
	if err := verifyFileSHA256(tarballPath, expected); err != nil {
		return nil, err
	}
	log("Checksum OK")

	outBin := filepath.Join(tmpDir, "caddy")
	if err := extractCaddyFromTarball(tarballPath, outBin); err != nil {
		return nil, fmt.Errorf("extract release binary: %w", err)
	}
	if !s.HasCorazaModule(ctx, outBin) {
		return nil, fmt.Errorf("downloaded binary does not contain the coraza module")
	}
	if _, err := os.Stat(s.Cfg.CaddyfilePath); err == nil {
		if err := s.runLogged(ctx, log, outBin, "validate", "--config", s.Cfg.CaddyfilePath, "--adapter", "caddyfile"); err != nil {
			return nil, fmt.Errorf("new binary rejects current config: %w", err)
		}
	}

	det := s.Detect(ctx)
	target := det.BinaryPath
	if target == "" {
		target = "/usr/local/bin/caddy"
	}
	if err := s.installCaddyBinary(ctx, log, outBin, target); err != nil {
		return nil, err
	}
	log("Prebuilt Coraza WAF binary " + tag + " is active at " + target)
	return rel, nil
}
