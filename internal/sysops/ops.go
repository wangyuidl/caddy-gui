package sysops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"caddy-gui/internal/jobs"
)

func (s *Sys) runLogged(ctx context.Context, log jobs.Logger, name string, args ...string) error {
	log("$ " + name + " " + strings.Join(args, " "))
	lw := &lineWriter{log: log}
	err := s.Runner.Stream(ctx, lw, name, args...)
	lw.Flush()
	return err
}

func (s *Sys) bash(ctx context.Context, log jobs.Logger, script string) error {
	return s.runLogged(ctx, log, "bash", "-c", script)
}

// releaseTarballURL builds the GitHub release asset URL for a version.
// Note: the tag has a "v" prefix, the asset file name does not —
// e.g. .../download/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz
func releaseTarballURL(version, arch string) string {
	v := strings.TrimPrefix(version, "v")
	return fmt.Sprintf("https://github.com/caddyserver/caddy/releases/download/v%s/caddy_%s_linux_%s.tar.gz", v, v, arch)
}

func linuxArch() string {
	switch runtime.GOARCH {
	case "arm64":
		return "arm64"
	default:
		return "amd64"
	}
}

// LatestVersion queries the Caddy GitHub releases for the newest tag.
func (s *Sys) LatestVersion(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.github.com/repos/caddyserver/caddy/releases/latest", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "caddy-gui")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("github api: %s", resp.Status)
	}
	var body struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", err
	}
	return strings.TrimPrefix(body.TagName, "v"), nil
}

// aptCandidate returns the candidate version from apt if this is an apt install.
func (s *Sys) aptCandidate(ctx context.Context) (string, bool) {
	if _, ok := LookPath("apt-cache"); !ok {
		return "", false
	}
	out, err := s.Runner.Run(ctx, "apt-cache", "policy", "caddy")
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Candidate:") {
			v := strings.TrimSpace(strings.TrimPrefix(line, "Candidate:"))
			if v != "" && v != "(none)" {
				return v, true
			}
		}
	}
	return "", false
}

// CheckUpdate reports the latest available version, preferring apt policy
// when Caddy came from apt, otherwise the GitHub releases API.
func (s *Sys) CheckUpdate(ctx context.Context) (string, error) {
	if v, ok := s.aptCandidate(ctx); ok {
		return strings.TrimPrefix(v, "v"), nil
	}
	return s.LatestVersion(ctx)
}

// InstallAPT installs Caddy from the official CloudSmith apt repository.
func (s *Sys) InstallAPT(ctx context.Context, log jobs.Logger) error {
	log("Installing Caddy via apt (official CloudSmith repository)...")
	steps := []string{
		"apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl gnupg",
		"curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg",
		"curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list",
		"apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y caddy",
		fmt.Sprintf("mkdir -p %s && { [ -f %s ] || printf '{\\n\\tadmin localhost:2019\\n}\\n' > %s; } && systemctl daemon-reload && systemctl enable --now caddy",
			filepath.Dir(s.Cfg.CaddyfilePath), s.Cfg.CaddyfilePath, s.Cfg.CaddyfilePath),
	}
	for _, script := range steps {
		if err := s.bash(ctx, log, script); err != nil {
			return err
		}
	}
	log("Caddy installed.")
	return nil
}

// Upgrade installs a newer Caddy (or rebuilds the custom build), validates
// the current config with the new binary, restarts, and rolls back on failure.
func (s *Sys) Upgrade(ctx context.Context, log jobs.Logger, targetVersion string) error {
	det := s.Detect(ctx)
	if !det.Installed {
		return fmt.Errorf("caddy is not installed; use Install first")
	}
	binPath := det.BinaryPath
	bak := backupName(binPath)
	caddyfileBak := ""
	if _, err := os.Stat(s.Cfg.CaddyfilePath); err == nil {
		caddyfileBak = backupName(s.Cfg.CaddyfilePath)
		if err := copyFile(s.Cfg.CaddyfilePath, caddyfileBak); err != nil {
			return fmt.Errorf("backup caddyfile: %w", err)
		}
	}
	if err := copyFile(binPath, bak); err != nil {
		return fmt.Errorf("backup binary: %w", err)
	}
	log("Backed up binary to " + bak)

	rollback := func(cause error) error {
		log("Upgrade failed, rolling back...")
		if err := copyFile(bak, binPath); err == nil {
			_ = s.Restart(ctx)
		}
		if caddyfileBak != "" {
			_ = copyFile(caddyfileBak, s.Cfg.CaddyfilePath)
		}
		return fmt.Errorf("%v (rolled back to previous binary)", cause)
	}

	ver := strings.TrimPrefix(targetVersion, "v")
	if _, isAPT := s.aptCandidate(ctx); isAPT && strings.HasPrefix(binPath, "/usr/bin/") {
		log("Upgrading Caddy via apt...")
		pkg := "caddy"
		if ver != "" {
			pkg = "caddy=" + ver
		}
		script := fmt.Sprintf("apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y %s", pkg)
		if err := s.bash(ctx, log, script); err != nil {
			return rollback(err)
		}
	} else {
		// Manual binary upgrade from GitHub releases. Custom (plugin) builds
		// must be rebuilt via BuildWAF instead; warn if the old binary had Coraza.
		if det.HasCoraza {
			log("WARNING: current binary is a custom build with plugins. A plain release binary will LOSE those plugins. Use the WAF build instead if you need Coraza.")
		}
		if ver == "" {
			latest, err := s.LatestVersion(ctx)
			if err != nil {
				return rollback(fmt.Errorf("find latest version: %w", err))
			}
			ver = latest
		}
		url := releaseTarballURL(ver, linuxArch())
		log("Downloading " + url)
		script := fmt.Sprintf("mkdir -p /tmp/caddy-upgrade && curl -fsSL %q -o /tmp/caddy-upgrade/caddy.tar.gz && tar -xzf /tmp/caddy-upgrade/caddy.tar.gz -C /tmp/caddy-upgrade && install -m 0755 /tmp/caddy-upgrade/caddy %q",
			url, binPath)
		if err := s.bash(ctx, log, script); err != nil {
			return rollback(err)
		}
	}

	if _, err := os.Stat(s.Cfg.CaddyfilePath); err == nil {
		if err := s.runLogged(ctx, log, binPath, "validate", "--config", s.Cfg.CaddyfilePath, "--adapter", "caddyfile"); err != nil {
			return rollback(fmt.Errorf("new binary rejects current config: %w", err))
		}
	}
	if _, ok := LookPath("systemctl"); ok {
		if err := s.Restart(ctx); err != nil {
			return rollback(err)
		}
		if !s.WaitAdminAPI(10 * time.Second) {
			return rollback(fmt.Errorf("admin API did not come back after restart"))
		}
	}
	log("Upgrade complete.")
	return nil
}

const goVersion = "1.23.4" // fallback if the latest-version lookup fails

// latestGoVersion asks go.dev for the newest stable Go release, so custom
// Caddy builds do not silently break when Caddy raises its Go requirement.
func (s *Sys) latestGoVersion(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://go.dev/dl/?mode=json", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "caddy-gui")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var releases []struct {
		Version string `json:"version"`
		Stable  bool   `json:"stable"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return "", err
	}
	for _, r := range releases {
		if r.Stable {
			return strings.TrimPrefix(r.Version, "go"), nil
		}
	}
	return "", fmt.Errorf("no stable Go release found")
}

func parseGoVersion(s string) (maj, min, patch int, ok bool) {
	for _, f := range strings.Fields(s) {
		if strings.HasPrefix(f, "go") && len(f) > 2 && f[2] >= '0' && f[2] <= '9' {
			parts := strings.Split(strings.TrimPrefix(f, "go"), ".")
			if len(parts) >= 2 {
				maj, _ = strconv.Atoi(parts[0])
				min, _ = strconv.Atoi(parts[1])
				if len(parts) > 2 {
					patch, _ = strconv.Atoi(parts[2])
				}
				return maj, min, patch, true
			}
		}
	}
	return 0, 0, 0, false
}

func goVersionLess(aMaj, aMin, aPatch, bMaj, bMin, bPatch int) bool {
	if aMaj != bMaj {
		return aMaj < bMaj
	}
	if aMin != bMin {
		return aMin < bMin
	}
	return aPatch < bPatch
}

// goBuildEnvPrefix keeps Go's caches out of $HOME: the caddy-gui systemd
// unit may hide /root (ProtectHome), which otherwise makes `go install`
// fail with "could not create module cache: read-only file system".
const goBuildEnvPrefix = "export GOPATH=/tmp/caddy-gui-gopath GOCACHE=/tmp/caddy-gui-gocache CGO_ENABLED=0; "

// BuildWAF builds a custom Caddy binary with the Coraza plugin via xcaddy,
// validates the current config against it, swaps it in, restarts, and rolls
// back on failure.
func (s *Sys) BuildWAF(ctx context.Context, log jobs.Logger) error {
	det := s.Detect(ctx)
	ver := strings.TrimPrefix(det.Version, "v")
	if ver == "" {
		latest, err := s.LatestVersion(ctx)
		if err != nil {
			return fmt.Errorf("determine caddy version: %w", err)
		}
		ver = latest
	}

	// Ensure a recent Go toolchain: install if missing, or upgrade if the
	// installed one is older than the latest stable (Caddy may require newer).
	goVerToInstall := goVersion
	if latest, err := s.latestGoVersion(ctx); err == nil {
		goVerToInstall = latest
	} else {
		log("WARNING: could not look up latest Go version (" + err.Error() + "); falling back to " + goVersion)
	}
	goBin, hasGo := LookPath("go")
	needsGoInstall := !hasGo
	if hasGo {
		if out, err := s.Runner.Run(ctx, goBin, "version"); err == nil {
			if maj, min, patch, ok := parseGoVersion(out); ok {
				if lMaj, lMin, lPatch, lok := parseGoVersion("go" + goVerToInstall); lok &&
					goVersionLess(maj, min, patch, lMaj, lMin, lPatch) {
					log(fmt.Sprintf("Installed Go is %d.%d.%d, upgrading to %s...", maj, min, patch, goVerToInstall))
					needsGoInstall = true
				}
			}
		}
	}
	if needsGoInstall {
		log("Installing Go " + goVerToInstall + "...")
		url := fmt.Sprintf("https://go.dev/dl/go%s.linux-%s.tar.gz", goVerToInstall, linuxArch())
		script := fmt.Sprintf("curl -fsSL %q -o /tmp/go.tgz && rm -rf /usr/local/go && tar -xzf /tmp/go.tgz -C /usr/local && ln -sf /usr/local/go/bin/go /usr/local/bin/go && ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt", url)
		if err := s.bash(ctx, log, script); err != nil {
			return fmt.Errorf("install go: %w", err)
		}
		goBin = "/usr/local/bin/go"
	}

	// Ensure xcaddy (installed under our private GOPATH in /tmp).
	xcaddyBin := "/tmp/caddy-gui-gopath/bin/xcaddy"
	if _, err := os.Stat(xcaddyBin); err != nil {
		log("Installing xcaddy...")
		script := goBuildEnvPrefix + fmt.Sprintf("%q install github.com/caddyserver/xcaddy/cmd/xcaddy@latest", goBin)
		if err := s.bash(ctx, log, script); err != nil {
			return fmt.Errorf("install xcaddy: %w", err)
		}
	}

	outBin := "/tmp/caddy-waf-build"
	log(fmt.Sprintf("Building Caddy v%s with Coraza (this can take a few minutes)...", ver))
	buildCmd := goBuildEnvPrefix + fmt.Sprintf("%q build %q --output %q --with %q",
		xcaddyBin, "v"+ver, outBin, "github.com/corazawaf/coraza-caddy/v2")
	if err := s.bash(ctx, log, buildCmd); err != nil {
		return fmt.Errorf("xcaddy build: %w", err)
	}
	if !s.HasCorazaModule(ctx, outBin) {
		return fmt.Errorf("built binary does not contain the coraza module")
	}
	if _, err := os.Stat(s.Cfg.CaddyfilePath); err == nil {
		if err := s.runLogged(ctx, log, outBin, "validate", "--config", s.Cfg.CaddyfilePath, "--adapter", "caddyfile"); err != nil {
			return fmt.Errorf("new binary rejects current config: %w", err)
		}
	}

	target := det.BinaryPath
	if target == "" {
		target = "/usr/local/bin/caddy"
	}
	if err := s.installCaddyBinary(ctx, log, outBin, target); err != nil {
		return err
	}
	log("Custom Caddy binary with Coraza WAF is active at " + target)
	return nil
}

// installCaddyBinary backs up target, installs candidate (0755), restarts
// Caddy via systemd and waits for the admin API, rolling back to the backup
// if the restart or health check fails.
func (s *Sys) installCaddyBinary(ctx context.Context, log jobs.Logger, candidate, target string) error {
	bak := backupName(target)
	backedUp := false
	if _, err := os.Stat(target); err == nil {
		if err := copyFile(target, bak); err != nil {
			return fmt.Errorf("backup binary: %w", err)
		}
		backedUp = true
		log("Backed up old binary to " + bak)
	}
	if err := s.bash(ctx, log, fmt.Sprintf("install -m 0755 %q %q", candidate, target)); err != nil {
		return fmt.Errorf("install new binary: %w", err)
	}
	rollback := func() {
		if backedUp {
			_ = copyFile(bak, target)
			_ = s.Restart(ctx)
		}
	}
	if _, ok := LookPath("systemctl"); ok {
		if err := s.Restart(ctx); err != nil {
			rollback()
			return fmt.Errorf("restart with new binary failed (rolled back): %w", err)
		}
		if !s.WaitAdminAPI(10 * time.Second) {
			rollback()
			return fmt.Errorf("admin API did not come back with new binary (rolled back)")
		}
	}
	return nil
}
