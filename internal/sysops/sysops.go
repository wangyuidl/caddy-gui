package sysops

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	osuser "os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"caddy-gui/internal/config"
)

// Sys performs OS-level Caddy operations.
type Sys struct {
	Cfg    config.Config
	Runner Runner

	applyMu sync.Mutex
}

// New creates a Sys with the real exec runner.
func New(cfg config.Config) *Sys {
	return &Sys{Cfg: cfg, Runner: ExecRunner{}}
}

// DetectResult is the discovered state of the local Caddy installation.
type DetectResult struct {
	Installed       bool   `json:"installed"`
	BinaryPath      string `json:"binary_path,omitempty"`
	Version         string `json:"version,omitempty"`
	HasCoraza       bool   `json:"has_coraza"`
	HasSystemd      bool   `json:"has_systemd"`
	ServiceActive   string `json:"service_active"` // active|inactive|failed|unknown
	OSID            string `json:"os_id,omitempty"`
	AdminAPIUp      bool   `json:"admin_api_up"`
	AdminAPIExposed bool   `json:"admin_api_exposed"`
	CaddyfileExists bool   `json:"caddyfile_exists"`
	RunningAsRoot   bool   `json:"running_as_root"`
}

func readKeyVals(path string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return out
}

// HasCorazaModule reports whether a Caddy binary includes the Coraza WAF
// plugin. The module registers as "http.handlers.waf" in `list-modules`
// (verified against coraza-caddy v2.6.2), so also check build-info deps.
func (s *Sys) HasCorazaModule(ctx context.Context, bin string) bool {
	if out, err := s.Runner.Run(ctx, bin, "list-modules"); err == nil {
		low := strings.ToLower(out)
		if strings.Contains(low, "http.handlers.waf") || strings.Contains(low, "coraza") {
			return true
		}
	}
	if out, err := s.Runner.Run(ctx, bin, "build-info"); err == nil {
		if strings.Contains(strings.ToLower(out), "coraza-caddy") {
			return true
		}
	}
	return false
}

// Detect inspects the local Caddy installation. It never fails hard:
// missing pieces are reported in the result.
func (s *Sys) Detect(ctx context.Context) DetectResult {
	r := DetectResult{ServiceActive: "unknown", RunningAsRoot: isRoot()}

	if runtime.GOOS == "linux" {
		r.OSID = readKeyVals("/etc/os-release")["ID"]
	}
	_, r.HasSystemd = LookPath("systemctl")

	if binPath, ok := LookPath(s.Cfg.CaddyBin); ok {
		r.Installed = true
		r.BinaryPath = binPath
		if out, err := s.Runner.Run(ctx, binPath, "version"); err == nil {
			fields := strings.Fields(strings.TrimSpace(out))
			if len(fields) > 0 {
				r.Version = fields[0]
			}
		}
		r.HasCoraza = s.HasCorazaModule(ctx, binPath)
	}

	if r.HasSystemd {
		if out, err := s.Runner.Run(ctx, "systemctl", "is-active", "caddy"); err == nil {
			r.ServiceActive = strings.TrimSpace(out)
		}
	}

	r.AdminAPIUp = s.adminAPIUp(ctx)
	if b, err := os.ReadFile(s.Cfg.CaddyfilePath); err == nil {
		r.CaddyfileExists = true
		content := string(b)
		r.AdminAPIExposed = strings.Contains(content, "admin 0.0.0.0") || strings.Contains(content, "admin :2019")
	}
	return r
}

func (s *Sys) adminAPIUp(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Cfg.AdminAPI+"/config/", nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == http.StatusOK
}

// WaitAdminAPI polls the admin API until it answers or timeout elapses.
func (s *Sys) WaitAdminAPI(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if s.adminAPIUp(context.Background()) {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

// Reload asks systemd to reload Caddy in place.
func (s *Sys) Reload(ctx context.Context) error {
	if _, ok := LookPath("systemctl"); !ok {
		return fmt.Errorf("systemctl not available on this system")
	}
	out, err := s.Runner.Run(ctx, "systemctl", "reload", "caddy")
	if err != nil {
		return fmt.Errorf("systemctl reload caddy failed: %v\n%s", err, strings.TrimSpace(out))
	}
	return nil
}

// Restart restarts the Caddy service.
func (s *Sys) Restart(ctx context.Context) error {
	if _, ok := LookPath("systemctl"); !ok {
		return fmt.Errorf("systemctl not available on this system")
	}
	out, err := s.Runner.Run(ctx, "systemctl", "restart", "caddy")
	if err != nil {
		return fmt.Errorf("systemctl restart caddy failed: %v\n%s", err, strings.TrimSpace(out))
	}
	return nil
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o644)
}

func backupName(path string) string {
	return path + ".bak." + time.Now().Format("20060102-150405")
}

// ensureLogDir makes sure the per-vhost access-log directory exists and is
// writable by the caddy service user. Without this, `caddy validate` passes
// but the reload fails while provisioning the file log writer
// (permission denied) — seen in real testing on AlmaLinux. Note the GUI runs
// validate as root, which creates log files owned by root, so existing files
// must be chowned recursively too (and this must run again after validate).
func (s *Sys) ensureLogDir() error {
	if s.Cfg.LogDir == "" || runtime.GOOS != "linux" {
		return nil
	}
	if err := os.MkdirAll(s.Cfg.LogDir, 0o755); err != nil {
		return fmt.Errorf("create log dir: %w", err)
	}
	if u, err := osuser.Lookup("caddy"); err == nil {
		uid, err1 := strconv.Atoi(u.Uid)
		gid, err2 := strconv.Atoi(u.Gid)
		if err1 == nil && err2 == nil {
			_ = os.Chown(s.Cfg.LogDir, uid, gid)
			_ = filepath.WalkDir(s.Cfg.LogDir, func(path string, d os.DirEntry, err error) error {
				if err == nil {
					_ = os.Chown(path, uid, gid)
				}
				return nil
			})
		}
	}
	return nil
}

// ValidateConfig validates rendered Caddyfile content with the configured
// Caddy binary without touching the live Caddyfile.
func (s *Sys) ValidateConfig(ctx context.Context, rendered string) error {
	if s.Cfg.SkipValidate {
		return nil
	}
	tmp, err := os.CreateTemp("", "caddy-gui-validate-*.caddyfile")
	if err != nil {
		return fmt.Errorf("create temp caddyfile: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.WriteString(rendered); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp caddyfile: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	bin, ok := LookPath(s.Cfg.CaddyBin)
	if !ok {
		return fmt.Errorf("caddy binary %q not found in PATH; cannot validate config", s.Cfg.CaddyBin)
	}
	out, err := s.Runner.Run(ctx, bin, "validate", "--config", tmpPath, "--adapter", "caddyfile")
	if err != nil {
		return fmt.Errorf("caddy validate failed:\n%s", strings.TrimSpace(out))
	}
	return nil
}

// Apply writes rendered Caddyfile content through the safe pipeline:
// validate on a temp file → backup current → atomic rename → reload →
// rollback to backup if reload fails.
func (s *Sys) Apply(ctx context.Context, rendered string) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	dir := filepath.Dir(s.Cfg.CaddyfilePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create caddyfile dir: %w", err)
	}
	if err := s.ensureLogDir(); err != nil {
		return err
	}
	tmp := s.Cfg.CaddyfilePath + ".tmp"
	if err := os.WriteFile(tmp, []byte(rendered), 0o644); err != nil {
		return fmt.Errorf("write temp caddyfile: %w", err)
	}

	if !s.Cfg.SkipValidate {
		bin, ok := LookPath(s.Cfg.CaddyBin)
		if !ok {
			_ = os.Remove(tmp)
			return fmt.Errorf("caddy binary %q not found in PATH; cannot validate config", s.Cfg.CaddyBin)
		}
		out, err := s.Runner.Run(ctx, bin, "validate", "--config", tmp, "--adapter", "caddyfile")
		if err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("caddy validate failed:\n%s", strings.TrimSpace(out))
		}
	}

	// `caddy validate` above runs as root and may have created log files
	// owned by root; hand them back to the caddy user before reloading.
	if err := s.ensureLogDir(); err != nil {
		return err
	}

	var backup string
	if _, err := os.Stat(s.Cfg.CaddyfilePath); err == nil {
		backup = backupName(s.Cfg.CaddyfilePath)
		if err := copyFile(s.Cfg.CaddyfilePath, backup); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("backup current caddyfile: %w", err)
		}
	}

	if err := os.Rename(tmp, s.Cfg.CaddyfilePath); err != nil {
		// Windows fallback: Rename does not overwrite existing files there.
		_ = os.Remove(s.Cfg.CaddyfilePath)
		if err2 := os.Rename(tmp, s.Cfg.CaddyfilePath); err2 != nil {
			return fmt.Errorf("install new caddyfile: %w", err2)
		}
	}

	// Reload only where systemd exists; on dev machines this is a no-op.
	if _, ok := LookPath("systemctl"); ok {
		if err := s.Reload(ctx); err != nil {
			if backup != "" {
				_ = copyFile(backup, s.Cfg.CaddyfilePath)
				_ = s.Reload(ctx)
			}
			return fmt.Errorf("reload after apply failed (previous config restored): %w", err)
		}
	}
	return nil
}
