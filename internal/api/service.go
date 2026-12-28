package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"caddy-gui/internal/jobs"
)

const (
	settingWAFReleaseVersion       = "waf_release_version"
	settingWAFReleaseCaddyVersion  = "waf_release_caddy_version"
	settingWAFReleaseCorazaVersion = "waf_release_coraza_version"
)

func (s *Server) serviceStatus(w http.ResponseWriter, r *http.Request) {
	det := s.Sys.Detect(r.Context())
	resp := map[string]any{"caddy": det}
	if det.HasCoraza {
		settings, _ := s.Store.GetAllSettings()
		if v := settings[settingWAFReleaseVersion]; v != "" {
			resp["waf_release"] = map[string]string{
				"version":        v,
				"caddy_version":  settings[settingWAFReleaseCaddyVersion],
				"coraza_version": settings[settingWAFReleaseCorazaVersion],
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) checkWAFUpdate(w http.ResponseWriter, r *http.Request) {
	det := s.Sys.Detect(r.Context())
	settings, _ := s.Store.GetAllSettings()
	current := ""
	if det.HasCoraza {
		current = settings[settingWAFReleaseVersion]
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	latest, err := s.Sys.LatestWAFRelease(ctx)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "CHECK_WAF_UPDATE", err)
		return
	}
	source := "none"
	if det.HasCoraza {
		if current != "" {
			source = "release"
		} else {
			source = "custom"
		}
	}
	repo, _ := s.Sys.ReleaseRepo()
	writeJSON(w, http.StatusOK, map[string]any{
		"current":               current,
		"latest":                latest.Tag,
		"update_available":      current != "" && current != latest.Tag,
		"installed":             det.Installed,
		"has_coraza":            det.HasCoraza,
		"source":                source,
		"repo":                  repo,
		"latest_caddy_version":  latest.CaddyVersion,
		"latest_coraza_version": latest.CorazaVersion,
	})
}

func (s *Server) checkUpdate(w http.ResponseWriter, r *http.Request) {
	det := s.Sys.Detect(r.Context())
	latest, err := s.Sys.CheckUpdate(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "CHECK_UPDATE", err)
		return
	}
	current := strings.TrimPrefix(det.Version, "v")
	writeJSON(w, http.StatusOK, map[string]any{
		"current":          current,
		"latest":           latest,
		"update_available": current != "" && latest != "" && current != latest,
		"installed":        det.Installed,
	})
}

func (s *Server) startJob(w http.ResponseWriter, typ string, fn func(ctx context.Context, log jobs.Logger) error) {
	id, err := s.Jobs.Start(typ, fn)
	if err != nil {
		if errors.Is(err, jobs.ErrAlreadyRunning) {
			writeError(w, http.StatusConflict, "JOB_RUNNING", err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, "JOB", err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": id, "type": typ})
}

func (s *Server) installCaddy(w http.ResponseWriter, r *http.Request) {
	if runtime.GOOS != "linux" {
		writeError(w, http.StatusBadRequest, "UNSUPPORTED", "install is only supported on Linux")
		return
	}
	if det := s.Sys.Detect(r.Context()); det.Installed {
		writeError(w, http.StatusConflict, "ALREADY_INSTALLED", "caddy binary already exists at "+det.BinaryPath)
		return
	}
	s.startJob(w, "install", s.Sys.Install)
}

type upgradeReq struct {
	Version string `json:"version"`
}

func (s *Server) clearWAFReleaseSettings() {
	_ = s.Store.SetSetting(settingWAFReleaseVersion, "")
	_ = s.Store.SetSetting(settingWAFReleaseCaddyVersion, "")
	_ = s.Store.SetSetting(settingWAFReleaseCorazaVersion, "")
}

func (s *Server) upgradeCaddy(w http.ResponseWriter, r *http.Request) {
	var req upgradeReq
	_ = decodeJSON(r, &req)
	ver := req.Version
	s.startJob(w, "upgrade", func(ctx context.Context, log jobs.Logger) error {
		if err := s.Sys.Upgrade(ctx, log, ver); err != nil {
			return err
		}
		s.clearWAFReleaseSettings()
		return nil
	})
}

func (s *Server) buildWAF(w http.ResponseWriter, r *http.Request) {
	if runtime.GOOS != "linux" {
		writeError(w, http.StatusBadRequest, "UNSUPPORTED", "WAF build is only supported on Linux")
		return
	}
	s.startJob(w, "build-waf", func(ctx context.Context, log jobs.Logger) error {
		if err := s.Sys.BuildWAF(ctx, log); err != nil {
			return err
		}
		s.clearWAFReleaseSettings()
		return nil
	})
}

type wafUpdateReq struct {
	Version string `json:"version"`
}

func (s *Server) updateWAF(w http.ResponseWriter, r *http.Request) {
	if runtime.GOOS != "linux" {
		writeError(w, http.StatusBadRequest, "UNSUPPORTED", "WAF update is only supported on Linux")
		return
	}
	var req wafUpdateReq
	_ = decodeJSON(r, &req)
	ver := strings.TrimSpace(req.Version)
	s.startJob(w, "update-waf", func(ctx context.Context, log jobs.Logger) error {
		rel, err := s.Sys.UpdateWAF(ctx, log, ver)
		if err != nil {
			return err
		}
		_ = s.Store.SetSetting(settingWAFReleaseVersion, rel.Tag)
		_ = s.Store.SetSetting(settingWAFReleaseCaddyVersion, rel.CaddyVersion)
		_ = s.Store.SetSetting(settingWAFReleaseCorazaVersion, rel.CorazaVersion)
		return nil
	})
}

func (s *Server) reloadCaddy(w http.ResponseWriter, r *http.Request) {
	if err := s.Sys.Reload(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "RELOAD_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) restartCaddy(w http.ResponseWriter, r *http.Request) {
	if err := s.Sys.Restart(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "RESTART_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- jobs ----

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) {
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}
	list, err := s.Store.ListJobs(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": list})
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
		return
	}
	job, err := s.Store.GetJob(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "job not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func sseWrite(w http.ResponseWriter, line string) {
	line = strings.TrimRight(line, "\r\n")
	fmt.Fprintf(w, "data: %s\n\n", strings.ReplaceAll(line, "\n", "\n"))
}

func (s *Server) streamJob(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "SSE", "streaming not supported")
		return
	}
	logText, ch, cancel, err := s.Jobs.Subscribe(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "job not found")
		return
	}
	defer cancel()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	// Replay what we have.
	if logText != "" {
		for _, line := range strings.Split(strings.TrimSuffix(logText, "\n"), "\n") {
			if line != "" {
				sseWrite(w, line)
			}
		}
	}
	flusher.Flush()

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case line, open := <-ch:
			if !open {
				flusher.Flush()
				return
			}
			sseWrite(w, line)
			flusher.Flush()
		case <-ticker.C:
			fmt.Fprint(w, ": heartbeat\n\n")
			flusher.Flush()
		}
	}
}
