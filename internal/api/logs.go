package api

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func tailLines(content string, n int) []string {
	content = strings.TrimSuffix(content, "\n")
	if content == "" {
		return []string{}
	}
	lines := strings.Split(content, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

func (s *Server) accessLogPath(domain string) string {
	name := strings.ReplaceAll(domain, "*", "wildcard")
	return filepath.Join(s.Cfg.LogDir, name+".log")
}

// logs returns recent journal lines, or a vhost access log when vhost_id is set.
func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	lines := 200
	if v := r.URL.Query().Get("lines"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 2000 {
			lines = n
		}
	}

	if vid := r.URL.Query().Get("vhost_id"); vid != "" {
		id, err := strconv.ParseInt(vid, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid vhost_id")
			return
		}
		v, err := s.Store.GetVHost(id)
		if err != nil {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "vhost not found")
			return
		}
		if len(v.Domains) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"lines": []string{}, "source": "access"})
			return
		}
		path := s.accessLogPath(v.Domains[0])
		b, err := os.ReadFile(path)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"lines": []string{}, "source": "access", "warning": "log file not found: " + path})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"lines": tailLines(string(b), lines), "source": "access"})
		return
	}

	out, err := s.Sys.Runner.Run(r.Context(), "journalctl", "-u", "caddy", "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso")
	resp := map[string]any{"lines": tailLines(out, lines), "source": "journal"}
	if err != nil {
		resp["warning"] = "journalctl unavailable: " + err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

// streamWriter converts command output into SSE data events line by line.
type streamWriter struct {
	w   http.ResponseWriter
	buf []byte
}

func (sw *streamWriter) Write(p []byte) (int, error) {
	sw.buf = append(sw.buf, p...)
	for {
		i := strings.IndexByte(string(sw.buf), '\n')
		if i < 0 {
			break
		}
		line := string(sw.buf[:i])
		sw.buf = sw.buf[i+1:]
		fmt.Fprintf(sw.w, "data: %s\n\n", line)
		if f, ok := sw.w.(http.Flusher); ok {
			f.Flush()
		}
	}
	return len(p), nil
}

// streamLogs tails the Caddy journal via SSE (Linux only).
func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "SSE", "streaming not supported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher.Flush()

	sw := &streamWriter{w: w}
	err := s.Sys.Runner.Stream(r.Context(), sw, "journalctl", "-u", "caddy", "-f", "-n", "50", "--no-pager", "-o", "short-iso")
	if err != nil && r.Context().Err() == nil {
		fmt.Fprintf(w, "event: error\ndata: %s\n\n", err.Error())
		flusher.Flush()
	}
}
