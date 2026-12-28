package api

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"caddy-gui/internal/store"
)

type certificateReq struct {
	Name     string `json:"name"`
	Source   string `json:"source"` // upload | path
	CertPEM  string `json:"cert_pem"`
	KeyPEM   string `json:"key_pem"`
	CertPath string `json:"cert_path"`
	KeyPath  string `json:"key_path"`
}

type certInfo struct {
	Domains   []string
	Issuer    string
	NotBefore string
	NotAfter  string
}

// parseCertInfo validates a cert/key pair and extracts display metadata.
func parseCertInfo(certPEM, keyPEM []byte) (*certInfo, error) {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, fmt.Errorf("certificate and key do not match or are invalid: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no CERTIFICATE PEM block found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	domains := append([]string{}, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		domains = append(domains, ip.String())
	}
	issuer := cert.Issuer.CommonName
	if issuer == "" {
		issuer = strings.Join(cert.Issuer.Organization, ", ")
	}
	if issuer == "" {
		issuer = "unknown"
	}
	return &certInfo{
		Domains:   domains,
		Issuer:    issuer,
		NotBefore: cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:  cert.NotAfter.UTC().Format(time.RFC3339),
	}, nil
}

// ensureCertDirAccess makes CertDir and its ancestors traversable by the
// "caddy" group while keeping them closed to everyone else. Without this the
// caddy service (running as user caddy) fails to load custom certificates
// when /var/lib/caddy-gui is created root-only (0700).
func ensureCertDirAccess(dir string, gid int) {
	_ = os.Chown(dir, -1, gid)
	_ = os.Chmod(dir, 0o750)
	for parent := filepath.Dir(filepath.Clean(dir)); parent != "/" && parent != "." && parent != ""; parent = filepath.Dir(parent) {
		info, err := os.Stat(parent)
		if err != nil {
			return
		}
		perm := info.Mode().Perm()
		if perm&0o001 != 0 {
			// Already searchable by other users (e.g. /var/lib); nothing to do.
			return
		}
		_ = os.Chown(parent, -1, gid)
		_ = os.Chmod(parent, perm|0o010)
	}
}

// writeUploadedFiles materializes cert/key files under CertDir with
// permissions the caddy service user can read (key: group-readable by "caddy"
// if present).
func (s *Server) writeUploadedFiles(id int64, certPEM, keyPEM []byte) (certPath, keyPath string, err error) {
	if err := os.MkdirAll(s.Cfg.CertDir, 0o750); err != nil {
		return "", "", err
	}
	caddyGID := -1
	if u, uerr := osuser.Lookup("caddy"); uerr == nil {
		if gid, gerr := strconv.Atoi(u.Gid); gerr == nil {
			caddyGID = gid
			ensureCertDirAccess(s.Cfg.CertDir, gid)
		}
	}
	certPath = filepath.Join(s.Cfg.CertDir, fmt.Sprintf("%d.crt", id))
	keyPath = filepath.Join(s.Cfg.CertDir, fmt.Sprintf("%d.key", id))
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", err
	}
	// chown AFTER writing the files: chowning a not-yet-created key file is
	// a no-op and leaves it root:root 0640, unreadable by the caddy user.
	if caddyGID >= 0 {
		_ = os.Chown(certPath, -1, caddyGID)
		_ = os.Chown(keyPath, -1, caddyGID)
		_ = os.Chmod(certPath, 0o644)
		_ = os.Chmod(keyPath, 0o640)
	}
	return certPath, keyPath, nil
}

func (s *Server) removeUploadedFiles(c *store.Certificate) {
	if c.Source != "upload" {
		return
	}
	_ = os.Remove(c.CertPath)
	_ = os.Remove(c.KeyPath)
}

// buildCertificate validates a request and returns the record to persist.
// For uploads the returned record has empty paths until files are written.
func (s *Server) buildCertificate(req certificateReq) (*store.Certificate, []byte, []byte, error) {
	cert := &store.Certificate{Name: strings.TrimSpace(req.Name), Source: req.Source}
	if cert.Source == "" {
		cert.Source = "upload"
	}
	switch cert.Source {
	case "upload":
		if strings.TrimSpace(req.CertPEM) == "" || strings.TrimSpace(req.KeyPEM) == "" {
			return nil, nil, nil, fmt.Errorf("cert_pem and key_pem are required for upload source")
		}
		info, err := parseCertInfo([]byte(req.CertPEM), []byte(req.KeyPEM))
		if err != nil {
			return nil, nil, nil, err
		}
		applyInfo(cert, info)
		return cert, []byte(req.CertPEM), []byte(req.KeyPEM), nil
	case "path":
		if !filepath.IsAbs(req.CertPath) || !filepath.IsAbs(req.KeyPath) {
			return nil, nil, nil, fmt.Errorf("cert_path and key_path must be absolute paths on the server")
		}
		certPEM, err := os.ReadFile(req.CertPath)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("read cert_path: %w", err)
		}
		keyPEM, err := os.ReadFile(req.KeyPath)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("read key_path: %w", err)
		}
		info, err := parseCertInfo(certPEM, keyPEM)
		if err != nil {
			return nil, nil, nil, err
		}
		applyInfo(cert, info)
		cert.CertPath = req.CertPath
		cert.KeyPath = req.KeyPath
		return cert, nil, nil, nil
	default:
		return nil, nil, nil, fmt.Errorf("source must be upload or path")
	}
}

func applyInfo(c *store.Certificate, info *certInfo) {
	c.Domains = info.Domains
	c.Issuer = info.Issuer
	c.NotBefore = info.NotBefore
	c.NotAfter = info.NotAfter
}

func (s *Server) listCertificates(w http.ResponseWriter, r *http.Request) {
	certs, err := s.Store.ListCertificates()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificates": certs})
}

func (s *Server) getCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
		return
	}
	cert, err := s.Store.GetCertificate(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "certificate not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificate": cert})
}

func (s *Server) createCertificate(w http.ResponseWriter, r *http.Request) {
	var req certificateReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON")
		return
	}
	cert, certPEM, keyPEM, err := s.buildCertificate(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "VALIDATION", err.Error())
		return
	}
	created, err := s.Store.CreateCertificate(cert)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	if cert.Source == "upload" {
		certPath, keyPath, err := s.writeUploadedFiles(created.ID, certPEM, keyPEM)
		if err != nil {
			_ = s.Store.DeleteCertificate(created.ID)
			writeErr(w, http.StatusInternalServerError, "WRITE", err)
			return
		}
		created.CertPath, created.KeyPath = certPath, keyPath
		if _, err := s.Store.UpdateCertificate(created); err != nil {
			writeErr(w, http.StatusInternalServerError, "DB", err)
			return
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"certificate": created})
}

func (s *Server) updateCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
		return
	}
	existing, err := s.Store.GetCertificate(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "certificate not found")
		return
	}
	var req certificateReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON")
		return
	}
	cert, certPEM, keyPEM, err := s.buildCertificate(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "VALIDATION", err.Error())
		return
	}
	cert.ID = id
	if cert.Source == "upload" {
		certPath, keyPath, err := s.writeUploadedFiles(id, certPEM, keyPEM)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "WRITE", err)
			return
		}
		cert.CertPath, cert.KeyPath = certPath, keyPath
	}
	updated, err := s.Store.UpdateCertificate(cert)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	// If previously uploaded files are no longer referenced, clean them up.
	if existing.Source == "upload" && (cert.Source != "upload" || existing.KeyPath != cert.KeyPath) {
		s.removeUploadedFiles(existing)
	}
	// Re-render: vhosts using this cert (path-based certs may have changed
	// content at the same paths; uploaded certs keep the same paths).
	resp := map[string]any{"certificate": updated, "applied": true}
	if err := s.renderAndApply(r.Context()); err != nil {
		resp["applied"] = false
		resp["apply_error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) deleteCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
		return
	}
	cert, err := s.Store.GetCertificate(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "certificate not found")
		return
	}
	if n, _ := s.Store.CountVHostsUsingCert(id); n > 0 {
		writeError(w, http.StatusConflict, "IN_USE", "certificate is used by "+strconv.Itoa(n)+" vhost(s); unassign it first")
		return
	}
	if err := s.Store.DeleteCertificate(id); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB", err)
		return
	}
	s.removeUploadedFiles(cert)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
