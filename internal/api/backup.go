package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	osuser "os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"caddy-gui/internal/auth"
	"caddy-gui/internal/backup"
	"caddy-gui/internal/jobs"
	"caddy-gui/internal/store"
)

const (
	maxBackupUploadBytes = backup.MaxArchiveBytes
	maxBackupPasswordLen = 4 << 10
	safetyBackupKeep     = 5
)

// buildBackupArchive creates a backup archive at dest containing a sanitized
// SQLite snapshot, uploaded cert files and the current Caddyfile.
func (s *Server) buildBackupArchive(dest string) error {
	workDir, err := os.MkdirTemp("", "caddy-gui-snapshot-*")
	if err != nil {
		return fmt.Errorf("create snapshot dir: %w", err)
	}
	defer os.RemoveAll(workDir)
	snapPath := filepath.Join(workDir, "snapshot.db")
	if err := s.Store.SnapshotTo(snapPath); err != nil {
		return fmt.Errorf("snapshot database: %w", err)
	}

	type snapshotMeta struct {
		vhosts   []*store.VHost
		certs    []*store.Certificate
		settings map[string]string
	}
	meta, err := func() (snapshotMeta, error) {
		snap, err := store.Open(snapPath)
		if err != nil {
			return snapshotMeta{}, fmt.Errorf("open database snapshot: %w", err)
		}
		defer snap.Close()
		if err := snap.IntegrityCheck(); err != nil {
			return snapshotMeta{}, fmt.Errorf("database snapshot integrity: %w", err)
		}
		vhosts, err := snap.ListVHosts()
		if err != nil {
			return snapshotMeta{}, err
		}
		certs, err := snap.ListCertificates()
		if err != nil {
			return snapshotMeta{}, err
		}
		settings, err := snap.GetAllSettings()
		if err != nil {
			return snapshotMeta{}, err
		}
		if err := snap.SanitizeForBackup(); err != nil {
			return snapshotMeta{}, fmt.Errorf("sanitize snapshot: %w", err)
		}
		return snapshotMeta{vhosts: vhosts, certs: certs, settings: settings}, nil
	}()
	if err != nil {
		return err
	}

	files := make([]backup.InputFile, 0, len(meta.certs)*2+1)
	names := map[string]bool{}
	addFile := func(archiveName, src string) error {
		if names[archiveName] {
			return fmt.Errorf("duplicate certificate file %q", archiveName)
		}
		if _, err := os.Stat(src); err != nil {
			return fmt.Errorf("backup file %s: %w", archiveName, err)
		}
		names[archiveName] = true
		files = append(files, backup.InputFile{Name: archiveName, Path: src})
		return nil
	}
	for _, c := range meta.certs {
		if c.Source != "upload" {
			continue
		}
		for _, p := range []string{c.CertPath, c.KeyPath} {
			base := filepath.Base(p)
			if !backup.ValidCertFileName(base) {
				return fmt.Errorf("certificate %d: invalid file name %q", c.ID, base)
			}
			if err := addFile(backup.CertsDirName+"/"+base, p); err != nil {
				return err
			}
		}
	}
	if _, err := os.Stat(s.Cfg.CaddyfilePath); err == nil {
		if err := addFile(backup.CaddyfileName, s.Cfg.CaddyfilePath); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat caddyfile: %w", err)
	}

	_, err = backup.Build(dest, backup.BuildInput{
		DBPath:    snapPath,
		Files:     files,
		CreatedAt: time.Now().UTC(),
		Counts: backup.Counts{
			VHosts:       len(meta.vhosts),
			Certificates: len(meta.certs),
			Settings:     len(meta.settings),
		},
	})
	return err
}

func (s *Server) downloadBackup(w http.ResponseWriter, r *http.Request) {
	if s.restoring.Load() {
		writeError(w, http.StatusConflict, "MAINTENANCE", "a restore is in progress; try again when it finishes")
		return
	}
	workDir, err := os.MkdirTemp("", "caddy-gui-backup-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "BACKUP", err)
		return
	}
	defer os.RemoveAll(workDir)
	filename := "caddy-gui-backup-" + time.Now().UTC().Format("20060102-150405") + ".tar.gz"
	archivePath := filepath.Join(workDir, filename)
	if err := s.buildBackupArchive(archivePath); err != nil {
		writeErr(w, http.StatusInternalServerError, "BACKUP", err)
		return
	}
	f, err := os.Open(archivePath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "BACKUP", err)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "BACKUP", err)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	_, _ = io.Copy(w, f)
}

func uploadErrStatus(err error) int {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	if !s.restoring.CompareAndSwap(false, true) {
		writeError(w, http.StatusConflict, "MAINTENANCE", "a restore is already in progress")
		return
	}
	keep := false
	tempPath := ""
	defer func() {
		if !keep {
			s.restoring.Store(false)
			if tempPath != "" {
				_ = os.Remove(tempPath)
			}
		}
	}()

	r.Body = http.MaxBytesReader(w, r.Body, maxBackupUploadBytes+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "expected multipart/form-data with file and password fields")
		return
	}
	password := ""
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeError(w, uploadErrStatus(err), "UPLOAD", err.Error())
			return
		}
		switch part.FormName() {
		case "password":
			b, rerr := io.ReadAll(io.LimitReader(part, maxBackupPasswordLen+1))
			_ = part.Close()
			if rerr != nil {
				writeError(w, uploadErrStatus(rerr), "UPLOAD", rerr.Error())
				return
			}
			if len(b) > maxBackupPasswordLen {
				writeError(w, http.StatusBadRequest, "VALIDATION", "password field too long")
				return
			}
			password = string(b)
		case "file":
			if tempPath != "" {
				_ = part.Close()
				writeError(w, http.StatusBadRequest, "VALIDATION", "only one backup file is allowed")
				return
			}
			f, cerr := os.CreateTemp("", "caddy-gui-restore-*.tar.gz")
			if cerr != nil {
				_ = part.Close()
				writeErr(w, http.StatusInternalServerError, "UPLOAD", cerr)
				return
			}
			tempPath = f.Name()
			n, copyErr := io.Copy(f, io.LimitReader(part, maxBackupUploadBytes+1))
			closeErr := f.Close()
			_ = part.Close()
			if copyErr != nil {
				writeError(w, uploadErrStatus(copyErr), "UPLOAD", copyErr.Error())
				return
			}
			if closeErr != nil {
				writeErr(w, http.StatusInternalServerError, "UPLOAD", closeErr)
				return
			}
			if n > maxBackupUploadBytes {
				writeError(w, http.StatusRequestEntityTooLarge, "UPLOAD", "backup file is too large")
				return
			}
			if n == 0 {
				writeError(w, http.StatusBadRequest, "VALIDATION", "backup file is empty")
				return
			}
		default:
			_, _ = io.Copy(io.Discard, part)
			_ = part.Close()
		}
	}
	if tempPath == "" || password == "" {
		writeError(w, http.StatusBadRequest, "VALIDATION", "backup file and current admin password are required")
		return
	}
	user := userFrom(r.Context())
	if user == nil || !auth.CheckPassword(user.PasswordHash, password) {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "current password is wrong")
		return
	}

	id, err := s.Jobs.Start("restore", func(ctx context.Context, log jobs.Logger) error {
		defer s.restoring.Store(false)
		defer os.Remove(tempPath)
		return s.runRestore(ctx, log, tempPath)
	})
	if err != nil {
		if errors.Is(err, jobs.ErrAlreadyRunning) {
			writeError(w, http.StatusConflict, "JOB_RUNNING", err.Error())
		} else {
			writeErr(w, http.StatusInternalServerError, "JOB", err)
		}
		return
	}
	keep = true
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": id, "type": "restore"})
}

func (s *Server) installRestoredCerts(stagedCertsDir string) error {
	if err := os.MkdirAll(s.Cfg.CertDir, 0o750); err != nil {
		return err
	}
	caddyGID := -1
	if u, err := osuser.Lookup("caddy"); err == nil {
		if gid, gerr := strconv.Atoi(u.Gid); gerr == nil {
			caddyGID = gid
			ensureCertDirAccess(s.Cfg.CertDir, gid)
		}
	}
	entries, err := os.ReadDir(stagedCertsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !backup.ValidCertFileName(name) {
			return fmt.Errorf("unexpected certificate file %q", name)
		}
		data, err := os.ReadFile(filepath.Join(stagedCertsDir, name))
		if err != nil {
			return err
		}
		dst := filepath.Join(s.Cfg.CertDir, name)
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, ".key") {
			mode = 0o600
		}
		if err := os.WriteFile(dst, data, mode); err != nil {
			return err
		}
		if caddyGID >= 0 {
			_ = os.Chown(dst, -1, caddyGID)
			if strings.HasSuffix(name, ".key") {
				_ = os.Chmod(dst, 0o640)
			} else {
				_ = os.Chmod(dst, 0o644)
			}
		}
	}
	return nil
}

func pruneSafetyBackups(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "pre-restore-") && strings.HasSuffix(name, ".tar.gz") {
			names = append(names, name)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for i := keep; i < len(names); i++ {
		_ = os.Remove(filepath.Join(dir, names[i]))
	}
}

func (s *Server) runRestore(ctx context.Context, log jobs.Logger, uploadPath string) error {
	log("Preparing restore...")
	workDir, err := os.MkdirTemp("", "caddy-gui-restore-*")
	if err != nil {
		return fmt.Errorf("create restore work dir: %w", err)
	}
	defer os.RemoveAll(workDir)
	stagingDir := filepath.Join(workDir, "staging")
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return err
	}

	manifest, err := backup.Extract(uploadPath, stagingDir)
	if err != nil {
		return fmt.Errorf("invalid backup archive: %w", err)
	}
	log(fmt.Sprintf("Archive OK: %d vhost(s), %d certificate(s), %d setting(s)",
		manifest.Counts.VHosts, manifest.Counts.Certificates, manifest.Counts.Settings))

	dbPath := filepath.Join(stagingDir, backup.DBName)
	stagedCertsDir := filepath.Join(stagingDir, backup.CertsDirName)
	rendered := ""
	vhostCount := 0
	err = func() error {
		st, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("open backup database: %w", err)
		}
		defer st.Close()
		if err := st.IntegrityCheck(); err != nil {
			return fmt.Errorf("backup database integrity: %w", err)
		}
		log("Backup database integrity OK")

		certs, err := st.ListCertificates()
		if err != nil {
			return err
		}
		referencedCertFiles := map[string]bool{}
		for _, c := range certs {
			switch c.Source {
			case "upload":
				certBase := filepath.Base(c.CertPath)
				keyBase := filepath.Base(c.KeyPath)
				if !backup.ValidCertFileName(certBase) || !backup.ValidCertFileName(keyBase) {
					return fmt.Errorf("certificate %d has invalid file names", c.ID)
				}
				referencedCertFiles[certBase] = true
				referencedCertFiles[keyBase] = true
				certPEM, err := os.ReadFile(filepath.Join(stagedCertsDir, certBase))
				if err != nil {
					return fmt.Errorf("certificate %d: missing %s in backup: %w", c.ID, certBase, err)
				}
				keyPEM, err := os.ReadFile(filepath.Join(stagedCertsDir, keyBase))
				if err != nil {
					return fmt.Errorf("certificate %d: missing %s in backup: %w", c.ID, keyBase, err)
				}
				info, err := parseCertInfo(certPEM, keyPEM)
				if err != nil {
					return fmt.Errorf("certificate %d (%s): %w", c.ID, c.Name, err)
				}
				c.CertPath = filepath.Join(s.Cfg.CertDir, certBase)
				c.KeyPath = filepath.Join(s.Cfg.CertDir, keyBase)
				applyInfo(c, info)
				if _, err := st.UpdateCertificate(c); err != nil {
					return fmt.Errorf("certificate %d: %w", c.ID, err)
				}
			case "path":
				certPEM, err := os.ReadFile(c.CertPath)
				if err != nil {
					return fmt.Errorf("certificate %d (%s): read %s: %w", c.ID, c.Name, c.CertPath, err)
				}
				keyPEM, err := os.ReadFile(c.KeyPath)
				if err != nil {
					return fmt.Errorf("certificate %d (%s): read %s: %w", c.ID, c.Name, c.KeyPath, err)
				}
				if _, err := parseCertInfo(certPEM, keyPEM); err != nil {
					return fmt.Errorf("certificate %d (%s): %w", c.ID, c.Name, err)
				}
			default:
				return fmt.Errorf("certificate %d: unsupported source %q", c.ID, c.Source)
			}
		}
		if entries, err := os.ReadDir(stagedCertsDir); err == nil {
			for _, e := range entries {
				if e.IsDir() || !referencedCertFiles[e.Name()] {
					return fmt.Errorf("unexpected file in backup certificates: %q", e.Name())
				}
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		log(fmt.Sprintf("Validated %d certificate(s)", len(certs)))

		vhosts, err := st.ListVHosts()
		if err != nil {
			return err
		}
		for _, v := range vhosts {
			if err := store.ValidateVHost(v); err != nil {
				return fmt.Errorf("vhost %d (%s): %w", v.ID, strings.Join(v.Domains, ", "), err)
			}
		}
		vhostCount = len(vhosts)
		log(fmt.Sprintf("Validated %d vhost(s)", vhostCount))

		adminUser, err := s.Store.FirstUser()
		if err != nil {
			return fmt.Errorf("current admin account: %w", err)
		}
		rendered, err = s.renderCaddyfile(ctx, st, adminUser)
		if err != nil {
			return fmt.Errorf("render restored config: %w", err)
		}
		if err := s.Sys.ValidateConfig(ctx, rendered); err != nil {
			return fmt.Errorf("validate restored Caddyfile: %w", err)
		}
		log("Restored Caddyfile validated")
		return nil
	}()
	if err != nil {
		return err
	}

	// Save an automatic safety backup before touching live state.
	backupDir := filepath.Join(filepath.Dir(s.Cfg.DBPath), "backups")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return fmt.Errorf("create backup dir: %w", err)
	}
	safetyPath := filepath.Join(backupDir, "pre-restore-"+time.Now().UTC().Format("20060102-150405")+".tar.gz")
	if err := s.buildBackupArchive(safetyPath); err != nil {
		return fmt.Errorf("create pre-restore backup: %w", err)
	}
	pruneSafetyBackups(backupDir, safetyBackupKeep)
	log("Pre-restore backup saved to " + safetyPath)

	beforeDB := filepath.Join(workDir, "before.db")
	if err := s.Store.SnapshotTo(beforeDB); err != nil {
		return fmt.Errorf("snapshot current database: %w", err)
	}
	beforeCaddyfile, beforeCaddyErr := os.ReadFile(s.Cfg.CaddyfilePath)
	hadCaddyfile := beforeCaddyErr == nil
	if beforeCaddyErr != nil && !os.IsNotExist(beforeCaddyErr) {
		return fmt.Errorf("read current Caddyfile: %w", beforeCaddyErr)
	}

	certParent := filepath.Dir(s.Cfg.CertDir)
	if err := os.MkdirAll(certParent, 0o755); err != nil {
		return fmt.Errorf("create certificate parent dir: %w", err)
	}
	certBakDir := s.Cfg.CertDir + ".restore-bak-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	hadCertDir := false
	if _, err := os.Lstat(s.Cfg.CertDir); err == nil {
		hadCertDir = true
		if err := os.Rename(s.Cfg.CertDir, certBakDir); err != nil {
			return fmt.Errorf("backup certificate directory: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat certificate directory: %w", err)
	}
	if err := s.installRestoredCerts(stagedCertsDir); err != nil {
		if hadCertDir {
			_ = os.Rename(certBakDir, s.Cfg.CertDir)
		}
		return fmt.Errorf("install restored certificates: %w", err)
	}

	rollback := func(cause error) error {
		log("Restore failed, rolling back...")
		if err := os.RemoveAll(s.Cfg.CertDir); err != nil {
			log("WARNING: remove restored certificate dir: " + err.Error())
		}
		if hadCertDir {
			if err := os.Rename(certBakDir, s.Cfg.CertDir); err != nil {
				log("WARNING: restore certificate directory: " + err.Error())
			}
		}
		if err := s.Store.RestoreStateFrom(beforeDB); err != nil {
			log("WARNING: rollback database: " + err.Error())
		}
		if hadCaddyfile {
			if err := s.Sys.Apply(ctx, string(beforeCaddyfile)); err != nil {
				log("WARNING: rollback Caddyfile: " + err.Error())
			}
		}
		return fmt.Errorf("%v (restored previous state)", cause)
	}

	if err := s.Store.RestoreStateFrom(dbPath); err != nil {
		return rollback(fmt.Errorf("restore database: %w", err))
	}
	log("Database restored (current admin account, sessions and job history preserved)")
	if err := s.Sys.Apply(ctx, rendered); err != nil {
		return rollback(fmt.Errorf("apply restored Caddyfile: %w", err))
	}
	if hadCertDir {
		if err := os.RemoveAll(certBakDir); err != nil {
			log("WARNING: could not remove old certificate backup dir: " + err.Error())
		}
	}
	log(fmt.Sprintf("Restore complete (%d vhost(s))", vhostCount))
	return nil
}
