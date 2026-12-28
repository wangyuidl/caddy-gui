package store

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// SnapshotTo writes a consistent copy of the database to path using SQLite's
// VACUUM INTO, which is safe while the connection is live.
func (s *Store) SnapshotTo(path string) error {
	if path == "" {
		return fmt.Errorf("snapshot path is required")
	}
	_ = os.Remove(path)
	escaped := strings.ReplaceAll(path, "'", "''")
	if _, err := s.db.Exec(`VACUUM INTO '` + escaped + `'`); err != nil {
		return fmt.Errorf("vacuum into: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	return nil
}

// IntegrityCheck runs SQLite's PRAGMA integrity_check.
func (s *Store) IntegrityCheck() error {
	var result string
	if err := s.db.QueryRow(`PRAGMA integrity_check`).Scan(&result); err != nil {
		return err
	}
	if strings.ToLower(strings.TrimSpace(result)) != "ok" {
		return fmt.Errorf("sqlite integrity_check: %s", result)
	}
	return nil
}

// SanitizeForBackup removes ephemeral data (login sessions and job history)
// from a database copy prepared for export.
func (s *Store) SanitizeForBackup() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM sessions`); err != nil {
		_ = tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`DELETE FROM jobs`); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// Reclaim space so the exported snapshot is compact.
	_, err = s.db.Exec(`VACUUM`)
	return err
}

// RestoreStateFrom replaces vhosts, certificates and settings from another
// SQLite database file while leaving users, sessions and jobs untouched.
// The replacement is transactional; on error the live state is unchanged.
func (s *Store) RestoreStateFrom(path string) error {
	if path == "" {
		return fmt.Errorf("restore database path is required")
	}
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("restore database: %w", err)
	}
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `ATTACH DATABASE ? AS restore_src`, path); err != nil {
		return fmt.Errorf("attach restore database: %w", err)
	}
	attached := true
	defer func() {
		if attached {
			_, _ = conn.ExecContext(ctx, `DETACH DATABASE restore_src`)
		}
	}()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	rollback := func(cause error) error {
		_ = tx.Rollback()
		return cause
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vhosts`); err != nil {
		return rollback(err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM certificates`); err != nil {
		return rollback(err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM settings`); err != nil {
		return rollback(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO certificates(id, name, domains_json, source, cert_path, key_path, issuer, not_before, not_after, created_at, updated_at)
		SELECT id, name, domains_json, source, cert_path, key_path, issuer, not_before, not_after, created_at, updated_at FROM restore_src.certificates`); err != nil {
		return rollback(fmt.Errorf("restore certificates: %w", err))
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO vhosts(id, name, domains_json, upstreams_json, tls_mode, enabled, waf_enabled, waf_mode, headers_json, proxy_headers_json, notes, sort_order, created_at, updated_at, cert_id)
		SELECT id, name, domains_json, upstreams_json, tls_mode, enabled, waf_enabled, waf_mode, headers_json, proxy_headers_json, notes, sort_order, created_at, updated_at, cert_id FROM restore_src.vhosts`); err != nil {
		return rollback(fmt.Errorf("restore vhosts: %w", err))
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value)
		SELECT key, value FROM restore_src.settings`); err != nil {
		return rollback(fmt.Errorf("restore settings: %w", err))
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `DETACH DATABASE restore_src`); err != nil {
		return fmt.Errorf("detach restore database: %w", err)
	}
	attached = false
	return nil
}
