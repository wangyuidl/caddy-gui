package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSnapshotSanitizeAndRestoreState(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "live.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	user, err := st.CreateUser("admin", "hash")
	if err != nil {
		t.Fatal(err)
	}
	sess := &Session{Token: "tok", UserID: user.ID, CSRFToken: "csrf", ExpiresAt: time.Now().Add(time.Hour)}
	if err := st.CreateSession(sess); err != nil {
		t.Fatal(err)
	}
	job, err := st.CreateJob("restore")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := st.CreateCertificate(&Certificate{
		Name: "cert1", Domains: []string{"example.com"}, Source: "upload",
		CertPath: filepath.Join(dir, "1.crt"), KeyPath: filepath.Join(dir, "1.key"),
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.CreateVHost(&VHost{
		Name: "site1", Domains: []string{"example.com"}, Upstreams: []string{"127.0.0.1:8080"},
		TLSMode: "custom", CertID: &cert.ID, Enabled: true, WAFMode: "blocking",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("tls_email", "admin@example.com"); err != nil {
		t.Fatal(err)
	}

	snapPath := filepath.Join(dir, "snapshot.db")
	if err := st.SnapshotTo(snapPath); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	// Sanitize snapshot copy via a Store opened on it.
	snap, err := Open(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := snap.IntegrityCheck(); err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if err := snap.SanitizeForBackup(); err != nil {
		t.Fatalf("sanitize: %v", err)
	}
	if err := snap.Close(); err != nil {
		t.Fatal(err)
	}

	// Mutate live state (keep the same job row to verify jobs survive restore).
	if err := st.DeleteVHost(v.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("tls_email", "changed@example.com"); err != nil {
		t.Fatal(err)
	}
	newV, err := st.CreateVHost(&VHost{
		Name: "temp", Domains: []string{"temp.example.com"}, Upstreams: []string{"127.0.0.1:9000"},
		TLSMode: "off", Enabled: true, WAFMode: "blocking",
	})
	if err != nil {
		t.Fatal(err)
	}
	if newV.ID == v.ID {
		t.Fatalf("expected new id, got %d", newV.ID)
	}

	if err := st.RestoreStateFrom(snapPath); err != nil {
		t.Fatalf("restore state: %v", err)
	}
	vhosts, err := st.ListVHosts()
	if err != nil {
		t.Fatal(err)
	}
	if len(vhosts) != 1 || vhosts[0].Name != "site1" || vhosts[0].ID != v.ID {
		t.Fatalf("restored vhosts = %+v", vhosts)
	}
	settings, _ := st.GetAllSettings()
	if settings["tls_email"] != "admin@example.com" {
		t.Fatalf("restored settings = %+v", settings)
	}
	if _, err := st.GetSession("tok"); err != nil {
		t.Fatalf("session should be preserved: %v", err)
	}
	if _, err := st.GetUserByID(user.ID); err != nil {
		t.Fatalf("user should be preserved: %v", err)
	}
	if got, err := st.GetJob(job.ID); err != nil || got.Type != "restore" {
		t.Fatalf("job should be preserved: %+v, %v", got, err)
	}

	// Invalid restore file must fail without changing current state.
	bad := filepath.Join(dir, "bad.db")
	if err := os.WriteFile(bad, []byte("not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.RestoreStateFrom(bad); err == nil {
		t.Fatal("expected invalid database error")
	}
	vhosts, _ = st.ListVHosts()
	if len(vhosts) != 1 || vhosts[0].Name != "site1" {
		t.Fatalf("state changed after failed restore: %+v", vhosts)
	}
}
