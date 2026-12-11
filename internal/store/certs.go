package store

import "encoding/json"

// Certificate CRUD. Private-key file contents live on disk (see api layer);
// only metadata and paths are stored here.

const certCols = `id, name, domains_json, source, cert_path, key_path, issuer, not_before, not_after, created_at, updated_at`

func scanCert(row interface{ Scan(...any) error }) (*Certificate, error) {
	c := &Certificate{}
	var domainsJSON string
	err := row.Scan(&c.ID, &c.Name, &domainsJSON, &c.Source, &c.CertPath, &c.KeyPath, &c.Issuer, &c.NotBefore, &c.NotAfter, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(domainsJSON), &c.Domains)
	if c.Domains == nil {
		c.Domains = []string{}
	}
	return c, nil
}

func (s *Store) ListCertificates() ([]*Certificate, error) {
	rows, err := s.db.Query(`SELECT ` + certCols + ` FROM certificates ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Certificate{}
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetCertificate(id int64) (*Certificate, error) {
	return scanCert(s.db.QueryRow(`SELECT `+certCols+` FROM certificates WHERE id=?`, id))
}

func (s *Store) CreateCertificate(c *Certificate) (*Certificate, error) {
	ts := now()
	c.CreatedAt, c.UpdatedAt = ts, ts
	res, err := s.db.Exec(`INSERT INTO certificates(name, domains_json, source, cert_path, key_path, issuer, not_before, not_after, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		c.Name, toJSON(c.Domains), c.Source, c.CertPath, c.KeyPath, c.Issuer, c.NotBefore, c.NotAfter, ts, ts)
	if err != nil {
		return nil, err
	}
	c.ID, _ = res.LastInsertId()
	return c, nil
}

func (s *Store) UpdateCertificate(c *Certificate) (*Certificate, error) {
	c.UpdatedAt = now()
	_, err := s.db.Exec(`UPDATE certificates SET name=?, domains_json=?, source=?, cert_path=?, key_path=?, issuer=?, not_before=?, not_after=?, updated_at=? WHERE id=?`,
		c.Name, toJSON(c.Domains), c.Source, c.CertPath, c.KeyPath, c.Issuer, c.NotBefore, c.NotAfter, c.UpdatedAt, c.ID)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) DeleteCertificate(id int64) error {
	_, err := s.db.Exec(`DELETE FROM certificates WHERE id=?`, id)
	return err
}

// CountVHostsUsingCert reports how many vhosts reference a certificate.
func (s *Store) CountVHostsUsingCert(certID int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM vhosts WHERE cert_id=?`, certID).Scan(&n)
	return n, err
}
