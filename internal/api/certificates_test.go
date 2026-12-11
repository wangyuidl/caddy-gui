package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func makeSelfSigned(t *testing.T, dns string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dns, Organization: []string{"Test CA"}},
		DNSNames:     []string{dns},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestParseCertInfo(t *testing.T) {
	certPEM, keyPEM := makeSelfSigned(t, "secure.example.com")
	info, err := parseCertInfo(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(info.Domains) != 1 || info.Domains[0] != "secure.example.com" {
		t.Fatalf("domains = %v", info.Domains)
	}
	if info.Issuer == "" || info.NotAfter == "" {
		t.Fatalf("missing issuer/expiry: %+v", info)
	}

	// Mismatched pair must be rejected.
	_, otherKey := makeSelfSigned(t, "other.example.com")
	if _, err := parseCertInfo(certPEM, otherKey); err == nil {
		t.Fatalf("expected mismatch error")
	}
	if _, err := parseCertInfo([]byte("not pem"), keyPEM); err == nil || !strings.Contains(err.Error(), "match") {
		t.Fatalf("expected invalid pair error, got %v", err)
	}
}
