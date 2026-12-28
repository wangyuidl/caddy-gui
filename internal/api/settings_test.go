package api

import "testing"

func TestParseTrustedProxies(t *testing.T) {
	got, err := parseTrustedProxies("173.245.48.0/20, 104.16.0.0/13\n203.0.113.7")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "173.245.48.0/20 104.16.0.0/13 203.0.113.7"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if _, err := parseTrustedProxies("not-a-cidr"); err == nil {
		t.Fatalf("expected error for invalid CIDR")
	}
	if _, err := parseTrustedProxies("10.0.0.0/8;evil"); err == nil {
		t.Fatalf("expected error for injected value")
	}
}
