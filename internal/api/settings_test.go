package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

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

func TestEffectiveTrustedProxies(t *testing.T) {
	got := effectiveTrustedProxies(
		"173.245.48.0/20 104.16.0.0/13",
		"104.16.0.0/13 2400:cb00::/32",
	)
	want := []string{"173.245.48.0/20", "104.16.0.0/13", "2400:cb00::/32"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestFetchCloudflareIPs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/ips-v4"):
			io.WriteString(w, "173.245.48.0/20\n104.16.0.0/13\n")
		case strings.HasSuffix(r.URL.Path, "/ips-v6"):
			io.WriteString(w, "2400:cb00::/32\n2606:4700::/32\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	old := cloudflareIPURLs
	cloudflareIPURLs = []string{srv.URL + "/ips-v4", srv.URL + "/ips-v6"}
	defer func() { cloudflareIPURLs = old }()

	got, err := fetchCloudflareIPs(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "173.245.48.0/20 104.16.0.0/13 2400:cb00::/32 2606:4700::/32"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
