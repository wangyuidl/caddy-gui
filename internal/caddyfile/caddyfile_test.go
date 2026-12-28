package caddyfile

import (
	"strings"
	"testing"

	"caddy-gui/internal/store"
)

func baseInput() Input {
	return Input{
		TLSEmail: "you@example.com",
		LogDir:   "/var/log/caddy",
		BindAddr: "127.0.0.1:8090",
	}
}

func TestRenderProxyHeadersAndTrustedProxies(t *testing.T) {
	in := baseInput()
	in.TrustedProxies = []string{"173.245.48.0/20", "104.16.0.0/13"}
	in.VHosts = []*store.VHost{{
		Domains:   []string{"example.com"},
		Upstreams: []string{"144.76.30.148:80"},
		TLSMode:   "auto",
		Enabled:   true,
		ProxyHeaders: map[string]string{
			"X-Forwarded-For":   "{http.request.header.CF-Connecting-IP}",
			"X-Forwarded-Proto": "https",
		},
	}}
	out := Render(in)
	for _, want := range []string{
		"\tservers {\n\t\ttrusted_proxies static 173.245.48.0/20 104.16.0.0/13\n\t}\n",
		"\treverse_proxy 144.76.30.148:80 {\n",
		"\t\theader_up X-Forwarded-For {http.request.header.CF-Connecting-IP}\n",
		"\t\theader_up X-Forwarded-Proto https\n",
		"\t}\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Index(out, "X-Forwarded-For") > strings.Index(out, "X-Forwarded-Proto") {
		t.Fatalf("proxy headers not sorted:\n%s", out)
	}
}

func TestRenderBasicVHost(t *testing.T) {
	in := baseInput()
	in.VHosts = []*store.VHost{{
		Name:      "site",
		Domains:   []string{"example.com", "www.example.com"},
		Upstreams: []string{"127.0.0.1:8080"},
		TLSMode:   "auto",
		Enabled:   true,
	}}
	out := Render(in)
	for _, want := range []string{
		"admin localhost:2019",
		"email you@example.com",
		"example.com, www.example.com {",
		"reverse_proxy 127.0.0.1:8080",
		"output file /var/log/caddy/example.com.log",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "coraza_waf") {
		t.Fatalf("unexpected coraza block:\n%s", out)
	}
}

func TestRenderWAFDetectionAndOrder(t *testing.T) {
	in := baseInput()
	in.VHosts = []*store.VHost{{
		Domains:    []string{"api.example.com"},
		Upstreams:  []string{"127.0.0.1:9000"},
		TLSMode:    "auto",
		Enabled:    true,
		WAFEnabled: true,
		WAFMode:    "detection",
	}}
	out := Render(in)
	for _, want := range []string{
		"order coraza_waf first",
		"coraza_waf {",
		"load_owasp_crs",
		"Include @owasp_crs/*.conf",
		"SecRuleEngine DetectionOnly",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRenderWAFBlockingAndTLSOff(t *testing.T) {
	in := baseInput()
	in.VHosts = []*store.VHost{{
		Domains:    []string{"plain.example.com"},
		Upstreams:  []string{"10.0.0.2:3000"},
		TLSMode:    "off",
		Enabled:    true,
		WAFEnabled: true,
		WAFMode:    "blocking",
	}}
	out := Render(in)
	if !strings.Contains(out, "http://plain.example.com {") {
		t.Fatalf("expected http:// site address:\n%s", out)
	}
	if !strings.Contains(out, "SecRuleEngine On") || strings.Contains(out, "DetectionOnly") {
		t.Fatalf("expected blocking engine:\n%s", out)
	}
}

func TestRenderCustomTLS(t *testing.T) {
	in := baseInput()
	certID := int64(7)
	in.Certs = map[int64]*store.Certificate{
		7: {ID: 7, CertPath: "/var/lib/caddy-gui/certs/7.crt", KeyPath: "/var/lib/caddy-gui/certs/7.key"},
	}
	in.VHosts = []*store.VHost{{
		Domains:   []string{"secure.example.com"},
		Upstreams: []string{"127.0.0.1:8080"},
		TLSMode:   "custom",
		CertID:    &certID,
		Enabled:   true,
	}}
	out := Render(in)
	want := "tls /var/lib/caddy-gui/certs/7.crt /var/lib/caddy-gui/certs/7.key"
	if !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
	if strings.Contains(out, "tls internal") {
		t.Fatalf("unexpected tls internal:\n%s", out)
	}
}

func TestRenderInternalTLSHeadersDisabledAndAdmin(t *testing.T) {
	in := baseInput()
	in.AdminDomain = "admin.example.com"
	in.AdminUser = "root"
	in.AdminHash = "$2a$10$fakehash"
	in.AdminBasicAuth = true
	in.VHosts = []*store.VHost{
		{
			Domains:   []string{"internal.example.com"},
			Upstreams: []string{"127.0.0.1:8080"},
			TLSMode:   "internal",
			Enabled:   true,
			Headers:   map[string]string{"X-Frame-Options": "DENY"},
		},
		{
			Domains:   []string{"off.example.com"},
			Upstreams: []string{"127.0.0.1:8081"},
			Enabled:   false, // must not render
		},
	}
	out := Render(in)
	for _, want := range []string{
		"tls internal",
		`X-Frame-Options "DENY"`,
		"admin.example.com {",
		"root $2a$10$fakehash",
		"reverse_proxy 127.0.0.1:8090",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "off.example.com") {
		t.Fatalf("disabled vhost rendered:\n%s", out)
	}
}
