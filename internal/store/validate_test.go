package store

import "testing"

func valid() *VHost {
	return &VHost{
		Domains:   []string{"example.com"},
		Upstreams: []string{"127.0.0.1:8080"},
		TLSMode:   "auto",
		WAFMode:   "blocking",
	}
}

func TestValidateVHost(t *testing.T) {
	if err := ValidateVHost(valid()); err != nil {
		t.Fatalf("valid vhost rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(v *VHost)
	}{
		{"no domains", func(v *VHost) { v.Domains = nil }},
		{"bad domain injection", func(v *VHost) { v.Domains = []string{"example.com {\n evil"} }},
		{"single label public domain", func(v *VHost) { v.Domains = []string{"nope"} }},
		{"dup domains", func(v *VHost) { v.Domains = []string{"a.example.com", "a.example.com"} }},
		{"upstream no port", func(v *VHost) { v.Upstreams = []string{"127.0.0.1"} }},
		{"upstream bad port", func(v *VHost) { v.Upstreams = []string{"127.0.0.1:99999"} }},
		{"upstream with path", func(v *VHost) { v.Upstreams = []string{"127.0.0.1:8080/path"} }},
		{"bad tls mode", func(v *VHost) { v.TLSMode = "sometimes" }},
		{"bad waf mode", func(v *VHost) { v.WAFMode = "annoying" }},
		{"bad header name", func(v *VHost) { v.Headers = map[string]string{"Bad Header": "x"} }},
		{"header value brace", func(v *VHost) { v.Headers = map[string]string{"X-Test": "a}b"} }},
		{"bad proxy header name", func(v *VHost) { v.ProxyHeaders = map[string]string{"Bad Header": "x"} }},
		{"proxy header value space", func(v *VHost) { v.ProxyHeaders = map[string]string{"X-Test": "a b"} }},
		{"proxy header value injection", func(v *VHost) { v.ProxyHeaders = map[string]string{"X-Test": "a}b"} }},
		{"proxy header value newline", func(v *VHost) { v.ProxyHeaders = map[string]string{"X-Test": "a\nb"} }},
	}
	for _, tc := range cases {
		v := valid()
		tc.mutate(v)
		if err := ValidateVHost(v); err == nil {
			t.Errorf("%s: expected validation error", tc.name)
		}
	}

	certID := int64(3)
	v := valid()
	v.TLSMode = "custom"
	if err := ValidateVHost(v); err == nil {
		t.Errorf("custom without cert_id: expected validation error")
	}
	v.CertID = &certID
	if err := ValidateVHost(v); err != nil {
		t.Errorf("custom with cert_id rejected: %v", err)
	}
	v2 := valid()
	v2.CertID = &certID
	if err := ValidateVHost(v2); err == nil {
		t.Errorf("cert_id with tls_mode=auto: expected validation error")
	}

	// wildcard + localhost + docker-style upstream host are fine
	v = valid()
	v.Domains = []string{"*.example.com", "localhost"}
	v.Upstreams = []string{"app:3000"}
	if err := ValidateVHost(v); err != nil {
		t.Errorf("wildcard/localhost rejected: %v", err)
	}

	// reverse_proxy header_up supports Caddy placeholders
	v = valid()
	v.ProxyHeaders = map[string]string{
		"X-Forwarded-Proto": "https",
		"X-Forwarded-For":   "{http.request.header.CF-Connecting-IP}",
	}
	if err := ValidateVHost(v); err != nil {
		t.Errorf("proxy header placeholder rejected: %v", err)
	}
}
