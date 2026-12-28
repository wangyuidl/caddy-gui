package store

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// ValidateVHost checks user input before it is persisted or rendered into a
// Caddyfile. It must reject anything that could break out of a site block.
func ValidateVHost(v *VHost) error {
	if len(v.Domains) == 0 {
		return fmt.Errorf("domains: at least one domain is required")
	}
	seen := map[string]bool{}
	for _, d := range v.Domains {
		d = strings.TrimSpace(d)
		if !validDomain(d) {
			return fmt.Errorf("domains: invalid domain %q", d)
		}
		if seen[d] {
			return fmt.Errorf("domains: duplicate domain %q", d)
		}
		seen[d] = true
	}
	if len(v.Upstreams) == 0 {
		return fmt.Errorf("upstreams: at least one upstream is required")
	}
	for _, u := range v.Upstreams {
		if err := validUpstream(u); err != nil {
			return err
		}
	}
	switch v.TLSMode {
	case "auto", "internal", "off":
		if v.CertID != nil {
			return fmt.Errorf("cert_id: only valid with tls_mode=custom")
		}
	case "custom":
		if v.CertID == nil || *v.CertID <= 0 {
			return fmt.Errorf("cert_id: required when tls_mode=custom")
		}
	default:
		return fmt.Errorf("tls_mode: must be auto, internal, off or custom")
	}
	switch v.WAFMode {
	case "blocking", "detection":
	default:
		return fmt.Errorf("waf_mode: must be blocking or detection")
	}
	if len(v.Headers) > 20 {
		return fmt.Errorf("headers: too many headers")
	}
	for k, val := range v.Headers {
		if !validHeaderName(k) {
			return fmt.Errorf("headers: invalid header name %q", k)
		}
		if strings.ContainsAny(val, "\n\r{}") {
			return fmt.Errorf("headers: invalid value for %q", k)
		}
	}
	if len(v.ProxyHeaders) > 20 {
		return fmt.Errorf("proxy_headers: too many headers")
	}
	for k, val := range v.ProxyHeaders {
		if !validHeaderName(k) {
			return fmt.Errorf("proxy_headers: invalid header name %q", k)
		}
		if len(val) > 1024 || !proxyHeaderValueRe.MatchString(val) {
			return fmt.Errorf("proxy_headers: invalid value for %q", k)
		}
	}
	if strings.ContainsAny(v.Name, "\n{}") || strings.ContainsAny(v.Notes, "\n{}") {
		return fmt.Errorf("name/notes: invalid characters")
	}
	return nil
}

var (
	labelRe  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	headerRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	// Reverse-proxy header_up values may contain Caddy placeholders like
	// {http.request.header.CF-Connecting-IP} but no whitespace, quotes or
	// braces that could break out of the directive.
	proxyHeaderValueRe = regexp.MustCompile(`^(?:[A-Za-z0-9._:/\-=]+|\{[A-Za-z0-9._-]+\})+$`)
)

func validDomain(d string) bool {
	if d == "" || len(d) > 253 || strings.ContainsAny(d, " \t\n\r{},") {
		return false
	}
	if d == "localhost" || net.ParseIP(d) != nil {
		return true
	}
	host := strings.TrimPrefix(d, "*.")
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return true
}

func validUpstream(u string) error {
	u = strings.TrimSpace(u)
	if strings.ContainsAny(u, " \t\n\r{}/") {
		return fmt.Errorf("upstreams: invalid upstream %q", u)
	}
	host, portStr, err := net.SplitHostPort(u)
	if err != nil {
		return fmt.Errorf("upstreams: %q must be host:port", u)
	}
	if host == "" {
		return fmt.Errorf("upstreams: %q has empty host", u)
	}
	if ip := net.ParseIP(host); ip == nil && !labelRe.MatchString(host) && host != "localhost" {
		return fmt.Errorf("upstreams: invalid host in %q", u)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("upstreams: invalid port in %q", u)
	}
	return nil
}

func validHeaderName(k string) bool { return headerRe.MatchString(k) }

// ValidDomain reports whether s is a single valid domain (used for the
// admin vhost domain setting).
func ValidDomain(s string) bool { return validDomain(strings.TrimSpace(s)) }
