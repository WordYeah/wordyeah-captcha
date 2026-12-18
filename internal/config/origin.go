package config

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// IsTrustedProxy reports whether addr matches any configured trusted proxy IP or CIDR.
func (c *Config) IsTrustedProxy(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range c.trustedNets {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// IsWhitelistedIP reports whether addr matches any configured whitelisted IP or CIDR.
func (c *Config) IsWhitelistedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range c.whitelisted {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ExtractClientIP extracts the client IP from an HTTP request.
// Proxy headers are only trusted when the direct peer belongs to TrustedProxies.
// X-Forwarded-For is walked from right to left, skipping trusted proxy hops and
// returning the first untrusted client IP to prevent leftmost-header spoofing.
func (c *Config) ExtractClientIP(r *http.Request) netip.Addr {
	peer := parseRemoteAddr(r.RemoteAddr)
	if !peer.IsValid() {
		return netip.Addr{}
	}
	if !c.IsTrustedProxy(peer) {
		return peer
	}
	if xffVals := r.Header.Values("X-Forwarded-For"); len(xffVals) > 0 {
		var rightmostTrusted netip.Addr
		for vi := len(xffVals) - 1; vi >= 0; vi-- {
			parts := strings.Split(xffVals[vi], ",")
			for i := len(parts) - 1; i >= 0; i-- {
				hop := strings.TrimSpace(parts[i])
				if hop == "" {
					continue
				}
				ip := parseIPString(hop)
				if !ip.IsValid() {
					// Stop walking left if an untrusted/malformed hop is encountered.
					if rightmostTrusted.IsValid() {
						return rightmostTrusted
					}
					return peer
				}
				if !c.IsTrustedProxy(ip) {
					return ip
				}
				rightmostTrusted = ip
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := parseIPString(xri); ip.IsValid() && !c.IsTrustedProxy(ip) {
				return ip
			}
		}
		if rightmostTrusted.IsValid() {
			return rightmostTrusted
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ip := parseIPString(xri); ip.IsValid() {
			return ip
		}
	}
	return peer
}

func parseRemoteAddr(remoteAddr string) netip.Addr {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return netip.Addr{}
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return parseIPString(host)
	}
	return parseIPString(remoteAddr)
}

func parseIPString(s string) netip.Addr {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// IsOriginBlocked reports whether either Origin or Referer matches any blocked origin pattern.
func IsOriginBlocked(blockedOrigins []string, originHeader, refererHeader string) bool {
	if len(blockedOrigins) == 0 {
		return false
	}
	for _, raw := range []string{strings.TrimSpace(originHeader), strings.TrimSpace(refererHeader)} {
		if raw == "" || strings.EqualFold(raw, "null") {
			continue
		}
		u, err := parseStrictOriginURL(raw)
		if err != nil {
			continue
		}
		reqHost := strings.ToLower(u.Hostname())
		reqOrigin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
		for _, pat := range blockedOrigins {
			if matchOriginPattern(strings.TrimSpace(pat), reqOrigin, reqHost) {
				return true
			}
		}
	}
	return false
}

// IsOriginAllowed checks whether the request's Origin or Referer matches the
// sitekey's allowed_origins list. Returns (allowed, matchedHost).
func IsOriginAllowed(sk SitekeyConfig, originHeader, refererHeader string) (bool, string) {
	if len(sk.AllowedOrigins) == 0 {
		return false, ""
	}
	raw := strings.TrimSpace(originHeader)
	if raw == "" {
		raw = strings.TrimSpace(refererHeader)
	}

	// Wildcard "*" permits requests even without an Origin header, while still
	// rejecting malformed spoofed Origin values if one was supplied.
	hasWildcard := false
	for _, pat := range sk.AllowedOrigins {
		if strings.TrimSpace(pat) == "*" {
			hasWildcard = true
			break
		}
	}
	if raw == "" {
		if hasWildcard {
			return true, sk.PrimaryHostname
		}
		return false, ""
	}
	if strings.EqualFold(raw, "null") {
		return false, ""
	}

	u, err := parseStrictOriginURL(raw)
	if err != nil {
		return false, ""
	}
	reqHost := strings.ToLower(u.Hostname())
	reqOrigin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)

	if hasWildcard {
		return true, reqHost
	}

	for _, pat := range sk.AllowedOrigins {
		if matchOriginPattern(strings.TrimSpace(pat), reqOrigin, reqHost) {
			return true, reqHost
		}
	}
	return false, ""
}

func parseStrictOriginURL(raw string) (*url.URL, error) {
	if strings.ContainsAny(raw, " \t\r\n\\") {
		return nil, url.InvalidHostError(raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, url.InvalidHostError(raw)
	}
	if len(raw) < len(scheme)+3 || raw[len(scheme):len(scheme)+3] != "://" {
		return nil, url.InvalidHostError(raw)
	}
	// Reject userinfo spoofing such as https://allowed.com@evil.com
	rest := raw[len(scheme)+3:]
	authority := rest
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		authority = rest[:slash]
	}
	if u.User != nil || strings.Contains(authority, "@") {
		return nil, url.InvalidHostError(raw)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.Contains(host, "@") {
		return nil, url.InvalidHostError(raw)
	}
	return u, nil
}

func matchOriginPattern(pattern, reqOrigin, reqHost string) bool {
	if pattern == "" {
		return false
	}
	pattern = strings.ToLower(strings.TrimRight(pattern, "/"))
	if pattern == "*" {
		return true
	}

	// Exact origin match (scheme + host [+ port]).
	if strings.Contains(pattern, "://") {
		pu, err := parseStrictOriginURL(pattern)
		if err != nil {
			return false
		}
		patOrigin := strings.ToLower(pu.Scheme) + "://" + strings.ToLower(pu.Host)
		return reqOrigin == patOrigin
	}

	// Wildcard subdomain match: "*.example.com" matches "a.example.com" and
	// "a.b.example.com", but NOT "example.com" itself or "evilexample.com".
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		if len(suffix) < 3 {
			return false
		}
		return strings.HasSuffix(reqHost, suffix) && len(reqHost) > len(suffix)
	}

	// Exact hostname match.
	return reqHost == pattern
}

func extractOriginHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "*" {
		return ""
	}
	if strings.HasPrefix(raw, "*.") {
		return strings.TrimPrefix(raw, "*.")
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			return strings.ToLower(u.Hostname())
		}
		return ""
	}
	return strings.ToLower(raw)
}
