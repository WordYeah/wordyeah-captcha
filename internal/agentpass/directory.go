package agentpass

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// HeaderSignatureAgent is the IETF Web Bot Auth HTTP header identifying the signing agent's directory origin.
	HeaderSignatureAgent = "Signature-Agent"
	// AuthMethodRFC9421Federated identifies cross-org federated RFC 9421 verification.
	AuthMethodRFC9421Federated = "rfc9421_federated"
	// WellKnownSignaturesDirectoryPath is the canonical discovery endpoint per draft-meunier-http-message-signatures-directory.
	WellKnownSignaturesDirectoryPath = "/.well-known/http-message-signatures-directory"
	// ContentTypeSignaturesDirectory is the media type for HTTP Message Signatures public key directories.
	ContentTypeSignaturesDirectory = "application/http-message-signatures-directory+json"

	maxOrigins               = 256
	defaultDirectoryTimeout  = 3 * time.Second
	maxDirectoryBodyBytes    = 64 * 1024
	minDirectoryCacheTTL     = 60 * time.Second
	maxDirectoryCacheTTL     = 3600 * time.Second
	defaultDirectoryCacheTTL = 300 * time.Second
	maxDirectoryRedirects    = 2
)

var blockedSSRFCIDRs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // RFC 1122 "this network" (routes to loopback on Linux)
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918 private
	netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 CGNAT / shared address space
	netip.MustParsePrefix("127.0.0.0/8"),    // Loopback
	netip.MustParsePrefix("169.254.0.0/16"), // Link-local / cloud instance metadata (169.254.169.254)
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918 private
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918 private
	netip.MustParsePrefix("224.0.0.0/4"),    // IPv4 multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // Reserved / broadcast
	netip.MustParsePrefix("::/128"),         // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),        // IPv6 loopback
	netip.MustParsePrefix("fc00::/7"),       // IPv6 Unique Local Address (ULA)
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("ff00::/8"),       // IPv6 multicast
}

var nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

type dirJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
}

type dirJWKS struct {
	Keys []dirJWK `json:"keys"`
}

type dirCacheEntry struct {
	keys      []PublicKeyEntry
	verifier  *Verifier
	fetchedAt time.Time
	expiresAt time.Time
}

// DirectoryClient resolves and caches Ed25519 public key directories from trusted
// external Signature-Agent origins with strict SSRF defense and bounded memory.
type DirectoryClient struct {
	client               *http.Client
	maxOrigins           int
	strictSSRF           bool
	allowInsecureForTest bool

	mu    sync.RWMutex
	cache map[string]*dirCacheEntry
}

// NewDirectoryClient constructs a production DirectoryClient protected by a strict
// SSRF-safe HTTPS-only HTTP transport, 3s timeout, 64 KiB body cap, and 256-origin cache.
func NewDirectoryClient() *DirectoryClient {
	return &DirectoryClient{
		client:               newSSRFSafeHTTPClient(net.DefaultResolver),
		maxOrigins:           maxOrigins,
		strictSSRF:           true,
		allowInsecureForTest: false,
		cache:                make(map[string]*dirCacheEntry),
	}
}

// newDirectoryClientForTest constructs a DirectoryClient for unit tests against
// httptest.NewTLSServer or httptest.NewServer without weakening NewDirectoryClient.
func newDirectoryClientForTest(httpClient *http.Client, allowInsecureForTest bool) *DirectoryClient {
	strict := httpClient == nil && !allowInsecureForTest
	if httpClient == nil {
		httpClient = newSSRFSafeHTTPClient(net.DefaultResolver)
	}
	return &DirectoryClient{
		client:               httpClient,
		maxOrigins:           maxOrigins,
		strictSSRF:           strict,
		allowInsecureForTest: allowInsecureForTest,
		cache:                make(map[string]*dirCacheEntry),
	}
}

// BuildSignaturesDirectoryDoc serializes trusted Ed25519 public keys into the standard
// GET /.well-known/http-message-signatures-directory JWKS JSON format.
func BuildSignaturesDirectoryDoc(keys []PublicKeyEntry) []byte {
	out := make([]dirJWK, 0, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		kid := strings.TrimSpace(k.KeyID)
		if kid == "" {
			continue
		}
		if _, dup := seen[kid]; dup {
			continue
		}
		pub, err := decodeDirEd25519PublicKey(k.PublicKey)
		if err != nil {
			continue
		}
		seen[kid] = struct{}{}
		out = append(out, dirJWK{
			Kty: "OKP",
			Crv: "Ed25519",
			Kid: kid,
			X:   base64.RawURLEncoding.EncodeToString(pub),
		})
	}
	raw, _ := json.Marshal(dirJWKS{Keys: out})
	return raw
}

// ParseSignatureAgentHeader parses an RFC 8941 structured string Signature-Agent header
// (e.g. `"https://agent.example.com"` or bare `https://agent.example.com`), enforces HTTPS
// and non-empty host without userinfo, strips path/query/fragment, and returns the canonical
// origin `https://<lowercase-host>`.
func ParseSignatureAgentHeader(headerVal string) (string, bool) {
	return parseSignatureAgentOrigin(headerVal, false)
}

func parseSignatureAgentOrigin(headerVal string, allowHTTP bool) (string, bool) {
	rawURL, ok := extractSignatureAgentURLString(headerVal)
	if !ok {
		return "", false
	}
	return canonicalizeAgentOrigin(rawURL, allowHTTP)
}

func extractSignatureAgentURLString(headerVal string) (string, bool) {
	s := strings.TrimSpace(headerVal)
	if s == "" {
		return "", false
	}

	// RFC 8941 String item: `"https://agent.example.com"` (with optional `;param=val`).
	if s[0] == '"' {
		unquoted, nextIdx, err := unquoteDirStructuredString(s, 0)
		if err != nil {
			return "", false
		}
		rest := strings.TrimSpace(s[nextIdx:])
		if rest != "" && !strings.HasPrefix(rest, ";") {
			return "", false
		}
		return strings.TrimSpace(unquoted), true
	}

	// RFC 8941 Dictionary member form: `sig1="https://agent.example.com"` (where `=` precedes `://`).
	if eq := strings.IndexByte(s, '='); eq > 0 {
		schemeSep := strings.Index(s, "://")
		if schemeSep < 0 || eq < schemeSep {
			lhs := strings.TrimSpace(s[:eq])
			rhs := strings.TrimSpace(s[eq+1:])
			if isDirToken(lhs) && len(rhs) > 0 && rhs[0] == '"' {
				unquoted, nextIdx, err := unquoteDirStructuredString(rhs, 0)
				if err != nil {
					return "", false
				}
				rest := strings.TrimSpace(rhs[nextIdx:])
				if rest != "" && !strings.HasPrefix(rest, ";") {
					return "", false
				}
				return strings.TrimSpace(unquoted), true
			}
			return "", false
		}
	}

	// Bare URL form: `https://agent.example.com`
	return s, true
}

func canonicalizeAgentOrigin(raw string, allowHTTP bool) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n\\") {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", false
		}
	}

	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return "", false
	}

	prefix := raw[:len(u.Scheme)]
	if len(raw) < len(prefix)+3 || raw[len(prefix):len(prefix)+3] != "://" {
		return "", false
	}
	rest := raw[len(prefix)+3:]
	authority := rest
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		authority = rest[:idx]
	}
	if authority == "" || u.User != nil || strings.Contains(authority, "@") {
		return "", false
	}

	hostname := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if hostname == "" || strings.HasSuffix(hostname, ".") {
		return "", false
	}
	port := u.Port()
	if port != "" {
		portNum, err := strconv.Atoi(port)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", false
		}
	}
	// Reject malformed trailing colon like `https://example.com:` where Port() is empty.
	if port == "" && strings.HasSuffix(authority, ":") {
		return "", false
	}

	defaultPort := (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
	hostFormatted := hostname
	if strings.Contains(hostname, ":") {
		hostFormatted = "[" + hostname + "]"
	}
	if port != "" && !defaultPort {
		return scheme + "://" + net.JoinHostPort(hostname, port), true
	}
	return scheme + "://" + hostFormatted, true
}

// FetchKeys retrieves, validates, and caches Ed25519 public keys from
// `<agentOrigin>/.well-known/http-message-signatures-directory`.
func (c *DirectoryClient) FetchKeys(ctx context.Context, agentOrigin string, now time.Time) ([]PublicKeyEntry, error) {
	if c == nil {
		return nil, errors.New("nil directory client")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	entry, err := c.resolveEntry(ctx, agentOrigin, now)
	if err != nil {
		return nil, err
	}
	return cloneDirPublicKeyEntries(entry.keys), nil
}

// VerifyFederatedRFC9421 verifies an incoming RFC 9421 signed HTTP request whose
// Signature-Agent header matches trustedDirectories (case-insensitive origin or hostname match).
func (c *DirectoryClient) VerifyFederatedRFC9421(
	ctx context.Context,
	r *http.Request,
	sitekey string,
	trustedDirectories []string,
	now time.Time,
) VerifyResult {
	res := VerifyResult{AuthMethod: AuthMethodRFC9421Federated}
	if c == nil {
		res.Reason = "unknown_key"
		return res
	}
	if r == nil {
		res.Reason = "invalid_format"
		return res
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	rawSigAgent := strings.TrimSpace(r.Header.Get(HeaderSignatureAgent))
	if rawSigAgent == "" {
		res.Reason = "invalid_format"
		return res
	}
	agentOrigin, ok := parseSignatureAgentOrigin(rawSigAgent, c.allowInsecureForTest)
	if !ok {
		res.Reason = "invalid_format"
		return res
	}
	res.AgentID = agentOrigin

	if !isTrustedAgentDirectory(agentOrigin, trustedDirectories, c.allowInsecureForTest) {
		res.Reason = "untrusted_directory"
		return res
	}

	entry, err := c.resolveEntry(ctx, agentOrigin, now)
	if err != nil {
		res.Reason = "directory_fetch_failed"
		return res
	}
	if entry.verifier == nil {
		res.Reason = "unknown_key"
		return res
	}

	vRes := entry.verifier.VerifyRFC9421Request(r, sitekey, now)
	vRes.AgentID = agentOrigin
	vRes.AuthMethod = AuthMethodRFC9421Federated
	return vRes
}

func (c *DirectoryClient) resolveEntry(ctx context.Context, rawOrigin string, now time.Time) (*dirCacheEntry, error) {
	canonicalOrigin, ok := canonicalizeAgentOrigin(rawOrigin, c.allowInsecureForTest)
	if !ok {
		return nil, fmt.Errorf("invalid or non-https agent origin %q", rawOrigin)
	}

	if c.strictSSRF {
		if u, err := url.Parse(canonicalOrigin); err == nil {
			if ip, ipErr := netip.ParseAddr(u.Hostname()); ipErr == nil && isBlockedSSRFAddr(ip) {
				return nil, fmt.Errorf("ssrf guard: blocked literal IP %s", ip.String())
			}
		}
	}

	if cached, hit := c.getCached(canonicalOrigin, now); hit {
		return cached, nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, defaultDirectoryTimeout)
	defer cancel()

	endpoint := canonicalOrigin + WellKnownSignaturesDirectoryPath
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build directory request: %w", err)
	}
	req.Header.Set("Accept", ContentTypeSignaturesDirectory+", application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch directory %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("directory %s returned HTTP %d", endpoint, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDirectoryBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read directory body: %w", err)
	}
	if len(body) > maxDirectoryBodyBytes {
		return nil, fmt.Errorf("directory response exceeds %d byte limit", maxDirectoryBodyBytes)
	}

	var doc dirJWKS
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode directory jwks: %w", err)
	}

	keys := make([]PublicKeyEntry, 0, len(doc.Keys))
	seenKids := make(map[string]struct{}, len(doc.Keys))
	for _, jwk := range doc.Keys {
		if jwk.Kty != "OKP" || jwk.Crv != "Ed25519" {
			continue
		}
		kid := strings.TrimSpace(jwk.Kid)
		if kid == "" {
			continue
		}
		if _, dup := seenKids[kid]; dup {
			continue
		}
		pub, err := decodeDirEd25519PublicKey(jwk.X)
		if err != nil {
			continue
		}
		seenKids[kid] = struct{}{}
		keys = append(keys, PublicKeyEntry{
			KeyID:           kid,
			PublicKey:       base64.RawURLEncoding.EncodeToString(pub),
			AgentID:         canonicalOrigin,
			AllowedSitekeys: []string{"*"},
		})
	}

	ttl := parseCacheControlTTL(resp.Header.Values("Cache-Control"))
	entry := c.putCached(canonicalOrigin, keys, ttl, now)
	return entry, nil
}

func (c *DirectoryClient) getCached(origin string, now time.Time) (*dirCacheEntry, bool) {
	c.mu.RLock()
	entry, ok := c.cache[origin]
	if !ok || !now.Before(entry.expiresAt) {
		c.mu.RUnlock()
		return nil, false
	}
	c.mu.RUnlock()
	return entry, true
}

func (c *DirectoryClient) putCached(origin string, keys []PublicKeyEntry, ttl time.Duration, now time.Time) *dirCacheEntry {
	cloned := cloneDirPublicKeyEntries(keys)
	entry := &dirCacheEntry{
		keys:      cloned,
		verifier:  NewVerifier(cloned, nil),
		fetchedAt: now,
		expiresAt: now.Add(ttl),
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = make(map[string]*dirCacheEntry)
	}
	capLimit := c.maxOrigins
	if capLimit <= 0 {
		capLimit = maxOrigins
	}
	if _, exists := c.cache[origin]; !exists && len(c.cache) >= capLimit {
		c.evictOldestLocked(len(c.cache)-capLimit+1, now)
	}
	c.cache[origin] = entry
	return entry
}

func (c *DirectoryClient) evictOldestLocked(count int, now time.Time) {
	if count <= 0 || len(c.cache) == 0 {
		return
	}
	// First reclaim any already-expired entries.
	for k, e := range c.cache {
		if !now.Before(e.expiresAt) {
			delete(c.cache, k)
			count--
			if count <= 0 {
				return
			}
		}
	}
	if len(c.cache) == 0 {
		return
	}

	type kv struct {
		origin    string
		fetchedAt time.Time
	}
	items := make([]kv, 0, len(c.cache))
	for k, e := range c.cache {
		items = append(items, kv{origin: k, fetchedAt: e.fetchedAt})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].fetchedAt.Equal(items[j].fetchedAt) {
			return items[i].fetchedAt.Before(items[j].fetchedAt)
		}
		return items[i].origin < items[j].origin
	})
	if count > len(items) {
		count = len(items)
	}
	for i := 0; i < count; i++ {
		delete(c.cache, items[i].origin)
	}
}

func isTrustedAgentDirectory(agentOrigin string, trustedDirectories []string, allowHTTP bool) bool {
	if len(trustedDirectories) == 0 {
		return false
	}
	u, err := url.Parse(agentOrigin)
	if err != nil {
		return false
	}
	originHostPort := strings.ToLower(u.Host)
	originHostname := strings.ToLower(u.Hostname())

	for _, raw := range trustedDirectories {
		cand := strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), "/"))
		if cand == "" || cand == "*" || strings.Contains(cand, "*") {
			continue
		}
		if strings.Contains(cand, "://") {
			normOrigin, ok := canonicalizeAgentOrigin(cand, allowHTTP)
			if ok && normOrigin == agentOrigin {
				return true
			}
			continue
		}
		if strings.ContainsAny(cand, " \t\r\n/@?#\\") {
			continue
		}
		if cand == originHostPort || cand == originHostname {
			return true
		}
	}
	return false
}

func parseCacheControlTTL(headers []string) time.Duration {
	for _, hdr := range headers {
		for _, part := range strings.Split(hdr, ",") {
			part = strings.TrimSpace(part)
			eq := strings.IndexByte(part, '=')
			if eq <= 0 {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(part[:eq]))
			if name != "max-age" {
				continue
			}
			val := strings.Trim(strings.TrimSpace(part[eq+1:]), `"`)
			sec, err := strconv.ParseInt(val, 10, 64)
			if err != nil || sec < 0 {
				continue
			}
			d := time.Duration(sec) * time.Second
			if d < minDirectoryCacheTTL {
				return minDirectoryCacheTTL
			}
			if d > maxDirectoryCacheTTL {
				return maxDirectoryCacheTTL
			}
			return d
		}
	}
	return defaultDirectoryCacheTTL
}

func newSSRFSafeHTTPClient(resolver *net.Resolver) *http.Client {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dialer := &net.Dialer{
		Timeout:   defaultDirectoryTimeout,
		KeepAlive: 15 * time.Second,
	}
	transport := &http.Transport{
		Proxy: nil, // Never bypass DialContext via environment proxy variables
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   defaultDirectoryTimeout,
		ResponseHeaderTimeout: defaultDirectoryTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return ssrfSafeDial(ctx, dialer, resolver, network, addr)
		},
	}
	return &http.Client{
		Timeout:   defaultDirectoryTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxDirectoryRedirects {
				return errors.New("ssrf guard: too many redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("ssrf guard: redirect to non-https scheme blocked")
			}
			if req.URL.User != nil {
				return errors.New("ssrf guard: redirect with userinfo blocked")
			}
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				return errors.New("ssrf guard: cross-origin directory redirect blocked")
			}
			if ip, err := netip.ParseAddr(req.URL.Hostname()); err == nil && isBlockedSSRFAddr(ip) {
				return fmt.Errorf("ssrf guard: redirect to blocked IP %s", ip.String())
			}
			return nil
		},
	}
}

func ssrfSafeDial(
	ctx context.Context,
	dialer *net.Dialer,
	resolver *net.Resolver,
	network, addr string,
) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("ssrf guard: invalid address %q: %w", addr, err)
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return nil, errors.New("ssrf guard: empty host")
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		if isBlockedSSRFAddr(ip) {
			return nil, fmt.Errorf("ssrf guard: blocked IP %s", ip.String())
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.WithZone("").Unmap().String(), port))
	}

	resolved, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("ssrf guard: resolve %q: %w", host, err)
	}
	if len(resolved) == 0 {
		return nil, fmt.Errorf("ssrf guard: no IP addresses resolved for %q", host)
	}

	// Reject immediately if ANY resolved record points to a private/loopback/link-local range
	// to defeat dual-A-record and DNS-rebinding fallback tricks.
	validTargets := make([]netip.Addr, 0, len(resolved))
	for _, ip := range resolved {
		if isBlockedSSRFAddr(ip) {
			return nil, fmt.Errorf("ssrf guard: host %q resolved to blocked IP %s", host, ip.String())
		}
		validTargets = append(validTargets, ip.WithZone("").Unmap())
	}

	var lastErr error
	for _, ip := range validTargets {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func isBlockedSSRFAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	clean := addr.WithZone("").Unmap()
	if clean.IsUnspecified() || clean.IsLoopback() || clean.IsPrivate() ||
		clean.IsLinkLocalUnicast() || clean.IsLinkLocalMulticast() || clean.IsMulticast() {
		return true
	}
	if clean.Is6() && nat64WellKnownPrefix.Contains(clean) {
		raw16 := clean.As16()
		embeddedV4 := netip.AddrFrom4([4]byte{raw16[12], raw16[13], raw16[14], raw16[15]})
		if isBlockedSSRFAddr(embeddedV4) {
			return true
		}
	}
	for _, pfx := range blockedSSRFCIDRs {
		if pfx.Contains(clean) {
			return true
		}
	}
	return false
}

func decodeDirEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "=")
	if s == "" {
		return nil, errors.New("empty public key")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key size: %d", len(b))
	}
	return ed25519.PublicKey(b), nil
}

func cloneDirPublicKeyEntries(in []PublicKeyEntry) []PublicKeyEntry {
	if len(in) == 0 {
		return []PublicKeyEntry{}
	}
	out := make([]PublicKeyEntry, len(in))
	for i, k := range in {
		cp := k
		if len(k.AllowedSitekeys) > 0 {
			cp.AllowedSitekeys = append([]string(nil), k.AllowedSitekeys...)
		}
		out[i] = cp
	}
	return out
}

func unquoteDirStructuredString(s string, start int) (string, int, error) {
	if start >= len(s) || s[start] != '"' {
		return "", start, errors.New("expected opening quote")
	}
	var sb strings.Builder
	escaped := false
	for i := start + 1; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return "", start, errors.New("control character in structured string")
		}
		if escaped {
			if c != '"' && c != '\\' {
				return "", start, errors.New("invalid escape in structured string")
			}
			sb.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			return sb.String(), i + 1, nil
		}
		sb.WriteByte(c)
	}
	return "", start, errors.New("unterminated structured string")
}

func isDirToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLower && c != '*' {
				return false
			}
			continue
		}
		if !isLower && !isDigit && c != '_' && c != '-' && c != '.' && c != '*' {
			return false
		}
	}
	return true
}
