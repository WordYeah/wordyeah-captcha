package agentpass

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseSignatureAgentHeader(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   string
		wantOK bool
	}{
		{
			name:   "rfc8941 structured string",
			header: `"https://agent.example.com"`,
			want:   "https://agent.example.com",
			wantOK: true,
		},
		{
			name:   "uppercase host and path query fragment stripped",
			header: `"https://Agent.Example.COM/v1/directory?env=prod#keys"`,
			want:   "https://agent.example.com",
			wantOK: true,
		},
		{
			name:   "default https port 443 normalized",
			header: `"https://agent.example.com:443/.well-known/http-message-signatures-directory"`,
			want:   "https://agent.example.com",
			wantOK: true,
		},
		{
			name:   "custom https port preserved",
			header: `"https://Agent.Example.COM:8443/keys"`,
			want:   "https://agent.example.com:8443",
			wantOK: true,
		},
		{
			name:   "structured string with parameters",
			header: `"https://agent.example.com";sig="sig1"`,
			want:   "https://agent.example.com",
			wantOK: true,
		},
		{
			name:   "dictionary member form",
			header: `sig1="https://Bot.Partner.IO/dir"`,
			want:   "https://bot.partner.io",
			wantOK: true,
		},
		{
			name:   "bare https url",
			header: `https://Agent.Example.COM/foo?bar=1`,
			want:   "https://agent.example.com",
			wantOK: true,
		},
		{
			name:   "http scheme rejected",
			header: `"http://agent.example.com"`,
			wantOK: false,
		},
		{
			name:   "bare http scheme rejected",
			header: `http://agent.example.com`,
			wantOK: false,
		},
		{
			name:   "other scheme rejected",
			header: `"ftp://agent.example.com"`,
			wantOK: false,
		},
		{
			name:   "empty header",
			header: ``,
			wantOK: false,
		},
		{
			name:   "empty quoted string",
			header: `""`,
			wantOK: false,
		},
		{
			name:   "missing host",
			header: `"https:///path"`,
			wantOK: false,
		},
		{
			name:   "userinfo spoofing rejected",
			header: `"https://trusted.example.com@evil.example.net"`,
			wantOK: false,
		},
		{
			name:   "backslash spoofing rejected",
			header: `https://agent.example.com\@evil.example.net`,
			wantOK: false,
		},
		{
			name:   "unterminated quote rejected",
			header: `"https://agent.example.com`,
			wantOK: false,
		},
		{
			name:   "trailing non-parameter garbage rejected",
			header: `"https://agent.example.com" extra`,
			wantOK: false,
		},
		{
			name:   "invalid port rejected",
			header: `"https://agent.example.com:70000"`,
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseSignatureAgentHeader(tc.header)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("ParseSignatureAgentHeader(%q) = (%q, %v), want (%q, %v)",
					tc.header, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestDirectoryClientSSRFAndUntrustedOriginDefense(t *testing.T) {
	now := time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)
	prod := NewDirectoryClient()

	blockedOrigins := []string{
		"http://agent.example.com",
		"https://127.0.0.1",
		"https://127.0.0.1:8443",
		"https://[::1]",
		"https://10.0.0.1",
		"https://172.16.0.1",
		"https://172.31.255.254",
		"https://192.168.1.10",
		"https://169.254.169.254",
		"https://[fe80::1]",
		"https://[fc00::1]",
		"https://[fd00::1234]",
		"https://0.0.0.0",
		"https://0.1.2.3",
		"https://[::]",
	}

	for _, origin := range blockedOrigins {
		if keys, err := prod.FetchKeys(context.Background(), origin, now); err == nil {
			t.Fatalf("expected SSRF/scheme block for %q, but FetchKeys succeeded with %+v", origin, keys)
		}
	}

	// DNS resolution to loopback ("localhost") must also be blocked inside DialContext.
	if keys, err := prod.FetchKeys(context.Background(), "https://localhost", now); err == nil {
		t.Fatalf("expected DNS-resolved loopback https://localhost to be blocked, got %+v", keys)
	}

	// Verify production CheckRedirect blocks downgrades to http://, private IPs, and cross-origin hops.
	origReq := httptest.NewRequest(http.MethodGet, "https://trusted.example.com/.well-known/http-message-signatures-directory", nil)
	for _, badTarget := range []string{
		"http://trusted.example.com/keys.json",
		"https://127.0.0.1/keys.json",
		"https://169.254.169.254/latest/meta-data/",
		"https://attacker.example.net/keys.json",
		"https://user:pass@trusted.example.com/keys.json",
	} {
		redirReq := httptest.NewRequest(http.MethodGet, badTarget, nil)
		if err := prod.client.CheckRedirect(redirReq, []*http.Request{origReq}); err == nil {
			t.Fatalf("expected CheckRedirect to reject %q", badTarget)
		}
	}
	sameOriginRedir := httptest.NewRequest(http.MethodGet, "https://trusted.example.com/v1/jwks.json", nil)
	if err := prod.client.CheckRedirect(sameOriginRedir, []*http.Request{origReq}); err != nil {
		t.Fatalf("expected same-origin HTTPS redirect to be permitted by CheckRedirect, got %v", err)
	}

	// Direct IP-level SSRF table including IPv4-mapped IPv6 and NAT64 private embeddings.
	mustBlockedIPs := []string{
		"127.0.0.1", "127.255.255.254", "::1",
		"10.0.0.1", "172.16.0.1", "172.31.255.1", "192.168.0.1",
		"169.254.169.254", "169.254.0.1", "fe80::1",
		"fc00::1", "fd12:3456:789a::1",
		"0.0.0.0", "0.0.0.1", "::",
		"100.64.0.1", "224.0.0.1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
		"64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1",
	}
	for _, rawIP := range mustBlockedIPs {
		addr := netip.MustParseAddr(rawIP)
		if !isBlockedSSRFAddr(addr) {
			t.Fatalf("expected IP %s to be blocked by SSRF guard", rawIP)
		}
	}
	if isBlockedSSRFAddr(netip.MustParseAddr("93.184.216.34")) {
		t.Fatalf("public IPv4 93.184.216.34 must not be blocked")
	}

	// Verify untrusted Signature-Agent origins are NEVER fetched!
	var untrustedHits atomic.Int32
	untrustedSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		untrustedHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer untrustedSrv.Close()

	_, priv, _ := mustGenKey(t)
	testClient := newDirectoryClientForTest(untrustedSrv.Client(), false)

	req := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/siteverify", nil)
	req.Host = "captcha.wenpai.net"
	req.Header.Set(HeaderSignatureAgent, `"`+untrustedSrv.URL+`"`)
	if err := SignRFC9421Request(req, "ext_kid_1", priv, now, now.Add(time.Minute)); err != nil {
		t.Fatalf("SignRFC9421Request: %v", err)
	}

	res := testClient.VerifyFederatedRFC9421(
		context.Background(),
		req,
		"wy_pk_alpha",
		[]string{"https://trusted-agent.example.com", "partner.example.org"},
		now,
	)
	if res.Valid || res.Reason != "untrusted_directory" {
		t.Fatalf("expected untrusted_directory rejection, got %+v", res)
	}
	if untrustedHits.Load() != 0 {
		t.Fatalf("untrusted Signature-Agent triggered %d outbound HTTP request(s)!", untrustedHits.Load())
	}

	// Also ensure production NewDirectoryClient blocks loopback even when listed in trustedDirectories!
	loopbackRes := prod.VerifyFederatedRFC9421(
		context.Background(),
		req,
		"wy_pk_alpha",
		[]string{untrustedSrv.URL},
		now,
	)
	if loopbackRes.Valid || loopbackRes.Reason != "directory_fetch_failed" {
		t.Fatalf("expected production SSRF guard to fail loopback directory fetch, got %+v", loopbackRes)
	}
	if untrustedHits.Load() != 0 {
		t.Fatalf("production SSRF guard leaked outbound connection to loopback server!")
	}

	// Also verify http:// Signature-Agent is rejected when HTTPS is enforced.
	httpReq := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/siteverify", nil)
	httpReq.Host = "captcha.wenpai.net"
	httpReq.Header.Set(HeaderSignatureAgent, `"http://trusted-agent.example.com"`)
	_ = SignRFC9421Request(httpReq, "ext_kid_1", priv, now, now.Add(time.Minute))
	httpRes := testClient.VerifyFederatedRFC9421(
		context.Background(),
		httpReq,
		"wy_pk_alpha",
		[]string{"trusted-agent.example.com"},
		now,
	)
	if httpRes.Valid || httpRes.Reason != "invalid_format" {
		t.Fatalf("expected http:// Signature-Agent to fail with invalid_format, got %+v", httpRes)
	}
}

func TestFederatedRFC9421VerifyCacheControlAndKeyRotation(t *testing.T) {
	_, priv1, pub1B64 := mustGenKey(t)
	_, priv2, pub2B64 := mustGenKey(t)
	now := time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)

	var (
		mu         sync.Mutex
		activeKid  = "agent_k1"
		activePubX = pub1B64
		hits       atomic.Int32
	)

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != WellKnownSignaturesDirectoryPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		hits.Add(1)
		mu.Lock()
		kid := activeKid
		pubX := activePubX
		mu.Unlock()

		// Include non-Ed25519, missing-kid, and wrong-size entries to verify strict filtering.
		payload := map[string]any{
			"keys": []map[string]string{
				{"kty": "RSA", "crv": "", "kid": "ignore_rsa", "x": pubX},
				{"kty": "OKP", "crv": "X25519", "kid": "ignore_x25519", "x": pubX},
				{"kty": "OKP", "crv": "Ed25519", "kid": "", "x": pubX},
				{"kty": "OKP", "crv": "Ed25519", "kid": "ignore_short", "x": base64.RawURLEncoding.EncodeToString([]byte("short"))},
				{"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": pubX},
			},
		}
		w.Header().Set("Content-Type", ContentTypeSignaturesDirectory)
		w.Header().Set("Cache-Control", "public, max-age=120")
		_ = json.NewEncoder(w).Encode(payload)
	}))
	defer tlsSrv.Close()

	dc := newDirectoryClientForTest(tlsSrv.Client(), false)
	canonicalOrigin := strings.ToLower(tlsSrv.URL)

	buildSignedReq := func(kid string, priv ed25519.PrivateKey, ts time.Time) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/public/challenge/issue", nil)
		req.Host = "captcha.wenpai.net"
		req.Header.Set(HeaderSignatureAgent, `"`+tlsSrv.URL+`/agent-profile"`)
		if err := SignRFC9421Request(req, kid, priv, ts.Add(-5*time.Second), ts.Add(2*time.Minute)); err != nil {
			t.Fatalf("SignRFC9421Request: %v", err)
		}
		return req
	}

	// 1. Initial verification fetches JWKS once and verifies signature.
	req1 := buildSignedReq("agent_k1", priv1, now)
	res1 := dc.VerifyFederatedRFC9421(context.Background(), req1, "wy_pk_site1", []string{strings.ToUpper(tlsSrv.URL)}, now)
	if !res1.Valid || res1.PrincipalType != PrincipalVerifiedAgent ||
		res1.AgentID != canonicalOrigin || res1.KeyID != "agent_k1" ||
		res1.AuthMethod != AuthMethodRFC9421Federated || res1.Reason != "verified" {
		t.Fatalf("unexpected federated verify result: %+v", res1)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 directory HTTP hit, got %d", hits.Load())
	}

	// 2. Repeated concurrent verifications within max-age=120s hit memory cache (0 extra HTTP hits),
	// also exercising case-insensitive hostname matching ("127.0.0.1").
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := buildSignedReq("agent_k1", priv1, now.Add(45*time.Second))
			vr := dc.VerifyFederatedRFC9421(context.Background(), r, "wy_pk_site2", []string{"127.0.0.1"}, now.Add(45*time.Second))
			if !vr.Valid || vr.AuthMethod != AuthMethodRFC9421Federated || vr.AgentID != canonicalOrigin {
				t.Errorf("cached federated verify failed: %+v", vr)
			}
		}()
	}
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("expected cache to serve all 12 concurrent verifications with 1 total HTTP hit, got %d", hits.Load())
	}

	// 3. Rotate upstream directory key to agent_k2.
	mu.Lock()
	activeKid = "agent_k2"
	activePubX = pub2B64
	mu.Unlock()

	// Before TTL expiry (t + 119s), cache still holds agent_k1 without refetching.
	beforeExpiry := now.Add(119 * time.Second)
	stillCached := dc.VerifyFederatedRFC9421(context.Background(), buildSignedReq("agent_k1", priv1, beforeExpiry), "wy_pk_site1", []string{tlsSrv.URL}, beforeExpiry)
	if !stillCached.Valid || hits.Load() != 1 {
		t.Fatalf("expected cached key valid before TTL expiry with 1 hit, got res=%+v hits=%d", stillCached, hits.Load())
	}

	// 4. After TTL expiry (t + 121s), DirectoryClient refreshes JWKS, accepts rotated agent_k2,
	// and rejects retired agent_k1.
	afterExpiry := now.Add(121 * time.Second)
	rotatedRes := dc.VerifyFederatedRFC9421(context.Background(), buildSignedReq("agent_k2", priv2, afterExpiry), "wy_pk_site1", []string{tlsSrv.URL}, afterExpiry)
	if !rotatedRes.Valid || rotatedRes.KeyID != "agent_k2" || rotatedRes.AuthMethod != AuthMethodRFC9421Federated {
		t.Fatalf("expected rotated key agent_k2 to verify after TTL expiry, got %+v", rotatedRes)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected exactly 2 directory HTTP hits after TTL refresh, got %d", hits.Load())
	}

	retiredRes := dc.VerifyFederatedRFC9421(context.Background(), buildSignedReq("agent_k1", priv1, afterExpiry), "wy_pk_site1", []string{tlsSrv.URL}, afterExpiry)
	if retiredRes.Valid || retiredRes.Reason != "unknown_key" {
		t.Fatalf("expected retired key agent_k1 to fail with unknown_key, got %+v", retiredRes)
	}
}

func TestDirectoryClientLimitsClampingAndWellKnownBuilder(t *testing.T) {
	_, priv, pubB64 := mustGenKey(t)
	now := time.Date(2026, 12, 6, 3, 0, 0, 0, time.UTC)

	// Verify Cache-Control TTL clamping to [60s, 3600s] and default 300s.
	if got := parseCacheControlTTL(nil); got != 300*time.Second {
		t.Fatalf("default TTL = %v, want 300s", got)
	}
	if got := parseCacheControlTTL([]string{"max-age=5"}); got != 60*time.Second {
		t.Fatalf("min clamped TTL = %v, want 60s", got)
	}
	if got := parseCacheControlTTL([]string{"public, max-age=86400"}); got != 3600*time.Second {
		t.Fatalf("max clamped TTL = %v, want 3600s", got)
	}

	// Verify BuildSignaturesDirectoryDoc emits clean OKP Ed25519 JWKS and strips invalid keys.
	dirDoc := BuildSignaturesDirectoryDoc([]PublicKeyEntry{
		{KeyID: "wy_dir_k1", PublicKey: pubB64},
		{KeyID: "wy_dir_k1", PublicKey: pubB64}, // duplicate kid
		{KeyID: "wy_bad_priv", PublicKey: base64.RawURLEncoding.EncodeToString(priv)},
	})
	if bytes.Contains(dirDoc, []byte("wy_bad_priv")) {
		t.Fatalf("BuildSignaturesDirectoryDoc leaked non-32-byte key material")
	}

	// Verify 64 KiB response cap and redirect SSRF guard.
	oversizeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "oversize.example":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxDirectoryBodyBytes+10))
		default:
			w.Header().Set("Content-Type", ContentTypeSignaturesDirectory)
			_, _ = w.Write(dirDoc)
		}
	}))
	defer oversizeSrv.Close()

	// Route test client transport to oversizeSrv while exercising multi-origin bounded cache.
	tr := &http.Transport{
		DialContext: oversizeSrv.Client().Transport.(*http.Transport).DialContext,
	}
	// Point all custom hostnames to oversizeSrv's listener address.
	srvAddr := oversizeSrv.Listener.Addr().String()
	baseDialer := oversizeSrv.Client().Transport.(*http.Transport)
	_ = tr
	customClient := &http.Client{
		Timeout: time.Second,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			cloned := req.Clone(req.Context())
			cloned.URL.Scheme = "http"
			cloned.Host = req.URL.Host
			cloned.URL.Host = srvAddr
			return baseDialer.RoundTrip(cloned)
		}),
	}

	dc := newDirectoryClientForTest(customClient, true)
	if _, err := dc.FetchKeys(context.Background(), "http://oversize.example", now); err == nil {
		t.Fatalf("expected >64 KiB directory response to fail")
	}

	// Populate >256 origins and verify OOM-proof eviction caps len(cache) at maxOrigins (256).
	for i := 0; i < maxOrigins+40; i++ {
		origin := fmt.Sprintf("http://agent-%03d.example", i)
		keys, err := dc.FetchKeys(context.Background(), origin, now.Add(time.Duration(i)*time.Millisecond))
		if err != nil || len(keys) != 1 || keys[0].KeyID != "wy_dir_k1" {
			t.Fatalf("FetchKeys(%s) failed: keys=%+v err=%v", origin, keys, err)
		}
	}
	dc.mu.RLock()
	cacheLen := len(dc.cache)
	_, oldestPresent := dc.cache["http://agent-000.example"]
	_, newestPresent := dc.cache[fmt.Sprintf("http://agent-%03d.example", maxOrigins+39)]
	dc.mu.RUnlock()

	if cacheLen != maxOrigins {
		t.Fatalf("expected cache size capped at %d, got %d", maxOrigins, cacheLen)
	}
	if oldestPresent || !newestPresent {
		t.Fatalf("expected oldest origin evicted and newest retained: oldest=%v newest=%v", oldestPresent, newestPresent)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
