package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/adaptive"
	"github.com/wordyeah/wordyeah-captcha/internal/agentpass"
	"github.com/wordyeah/wordyeah-captcha/internal/config"
	"github.com/wordyeah/wordyeah-captcha/internal/controlplane"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
	"github.com/wordyeah/wordyeah-captcha/internal/metrics"
	"github.com/wordyeah/wordyeah-captcha/internal/store"
)

func newTestServer(t *testing.T, hmacSecret string, prevSecrets []string) (*Server, *store.MemoryStore) {
	t.Helper()
	cfg := &config.Config{
		Bind:                "127.0.0.1:0",
		HMACSecret:          hmacSecret,
		HMACPreviousSecrets: prevSecrets,
		TrustedProxies:      []string{"127.0.0.1", "::1"},
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "wy_altcha",
				Secret:             "sec_altcha",
				Provider:           wycrypto.ProviderAltcha,
				AllowedOrigins:     []string{"https://example.com", "*.example.org"},
				MaxNumber:          1000,
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 60,
			},
			{
				Sitekey:            "wy_cap",
				Secret:             "sec_cap",
				Provider:           wycrypto.ProviderCap,
				AllowedOrigins:     []string{"https://example.com"},
				MaxNumber:          1000,
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 60,
			},
		},
	}
	if err := cfg.Finalize(); err != nil {
		t.Fatalf("cfg.Finalize: %v", err)
	}
	kr, err := wycrypto.NewKeyRing(cfg.HMACSecret, cfg.HMACPreviousSecrets)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	ms := store.NewMemoryStore(time.Minute)
	srv := New(cfg, wycrypto.NewService(kr), ms, adaptive.NewLimiter(), metrics.NewRegistry())
	return srv, ms
}

func testSHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func solveAltchaChallenge(t *testing.T, ch map[string]any) string {
	t.Helper()
	salt := ch["salt"].(string)
	target := ch["challenge"].(string)
	maxNum := int(ch["maxnumber"].(float64))
	for n := 0; n <= maxNum; n++ {
		if testSHA256Hex(salt+strconv.Itoa(n)) == target {
			b, _ := json.Marshal(map[string]any{
				"algorithm": ch["algorithm"],
				"challenge": target,
				"number":    n,
				"salt":      salt,
				"signature": ch["signature"],
			})
			return base64.StdEncoding.EncodeToString(b)
		}
	}
	t.Fatalf("could not solve altcha")
	return ""
}

func solveCapChallenge(t *testing.T, ch map[string]any) string {
	t.Helper()
	token := ch["token"].(string)
	salt := ch["salt"].(string)
	diff := int(ch["difficulty"].(float64))
	prefix := strings.Repeat("0", diff)
	for nonce := 0; nonce < 1000000; nonce++ {
		if strings.HasPrefix(testSHA256Hex(token+":"+salt+":"+strconv.Itoa(nonce)), prefix) {
			b, _ := json.Marshal(map[string]any{
				"token":      token,
				"salt":       salt,
				"difficulty": diff,
				"expires_at": int64(ch["expires_at"].(float64)),
				"signature":  ch["signature"],
				"nonce":      nonce,
			})
			return base64.StdEncoding.EncodeToString(b)
		}
	}
	t.Fatalf("could not solve cap")
	return ""
}

func TestHealthReadyWidgetAndMetrics(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac", nil)
	defer ms.Close()

	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", path, rec.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		if body["status"] != "ok" || body["store"] != "memory" {
			t.Fatalf("unexpected %s body: %+v", path, body)
		}
	}

	for _, path := range []string{"/v1/public/widget.js", "/v1/widget.js"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "application/javascript") {
			t.Fatalf("GET %s failed: code=%d ct=%q", path, rec.Code, rec.Header().Get("Content-Type"))
		}
		if !strings.Contains(rec.Body.String(), "wordyeahChallenge") {
			t.Fatalf("widget body missing wordyeahChallenge")
		}
	}

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "wordyeah_challenges_issued_total") {
		t.Fatalf("metrics response invalid: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAltchaEndToEndTurnstileFormAndConcurrentReplay(t *testing.T) {
	srv, ms := newTestServer(t, "hmac-secret-1", nil)
	defer ms.Close()

	// Issue challenge
	issueReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_altcha"}`))
	issueReq.RemoteAddr = "127.0.0.1:12345"
	issueReq.Header.Set("Origin", "https://example.com")
	issueRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(issueRec, issueReq)
	if issueRec.Code != http.StatusOK {
		t.Fatalf("issue status=%d body=%s", issueRec.Code, issueRec.Body.String())
	}
	if issueRec.Header().Get("Access-Control-Allow-Origin") != "https://example.com" {
		t.Fatalf("missing CORS header")
	}

	var issued map[string]any
	if err := json.Unmarshal(issueRec.Body.Bytes(), &issued); err != nil {
		t.Fatalf("decode issue: %v", err)
	}
	tok := solveAltchaChallenge(t, issued["challenge"].(map[string]any))

	// Concurrent verification race against /v1/siteverify (form-urlencoded):
	// exactly ONE caller must succeed and all others must get timeout-or-duplicate.
	const workers = 12
	var successes atomic.Int32
	var replays atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			form := url.Values{}
			form.Set("secret", "sec_altcha")
			form.Set("response", tok)
			form.Set("remoteip", "203.0.113.5")
			req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("siteverify status=%d", rec.Code)
				return
			}
			var vr map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &vr); err != nil {
				t.Errorf("decode verify: %v", err)
				return
			}
			if vr["success"] == true {
				successes.Add(1)
			} else {
				codes := vr["error-codes"].([]any)
				if len(codes) == 1 && codes[0] == "timeout-or-duplicate" {
					replays.Add(1)
				}
			}
		}()
	}
	wg.Wait()

	if successes.Load() != 1 || replays.Load() != workers-1 {
		t.Fatalf("expected 1 success and %d replays, got successes=%d replays=%d", workers-1, successes.Load(), replays.Load())
	}
}

func TestCapEndToEndDegradeOriginCORSAndBodyLimit(t *testing.T) {
	srv, ms := newTestServer(t, "hmac-secret-cap", nil)
	defer ms.Close()

	// CORS preflight allowed vs blocked
	optReq := httptest.NewRequest(http.MethodOptions, "/v1/challenge", nil)
	optReq.Header.Set("Origin", "https://sub.example.org")
	optRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(optRec, optReq)
	if optRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 preflight, got %d", optRec.Code)
	}

	badOriginReq := httptest.NewRequest(http.MethodPost, "/v1/challenge", strings.NewReader(`{"sitekey":"wy_cap"}`))
	badOriginReq.Header.Set("Origin", "https://example.com@evil.test")
	badOriginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badOriginRec, badOriginReq)
	if badOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for spoofed origin, got %d", badOriginRec.Code)
	}

	// Body limit > 32KB rejected with 413
	huge := bytes.Repeat([]byte("a"), maxBodyBytes+10)
	bigReq := httptest.NewRequest(http.MethodPost, "/v1/challenge", bytes.NewReader(huge))
	bigRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bigRec, bigReq)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", bigRec.Code)
	}

	// Cap.js issue via /v1/challenge and verify via /v1/verify JSON
	issueReq := httptest.NewRequest(http.MethodPost, "/v1/challenge", strings.NewReader(`{"sitekey":"wy_cap"}`))
	issueReq.RemoteAddr = "198.51.100.7:1234"
	issueReq.Header.Set("Origin", "https://example.com")
	issueRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(issueRec, issueReq)
	if issueRec.Code != http.StatusOK {
		t.Fatalf("cap issue failed: %d %s", issueRec.Code, issueRec.Body.String())
	}
	var issued map[string]any
	_ = json.Unmarshal(issueRec.Body.Bytes(), &issued)
	capTok := solveCapChallenge(t, issued["challenge"].(map[string]any))

	verBody, _ := json.Marshal(map[string]any{"secret": "sec_cap", "token": capTok})
	verReq := httptest.NewRequest(http.MethodPost, "/v1/verify", bytes.NewReader(verBody))
	verReq.Header.Set("Content-Type", "application/json")
	verRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verRec, verReq)
	var vr map[string]any
	_ = json.Unmarshal(verRec.Body.Bytes(), &vr)
	if vr["success"] != true || vr["provider"] != wycrypto.ProviderCap {
		t.Fatalf("cap verify failed: %+v", vr)
	}

	// Degrade endpoint returns 202 and increments metric
	degReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/degrade", strings.NewReader(`{"sitekey":"wy_cap","reason":"wasm_timeout"}`))
	degReq.Header.Set("Origin", "https://example.com")
	degRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(degRec, degReq)
	if degRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 degrade, got %d", degRec.Code)
	}
}

func TestPassiveRiskEscalationHTTPIntegration(t *testing.T) {
	srv, ms := newTestServer(t, "hmac-risk-test", nil)
	defer ms.Close()

	issue := func(remoteAddr string, headers map[string]string) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_altcha"}`))
		req.RemoteAddr = remoteAddr
		req.Header.Set("Origin", "https://example.com")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "application/json, */*")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		for k, v := range headers {
			if v == "" {
				req.Header.Del(k)
			} else {
				req.Header.Set(k, v)
			}
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("issue status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode issue: %v", err)
		}
		return rec, out
	}

	// 1. Normal browser request stays at baseline (normal tier, maxnumber=1000).
	recNorm, bodyNorm := issue("198.51.100.10:50001", nil)
	if got := recNorm.Header().Get(adaptive.HeaderRiskTier); got != string(adaptive.RiskTierNormal) {
		t.Fatalf("normal request expected %s=normal, got %q", adaptive.HeaderRiskTier, got)
	}
	chNorm := bodyNorm["challenge"].(map[string]any)
	if int(chNorm["maxnumber"].(float64)) != 1000 || int(bodyNorm["escalation_tier"].(float64)) != 0 {
		t.Fatalf("normal request expected baseline maxnumber=1000 tier=0, got max=%v tier=%v", chNorm["maxnumber"], bodyNorm["escalation_tier"])
	}

	// 2. Untrusted client spoofing X-WordYeah-Risk-Score: 99 and ASN risk MUST be ignored.
	recSpoof, bodySpoof := issue("198.51.100.11:50002", map[string]string{
		adaptive.HeaderRiskScore: "99",
		adaptive.HeaderASNRisk:   "high",
	})
	if got := recSpoof.Header().Get(adaptive.HeaderRiskTier); got != string(adaptive.RiskTierNormal) {
		t.Fatalf("spoofed headers from untrusted peer must be ignored, got tier=%q", got)
	}
	chSpoof := bodySpoof["challenge"].(map[string]any)
	if int(chSpoof["maxnumber"].(float64)) != 1000 || int(bodySpoof["escalation_tier"].(float64)) != 0 {
		t.Fatalf("spoofed request should stay at baseline, got max=%v tier=%v", chSpoof["maxnumber"], bodySpoof["escalation_tier"])
	}

	// 3. Trusted proxy (127.0.0.1) injecting edge risk score escalates without blocking.
	recTrustedElev, bodyTrustedElev := issue("127.0.0.1:50003", map[string]string{
		"X-Forwarded-For":        "203.0.113.20",
		adaptive.HeaderRiskScore: "50",
	})
	if got := recTrustedElev.Header().Get(adaptive.HeaderRiskTier); got != string(adaptive.RiskTierElevated) {
		t.Fatalf("trusted proxy score=50 expected elevated, got %q", got)
	}
	chTrustedElev := bodyTrustedElev["challenge"].(map[string]any)
	if int(chTrustedElev["maxnumber"].(float64)) != adaptive.RiskElevatedMaxNumber || int(bodyTrustedElev["escalation_tier"].(float64)) != 1 {
		t.Fatalf("trusted proxy elevated expected max=%d tier=1, got max=%v tier=%v", adaptive.RiskElevatedMaxNumber, chTrustedElev["maxnumber"], bodyTrustedElev["escalation_tier"])
	}

	recTrustedHigh, bodyTrustedHigh := issue("127.0.0.1:50004", map[string]string{
		"X-Forwarded-For":        "203.0.113.21",
		adaptive.HeaderRiskScore: "85",
	})
	if got := recTrustedHigh.Header().Get(adaptive.HeaderRiskTier); got != string(adaptive.RiskTierHigh) {
		t.Fatalf("trusted proxy score=85 expected high, got %q", got)
	}
	chTrustedHigh := bodyTrustedHigh["challenge"].(map[string]any)
	if int(chTrustedHigh["maxnumber"].(float64)) != adaptive.RiskHighMaxNumber || int(bodyTrustedHigh["escalation_tier"].(float64)) != 2 {
		t.Fatalf("trusted proxy high expected max=%d tier=2, got max=%v tier=%v", adaptive.RiskHighMaxNumber, chTrustedHigh["maxnumber"], bodyTrustedHigh["escalation_tier"])
	}

	// 4. Headless UA escalates PoW difficulty and never blocks (HTTP 200).
	recHeadless, bodyHeadless := issue("198.51.100.12:50005", map[string]string{
		"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/130.0.0.0 Safari/537.36",
	})
	if got := recHeadless.Header().Get(adaptive.HeaderRiskTier); got != string(adaptive.RiskTierElevated) {
		t.Fatalf("headless UA expected elevated, got %q", got)
	}
	chHeadless := bodyHeadless["challenge"].(map[string]any)
	if int(chHeadless["maxnumber"].(float64)) != adaptive.RiskElevatedMaxNumber {
		t.Fatalf("headless UA expected max=%d, got %v", adaptive.RiskElevatedMaxNumber, chHeadless["maxnumber"])
	}

	// 5. Burst escalation for a single normal browser IP: 4th -> elevated, 7th -> high.
	for i := 1; i <= 7; i++ {
		recBurst, bodyBurst := issue("198.51.100.99:51000", nil)
		tier := recBurst.Header().Get(adaptive.HeaderRiskTier)
		ch := bodyBurst["challenge"].(map[string]any)
		maxNum := int(ch["maxnumber"].(float64))
		switch {
		case i <= 3 && (tier != string(adaptive.RiskTierNormal) || maxNum != 1000):
			t.Fatalf("burst req %d expected normal/1000, got %s/%d", i, tier, maxNum)
		case i >= 4 && i <= 6 && (tier != string(adaptive.RiskTierElevated) || maxNum != adaptive.RiskElevatedMaxNumber):
			t.Fatalf("burst req %d expected elevated/%d, got %s/%d", i, adaptive.RiskElevatedMaxNumber, tier, maxNum)
		case i == 7 && (tier != string(adaptive.RiskTierHigh) || maxNum != adaptive.RiskHighMaxNumber):
			t.Fatalf("burst req %d expected high/%d, got %s/%d", i, adaptive.RiskHighMaxNumber, tier, maxNum)
		}
	}
}

type toggleFailStore struct {
	*store.MemoryStore
	fail atomic.Bool
}

func (s *toggleFailStore) Consume(ctx context.Context, k string, ttl time.Duration) (bool, error) {
	if s.fail.Load() {
		return false, errors.New("primary down")
	}
	return s.MemoryStore.Consume(ctx, k, ttl)
}
func (s *toggleFailStore) Name() string { return "redis" }
func TestMetricsPrometheusExpansion(t *testing.T) {
	srv, ms := newTestServer(t, "hmac-metrics-exp", nil)
	primary := &toggleFailStore{MemoryStore: store.NewMemoryStore(time.Minute)}
	srv.store = store.NewResilientStore(primary, ms, time.Minute)
	defer srv.store.Close()
	issueTok := func(addr string, hdr http.Header) string {
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_altcha"}`))
		req.RemoteAddr, req.Header = addr, hdr
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return solveAltchaChallenge(t, out["challenge"].(map[string]any))
	}
	doVerify := func(secret, resp string) {
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(url.Values{"secret": {secret}, "response": {resp}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
	}
	baseHdr := http.Header{"Origin": {"https://example.com"}, "User-Agent": {"Mozilla/5.0 Chrome/131.0"}, "Accept": {"application/json"}, "Accept-Language": {"en-US"}}
	elevHdr := http.Header{"Origin": {"https://example.com"}, "User-Agent": {"Mozilla/5.0 Chrome/131.0"}, "Accept": {"application/json"}, "Accept-Language": {"en-US"}, "X-Forwarded-For": {"203.0.113.30"}, http.CanonicalHeaderKey(adaptive.HeaderRiskScore): {"50"}}
	tok := issueTok("198.51.100.30:1001", baseHdr)
	_ = issueTok("127.0.0.1:1002", elevHdr)
	for _, tc := range [][2]string{{"sec_altcha", tok}, {"sec_altcha", tok}, {"wrong_secret", tok}} {
		doVerify(tc[0], tc[1])
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{`wordyeah_issue_risk_tier_total{tier="normal"} 1`, `wordyeah_issue_risk_tier_total{tier="elevated"} 1`, `wordyeah_verify_result_total{result="ok"} 1`, `wordyeah_verify_result_total{result="replay"} 1`, `wordyeah_verify_result_total{result="invalid"} 1`, `wordyeah_request_duration_ms_count{endpoint="issue"} 2`, `wordyeah_request_duration_ms_count{endpoint="verify"} 3`, "wordyeah_store_degraded 0"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("missing %q in /metrics", want)
		}
	}
	primary.fail.Store(true)
	doVerify("sec_altcha", issueTok("198.51.100.31:1003", baseHdr))
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "wordyeah_store_degraded 1") {
		t.Fatalf("expected wordyeah_store_degraded 1 after failover")
	}
}

func TestCrossSiteTokenIsolationRejected(t *testing.T) {
	cfg := &config.Config{
		Bind:           "127.0.0.1:0",
		HMACSecret:     "hmac-cross-site-isolation",
		TrustedProxies: []string{"127.0.0.1", "::1"},
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "sitekey_A",
				Secret:             "secret_A_long_value",
				Provider:           wycrypto.ProviderAltcha,
				AllowedOrigins:     []string{"https://site-a.example"},
				MaxNumber:          1000,
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 60,
			},
			{
				Sitekey:            "sitekey_B",
				Secret:             "secret_B_long_value",
				Provider:           wycrypto.ProviderAltcha,
				AllowedOrigins:     []string{"https://site-b.example"},
				MaxNumber:          1000,
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 60,
			},
			{
				Sitekey:            "sitekey_C_cap",
				Secret:             "secret_C_cap_value",
				Provider:           wycrypto.ProviderCap,
				AllowedOrigins:     []string{"https://site-c.example"},
				MaxNumber:          1000,
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 60,
			},
		},
	}
	if err := cfg.Finalize(); err != nil {
		t.Fatalf("cfg.Finalize: %v", err)
	}
	kr, err := wycrypto.NewKeyRing(cfg.HMACSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	ms := store.NewMemoryStore(time.Minute)
	defer ms.Close()
	srv := New(cfg, wycrypto.NewService(kr), ms, adaptive.NewLimiter(), metrics.NewRegistry())

	issue := func(sitekey, origin string) map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"`+sitekey+`"}`))
		req.RemoteAddr = "198.51.100.40:4444"
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("issue %s status=%d body=%s", sitekey, rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode issue: %v", err)
		}
		return out["challenge"].(map[string]any)
	}

	verifyForm := func(secret, token string) map[string]any {
		t.Helper()
		form := url.Values{"secret": {secret}, "response": {token}}
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("verify status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode verify: %v", err)
		}
		return out
	}

	// 1. ALTCHA token from sitekey_A must be rejected when submitted with secret_B.
	tokA := solveAltchaChallenge(t, issue("sitekey_A", "https://site-a.example"))
	vrCross := verifyForm("secret_B_long_value", tokA)
	if vrCross["success"] != false || vrCross["reason"] != "sitekey_mismatch" {
		t.Fatalf("expected sitekey_mismatch for sitekey_A token + secret_B, got %+v", vrCross)
	}
	// The rejected cross-site attempt must not burn sitekey_A's token.
	vrValidA := verifyForm("secret_A_long_value", tokA)
	if vrValidA["success"] != true {
		t.Fatalf("expected sitekey_A token to remain valid for secret_A, got %+v", vrValidA)
	}

	// 2. Cap.js token from sitekey_C_cap must be rejected when submitted with secret_A.
	tokC := solveCapChallenge(t, issue("sitekey_C_cap", "https://site-c.example"))
	vrCapCross := verifyForm("secret_A_long_value", tokC)
	if vrCapCross["success"] != false || vrCapCross["reason"] != "sitekey_mismatch" {
		t.Fatalf("expected sitekey_mismatch for cap token + secret_A, got %+v", vrCapCross)
	}
	vrValidC := verifyForm("secret_C_cap_value", tokC)
	if vrValidC["success"] != true {
		t.Fatalf("expected cap token to remain valid for secret_C_cap, got %+v", vrValidC)
	}
}

func TestRedTeamReplayOversizedAndOriginHardening(t *testing.T) {
	srv, ms := newTestServer(t, "hmac-redteam", nil)
	defer ms.Close()

	// 1. Duplicate token replay: first verify succeeds, second returns replay error.
	issueReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_altcha"}`))
	issueReq.RemoteAddr = "198.51.100.50:5555"
	issueReq.Header.Set("Origin", "https://example.com")
	issueRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(issueRec, issueReq)
	if issueRec.Code != http.StatusOK {
		t.Fatalf("issue status=%d", issueRec.Code)
	}
	var issued map[string]any
	_ = json.Unmarshal(issueRec.Body.Bytes(), &issued)
	tok := solveAltchaChallenge(t, issued["challenge"].(map[string]any))

	doVerify := func() map[string]any {
		body, _ := json.Marshal(map[string]any{"secret": "sec_altcha", "token": tok})
		req := httptest.NewRequest(http.MethodPost, "/v1/verify", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}

	first := doVerify()
	if first["success"] != true {
		t.Fatalf("first verify expected success=true, got %+v", first)
	}
	second := doVerify()
	if second["success"] != false || second["reason"] != "challenge_replayed_or_unknown" {
		t.Fatalf("second verify expected replay rejection, got %+v", second)
	}
	codes, _ := second["error-codes"].([]any)
	if len(codes) != 1 || codes[0] != "timeout-or-duplicate" {
		t.Fatalf("second verify expected timeout-or-duplicate, got %+v", codes)
	}

	// 2. Oversized body (>32 KB) rejected with 413 on both issue and siteverify.
	oversized := bytes.Repeat([]byte("x"), maxBodyBytes+64)
	for _, endpoint := range []string{"/v1/public/challenge/issue", "/v1/siteverify"} {
		req := httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(oversized))
		req.Header.Set("Origin", "https://example.com")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("POST %s oversized body expected 413, got %d", endpoint, rec.Code)
		}
	}

	// 3. Strict Origin anti-harvesting guard (Origin: null, evil subdomain, missing headers).
	badCases := []struct {
		name    string
		origin  string
		referer string
	}{
		{"null_origin", "null", ""},
		{"null_origin_with_valid_referer", "null", "https://example.com/form"},
		{"evil_subdomain_suffix", "https://example.com.evil.com", ""},
		{"evil_wildcard_concat", "https://evilexample.org", ""},
		{"userinfo_spoof", "https://example.com@evil.com", ""},
		{"missing_origin_and_referer", "", ""},
		{"forged_referer_only", "", "https://example.com.evil.com/page"},
	}
	for _, tc := range badCases {
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_altcha"}`))
		req.RemoteAddr = "198.51.100.51:5555"
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.referer != "" {
			req.Header.Set("Referer", tc.referer)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("case %s expected 403, got %d body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Preflight OPTIONS with null or evil subdomain Origin must return 403.
	for _, badOrigin := range []string{"null", "https://example.com.evil.com"} {
		req := httptest.NewRequest(http.MethodOptions, "/v1/public/challenge/issue", nil)
		req.Header.Set("Origin", badOrigin)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("OPTIONS origin=%q expected 403, got %d", badOrigin, rec.Code)
		}
	}
}

func TestWidgetJSGzipAndETag304(t *testing.T) {
	srv, ms := newTestServer(t, "hmac-widget-gzip", nil)
	defer ms.Close()

	// 1. Request with Accept-Encoding: gzip receives pre-compressed gzip + ETag + Vary.
	reqGz := httptest.NewRequest(http.MethodGet, "/v1/public/widget.js", nil)
	reqGz.Header.Set("Accept-Encoding", "br, gzip, deflate")
	recGz := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recGz, reqGz)
	if recGz.Code != http.StatusOK {
		t.Fatalf("gzip widget status = %d", recGz.Code)
	}
	if recGz.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip, got %q", recGz.Header().Get("Content-Encoding"))
	}
	if recGz.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatalf("expected Vary: Accept-Encoding, got %q", recGz.Header().Get("Vary"))
	}
	etag := recGz.Header().Get("ETag")
	if etag == "" {
		t.Fatalf("expected non-empty ETag header")
	}

	zr, err := gzip.NewReader(bytes.NewReader(recGz.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer zr.Close()
	decompressed, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read gzip body: %v", err)
	}
	if !strings.Contains(string(decompressed), "wordyeahChallenge") {
		t.Fatalf("decompressed widget missing wordyeahChallenge")
	}

	// 2. Conditional GET with matching ETag (exact and weak) returns 304 Not Modified.
	for _, inm := range []string{etag, "W/" + etag, `"other", ` + etag} {
		req304 := httptest.NewRequest(http.MethodGet, "/v1/public/widget.js", nil)
		req304.Header.Set("Accept-Encoding", "gzip")
		req304.Header.Set("If-None-Match", inm)
		rec304 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec304, req304)
		if rec304.Code != http.StatusNotModified {
			t.Fatalf("If-None-Match=%q expected 304, got %d", inm, rec304.Code)
		}
		if rec304.Body.Len() != 0 {
			t.Fatalf("304 response must have empty body, got %d bytes", rec304.Body.Len())
		}
	}

	// 3. Accept-Encoding: gzip;q=0 returns uncompressed JS.
	reqRaw := httptest.NewRequest(http.MethodGet, "/v1/public/widget.js", nil)
	reqRaw.Header.Set("Accept-Encoding", "gzip;q=0")
	recRaw := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRaw, reqRaw)
	if recRaw.Code != http.StatusOK || recRaw.Header().Get("Content-Encoding") != "" {
		t.Fatalf("gzip;q=0 expected plain 200, got code=%d ce=%q", recRaw.Code, recRaw.Header().Get("Content-Encoding"))
	}
	if !bytes.Equal(recRaw.Body.Bytes(), decompressed) {
		t.Fatalf("raw widget body mismatch vs decompressed gzip body")
	}

	// 4. HEAD with gzip returns 200, Content-Encoding: gzip, and empty body.
	reqHead := httptest.NewRequest(http.MethodHead, "/v1/public/widget.js", nil)
	reqHead.Header.Set("Accept-Encoding", "gzip")
	recHead := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recHead, reqHead)
	if recHead.Code != http.StatusOK || recHead.Header().Get("Content-Encoding") != "gzip" || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD gzip failed: code=%d ce=%q len=%d", recHead.Code, recHead.Header().Get("Content-Encoding"), recHead.Body.Len())
	}
}

func solvePowV2Challenge(t testing.TB, ch map[string]any) string {
	t.Helper()
	salt := ch["salt"].(string)
	count := int(ch["count"].(float64))
	subMax := int(ch["submax"].(float64))
	rawChallenges := ch["challenges"].([]any)
	if len(rawChallenges) != count {
		t.Fatalf("pow-v2 challenges len=%d want %d", len(rawChallenges), count)
	}
	challenges := make([]string, count)
	solutions := make([]int, count)
	for i := 0; i < count; i++ {
		target := rawChallenges[i].(string)
		challenges[i] = target
		solved := false
		prefix := salt + ":" + strconv.Itoa(i) + ":"
		for sol := 0; sol <= subMax; sol++ {
			if testSHA256Hex(prefix+strconv.Itoa(sol)) == target {
				solutions[i] = sol
				solved = true
				break
			}
		}
		if !solved {
			t.Fatalf("could not solve pow-v2 sub-puzzle %d (submax=%d)", i, subMax)
		}
	}
	b, err := json.Marshal(map[string]any{
		"algorithm":  ch["algorithm"],
		"provider":   wycrypto.ProviderPowV2,
		"version":    2,
		"salt":       salt,
		"count":      count,
		"submax":     subMax,
		"challenges": challenges,
		"solutions":  solutions,
		"signature":  ch["signature"],
	})
	if err != nil {
		t.Fatalf("marshal pow-v2 token: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestHTTPPowV2IssueAndVerify(t *testing.T) {
	cfg := &config.Config{
		Bind:           "127.0.0.1:0",
		HMACSecret:     "hmac-pow-v2-http-test",
		TrustedProxies: []string{"127.0.0.1", "::1"},
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "wy_pow_v2",
				Secret:             "sec_pow_v2",
				Provider:           wycrypto.ProviderPowV2,
				AllowedOrigins:     []string{"https://example.com"},
				MaxNumber:          1000,
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 60,
			},
			{
				Sitekey:            "wy_other",
				Secret:             "sec_other",
				Provider:           wycrypto.ProviderPowV2,
				AllowedOrigins:     []string{"https://other.example"},
				MaxNumber:          1000,
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 60,
			},
		},
	}
	if err := cfg.Finalize(); err != nil {
		t.Fatalf("cfg.Finalize: %v", err)
	}
	kr, err := wycrypto.NewKeyRing(cfg.HMACSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	ms := store.NewMemoryStore(time.Minute)
	defer ms.Close()
	srv := New(cfg, wycrypto.NewService(kr), ms, adaptive.NewLimiter(), metrics.NewRegistry())

	issuePowV2 := func() map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_pow_v2"}`))
		req.RemoteAddr = "198.51.100.70:44321"
		req.Header.Set("Origin", "https://example.com")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "application/json, */*")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("pow-v2 issue status=%d body=%s", rec.Code, rec.Body.String())
		}
		if cl := rec.Header().Get("Content-Length"); cl != strconv.Itoa(rec.Body.Len()) {
			t.Fatalf("pow-v2 issue Content-Length=%q want %d", cl, rec.Body.Len())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode pow-v2 issue: %v", err)
		}
		if out["provider"] != wycrypto.ProviderPowV2 {
			t.Fatalf("expected provider=%s, got %v", wycrypto.ProviderPowV2, out["provider"])
		}
		return out
	}

	// 1. Issue & solve all K sub-puzzles.
	issued := issuePowV2()
	ch := issued["challenge"].(map[string]any)
	if int(ch["count"].(float64)) != 4 {
		t.Fatalf("expected count=4 sub-puzzles, got %v", ch["count"])
	}
	tok := solvePowV2Challenge(t, ch)

	// 2. Cross-site attempt with wy_other secret must be rejected without burning the token.
	crossForm := url.Values{"secret": {"sec_other"}, "response": {tok}}
	crossReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(crossForm.Encode()))
	crossReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	crossRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(crossRec, crossReq)
	var crossRes map[string]any
	_ = json.Unmarshal(crossRec.Body.Bytes(), &crossRes)
	if crossRes["success"] != false || crossRes["reason"] != "sitekey_mismatch" {
		t.Fatalf("expected sitekey_mismatch for cross-site pow-v2 token, got %+v", crossRes)
	}

	// 3. First /v1/siteverify (form-urlencoded) must succeed.
	form := url.Values{"secret": {"sec_pow_v2"}, "response": {tok}}
	verReq1 := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(form.Encode()))
	verReq1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	verRec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verRec1, verReq1)
	if verRec1.Code != http.StatusOK {
		t.Fatalf("pow-v2 verify 1 status=%d body=%s", verRec1.Code, verRec1.Body.String())
	}
	if cl := verRec1.Header().Get("Content-Length"); cl != strconv.Itoa(verRec1.Body.Len()) {
		t.Fatalf("pow-v2 verify Content-Length=%q want %d", cl, verRec1.Body.Len())
	}
	var vr1 map[string]any
	if err := json.Unmarshal(verRec1.Body.Bytes(), &vr1); err != nil {
		t.Fatalf("decode pow-v2 verify 1: %v", err)
	}
	if vr1["success"] != true || vr1["provider"] != wycrypto.ProviderPowV2 {
		t.Fatalf("pow-v2 verify 1 expected success=true provider=%s, got %+v", wycrypto.ProviderPowV2, vr1)
	}

	// 4. Second /v1/siteverify with the same token must be rejected as replay.
	verReq2 := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(form.Encode()))
	verReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	verRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verRec2, verReq2)
	var vr2 map[string]any
	if err := json.Unmarshal(verRec2.Body.Bytes(), &vr2); err != nil {
		t.Fatalf("decode pow-v2 verify 2: %v", err)
	}
	if vr2["success"] != false || vr2["reason"] != "challenge_replayed_or_unknown" {
		t.Fatalf("pow-v2 replay expected challenge_replayed_or_unknown, got %+v", vr2)
	}
	codes, _ := vr2["error-codes"].([]any)
	if len(codes) != 1 || codes[0] != "timeout-or-duplicate" {
		t.Fatalf("pow-v2 replay expected [timeout-or-duplicate], got %+v", codes)
	}

	// 5. JSON verify using captcha_token alias also works end-to-end.
	issued2 := issuePowV2()
	tok2 := solvePowV2Challenge(t, issued2["challenge"].(map[string]any))
	jsonBody, _ := json.Marshal(map[string]any{
		"secret":          "sec_pow_v2",
		"captcha_token":   tok2,
		"remoteip":        "203.0.113.9",
		"idempotency_key": "idem-pow-v2-1",
	})
	verReq3 := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(jsonBody))
	verReq3.Header.Set("Content-Type", "application/json")
	verRec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verRec3, verReq3)
	var vr3 map[string]any
	_ = json.Unmarshal(verRec3.Body.Bytes(), &vr3)
	if vr3["success"] != true || vr3["provider"] != wycrypto.ProviderPowV2 {
		t.Fatalf("pow-v2 JSON verify expected success=true, got %+v", vr3)
	}
}

type benchNoopReplayStore struct{}

func (benchNoopReplayStore) Consume(context.Context, string, time.Duration) (bool, error) {
	return true, nil
}
func (benchNoopReplayStore) Ping(context.Context) error { return nil }
func (benchNoopReplayStore) Name() string               { return "noop" }
func (benchNoopReplayStore) Close() error               { return nil }

func newBenchServer(b *testing.B) *Server {
	b.Helper()
	cfg := &config.Config{
		Bind:           "127.0.0.1:0",
		HMACSecret:     "bench-hmac-secret-key",
		TrustedProxies: []string{"127.0.0.1", "::1"},
		IPWhitelist:    []string{"127.0.0.1"},
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "wy_bench",
				Secret:             "sec_bench",
				Provider:           wycrypto.ProviderAltcha,
				AllowedOrigins:     []string{"https://example.com"},
				MaxNumber:          1000,
				Difficulty:         2,
				TTLSeconds:         300,
				RateLimitPerMinute: 1000000,
			},
		},
	}
	if err := cfg.Finalize(); err != nil {
		b.Fatalf("cfg.Finalize: %v", err)
	}
	kr, err := wycrypto.NewKeyRing(cfg.HMACSecret, nil)
	if err != nil {
		b.Fatalf("NewKeyRing: %v", err)
	}
	return New(cfg, wycrypto.NewService(kr), benchNoopReplayStore{}, adaptive.NewLimiter(), metrics.NewRegistry())
}

func BenchmarkHTTPIssue(b *testing.B) {
	srv := newBenchServer(b)
	handler := srv.Handler()
	payload := []byte(`{"sitekey":"wy_bench"}`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", bytes.NewReader(payload))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Origin", "https://example.com")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("issue status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkHTTPVerify(b *testing.B) {
	srv := newBenchServer(b)
	handler := srv.Handler()

	// Issue and solve one challenge upfront.
	issueReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_bench"}`))
	issueReq.RemoteAddr = "127.0.0.1:12345"
	issueReq.Header.Set("Origin", "https://example.com")
	issueRec := httptest.NewRecorder()
	handler.ServeHTTP(issueRec, issueReq)
	if issueRec.Code != http.StatusOK {
		b.Fatalf("bench setup issue failed: %d", issueRec.Code)
	}
	var issued map[string]any
	if err := json.Unmarshal(issueRec.Body.Bytes(), &issued); err != nil {
		b.Fatalf("bench setup decode: %v", err)
	}
	ch := issued["challenge"].(map[string]any)
	salt := ch["salt"].(string)
	target := ch["challenge"].(string)
	maxNum := int(ch["maxnumber"].(float64))
	var tok string
	for n := 0; n <= maxNum; n++ {
		if testSHA256Hex(salt+strconv.Itoa(n)) == target {
			raw, _ := json.Marshal(map[string]any{
				"algorithm": ch["algorithm"],
				"challenge": target,
				"number":    n,
				"salt":      salt,
				"signature": ch["signature"],
			})
			tok = base64.StdEncoding.EncodeToString(raw)
			break
		}
	}
	if tok == "" {
		b.Fatalf("bench setup could not solve altcha")
	}

	jsonBody, _ := json.Marshal(map[string]any{
		"secret":   "sec_bench",
		"response": tok,
		"remoteip": "203.0.113.5",
	})
	formBody := []byte(url.Values{"secret": {"sec_bench"}, "response": {tok}, "remoteip": {"203.0.113.5"}}.Encode())

	b.Run("JSON", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(jsonBody))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("verify JSON status=%d body=%s", rec.Code, rec.Body.String())
			}
		}
	})

	b.Run("Form", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(formBody))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("verify Form status=%d body=%s", rec.Code, rec.Body.String())
			}
		}
	})
}

func TestWellKnownAgentDiscoveryDoc(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac-wellknown", nil)
	defer ms.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	privB64 := base64.RawURLEncoding.EncodeToString(priv)

	rt, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      7,
		Sitekeys:      srv.cfg.Sitekeys,
		AgentPublicKeys: []agentpass.PublicKeyEntry{
			{
				KeyID:           "edge-ed25519-k1",
				PublicKey:       pubB64,
				AgentID:         "agt_verifier",
				AllowedSitekeys: []string{"*"},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(rt)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/wordyeah-agent.json", nil)
	req.Host = "edge.wordyeah.test"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /.well-known/wordyeah-agent.json status=%d body=%s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=300" {
		t.Fatalf("unexpected Cache-Control: %q", cc)
	}
	rawBody := rec.Body.String()
	if strings.Contains(rawBody, privB64) || strings.Contains(rawBody, `"d"`) {
		t.Fatalf("well-known document leaked private key material")
	}

	var doc struct {
		SchemaVersion string   `json:"schema_version"`
		Service       string   `json:"service"`
		AuthMethods   []string `json:"auth_methods"`
		PoWProtocols  []string `json:"pow_protocols"`
		Endpoints     struct {
			Issue      string `json:"issue"`
			SiteVerify string `json:"siteverify"`
			Widget     string `json:"widget"`
		} `json:"endpoints"`
		PublicKeys []struct {
			KeyID string `json:"kid"`
			Kty   string `json:"kty"`
			Crv   string `json:"crv"`
			X     string `json:"x"`
		} `json:"public_keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal well-known doc: %v", err)
	}
	if doc.Service != "wordyeah-captcha" || len(doc.AuthMethods) < 2 || len(doc.PoWProtocols) < 2 {
		t.Fatalf("unexpected well-known metadata: %+v", doc)
	}
	if doc.Endpoints.SiteVerify != "https://edge.wordyeah.test/v1/siteverify" {
		t.Fatalf("unexpected derived endpoint: %q", doc.Endpoints.SiteVerify)
	}
	if len(doc.PublicKeys) != 1 || doc.PublicKeys[0].KeyID != "edge-ed25519-k1" ||
		doc.PublicKeys[0].Kty != "OKP" || doc.PublicKeys[0].Crv != "Ed25519" || doc.PublicKeys[0].X != pubB64 {
		t.Fatalf("unexpected JWKS public_keys: %+v", doc.PublicKeys)
	}

	// HEAD must return 200 with empty body.
	headReq := httptest.NewRequest(http.MethodHead, "/.well-known/wordyeah-agent.json", nil)
	headReq.Host = ""
	headRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD well-known failed: code=%d len=%d", headRec.Code, headRec.Body.Len())
	}

	// Empty Host falls back to https://captcha.wenpai.net.
	fbReq := httptest.NewRequest(http.MethodGet, "/.well-known/wordyeah-agent.json", nil)
	fbReq.Host = ""
	fbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(fbRec, fbReq)
	if !strings.Contains(fbRec.Body.String(), "https://captcha.wenpai.net/v1/siteverify") {
		t.Fatalf("expected fallback base URL in well-known doc: %s", fbRec.Body.String())
	}
}

func TestSiteVerifyAgentPassportAndRFC9421EndToEnd(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac-agent-e2e", nil)
	defer ms.Close()

	fixedNow := time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedNow }

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	validPassport, err := agentpass.SignPassport(priv, agentpass.PassportClaims{
		Version:         1,
		KeyID:           "agent-k1",
		JTI:             "jti_ok_001",
		AgentID:         "agt_research_bot",
		AllowedSitekeys: []string{"wy_allow", "wy_pow_only", "wy_block"},
		QPSLimit:        50,
		IssuedAt:        fixedNow.Add(-time.Minute).Unix(),
		ExpiresAt:       fixedNow.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignPassport valid: %v", err)
	}

	revokedPassport, err := agentpass.SignPassport(priv, agentpass.PassportClaims{
		Version:         1,
		KeyID:           "agent-k1",
		JTI:             "jti_revoked_999",
		AgentID:         "agt_research_bot",
		AllowedSitekeys: []string{"wy_allow"},
		IssuedAt:        fixedNow.Add(-time.Minute).Unix(),
		ExpiresAt:       fixedNow.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignPassport revoked: %v", err)
	}

	// 0. Unconfigured verifier (standalone NewStaticState without agent keys) returns agent_verifier_unconfigured.
	{
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(`{"secret":"sec_altcha"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(agentpass.HeaderAgentPass, validPassport)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var resp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode unconfigured resp: %v", err)
		}
		if resp.Success || resp.Reason != "agent_verifier_unconfigured" || resp.PrincipalType != "unknown_bot" {
			t.Fatalf("expected agent_verifier_unconfigured, got %+v", resp)
		}
	}

	// Load RuntimeState with three policies and pre-built Ed25519 verifier.
	rt, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      10,
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:        "wy_allow",
				Secret:         "sec_allow",
				Provider:       wycrypto.ProviderAltcha,
				AllowedOrigins: []string{"https://example.com"},
				MaxNumber:      1000,
				Difficulty:     2,
				TTLSeconds:     120,
				AgentPolicy:    config.AgentPolicyAllowVerified,
			},
			{
				Sitekey:        "wy_pow_only",
				Secret:         "sec_pow_only",
				Provider:       wycrypto.ProviderAltcha,
				AllowedOrigins: []string{"https://example.com"},
				AgentPolicy:    config.AgentPolicyPowOnly,
			},
			{
				Sitekey:        "wy_block",
				Secret:         "sec_block",
				Provider:       wycrypto.ProviderAltcha,
				AllowedOrigins: []string{"https://example.com"},
				AgentPolicy:    config.AgentPolicyBlockAgents,
			},
		},
		AgentPublicKeys: []agentpass.PublicKeyEntry{
			{
				KeyID:           "agent-k1",
				PublicKey:       pubB64,
				AgentID:         "agt_research_bot",
				AllowedSitekeys: []string{"wy_allow", "wy_pow_only", "wy_block"},
				QPSLimit:        50,
			},
		},
		RevokedAgentJTIs: []string{"jti_revoked_999"},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(rt)

	// 1. Valid wy_ap_v1 via X-WordYeah-Agent-Pass header.
	{
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(`{"secret":"sec_allow"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(agentpass.HeaderAgentPass, validPassport)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var resp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode header passport resp: %v", err)
		}
		if !resp.Success || resp.PrincipalType != "verified_agent" || resp.AgentID != "agt_research_bot" ||
			resp.AuthMethod != agentpass.AuthMethodPassportV1 || resp.ChallengeID != "jti_ok_001" {
			t.Fatalf("unexpected header passport resp: %+v", resp)
		}
	}

	// 2. Valid wy_ap_v1 via JSON body response field.
	{
		body, _ := json.Marshal(map[string]string{
			"secret":   "sec_allow",
			"response": validPassport,
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var resp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode body passport resp: %v", err)
		}
		if !resp.Success || resp.PrincipalType != "verified_agent" || resp.AgentID != "agt_research_bot" ||
			resp.AuthMethod != agentpass.AuthMethodPassportV1 {
			t.Fatalf("unexpected body passport resp: %+v", resp)
		}
	}

	// 3. Valid RFC 9421 Ed25519 Signature-Input + Signature headers.
	{
		req := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/siteverify", strings.NewReader(`{"secret":"sec_allow"}`))
		req.Header.Set("Content-Type", "application/json")
		if err := agentpass.SignRFC9421Request(req, "agent-k1", priv, fixedNow.Add(-10*time.Second), fixedNow.Add(2*time.Minute)); err != nil {
			t.Fatalf("SignRFC9421Request: %v", err)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var resp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode rfc9421 resp: %v", err)
		}
		if !resp.Success || resp.PrincipalType != "verified_agent" || resp.AgentID != "agt_research_bot" ||
			resp.AuthMethod != agentpass.AuthMethodRFC9421 {
			t.Fatalf("unexpected rfc9421 resp: %+v", resp)
		}
	}

	// 4. Revoked JTI rejection.
	{
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(`{"secret":"sec_allow"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(agentpass.HeaderAgentPass, revokedPassport)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var resp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode revoked resp: %v", err)
		}
		if resp.Success || resp.Reason != "revoked" || resp.PrincipalType != "unknown_bot" ||
			len(resp.ErrorCodes) != 1 || resp.ErrorCodes[0] != "agent-passport-revoked" {
			t.Fatalf("unexpected revoked resp: %+v", resp)
		}
	}

	// 5. agent_policy="pow_only" rejects agent passport.
	{
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(`{"secret":"sec_pow_only"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(agentpass.HeaderAgentPass, validPassport)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var resp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode pow_only resp: %v", err)
		}
		if resp.Success || resp.Reason != "agent_pow_required" || resp.PrincipalType != "unknown_bot" ||
			len(resp.ErrorCodes) != 1 || resp.ErrorCodes[0] != "agent-pow-required" {
			t.Fatalf("unexpected pow_only resp: %+v", resp)
		}
	}

	// 6. agent_policy="block_agents" rejects agent passport.
	{
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(`{"secret":"sec_block"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(agentpass.HeaderAgentPass, validPassport)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var resp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode block_agents resp: %v", err)
		}
		if resp.Success || resp.Reason != "agent_blocked_by_policy" || resp.PrincipalType != "unknown_bot" ||
			len(resp.ErrorCodes) != 1 || resp.ErrorCodes[0] != "agent-blocked" {
			t.Fatalf("unexpected block_agents resp: %+v", resp)
		}
	}

	// 7. Human PoW path returns principal_type: "human" and auth_method: "altcha-sha256-v1".
	{
		issueReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_allow"}`))
		issueReq.RemoteAddr = "127.0.0.1:12345"
		issueReq.Header.Set("Origin", "https://example.com")
		issueRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(issueRec, issueReq)
		if issueRec.Code != http.StatusOK {
			t.Fatalf("issue status=%d body=%s", issueRec.Code, issueRec.Body.String())
		}
		var issued map[string]any
		if err := json.Unmarshal(issueRec.Body.Bytes(), &issued); err != nil {
			t.Fatalf("decode issue: %v", err)
		}
		tok := solveAltchaChallenge(t, issued["challenge"].(map[string]any))

		body, _ := json.Marshal(map[string]string{
			"secret":   "sec_allow",
			"response": tok,
		})
		vReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(body))
		vReq.Header.Set("Content-Type", "application/json")
		vRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(vRec, vReq)
		var resp verifyResponse
		if err := json.Unmarshal(vRec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode human verify resp: %v", err)
		}
		if !resp.Success || resp.PrincipalType != "human" || resp.AuthMethod != wycrypto.ProviderAltcha {
			t.Fatalf("expected human PoW verify response, got %+v", resp)
		}
	}

	// 8. Prometheus /metrics must expose wordyeah_agent_verified_total = 3.
	{
		mRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if !strings.Contains(mRec.Body.String(), "wordyeah_agent_verified_total 3\n") {
			t.Fatalf("expected wordyeah_agent_verified_total 3 in /metrics, got:\n%s", mRec.Body.String())
		}
	}
}

func TestAutoPilotEscalatesIssueUnderAttack(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac-autopilot", nil)
	defer ms.Close()

	fixedNow := time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedNow }

	rt, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      1,
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "wy_ap_site",
				Secret:             "sec_ap_site",
				Provider:           wycrypto.ProviderAltcha,
				AllowedOrigins:     []string{"https://example.com"},
				MaxNumber:          1000,
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 600,
				AutoPilotEnabled:   true,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(rt)

	// Baseline issue should be normal with altcha-sha256-v1.
	{
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_ap_site"}`))
		req.RemoteAddr = "127.0.0.1:20001"
		req.Header.Set("Origin", "https://example.com")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("baseline issue failed: %d %s", rec.Code, rec.Body.String())
		}
		if st := rec.Header().Get(HeaderAutoPilotState); st != adaptive.StateNormal {
			t.Fatalf("expected X-WordYeah-AutoPilot-State=normal, got %q", st)
		}
		var resp issueResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode baseline issue: %v", err)
		}
		if resp.Provider != wycrypto.ProviderAltcha {
			t.Fatalf("expected baseline provider altcha-sha256-v1, got %q", resp.Provider)
		}
	}

	// Simulate sustained high rejection ratio (45 rejections, 5 verified -> 90% anomaly rate, >= 40 samples).
	for i := 0; i < 45; i++ {
		srv.AutoPilot().Record("wy_ap_site", adaptive.OutcomeRejected, 0, fixedNow)
	}
	for i := 0; i < 5; i++ {
		srv.AutoPilot().Record("wy_ap_site", adaptive.OutcomeVerified, 300, fixedNow)
	}

	// Next /issue must escalate to wordyeah-pow-v2 and emit X-WordYeah-AutoPilot-State: under_attack.
	{
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_ap_site"}`))
		req.RemoteAddr = "127.0.0.1:20002"
		req.Header.Set("Origin", "https://example.com")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("under-attack issue failed: %d %s", rec.Code, rec.Body.String())
		}
		if st := rec.Header().Get(HeaderAutoPilotState); st != adaptive.StateUnderAttack {
			t.Fatalf("expected X-WordYeah-AutoPilot-State=under_attack, got %q", st)
		}
		var resp issueResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode under-attack issue: %v", err)
		}
		if resp.Provider != wycrypto.ProviderPowV2 {
			t.Fatalf("expected Auto-Pilot provider upgrade to wordyeah-pow-v2, got %q", resp.Provider)
		}
		if resp.EscalationTier < 2 {
			t.Fatalf("expected escalation_tier >= 2 under attack, got %d", resp.EscalationTier)
		}
	}

	// /metrics must export Auto-Pilot under_attack gauge = 1.
	{
		mRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		body := mRec.Body.String()
		if !strings.Contains(body, "wordyeah_autopilot_under_attack_sites 1\n") {
			t.Fatalf("expected wordyeah_autopilot_under_attack_sites 1 in /metrics, got:\n%s", body)
		}
		if !strings.Contains(body, "wordyeah_autopilot_elevated_sites 0\n") {
			t.Fatalf("expected wordyeah_autopilot_elevated_sites 0 in /metrics, got:\n%s", body)
		}
	}
}

func TestRiskFeedbackEndpointAndIssueEscalation(t *testing.T) {
	srv, ms := newTestServer(t, "standalone-hmac-secret", nil)
	defer ms.Close()

	fixedNow := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedNow }

	// 1. Unsigned and bad-signature requests MUST be rejected with 401.
	validBody := []byte(`{"prefix":"203.0.113.42/32","reason":"content_spam","severity":"high","ttl_seconds":1800}`)
	{
		unsignedReq := httptest.NewRequest(http.MethodPost, "/internal/v1/risk/feedback", bytes.NewReader(validBody))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, unsignedReq)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unsigned feedback request, got %d body=%s", rec.Code, rec.Body.String())
		}

		badSigReq := httptest.NewRequest(http.MethodPost, "/internal/v1/risk/feedback", bytes.NewReader(validBody))
		badSigReq.Header.Set(controlplane.SignatureHeader, controlplane.SignPayload("wrong-secret", validBody))
		recBad := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recBad, badSigReq)
		if recBad.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for bad signature, got %d body=%s", recBad.Code, recBad.Body.String())
		}
	}

	// 2. Giant /0 and /8 blocks MUST be rejected with 400 even when properly signed.
	for _, badBody := range []string{
		`{"prefix":"0.0.0.0/0","reason":"content_spam","severity":"high","ttl_seconds":1800}`,
		`{"prefix":"10.0.0.0/8","reason":"content_spam","severity":"medium","ttl_seconds":1800}`,
		`{"prefix":"::/0","reason":"content_spam","severity":"high","ttl_seconds":1800}`,
		`{"prefix":"2001:db8::/32","reason":"content_spam","severity":"low","ttl_seconds":1800}`,
		`{"prefix":"203.0.113.0/24","reason":"content_spam","severity":"extreme","ttl_seconds":1800}`,
	} {
		raw := []byte(badBody)
		req := httptest.NewRequest(http.MethodPost, "/internal/v1/risk/feedback", bytes.NewReader(raw))
		req.Header.Set(controlplane.SignatureHeader, controlplane.SignPayload("standalone-hmac-secret", raw))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d body=%s", badBody, rec.Code, rec.Body.String())
		}
	}

	// 3. Valid signed IPv4 /32 normalizes to /24 (zero raw IP stored), returns 202 Accepted,
	//    and escalates subsequent /issue requests from any sibling IP in that /24!
	{
		req := httptest.NewRequest(http.MethodPost, "/internal/v1/risk/feedback", bytes.NewReader(validBody))
		req.Header.Set(controlplane.SignatureHeader, controlplane.SignPayload("standalone-hmac-secret", validBody))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202 Accepted, got %d body=%s", rec.Code, rec.Body.String())
		}
		var fbResp riskFeedbackResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &fbResp); err != nil {
			t.Fatalf("decode feedback response: %v", err)
		}
		if !fbResp.Accepted || fbResp.NormalizedPrefix != "203.0.113.0/24" || fbResp.RiskBoost != 45 || fbResp.ActivePrefixes != 1 {
			t.Fatalf("unexpected feedback response: %+v", fbResp)
		}

		// Issue from sibling IP 203.0.113.99 (via trusted proxy X-Forwarded-For) must escalate to elevated!
		issueReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_altcha"}`))
		issueReq.RemoteAddr = "127.0.0.1:40001"
		issueReq.Header.Set("X-Forwarded-For", "203.0.113.99")
		issueReq.Header.Set("Origin", "https://example.com")
		issueReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36")
		issueReq.Header.Set("Accept", "application/json, */*")
		issueReq.Header.Set("Accept-Language", "en-US,en;q=0.9")
		issueRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(issueRec, issueReq)
		if issueRec.Code != http.StatusOK {
			t.Fatalf("issue failed: %d %s", issueRec.Code, issueRec.Body.String())
		}
		if gotTier := issueRec.Header().Get(adaptive.HeaderRiskTier); gotTier != string(adaptive.RiskTierElevated) {
			t.Fatalf("expected X-WordYeah-Risk-Tier=elevated from subnet feedback, got %q", gotTier)
		}
		var issued issueResponse
		if err := json.Unmarshal(issueRec.Body.Bytes(), &issued); err != nil {
			t.Fatalf("decode issue: %v", err)
		}
		if issued.EscalationTier < 1 {
			t.Fatalf("expected EscalationTier >= 1 for flagged /24, got %d", issued.EscalationTier)
		}
	}

	// 4. ControlPlane.HMACSecret takes precedence over standalone cfg.HMACSecret when configured,
	//    and IPv6 /128 normalizes to /64.
	srv.cfg.ControlPlane.HMACSecret = "cp-dedicated-hmac"
	{
		v6Body := []byte(`{"prefix":"2001:db8:abcd:0042::99/128","reason":"abusive_post","severity":"medium","ttl_seconds":900}`)
		staleReq := httptest.NewRequest(http.MethodPost, "/internal/v1/risk/feedback", bytes.NewReader(v6Body))
		staleReq.Header.Set(controlplane.SignatureHeader, controlplane.SignPayload("standalone-hmac-secret", v6Body))
		staleRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(staleRec, staleReq)
		if staleRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected standalone secret to fail when ControlPlane.HMACSecret is set, got %d", staleRec.Code)
		}

		cpReq := httptest.NewRequest(http.MethodPost, "/internal/v1/risk/feedback", bytes.NewReader(v6Body))
		cpReq.Header.Set(controlplane.SignatureHeader, controlplane.SignPayload("cp-dedicated-hmac", v6Body))
		cpRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(cpRec, cpReq)
		if cpRec.Code != http.StatusAccepted {
			t.Fatalf("expected 202 with cp secret, got %d body=%s", cpRec.Code, cpRec.Body.String())
		}
		var fbResp riskFeedbackResponse
		_ = json.Unmarshal(cpRec.Body.Bytes(), &fbResp)
		if fbResp.NormalizedPrefix != "2001:db8:abcd:42::/64" || fbResp.RiskBoost != 30 || fbResp.ActivePrefixes != 2 {
			t.Fatalf("unexpected IPv6 feedback response: %+v", fbResp)
		}
	}
}

func TestVerifySolveSpeedAnomalyFeedbackLoop(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac-anomaly", nil)
	defer ms.Close()

	fixedNow := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedNow }

	// Configure sitekey with Difficulty = 4 so solve_ms < 8 triggers solve_anomaly.
	rt, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      1,
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "wy_diff4",
				Secret:             "sec_diff4",
				Provider:           wycrypto.ProviderAltcha,
				AllowedOrigins:     []string{"https://example.com"},
				MaxNumber:          500,
				Difficulty:         4,
				TTLSeconds:         120,
				RateLimitPerMinute: 120,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(rt)

	issueAndSolve := func() string {
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_diff4"}`))
		req.RemoteAddr = "127.0.0.1:41000"
		req.Header.Set("Origin", "https://example.com")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("issue status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return solveAltchaChallenge(t, out["challenge"].(map[string]any))
	}

	// 1. Anomalously fast solve (solve_ms = 3 on difficulty 4) succeeds with solve_anomaly: true
	//    and gently boosts the /24 subnet by +15 for 10m.
	{
		tok := issueAndSolve()
		vBody, _ := json.Marshal(map[string]any{
			"secret":   "sec_diff4",
			"response": tok,
			"remoteip": "198.51.100.25",
			"solve_ms": 3,
		})
		vReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(vBody))
		vReq.Header.Set("Content-Type", "application/json")
		vRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(vRec, vReq)

		var resp verifyResponse
		if err := json.Unmarshal(vRec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode verify response: %v", err)
		}
		if !resp.Success || !resp.SolveAnomaly {
			t.Fatalf("expected success=true and solve_anomaly=true, got %+v", resp)
		}

		// Sibling IP 198.51.100.88 in the same /24 should now have feedback boost = 15.
		sibIP := parseRemotePeerAddr("198.51.100.88:1234")
		if got := srv.FeedbackStore().RiskBoost(sibIP, fixedNow); got != 15 {
			t.Fatalf("expected feedback boost=15 on /24 after solve anomaly, got %d", got)
		}
	}

	// 2. Normal human solve speed (solve_ms = 45) omits solve_anomaly and does not penalize subnet.
	{
		tok := issueAndSolve()
		vBody, _ := json.Marshal(map[string]any{
			"secret":   "sec_diff4",
			"response": tok,
			"remoteip": "198.51.101.10",
			"solve_ms": 45,
		})
		vReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(vBody))
		vReq.Header.Set("Content-Type", "application/json")
		vRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(vRec, vReq)

		if strings.Contains(vRec.Body.String(), "solve_anomaly") {
			t.Fatalf("expected solve_anomaly to be omitted on normal 45ms solve, got %s", vRec.Body.String())
		}
		cleanIP := parseRemotePeerAddr("198.51.101.99:1234")
		if got := srv.FeedbackStore().RiskBoost(cleanIP, fixedNow); got != 0 {
			t.Fatalf("expected boost=0 on normal solve subnet, got %d", got)
		}
	}
}

func TestActionAndPayloadHashBindingEndToEnd(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac-action-binding", nil)
	defer ms.Close()

	fixedNow := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedNow }

	rt, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      1,
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "wy_bind_altcha",
				Secret:             "sec_bind_altcha",
				Provider:           wycrypto.ProviderAltcha,
				AllowedOrigins:     []string{"https://example.com"},
				MaxNumber:          800,
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 120,
			},
			{
				Sitekey:            "wy_bind_pow2",
				Secret:             "sec_bind_pow2",
				Provider:           wycrypto.ProviderPowV2,
				AllowedOrigins:     []string{"https://example.com"},
				MaxNumber:          1200,
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 120,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(rt)

	payloadHash := testSHA256Hex(`{"query":"wordyeah","page":1}`)
	tamperedHash := testSHA256Hex(`{"phone":"+819000000000","amount":9999}`)

	cases := []struct {
		sitekey  string
		secret   string
		provider string
		solve    func(*testing.T, map[string]any) string
	}{
		{"wy_bind_altcha", "sec_bind_altcha", wycrypto.ProviderAltcha, solveAltchaChallenge},
		{"wy_bind_pow2", "sec_bind_pow2", wycrypto.ProviderPowV2, func(t *testing.T, ch map[string]any) string { return solvePowV2Challenge(t, ch) }},
	}

	for _, tc := range cases {
		issueBody, _ := json.Marshal(map[string]string{
			"sitekey":      tc.sitekey,
			"action":       "search:query",
			"payload_hash": payloadHash,
		})
		issueReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", bytes.NewReader(issueBody))
		issueReq.RemoteAddr = "127.0.0.1:42000"
		issueReq.Header.Set("Origin", "https://example.com")
		issueRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(issueRec, issueReq)
		if issueRec.Code != http.StatusOK {
			t.Fatalf("issue(%s) status=%d body=%s", tc.provider, issueRec.Code, issueRec.Body.String())
		}

		var issued map[string]any
		if err := json.Unmarshal(issueRec.Body.Bytes(), &issued); err != nil {
			t.Fatalf("decode issue(%s): %v", tc.provider, err)
		}
		if issued["action"] != "search:query" {
			t.Fatalf("expected issueResponse.action=search:query for %s, got %v", tc.provider, issued["action"])
		}
		tok := tc.solve(t, issued["challenge"].(map[string]any))

		// 1. Cross-endpoint action_mismatch (JSON expected_action) rejected BEFORE burning replay token.
		{
			vBody, _ := json.Marshal(map[string]string{
				"secret":          tc.secret,
				"response":        tok,
				"expected_action": "sms:send",
			})
			vReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(vBody))
			vReq.Header.Set("Content-Type", "application/json")
			vRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(vRec, vReq)
			if vRec.Code != http.StatusOK {
				t.Fatalf("verify action_mismatch(%s) status=%d", tc.provider, vRec.Code)
			}
			var resp verifyResponse
			_ = json.Unmarshal(vRec.Body.Bytes(), &resp)
			if resp.Success || resp.Reason != "action_mismatch" || len(resp.ErrorCodes) != 1 || resp.ErrorCodes[0] != "action-mismatch" {
				t.Fatalf("expected action_mismatch for %s, got %+v", tc.provider, resp)
			}
		}

		// 2. Form-urlencoded alias action + payload_hash mismatch rejected BEFORE burning replay token.
		{
			form := url.Values{}
			form.Set("secret", tc.secret)
			form.Set("response", tok)
			form.Set("action", "search:query")
			form.Set("payload_hash", tamperedHash)
			vReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(form.Encode()))
			vReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			vRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(vRec, vReq)
			if vRec.Code != http.StatusOK {
				t.Fatalf("verify payload_hash_mismatch(%s) status=%d", tc.provider, vRec.Code)
			}
			var resp verifyResponse
			_ = json.Unmarshal(vRec.Body.Bytes(), &resp)
			if resp.Success || resp.Reason != "payload_hash_mismatch" || len(resp.ErrorCodes) != 1 || resp.ErrorCodes[0] != "payload-hash-mismatch" {
				t.Fatalf("expected payload_hash_mismatch for %s, got %+v", tc.provider, resp)
			}
		}

		// 3. Matching expected_action + expected_payload_hash succeeds and echoes action on verifyResponse!
		{
			vBody, _ := json.Marshal(map[string]string{
				"secret":                tc.secret,
				"response":              tok,
				"expected_action":       "search:query",
				"expected_payload_hash": strings.ToUpper(payloadHash),
			})
			vReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(vBody))
			vReq.Header.Set("Content-Type", "application/json")
			vRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(vRec, vReq)
			if vRec.Code != http.StatusOK {
				t.Fatalf("verify valid(%s) status=%d", tc.provider, vRec.Code)
			}
			var resp verifyResponse
			_ = json.Unmarshal(vRec.Body.Bytes(), &resp)
			if !resp.Success || resp.Action != "search:query" || resp.Reason != "verified" {
				t.Fatalf("expected valid bound verify for %s, got %+v", tc.provider, resp)
			}
		}

		// 4. Subsequent replay of consumed token rejected with timeout-or-duplicate.
		{
			vBody, _ := json.Marshal(map[string]string{
				"secret":          tc.secret,
				"response":        tok,
				"expected_action": "search:query",
			})
			vReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(vBody))
			vReq.Header.Set("Content-Type", "application/json")
			vRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(vRec, vReq)
			var resp verifyResponse
			_ = json.Unmarshal(vRec.Body.Bytes(), &resp)
			if resp.Success || resp.Reason != "challenge_replayed_or_unknown" {
				t.Fatalf("expected replay rejection for %s, got %+v", tc.provider, resp)
			}
		}
	}
}

func TestAgentPassportAllowedActionsAndSignatureDirectoryEndpoint(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac-agent-actions-dir", nil)
	defer ms.Close()

	fixedNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedNow }

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	privB64 := base64.RawURLEncoding.EncodeToString(priv)

	rt, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      1,
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:        "wy_shop_api",
				Secret:         "sec_shop_api",
				Provider:       wycrypto.ProviderAltcha,
				AllowedOrigins: []string{"https://shop.example.com"},
				AgentPolicy:    config.AgentPolicyAllowVerified,
			},
		},
		AgentPublicKeys: []agentpass.PublicKeyEntry{
			{
				KeyID:           "agent-dir-k1",
				PublicKey:       pubB64,
				AgentID:         "agt_order_bot",
				AllowedSitekeys: []string{"wy_shop_api"},
				QPSLimit:        100,
			},
			{
				KeyID:     "agent-dir-bad-priv",
				PublicKey: privB64, // 64-byte private key must never be exposed!
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(rt)

	// 1. GET + HEAD /.well-known/http-message-signatures-directory returns RFC 9421 OKP Ed25519 JWKS.
	{
		getReq := httptest.NewRequest(http.MethodGet, "/.well-known/http-message-signatures-directory", nil)
		getRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(getRec, getReq)
		if getRec.Code != http.StatusOK {
			t.Fatalf("GET signature directory status=%d body=%s", getRec.Code, getRec.Body.String())
		}
		if ct := getRec.Header().Get("Content-Type"); ct != "application/http-message-signatures-directory+json" {
			t.Fatalf("unexpected Content-Type: %q", ct)
		}
		if cc := getRec.Header().Get("Cache-Control"); cc != "public, max-age=300" {
			t.Fatalf("unexpected Cache-Control: %q", cc)
		}
		if strings.Contains(getRec.Body.String(), privB64) {
			t.Fatalf("directory endpoint leaked private key!")
		}
		var dirDoc struct {
			Keys []struct {
				Kty   string `json:"kty"`
				Crv   string `json:"crv"`
				KeyID string `json:"kid"`
				X     string `json:"x"`
				Use   string `json:"use"`
				Alg   string `json:"alg"`
			} `json:"keys"`
		}
		if err := json.Unmarshal(getRec.Body.Bytes(), &dirDoc); err != nil {
			t.Fatalf("decode directory JWKS: %v", err)
		}
		if len(dirDoc.Keys) != 1 || dirDoc.Keys[0].Kty != "OKP" || dirDoc.Keys[0].Crv != "Ed25519" ||
			dirDoc.Keys[0].KeyID != "agent-dir-k1" || dirDoc.Keys[0].X != pubB64 ||
			dirDoc.Keys[0].Use != "sig" || dirDoc.Keys[0].Alg != "EdDSA" {
			t.Fatalf("unexpected directory JWKS keys: %+v", dirDoc.Keys)
		}

		headReq := httptest.NewRequest(http.MethodHead, "/.well-known/http-message-signatures-directory", nil)
		headRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(headRec, headReq)
		if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 ||
			headRec.Header().Get("Content-Type") != "application/http-message-signatures-directory+json" {
			t.Fatalf("HEAD signature directory failed: code=%d len=%d ct=%q", headRec.Code, headRec.Body.Len(), headRec.Header().Get("Content-Type"))
		}

		postReq := httptest.NewRequest(http.MethodPost, "/.well-known/http-message-signatures-directory", nil)
		postRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(postRec, postReq)
		if postRec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for POST signature directory, got %d", postRec.Code)
		}
	}

	// 2. Agent Passport allowed_actions: ["order:read"] allows order:read and rejects sms:send.
	scopedPassport, err := agentpass.SignPassport(priv, agentpass.PassportClaims{
		Version:         1,
		KeyID:           "agent-dir-k1",
		JTI:             "jti_order_only_1",
		AgentID:         "agt_order_bot",
		AllowedSitekeys: []string{"wy_shop_api"},
		AllowedActions:  []string{"order:read"},
		QPSLimit:        50,
		IssuedAt:        fixedNow.Add(-10 * time.Second).Unix(),
		ExpiresAt:       fixedNow.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignPassport scoped: %v", err)
	}

	{
		allowReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(`{"secret":"sec_shop_api","expected_action":"order:read"}`))
		allowReq.Header.Set("Content-Type", "application/json")
		allowReq.Header.Set(agentpass.HeaderAgentPass, scopedPassport)
		allowRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(allowRec, allowReq)
		var resp verifyResponse
		_ = json.Unmarshal(allowRec.Body.Bytes(), &resp)
		if !resp.Success || resp.PrincipalType != "verified_agent" || resp.Action != "order:read" {
			t.Fatalf("expected order:read allowed for agent passport, got %+v", resp)
		}
	}

	{
		form := url.Values{}
		form.Set("secret", "sec_shop_api")
		form.Set("response", scopedPassport)
		form.Set("action", "sms:send")
		denyReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(form.Encode()))
		denyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		denyRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(denyRec, denyReq)
		if denyRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK on agent_action_not_allowed, got %d", denyRec.Code)
		}
		var resp verifyResponse
		_ = json.Unmarshal(denyRec.Body.Bytes(), &resp)
		if resp.Success || resp.Reason != "agent_action_not_allowed" ||
			len(resp.ErrorCodes) != 1 || resp.ErrorCodes[0] != "agent-action-not-allowed" {
			t.Fatalf("expected agent_action_not_allowed rejection, got %+v", resp)
		}
	}
}

// newDirectoryClientForServerTest wires a local httptest.Server client into a real
// *agentpass.DirectoryClient without touching internal/agentpass/.
func newDirectoryClientForServerTest(httpClient *http.Client, allowInsecure bool) *agentpass.DirectoryClient {
	dc := agentpass.NewDirectoryClient()
	v := reflect.ValueOf(dc).Elem()
	if httpClient != nil {
		cf := v.FieldByName("client")
		reflect.NewAt(cf.Type(), cf.Addr().UnsafePointer()).Elem().Set(reflect.ValueOf(httpClient))
	}
	sf := v.FieldByName("strictSSRF")
	reflect.NewAt(sf.Type(), sf.Addr().UnsafePointer()).Elem().SetBool(httpClient == nil && !allowInsecure)
	af := v.FieldByName("allowInsecureForTest")
	reflect.NewAt(af.Type(), af.Addr().UnsafePointer()).Elem().SetBool(allowInsecure)
	return dc
}

func TestRequireOriginEnforcementAndBackwardCompatibility(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac-require-origin", nil)
	defer ms.Close()

	rt, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      1,
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:        "wy_strict_origin",
				Secret:         "sec_strict_origin",
				Provider:       wycrypto.ProviderAltcha,
				AllowedOrigins: []string{"*"},
				RequireOrigin:  true,
			},
			{
				Sitekey:        "wy_compat_origin",
				Secret:         "sec_compat_origin",
				Provider:       wycrypto.ProviderAltcha,
				AllowedOrigins: []string{"*"},
				RequireOrigin:  false,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(rt)

	// 1. RequireOrigin=true rejects missing or whitespace-only Origin & Referer on issue and degrade with 403 origin_required.
	for _, endpoint := range []string{"/v1/public/challenge/issue", "/v1/public/challenge/degrade"} {
		for _, hdrs := range []map[string]string{
			{},
			{"Origin": "   ", "Referer": "\t"},
		} {
			req := httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(`{"sitekey":"wy_strict_origin"}`))
			req.RemoteAddr = "127.0.0.1:42000"
			for k, v := range hdrs {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s missing origin expected 403, got %d body=%s", endpoint, rec.Code, rec.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode %s error body: %v", endpoint, err)
			}
			if body["detail"] != "origin_required" || body["error"] != "origin_required" {
				t.Fatalf("%s expected origin_required, got %+v", endpoint, body)
			}
		}
	}

	// 2. RequireOrigin=true allows valid Origin OR valid Referer.
	{
		originReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_strict_origin"}`))
		originReq.RemoteAddr = "127.0.0.1:42001"
		originReq.Header.Set("Origin", "https://portal.wuyan.org")
		originRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(originRec, originReq)
		if originRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK with valid Origin, got %d body=%s", originRec.Code, originRec.Body.String())
		}

		refReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_strict_origin"}`))
		refReq.RemoteAddr = "127.0.0.1:42002"
		refReq.Header.Set("Referer", "https://portal.wuyan.org/login?next=/dashboard")
		refRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(refRec, refReq)
		if refRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK with valid Referer, got %d body=%s", refRec.Code, refRec.Body.String())
		}
	}

	// 3. RequireOrigin=false preserves 100% backward compatibility (wildcard "*" allows missing Origin/Referer).
	{
		compatIssue := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_compat_origin"}`))
		compatIssue.RemoteAddr = "127.0.0.1:42003"
		compatIssueRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(compatIssueRec, compatIssue)
		if compatIssueRec.Code != http.StatusOK {
			t.Fatalf("expected RequireOrigin=false issue to succeed without Origin, got %d body=%s", compatIssueRec.Code, compatIssueRec.Body.String())
		}

		compatDeg := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/degrade", strings.NewReader(`{"sitekey":"wy_compat_origin"}`))
		compatDeg.RemoteAddr = "127.0.0.1:42004"
		compatDegRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(compatDegRec, compatDeg)
		if compatDegRec.Code != http.StatusAccepted {
			t.Fatalf("expected RequireOrigin=false degrade to succeed without Origin, got %d body=%s", compatDegRec.Code, compatDegRec.Body.String())
		}
	}
}

func TestFederatedRFC9421DirectoryVerification(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac-fed-rfc9421", nil)
	defer ms.Close()

	fixedNow := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedNow }

	fedPub, fedPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey fed: %v", err)
	}
	fedPubB64 := base64.RawURLEncoding.EncodeToString(fedPub)

	localPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey local: %v", err)
	}
	localPubB64 := base64.RawURLEncoding.EncodeToString(localPub)

	var dirStatus atomic.Int32
	dirStatus.Store(http.StatusOK)
	var dirHits atomic.Int32

	dirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != agentpass.WellKnownSignaturesDirectoryPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		dirHits.Add(1)
		code := int(dirStatus.Load())
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		doc := agentpass.BuildSignaturesDirectoryDoc([]agentpass.PublicKeyEntry{
			{KeyID: "fed-agent-k1", PublicKey: fedPubB64},
		})
		w.Header().Set("Content-Type", agentpass.ContentTypeSignaturesDirectory)
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(doc)
	}))
	defer dirSrv.Close()

	var untrustedHits atomic.Int32
	untrustedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		untrustedHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer untrustedSrv.Close()

	var brokenHits atomic.Int32
	brokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		brokenHits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer brokenSrv.Close()

	srv.SetDirectoryClient(newDirectoryClientForServerTest(dirSrv.Client(), true))

	// Case A: Zero local AgentPublicKeys (rt.AgentVerifier == nil) succeeds via federated Signature-Agent!
	rtNoLocal, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      1,
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:                 "wy_fed_only",
				Secret:                  "sec_fed_only",
				Provider:                wycrypto.ProviderAltcha,
				AllowedOrigins:          []string{"https://example.com"},
				AgentPolicy:             config.AgentPolicyAllowVerified,
				TrustedAgentDirectories: []string{dirSrv.URL, brokenSrv.URL},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState rtNoLocal: %v", err)
	}
	srv.SetRuntimeState(rtNoLocal)

	signFedVerifyReq := func(sigAgentOrigin, secret, action string) *http.Request {
		payload := `{"secret":"` + secret + `","expected_action":"` + action + `"}`
		req := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/siteverify", strings.NewReader(payload))
		req.Host = "captcha.wenpai.net"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(agentpass.HeaderSignatureAgent, `"`+sigAgentOrigin+`"`)
		if err := agentpass.SignRFC9421Request(req, "fed-agent-k1", fedPriv, fixedNow.Add(-5*time.Second), fixedNow.Add(2*time.Minute)); err != nil {
			t.Fatalf("SignRFC9421Request: %v", err)
		}
		return req
	}

	{
		req := signFedVerifyReq(dirSrv.URL, "sec_fed_only", "crawl:read")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("federated verify status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode federated resp: %v", err)
		}
		if !resp.Success || resp.PrincipalType != agentpass.PrincipalVerifiedAgent ||
			resp.AuthMethod != agentpass.AuthMethodRFC9421Federated ||
			resp.AgentID != strings.ToLower(dirSrv.URL) || resp.Action != "crawl:read" {
			t.Fatalf("unexpected federated verify response (no local verifier): %+v", resp)
		}
		if dirHits.Load() != 1 {
			t.Fatalf("expected 1 directory fetch, got %d", dirHits.Load())
		}
	}

	// Case B: Local AgentVerifier configured with an unrelated key -> local misses (unknown_key) -> falls back to federated directory!
	rtWithLocal, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      2,
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:                 "wy_fed_fallback",
				Secret:                  "sec_fed_fallback",
				Provider:                wycrypto.ProviderAltcha,
				AllowedOrigins:          []string{"https://example.com"},
				AgentPolicy:             config.AgentPolicyAllowVerified,
				TrustedAgentDirectories: []string{dirSrv.URL, brokenSrv.URL},
			},
		},
		AgentPublicKeys: []agentpass.PublicKeyEntry{
			{
				KeyID:           "local-only-k1",
				PublicKey:       localPubB64,
				AgentID:         "agt_local",
				AllowedSitekeys: []string{"wy_fed_fallback"},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState rtWithLocal: %v", err)
	}
	srv.SetRuntimeState(rtWithLocal)

	{
		req := signFedVerifyReq(dirSrv.URL, "sec_fed_fallback", "feed:index")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var resp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode fallback federated resp: %v", err)
		}
		if !resp.Success || resp.PrincipalType != agentpass.PrincipalVerifiedAgent ||
			resp.AuthMethod != agentpass.AuthMethodRFC9421Federated ||
			resp.AgentID != strings.ToLower(dirSrv.URL) || resp.Action != "feed:index" {
			t.Fatalf("unexpected fallback federated verify response: %+v", resp)
		}
		if dirHits.Load() != 1 {
			t.Fatalf("expected cached directory entry to be reused (hits=1), got %d", dirHits.Load())
		}
	}

	// Case C: Untrusted Signature-Agent origin rejected with agent-directory-untrusted and 0 outbound hits!
	{
		req := signFedVerifyReq(untrustedSrv.URL, "sec_fed_fallback", "feed:index")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var resp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode untrusted resp: %v", err)
		}
		if resp.Success || resp.Reason != "untrusted_directory" ||
			resp.PrincipalType != "unknown_bot" ||
			len(resp.ErrorCodes) != 1 || resp.ErrorCodes[0] != "agent-directory-untrusted" {
			t.Fatalf("expected agent-directory-untrusted, got %+v", resp)
		}
		if untrustedHits.Load() != 0 {
			t.Fatalf("untrusted Signature-Agent must never trigger outbound fetch, got %d hits", untrustedHits.Load())
		}
	}

	// Case D: Trusted directory returning 503 fails closed with agent-directory-unavailable.
	{
		req := signFedVerifyReq(brokenSrv.URL, "sec_fed_fallback", "feed:index")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var resp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode broken directory resp: %v", err)
		}
		if resp.Success || resp.Reason != "directory_fetch_failed" ||
			resp.PrincipalType != "unknown_bot" ||
			len(resp.ErrorCodes) != 1 || resp.ErrorCodes[0] != "agent-directory-unavailable" {
			t.Fatalf("expected agent-directory-unavailable, got %+v", resp)
		}
		if brokenHits.Load() != 1 {
			t.Fatalf("expected 1 fetch attempt to broken trusted directory, got %d", brokenHits.Load())
		}
	}
}

type minimalLegacyUsageRecorder struct {
	verified atomic.Int64
}

func (m *minimalLegacyUsageRecorder) RecordIssued(string, time.Time)   {}
func (m *minimalLegacyUsageRecorder) RecordVerified(string, time.Time) { m.verified.Add(1) }
func (m *minimalLegacyUsageRecorder) RecordVerifiedWithSolveMs(string, time.Time, int64) {
	m.verified.Add(1)
}
func (m *minimalLegacyUsageRecorder) RecordRejected(string, time.Time)    {}
func (m *minimalLegacyUsageRecorder) RecordDegraded(string, time.Time)    {}
func (m *minimalLegacyUsageRecorder) RecordRateLimited(string, time.Time) {}
func (m *minimalLegacyUsageRecorder) RecordEscalated(string, time.Time)   {}

func TestExtendedUsageAggregatorAgentVerifiedAndSolveAnomaly(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac-usage-ext", nil)
	defer ms.Close()

	fixedNow := time.Date(2026, 12, 6, 11, 15, 20, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedNow }

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	rt, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      1,
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "wy_usage_ext",
				Secret:             "sec_usage_ext",
				Provider:           wycrypto.ProviderAltcha,
				AllowedOrigins:     []string{"https://example.com"},
				MaxNumber:          500,
				Difficulty:         4,
				TTLSeconds:         120,
				RateLimitPerMinute: 120,
				AgentPolicy:        config.AgentPolicyAllowVerified,
			},
		},
		AgentPublicKeys: []agentpass.PublicKeyEntry{
			{
				KeyID:           "usage-agent-k1",
				PublicKey:       pubB64,
				AgentID:         "agt_usage_bot",
				AllowedSitekeys: []string{"wy_usage_ext"},
				QPSLimit:        100,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(rt)

	passport, err := agentpass.SignPassport(priv, agentpass.PassportClaims{
		Version:         1,
		KeyID:           "usage-agent-k1",
		JTI:             "jti_usage_01",
		AgentID:         "agt_usage_bot",
		AllowedSitekeys: []string{"wy_usage_ext"},
		QPSLimit:        100,
		IssuedAt:        fixedNow.Add(-10 * time.Second).Unix(),
		ExpiresAt:       fixedNow.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignPassport: %v", err)
	}

	// Verify legacy UsageRecorder without optional methods continues to work directly.
	legacyRec := &minimalLegacyUsageRecorder{}
	srv.SetUsageRecorder(legacyRec)
	{
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(`{"secret":"sec_usage_ext"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(agentpass.HeaderAgentPass, passport)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || legacyRec.verified.Load() != 1 {
			t.Fatalf("legacy recorder agent verify failed: code=%d verified=%d", rec.Code, legacyRec.verified.Load())
		}
	}

	// Attach real controlplane.UsageAggregator and verify agent_verified + solve_anomaly batch increments.
	var (
		mu      sync.Mutex
		batches []controlplane.UsageBatch
	)
	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var b controlplane.UsageBatch
		_ = json.Unmarshal(raw, &b)
		mu.Lock()
		batches = append(batches, b)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer cpSrv.Close()

	agg := controlplane.NewUsageAggregator(config.ControlPlaneConfig{
		URL:        cpSrv.URL,
		Token:      "cp-tok",
		HMACSecret: "cp-sec",
		NodeID:     "node-wave2a",
	})
	srv.SetUsageRecorder(agg)

	// 1. Two verified agent requests (passport + RFC 9421).
	{
		req1 := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(`{"secret":"sec_usage_ext"}`))
		req1.Header.Set("Content-Type", "application/json")
		req1.Header.Set(agentpass.HeaderAgentPass, passport)
		rec1 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusOK {
			t.Fatalf("agent passport verify status=%d", rec1.Code)
		}

		req2 := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/siteverify", strings.NewReader(`{"secret":"sec_usage_ext"}`))
		req2.Host = "captcha.wenpai.net"
		req2.Header.Set("Content-Type", "application/json")
		if err := agentpass.SignRFC9421Request(req2, "usage-agent-k1", priv, fixedNow.Add(-5*time.Second), fixedNow.Add(time.Minute)); err != nil {
			t.Fatalf("SignRFC9421Request: %v", err)
		}
		rec2 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK {
			t.Fatalf("rfc9421 verify status=%d", rec2.Code)
		}
	}

	issueAndSolve := func() string {
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_usage_ext"}`))
		req.RemoteAddr = "127.0.0.1:43000"
		req.Header.Set("Origin", "https://example.com")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("issue status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return solveAltchaChallenge(t, out["challenge"].(map[string]any))
	}

	// 2. Anomalous PoW solve (solve_ms=2 on difficulty=4 -> solve_anomaly=true) + normal PoW solve (solve_ms=60).
	{
		tokFast := issueAndSolve()
		fastBody, _ := json.Marshal(map[string]any{
			"secret":   "sec_usage_ext",
			"response": tokFast,
			"remoteip": "198.51.100.44",
			"solve_ms": 2,
		})
		fastReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(fastBody))
		fastReq.Header.Set("Content-Type", "application/json")
		fastRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(fastRec, fastReq)

		tokNorm := issueAndSolve()
		normBody, _ := json.Marshal(map[string]any{
			"secret":   "sec_usage_ext",
			"response": tokNorm,
			"remoteip": "198.51.101.44",
			"solve_ms": 60,
		})
		normReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(normBody))
		normReq.Header.Set("Content-Type", "application/json")
		normRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(normRec, normReq)
	}

	if err := agg.FlushOnce(context.Background()); err != nil {
		t.Fatalf("FlushOnce: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(batches) != 1 || len(batches[0].Buckets) != 1 {
		t.Fatalf("expected 1 batch with 1 bucket, got %+v", batches)
	}
	b := batches[0].Buckets[0]
	if b.Sitekey != "wy_usage_ext" || b.Issued != 2 || b.Verified != 4 || b.AgentVerified != 2 || b.SolveAnomaly != 1 {
		t.Fatalf("unexpected usage bucket counts (want issued=2 verified=4 agent_verified=2 solve_anomaly=1): %+v", b)
	}
}

func TestRFC9457ProblemDetailsNegotiationAndCompatibility(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac-rfc9457", nil)
	defer ms.Close()

	fixedNow := time.Date(2026, 12, 6, 11, 30, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedNow }

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	rt, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      1,
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "wy_prob_strict",
				Secret:             "sec_prob_strict",
				Provider:           wycrypto.ProviderAltcha,
				AllowedOrigins:     []string{"https://app.wuyan.org"},
				RequireOrigin:      true,
				RateLimitPerMinute: 1,
				AgentPolicy:        config.AgentPolicyPowOnly,
			},
			{
				Sitekey:        "wy_prob_susp",
				Secret:         "sec_prob_susp",
				Provider:       wycrypto.ProviderAltcha,
				AllowedOrigins: []string{"https://app.wuyan.org"},
				Suspended:      true,
			},
		},
		BlockedOrigins: []string{"https://blocked.evil.invalid"},
		AgentPublicKeys: []agentpass.PublicKeyEntry{
			{
				KeyID:           "prob-agent-k1",
				PublicKey:       pubB64,
				AgentID:         "agt_prob",
				AllowedSitekeys: []string{"wy_prob_strict"},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(rt)

	validTrace := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	wantTraceID := "4bf92f3577b34da6a3ce929d0e0e4736"

	// 1. /v1/siteverify, /v1/verify, /v1/public/challenge/verify missing_input_response:
	//    - With Accept: application/problem+json (or X-WordYeah-Problem-Details: 1) -> 403 pow-required
	//    - Without negotiation (or q=0) -> 200 OK legacy verifyResponse
	for i, path := range []string{"/v1/siteverify", "/v1/verify", "/v1/public/challenge/verify"} {
		probReq := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"secret":"sec_prob_strict"}`))
		probReq.Header.Set("Content-Type", "application/json")
		if i == 1 {
			probReq.Header.Set("X-WordYeah-Problem-Details", "1")
		} else {
			probReq.Header.Set("Accept", "application/json, Application/Problem+JSON;q=0.9")
		}
		probReq.Header.Set("traceparent", validTrace)
		probRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(probRec, probReq)

		if probRec.Code != http.StatusForbidden {
			t.Fatalf("%s problem status=%d, want 403 body=%s", path, probRec.Code, probRec.Body.String())
		}
		if ct := probRec.Header().Get("Content-Type"); ct != ContentTypeProblemJSON {
			t.Fatalf("%s Content-Type=%q, want %q", path, ct, ContentTypeProblemJSON)
		}
		var pd ProblemDetail
		if err := json.Unmarshal(probRec.Body.Bytes(), &pd); err != nil {
			t.Fatalf("decode %s ProblemDetail: %v", path, err)
		}
		if pd.Type != "https://wuyan.org/probs/pow-required" ||
			pd.Status != http.StatusForbidden ||
			pd.Sitekey != "wy_prob_strict" ||
			pd.IssueURL != "/v1/public/challenge/issue" ||
			pd.RecommendedProvider != "wordyeah-pow-v2" ||
			pd.WellKnownAgent != "/.well-known/wordyeah-agent.json" ||
			pd.Error != "missing_input_response" ||
			pd.Instance != path ||
			pd.TraceID != wantTraceID {
			t.Fatalf("%s unexpected pow-required ProblemDetail: %+v", path, pd)
		}

		// Plain request without problem+json opt-in preserves 100% legacy 200 OK JSON format!
		plainReq := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"secret":"sec_prob_strict"}`))
		plainReq.Header.Set("Content-Type", "application/json")
		if i == 2 {
			plainReq.Header.Set("Accept", "application/problem+json;q=0, application/json")
		}
		plainRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(plainRec, plainReq)
		if plainRec.Code != http.StatusOK || !strings.HasPrefix(plainRec.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("%s legacy status=%d ct=%q", path, plainRec.Code, plainRec.Header().Get("Content-Type"))
		}
		var vr verifyResponse
		if err := json.Unmarshal(plainRec.Body.Bytes(), &vr); err != nil {
			t.Fatalf("decode %s legacy verifyResponse: %v", path, err)
		}
		if vr.Success || vr.Reason != "missing_input_response" || len(vr.ErrorCodes) != 1 || vr.ErrorCodes[0] != "missing-input-response" {
			t.Fatalf("%s unexpected legacy verifyResponse: %+v", path, vr)
		}
	}

	// 2. agent_pow_required on /v1/siteverify with Accept: application/problem+json -> 403 pow-required.
	{
		passport, err := agentpass.SignPassport(priv, agentpass.PassportClaims{
			Version:         1,
			KeyID:           "prob-agent-k1",
			JTI:             "jti_prob_pow",
			AgentID:         "agt_prob",
			AllowedSitekeys: []string{"wy_prob_strict"},
			IssuedAt:        fixedNow.Add(-5 * time.Second).Unix(),
			ExpiresAt:       fixedNow.Add(5 * time.Minute).Unix(),
		})
		if err != nil {
			t.Fatalf("SignPassport: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(`{"secret":"sec_prob_strict"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", ContentTypeProblemJSON)
		req.Header.Set(agentpass.HeaderAgentPass, passport)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || rec.Header().Get("Content-Type") != ContentTypeProblemJSON {
			t.Fatalf("agent_pow_required problem failed: code=%d ct=%q body=%s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
		}
		var pd ProblemDetail
		_ = json.Unmarshal(rec.Body.Bytes(), &pd)
		if pd.Type != "https://wuyan.org/probs/pow-required" || pd.Error != "agent_pow_required" ||
			pd.Sitekey != "wy_prob_strict" || pd.IssueURL != "/v1/public/challenge/issue" ||
			pd.RecommendedProvider != "wordyeah-pow-v2" || pd.WellKnownAgent != "/.well-known/wordyeah-agent.json" {
			t.Fatalf("unexpected agent_pow_required ProblemDetail: %+v", pd)
		}
	}

	// 3. Issue & Degrade RFC 9457 error types: origin-required, origin-not-allowed, origin-blocked, sitekey-suspended, missing-sitekey.
	issueDegradeCases := []struct {
		name     string
		endpoint string
		body     string
		origin   string
		wantCode int
		wantType string
		wantErr  string
	}{
		{
			name:     "issue origin_required",
			endpoint: "/v1/public/challenge/issue",
			body:     `{"sitekey":"wy_prob_strict"}`,
			origin:   "",
			wantCode: http.StatusForbidden,
			wantType: "https://wuyan.org/probs/origin-required",
			wantErr:  "origin_required",
		},
		{
			name:     "degrade origin_required",
			endpoint: "/v1/degrade",
			body:     `{"sitekey":"wy_prob_strict"}`,
			origin:   "",
			wantCode: http.StatusForbidden,
			wantType: "https://wuyan.org/probs/origin-required",
			wantErr:  "origin_required",
		},
		{
			name:     "issue origin_not_allowed",
			endpoint: "/v1/challenge",
			body:     `{"sitekey":"wy_prob_strict"}`,
			origin:   "https://other.example.net",
			wantCode: http.StatusForbidden,
			wantType: "https://wuyan.org/probs/origin-not-allowed",
			wantErr:  "origin_not_allowed",
		},
		{
			name:     "degrade origin_blocked",
			endpoint: "/v1/public/challenge/degrade",
			body:     `{"sitekey":"wy_prob_strict"}`,
			origin:   "https://blocked.evil.invalid",
			wantCode: http.StatusForbidden,
			wantType: "https://wuyan.org/probs/origin-blocked",
			wantErr:  "origin_blocked",
		},
		{
			name:     "issue sitekey_suspended",
			endpoint: "/v1/public/challenge/issue",
			body:     `{"sitekey":"wy_prob_susp"}`,
			origin:   "https://app.wuyan.org",
			wantCode: http.StatusForbidden,
			wantType: "https://wuyan.org/probs/sitekey-suspended",
			wantErr:  "sitekey_suspended",
		},
		{
			name:     "issue missing_sitekey 400 slug",
			endpoint: "/v1/public/challenge/issue",
			body:     `{}`,
			origin:   "https://app.wuyan.org",
			wantCode: http.StatusBadRequest,
			wantType: "https://wuyan.org/probs/missing-sitekey",
			wantErr:  "missing_sitekey",
		},
	}

	for _, tc := range issueDegradeCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.endpoint, strings.NewReader(tc.body))
			req.RemoteAddr = "203.0.113.10:50000"
			req.Header.Set("Accept", ContentTypeProblemJSON)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.wantCode || rec.Header().Get("Content-Type") != ContentTypeProblemJSON {
				t.Fatalf("got status=%d ct=%q body=%s, want %d %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String(), tc.wantCode, ContentTypeProblemJSON)
			}
			var pd ProblemDetail
			if err := json.Unmarshal(rec.Body.Bytes(), &pd); err != nil {
				t.Fatalf("decode ProblemDetail: %v", err)
			}
			if pd.Type != tc.wantType || pd.Status != tc.wantCode || pd.Error != tc.wantErr || pd.Title == "" || pd.Instance != tc.endpoint {
				t.Fatalf("unexpected ProblemDetail: %+v", pd)
			}
		})
	}

	// 4. Rate limit (HTTP 429) on /v1/public/challenge/issue with Retry-After header + retry_after field.
	{
		// RateLimitPerMinute is 1; exhaust burst on non-whitelisted IP 203.0.113.99, then assert 429 problem+json.
		got429 := false
		for attempt := 0; attempt < 20; attempt++ {
			req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_prob_strict"}`))
			req.RemoteAddr = "203.0.113.99:51000"
			req.Header.Set("Origin", "https://app.wuyan.org")
			req.Header.Set("Accept", ContentTypeProblemJSON)
			req.Header.Set("traceparent", validTrace)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code == http.StatusTooManyRequests {
				got429 = true
				if rec.Header().Get("Content-Type") != ContentTypeProblemJSON {
					t.Fatalf("429 Content-Type=%q, want %s", rec.Header().Get("Content-Type"), ContentTypeProblemJSON)
				}
				retryHdr, err := strconv.Atoi(rec.Header().Get("Retry-After"))
				if err != nil || retryHdr <= 0 {
					t.Fatalf("expected positive Retry-After header on 429, got %q", rec.Header().Get("Retry-After"))
				}
				var pd ProblemDetail
				if err := json.Unmarshal(rec.Body.Bytes(), &pd); err != nil {
					t.Fatalf("decode 429 ProblemDetail: %v", err)
				}
				if pd.Type != "https://wuyan.org/probs/rate-limited" ||
					pd.Status != http.StatusTooManyRequests ||
					pd.Error != "rate_limited" ||
					pd.Sitekey != "wy_prob_strict" ||
					pd.RetryAfter != retryHdr ||
					pd.TraceID != wantTraceID {
					t.Fatalf("unexpected 429 ProblemDetail: %+v (Retry-After=%d)", pd, retryHdr)
				}
				break
			}
		}
		if !got429 {
			t.Fatalf("expected rate limiter to trigger HTTP 429 within 20 requests")
		}

		// Plain request from same rate-limited IP keeps legacy {"detail":"rate_limit_exceeded"} format.
		plain429Req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_prob_strict"}`))
		plain429Req.RemoteAddr = "203.0.113.99:51000"
		plain429Req.Header.Set("Origin", "https://app.wuyan.org")
		plain429Rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(plain429Rec, plain429Req)
		if plain429Rec.Code != http.StatusTooManyRequests || !strings.HasPrefix(plain429Rec.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("expected plain 429 application/json, got %d %q", plain429Rec.Code, plain429Rec.Header().Get("Content-Type"))
		}
		var legacyErr map[string]any
		_ = json.Unmarshal(plain429Rec.Body.Bytes(), &legacyErr)
		if legacyErr["detail"] != "rate_limit_exceeded" {
			t.Fatalf("expected legacy detail=rate_limit_exceeded, got %+v", legacyErr)
		}
	}
}

func TestW3CTraceparentValidationEchoAndInjectionDefense(t *testing.T) {
	valid1 := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	valid2 := "00-00000000000000000000000000000001-0000000000000001-00"

	for _, tc := range []struct {
		in      string
		wantID  string
		wantOK  bool
		comment string
	}{
		{valid1, "4bf92f3577b34da6a3ce929d0e0e4736", true, "canonical sampled v00"},
		{valid2, "00000000000000000000000000000001", true, "minimal non-zero trace and parent with 00 flags"},
		{"", "", false, "empty"},
		{"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "", false, "unsupported version 01"},
		{"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "", false, "invalid version ff"},
		{"00-00000000000000000000000000000000-00f067aa0ba902b7-01", "", false, "all-zero trace-id"},
		{"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", "", false, "all-zero parent-id"},
		{"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01", "", false, "uppercase trace-id"},
		{"00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01", "", false, "uppercase parent-id"},
		{"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0A", "", false, "uppercase flags"},
		{"00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01", "", false, "non-hex char"},
		{"00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "", false, "wrong separator"},
		{" " + valid1, "", false, "leading space"},
		{valid1 + " ", "", false, "trailing space"},
		{valid1[:54], "", false, "too short (54 bytes)"},
		{valid1 + "0", "", false, "too long (56 bytes)"},
		{valid1[:53] + "\r\n", "", false, "55-byte CRLF injection"},
		{valid1[:53] + "\x000", "", false, "55-byte NUL control byte"},
		{valid1 + "\r\nX-Injected: pwned", "", false, "CRLF header splitting payload"},
		{strings.Repeat("a", 4096), "", false, "oversized header"},
	} {
		gotTP, gotID, ok := parseValidTraceparent(tc.in)
		if ok != tc.wantOK || gotID != tc.wantID || (ok && gotTP != tc.in) {
			t.Fatalf("parseValidTraceparent(%s: %q) = (%q, %q, %v), want ok=%v id=%q",
				tc.comment, tc.in, gotTP, gotID, ok, tc.wantOK, tc.wantID)
		}
	}

	// Verify 0 heap allocations on parseValidTraceparent hot path.
	allocs := testing.AllocsPerRun(100, func() {
		_, _, _ = parseValidTraceparent(valid1)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op in parseValidTraceparent, got %v", allocs)
	}

	srv, ms := newTestServer(t, "test-hmac-traceparent", nil)
	defer ms.Close()

	// 1. Valid traceparent echoed verbatim on HTTP response headers.
	{
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Header.Set("traceparent", valid1)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if got := rec.Header().Get("traceparent"); got != valid1 {
			t.Fatalf("expected echoed traceparent %q, got %q", valid1, got)
		}
	}

	// 2. Invalid / all-zero / CRLF-injected / duplicate traceparent headers silently ignored & omitted from ProblemDetail.
	badInputs := [][]string{
		{"00-00000000000000000000000000000000-00f067aa0ba902b7-01"},
		{"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"},
		{"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"},
		{valid1 + "\r\nX-Injected: 1"},
		{valid1[:53] + "\r\n"},
		{valid1, valid2}, // Multiple traceparent headers must be ignored
	}
	for _, vals := range badInputs {
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{}`))
		req.Header.Set("Accept", ContentTypeProblemJSON)
		req.Header["Traceparent"] = vals
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if got := rec.Header().Get("traceparent"); got != "" {
			t.Fatalf("expected invalid traceparent %v to be dropped, got echoed %q", vals, got)
		}
		if gotInj := rec.Header().Get("X-Injected"); gotInj != "" {
			t.Fatalf("header injection succeeded for %v!", vals)
		}
		var pd ProblemDetail
		if err := json.Unmarshal(rec.Body.Bytes(), &pd); err != nil {
			t.Fatalf("decode ProblemDetail: %v", err)
		}
		if pd.TraceID != "" {
			t.Fatalf("expected empty trace_id for invalid traceparent %v, got %q", vals, pd.TraceID)
		}
	}
}

func solveAltchaWithSignals(t *testing.T, ch map[string]any, signals map[string]any) string {
	t.Helper()
	salt := ch["salt"].(string)
	target := ch["challenge"].(string)
	maxNum := int(ch["maxnumber"].(float64))
	for n := 0; n <= maxNum; n++ {
		if testSHA256Hex(salt+strconv.Itoa(n)) == target {
			payload := map[string]any{
				"algorithm": ch["algorithm"],
				"challenge": target,
				"number":    n,
				"salt":      salt,
				"signature": ch["signature"],
			}
			if signals != nil {
				payload["signals"] = signals
			}
			b, _ := json.Marshal(payload)
			return base64.StdEncoding.EncodeToString(b)
		}
	}
	t.Fatalf("could not solve altcha with signals")
	return ""
}

func TestMicroSignalsSiteverifyIntegrationAndSoftSubnetFeedback(t *testing.T) {
	srv, ms := newTestServer(t, "test-hmac-microsignals", nil)
	defer ms.Close()

	fixedNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedNow }

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	rt, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      1,
		AgentPublicKeys: []agentpass.PublicKeyEntry{
			{
				KeyID:           "msig-agent-k1",
				PublicKey:       base64.RawURLEncoding.EncodeToString(pub),
				AgentID:         "agt_msig",
				AllowedSitekeys: []string{"wy_msig"},
				QPSLimit:        100,
			},
		},
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "wy_msig",
				Secret:             "sec_msig",
				Provider:           wycrypto.ProviderAltcha,
				AllowedOrigins:     []string{"https://example.com"},
				MaxNumber:          600,
				Difficulty:         4,
				TTLSeconds:         120,
				RateLimitPerMinute: 120,
				AgentPolicy:        config.AgentPolicyAllowVerified,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(rt)

	issueChallenge := func() map[string]any {
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_msig"}`))
		req.RemoteAddr = "127.0.0.1:42000"
		req.Header.Set("Origin", "https://example.com")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("issue status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode issue: %v", err)
		}
		return out["challenge"].(map[string]any)
	}

	// 0. Zero-allocation check on extractTokenMicroSignals for both legacy and micro-signal tokens.
	{
		ch := issueChallenge()
		legacyTok := solveAltchaWithSignals(t, ch, nil)
		sigTok := solveAltchaWithSignals(t, ch, map[string]any{
			"dwell_ms":   520,
			"interacted": true,
			"webdriver":  false,
			"hidden":     false,
		})
		// Warm up scratch pool once; under -race Go's race detector may instrument up to 1 alloc.
		_ = extractTokenMicroSignals(legacyTok)
		_ = extractTokenMicroSignals(sigTok)
		allocsLegacy := testing.AllocsPerRun(200, func() {
			if s := extractTokenMicroSignals(legacyTok); s.Present {
				t.Fatal("expected Present=false")
			}
		})
		allocsPresent := testing.AllocsPerRun(200, func() {
			if s := extractTokenMicroSignals(sigTok); !s.Present || s.DwellMs != 520 {
				t.Fatal("expected Present=true DwellMs=520")
			}
		})
		if allocsLegacy > 1 || allocsPresent > 1 {
			t.Fatalf("expected <=1 allocs/op on extractTokenMicroSignals, got legacy=%v present=%v", allocsLegacy, allocsPresent)
		}
	}

	// 1. Legacy client without signals: 100% backward compatible, omits behavior_risk & behavior_flags.
	{
		tok := solveAltchaWithSignals(t, issueChallenge(), nil)
		body, _ := json.Marshal(map[string]any{
			"secret":   "sec_msig",
			"response": tok,
			"remoteip": "198.51.100.10",
			"solve_ms": 55,
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("legacy verify status=%d body=%s", rec.Code, rec.Body.String())
		}
		rawBody := rec.Body.String()
		if strings.Contains(rawBody, "behavior_risk") || strings.Contains(rawBody, "behavior_flags") {
			t.Fatalf("legacy verify must omit behavior_risk and behavior_flags: %s", rawBody)
		}
		var vr verifyResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &vr)
		if !vr.Success || vr.PrincipalType != "human" {
			t.Fatalf("unexpected legacy verifyResponse: %+v", vr)
		}
	}

	// 2. Normal human with embedded token signals (low): omits behavior_risk & behavior_flags, zero subnet boost.
	{
		tok := solveAltchaWithSignals(t, issueChallenge(), map[string]any{
			"dwell_ms":   780,
			"interacted": true,
			"webdriver":  false,
			"hidden":     false,
		})
		body, _ := json.Marshal(map[string]any{
			"secret":   "sec_msig",
			"response": tok,
			"remoteip": "198.51.101.22",
			"solve_ms": 60,
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		rawBody := rec.Body.String()
		if strings.Contains(rawBody, "behavior_risk") || strings.Contains(rawBody, "behavior_flags") {
			t.Fatalf("normal human low risk must omit behavior_risk and behavior_flags: %s", rawBody)
		}
		if got := srv.FeedbackStore().RiskBoost(parseRemotePeerAddr("198.51.101.99:1234"), fixedNow); got != 0 {
			t.Fatalf("normal human must not trigger subnet boost, got %d", got)
		}
	}

	// 3. Headless automation (webdriver:true in token): Success=true (no false block), behavior_risk="elevated",
	//    and injects +15 soft boost into masked /24 subnet so subsequent /issue escalates difficulty.
	{
		tok := solveAltchaWithSignals(t, issueChallenge(), map[string]any{
			"dwell_ms":   420,
			"interacted": true,
			"webdriver":  true,
			"hidden":     false,
		})
		body, _ := json.Marshal(map[string]any{
			"secret":   "sec_msig",
			"response": tok,
			"remoteip": "203.0.113.44",
			"solve_ms": 50,
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var vr verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &vr); err != nil {
			t.Fatalf("decode webdriver verify: %v", err)
		}
		if !vr.Success || vr.BehaviorRisk != adaptive.SignalLevelElevated || !reflect.DeepEqual(vr.BehaviorFlags, []string{adaptive.FlagAutomationWebdriver}) {
			t.Fatalf("unexpected webdriver verifyResponse: %+v", vr)
		}
		// Masked /24 sibling receives +15 boost for 10m; expires at +10m1s.
		sibIP := parseRemotePeerAddr("203.0.113.200:5000")
		if got := srv.FeedbackStore().RiskBoost(sibIP, fixedNow); got != 15 {
			t.Fatalf("expected /24 subnet boost=15 after webdriver signal, got %d", got)
		}
		if got := srv.FeedbackStore().RiskBoost(sibIP, fixedNow.Add(10*time.Minute+time.Second)); got != 0 {
			t.Fatalf("expected 10m soft boost to expire at +10m1s, got %d", got)
		}

		// Verify Auto-Pilot / passive risk soft escalation on next /issue from sibling in 203.0.113.0/24
		// (browser-like UA missing Accept-Language = +20, plus +15 subnet boost = 35 -> elevated tier!).
		nextIssue := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_msig"}`))
		nextIssue.RemoteAddr = "203.0.113.200:51000"
		nextIssue.Header.Set("Origin", "https://example.com")
		nextIssue.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
		nextIssue.Header.Set("Accept", "application/json")
		nextRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(nextRec, nextIssue)
		if gotTier := nextRec.Header().Get(adaptive.HeaderRiskTier); gotTier != string(adaptive.RiskTierElevated) {
			t.Fatalf("expected sibling /24 request to auto-escalate to elevated tier, got %q", gotTier)
		}
	}

	// 4. Request-body signals: webdriver + instant_no_interaction + solveAnomaly -> behavior_risk="high" & IPv6 masked boost.
	{
		tok := solveAltchaWithSignals(t, issueChallenge(), nil)
		body, _ := json.Marshal(map[string]any{
			"secret":   "sec_msig",
			"response": tok,
			"remoteip": "2001:db8:cafe:1234::beef",
			"solve_ms": 3,
			"signals": map[string]any{
				"dwell_ms":   15,
				"interacted": false,
				"webdriver":  true,
				"hidden":     false,
			},
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var vr verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &vr); err != nil {
			t.Fatalf("decode high risk verify: %v", err)
		}
		wantFlags := []string{
			adaptive.FlagAutomationWebdriver,
			adaptive.FlagInstantNoInteraction,
			adaptive.FlagSolveTimeAnomaly,
		}
		if !vr.Success || !vr.SolveAnomaly || vr.BehaviorRisk != adaptive.SignalLevelHigh || !reflect.DeepEqual(vr.BehaviorFlags, wantFlags) {
			t.Fatalf("unexpected high-risk verifyResponse: %+v", vr)
		}
		sibV6 := parseRemotePeerAddr("[2001:db8:cafe:1234::1]:443")
		if got := srv.FeedbackStore().RiskBoost(sibV6, fixedNow); got != 15 {
			t.Fatalf("expected IPv6 subnet boost=15 (not double-counted), got %d", got)
		}
	}

	// 5. Verified AI Agent fast path ignores behavioral micro-signals completely.
	{
		passport, err := agentpass.SignPassport(priv, agentpass.PassportClaims{
			Version:         1,
			KeyID:           "msig-agent-k1",
			JTI:             "jti_msig_1",
			AgentID:         "agt_msig",
			AllowedSitekeys: []string{"wy_msig"},
			IssuedAt:        fixedNow.Add(-5 * time.Second).Unix(),
			ExpiresAt:       fixedNow.Add(5 * time.Minute).Unix(),
		})
		if err != nil {
			t.Fatalf("SignPassport: %v", err)
		}
		body, _ := json.Marshal(map[string]any{
			"secret":   "sec_msig",
			"remoteip": "198.51.102.77",
			"signals": map[string]any{
				"dwell_ms":   0,
				"interacted": false,
				"webdriver":  true,
				"hidden":     true,
			},
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(agentpass.HeaderAgentPass, passport)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		rawBody := rec.Body.String()
		if strings.Contains(rawBody, "behavior_risk") || strings.Contains(rawBody, "behavior_flags") {
			t.Fatalf("authenticated AI Agent must bypass micro-signals: %s", rawBody)
		}
		if got := srv.FeedbackStore().RiskBoost(parseRemotePeerAddr("198.51.102.1:80"), fixedNow); got != 0 {
			t.Fatalf("authenticated AI Agent must not boost subnet, got %d", got)
		}
	}
}
