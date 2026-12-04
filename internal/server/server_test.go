package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/adaptive"
	"github.com/wordyeah/wordyeah-captcha/internal/config"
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
