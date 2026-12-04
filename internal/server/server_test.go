package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
