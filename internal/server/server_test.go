package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
