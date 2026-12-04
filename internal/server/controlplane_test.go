package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/config"
	"github.com/wordyeah/wordyeah-captcha/internal/controlplane"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
)

func boolPtr(b bool) *bool { return &b }

func TestHotReloadSitekeySuspensionBlocklistsAndKeyRotation(t *testing.T) {
	srv, ms := newTestServer(t, "hmac-wave1-test", nil)
	defer ms.Close()

	baseTime := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	var timeMu sync.Mutex
	currentTime := baseTime
	srv.nowFunc = func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return currentTime
	}

	// Hot-load a snapshot with:
	// - active key with previous_secret grace period
	// - suspended key
	// - blocked_origins and blocked_cidrs
	st1, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      10,
		GeneratedAt:   "2026-12-03T09:00:00Z",
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:                 "wy_pk_rot",
				Secret:                  "wy_sk_new",
				PreviousSecret:          "wy_sk_old",
				PreviousSecretExpiresAt: "2026-12-03T10:00:00Z",
				Enabled:                 boolPtr(true),
				Provider:                wycrypto.ProviderAltcha,
				AllowedOrigins:          []string{"https://blog.wuyan.org", "https://abuse.invalid"},
				MaxNumber:               1000,
				Difficulty:              2,
				TTLSeconds:              300,
				RateLimitPerMinute:      60,
			},
			{
				Sitekey:        "wy_pk_susp",
				Secret:         "wy_sk_susp",
				Enabled:        boolPtr(true),
				Suspended:      true,
				SuspendReason:  "abuse_detected",
				Provider:       wycrypto.ProviderAltcha,
				AllowedOrigins: []string{"https://blog.wuyan.org"},
			},
		},
		BlockedOrigins: []string{"https://abuse.invalid"},
		BlockedCIDRs:   []string{"198.51.100.0/24"},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(st1)

	// 1. Suspended sitekey returns 403 + {"error":"sitekey_suspended"} on issue.
	suspIssue := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_pk_susp"}`))
	suspIssue.RemoteAddr = "127.0.0.1:12345"
	suspIssue.Header.Set("Origin", "https://blog.wuyan.org")
	suspRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(suspRec, suspIssue)
	if suspRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for suspended sitekey, got %d body=%s", suspRec.Code, suspRec.Body.String())
	}
	var suspBody map[string]any
	_ = json.Unmarshal(suspRec.Body.Bytes(), &suspBody)
	if suspBody["error"] != "sitekey_suspended" {
		t.Fatalf("expected error=sitekey_suspended, got %+v", suspBody)
	}

	// 2. Suspended sitekey returns ["sitekey-suspended"] on /v1/siteverify.
	form := url.Values{}
	form.Set("secret", "wy_sk_susp")
	form.Set("response", "dummy")
	suspVerify := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(form.Encode()))
	suspVerify.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	suspVerifyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(suspVerifyRec, suspVerify)
	var svBody map[string]any
	_ = json.Unmarshal(suspVerifyRec.Body.Bytes(), &svBody)
	codes, _ := svBody["error-codes"].([]any)
	if svBody["success"] != false || len(codes) != 1 || codes[0] != "sitekey-suspended" {
		t.Fatalf("expected sitekey-suspended error code, got %+v", svBody)
	}

	// 3. Blocked origin returns 403 + {"error":"origin_blocked"} even if in allowed_origins.
	blkOrigin := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_pk_rot"}`))
	blkOrigin.RemoteAddr = "127.0.0.1:12345"
	blkOrigin.Header.Set("Origin", "https://abuse.invalid")
	blkOriginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(blkOriginRec, blkOrigin)
	if blkOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for blocked origin, got %d", blkOriginRec.Code)
	}
	var boBody map[string]any
	_ = json.Unmarshal(blkOriginRec.Body.Bytes(), &boBody)
	if boBody["error"] != "origin_blocked" {
		t.Fatalf("expected error=origin_blocked, got %+v", boBody)
	}

	// 4. Blocked CIDR returns 403 + {"error":"origin_blocked"}.
	blkCIDR := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_pk_rot"}`))
	blkCIDR.RemoteAddr = "198.51.100.77:55555"
	blkCIDR.Header.Set("Origin", "https://blog.wuyan.org")
	blkCIDRRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(blkCIDRRec, blkCIDR)
	if blkCIDRRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for blocked CIDR, got %d", blkCIDRRec.Code)
	}
	var bcBody map[string]any
	_ = json.Unmarshal(blkCIDRRec.Body.Bytes(), &bcBody)
	if bcBody["error"] != "origin_blocked" {
		t.Fatalf("expected error=origin_blocked for CIDR, got %+v", bcBody)
	}

	// Helper to issue + solve a fresh challenge for wy_pk_rot.
	issueAndSolve := func() string {
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_pk_rot"}`))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Origin", "https://blog.wuyan.org")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("issue failed: %d %s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return solveAltchaChallenge(t, out["challenge"].(map[string]any))
	}

	verifyWithSecret := func(secret, tok string) map[string]any {
		f := url.Values{}
		f.Set("secret", secret)
		f.Set("response", tok)
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}

	// 5. Within grace period: both primary and previous_secret verify successfully.
	if res := verifyWithSecret("wy_sk_old", issueAndSolve()); res["success"] != true {
		t.Fatalf("expected previous_secret to succeed during grace window: %+v", res)
	}
	if res := verifyWithSecret("wy_sk_new", issueAndSolve()); res["success"] != true {
		t.Fatalf("expected primary secret to succeed: %+v", res)
	}

	// 6. Advance clock past previous_secret_expires_at: previous_secret must fail, primary still passes.
	timeMu.Lock()
	currentTime = time.Date(2026, 12, 3, 10, 0, 1, 0, time.UTC)
	timeMu.Unlock()

	if res := verifyWithSecret("wy_sk_old", issueAndSolve()); res["success"] != false {
		t.Fatalf("expected expired previous_secret to fail: %+v", res)
	}
	if res := verifyWithSecret("wy_sk_new", issueAndSolve()); res["success"] != true {
		t.Fatalf("expected primary secret to still succeed after grace expiry: %+v", res)
	}

	// 7. Concurrent hot-swap + requests under -race (remove wy_pk_rot, add wy_pk_fresh).
	st2, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      11,
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:        "wy_pk_fresh",
				Secret:         "wy_sk_fresh",
				Enabled:        boolPtr(true),
				AllowedOrigins: []string{"https://blog.wuyan.org"},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState st2: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if i%2 == 0 {
				srv.SetRuntimeState(st2)
			} else {
				srv.SetRuntimeState(st1)
			}
		}
		srv.SetRuntimeState(st2)
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_pk_fresh"}`))
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Origin", "https://blog.wuyan.org")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
		}
	}()
	wg.Wait()

	// After final swap to st2, wy_pk_rot is removed and wy_pk_fresh is active.
	oldReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_pk_rot"}`))
	oldReq.Header.Set("Origin", "https://blog.wuyan.org")
	oldRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(oldRec, oldReq)
	if oldRec.Code != http.StatusForbidden {
		t.Fatalf("expected removed sitekey to return 403, got %d", oldRec.Code)
	}

	newReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_pk_fresh"}`))
	newReq.Header.Set("Origin", "https://blog.wuyan.org")
	newRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(newRec, newReq)
	if newRec.Code != http.StatusOK {
		t.Fatalf("expected hot-added sitekey to return 200, got %d body=%s", newRec.Code, newRec.Body.String())
	}
}

func TestServerUsageAggregatorIntegration(t *testing.T) {
	srv, ms := newTestServer(t, "hmac-usage-test", nil)
	defer ms.Close()

	fixedTime := time.Date(2026, 12, 3, 9, 5, 12, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedTime }

	var (
		mu      sync.Mutex
		batches []controlplane.UsageBatch
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if !controlplane.VerifySignature("usage-sec", raw, r.Header.Get(controlplane.SignatureHeader)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var b controlplane.UsageBatch
		_ = json.Unmarshal(raw, &b)
		mu.Lock()
		batches = append(batches, b)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	agg := controlplane.NewUsageAggregator(config.ControlPlaneConfig{
		URL:        ts.URL,
		Token:      "tok",
		HMACSecret: "usage-sec",
		NodeID:     "node-usage-01",
	})
	srv.SetUsageRecorder(agg)

	// Issue + verify + degrade
	issueReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_altcha"}`))
	issueReq.RemoteAddr = "127.0.0.1:12345"
	issueReq.Header.Set("Origin", "https://example.com")
	issueRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(issueRec, issueReq)
	if issueRec.Code != http.StatusOK {
		t.Fatalf("issue failed: %d", issueRec.Code)
	}
	var issued map[string]any
	_ = json.Unmarshal(issueRec.Body.Bytes(), &issued)
	tok := solveAltchaChallenge(t, issued["challenge"].(map[string]any))

	form := url.Values{}
	form.Set("secret", "sec_altcha")
	form.Set("response", tok)
	verReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(form.Encode()))
	verReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	verRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verRec, verReq)

	// Replay same token -> rejected
	repReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(form.Encode()))
	repReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	repRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(repRec, repReq)

	// Degrade
	degReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/degrade", strings.NewReader(`{"sitekey":"wy_altcha"}`))
	degReq.Header.Set("Origin", "https://example.com")
	degRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(degRec, degReq)

	if err := agg.FlushOnce(context.Background()); err != nil {
		t.Fatalf("FlushOnce: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(batches) != 1 || len(batches[0].Buckets) != 1 {
		t.Fatalf("expected 1 batch with 1 bucket, got %+v", batches)
	}
	b := batches[0].Buckets[0]
	if b.Sitekey != "wy_altcha" || b.MinuteUTC != "2026-12-03T09:05:00Z" ||
		b.Issued != 1 || b.Verified != 1 || b.Rejected != 1 || b.Degraded != 1 {
		t.Fatalf("unexpected usage counts: %+v", b)
	}
}

func TestServerUsageAggregatorAvgSolveMs(t *testing.T) {
	srv, ms := newTestServer(t, "hmac-solve-ms-test", nil)
	defer ms.Close()

	issueTime := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	verifyTime := issueTime.Add(1850 * time.Millisecond)
	curTime := issueTime
	srv.nowFunc = func() time.Time { return curTime }

	var (
		mu      sync.Mutex
		batches []controlplane.UsageBatch
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var b controlplane.UsageBatch
		_ = json.Unmarshal(raw, &b)
		mu.Lock()
		batches = append(batches, b)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	agg := controlplane.NewUsageAggregator(config.ControlPlaneConfig{
		URL:        ts.URL,
		Token:      "tok",
		HMACSecret: "sec",
		NodeID:     "captcha.wenpai.net",
		Region:     "cn",
	})
	srv.SetUsageRecorder(agg)

	// 1. Issue at T0, verify at T0+1850ms without explicit solve_ms -> elapsed_ms fallback = 1850ms.
	issueReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_altcha"}`))
	issueReq.RemoteAddr = "127.0.0.1:12345"
	issueReq.Header.Set("Origin", "https://example.com")
	issueRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(issueRec, issueReq)
	if issueRec.Code != http.StatusOK {
		t.Fatalf("issue 1 failed: %d", issueRec.Code)
	}
	var issued1 map[string]any
	_ = json.Unmarshal(issueRec.Body.Bytes(), &issued1)
	tok1 := solveAltchaChallenge(t, issued1["challenge"].(map[string]any))

	curTime = verifyTime
	form1 := url.Values{}
	form1.Set("secret", "sec_altcha")
	form1.Set("response", tok1)
	verReq1 := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(form1.Encode()))
	verReq1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	verRec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verRec1, verReq1)
	if verRec1.Code != http.StatusOK {
		t.Fatalf("verify 1 failed: %d", verRec1.Code)
	}

	// 2. Issue & verify with explicit solve_ms=2150 -> average = (1850 + 2150) / 2 = 2000ms.
	issueReq2 := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_altcha"}`))
	issueReq2.RemoteAddr = "127.0.0.1:12346"
	issueReq2.Header.Set("Origin", "https://example.com")
	issueRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(issueRec2, issueReq2)
	if issueRec2.Code != http.StatusOK {
		t.Fatalf("issue 2 failed: %d", issueRec2.Code)
	}
	var issued2 map[string]any
	_ = json.Unmarshal(issueRec2.Body.Bytes(), &issued2)
	tok2 := solveAltchaChallenge(t, issued2["challenge"].(map[string]any))

	verReq2 := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(`{"secret":"sec_altcha","response":"`+tok2+`","solve_ms":2150}`))
	verReq2.Header.Set("Content-Type", "application/json")
	verRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verRec2, verReq2)
	if verRec2.Code != http.StatusOK {
		t.Fatalf("verify 2 failed: %d", verRec2.Code)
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
	if b.Verified != 2 || b.AvgSolveMs != 2000 {
		t.Fatalf("expected verified=2 avg_solve_ms=2000, got %+v", b)
	}
}
