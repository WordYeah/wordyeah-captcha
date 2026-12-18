package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

// TestSecurityRegressionsWYCP0P1 verifies:
// - WYC-P0-1: req.Provider cannot downgrade/override sk.Provider, cap-sha256-v1 binds sitekey
//   cryptographically across restarts/cache eviction, and guardCrossSiteVerify fails closed on
//   untracked tokens lacking embedded sitekey.
// - WYC-P1-1: spoofed leftmost X-Forwarded-For cannot bypass IP blocklist or spoof allowlisted IP.
// - WYC-P1-2: RFC 9421 replay protection consumes single-use signatures in replay store and
//   does not falsely echo unverified expected_action.
func TestSecurityRegressionsWYCP0P1(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	fixedNow := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	cfg := &config.Config{
		Bind:           "127.0.0.1:0",
		HMACSecret:     "security-regression-hmac-secret-32bytes",
		TrustedProxies: []string{"127.0.0.1", "10.0.0.0/8"},
		IPWhitelist:    []string{"203.0.113.5"},
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "wy_pow_strict",
				Secret:             "sec_pow_strict",
				Provider:           wycrypto.ProviderPowV2,
				AllowedOrigins:     []string{"https://strict.example"},
				MaxNumber:          1000,
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 60,
				AgentPolicy:        config.AgentPolicyAllowVerified,
			},
			{
				Sitekey:            "wy_cap_a",
				Secret:             "sec_cap_a",
				Provider:           wycrypto.ProviderCap,
				AllowedOrigins:     []string{"https://capa.example"},
				Difficulty:         2,
				TTLSeconds:         120,
				RateLimitPerMinute: 60,
			},
			{
				Sitekey:            "wy_cap_b",
				Secret:             "sec_cap_b",
				Provider:           wycrypto.ProviderCap,
				AllowedOrigins:     []string{"https://capb.example"},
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
	srv.nowFunc = func() time.Time { return fixedNow }

	rt, err := controlplane.BuildRuntimeState(controlplane.SnapshotPayload{
		SchemaVersion: 1,
		Revision:      1,
		Sitekeys:      cfg.Sitekeys,
		BlockedCIDRs:  []string{"198.51.100.0/24"},
		AgentPublicKeys: []agentpass.PublicKeyEntry{
			{
				KeyID:           "wy_ak_sec",
				PublicKey:       pubB64,
				AgentID:         "agt_sec",
				AllowedSitekeys: []string{"wy_pow_strict"},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimeState: %v", err)
	}
	srv.SetRuntimeState(rt)

	// 1. WYC-P0-1: Client cannot override sk.Provider (PoW downgrade rejected with HTTP 400).
	{
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_pow_strict","provider":"cap-sha256-v1"}`))
		req.RemoteAddr = "192.0.2.10:55555"
		req.Header.Set("Origin", "https://strict.example")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on provider override downgrade, got %d: %s", rec.Code, rec.Body.String())
		}
	}

	// 2. WYC-P0-1: Cap token cross-sitekey verification fails even after issuedSitekeys cache is cleared.
	{
		issueReq := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_cap_a"}`))
		issueReq.RemoteAddr = "192.0.2.11:55555"
		issueReq.Header.Set("Origin", "https://capa.example")
		issueReq.Header.Set("Content-Type", "application/json")
		issueRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(issueRec, issueReq)
		if issueRec.Code != http.StatusOK {
			t.Fatalf("issue cap_a status=%d body=%s", issueRec.Code, issueRec.Body.String())
		}
		var issued map[string]any
		if err := json.Unmarshal(issueRec.Body.Bytes(), &issued); err != nil {
			t.Fatalf("decode cap_a issue: %v", err)
		}
		tokA := solveCapChallenge(t, issued["challenge"].(map[string]any))

		// Simulate node restart / cache eviction by clearing issuedSitekeys.
		srv.issuedMu.Lock()
		srv.issuedSitekeys = make(map[string]issuedSitekeyEntry)
		srv.issuedMu.Unlock()

		// Cross-site submit to wy_cap_b must be rejected with sitekey_mismatch without burning token.
		crossBody, _ := json.Marshal(map[string]any{"secret": "sec_cap_b", "token": tokA})
		crossReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(string(crossBody)))
		crossReq.Header.Set("Content-Type", "application/json")
		crossRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(crossRec, crossReq)
		var crossResp verifyResponse
		_ = json.Unmarshal(crossRec.Body.Bytes(), &crossResp)
		if crossResp.Success || crossResp.Reason != "sitekey_mismatch" {
			t.Fatalf("expected sitekey_mismatch for cross-site cap token after cache clear, got %+v", crossResp)
		}

		// Original sitekey wy_cap_a still verifies cleanly.
		okBody, _ := json.Marshal(map[string]any{"secret": "sec_cap_a", "token": tokA})
		okReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(string(okBody)))
		okReq.Header.Set("Content-Type", "application/json")
		okRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(okRec, okReq)
		var okResp verifyResponse
		_ = json.Unmarshal(okRec.Body.Bytes(), &okResp)
		if !okResp.Success {
			t.Fatalf("expected wy_cap_a token to remain valid, got %+v", okResp)
		}
	}

	// 3. WYC-P0-1: guardCrossSiteVerify fails closed on token lacking embedded sitekey and not in issuedSitekeys.
	{
		untrackedRaw, _ := json.Marshal(map[string]any{
			"token":      "abcdef0123456789abcdef0123456789",
			"salt":       "legacy_salt_without_sitekey",
			"difficulty": 2,
			"expires_at": fixedNow.Add(time.Minute).Unix(),
			"signature":  strings.Repeat("a", 64),
			"nonce":      1,
		})
		untrackedTok := base64.StdEncoding.EncodeToString(untrackedRaw)
		body, _ := json.Marshal(map[string]any{"secret": "sec_cap_a", "token": untrackedTok})
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var resp verifyResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp.Success || resp.Reason != "sitekey_mismatch" {
			t.Fatalf("expected guardCrossSiteVerify fail-closed sitekey_mismatch, got %+v", resp)
		}
	}

	// 4. WYC-P1-1: Spoofed leftmost X-Forwarded-For (whitelisted IP) cannot bypass CIDR blocklist.
	{
		req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_pow_strict"}`))
		req.RemoteAddr = "127.0.0.1:40000"
		req.Header.Set("Origin", "https://strict.example")
		req.Header.Set("Content-Type", "application/json")
		// Client in blocked 198.51.100.0/24 spoofs allowlisted 203.0.113.5 as leftmost hop.
		req.Header.Set("X-Forwarded-For", "203.0.113.5, 198.51.100.42, 10.1.2.3")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 origin_blocked for blocked CIDR behind spoofed XFF, got %d: %s", rec.Code, rec.Body.String())
		}
	}

	// 5. WYC-P1-2: RFC 9421 replay rejected on second submission & unverified expected_action not echoed.
	{
		req1 := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/siteverify", strings.NewReader(`{"secret":"sec_pow_strict","expected_action":"transfer:funds"}`))
		req1.Host = "captcha.wenpai.net"
		req1.Header.Set("Content-Type", "application/json")
		if err := agentpass.SignRFC9421Request(req1, "wy_ak_sec", priv, fixedNow.Add(-5*time.Second), fixedNow.Add(2*time.Minute)); err != nil {
			t.Fatalf("SignRFC9421Request: %v", err)
		}
		sigInput := req1.Header.Get("Signature-Input")
		sigVal := req1.Header.Get("Signature")

		rec1 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec1, req1)
		var resp1 verifyResponse
		_ = json.Unmarshal(rec1.Body.Bytes(), &resp1)
		if !resp1.Success || resp1.Action != "" {
			t.Fatalf("expected first RFC 9421 verify to succeed with empty Action, got %+v", resp1)
		}

		// Replay exact same RFC 9421 signature must fail with reason="replayed".
		req2 := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/siteverify", strings.NewReader(`{"secret":"sec_pow_strict","expected_action":"transfer:funds"}`))
		req2.Host = "captcha.wenpai.net"
		req2.Header.Set("Content-Type", "application/json")
		req2.Header.Set("Signature-Input", sigInput)
		req2.Header.Set("Signature", sigVal)

		rec2 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec2, req2)
		var resp2 verifyResponse
		_ = json.Unmarshal(rec2.Body.Bytes(), &resp2)
		if resp2.Success || resp2.Reason != "replayed" {
			t.Fatalf("expected replayed RFC 9421 rejection, got %+v", resp2)
		}
	}
}

func TestWhitelistedIPSkipsAutoPilotAndAltchaLuckyLowNumberNoAnomaly(t *testing.T) {
	cfg := &config.Config{
		HMACSecret:     "test-hmac-whitelist-lucky-32bytes",
		TrustedProxies: []string{"127.0.0.1"},
		IPWhitelist:    []string{"203.0.113.77"},
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            "wy_wl_lucky",
				Secret:             "sec_wl_lucky",
				Provider:           wycrypto.ProviderAltcha,
				AllowedOrigins:     []string{"https://example.com"},
				MaxNumber:          100, // guarantees solved number < 500
				Difficulty:         4,
				TTLSeconds:         120,
				RateLimitPerMinute: 120,
				AutoPilotEnabled:   true,
			},
		},
	}
	if err := cfg.Finalize(); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	kr, err := wycrypto.NewKeyRing(cfg.HMACSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	srv := New(cfg, wycrypto.NewService(kr), store.NewMemoryStore(5*time.Minute), adaptive.NewLimiter(), metrics.NewRegistry())
	fixedNow := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time { return fixedNow }

	// Push sitekey into AutoPilot under_attack state.
	for i := 0; i < 50; i++ {
		srv.autoPilot.Record("wy_wl_lucky", adaptive.OutcomeRejected, 50, fixedNow.Add(time.Duration(i%30)*time.Second))
	}

	// Whitelisted IP must NOT be escalated by AutoPilot (stays altcha-sha256-v1, MaxNumber=100, Tier=0).
	req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", strings.NewReader(`{"sitekey":"wy_wl_lucky"}`))
	req.RemoteAddr = "127.0.0.1:45001"
	req.Header.Set("X-Forwarded-For", "203.0.113.77")
	req.Header.Set("Origin", "https://example.com")
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("issue status=%d body=%s", rec.Code, rec.Body.String())
	}
	var issued map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatalf("unmarshal issued: %v", err)
	}
	if issued["provider"] != wycrypto.ProviderAltcha {
		t.Fatalf("whitelisted IP must stay on baseline provider %s, got %v", wycrypto.ProviderAltcha, issued["provider"])
	}
	ch := issued["challenge"].(map[string]any)
	if int(ch["maxnumber"].(float64)) != 100 {
		t.Fatalf("whitelisted IP must keep baseline maxnumber=100, got %v", ch["maxnumber"])
	}

	// Solve the lucky low-number (< 500) ALTCHA challenge with solve_ms=2 -> must NOT trigger solve_anomaly!
	tok := solveAltchaChallenge(t, ch)
	vBody, _ := json.Marshal(map[string]any{
		"secret":   "sec_wl_lucky",
		"response": tok,
		"remoteip": "198.51.100.20",
		"solve_ms": 2,
	})
	vReq := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(vBody))
	vReq.Header.Set("Content-Type", "application/json")
	vRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(vRec, vReq)
	var vResp verifyResponse
	if err := json.Unmarshal(vRec.Body.Bytes(), &vResp); err != nil {
		t.Fatalf("decode verifyResponse: %v", err)
	}
	if !vResp.Success || vResp.SolveAnomaly {
		t.Fatalf("lucky low ALTCHA number (<500) must succeed with solve_anomaly=false, got %+v", vResp)
	}
	if boost := srv.FeedbackStore().RiskBoost(parseRemotePeerAddr("198.51.100.99:1234"), fixedNow); boost != 0 {
		t.Fatalf("lucky low ALTCHA number must not penalize /24 subnet, got boost=%d", boost)
	}
}
