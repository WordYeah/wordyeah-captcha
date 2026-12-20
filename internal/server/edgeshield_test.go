package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/adaptive"
	"github.com/wordyeah/wordyeah-captcha/internal/agentpass"
	"github.com/wordyeah/wordyeah-captcha/internal/config"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
	"github.com/wordyeah/wordyeah-captcha/internal/edgeshield"
	"github.com/wordyeah/wordyeah-captcha/internal/metrics"
	"github.com/wordyeah/wordyeah-captcha/internal/store"
)

func newEdgeShieldTestServer(t *testing.T) (*Server, ed25519.PrivateKey) {
	t.Helper()
	cfg := &config.Config{
		HMACSecret:     "edge-shield-e2e-test-secret-32-bytes",
		TrustedProxies: []string{"127.0.0.1", "::1"},
	}
	if err := cfg.Finalize(); err != nil {
		t.Fatalf("cfg.Finalize: %v", err)
	}
	kr, err := wycrypto.NewKeyRing(cfg.HMACSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	srv := New(cfg, wycrypto.NewService(kr), store.NewMemoryStore(5*time.Minute), adaptive.NewLimiter(), metrics.NewRegistry())
	fixedNow := time.Unix(1734500000, 0)
	srv.nowFunc = func() time.Time { return fixedNow }

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	st := srv.RuntimeState()
	st.AgentPublicKeys = []agentpass.PublicKeyEntry{{
		KeyID:           "wy_ak_edge",
		PublicKey:       base64.RawURLEncoding.EncodeToString(pub),
		AgentID:         "agent_cocobook",
		AllowedSitekeys: []string{"wy_pk_library"},
	}}
	st.AgentVerifier = agentpass.NewVerifier(st.AgentPublicKeys, nil)
	srv.SetRuntimeState(st)
	return srv, priv
}

func TestEdgeShieldEndToEndFlow(t *testing.T) {
	srv, priv := newEdgeShieldTestServer(t)
	h := srv.Handler()

	// 1. Direct untrusted external caller must receive 403 on /v1/edge/check & /v1/edge/honeypot.
	untrusted := httptest.NewRequest(http.MethodGet, "/v1/edge/check", nil)
	untrusted.RemoteAddr = "198.51.100.10:54321"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, untrusted)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted peer on /v1/edge/check, got %d", rec.Code)
	}

	// 2. Clean human browser behind trusted Nginx -> 200 low_risk_pass (zero friction).
	humanReq := httptest.NewRequest(http.MethodGet, "/v1/edge/check?allow_bots=1&bypass_prefixes=/iiif/,/api/", nil)
	humanReq.RemoteAddr = "127.0.0.1:40001"
	humanReq.Header.Set("X-Original-Host", "library.cocobook.com")
	humanReq.Header.Set("X-Original-URI", "/document/CB-000760")
	humanReq.Header.Set("X-Forwarded-For", "114.80.10.20")
	humanReq.Header.Set("X-SSL-Protocol", "TLSv1.3")
	humanReq.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	humanReq.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	humanReq.Header.Set("Sec-Fetch-Mode", "navigate")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, humanReq)
	if rec.Code != http.StatusOK || rec.Header().Get("X-WordYeah-Edge-Decision") != "low_risk_pass" {
		t.Fatalf("expected 200 low_risk_pass for clean human, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}

	// 3. Static/API/IIIF bypass always returns 200 even for script UA.
	iiifReq := httptest.NewRequest(http.MethodGet, "/v1/edge/check?bypass_prefixes=/iiif/,/api/", nil)
	iiifReq.RemoteAddr = "127.0.0.1:40002"
	iiifReq.Header.Set("X-Original-Host", "library.cocobook.com")
	iiifReq.Header.Set("X-Original-URI", "/iiif/3/760/manifest")
	iiifReq.Header.Set("User-Agent", "python-requests/2.31")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, iiifReq)
	if rec.Code != http.StatusOK || rec.Header().Get("X-WordYeah-Edge-Decision") != "bypass_prefix" {
		t.Fatalf("expected 200 bypass_prefix for /iiif/, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}

	// 4. Verified Googlebot CIDR passes; spoofed Googlebot from non-Google IP gets 401 challenge_required.
	goodBot := httptest.NewRequest(http.MethodGet, "/v1/edge/check?allow_bots=1", nil)
	goodBot.RemoteAddr = "127.0.0.1:40003"
	goodBot.Header.Set("X-Original-Host", "library.cocobook.com")
	goodBot.Header.Set("X-Original-URI", "/document/CB-000760")
	goodBot.Header.Set("X-Forwarded-For", "66.249.66.1")
	goodBot.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, goodBot)
	if rec.Code != http.StatusOK || rec.Header().Get("X-WordYeah-Edge-Decision") != "verified_search_bot" {
		t.Fatalf("expected 200 verified_search_bot, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}

	fakeBot := httptest.NewRequest(http.MethodGet, "/v1/edge/check?allow_bots=1", nil)
	fakeBot.RemoteAddr = "127.0.0.1:40004"
	fakeBot.Header.Set("X-Original-Host", "library.cocobook.com")
	fakeBot.Header.Set("X-Original-URI", "/document/CB-000760")
	fakeBot.Header.Set("X-Forwarded-For", "45.133.1.99")
	fakeBot.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, fakeBot)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("X-WordYeah-Edge-Decision") != "challenge_required" {
		t.Fatalf("expected 401 challenge_required for spoofed Googlebot, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}

	// 5. Verified AI Agent Passport passes directly even under_attack=1 (zero HTML interstitial).
	passportTok, err := agentpass.SignPassport(priv, agentpass.PassportClaims{
		Version:         1,
		KeyID:           "wy_ak_edge",
		JTI:             "jti_edge_test_1",
		AgentID:         "agent_cocobook",
		OwnerID:         "owner_test",
		AllowedSitekeys: []string{"wy_pk_library"},
		IssuedAt:        srv.nowFunc().Unix() - 5,
		ExpiresAt:       srv.nowFunc().Unix() + 300,
	})
	if err != nil {
		t.Fatalf("SignPassport: %v", err)
	}
	agentReq := httptest.NewRequest(http.MethodGet, "/v1/edge/check?under_attack=1&sitekey=wy_pk_library", nil)
	agentReq.RemoteAddr = "127.0.0.1:40005"
	agentReq.Header.Set("X-Original-Host", "library.cocobook.com")
	agentReq.Header.Set("X-Original-URI", "/document/CB-000760")
	agentReq.Header.Set("User-Agent", "python-httpx/0.27")
	agentReq.Header.Set(agentpass.HeaderAgentPass, passportTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, agentReq)
	if rec.Code != http.StatusOK || rec.Header().Get("X-WordYeah-Edge-Decision") != "agent_pass" {
		t.Fatalf("expected 200 agent_pass for verified AI agent, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}

	// 6. Full challenge -> solve -> pass -> replay reject -> clearance cookie round-trip.
	chReq := httptest.NewRequest(http.MethodGet, "/v1/edge/challenge?difficulty=2&pass_endpoint=/_wy_edge/pass", nil)
	chReq.RemoteAddr = "127.0.0.1:40006"
	chReq.Header.Set("X-Original-Host", "library.cocobook.com")
	chReq.Header.Set("Accept-Language", "zh-CN")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, chReq)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 challenge HTML, got %d", rec.Code)
	}
	html := rec.Body.String()
	if !strings.Contains(html, "<title>安全连接核验 · 无言边缘盾</title>") || !strings.Contains(html, `<meta name="wordyeah-edgeshield" content="1">`) || !strings.Contains(html, `data-wordyeah-edgeshield="1"`) {
		t.Fatalf("expected 无言边缘盾 title and wordyeah-edgeshield semantic markers in interstitial HTML")
	}
	mTok := regexp.MustCompile(`var T="([^"]+)",N="([^"]+)"`).FindStringSubmatch(html)
	if len(mTok) != 3 {
		t.Fatalf("could not extract token/nonce from interstitial HTML")
	}
	tok, nonce := mTok[1], mTok[2]

	sol := ""
	for i := 0; i < 50000; i++ {
		c := strconv.Itoa(i)
		if edgeshield.VerifyPoW(nonce, c, 2) {
			sol = c
			break
		}
	}
	if sol == "" {
		t.Fatal("failed to solve diff=2 PoW")
	}

	form := url.Values{"token": {tok}, "solution": {sol}}.Encode()
	passReq := httptest.NewRequest(http.MethodPost, "/v1/edge/pass", strings.NewReader(form))
	passReq.RemoteAddr = "127.0.0.1:40007"
	passReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	passReq.Header.Set("X-Original-Host", "library.cocobook.com")
	passReq.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, passReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /v1/edge/pass, got %d: %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != edgeshield.CookieName || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("expected HttpOnly+Secure wy_edge_clearance cookie, got %+v", cookies)
	}

	// Replaying the same solved challenge token must be rejected (403 challenge_replayed).
	replayReq := httptest.NewRequest(http.MethodPost, "/v1/edge/pass", strings.NewReader(form))
	replayReq.RemoteAddr = "127.0.0.1:40008"
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayReq.Header.Set("X-Original-Host", "library.cocobook.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, replayReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on replayed edge PoW token, got %d", rec.Code)
	}

	// Subsequent /v1/edge/check with minted clearance cookie passes even under_attack=1.
	withCookie := httptest.NewRequest(http.MethodGet, "/v1/edge/check?under_attack=1", nil)
	withCookie.RemoteAddr = "127.0.0.1:40009"
	withCookie.Header.Set("X-Original-Host", "library.cocobook.com")
	withCookie.Header.Set("X-Original-URI", "/document/CB-000760")
	withCookie.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, withCookie)
	if rec.Code != http.StatusOK || rec.Header().Get("X-WordYeah-Edge-Decision") != "valid_clearance" {
		t.Fatalf("expected 200 valid_clearance with cookie, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}

	// 7. Self-check probe on /v1/edge/honeypot returns 404 without poisoning the /24 subnet,
	// whereas a real scraper honeypot hit escalates the entire /24 subnet.
	scTrapReq := httptest.NewRequest(http.MethodGet, "/v1/edge/honeypot", nil)
	scTrapReq.RemoteAddr = "127.0.0.1:40010"
	scTrapReq.Header.Set("X-Forwarded-For", "114.80.10.99")
	scTrapReq.Header.Set(HeaderSelfCheck, "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, scTrapReq)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 from self-check /v1/edge/honeypot, got %d", rec.Code)
	}
	afterScTrap := httptest.NewRequest(http.MethodGet, "/v1/edge/check", nil)
	afterScTrap.RemoteAddr = "127.0.0.1:40010"
	afterScTrap.Header.Set("X-Original-Host", "library.cocobook.com")
	afterScTrap.Header.Set("X-Original-URI", "/document/CB-000760")
	afterScTrap.Header.Set("X-Forwarded-For", "114.80.10.20")
	afterScTrap.Header.Set("X-SSL-Protocol", "TLSv1.3")
	afterScTrap.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	afterScTrap.Header.Set("Accept-Language", "zh-CN")
	afterScTrap.Header.Set("Sec-Fetch-Mode", "navigate")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, afterScTrap)
	if rec.Code != http.StatusOK || rec.Header().Get("X-WordYeah-Edge-Decision") != "low_risk_pass" {
		t.Fatalf("expected self-check honeypot probe not to poison /24 subnet, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}

	trapReq := httptest.NewRequest(http.MethodGet, "/v1/edge/honeypot", nil)
	trapReq.RemoteAddr = "127.0.0.1:40010"
	trapReq.Header.Set("X-Forwarded-For", "114.80.10.99")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, trapReq)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 from /v1/edge/honeypot, got %d", rec.Code)
	}

	afterTrap := httptest.NewRequest(http.MethodGet, "/v1/edge/check", nil)
	afterTrap.RemoteAddr = "127.0.0.1:40011"
	afterTrap.Header.Set("X-Original-Host", "library.cocobook.com")
	afterTrap.Header.Set("X-Original-URI", "/document/CB-000760")
	afterTrap.Header.Set("X-Forwarded-For", "114.80.10.20") // same /24 as trap hit!
	afterTrap.Header.Set("X-SSL-Protocol", "TLSv1.3")
	afterTrap.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	afterTrap.Header.Set("Accept-Language", "zh-CN")
	afterTrap.Header.Set("Sec-Fetch-Mode", "navigate")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, afterTrap)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("X-WordYeah-Edge-Decision") != "challenge_required" {
		t.Fatalf("expected 401 challenge_required after /24 honeypot hit, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}
}

func TestEdgeShieldSecurityRegressions(t *testing.T) {
	srv, priv := newEdgeShieldTestServer(t)
	h := srv.Handler()

	// P0-3: Untrusted external caller MUST receive 403 on ALL /v1/edge/* endpoints.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/edge/check"},
		{http.MethodGet, "/v1/edge/challenge?force_difficulty=1"},
		{http.MethodPost, "/v1/edge/pass"},
		{http.MethodGet, "/v1/edge/honeypot"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("token=a&solution=1"))
		req.RemoteAddr = "198.51.100.10:55555"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for untrusted peer on %s %s, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// P0-3: force_difficulty=1 MUST NOT downgrade below risk-assessed difficulty.
	downgradeReq := httptest.NewRequest(http.MethodGet, "/v1/edge/challenge?difficulty=4&force_difficulty=1", nil)
	downgradeReq.RemoteAddr = "127.0.0.1:41001"
	downgradeReq.Header.Set("X-Original-Host", "library.cocobook.com")
	downgradeReq.Header.Set("X-CSP-Nonce", "nonceXYZ123")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, downgradeReq)
	if rec.Code != http.StatusAccepted || rec.Header().Get("X-WordYeah-Edge-Difficulty") != "4" {
		t.Fatalf("expected 202 with difficulty=4 (no downgrade), got %d diff=%q", rec.Code, rec.Header().Get("X-WordYeah-Edge-Difficulty"))
	}
	if !strings.Contains(rec.Body.String(), `<script nonce="nonceXYZ123">`) {
		t.Fatalf("expected X-CSP-Nonce forwarded into interstitial script tag")
	}

	// force_difficulty CAN raise difficulty above risk-assessed difficulty.
	raiseReq := httptest.NewRequest(http.MethodGet, "/v1/edge/challenge?difficulty=2&force_difficulty=5", nil)
	raiseReq.RemoteAddr = "127.0.0.1:41002"
	raiseReq.Header.Set("X-Original-Host", "library.cocobook.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, raiseReq)
	if rec.Code != http.StatusAccepted || rec.Header().Get("X-WordYeah-Edge-Difficulty") != "5" {
		t.Fatalf("expected 202 with raised difficulty=5, got %d diff=%q", rec.Code, rec.Header().Get("X-WordYeah-Edge-Difficulty"))
	}

	// P0-1: Path traversal must NOT bypass /v1/edge/check even under_attack=1.
	travReq := httptest.NewRequest(http.MethodGet, "/v1/edge/check?under_attack=1", nil)
	travReq.RemoteAddr = "127.0.0.1:41003"
	travReq.Header.Set("X-Original-Host", "library.cocobook.com")
	travReq.Header.Set("X-Original-URI", "/.well-known/../document/CB-000760")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, travReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for traversal URI under_attack=1, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}

	// P0-2: Spoofed t13 X-SSL-JA4 cannot suppress TLSv1.2 mismatch detection.
	spoofTLS := httptest.NewRequest(http.MethodGet, "/v1/edge/check", nil)
	spoofTLS.RemoteAddr = "127.0.0.1:41004"
	spoofTLS.Header.Set("X-Original-Host", "library.cocobook.com")
	spoofTLS.Header.Set("X-Original-URI", "/document/CB-000760")
	spoofTLS.Header.Set("X-SSL-Protocol", "TLSv1.2")
	spoofTLS.Header.Set("X-SSL-JA4", "t13d1516h2_8daaf6152771_e5627efa2ab1")
	spoofTLS.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	spoofTLS.Header.Set("Accept-Language", "en-US")
	spoofTLS.Header.Set("Sec-Fetch-Mode", "navigate")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, spoofTLS)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when TLSv1.2 contradicts spoofed t13 JA4, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}

	// P0-4: RFC 9421 verification uses X-Original-Method/Host/URI AND consumes ReplayKey.
	origClientReq := httptest.NewRequest(http.MethodPost, "https://library.cocobook.com/document/CB-000760?page=2", nil)
	origClientReq.Host = "library.cocobook.com"
	now := srv.nowFunc()
	if err := agentpass.SignRFC9421Request(origClientReq, "wy_ak_edge", priv, now.Add(-5*time.Second), now.Add(2*time.Minute)); err != nil {
		t.Fatalf("SignRFC9421Request: %v", err)
	}
	subReq := httptest.NewRequest(http.MethodGet, "/v1/edge/check?under_attack=1&sitekey=wy_pk_library", nil)
	subReq.RemoteAddr = "127.0.0.1:41005"
	subReq.Host = "127.0.0.1:16091"
	subReq.Header.Set("X-Original-Method", http.MethodPost)
	subReq.Header.Set("X-Original-Host", "library.cocobook.com")
	subReq.Header.Set("X-Original-URI", "/document/CB-000760?page=2")
	subReq.Header.Set("X-Forwarded-Proto", "https")
	subReq.Header.Set("Signature-Input", origClientReq.Header.Get("Signature-Input"))
	subReq.Header.Set("Signature", origClientReq.Header.Get("Signature"))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, subReq)
	if rec.Code != http.StatusOK || rec.Header().Get("X-WordYeah-Edge-Auth") != "rfc9421" {
		t.Fatalf("expected 200 rfc9421 via reconstructed original request, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}
	// Replay of the exact same RFC 9421 signature MUST be rejected (401).
	subReplay := subReq.Clone(subReq.Context())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, subReplay)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed RFC 9421 signature, got %d", rec.Code)
	}

	// P0-7: Non-safe method (POST) & AJAX/JSON requests receive structured 403 JSON instead of 405/HTML.
	for _, tc := range []struct {
		name   string
		method string
		hdrs   map[string]string
	}{
		{"direct POST (Caddy rewrite)", http.MethodPost, nil},
		{"Nginx X-Original-Method POST", http.MethodGet, map[string]string{"X-Original-Method": "POST"}},
		{"XHR AJAX GET", http.MethodGet, map[string]string{"X-Requested-With": "XMLHttpRequest"}},
		{"JSON Accept GET", http.MethodGet, map[string]string{"Accept": "application/json"}},
	} {
		req := httptest.NewRequest(tc.method, "/v1/edge/challenge", nil)
		req.RemoteAddr = "127.0.0.1:41006"
		req.Header.Set("X-Original-Host", "library.cocobook.com")
		for k, v := range tc.hdrs {
			req.Header.Set(k, v)
		}
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"edge_challenge_required"`) || !strings.Contains(rec.Body.String(), `"reload_required":true`) {
			t.Fatalf("%s: expected 403 JSON edge_challenge_required, got %d: %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// P0-7: handleEdgePass clamps ttl > 1800 so minted cookie is always accepted by handleEdgeCheck.
	chReq := httptest.NewRequest(http.MethodGet, "/v1/edge/challenge?difficulty=1", nil)
	chReq.RemoteAddr = "127.0.0.1:41007"
	chReq.Header.Set("X-Original-Host", "library.cocobook.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, chReq)
	mTok := regexp.MustCompile(`var T="([^"]+)",N="([^"]+)"`).FindStringSubmatch(rec.Body.String())
	if len(mTok) != 3 {
		t.Fatalf("failed to parse token/nonce")
	}
	sol := ""
	for i := 0; i < 10000; i++ {
		if edgeshield.VerifyPoW(mTok[2], strconv.Itoa(i), 1) {
			sol = strconv.Itoa(i)
			break
		}
	}
	passReq := httptest.NewRequest(http.MethodPost, "/v1/edge/pass?ttl=86400", strings.NewReader(url.Values{"token": {mTok[1]}, "solution": {sol}}.Encode()))
	passReq.RemoteAddr = "127.0.0.1:41008"
	passReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	passReq.Header.Set("X-Original-Host", "library.cocobook.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, passReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /v1/edge/pass?ttl=86400, got %d: %s", rec.Code, rec.Body.String())
	}
	ck := rec.Result().Cookies()
	if len(ck) == 0 || ck[0].MaxAge > edgeshield.MaxCookieTTL {
		t.Fatalf("expected cookie MaxAge <= %d, got %+v", edgeshield.MaxCookieTTL, ck)
	}
	chk := httptest.NewRequest(http.MethodGet, "/v1/edge/check?under_attack=1", nil)
	chk.RemoteAddr = "127.0.0.1:41009"
	chk.Header.Set("X-Original-Host", "library.cocobook.com")
	chk.Header.Set("X-Original-URI", "/document/CB-000760")
	chk.AddCookie(ck[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, chk)
	if rec.Code != http.StatusOK || rec.Header().Get("X-WordYeah-Edge-Decision") != "valid_clearance" {
		t.Fatalf("expected clamped cookie to pass /v1/edge/check, got %d (%s)", rec.Code, rec.Header().Get("X-WordYeah-Edge-Decision"))
	}
}
