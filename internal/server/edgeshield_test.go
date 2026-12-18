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
	chReq := httptest.NewRequest(http.MethodGet, "/v1/edge/challenge?force_difficulty=2&pass_endpoint=/_wy_edge/pass", nil)
	chReq.RemoteAddr = "127.0.0.1:40006"
	chReq.Header.Set("X-Original-Host", "library.cocobook.com")
	chReq.Header.Set("Accept-Language", "zh-CN")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, chReq)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 challenge HTML, got %d", rec.Code)
	}
	html := rec.Body.String()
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

	// 7. Honeypot hit escalates the entire /24 subnet so even a clean browser UA from that /24 gets challenged.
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
