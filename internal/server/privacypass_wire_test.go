package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/agentpass"
	"github.com/wordyeah/wordyeah-captcha/internal/config"
	"github.com/wordyeah/wordyeah-captcha/internal/controlplane"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
	"github.com/wordyeah/wordyeah-captcha/internal/metrics"
	"github.com/wordyeah/wordyeah-captcha/internal/privacypass"
	"github.com/wordyeah/wordyeah-captcha/internal/store"
)

func TestSiteverifyPrivacyPassEndToEndAndReplay(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	issuer, err := privacypass.NewIssuer(priv)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}

	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	cfg := &config.Config{
		HMACSecret: "test-hmac-secret-privacypass-32bytes",
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:         "wy_pk_alpha",
				Secret:          "wy_sk_alpha",
				PrimaryHostname: "alpha.example.com",
				Provider:        "wordyeah-pow-v2",
			},
			{
				Sitekey:         "wy_pk_beta",
				Secret:          "wy_sk_beta",
				PrimaryHostname: "beta.example.com",
				Provider:        "wordyeah-pow-v2",
			},
		},
	}
	kr, err := wycrypto.NewKeyRing(cfg.HMACSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	srv := New(cfg, wycrypto.NewService(kr), store.NewMemoryStore(time.Minute), nil, metrics.NewRegistry())
	srv.nowFunc = func() time.Time { return now }

	// Populate RuntimeState with Ed25519 public key so Server auto-builds ppVerifier.
	st := controlplane.NewStaticState(cfg.Sitekeys)
	st.AgentPublicKeys = []agentpass.PublicKeyEntry{
		{KeyID: "wy_ak_pp_1", PublicKey: base64.RawURLEncoding.EncodeToString(pub)},
	}
	srv.SetRuntimeState(st)

	tokens, err := issuer.MintBatch("wy_pk_alpha", 2, 10*time.Minute, now)
	if err != nil {
		t.Fatalf("MintBatch: %v", err)
	}

	callVerify := func(secret, sitekey, token string) verifyResponse {
		body, _ := json.Marshal(map[string]string{
			"secret":          secret,
			"sitekey":         sitekey,
			"expected_action": "wp_comment",
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/siteverify", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", privacypass.BuildAuthorizationHeader(token))
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200, got %d: %s", rr.Code, rr.Body.String())
		}
		var resp verifyResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode verifyResponse: %v", err)
		}
		return resp
	}

	// 1. Cross-sitekey/workspace must be rejected WITHOUT burning token[0].
	cross := callVerify("wy_sk_beta", "wy_pk_beta", tokens[0])
	if cross.Success || cross.Reason != privacypass.ReasonWorkspaceMismatch {
		t.Fatalf("expected workspace_mismatch, got %+v", cross)
	}

	// 2. First legitimate redeem on wy_pk_alpha succeeds and does not falsely echo unverified expected_action.
	okResp := callVerify("wy_sk_alpha", "wy_pk_alpha", tokens[0])
	if !okResp.Success || okResp.AuthMethod != "privacy_pass" || okResp.PrincipalType != "human" || okResp.Action != "" {
		t.Fatalf("expected valid privacy_pass redeem with empty Action, got %+v", okResp)
	}

	// 3. Replay of token[0] is rejected.
	replay := callVerify("wy_sk_alpha", "wy_pk_alpha", tokens[0])
	if replay.Success || replay.Reason != privacypass.ReasonTokenReplayed {
		t.Fatalf("expected token_replayed, got %+v", replay)
	}

	// 4. Second distinct token in batch succeeds independently.
	ok2 := callVerify("wy_sk_alpha", "wy_pk_alpha", tokens[1])
	if !ok2.Success {
		t.Fatalf("expected second token in batch to redeem cleanly, got %+v", ok2)
	}

	// 4b. Clearing AgentPublicKeys via SetRuntimeState immediately invalidates stale ppVerifier.
	moreTokens, err := issuer.MintBatch("wy_pk_alpha", 1, 10*time.Minute, now)
	if err != nil {
		t.Fatalf("MintBatch more: %v", err)
	}
	emptyState := controlplane.NewStaticState(cfg.Sitekeys)
	emptyState.AgentPublicKeys = nil
	srv.SetRuntimeState(emptyState)
	staleResp := callVerify("wy_sk_alpha", "wy_pk_alpha", moreTokens[0])
	if staleResp.Success || staleResp.Reason != "privacy_pass_unconfigured" {
		t.Fatalf("expected privacy_pass_unconfigured after clearing keys, got %+v", staleResp)
	}
	// Restore key state for remaining checks.
	srv.SetRuntimeState(st)

	// 5. Well-known agent doc advertises v0.9.0 standards & signature_directory.
	wkReq := httptest.NewRequest(http.MethodGet, "https://captcha.wenpai.net/.well-known/wordyeah-agent.json", nil)
	wkRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wkRR, wkReq)
	if wkRR.Code != http.StatusOK {
		t.Fatalf("well-known agent status=%d", wkRR.Code)
	}
	var wk map[string]any
	if err := json.Unmarshal(wkRR.Body.Bytes(), &wk); err != nil {
		t.Fatalf("unmarshal well-known: %v", err)
	}
	eps := wk["endpoints"].(map[string]any)
	if eps["signature_directory"] != "https://captcha.wenpai.net/.well-known/http-message-signatures-directory" {
		t.Fatalf("unexpected signature_directory endpoint: %+v", eps)
	}

	// 6. P1-8: hasPrivateTokenAuthHeader must require scheme prefix, never substring inside Bearer tokens.
	if hasPrivateTokenAuthHeader("Bearer abc_PrivateToken_xyz") {
		t.Fatalf("Bearer header containing 'PrivateToken' substring must NOT match Privacy Pass scheme")
	}
	if hasPrivateTokenAuthHeader("PrivateTokenXYZ token=abc") {
		t.Fatalf("PrivateTokenXYZ without whitespace delimiter must NOT match")
	}
	if !hasPrivateTokenAuthHeader("PrivateToken token=abc") || !hasPrivateTokenAuthHeader("  privatetoken token=abc") {
		t.Fatalf("valid PrivateToken Authorization header must match")
	}
}
