package agentpass

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustGenKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv, base64.RawURLEncoding.EncodeToString(pub)
}

func TestVerifyPassportHappyPathAndRedTeamVectors(t *testing.T) {
	_, priv, pubB64 := mustGenKey(t)
	_, otherPriv, _ := mustGenKey(t)
	now := time.Date(2026, 12, 5, 1, 0, 0, 0, time.UTC)

	v := NewVerifier([]PublicKeyEntry{
		{
			KeyID:           "wy_ak_1",
			PublicKey:       pubB64,
			AgentID:         "agent_researcher",
			AllowedSitekeys: []string{"wy_pk_alpha", "wy_pk_beta"},
			QPSLimit:        10,
		},
		{
			KeyID:           "wy_ak_wild",
			PublicKey:       pubB64,
			AgentID:         "agent_wild",
			AllowedSitekeys: []string{"*"},
			QPSLimit:        2,
		},
	}, []string{"jti_revoked_1"})

	baseClaims := PassportClaims{
		Version:         1,
		KeyID:           "wy_ak_1",
		JTI:             "jti_ok_1",
		AgentID:         "agent_researcher",
		OwnerID:         "usr_1",
		AllowedSitekeys: []string{"wy_pk_alpha"},
		QPSLimit:        5,
		IssuedAt:        now.Add(-10 * time.Second).Unix(),
		ExpiresAt:       now.Add(5 * time.Minute).Unix(),
	}

	tok, err := SignPassport(priv, baseClaims)
	if err != nil {
		t.Fatalf("SignPassport: %v", err)
	}
	if !IsPassportToken(tok) || IsPassportToken("not_a_passport") {
		t.Fatalf("IsPassportToken check failed for %q", tok)
	}

	// 1. Valid passport succeeds.
	res := v.VerifyPassport(tok, "wy_pk_alpha", now)
	if !res.Valid || res.PrincipalType != PrincipalVerifiedAgent || res.AgentID != "agent_researcher" ||
		res.KeyID != "wy_ak_1" || res.JTI != "jti_ok_1" || res.AuthMethod != AuthMethodPassportV1 || res.Reason != "verified" {
		t.Fatalf("expected valid passport result, got %+v", res)
	}

	// 2. Wrong sitekey rejected.
	wrongSK := v.VerifyPassport(tok, "wy_pk_beta", now)
	if wrongSK.Valid || wrongSK.Reason != "sitekey_not_allowed" {
		t.Fatalf("expected sitekey_not_allowed, got %+v", wrongSK)
	}

	// 3. Wildcard "*" sitekey allowed.
	wildClaims := baseClaims
	wildClaims.KeyID = "wy_ak_wild"
	wildClaims.JTI = "jti_wild_1"
	wildClaims.AgentID = "agent_wild"
	wildClaims.AllowedSitekeys = []string{"*"}
	wildClaims.QPSLimit = 2
	wildTok, err := SignPassport(priv, wildClaims)
	if err != nil {
		t.Fatalf("SignPassport wild: %v", err)
	}
	if r := v.VerifyPassport(wildTok, "wy_pk_anything", now); !r.Valid {
		t.Fatalf("wildcard sitekey expected valid, got %+v", r)
	}

	// 4. QPS limit enforced on (agent_id, jti): 2nd call allowed, 3rd call rate-limited at same timestamp.
	if r := v.VerifyPassport(wildTok, "wy_pk_anything", now); !r.Valid {
		t.Fatalf("2nd call within QPS=2 expected valid, got %+v", r)
	}
	if r := v.VerifyPassport(wildTok, "wy_pk_anything", now); r.Valid || r.Reason != "agent_rate_limited" {
		t.Fatalf("3rd call exceeding QPS=2 expected agent_rate_limited, got %+v", r)
	}
	// After 1 second refill, allowed again.
	if r := v.VerifyPassport(wildTok, "wy_pk_anything", now.Add(time.Second)); !r.Valid {
		t.Fatalf("call after 1s refill expected valid, got %+v", r)
	}

	// 5. Expired passport rejected.
	expClaims := baseClaims
	expClaims.JTI = "jti_exp"
	expClaims.ExpiresAt = now.Add(-1 * time.Second).Unix()
	expTok, _ := SignPassport(priv, expClaims)
	if r := v.VerifyPassport(expTok, "wy_pk_alpha", now); r.Valid || r.Reason != "expired" {
		t.Fatalf("expired passport expected reason=expired, got %+v", r)
	}

	// 6. Future-skew passport (iat > now+30s) rejected.
	skewClaims := baseClaims
	skewClaims.JTI = "jti_skew"
	skewClaims.IssuedAt = now.Add(31 * time.Second).Unix()
	skewTok, _ := SignPassport(priv, skewClaims)
	if r := v.VerifyPassport(skewTok, "wy_pk_alpha", now); r.Valid || r.Reason != "expired" {
		t.Fatalf("future-skew passport expected reason=expired, got %+v", r)
	}

	// 7. Revoked JTI rejected.
	revClaims := baseClaims
	revClaims.JTI = "jti_revoked_1"
	revTok, _ := SignPassport(priv, revClaims)
	if r := v.VerifyPassport(revTok, "wy_pk_alpha", now); r.Valid || r.Reason != "revoked" {
		t.Fatalf("revoked JTI expected reason=revoked, got %+v", r)
	}

	// 8. Unknown kid rejected.
	unkClaims := baseClaims
	unkClaims.KeyID = "wy_ak_unknown"
	unkTok, _ := SignPassport(priv, unkClaims)
	if r := v.VerifyPassport(unkTok, "wy_pk_alpha", now); r.Valid || r.Reason != "unknown_key" {
		t.Fatalf("unknown kid expected reason=unknown_key, got %+v", r)
	}

	// 9. Tampered payload rejected with invalid_signature.
	parts := strings.Split(tok, ".")
	tamperedClaims := baseClaims
	tamperedClaims.AgentID = "agent_evil"
	tamperedJSON, _ := json.Marshal(tamperedClaims)
	tamperedTok := PassportPrefix + base64.RawURLEncoding.EncodeToString(tamperedJSON) + "." + parts[2]
	if r := v.VerifyPassport(tamperedTok, "wy_pk_alpha", now); r.Valid || r.Reason != "invalid_signature" {
		t.Fatalf("tampered payload expected invalid_signature, got %+v", r)
	}

	// 10. Tampered signature / wrong signing key rejected with invalid_signature.
	wrongKeyTok, _ := SignPassport(otherPriv, baseClaims)
	if r := v.VerifyPassport(wrongKeyTok, "wy_pk_alpha", now); r.Valid || r.Reason != "invalid_signature" {
		t.Fatalf("wrong signing key expected invalid_signature, got %+v", r)
	}

	// 11. Malformed tokens rejected with invalid_format.
	for _, bad := range []string{"", "wy_ap_v1.", "wy_ap_v1.onlyonepart", "wy_ap_v1.a.b.c", "wy_ap_v1.!!!.!!!"} {
		if r := v.VerifyPassport(bad, "wy_pk_alpha", now); r.Valid || r.Reason != "invalid_format" {
			t.Fatalf("malformed token %q expected invalid_format, got %+v", bad, r)
		}
	}
}

func TestVerifyPassportConcurrentRace(t *testing.T) {
	_, priv, pubB64 := mustGenKey(t)
	now := time.Date(2026, 12, 5, 1, 5, 0, 0, time.UTC)
	v := NewVerifier([]PublicKeyEntry{
		{
			KeyID:           "wy_ak_race",
			PublicKey:       pubB64,
			AgentID:         "agent_race",
			AllowedSitekeys: []string{"*"},
			QPSLimit:        1000,
		},
	}, nil)
	tok, err := SignPassport(priv, PassportClaims{
		Version:         1,
		KeyID:           "wy_ak_race",
		JTI:             "jti_race",
		AgentID:         "agent_race",
		AllowedSitekeys: []string{"*"},
		QPSLimit:        1000,
		IssuedAt:        now.Unix(),
		ExpiresAt:       now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("SignPassport: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				res := v.VerifyPassport(tok, "wy_pk_any", now)
				if !res.Valid {
					t.Errorf("concurrent VerifyPassport failed: %+v", res)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestVerifyRFC9421SignVerifyAndTampering(t *testing.T) {
	_, priv, pubB64 := mustGenKey(t)
	now := time.Date(2026, 12, 5, 1, 10, 0, 0, time.UTC)

	v := NewVerifier([]PublicKeyEntry{
		{
			KeyID:           "wy_ak_rfc",
			PublicKey:       pubB64,
			AgentID:         "agent_web_bot",
			AllowedSitekeys: []string{"wy_pk_shop"},
			QPSLimit:        5,
		},
	}, nil)

	makeSignedReq := func(created, expires time.Time) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/public/challenge/issue", nil)
		req.Host = "captcha.wenpai.net"
		if err := SignRFC9421Request(req, "wy_ak_rfc", priv, created, expires); err != nil {
			t.Fatalf("SignRFC9421Request: %v", err)
		}
		return req
	}

	// 1. Valid RFC 9421 request succeeds.
	req := makeSignedReq(now.Add(-5*time.Second), now.Add(2*time.Minute))
	res := v.VerifyRFC9421Request(req, "wy_pk_shop", now)
	if !res.Valid || res.PrincipalType != PrincipalVerifiedAgent || res.AgentID != "agent_web_bot" ||
		res.KeyID != "wy_ak_rfc" || res.AuthMethod != AuthMethodRFC9421 || res.Reason != "verified" {
		t.Fatalf("expected valid RFC 9421 verify, got %+v", res)
	}

	// 2. Tampered @path fails with invalid_signature.
	tamperedPath := makeSignedReq(now, now.Add(time.Minute))
	tamperedPath.URL.Path = "/v1/siteverify"
	if r := v.VerifyRFC9421Request(tamperedPath, "wy_pk_shop", now); r.Valid || r.Reason != "invalid_signature" {
		t.Fatalf("tampered @path expected invalid_signature, got %+v", r)
	}

	// 3. Tampered @method fails with invalid_signature.
	tamperedMethod := makeSignedReq(now, now.Add(time.Minute))
	tamperedMethod.Method = http.MethodGet
	if r := v.VerifyRFC9421Request(tamperedMethod, "wy_pk_shop", now); r.Valid || r.Reason != "invalid_signature" {
		t.Fatalf("tampered @method expected invalid_signature, got %+v", r)
	}

	// 4. Tampered @authority fails with invalid_signature.
	tamperedAuth := makeSignedReq(now, now.Add(time.Minute))
	tamperedAuth.Host = "evil.example"
	if r := v.VerifyRFC9421Request(tamperedAuth, "wy_pk_shop", now); r.Valid || r.Reason != "invalid_signature" {
		t.Fatalf("tampered @authority expected invalid_signature, got %+v", r)
	}

	// 5. Expired RFC 9421 signature rejected with expired.
	expiredReq := makeSignedReq(now.Add(-5*time.Minute), now.Add(-1*time.Second))
	if r := v.VerifyRFC9421Request(expiredReq, "wy_pk_shop", now); r.Valid || r.Reason != "expired" {
		t.Fatalf("expired RFC 9421 expected reason=expired, got %+v", r)
	}

	// 6. Unknown keyid rejected with unknown_key.
	unkReq := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/public/challenge/issue", nil)
	unkReq.Host = "captcha.wenpai.net"
	if err := SignRFC9421Request(unkReq, "wy_ak_missing", priv, now, now.Add(time.Minute)); err != nil {
		t.Fatalf("SignRFC9421Request unknown: %v", err)
	}
	if r := v.VerifyRFC9421Request(unkReq, "wy_pk_shop", now); r.Valid || r.Reason != "unknown_key" {
		t.Fatalf("unknown keyid expected unknown_key, got %+v", r)
	}

	// 7. Wrong sitekey rejected with sitekey_not_allowed.
	wrongSKReq := makeSignedReq(now, now.Add(time.Minute))
	if r := v.VerifyRFC9421Request(wrongSKReq, "wy_pk_other", now); r.Valid || r.Reason != "sitekey_not_allowed" {
		t.Fatalf("wrong sitekey expected sitekey_not_allowed, got %+v", r)
	}

	// 8. Missing mandatory components (e.g. only @method signed) rejected with invalid_format.
	weakReq := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/siteverify", nil)
	weakReq.Host = "captcha.wenpai.net"
	weakParams := `("@method");created=` + strconv.FormatInt(now.Unix(), 10) + `;expires=` + strconv.FormatInt(now.Add(time.Minute).Unix(), 10) + `;keyid="wy_ak_rfc";alg="ed25519"`
	weakBase, err := buildRFC9421SignatureBase(weakReq, []string{"@method"}, weakParams)
	if err != nil {
		t.Fatalf("buildRFC9421SignatureBase weak: %v", err)
	}
	weakSig := ed25519.Sign(priv, weakBase)
	weakReq.Header.Set("Signature-Input", "sig1="+weakParams)
	weakReq.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(weakSig)+":")
	if r := v.VerifyRFC9421Request(weakReq, "wy_pk_shop", now); r.Valid || r.Reason != "invalid_format" {
		t.Fatalf("missing mandatory components expected invalid_format, got %+v", r)
	}

	// 9. Signature-Agent present but not covered by signature rejected with invalid_format.
	uncoveredAgentReq := makeSignedReq(now, now.Add(time.Minute))
	uncoveredAgentReq.Header.Set(HeaderSignatureAgent, `"https://agent.example.com"`)
	if r := v.VerifyRFC9421Request(uncoveredAgentReq, "wy_pk_shop", now); r.Valid || r.Reason != "invalid_format" {
		t.Fatalf("uncovered Signature-Agent expected invalid_format, got %+v", r)
	}

	// 10. Excessive expiry window (expires - created > 300s or expires > now + 300s) rejected with expired.
	longWindowReq := makeSignedReq(now, now.Add(301*time.Second))
	if r := v.VerifyRFC9421Request(longWindowReq, "wy_pk_shop", now); r.Valid || r.Reason != "expired" {
		t.Fatalf("expires > now+300s expected expired, got %+v", r)
	}
	wideSpanReq := makeSignedReq(now.Add(-200*time.Second), now.Add(200*time.Second))
	if r := v.VerifyRFC9421Request(wideSpanReq, "wy_pk_shop", now); r.Valid || r.Reason != "expired" {
		t.Fatalf("expires-created > 300s expected expired, got %+v", r)
	}

	// 11. ReplayKey is populated for valid RFC 9421 request.
	if res.ReplayKey == "" {
		t.Fatalf("expected non-empty ReplayKey on valid RFC 9421 result")
	}

	// 12. Wildcard "*" claim rejected when public key entry does not explicitly allow "*".
	vNoWild := NewVerifier([]PublicKeyEntry{
		{
			KeyID:     "wy_ak_empty_allow",
			PublicKey: pubB64,
			AgentID:   "agent_empty",
		},
	}, nil)
	wildTok, err := SignPassport(priv, PassportClaims{
		Version:         1,
		KeyID:           "wy_ak_empty_allow",
		JTI:             "jti_nowild",
		AgentID:         "agent_empty",
		AllowedSitekeys: []string{"*"},
		IssuedAt:        now.Unix(),
		ExpiresAt:       now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignPassport nowild: %v", err)
	}
	if r := vNoWild.VerifyPassport(wildTok, "wy_pk_shop", now); r.Valid || r.Reason != "sitekey_not_allowed" {
		t.Fatalf("wildcard claim without wildcard-authorized key expected sitekey_not_allowed, got %+v", r)
	}
}

func TestBuildWellKnownAgentDoc(t *testing.T) {
	_, priv, pubB64 := mustGenKey(t)
	privB64 := base64.RawURLEncoding.EncodeToString(priv)

	raw := BuildWellKnownAgentDoc("https://captcha.wenpai.net/", []PublicKeyEntry{
		{KeyID: "wy_ak_1", PublicKey: pubB64},
		{KeyID: "wy_ak_bad_len", PublicKey: privB64}, // 64-byte private key must be rejected!
	})

	if strings.Contains(string(raw), privB64) {
		t.Fatalf("well-known agent doc leaked private key material!")
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal well-known doc: %v", err)
	}
	if doc["schema_version"] != "1.0" || doc["service"] != "wordyeah-captcha" {
		t.Fatalf("unexpected doc metadata: %+v", doc)
	}
	endpoints := doc["endpoints"].(map[string]any)
	if endpoints["issue"] != "https://captcha.wenpai.net/v1/public/challenge/issue" ||
		endpoints["siteverify"] != "https://captcha.wenpai.net/v1/siteverify" {
		t.Fatalf("unexpected endpoints: %+v", endpoints)
	}
	keys := doc["public_keys"].([]any)
	if len(keys) != 1 {
		t.Fatalf("expected exactly 1 valid public key, got %d: %+v", len(keys), keys)
	}
	k0 := keys[0].(map[string]any)
	if k0["kid"] != "wy_ak_1" || k0["kty"] != "OKP" || k0["crv"] != "Ed25519" || k0["x"] != pubB64 {
		t.Fatalf("unexpected JWKS entry: %+v", k0)
	}
}

func TestVerifyPassportAllowedActionsIsolation(t *testing.T) {
	_, priv, pubB64 := mustGenKey(t)
	now := time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)

	v := NewVerifier([]PublicKeyEntry{
		{
			KeyID:           "wy_ak_scoped",
			PublicKey:       pubB64,
			AgentID:         "agent_reader",
			AllowedSitekeys: []string{"wy_pk_api"},
			QPSLimit:        50,
		},
	}, nil)

	scopedTok, err := SignPassport(priv, PassportClaims{
		Version:         1,
		KeyID:           "wy_ak_scoped",
		JTI:             "jti_scoped_1",
		AgentID:         "agent_reader",
		OwnerID:         "usr_1",
		AllowedSitekeys: []string{"wy_pk_api"},
		AllowedActions:  []string{"order:read", "inventory:list"},
		IssuedAt:        now.Add(-5 * time.Second).Unix(),
		ExpiresAt:       now.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignPassport scoped: %v", err)
	}

	// Matching action succeeds.
	if r := v.VerifyPassportWithAction(scopedTok, "wy_pk_api", "order:read", now); !r.Valid || r.Reason != "verified" {
		t.Fatalf("expected order:read allowed, got %+v", r)
	}
	// Disallowed action rejected with agent_action_not_allowed.
	if r := v.VerifyPassportWithAction(scopedTok, "wy_pk_api", "sms:send", now); r.Valid || r.Reason != "agent_action_not_allowed" {
		t.Fatalf("expected sms:send rejected with agent_action_not_allowed, got %+v", r)
	}
	// Backward-compatible VerifyPassport (empty expectedAction) still succeeds.
	if r := v.VerifyPassport(scopedTok, "wy_pk_api", now); !r.Valid {
		t.Fatalf("expected VerifyPassport backward compatibility, got %+v", r)
	}

	// Wildcard "*" in allowed_actions allows any action.
	wildTok, err := SignPassport(priv, PassportClaims{
		Version:         1,
		KeyID:           "wy_ak_scoped",
		JTI:             "jti_wild_act",
		AgentID:         "agent_reader",
		AllowedSitekeys: []string{"wy_pk_api"},
		AllowedActions:  []string{"*"},
		IssuedAt:        now.Add(-5 * time.Second).Unix(),
		ExpiresAt:       now.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignPassport wild: %v", err)
	}
	if r := v.VerifyPassportWithAction(wildTok, "wy_pk_api", "sms:send", now); !r.Valid {
		t.Fatalf("expected wildcard allowed_actions to permit sms:send, got %+v", r)
	}

	// Unscoped legacy passport (empty allowed_actions) remains allowed for expectedAction.
	legacyTok, err := SignPassport(priv, PassportClaims{
		Version:         1,
		KeyID:           "wy_ak_scoped",
		JTI:             "jti_legacy_act",
		AgentID:         "agent_reader",
		AllowedSitekeys: []string{"wy_pk_api"},
		IssuedAt:        now.Add(-5 * time.Second).Unix(),
		ExpiresAt:       now.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignPassport legacy: %v", err)
	}
	if r := v.VerifyPassportWithAction(legacyTok, "wy_pk_api", "sms:send", now); !r.Valid {
		t.Fatalf("expected unscoped legacy passport to allow expectedAction, got %+v", r)
	}
}

func TestBuildSignatureDirectoryDoc(t *testing.T) {
	_, priv, pubB64 := mustGenKey(t)
	privB64 := base64.RawURLEncoding.EncodeToString(priv)

	raw := BuildSignatureDirectoryDoc([]PublicKeyEntry{
		{KeyID: "wy_dir_k1", PublicKey: pubB64},
		{KeyID: "wy_dir_k1", PublicKey: pubB64},          // duplicate kid ignored
		{KeyID: "", PublicKey: pubB64},                   // empty kid ignored
		{KeyID: "wy_dir_priv_leak", PublicKey: privB64},  // 64-byte private key strictly rejected
		{KeyID: "wy_dir_malformed", PublicKey: "%%%bad"}, // malformed base64 rejected
	})
	if strings.Contains(string(raw), privB64) {
		t.Fatalf("signature directory leaked private key material!")
	}

	var doc struct {
		Keys []struct {
			Kty   string `json:"kty"`
			Crv   string `json:"crv"`
			KeyID string `json:"kid"`
			X     string `json:"x"`
			Use   string `json:"use"`
			Alg   string `json:"alg"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal signature directory doc: %v", err)
	}
	if len(doc.Keys) != 1 {
		t.Fatalf("expected 1 valid key in directory doc, got %+v", doc.Keys)
	}
	got := doc.Keys[0]
	if got.Kty != "OKP" || got.Crv != "Ed25519" || got.KeyID != "wy_dir_k1" ||
		got.X != pubB64 || got.Use != "sig" || got.Alg != "EdDSA" {
		t.Fatalf("unexpected RFC 9421 directory JWK: %+v", got)
	}

	emptyRaw := BuildSignatureDirectoryDoc(nil)
	if string(emptyRaw) != `{"keys":[]}` {
		t.Fatalf("expected empty keys array JSON, got %s", string(emptyRaw))
	}
}

func BenchmarkVerifyPassport(b *testing.B) {
	_, priv, pubB64 := mustGenKey(b)
	now := time.Date(2026, 12, 5, 1, 20, 0, 0, time.UTC)
	v := NewVerifier([]PublicKeyEntry{
		{
			KeyID:           "wy_ak_bench",
			PublicKey:       pubB64,
			AgentID:         "agent_bench",
			AllowedSitekeys: []string{"*"},
			QPSLimit:        0, // disable QPS cap for pure crypto + verify throughput measurement
		},
	}, nil)
	tok, err := SignPassport(priv, PassportClaims{
		Version:         1,
		KeyID:           "wy_ak_bench",
		JTI:             "jti_bench",
		AgentID:         "agent_bench",
		OwnerID:         "usr_bench",
		AllowedSitekeys: []string{"wy_pk_bench"},
		QPSLimit:        0,
		IssuedAt:        now.Unix(),
		ExpiresAt:       now.Add(time.Hour).Unix(),
	})
	if err != nil {
		b.Fatalf("SignPassport: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := v.VerifyPassport(tok, "wy_pk_bench", now)
		if !res.Valid {
			b.Fatalf("VerifyPassport failed: %+v", res)
		}
	}
}

func BenchmarkVerifyRFC9421(b *testing.B) {
	_, priv, pubB64 := mustGenKey(b)
	now := time.Date(2026, 12, 5, 1, 20, 0, 0, time.UTC)
	v := NewVerifier([]PublicKeyEntry{
		{
			KeyID:           "wy_ak_bench_rfc",
			PublicKey:       pubB64,
			AgentID:         "agent_bench_rfc",
			AllowedSitekeys: []string{"wy_pk_bench"},
			QPSLimit:        0,
		},
	}, nil)
	req := httptest.NewRequest(http.MethodPost, "https://captcha.wenpai.net/v1/public/challenge/issue", nil)
	req.Host = "captcha.wenpai.net"
	if err := SignRFC9421Request(req, "wy_ak_bench_rfc", priv, now, now.Add(2*time.Minute)); err != nil {
		b.Fatalf("SignRFC9421Request: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := v.VerifyRFC9421Request(req, "wy_pk_bench", now)
		if !res.Valid {
			b.Fatalf("VerifyRFC9421Request failed: %+v", res)
		}
	}
}
