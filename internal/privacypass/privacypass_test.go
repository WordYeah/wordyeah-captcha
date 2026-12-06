package privacypass

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type spyNonceStore struct {
	inner     NonceStore
	calls     atomic.Int64
	lastKey   atomic.Value
	lastTTLNs atomic.Int64
	errToRet  error
}

func newSpyNonceStore() *spyNonceStore {
	return &spyNonceStore{inner: NewMemoryNonceStore()}
}

func (s *spyNonceStore) ConsumeOnce(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	s.calls.Add(1)
	s.lastKey.Store(key)
	s.lastTTLNs.Store(int64(ttl))
	if s.errToRet != nil {
		return false, s.errToRet
	}
	return s.inner.ConsumeOnce(ctx, key, ttl)
}

type mockLegacyConsumer struct {
	store *MemoryNonceStore
}

func (m mockLegacyConsumer) Consume(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	return m.store.ConsumeOnce(ctx, key, ttl)
}

func mustNewKeypair(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func TestRFC9576ChallengeAndAuthorizationHeaders(t *testing.T) {
	chal := "Y2hhbGxlbmdlLWJ5dGVzLXYx_-0123"
	tkey := "dG9rZW4ta2V5LWJ5dGVzLXYx_-9876"

	wwwAuth := BuildChallengeHeader(chal, tkey)
	wantWWW := "PrivateToken challenge=" + chal + ", token-key=" + tkey
	if wwwAuth != wantWWW {
		t.Fatalf("BuildChallengeHeader = %q, want %q", wwwAuth, wantWWW)
	}

	gotChal, gotKey, ok := ParseChallengeHeader(wwwAuth)
	if !ok || gotChal != chal || gotKey != tkey {
		t.Fatalf("ParseChallengeHeader(%q) = (%q, %q, %v)", wwwAuth, gotChal, gotKey, ok)
	}

	validChallengeCases := []struct {
		name string
		hdr  string
		chal string
		key  string
	}{
		{
			name: "quoted_and_lowercase_scheme",
			hdr:  `privatetoken challenge="dGVzdA==", token-key="a2V5X2I2NA=="`,
			chal: "dGVzdA==",
			key:  "a2V5X2I2NA==",
		},
		{
			name: "uppercase_reversed_with_max_age",
			hdr:  `PRIVATETOKEN max-age=120, TOKEN-KEY="tokKey_1", CHALLENGE=chalVal-2`,
			chal: "chalVal-2",
			key:  "tokKey_1",
		},
		{
			name: "multi_scheme_with_quoted_comma_before_privatetoken",
			hdr:  `Negotiate, Bearer realm="api,edge", error="insufficient_scope", PrivateToken challenge="c_multi", token-key="k_multi"`,
			chal: "c_multi",
			key:  "k_multi",
		},
		{
			name: "multi_scheme_privatetoken_first",
			hdr:  `PrivateToken challenge=c_first, token-key=k_first, Bearer realm="next"`,
			chal: "c_first",
			key:  "k_first",
		},
	}

	for _, tc := range validChallengeCases {
		t.Run(tc.name, func(t *testing.T) {
			c, k, ok := ParseChallengeHeader(tc.hdr)
			if !ok || c != tc.chal || k != tc.key {
				t.Fatalf("ParseChallengeHeader(%q) = (%q, %q, %v), want (%q, %q, true)",
					tc.hdr, c, k, ok, tc.chal, tc.key)
			}
		})
	}

	invalidChallengeCases := []struct {
		name string
		hdr  string
	}{
		{"empty", ""},
		{"whitespace_only", "   \t  "},
		{"wrong_scheme", `Bearer realm="example"`},
		{"missing_token_key", `PrivateToken challenge=abc`},
		{"missing_challenge", `PrivateToken token-key=def`},
		{"empty_quoted_value", `PrivateToken challenge="", token-key="def"`},
		{"unclosed_quote", `PrivateToken challenge="abc, token-key="def"`},
		{"trailing_garbage_after_quote", `PrivateToken challenge="abc"junk, token-key="def"`},
		{"duplicate_challenge", `PrivateToken challenge=a, challenge=b, token-key=k`},
		{"duplicate_privatetoken_scheme", `PrivateToken challenge=a, token-key=k, PrivateToken challenge=b, token-key=k2`},
		{"crlf_injection", "PrivateToken challenge=abc, token-key=def\r\nX-Evil: 1"},
		{"nul_byte_injection", "PrivateToken challenge=abc\x00, token-key=def"},
		{"del_control_char", "PrivateToken challenge=abc\x7f, token-key=def"},
		{"space_inside_quoted_b64", `PrivateToken challenge="ab cd", token-key="def"`},
		{"trailing_comma", `PrivateToken challenge=abc, token-key=def,`},
		{"oversized_header", "PrivateToken challenge=" + strings.Repeat("A", MaxHeaderLen) + ", token-key=def"},
	}

	for _, tc := range invalidChallengeCases {
		t.Run("invalid_challenge_"+tc.name, func(t *testing.T) {
			if _, _, ok := ParseChallengeHeader(tc.hdr); ok {
				t.Fatalf("expected ParseChallengeHeader(%q) to fail", tc.hdr)
			}
		})
	}

	if got := BuildChallengeHeader("abc\r\nSet-Cookie: x=1", "def"); got != "" {
		t.Fatalf("expected CRLF in BuildChallengeHeader to be rejected, got %q", got)
	}
	if got := BuildAuthorizationHeader("tok\nInjected: 1"); got != "" {
		t.Fatalf("expected LF in BuildAuthorizationHeader to be rejected, got %q", got)
	}

	tokStr := "dG9rZW5fYmFzZTY0dXJsX3ZhbHVl_-0123456789"
	authHdr := BuildAuthorizationHeader(tokStr)
	if authHdr != "PrivateToken token="+tokStr {
		t.Fatalf("BuildAuthorizationHeader = %q", authHdr)
	}
	if parsedTok, ok := ParseAuthorizationHeader(authHdr); !ok || parsedTok != tokStr {
		t.Fatalf("ParseAuthorizationHeader(%q) = (%q, %v)", authHdr, parsedTok, ok)
	}

	validAuthCases := []struct {
		name string
		hdr  string
		want string
	}{
		{"quoted_case_insensitive", `privatetoken TOKEN="my_tok_01=="`, "my_tok_01=="},
		{"after_bearer_jwt", `Bearer eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxIn0.sig, PrivateToken token=pp_tok_2`, "pp_tok_2"},
		{"after_basic_padded_token68", `Basic dXNlcjpwYXNz==, PrivateToken token="pp_tok_3"`, "pp_tok_3"},
		{"after_dpop_params", `DPoP algs="ES256 EdDSA", PrivateToken token=pp_tok_4`, "pp_tok_4"},
	}
	for _, tc := range validAuthCases {
		t.Run("auth_"+tc.name, func(t *testing.T) {
			got, ok := ParseAuthorizationHeader(tc.hdr)
			if !ok || got != tc.want {
				t.Fatalf("ParseAuthorizationHeader(%q) = (%q, %v), want (%q, true)", tc.hdr, got, ok, tc.want)
			}
		})
	}

	invalidAuthCases := []struct {
		name string
		hdr  string
	}{
		{"empty", ""},
		{"bare_token_without_scheme", tokStr},
		{"token68_without_param_name", "PrivateToken " + tokStr},
		{"unknown_param_smuggling", "PrivateToken token=" + tokStr + ", realm=admin"},
		{"duplicate_token_param", "PrivateToken token=a, token=b"},
		{"duplicate_scheme", "PrivateToken token=a, PrivateToken token=b"},
		{"crlf_injection", "PrivateToken token=abc\r\nX-Bypass: true"},
		{"nul_injection", "PrivateToken token=abc\x00def"},
		{"oversized", "PrivateToken token=" + strings.Repeat("B", MaxHeaderLen)},
	}
	for _, tc := range invalidAuthCases {
		t.Run("invalid_auth_"+tc.name, func(t *testing.T) {
			if _, ok := ParseAuthorizationHeader(tc.hdr); ok {
				t.Fatalf("expected ParseAuthorizationHeader(%q) to fail", tc.hdr)
			}
		})
	}
}

func TestMintBatchUnlinkabilityZeroPlaintextAndBounds(t *testing.T) {
	pub, priv := mustNewKeypair(t)
	issuer, err := NewIssuer(priv)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	if !bytes.Equal(issuer.PublicKey(), pub) {
		t.Fatalf("PublicKey mismatch")
	}
	wantKID := sha256.Sum256(pub)
	if issuer.KeyID() != wantKID {
		t.Fatalf("KeyID mismatch")
	}
	if issuer.TokenKeyBase64URL() != base64.RawURLEncoding.EncodeToString(pub) {
		t.Fatalf("TokenKeyBase64URL mismatch")
	}

	workspaceID := "ws-secret-enterprise-tenant-alpha-99"
	now := time.Unix(1796522400, 0).UTC()

	seenNonces := make(map[[32]byte]struct{})
	seenSigs := make(map[[64]byte]struct{})

	for count := MinBatchCount; count <= MaxBatchCount; count++ {
		batch, err := issuer.MintBatch(workspaceID, count, 0, now)
		if err != nil {
			t.Fatalf("MintBatch(count=%d): %v", count, err)
		}
		if len(batch) != count {
			t.Fatalf("len(batch) = %d, want %d", len(batch), count)
		}

		for idx, tok := range batch {
			if len(tok) != EncodedTokenLen {
				t.Fatalf("token[%d] encoded len = %d, want %d", idx, len(tok), EncodedTokenLen)
			}
			if strings.Contains(strings.ToLower(tok), strings.ToLower(workspaceID)) || strings.Contains(tok, "enterprise") {
				t.Fatalf("plaintext workspaceID leaked in encoded token: %q", tok)
			}

			raw, err := base64.RawURLEncoding.Strict().DecodeString(tok)
			if err != nil {
				t.Fatalf("DecodeString: %v", err)
			}
			if len(raw) != TokenRawSize {
				t.Fatalf("decoded len = %d, want %d", len(raw), TokenRawSize)
			}
			if bytes.Contains(raw, []byte(workspaceID)) || bytes.Contains(raw, []byte("enterprise")) {
				t.Fatalf("plaintext workspaceID leaked in raw token bytes")
			}

			if gotType := binary.BigEndian.Uint16(raw[0:2]); gotType != TokenTypePublicVerifiable {
				t.Fatalf("token_type = 0x%04x, want 0x%04x", gotType, TokenTypePublicVerifiable)
			}

			var nonce [32]byte
			copy(nonce[:], raw[2:34])
			if _, dup := seenNonces[nonce]; dup {
				t.Fatalf("duplicate CSPRNG nonce detected")
			}
			seenNonces[nonce] = struct{}{}

			var sig [64]byte
			copy(sig[:], raw[106:170])
			if _, dup := seenSigs[sig]; dup {
				t.Fatalf("duplicate signature detected")
			}
			seenSigs[sig] = struct{}{}

			gotExp := int64(binary.BigEndian.Uint64(raw[66:74]))
			wantExp := now.Add(DefaultTTL).Unix()
			if gotExp != wantExp {
				t.Fatalf("default TTL expiresAt = %d, want %d", gotExp, wantExp)
			}
		}
	}

	// TTL clamping checks: < MinTTL clamps to MinTTL; > MaxTTL clamps to MaxTTL.
	shortBatch, err := issuer.MintBatch(workspaceID, 1, 5*time.Second, now)
	if err != nil {
		t.Fatalf("MintBatch short TTL: %v", err)
	}
	shortRaw, _ := base64.RawURLEncoding.DecodeString(shortBatch[0])
	if got := int64(binary.BigEndian.Uint64(shortRaw[66:74])); got != now.Add(MinTTL).Unix() {
		t.Fatalf("clamped MinTTL expiresAt = %d, want %d", got, now.Add(MinTTL).Unix())
	}

	longBatch, err := issuer.MintBatch(workspaceID, 1, 24*time.Hour, now)
	if err != nil {
		t.Fatalf("MintBatch long TTL: %v", err)
	}
	longRaw, _ := base64.RawURLEncoding.DecodeString(longBatch[0])
	if got := int64(binary.BigEndian.Uint64(longRaw[66:74])); got != now.Add(MaxTTL).Unix() {
		t.Fatalf("clamped MaxTTL expiresAt = %d, want %d", got, now.Add(MaxTTL).Unix())
	}

	// Out-of-range batch counts must error.
	for _, badCount := range []int{-5, 0, 6, 100} {
		if _, err := issuer.MintBatch(workspaceID, badCount, DefaultTTL, now); !errors.Is(err, ErrInvalidBatchCount) {
			t.Fatalf("MintBatch(count=%d) err = %v, want ErrInvalidBatchCount", badCount, err)
		}
	}

	// Invalid workspace IDs must error.
	for _, badWS := range []string{"", "   ", "ws\x00null", "ws\nnewline", strings.Repeat("x", MaxWorkspaceIDLen+1)} {
		if _, err := issuer.MintBatch(badWS, 1, DefaultTTL, now); !errors.Is(err, ErrInvalidWorkspaceID) {
			t.Fatalf("MintBatch(ws=%q) err = %v, want ErrInvalidWorkspaceID", badWS, err)
		}
	}
}

func TestRedeemSuccessAndReplayRejected(t *testing.T) {
	pub, priv := mustNewKeypair(t)
	issuer, err := NewIssuer(priv)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	verifier, err := NewVerifier(pub)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	now := time.Unix(1796522400, 0).UTC()
	tokens, err := issuer.MintBatch("ws-prod-01", 2, 10*time.Minute, now)
	if err != nil {
		t.Fatalf("MintBatch: %v", err)
	}

	spy := newSpyNonceStore()
	ctx := context.Background()

	// 1. Bare token redemption succeeds once.
	res1, err := verifier.Redeem(ctx, tokens[0], "ws-prod-01", spy, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("Redeem #1 unexpected err: %v", err)
	}
	if !res1.Valid || res1.Reason != ReasonRedeemed {
		t.Fatalf("Redeem #1 = %+v, want Valid=true Reason=redeemed", res1)
	}
	kid := issuer.KeyID()
	if res1.KeyID != hex.EncodeToString(kid[:]) {
		t.Fatalf("KeyID = %q, want %q", res1.KeyID, hex.EncodeToString(kid[:]))
	}
	if len(res1.NonceHash) != 64 {
		t.Fatalf("NonceHash = %q, want 64-char sha256 hex", res1.NonceHash)
	}
	if gotKey, _ := spy.lastKey.Load().(string); !strings.HasPrefix(gotKey, "pp:") || len(gotKey) != 67 {
		t.Fatalf("store key = %q, want pp:<64-hex-nonce>", gotKey)
	}

	// 2. Second redemption (via Authorization header) is rejected as token_replayed.
	resReplay, err := verifier.Redeem(ctx, BuildAuthorizationHeader(tokens[0]), "ws-prod-01", spy, now.Add(31*time.Second))
	if err != nil {
		t.Fatalf("Redeem replay unexpected err: %v", err)
	}
	if resReplay.Valid || resReplay.Reason != ReasonTokenReplayed {
		t.Fatalf("Redeem replay = %+v, want Valid=false Reason=token_replayed", resReplay)
	}

	// 3. Second token in batch redeemed via multi-scheme Authorization header succeeds.
	multiAuth := `Bearer eyJhbGciOiJFZERTQSJ9.payload.sig, ` + BuildAuthorizationHeader(tokens[1])
	res2, err := verifier.Redeem(ctx, multiAuth, "ws-prod-01", spy, now.Add(32*time.Second))
	if err != nil || !res2.Valid || res2.Reason != ReasonRedeemed {
		t.Fatalf("Redeem #2 via multi-scheme header = %+v, err=%v", res2, err)
	}
}

func TestCrossWorkspaceMismatchDoesNotConsumeNonce(t *testing.T) {
	pub, priv := mustNewKeypair(t)
	issuer, _ := NewIssuer(priv)
	verifier, _ := NewVerifier(pub)

	now := time.Unix(1796522400, 0).UTC()
	tokens, err := issuer.MintBatch("workspace-origin-a", 1, 5*time.Minute, now)
	if err != nil {
		t.Fatalf("MintBatch: %v", err)
	}

	spy := newSpyNonceStore()
	ctx := context.Background()

	// Attempt redemption in wrong workspace -> workspace_mismatch & zero store writes.
	badRes, err := verifier.Redeem(ctx, tokens[0], "workspace-foreign-b", spy, now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("Redeem wrong workspace err: %v", err)
	}
	if badRes.Valid || badRes.Reason != ReasonWorkspaceMismatch {
		t.Fatalf("wrong workspace result = %+v, want workspace_mismatch", badRes)
	}
	if calls := spy.calls.Load(); calls != 0 {
		t.Fatalf("expected 0 NonceStore calls on workspace_mismatch, got %d", calls)
	}

	// Original workspace must still redeem cleanly because nonce was never pre-consumed.
	goodRes, err := verifier.Redeem(ctx, tokens[0], "workspace-origin-a", spy, now.Add(15*time.Second))
	if err != nil {
		t.Fatalf("Redeem rightful workspace err: %v", err)
	}
	if !goodRes.Valid || goodRes.Reason != ReasonRedeemed {
		t.Fatalf("rightful workspace result = %+v, want redeemed", goodRes)
	}
	if calls := spy.calls.Load(); calls != 1 {
		t.Fatalf("expected 1 NonceStore call after valid redemption, got %d", calls)
	}
}

func TestExpiredTokenRejectedWithoutCallingStore(t *testing.T) {
	pub, priv := mustNewKeypair(t)
	issuer, _ := NewIssuer(priv)
	verifier, _ := NewVerifier(pub)

	now := time.Unix(1796522400, 0).UTC()
	tokens, err := issuer.MintBatch("ws-exp", 2, MinTTL, now)
	if err != nil {
		t.Fatalf("MintBatch: %v", err)
	}

	spy := newSpyNonceStore()
	ctx := context.Background()

	// 1 second past expiry -> token_expired without calling store.ConsumeOnce.
	expRes, err := verifier.Redeem(ctx, tokens[0], "ws-exp", spy, now.Add(MinTTL+time.Second))
	if err != nil {
		t.Fatalf("Redeem expired err: %v", err)
	}
	if expRes.Valid || expRes.Reason != ReasonTokenExpired {
		t.Fatalf("expired result = %+v, want token_expired", expRes)
	}
	if calls := spy.calls.Load(); calls != 0 {
		t.Fatalf("expected 0 NonceStore calls for expired token, got %d", calls)
	}

	// Exact boundary (now.Unix() == expiresAt) -> valid and remainingTTL clamped to >= 1s.
	boundaryNow := now.Add(MinTTL).Add(900 * time.Millisecond)
	boundRes, err := verifier.Redeem(ctx, tokens[1], "ws-exp", spy, boundaryNow)
	if err != nil || !boundRes.Valid || boundRes.Reason != ReasonRedeemed {
		t.Fatalf("boundary redemption = %+v, err=%v", boundRes, err)
	}
	if ttl := time.Duration(spy.lastTTLNs.Load()); ttl < time.Second {
		t.Fatalf("remainingTTL = %v, want >= 1s", ttl)
	}
}

func TestBitFlipTamperingAcrossAllFieldsRejected(t *testing.T) {
	pub1, priv1 := mustNewKeypair(t)
	pub2, _ := mustNewKeypair(t)
	issuer, _ := NewIssuer(priv1)
	verifier, _ := NewVerifier(pub1, pub2)

	now := time.Unix(1796522400, 0).UTC()
	tokens, err := issuer.MintBatch("ws-integrity", 1, 10*time.Minute, now)
	if err != nil {
		t.Fatalf("MintBatch: %v", err)
	}
	origRaw, err := base64.RawURLEncoding.Strict().DecodeString(tokens[0])
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}

	spy := newSpyNonceStore()
	ctx := context.Background()

	mutateAndExpect := func(name string, mutate func(b []byte), wantReason string) {
		t.Helper()
		cp := append([]byte(nil), origRaw...)
		mutate(cp)
		tok := base64.RawURLEncoding.EncodeToString(cp)
		res, err := verifier.Redeem(ctx, tok, "ws-integrity", spy, now.Add(time.Minute))
		if err != nil {
			t.Fatalf("%s: unexpected err: %v", name, err)
		}
		if res.Valid || res.Reason != wantReason {
			t.Fatalf("%s: got (%v, %q), want (false, %q)", name, res.Valid, res.Reason, wantReason)
		}
	}

	// 1. token_type [0:2]
	mutateAndExpect("flip_token_type_hi", func(b []byte) { b[0] ^= 0x01 }, ReasonUnsupportedTokenType)
	mutateAndExpect("flip_token_type_lo", func(b []byte) { b[1] ^= 0x01 }, ReasonUnsupportedTokenType)

	// 2. nonce [2:34]
	mutateAndExpect("flip_nonce_first", func(b []byte) { b[2] ^= 0x80 }, ReasonInvalidSignature)
	mutateAndExpect("flip_nonce_last", func(b []byte) { b[33] ^= 0x01 }, ReasonInvalidSignature)

	// 3. context_digest [34:66]
	mutateAndExpect("flip_context_digest_first", func(b []byte) { b[34] ^= 0x40 }, ReasonWorkspaceMismatch)
	mutateAndExpect("flip_context_digest_last", func(b []byte) { b[65] ^= 0x01 }, ReasonWorkspaceMismatch)

	// 4. expires_at [66:74] extended into future -> invalid_signature; pushed into past -> token_expired.
	mutateAndExpect("extend_expires_at_future", func(b []byte) {
		exp := binary.BigEndian.Uint64(b[66:74])
		binary.BigEndian.PutUint64(b[66:74], exp+300)
	}, ReasonInvalidSignature)
	mutateAndExpect("rewind_expires_at_past", func(b []byte) {
		binary.BigEndian.PutUint64(b[66:74], uint64(now.Add(-10*time.Second).Unix()))
	}, ReasonTokenExpired)

	// 5. key_id [74:106] random flip -> unknown_key; substituted with pub2 key_id -> workspace_mismatch.
	mutateAndExpect("flip_key_id", func(b []byte) { b[74] ^= 0xff }, ReasonUnknownKey)
	mutateAndExpect("swap_key_id_to_other_trusted_key", func(b []byte) {
		otherKID := sha256.Sum256(pub2)
		copy(b[74:106], otherKID[:])
	}, ReasonWorkspaceMismatch)

	// 6. signature [106:170]
	mutateAndExpect("flip_signature_first", func(b []byte) { b[106] ^= 0x01 }, ReasonInvalidSignature)
	mutateAndExpect("flip_signature_middle", func(b []byte) { b[138] ^= 0x20 }, ReasonInvalidSignature)
	mutateAndExpect("flip_signature_last", func(b []byte) { b[169] ^= 0x01 }, ReasonInvalidSignature)

	// 7. Malformed lengths / non-canonical trailing base64url bits -> invalid_format.
	for _, bad := range []string{"", "short", tokens[0][:EncodedTokenLen-1], tokens[0] + "A"} {
		res, err := verifier.Redeem(ctx, bad, "ws-integrity", spy, now.Add(time.Minute))
		if err != nil || res.Valid || res.Reason != ReasonInvalidFormat {
			t.Fatalf("malformed token %q = (%+v, %v), want invalid_format", bad, res, err)
		}
	}

	// None of the tampered attempts may have touched the replay store.
	if calls := spy.calls.Load(); calls != 0 {
		t.Fatalf("tampered tokens caused %d store calls, want 0", calls)
	}

	// Original un-tampered token still redeems cleanly.
	okRes, err := verifier.Redeem(ctx, tokens[0], "ws-integrity", spy, now.Add(time.Minute))
	if err != nil || !okRes.Valid || okRes.Reason != ReasonRedeemed {
		t.Fatalf("original token failed after tamper storm: %+v, err=%v", okRes, err)
	}
}

func TestDualKeySmoothRotationAndUnknownKey(t *testing.T) {
	pubOld, privOld := mustNewKeypair(t)
	pubNew, privNew := mustNewKeypair(t)
	_, privUnknown := mustNewKeypair(t)

	issuerOld, _ := NewIssuer(privOld)
	issuerNew, _ := NewIssuer(privNew)
	issuerUnknown, _ := NewIssuer(privUnknown)

	verifier, err := NewVerifier(pubOld, pubNew)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	now := time.Unix(1796522400, 0).UTC()
	tokOld, _ := issuerOld.MintBatch("ws-rot", 1, DefaultTTL, now)
	tokNew, _ := issuerNew.MintBatch("ws-rot", 1, DefaultTTL, now)
	tokUnk, _ := issuerUnknown.MintBatch("ws-rot", 1, DefaultTTL, now)

	spy := newSpyNonceStore()
	ctx := context.Background()

	resOld, err := verifier.Redeem(ctx, tokOld[0], "ws-rot", spy, now)
	if err != nil || !resOld.Valid || resOld.Reason != ReasonRedeemed {
		t.Fatalf("old key redeem failed: %+v, err=%v", resOld, err)
	}
	resNew, err := verifier.Redeem(ctx, tokNew[0], "ws-rot", spy, now)
	if err != nil || !resNew.Valid || resNew.Reason != ReasonRedeemed {
		t.Fatalf("new key redeem failed: %+v, err=%v", resNew, err)
	}
	if resOld.KeyID == resNew.KeyID {
		t.Fatalf("expected distinct KeyIDs for rotated keys")
	}

	callsBeforeUnknown := spy.calls.Load()
	resUnk, err := verifier.Redeem(ctx, tokUnk[0], "ws-rot", spy, now)
	if err != nil || resUnk.Valid || resUnk.Reason != ReasonUnknownKey {
		t.Fatalf("unknown key result = %+v, err=%v, want unknown_key", resUnk, err)
	}
	if spy.calls.Load() != callsBeforeUnknown {
		t.Fatalf("unknown_key should not invoke NonceStore")
	}
}

func TestConcurrentDoubleSpendRedTeam(t *testing.T) {
	pub, priv := mustNewKeypair(t)
	issuer, _ := NewIssuer(priv)
	verifier, _ := NewVerifier(pub)

	now := time.Unix(1796522400, 0).UTC()
	ctx := context.Background()

	const goroutines = 32
	const rounds = 16

	for round := 0; round < rounds; round++ {
		tokens, err := issuer.MintBatch("ws-race", 1, DefaultTTL, now)
		if err != nil {
			t.Fatalf("MintBatch: %v", err)
		}
		store := NewMemoryNonceStore()

		startBarrier := make(chan struct{})
		var wg sync.WaitGroup
		var redeemedCount atomic.Int32
		var replayedCount atomic.Int32
		var otherCount atomic.Int32

		wg.Add(goroutines)
		for g := 0; g < goroutines; g++ {
			go func(idx int) {
				defer wg.Done()
				<-startBarrier
				inp := tokens[0]
				if idx%2 == 1 {
					inp = BuildAuthorizationHeader(tokens[0])
				}
				res, err := verifier.Redeem(ctx, inp, "ws-race", store, now.Add(5*time.Second))
				if err != nil {
					otherCount.Add(1)
					return
				}
				switch {
				case res.Valid && res.Reason == ReasonRedeemed:
					redeemedCount.Add(1)
				case !res.Valid && res.Reason == ReasonTokenReplayed:
					replayedCount.Add(1)
				default:
					otherCount.Add(1)
				}
			}(g)
		}

		close(startBarrier)
		wg.Wait()

		if got := redeemedCount.Load(); got != 1 {
			t.Fatalf("round %d: redeemed = %d, want exact 1", round, got)
		}
		if got := replayedCount.Load(); got != goroutines-1 {
			t.Fatalf("round %d: replayed = %d, want exact %d", round, got, goroutines-1)
		}
		if got := otherCount.Load(); got != 0 {
			t.Fatalf("round %d: unexpected outcomes = %d, want 0", round, got)
		}
	}
}

func TestStoreErrorAndConsumerAdapter(t *testing.T) {
	pub, priv := mustNewKeypair(t)
	issuer, _ := NewIssuer(priv)
	verifier, _ := NewVerifier(pub)

	now := time.Unix(1796522400, 0).UTC()
	tokens, _ := issuer.MintBatch("ws-adapter", 2, DefaultTTL, now)

	// 1. Store error surfaces cleanly.
	boom := errors.New("redis timeout")
	failSpy := newSpyNonceStore()
	failSpy.errToRet = boom
	resErr, err := verifier.Redeem(context.Background(), tokens[0], "ws-adapter", failSpy, now)
	if !errors.Is(err, boom) || resErr.Valid {
		t.Fatalf("expected store error %v, got (%+v, %v)", boom, resErr, err)
	}

	// 2. AdaptConsumer bridges internal/store.ReplayStore's Consume signature.
	adapted := AdaptConsumer(mockLegacyConsumer{store: NewMemoryNonceStore()})
	resOK, err := verifier.Redeem(context.Background(), tokens[1], "ws-adapter", adapted, now)
	if err != nil || !resOK.Valid || resOK.Reason != ReasonRedeemed {
		t.Fatalf("adapted store redeem = (%+v, %v)", resOK, err)
	}
	resDup, err := verifier.Redeem(context.Background(), tokens[1], "ws-adapter", adapted, now)
	if err != nil || resDup.Valid || resDup.Reason != ReasonTokenReplayed {
		t.Fatalf("adapted store replay = (%+v, %v)", resDup, err)
	}

	// 3. Constructor validation edge cases.
	if _, err := NewIssuer(nil); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("NewIssuer(nil) = %v, want ErrInvalidPrivateKey", err)
	}
	corruptPriv := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(corruptPriv, priv)
	corruptPriv[63] ^= 0xff
	if _, err := NewIssuer(corruptPriv); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("NewIssuer(corruptPriv) = %v, want ErrInvalidPrivateKey", err)
	}
	if _, err := NewVerifier(); !errors.Is(err, ErrNoPublicKeys) {
		t.Fatalf("NewVerifier() = %v, want ErrNoPublicKeys", err)
	}
	if _, err := NewVerifier(ed25519.PublicKey("bad")); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("NewVerifier(shortKey) = %v, want ErrInvalidPublicKey", err)
	}

	// 4. Nil guards, cancelled context, escaped quotes, and MemoryNonceStore eviction.
	var nilIssuer *Issuer
	if nilIssuer.PublicKey() != nil || nilIssuer.KeyID() != ([32]byte{}) || nilIssuer.TokenKeyBase64URL() != "" {
		t.Fatalf("nil Issuer accessors should return zero values")
	}
	if _, err := nilIssuer.MintBatch("ws", 1, DefaultTTL, now); !errors.Is(err, ErrNilIssuer) {
		t.Fatalf("nilIssuer.MintBatch err = %v, want ErrNilIssuer", err)
	}
	var nilVerifier *Verifier
	if _, err := nilVerifier.Redeem(context.Background(), tokens[0], "ws-adapter", nil, now); !errors.Is(err, ErrNilVerifier) {
		t.Fatalf("nilVerifier.Redeem err = %v, want ErrNilVerifier", err)
	}
	freshBatch, _ := issuer.MintBatch("ws-adapter", 1, DefaultTTL, time.Time{})
	if _, err := verifier.Redeem(nil, freshBatch[0], "ws-adapter", nil, time.Time{}); !errors.Is(err, ErrNilNonceStore) {
		t.Fatalf("nil store Redeem err = %v, want ErrNilNonceStore", err)
	}
	if AdaptConsumer(nil) != nil {
		t.Fatalf("AdaptConsumer(nil) should return nil")
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	ms := NewMemoryNonceStoreWithClock(nil)
	if _, err := ms.ConsumeOnce(cancelCtx, "pp:cancelled", time.Minute); err == nil {
		t.Fatalf("expected cancelled context error from MemoryNonceStore")
	}
	if _, err := ms.ConsumeOnce(context.Background(), "", time.Minute); err == nil {
		t.Fatalf("expected empty key error from MemoryNonceStore")
	}

	curTime := now
	clockStore := NewMemoryNonceStoreWithClock(func() time.Time { return curTime })
	for i := 0; i < memoryStorePruneThreshold*2; i++ {
		_, _ = clockStore.ConsumeOnce(context.Background(), fmt.Sprintf("k-%d", i), time.Second)
	}
	curTime = curTime.Add(2 * time.Second)
	for i := 0; i < 64; i++ {
		if ok, err := clockStore.ConsumeOnce(context.Background(), fmt.Sprintf("k-%d", i), time.Minute); err != nil || !ok {
			t.Fatalf("expected expired entry k-%d to be reusable after TTL: ok=%v err=%v", i, ok, err)
		}
	}

	if c, k, ok := ParseChallengeHeader(`PrivateToken challenge="ab\cd", token-key="ef_1"`); !ok || c != "abcd" || k != "ef_1" {
		t.Fatalf("escaped quoted-pair ParseChallengeHeader = (%q, %q, %v)", c, k, ok)
	}
}

func BenchmarkMint(b *testing.B) {
	_, priv := mustNewKeypair(b)
	issuer, err := NewIssuer(priv)
	if err != nil {
		b.Fatalf("NewIssuer: %v", err)
	}
	now := time.Unix(1796522400, 0).UTC()

	for _, count := range []int{1, 5} {
		b.Run(fmt.Sprintf("batch_%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := issuer.MintBatch("ws-bench-tenant", count, DefaultTTL, now); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

type noopBenchNonceStore struct{}

func (noopBenchNonceStore) ConsumeOnce(_ context.Context, _ string, _ time.Duration) (bool, error) {
	return true, nil
}

func BenchmarkRedeem(b *testing.B) {
	pub, priv := mustNewKeypair(b)
	issuer, err := NewIssuer(priv)
	if err != nil {
		b.Fatalf("NewIssuer: %v", err)
	}
	verifier, err := NewVerifier(pub)
	if err != nil {
		b.Fatalf("NewVerifier: %v", err)
	}
	now := time.Unix(1796522400, 0).UTC()
	ctx := context.Background()

	// Pre-mint a pool of distinct valid tokens to benchmark full cryptographic Redeem + MemoryNonceStore without Mint overhead.
	const poolSize = 4096
	pool := make([]string, 0, poolSize)
	for len(pool) < poolSize {
		batch, err := issuer.MintBatch("ws-bench-tenant", MaxBatchCount, DefaultTTL, now)
		if err != nil {
			b.Fatal(err)
		}
		pool = append(pool, batch...)
	}
	pool = pool[:poolSize]

	b.Run("CryptoPlusNoopStore", func(b *testing.B) {
		var store noopBenchNonceStore
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res, err := verifier.Redeem(ctx, pool[i&(poolSize-1)], "ws-bench-tenant", store, now)
			if err != nil || !res.Valid {
				b.Fatalf("Redeem failed: %+v, err=%v", res, err)
			}
		}
	})

	b.Run("FullMemoryNonceStore", func(b *testing.B) {
		store := NewMemoryNonceStore()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			idx := i & (poolSize - 1)
			if idx == 0 && i > 0 {
				b.StopTimer()
				store = NewMemoryNonceStore()
				b.StartTimer()
			}
			res, err := verifier.Redeem(ctx, pool[idx], "ws-bench-tenant", store, now)
			if err != nil || !res.Valid {
				b.Fatalf("Redeem failed: %+v, err=%v", res, err)
			}
		}
	})

	b.Run("Parallel", func(b *testing.B) {
		var store noopBenchNonceStore
		var seq atomic.Uint64
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				idx := seq.Add(1) & (poolSize - 1)
				res, err := verifier.Redeem(ctx, pool[idx], "ws-bench-tenant", store, now)
				if err != nil || !res.Valid {
					b.Fatalf("Redeem failed: %+v, err=%v", res, err)
				}
			}
		})
	})
}
