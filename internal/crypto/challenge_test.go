package crypto

import (
	"encoding/base64"
	"encoding/json"
	"math"
	mathrand "math/rand"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func solveAltchaForTest(t *testing.T, ch map[string]any) string {
	t.Helper()
	salt := ch["salt"].(string)
	target := ch["challenge"].(string)
	maxNum := ch["maxnumber"].(int)
	for n := 0; n <= maxNum; n++ {
		if sha256Hex(salt+strconv.Itoa(n)) == target {
			payload := map[string]any{
				"algorithm": ch["algorithm"],
				"challenge": target,
				"number":    n,
				"salt":      salt,
				"signature": ch["signature"],
			}
			b, _ := json.Marshal(payload)
			return base64.StdEncoding.EncodeToString(b)
		}
	}
	t.Fatalf("failed to solve altcha challenge within %d", maxNum)
	return ""
}

func solveCapForTest(t *testing.T, ch map[string]any) string {
	t.Helper()
	token := ch["token"].(string)
	salt := ch["salt"].(string)
	diff := ch["difficulty"].(int)
	prefix := strings.Repeat("0", diff)
	for nonce := 0; nonce < 5000000; nonce++ {
		if strings.HasPrefix(sha256Hex(token+":"+salt+":"+strconv.Itoa(nonce)), prefix) {
			payload := map[string]any{
				"token":      token,
				"salt":       salt,
				"difficulty": diff,
				"expires_at": ch["expires_at"],
				"signature":  ch["signature"],
				"nonce":      nonce,
			}
			b, _ := json.Marshal(payload)
			return base64.StdEncoding.EncodeToString(b)
		}
	}
	t.Fatalf("failed to solve cap challenge")
	return ""
}

func solvePowV2ForTest(t *testing.T, ch map[string]any) (string, []int) {
	t.Helper()
	salt := ch["salt"].(string)
	count := ch["count"].(int)
	subMax := ch["submax"].(int)
	challenges := ch["challenges"].([]string)
	solutions := make([]int, count)
	for i := 0; i < count; i++ {
		solved := false
		for n := 0; n <= subMax; n++ {
			if sha256Hex(salt+":"+strconv.Itoa(i)+":"+strconv.Itoa(n)) == challenges[i] {
				solutions[i] = n
				solved = true
				break
			}
		}
		if !solved {
			t.Fatalf("failed to solve pow-v2 sub-puzzle %d within %d", i, subMax)
		}
	}
	payload := map[string]any{
		"algorithm":  ch["algorithm"],
		"version":    ch["version"],
		"salt":       salt,
		"count":      count,
		"submax":     subMax,
		"challenges": challenges,
		"solutions":  solutions,
		"signature":  ch["signature"],
	}
	b, _ := json.Marshal(payload)
	return base64.StdEncoding.EncodeToString(b), solutions
}

func TestAltchaIssueVerifyAndExpiry(t *testing.T) {
	kr, err := NewKeyRing("primary-secret-key", nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	svc := NewService(kr)
	now := time.Unix(1800000000, 0).UTC()

	issued, err := svc.Issue(IssueParams{
		Provider:   ProviderAltcha,
		Sitekey:    "sk_demo",
		MaxNumber:  2000,
		TTLSeconds: 60,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	tok := solveAltchaForTest(t, issued.Challenge)

	res := svc.VerifyPayload(tok, ProviderAltcha, "sk_demo", now.Add(10*time.Second))
	if !res.Valid || res.Reason != "verified" {
		t.Fatalf("expected valid altcha verify, got %+v", res)
	}

	wrongSK := svc.VerifyPayload(tok, ProviderAltcha, "sk_other", now.Add(10*time.Second))
	if wrongSK.Valid {
		t.Fatalf("expected sitekey mismatch to fail")
	}

	expired := svc.VerifyPayload(tok, ProviderAltcha, "sk_demo", now.Add(61*time.Second))
	if expired.Valid || expired.Reason != "challenge_expired" {
		t.Fatalf("expected challenge_expired, got %+v", expired)
	}
}

func TestAltchaStringNumberBoundsAndMalformedInput(t *testing.T) {
	kr, _ := NewKeyRing("primary-secret-key", nil)
	svc := NewService(kr)
	now := time.Unix(1800000000, 0).UTC()

	issued, err := svc.Issue(IssueParams{
		Provider:   ProviderAltcha,
		Sitekey:    "sk_bounds",
		MaxNumber:  500,
		TTLSeconds: 60,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	salt := issued.Challenge["salt"].(string)
	target := issued.Challenge["challenge"].(string)
	sig := issued.Challenge["signature"].(string)

	var solved int
	for n := 0; n <= 500; n++ {
		if sha256Hex(salt+strconv.Itoa(n)) == target {
			solved = n
			break
		}
	}

	// String-encoded number must remain backward compatible.
	strPayload, _ := json.Marshal(map[string]any{
		"algorithm": "SHA-256",
		"challenge": target,
		"number":    strconv.Itoa(solved),
		"salt":      salt,
		"signature": sig,
		"took":      "42",
	})
	res := svc.VerifyPayload(base64.RawURLEncoding.EncodeToString(strPayload), ProviderAltcha, "sk_bounds", now.Add(5*time.Second))
	if !res.Valid || res.SolveMs != 42 {
		t.Fatalf("expected string number verify to pass with solve_ms=42, got %+v", res)
	}

	// Negative number rejected.
	negPayload, _ := json.Marshal(map[string]any{
		"algorithm": "SHA-256",
		"challenge": target,
		"number":    -1,
		"salt":      salt,
		"signature": sig,
	})
	if r := svc.VerifyPayload(string(negPayload), ProviderAltcha, "sk_bounds", now.Add(5*time.Second)); r.Valid || r.Reason != "invalid_number" {
		t.Fatalf("expected negative number to fail with invalid_number, got %+v", r)
	}

	// Out-of-range number > maxnumber rejected.
	oobPayload, _ := json.Marshal(map[string]any{
		"algorithm": "SHA-256",
		"challenge": target,
		"number":    501,
		"maxnumber": 500,
		"salt":      salt,
		"signature": sig,
	})
	if r := svc.VerifyPayload(string(oobPayload), ProviderAltcha, "sk_bounds", now.Add(5*time.Second)); r.Valid || r.Reason != "invalid_number" {
		t.Fatalf("expected out-of-range number to fail with invalid_number, got %+v", r)
	}

	// Malformed base64 and invalid JSON rejected cleanly.
	for _, bad := range []string{"", "!!!not-base64!!!", "{invalid json}", `{"a":1,}`, `[]`, `null`} {
		if r := svc.VerifyPayload(bad, ProviderAltcha, "sk_bounds", now); r.Valid || r.Reason != "malformed_payload" {
			t.Fatalf("expected malformed_payload for %q, got %+v", bad, r)
		}
	}
}

func TestCapIssueVerifyAndKeyRotation(t *testing.T) {
	oldRing, err := NewKeyRing("key-v1", nil)
	if err != nil {
		t.Fatalf("old keyring: %v", err)
	}
	oldSvc := NewService(oldRing)
	now := time.Unix(1800000000, 0).UTC()

	issued, err := oldSvc.Issue(IssueParams{
		Provider:   ProviderCap,
		Sitekey:    "sk_cap",
		Difficulty: 2,
		TTLSeconds: 120,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("Issue cap: %v", err)
	}

	tok := solveCapForTest(t, issued.Challenge)

	rotatedRing, err := NewKeyRing("key-v2", []string{"key-v1"})
	if err != nil {
		t.Fatalf("rotated keyring: %v", err)
	}
	rotatedSvc := NewService(rotatedRing)

	res := rotatedSvc.VerifyPayload(tok, ProviderCap, "sk_cap", now.Add(30*time.Second))
	if !res.Valid {
		t.Fatalf("expected rotated keyring to accept previous key token, got %+v", res)
	}

	otherRing, _ := NewKeyRing("key-v3", nil)
	otherRes := NewService(otherRing).VerifyPayload(tok, ProviderCap, "sk_cap", now.Add(30*time.Second))
	if otherRes.Valid || otherRes.Reason != "invalid_signature" {
		t.Fatalf("expected invalid_signature, got %+v", otherRes)
	}

	// Cross-sitekey replay of cap-sha256-v1 token must fail cryptographically.
	crossSK := rotatedSvc.VerifyPayload(tok, ProviderCap, "sk_other", now.Add(30*time.Second))
	if crossSK.Valid {
		t.Fatalf("expected cross-sitekey cap token to fail, got %+v", crossSK)
	}

	// Cap action & payload_hash binding end-to-end.
	ph := sha256Hex("cap-payload")
	boundCap, err := oldSvc.Issue(IssueParams{
		Provider:    ProviderCap,
		Sitekey:     "sk_cap",
		Difficulty:  2,
		TTLSeconds:  120,
		Now:         now,
		Action:      "login:submit",
		PayloadHash: ph,
	})
	if err != nil {
		t.Fatalf("Issue bound cap: %v", err)
	}
	boundTok := solveCapForTest(t, boundCap.Challenge)
	boundRes := oldSvc.VerifyPayload(boundTok, ProviderCap, "sk_cap", now.Add(5*time.Second))
	if !boundRes.Valid || boundRes.Sitekey != "sk_cap" || boundRes.Action != "login:submit" || boundRes.PayloadHash != ph {
		t.Fatalf("expected bound cap verify with sitekey/action/ph, got %+v", boundRes)
	}
}

func TestAltchaMissingSitekeyRejectedWhenExpected(t *testing.T) {
	kr, err := NewKeyRing("altcha-legacy-secret", nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	svc := NewService(kr)
	now := time.Unix(1800000000, 0).UTC()

	// Construct a validly signed legacy ALTCHA salt that omits sitekey=.
	salt := "00112233445566778899aabb?expires=" + strconv.FormatInt(now.Add(60*time.Second).Unix(), 10) + "&maxnumber=500"
	const sol = 7
	challenge := sha256Hex(salt + strconv.Itoa(sol))
	sig := hmacHex(kr.primary, challenge)

	raw, _ := json.Marshal(map[string]any{
		"algorithm": "SHA-256",
		"challenge": challenge,
		"number":    sol,
		"salt":      salt,
		"signature": sig,
	})
	tok := base64.StdEncoding.EncodeToString(raw)

	res := svc.VerifyPayload(tok, ProviderAltcha, "sk_target", now.Add(5*time.Second))
	if res.Valid || res.Reason != "invalid_parameters" {
		t.Fatalf("expected legacy ALTCHA missing sitekey to fail with invalid_parameters, got %+v", res)
	}
}

func TestPowV2IssueVerifySecurityAndRotation(t *testing.T) {
	oldRing, err := NewKeyRing("pow2-key-v1", nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	svc := NewService(oldRing)
	now := time.Unix(1800000000, 0).UTC()

	issued, err := svc.Issue(IssueParams{
		Provider:   ProviderPowV2,
		Sitekey:    "sk_pow2",
		MaxNumber:  2000,
		TTLSeconds: 90,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("Issue pow-v2: %v", err)
	}
	if issued.Provider != ProviderPowV2 {
		t.Fatalf("expected provider %s, got %s", ProviderPowV2, issued.Provider)
	}
	if issued.Challenge["count"].(int) != 4 || issued.Challenge["submax"].(int) != 500 {
		t.Fatalf("unexpected split params: count=%v submax=%v", issued.Challenge["count"], issued.Challenge["submax"])
	}

	tok, solutions := solvePowV2ForTest(t, issued.Challenge)

	// Auto-detect provider through VerifyPayload with empty requestedProvider.
	res := svc.VerifyPayload(tok, "", "sk_pow2", now.Add(15*time.Second))
	if !res.Valid || res.Reason != "verified" || res.Provider != ProviderPowV2 || res.Sitekey != "sk_pow2" {
		t.Fatalf("expected valid pow-v2 verify, got %+v", res)
	}
	if res.ChallengeID != issued.Challenge["signature"].(string) {
		t.Fatalf("expected ChallengeID == signature, got %s", res.ChallengeID)
	}

	// Tampered solution rejected.
	badSols := append([]int(nil), solutions...)
	badSols[1] = (badSols[1] + 1) % 500
	tamperedBytes, _ := json.Marshal(map[string]any{
		"algorithm":  "SHA-256",
		"version":    2,
		"salt":       issued.Challenge["salt"],
		"count":      4,
		"submax":     500,
		"challenges": issued.Challenge["challenges"],
		"solutions":  badSols,
		"signature":  issued.Challenge["signature"],
	})
	if r := svc.VerifyPowV2(base64.StdEncoding.EncodeToString(tamperedBytes), "sk_pow2", now.Add(15*time.Second)); r.Valid || r.Reason != "invalid_solution" {
		t.Fatalf("expected invalid_solution for tampered sub-puzzle, got %+v", r)
	}

	// Wrong solution count rejected.
	shortBytes, _ := json.Marshal(map[string]any{
		"algorithm":  "SHA-256",
		"version":    2,
		"salt":       issued.Challenge["salt"],
		"challenges": issued.Challenge["challenges"],
		"solutions":  solutions[:3],
		"signature":  issued.Challenge["signature"],
	})
	if r := svc.VerifyPowV2(string(shortBytes), "sk_pow2", now.Add(15*time.Second)); r.Valid || r.Reason != "invalid_parameters" {
		t.Fatalf("expected invalid_parameters for wrong solution count, got %+v", r)
	}

	// Cross-site binding rejected.
	if r := svc.VerifyPowV2(tok, "sk_other_site", now.Add(15*time.Second)); r.Valid || r.Reason != "invalid_parameters" {
		t.Fatalf("expected sitekey mismatch rejection, got %+v", r)
	}

	// Expired challenge rejected.
	if r := svc.VerifyPowV2(tok, "sk_pow2", now.Add(91*time.Second)); r.Valid || r.Reason != "challenge_expired" {
		t.Fatalf("expected challenge_expired, got %+v", r)
	}

	// Key rotation supported.
	rotatedRing, _ := NewKeyRing("pow2-key-v2", []string{"pow2-key-v1"})
	if r := NewService(rotatedRing).VerifyPowV2(tok, "sk_pow2", now.Add(20*time.Second)); !r.Valid {
		t.Fatalf("expected rotated keyring to accept previous key pow-v2 token, got %+v", r)
	}

	// High work threshold switches to K=8 sub-puzzles.
	highIssued, err := svc.IssuePowV2("sk_high", 160000, 60, now)
	if err != nil {
		t.Fatalf("IssuePowV2 high: %v", err)
	}
	if highIssued.Challenge["count"].(int) != 8 || highIssued.Challenge["submax"].(int) != 20000 {
		t.Fatalf("expected K=8 submax=20000 for 160000 work, got count=%v submax=%v", highIssued.Challenge["count"], highIssued.Challenge["submax"])
	}
}

func computeStats(samples []float64) (mean, cv, p99Ratio float64) {
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	var sum float64
	for _, x := range sorted {
		sum += x
	}
	mean = sum / float64(len(sorted))
	var sq float64
	for _, x := range sorted {
		d := x - mean
		sq += d * d
	}
	std := math.Sqrt(sq / float64(len(sorted)))
	cv = std / mean
	p99Idx := int(math.Ceil(0.99*float64(len(sorted)))) - 1
	if p99Idx >= len(sorted) {
		p99Idx = len(sorted) - 1
	}
	p99Ratio = sorted[p99Idx] / mean
	return mean, cv, p99Ratio
}

// TestPowV2VarianceReduction proves over 200 deterministic trials that splitting
// work into K=8 independent sub-puzzles yields much lower CV and tighter P99/mean
// tail ratio than K=1 single-puzzle PoW.
func TestPowV2VarianceReduction(t *testing.T) {
	const (
		trials    = 200
		totalWork = 160000
	)
	kHigh, subMax := splitPowV2Params(totalWork)
	if kHigh != 8 || subMax != 20000 {
		t.Fatalf("expected K=8 submax=20000, got K=%d submax=%d", kHigh, subMax)
	}

	rng := mathrand.New(mathrand.NewSource(20261204))

	// 1. Bounded uniform search work (ALTCHA K=1 vs PoW v2 K=8).
	singleUniform := make([]float64, trials)
	multiUniform := make([]float64, trials)
	for i := 0; i < trials; i++ {
		singleUniform[i] = float64(rng.Intn(totalWork + 1))
		var work float64
		for j := 0; j < kHigh; j++ {
			work += float64(rng.Intn(subMax + 1))
		}
		multiUniform[i] = work
	}
	_, cvU1, p99U1 := computeStats(singleUniform)
	_, cvU8, p99U8 := computeStats(multiUniform)
	t.Logf("Uniform model (200 trials): K=1 CV=%.3f P99/mean=%.2fx | K=8 CV=%.3f P99/mean=%.2fx", cvU1, p99U1, cvU8, p99U8)
	if cvU8 >= cvU1*0.5 {
		t.Fatalf("expected K=8 uniform CV to be < 50%% of K=1 CV: K=8=%.3f K=1=%.3f", cvU8, cvU1)
	}
	if p99U8 >= p99U1*0.85 {
		t.Fatalf("expected K=8 uniform P99/mean to be tighter than K=1: K=8=%.2f K=1=%.2f", p99U8, p99U1)
	}

	// 2. Unbounded geometric/exponential hash search (Exponential K=1 vs Erlang-8).
	singleExp := make([]float64, trials)
	multiErlang := make([]float64, trials)
	subMean := float64(totalWork) / float64(kHigh)
	for i := 0; i < trials; i++ {
		singleExp[i] = rng.ExpFloat64() * float64(totalWork)
		var work float64
		for j := 0; j < kHigh; j++ {
			work += rng.ExpFloat64() * subMean
		}
		multiErlang[i] = work
	}
	_, cvE1, p99E1 := computeStats(singleExp)
	_, cvE8, p99E8 := computeStats(multiErlang)
	t.Logf("Erlang-k model (200 trials): K=1 CV=%.3f P99/mean=%.2fx | K=8 CV=%.3f P99/mean=%.2fx", cvE1, p99E1, cvE8, p99E8)
	if cvE8 >= cvE1*0.5 {
		t.Fatalf("expected Erlang-8 CV to be < 50%% of Exponential K=1 CV: K=8=%.3f K=1=%.3f", cvE8, cvE1)
	}
	if p99E8 >= p99E1*0.55 {
		t.Fatalf("expected Erlang-8 P99/mean to be much tighter than K=1: K=8=%.2f K=1=%.2f", p99E8, p99E1)
	}
}

func TestAllProvidersRoundTrip(t *testing.T) {
	// Verify appendQueryEscaped matches url.QueryEscape for all 256 byte values.
	var allBytes [256]byte
	for i := 0; i < 256; i++ {
		allBytes[i] = byte(i)
	}
	raw := string(allBytes[:])
	gotEsc := string(appendQueryEscaped(nil, raw))
	wantEsc := url.QueryEscape(raw)
	if gotEsc != wantEsc {
		t.Fatalf("appendQueryEscaped mismatch vs url.QueryEscape:\ngot:  %q\nwant: %q", gotEsc, wantEsc)
	}

	kr, err := NewKeyRing("roundtrip-primary-secret-2026", []string{"roundtrip-old-secret"})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	svc := NewService(kr)
	now := time.Unix(1800001000, 0).UTC()
	sitekey := "sk_rt_demo+1/2"

	// 1. altcha-sha256-v1
	altIssued, err := svc.Issue(IssueParams{
		Provider:   ProviderAltcha,
		Sitekey:    sitekey,
		MaxNumber:  1000,
		TTLSeconds: 120,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("Issue altcha: %v", err)
	}
	altTok := solveAltchaForTest(t, altIssued.Challenge)
	if res := svc.VerifyPayload(altTok, ProviderAltcha, sitekey, now.Add(5*time.Second)); !res.Valid || res.Provider != ProviderAltcha {
		t.Fatalf("altcha round-trip failed: %+v", res)
	}

	// 2. cap-sha256-v1
	capIssued, err := svc.Issue(IssueParams{
		Provider:   ProviderCap,
		Sitekey:    sitekey,
		Difficulty: 2,
		TTLSeconds: 120,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("Issue cap: %v", err)
	}
	capTok := solveCapForTest(t, capIssued.Challenge)
	if res := svc.VerifyPayload(capTok, ProviderCap, sitekey, now.Add(5*time.Second)); !res.Valid || res.Provider != ProviderCap {
		t.Fatalf("cap round-trip failed: %+v", res)
	}

	// 3. wordyeah-pow-v2
	powIssued, err := svc.Issue(IssueParams{
		Provider:   ProviderPowV2,
		Sitekey:    sitekey,
		MaxNumber:  2000,
		TTLSeconds: 120,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("Issue pow-v2: %v", err)
	}
	powTok, _ := solvePowV2ForTest(t, powIssued.Challenge)
	if res := svc.VerifyPayload(powTok, ProviderPowV2, sitekey, now.Add(5*time.Second)); !res.Valid || res.Provider != ProviderPowV2 {
		t.Fatalf("pow-v2 round-trip failed: %+v", res)
	}
}

func TestActionAndPayloadHashBindingBothProviders(t *testing.T) {
	if got := SanitizeAction("  sms:send_v1.2-ok  "); got != "sms:send_v1.2-ok" {
		t.Fatalf("SanitizeAction valid = %q", got)
	}
	for _, badAct := range []string{"", "   ", "bad&sitekey=evil", "checkout/submit", "<script>", strings.Repeat("a", 65)} {
		if got := SanitizeAction(badAct); got != "" {
			t.Fatalf("SanitizeAction(%q) = %q, want empty", badAct, got)
		}
	}

	upperHash := strings.ToUpper(sha256Hex("checkout-cart-payload"))
	wantHash := strings.ToLower(upperHash)
	if got := SanitizePayloadHash(" " + upperHash + " "); got != wantHash {
		t.Fatalf("SanitizePayloadHash uppercase = %q, want %q", got, wantHash)
	}
	for _, badPH := range []string{"", "not-hex!", "deadbeef&x=1", strings.Repeat("f", 65)} {
		if got := SanitizePayloadHash(badPH); got != "" {
			t.Fatalf("SanitizePayloadHash(%q) = %q, want empty", badPH, got)
		}
	}

	kr, err := NewKeyRing("action-binding-hmac-secret", nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	svc := NewService(kr)
	now := time.Unix(1800002000, 0).UTC()
	ph := sha256Hex(`{"phone":"+819012345678","scene":"otp"}`)

	for _, provider := range []string{ProviderAltcha, ProviderPowV2} {
		issued, err := svc.Issue(IssueOptions{
			Provider:    provider,
			Sitekey:     "sk_bind",
			MaxNumber:   1200,
			TTLSeconds:  120,
			Now:         now,
			Action:      "sms:send",
			PayloadHash: strings.ToUpper(ph),
		})
		if err != nil {
			t.Fatalf("Issue(%s): %v", provider, err)
		}
		if issued.Action != "sms:send" {
			t.Fatalf("Issue(%s) Action = %q, want sms:send", provider, issued.Action)
		}
		salt := issued.Challenge["salt"].(string)
		if !strings.Contains(salt, "&action=sms%3Asend") || !strings.Contains(salt, "&ph="+ph) {
			t.Fatalf("Issue(%s) salt missing escaped action/ph: %q", provider, salt)
		}

		var tok string
		if provider == ProviderAltcha {
			tok = solveAltchaForTest(t, issued.Challenge)
		} else {
			tok, _ = solvePowV2ForTest(t, issued.Challenge)
		}

		res := svc.VerifyPayload(tok, provider, "sk_bind", now.Add(10*time.Second))
		if !res.Valid || res.Action != "sms:send" || res.PayloadHash != ph {
			t.Fatalf("VerifyPayload(%s) got %+v, want Action=sms:send PayloadHash=%s", provider, res, ph)
		}

		// Tampering with action in salt invalidates cryptographic binding.
		rawJSON, _ := base64.StdEncoding.DecodeString(tok)
		tamperedJSON := strings.Replace(string(rawJSON), "sms%3Asend", "order%3Aread", 1)
		tamperedRes := svc.VerifyPayload(tamperedJSON, provider, "sk_bind", now.Add(10*time.Second))
		if tamperedRes.Valid {
			t.Fatalf("expected tampered salt action to fail for %s, got %+v", provider, tamperedRes)
		}
	}

	// IssueAltcha direct helper remains backward-compatible without action/ph.
	plainAlt, err := svc.IssueAltcha("sk_plain", 800, 60, now)
	if err != nil {
		t.Fatalf("IssueAltcha: %v", err)
	}
	if strings.Contains(plainAlt.Challenge["salt"].(string), "&action=") || strings.Contains(plainAlt.Challenge["salt"].(string), "&ph=") {
		t.Fatalf("expected plain IssueAltcha salt to omit action/ph: %q", plainAlt.Challenge["salt"])
	}
	plainRes := svc.VerifyPayload(solveAltchaForTest(t, plainAlt.Challenge), ProviderAltcha, "sk_plain", now.Add(5*time.Second))
	if !plainRes.Valid || plainRes.Action != "" || plainRes.PayloadHash != "" {
		t.Fatalf("expected plain VerifyPayload to succeed with empty action/ph, got %+v", plainRes)
	}
}
