package crypto

import (
	"encoding/base64"
	"encoding/json"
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

	// Valid verification
	res := svc.VerifyPayload(tok, ProviderAltcha, "sk_demo", now.Add(10*time.Second))
	if !res.Valid || res.Reason != "verified" {
		t.Fatalf("expected valid altcha verify, got %+v", res)
	}

	// Wrong sitekey rejected
	wrongSK := svc.VerifyPayload(tok, ProviderAltcha, "sk_other", now.Add(10*time.Second))
	if wrongSK.Valid {
		t.Fatalf("expected sitekey mismatch to fail")
	}

	// Expired challenge rejected
	expired := svc.VerifyPayload(tok, ProviderAltcha, "sk_demo", now.Add(61*time.Second))
	if expired.Valid || expired.Reason != "challenge_expired" {
		t.Fatalf("expected challenge_expired, got %+v", expired)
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

	// Rotate to key-v2 while keeping key-v1 in previous secrets.
	rotatedRing, err := NewKeyRing("key-v2", []string{"key-v1"})
	if err != nil {
		t.Fatalf("rotated keyring: %v", err)
	}
	rotatedSvc := NewService(rotatedRing)

	res := rotatedSvc.VerifyPayload(tok, ProviderCap, "sk_cap", now.Add(30*time.Second))
	if !res.Valid {
		t.Fatalf("expected rotated keyring to accept previous key token, got %+v", res)
	}

	// Unrelated key must reject.
	otherRing, _ := NewKeyRing("key-v3", nil)
	otherRes := NewService(otherRing).VerifyPayload(tok, ProviderCap, "sk_cap", now.Add(30*time.Second))
	if otherRes.Valid || otherRes.Reason != "invalid_signature" {
		t.Fatalf("expected invalid_signature, got %+v", otherRes)
	}
}
