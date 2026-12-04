package crypto

import (
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPooledHMACCompatibility(t *testing.T) {
	keys := [][]byte{
		[]byte("short-key"),
		[]byte(strings.Repeat("k", 64)),
		[]byte(strings.Repeat("x", 100)),
	}
	messages := []string{
		"",
		"hello-world",
		strings.Repeat("payload-data-0123456789", 10),
	}
	for _, key := range keys {
		for _, msg := range messages {
			want := computeHMACHex(key, msg)
			got := hmacHex(key, msg)
			if got != want {
				t.Fatalf("hmacHex mismatch for keyLen=%d msgLen=%d: got=%s want=%s", len(key), len(msg), got, want)
			}
		}
	}
}

func BenchmarkIssueAltcha(b *testing.B) {
	kr, err := NewKeyRing("bench-primary-secret-key", nil)
	if err != nil {
		b.Fatalf("NewKeyRing: %v", err)
	}
	svc := NewService(kr)
	now := time.Unix(1800000000, 0).UTC()
	params := IssueParams{
		Provider:   ProviderAltcha,
		Sitekey:    "sk_bench",
		MaxNumber:  50000,
		TTLSeconds: 300,
		Now:        now,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := svc.Issue(params); err != nil {
			b.Fatalf("Issue: %v", err)
		}
	}
}

func BenchmarkVerifyAltcha(b *testing.B) {
	kr, err := NewKeyRing("bench-primary-secret-key", nil)
	if err != nil {
		b.Fatalf("NewKeyRing: %v", err)
	}
	svc := NewService(kr)
	now := time.Unix(1800000000, 0).UTC()

	issued, err := svc.Issue(IssueParams{
		Provider:   ProviderAltcha,
		Sitekey:    "sk_bench",
		MaxNumber:  2000,
		TTLSeconds: 300,
		Now:        now,
	})
	if err != nil {
		b.Fatalf("Issue: %v", err)
	}

	ch := issued.Challenge
	salt := ch["salt"].(string)
	target := ch["challenge"].(string)
	maxNum := ch["maxnumber"].(int)
	var tok string
	for n := 0; n <= maxNum; n++ {
		if sha256Hex(salt+strconv.Itoa(n)) == target {
			payload := map[string]any{
				"algorithm": ch["algorithm"],
				"challenge": target,
				"number":    n,
				"salt":      salt,
				"signature": ch["signature"],
			}
			raw, _ := json.Marshal(payload)
			tok = base64.StdEncoding.EncodeToString(raw)
			break
		}
	}
	if tok == "" {
		b.Fatal("failed to solve altcha challenge for benchmark")
	}

	verifyAt := now.Add(10 * time.Second)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := svc.VerifyPayload(tok, ProviderAltcha, "sk_bench", verifyAt)
		if !res.Valid {
			b.Fatalf("expected valid altcha verify, got %+v", res)
		}
	}
}

func BenchmarkVerifyCap(b *testing.B) {
	kr, err := NewKeyRing("bench-primary-secret-key", nil)
	if err != nil {
		b.Fatalf("NewKeyRing: %v", err)
	}
	svc := NewService(kr)
	now := time.Unix(1800000000, 0).UTC()

	issued, err := svc.Issue(IssueParams{
		Provider:   ProviderCap,
		Sitekey:    "sk_bench_cap",
		Difficulty: 2,
		TTLSeconds: 300,
		Now:        now,
	})
	if err != nil {
		b.Fatalf("Issue cap: %v", err)
	}

	ch := issued.Challenge
	token := ch["token"].(string)
	salt := ch["salt"].(string)
	diff := ch["difficulty"].(int)
	prefix := strings.Repeat("0", diff)
	var tok string
	for nonce := 0; nonce < 1000000; nonce++ {
		if strings.HasPrefix(sha256Hex(token+":"+salt+":"+strconv.Itoa(nonce)), prefix) {
			payload := map[string]any{
				"token":      token,
				"salt":       salt,
				"difficulty": diff,
				"expires_at": ch["expires_at"],
				"signature":  ch["signature"],
				"nonce":      nonce,
			}
			raw, _ := json.Marshal(payload)
			tok = base64.StdEncoding.EncodeToString(raw)
			break
		}
	}
	if tok == "" {
		b.Fatal("failed to solve cap challenge for benchmark")
	}

	verifyAt := now.Add(10 * time.Second)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := svc.VerifyPayload(tok, ProviderCap, "sk_bench_cap", verifyAt)
		if !res.Valid {
			b.Fatalf("expected valid cap verify, got %+v", res)
		}
	}
}

func BenchmarkIssuePowV2(b *testing.B) {
	kr, err := NewKeyRing("bench-primary-secret-key", nil)
	if err != nil {
		b.Fatalf("NewKeyRing: %v", err)
	}
	svc := NewService(kr)
	now := time.Unix(1800000000, 0).UTC()
	params := IssueParams{
		Provider:   ProviderPowV2,
		Sitekey:    "sk_bench_pow2",
		MaxNumber:  50000,
		TTLSeconds: 300,
		Now:        now,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := svc.Issue(params); err != nil {
			b.Fatalf("Issue pow-v2: %v", err)
		}
	}
}

func BenchmarkVerifyPowV2(b *testing.B) {
	kr, err := NewKeyRing("bench-primary-secret-key", nil)
	if err != nil {
		b.Fatalf("NewKeyRing: %v", err)
	}
	svc := NewService(kr)
	now := time.Unix(1800000000, 0).UTC()

	issued, err := svc.Issue(IssueParams{
		Provider:   ProviderPowV2,
		Sitekey:    "sk_bench_pow2",
		MaxNumber:  2000,
		TTLSeconds: 300,
		Now:        now,
	})
	if err != nil {
		b.Fatalf("Issue pow-v2: %v", err)
	}

	ch := issued.Challenge
	salt := ch["salt"].(string)
	count := ch["count"].(int)
	subMax := ch["submax"].(int)
	challenges := ch["challenges"].([]string)
	solutions := make([]int, count)
	for i := 0; i < count; i++ {
		for n := 0; n <= subMax; n++ {
			if sha256Hex(salt+":"+strconv.Itoa(i)+":"+strconv.Itoa(n)) == challenges[i] {
				solutions[i] = n
				break
			}
		}
	}
	raw, _ := json.Marshal(map[string]any{
		"algorithm":  ch["algorithm"],
		"version":    ch["version"],
		"salt":       salt,
		"count":      count,
		"submax":     subMax,
		"challenges": challenges,
		"solutions":  solutions,
		"signature":  ch["signature"],
	})
	tok := base64.StdEncoding.EncodeToString(raw)

	verifyAt := now.Add(10 * time.Second)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := svc.VerifyPayload(tok, ProviderPowV2, "sk_bench_pow2", verifyAt)
		if !res.Valid {
			b.Fatalf("expected valid pow-v2 verify, got %+v", res)
		}
	}
}
