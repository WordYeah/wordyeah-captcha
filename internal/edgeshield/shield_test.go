package edgeshield

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func TestVerifySearchBotOfficialAndSpoofed(t *testing.T) {
	g := VerifySearchBot("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", netip.MustParseAddr("66.249.66.1"))
	if !g.IsBotUA || !g.Verified || g.Spoofed || g.BotName != "googlebot" {
		t.Fatalf("expected verified googlebot, got %+v", g)
	}

	fake := VerifySearchBot("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", netip.MustParseAddr("45.133.1.99"))
	if !fake.IsBotUA || fake.Verified || !fake.Spoofed {
		t.Fatalf("expected spoofed googlebot, got %+v", fake)
	}

	baidu := VerifySearchBot("Baiduspider+(+http://www.baidu.com/search/spider.htm)", netip.MustParseAddr("180.76.15.10"))
	if !baidu.Verified || baidu.Spoofed {
		t.Fatalf("expected verified baiduspider, got %+v", baidu)
	}

	human := VerifySearchBot("Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36", netip.MustParseAddr("114.80.10.20"))
	if human.IsBotUA || human.Spoofed {
		t.Fatalf("expected human not bot, got %+v", human)
	}
}

func TestAssessRiskAndDynamicDifficulty(t *testing.T) {
	human := AssessRisk(EvalInput{
		UserAgent:    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
		AcceptLang:   "zh-CN,zh;q=0.9",
		SecFetchMode: "navigate",
		SSLProtocol:  "TLSv1.3",
		JA4:          "t13d1516h2_8daaf6152771_e5627efa2ab1",
		ClientIP:     netip.MustParseAddr("114.80.10.20"),
	}, 0)
	if human.Score != 0 {
		t.Fatalf("expected clean human score 0, got %d (%v)", human.Score, human.Signals)
	}

	tlsMismatch := AssessRisk(EvalInput{
		UserAgent:    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
		AcceptLang:   "zh-CN",
		SecFetchMode: "navigate",
		SSLProtocol:  "TLSv1.2",
		ClientIP:     netip.MustParseAddr("114.80.10.20"),
	}, 0)
	if tlsMismatch.Score != 40 {
		t.Fatalf("expected TLS 1.2 Chrome mismatch score 40, got %d (%v)", tlsMismatch.Score, tlsMismatch.Signals)
	}

	spoofedBot := AssessRisk(EvalInput{
		UserAgent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		ClientIP:  netip.MustParseAddr("45.133.1.99"),
	}, 45)
	if spoofedBot.Score < 90 {
		t.Fatalf("expected spoofed bot + honeypot boost >= 90, got %d", spoofedBot.Score)
	}
	if got := DynamicDifficulty(4, spoofedBot.Score, false); got != 6 {
		t.Fatalf("expected dynamic difficulty 6 for score>=90, got %d", got)
	}
}

func TestTokenPoWAndClearanceRoundTrip(t *testing.T) {
	sec := []byte("0123456789abcdef0123456789abcdef")
	secrets := [][]byte{sec}
	now := int64(1700000000)
	nonce := RandomNonceHex(16)
	tok := SignChallengeToken(sec, now+120, nonce, 3, "library.cocobook.com:443")

	gotNonce, gotDiff, reason := VerifyChallengeToken(tok, secrets, now+10, "LIBRARY.COCOBOOK.COM")
	if reason != "" || gotNonce != nonce || gotDiff != 3 {
		t.Fatalf("VerifyChallengeToken failed: nonce=%q diff=%d reason=%q", gotNonce, gotDiff, reason)
	}

	// Host binding must reject cross-host token replay.
	if _, _, r := VerifyChallengeToken(tok, secrets, now+10, "evil.example.com"); r != "bad_signature" {
		t.Fatalf("expected bad_signature on cross-host token, got %q", r)
	}

	// Difficulty tampering must fail signature check (anti-downgrade).
	tampered := strings.Replace(tok, ".3.", ".1.", 1)
	if _, _, r := VerifyChallengeToken(tampered, secrets, now+10, "library.cocobook.com"); r != "bad_signature" {
		t.Fatalf("expected bad_signature on tampered difficulty, got %q", r)
	}

	// Solve PoW at diff=3 and verify.
	sol := ""
	for i := 0; i < 100000; i++ {
		cand := strconv.Itoa(i)
		if VerifyPoW(nonce, cand, 3) {
			sol = cand
			break
		}
	}
	if sol == "" {
		t.Fatal("failed to solve diff=3 PoW")
	}

	cookie := SignClearanceCookie(sec, now+1800, RandomNonceHex(12), "library.cocobook.com")
	if !VerifyClearanceCookie(cookie, secrets, now+60, "library.cocobook.com", 1800) {
		t.Fatal("expected clearance cookie to verify")
	}
	if VerifyClearanceCookie(cookie, secrets, now+60, "other.example.com", 1800) {
		t.Fatal("expected clearance cookie to reject different host")
	}
}

func TestInterstitialHTMLZeroExternalDomains(t *testing.T) {
	html := RenderInterstitialHTML("tok", "nonce", 4, "/_wy_edge/pass", "zh-CN,zh;q=0.9")
	if !strings.Contains(html, "正在核验当前连接") || strings.Contains(html, "https://") || strings.Contains(html, "http://") {
		t.Fatalf("interstitial must be localized ZH and contain zero external URLs")
	}
}
