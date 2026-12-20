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
	if !strings.Contains(html, "<title>安全连接核验 · 无言边缘盾</title>") || strings.Contains(html, "无言验证") {
		t.Fatalf("ZH interstitial must use updated 无言边缘盾 title")
	}
	if !strings.Contains(html, `<meta name="wordyeah-edgeshield" content="1">`) || !strings.Contains(html, `<main class="card" data-wordyeah-edgeshield="1"`) {
		t.Fatalf("interstitial must expose wordyeah-edgeshield meta tag and main data attribute")
	}
	if !strings.Contains(html, "Please enable cookies to continue / 请启用浏览器 Cookie 后重试") {
		t.Fatalf("interstitial must include bilingual cookie-disabled fallback message")
	}
	if !strings.Contains(html, "SOLVE_TIMEOUT=90000") || !strings.Contains(html, "wy_edge_rl") {
		t.Fatalf("interstitial must include solver deadline and sessionStorage reload cap")
	}
	withNonce := RenderInterstitialHTML("tok", "nonce", 4, "/_wy_edge/pass", "en-US", "abc123_+/=\"<bad>")
	if !strings.Contains(withNonce, "<title>Security Verification · WordYeah Edge Shield</title>") {
		t.Fatalf("EN interstitial must use Security Verification · WordYeah Edge Shield title")
	}
	if !strings.Contains(withNonce, `<meta name="wordyeah-edgeshield" content="1">`) || !strings.Contains(withNonce, `data-wordyeah-edgeshield="1"`) {
		t.Fatalf("EN interstitial must expose wordyeah-edgeshield markers")
	}
	if !strings.Contains(withNonce, `<style nonce="abc123_+/=bad">`) || !strings.Contains(withNonce, `<script nonce="abc123_+/=bad">`) {
		t.Fatalf("interstitial must emit sanitized CSP nonce on style and script tags")
	}
}

func TestIsStaticOrSystemBypassTraversalAndBoundaries(t *testing.T) {
	extras := []string{"/iiif/", "/api/", "/status"}
	cases := []struct {
		uri  string
		want bool
	}{
		{"/.well-known/acme-challenge/abc", true},
		{"/_wy_edge/pass", true},
		{"/healthz", true},
		{"/healthz/live", true},
		{"/healthz?probe=1", true},
		{"/llms.txt", true},
		{"/llms.txt?v=2", true},
		{"/iiif/3/760/manifest", true},
		{"/api/", true},
		{"/api/v1/items", true},
		{"/status", true},
		{"/status/db", true},
		{"/assets/app.css", true},
		// Must NOT bypass: path traversal & encoded dots
		{"/.well-known/../document/CB-000760", false},
		{"/healthz/../wp-login.php", false},
		{"/.well-known/%2e%2e/secret", false},
		{"/healthz/%2E%2E/admin", false},
		{"/api/%252e%252e/admin", false},
		{"/healthz\\..\\admin", false},
		{"/assets/..%2fwp-login.php", false},
		// Must NOT bypass: prefix boundary violations
		{"/healthz-anything", false},
		{"/ping-anything", false},
		{"/readyz2", false},
		{"/llms.txt.bak", false},
		{"/llms.txt/sub", false},
		{"/robots.txt.old", false},
		{"/api", false},
		{"/api-v2/users", false},
		{"/status-page", false},
		{"/v1.txt/admin", false},
	}
	for _, tc := range cases {
		got, _ := IsStaticOrSystemBypass(tc.uri, extras)
		if got != tc.want {
			t.Fatalf("IsStaticOrSystemBypass(%q) = %v, want %v", tc.uri, got, tc.want)
		}
	}
}

func TestIPv6HostBindingAndSearchBots(t *testing.T) {
	sec := []byte("0123456789abcdef0123456789abcdef")
	secrets := [][]byte{sec}
	now := int64(1700000000)
	nonce := RandomNonceHex(16)

	// Token signed for bracketed IPv6 with port must match bare IPv6 and bracketed IPv6 without port.
	tok := SignChallengeToken(sec, now+120, nonce, 2, "[2001:db8::1]:443")
	if _, _, r := VerifyChallengeToken(tok, secrets, now+5, "2001:db8::1"); r != "" {
		t.Fatalf("expected IPv6 hostBinding match for bare IPv6, got %q", r)
	}
	if _, _, r := VerifyChallengeToken(tok, secrets, now+5, "[2001:db8::1]"); r != "" {
		t.Fatalf("expected IPv6 hostBinding match for bracketed IPv6, got %q", r)
	}
	if _, _, r := VerifyChallengeToken(tok, secrets, now+5, "[2001:db8::2]:443"); r != "bad_signature" {
		t.Fatalf("expected bad_signature for different IPv6 host, got %q", r)
	}

	// Official IPv6 search-bot CIDRs
	v6Bots := []struct {
		ua   string
		ip   string
		name string
	}{
		{"Mozilla/5.0 (compatible; Googlebot/2.1)", "2001:4860:4801:5::1", "googlebot"},
		{"Mozilla/5.0 (compatible; bingbot/2.0)", "2620:1ec:c11::10", "bingbot"},
		{"Mozilla/5.0 (compatible; bingbot/2.0)", "2a01:111:f403::20", "bingbot"},
		{"Applebot/0.1", "2620:149:a44::42", "applebot"},
		{"Mozilla/5.0 (compatible; YandexBot/3.0)", "2a02:6b8:b010::1", "yandexbot"},
		{"Baiduspider/2.0", "2400:da00:2::29", "baiduspider"},
	}
	for _, tc := range v6Bots {
		res := VerifySearchBot(tc.ua, netip.MustParseAddr(tc.ip))
		if !res.Verified || res.Spoofed || res.BotName != tc.name {
			t.Fatalf("expected verified IPv6 %s for %s, got %+v", tc.name, tc.ip, res)
		}
	}
	spoofV6 := VerifySearchBot("Googlebot/2.1", netip.MustParseAddr("2001:db8::99"))
	if spoofV6.Verified || !spoofV6.Spoofed {
		t.Fatalf("expected spoofed IPv6 Googlebot, got %+v", spoofV6)
	}
}
