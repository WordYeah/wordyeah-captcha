package adaptive

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func newNormalBrowserRequest() *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "application/json, */*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	return req
}

func TestAssessRiskNormalBrowserBaseline(t *testing.T) {
	req := newNormalBrowserRequest()
	got := AssessRisk(req, 0, false)
	if got.Score != 0 || got.Tier != RiskTierNormal {
		t.Fatalf("expected normal browser score=0 tier=normal, got %+v", got)
	}
}

func TestAssessRiskHeadlessAndAutomationMarkers(t *testing.T) {
	markers := []string{
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/130.0.0.0 Safari/537.36",
		"Mozilla/5.0 PhantomJS/2.1.1",
		"Selenium/4.0",
		"Playwright/1.48",
		"python-requests/2.32.3",
		"curl/8.7.1",
		"Go-http-client/2.0",
		"Scrapy/2.11.2",
		"Puppeteer/23.0",
	}

	for _, ua := range markers {
		req := newNormalBrowserRequest()
		req.Header.Set("User-Agent", ua)
		got := AssessRisk(req, 0, false)
		if got.Score < RiskScoreElevatedThreshold || got.Tier == RiskTierNormal {
			t.Fatalf("UA %q expected elevated or high risk, got %+v", ua, got)
		}
	}

	// HeadlessChrome in Sec-Ch-Ua even with normal-looking User-Agent.
	req := newNormalBrowserRequest()
	req.Header.Set("Sec-Ch-Ua", `"HeadlessChrome";v="130", "Chromium";v="130"`)
	got := AssessRisk(req, 0, false)
	if got.Tier != RiskTierElevated || got.Score < RiskScoreElevatedThreshold {
		t.Fatalf("Sec-Ch-Ua HeadlessChrome expected elevated, got %+v", got)
	}

	// HeadlessChrome + missing Accept-Language + missing Accept -> high.
	reqHigh := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", nil)
	reqHigh.Header.Set("User-Agent", "Mozilla/5.0 HeadlessChrome/130.0.0.0 Safari/537.36")
	gotHigh := AssessRisk(reqHigh, 0, false)
	if gotHigh.Tier != RiskTierHigh || gotHigh.Score < RiskScoreHighThreshold {
		t.Fatalf("HeadlessChrome without Accept/Accept-Language expected high, got %+v", gotHigh)
	}
}

func TestAssessRiskMissingHeadersHeuristics(t *testing.T) {
	// Browser-like UA missing Accept-Language alone adds +20 (still normal, no false escalation).
	reqNoLang := newNormalBrowserRequest()
	reqNoLang.Header.Del("Accept-Language")
	gotNoLang := AssessRisk(reqNoLang, 0, false)
	if gotNoLang.Score != 20 || gotNoLang.Tier != RiskTierNormal {
		t.Fatalf("expected score=20 normal for missing Accept-Language alone, got %+v", gotNoLang)
	}

	// Empty User-Agent + missing Accept -> 25 + 15 = 40 (elevated).
	reqBare := httptest.NewRequest(http.MethodPost, "/v1/public/challenge/issue", nil)
	gotBare := AssessRisk(reqBare, 0, false)
	if gotBare.Score != 40 || gotBare.Tier != RiskTierElevated {
		t.Fatalf("expected score=40 elevated for bare request, got %+v", gotBare)
	}
}

func TestAssessRiskUntrustedSpoofedEdgeHeadersIgnored(t *testing.T) {
	req := newNormalBrowserRequest()
	req.Header.Set(HeaderRiskScore, "99")
	req.Header.Set(HeaderASNRisk, "high")

	got := AssessRisk(req, 0, false)
	if got.Score != 0 || got.Tier != RiskTierNormal {
		t.Fatalf("untrusted spoofed edge headers must be ignored, got %+v", got)
	}
}

func TestAssessRiskTrustedProxyEdgeHeaders(t *testing.T) {
	// Score-only elevated.
	reqElev := newNormalBrowserRequest()
	reqElev.Header.Set(HeaderRiskScore, "50")
	gotElev := AssessRisk(reqElev, 0, true)
	if gotElev.Score != 50 || gotElev.Tier != RiskTierElevated {
		t.Fatalf("expected score=50 elevated, got %+v", gotElev)
	}

	// Score-only high + clamp above 100.
	reqHigh := newNormalBrowserRequest()
	reqHigh.Header.Set(HeaderRiskScore, "150")
	gotHigh := AssessRisk(reqHigh, 0, true)
	if gotHigh.Score != 100 || gotHigh.Tier != RiskTierHigh {
		t.Fatalf("expected clamped score=100 high, got %+v", gotHigh)
	}

	// Invalid / negative score ignored.
	reqInvalid := newNormalBrowserRequest()
	reqInvalid.Header.Set(HeaderRiskScore, "-20")
	gotInvalid := AssessRisk(reqInvalid, 0, true)
	if gotInvalid.Score != 0 || gotInvalid.Tier != RiskTierNormal {
		t.Fatalf("expected negative risk score ignored, got %+v", gotInvalid)
	}

	// ASN risk hints.
	cases := []struct {
		asn      string
		wantMin  int
		wantTier RiskTier
	}{
		{"low", 0, RiskTierNormal},
		{"medium", 20, RiskTierNormal},
		{"datacenter", 35, RiskTierElevated},
		{"HIGH", 45, RiskTierElevated},
	}
	for _, tc := range cases {
		r := newNormalBrowserRequest()
		r.Header.Set(HeaderASNRisk, tc.asn)
		got := AssessRisk(r, 0, true)
		if got.Score != tc.wantMin || got.Tier != tc.wantTier {
			t.Fatalf("ASN=%q expected score=%d tier=%s, got %+v", tc.asn, tc.wantMin, tc.wantTier, got)
		}
	}

	// Combined edge score + ASN risk -> high.
	reqCombo := newNormalBrowserRequest()
	reqCombo.Header.Set(HeaderRiskScore, "35")
	reqCombo.Header.Set(HeaderASNRisk, "datacenter")
	gotCombo := AssessRisk(reqCombo, 0, true)
	if gotCombo.Score != 70 || gotCombo.Tier != RiskTierHigh {
		t.Fatalf("expected combo score=70 high, got %+v", gotCombo)
	}
}

func TestAssessRiskBurstEscalation(t *testing.T) {
	req := newNormalBrowserRequest()
	if got := AssessRisk(req, 1, false); got.Tier != RiskTierElevated || got.Score != 35 {
		t.Fatalf("burstLevel=1 expected score=35 elevated, got %+v", got)
	}
	if got := AssessRisk(req, 2, false); got.Tier != RiskTierHigh || got.Score != 70 {
		t.Fatalf("burstLevel=2 expected score=70 high, got %+v", got)
	}
}

func TestApplyRiskEscalationBoundsAndBaselines(t *testing.T) {
	baseDecision := Decision{Allowed: true, Tier: 0, MaxNumber: 50000, Difficulty: 4}

	// Normal stays at baseline.
	dNorm, tierNorm := ApplyRiskEscalation(baseDecision, 50000, 4, false, RiskAssessment{Score: 10, Tier: RiskTierNormal})
	if tierNorm != RiskTierNormal || dNorm.MaxNumber != 50000 || dNorm.Difficulty != 4 || dNorm.Tier != 0 {
		t.Fatalf("normal escalation unexpected: decision=%+v tier=%s", dNorm, tierNorm)
	}

	// Elevated scales to max(baseline, 200_000) and +1 difficulty.
	dElev, tierElev := ApplyRiskEscalation(baseDecision, 50000, 4, false, RiskAssessment{Score: 45, Tier: RiskTierElevated})
	if tierElev != RiskTierElevated || dElev.MaxNumber != 200000 || dElev.Difficulty != 5 || dElev.Tier != 1 {
		t.Fatalf("elevated escalation unexpected: decision=%+v tier=%s", dElev, tierElev)
	}

	// High scales to max(baseline, 500_000) and +2 difficulty (capped at 6).
	dHigh, tierHigh := ApplyRiskEscalation(baseDecision, 50000, 4, false, RiskAssessment{Score: 85, Tier: RiskTierHigh})
	if tierHigh != RiskTierHigh || dHigh.MaxNumber != 500000 || dHigh.Difficulty != 6 || dHigh.Tier != 2 {
		t.Fatalf("high escalation unexpected: decision=%+v tier=%s", dHigh, tierHigh)
	}

	// grace_escalated elevates normal requests to elevated tier.
	dGrace, tierGrace := ApplyRiskEscalation(baseDecision, 50000, 4, true, RiskAssessment{Score: 0, Tier: RiskTierNormal})
	if tierGrace != RiskTierElevated || dGrace.MaxNumber != 200000 || dGrace.Difficulty != 5 || dGrace.Tier != 1 {
		t.Fatalf("grace_escalated unexpected: decision=%+v tier=%s", dGrace, tierGrace)
	}

	// Never lowers below sitekey baseline even if baseline > 500_000 or > 1_000_000.
	highBaseDecision := Decision{Allowed: true, Tier: 0, MaxNumber: 1200000, Difficulty: 7}
	dKeep, tierKeep := ApplyRiskEscalation(highBaseDecision, 1200000, 7, false, RiskAssessment{Score: 95, Tier: RiskTierHigh})
	if tierKeep != RiskTierHigh || dKeep.MaxNumber != 1200000 || dKeep.Difficulty != 7 {
		t.Fatalf("must never lower below sitekey baseline: decision=%+v tier=%s", dKeep, tierKeep)
	}

	// Escalation from lower baseline is capped at RiskMaxSafeMaxNumber (1,000,000).
	overDecision := Decision{Allowed: true, Tier: 2, MaxNumber: 2500000, Difficulty: 9}
	dCap, _ := ApplyRiskEscalation(overDecision, 50000, 4, false, RiskAssessment{Score: 95, Tier: RiskTierHigh})
	if dCap.MaxNumber != RiskMaxSafeMaxNumber || dCap.Difficulty != RiskMaxSafeDifficulty {
		t.Fatalf("expected cap at %d/%d, got %d/%d", RiskMaxSafeMaxNumber, RiskMaxSafeDifficulty, dCap.MaxNumber, dCap.Difficulty)
	}

	// Whitelisted stays at baseline and normal tier.
	wlDecision := Decision{Allowed: true, Whitelisted: true, Tier: 0, MaxNumber: 50000, Difficulty: 4}
	dWL, tierWL := ApplyRiskEscalation(wlDecision, 50000, 4, true, RiskAssessment{Score: 100, Tier: RiskTierHigh})
	if tierWL != RiskTierNormal || dWL.MaxNumber != 50000 || dWL.Difficulty != 4 || dWL.Tier != 0 {
		t.Fatalf("whitelisted should remain at baseline: decision=%+v tier=%s", dWL, tierWL)
	}
}

func TestAssessRiskWithFeedbackAndSolveSpeedAnomaly(t *testing.T) {
	req := newNormalBrowserRequest()

	if got := AssessRiskWithFeedback(req, 0, false, 0); got.Score != 0 || got.Tier != RiskTierNormal {
		t.Fatalf("expected 0 normal with zero feedback, got %+v", got)
	}
	if got := AssessRiskWithFeedback(req, 0, false, 45); got.Score != 45 || got.Tier != RiskTierElevated {
		t.Fatalf("expected 45 elevated with high feedback boost, got %+v", got)
	}
	// Clamps feedback boost > 50 to 50.
	if got := AssessRiskWithFeedback(req, 0, false, 90); got.Score != 50 || got.Tier != RiskTierElevated {
		t.Fatalf("expected clamped feedback boost=50, got %+v", got)
	}
	// Combines feedback boost with datacenter ASN from trusted proxy -> High.
	reqDC := newNormalBrowserRequest()
	reqDC.Header.Set(HeaderASNRisk, "datacenter")
	if got := AssessRiskWithFeedback(reqDC, 0, true, 45); got.Score != 80 || got.Tier != RiskTierHigh {
		t.Fatalf("expected combined score=80 high, got %+v", got)
	}

	// Solve-speed anomaly boundaries.
	cases := []struct {
		diff    int
		solveMs int64
		want    bool
	}{
		{3, 2, false},
		{4, -5, false},
		{4, 0, false},
		{4, 1, true},
		{4, 7, true},
		{4, 8, false},
		{6, 4, true},
		{6, 120, false},
	}
	for _, tc := range cases {
		if got := IsSolveSpeedAnomalous(tc.diff, tc.solveMs); got != tc.want {
			t.Fatalf("IsSolveSpeedAnomalous(%d, %d) = %v, want %v", tc.diff, tc.solveMs, got, tc.want)
		}
	}
}
