package adaptive

import (
	"net/http"
	"strconv"
	"strings"
)

// RiskTier represents the non-PII passive risk classification for a challenge issue request.
type RiskTier string

const (
	RiskTierNormal   RiskTier = "normal"
	RiskTierElevated RiskTier = "elevated"
	RiskTierHigh     RiskTier = "high"

	// HeaderRiskScore is an optional edge-injected risk score (0..100),
	// honored strictly when the direct peer is a trusted proxy.
	HeaderRiskScore = "X-WordYeah-Risk-Score"
	// HeaderASNRisk is an optional edge-injected ASN risk hint
	// ("low" | "medium" | "high" | "datacenter"), honored strictly from trusted proxies.
	HeaderASNRisk = "X-WordYeah-ASN-Risk"
	// HeaderRiskTier is the non-sensitive response header emitted on /issue responses.
	HeaderRiskTier = "X-WordYeah-Risk-Tier"

	RiskScoreElevatedThreshold = 35
	RiskScoreHighThreshold     = 70

	RiskElevatedMaxNumber = 200000
	RiskHighMaxNumber     = 500000
	RiskMaxSafeMaxNumber  = 1000000
	RiskMaxSafeDifficulty = 6
)

var automationMarkers = []string{
	"headlesschrome",
	"phantomjs",
	"selenium",
	"playwright",
	"python-requests",
	"curl/",
	"go-http-client",
	"scrapy",
	"puppeteer",
}

// RiskAssessment is the stateless, zero-PII passive risk scoring result.
// No raw IP, User-Agent, or fingerprint is retained or logged.
type RiskAssessment struct {
	Score int
	Tier  RiskTier
}

// AssessRisk computes a stateless, zero-PII passive risk score (0..100) and tier
// from trusted edge hints, lightweight automation heuristics, and adaptive burst level.
// It never rejects or blocks requests; callers use the result solely to escalate PoW difficulty.
func AssessRisk(req *http.Request, burstLevel int, trustedProxy bool) RiskAssessment {
	return AssessRiskWithFeedback(req, burstLevel, trustedProxy, 0)
}

// AssessRiskWithFeedback extends AssessRisk with an optional zero-PII subnet
// feedback boost (0..50) from downstream content-safety or solve-anomaly signals.
func AssessRiskWithFeedback(req *http.Request, burstLevel int, trustedProxy bool, feedbackBoost int) RiskAssessment {
	score := 0

	if req != nil {
		// Signal A: Edge / OpenResty risk hints (strictly trusted proxy peers only).
		if trustedProxy {
			if rawScore := strings.TrimSpace(req.Header.Get(HeaderRiskScore)); rawScore != "" {
				if parsed, err := strconv.Atoi(rawScore); err == nil && parsed > 0 {
					if parsed > 100 {
						parsed = 100
					}
					score += parsed
				}
			}
			switch strings.ToLower(strings.TrimSpace(req.Header.Get(HeaderASNRisk))) {
			case "medium":
				score += 20
			case "datacenter":
				score += 35
			case "high":
				score += 45
			}
		}

		// Signal B: Lightweight headless / automation header heuristics (no UA stored).
		ua := strings.TrimSpace(req.Header.Get("User-Agent"))
		secChUA := strings.TrimSpace(req.Header.Get("Sec-Ch-Ua"))
		if hasAutomationMarker(ua) || hasAutomationMarker(secChUA) {
			score += 45
		} else if ua == "" {
			score += 25
		}

		if strings.TrimSpace(req.Header.Get("Accept")) == "" {
			score += 15
		}

		if isBrowserLikeRequest(ua, req.Header) && strings.TrimSpace(req.Header.Get("Accept-Language")) == "" {
			score += 20
		}
	}

	// Signal C: Adaptive burst / velocity tier from in-memory limiter.
	if burstLevel >= 2 {
		score += 70
	} else if burstLevel == 1 {
		score += 35
	}

	// Signal D: Temporary zero-PII subnet feedback boost (capped at 50).
	if feedbackBoost > 0 {
		if feedbackBoost > MaxFeedbackWeight {
			feedbackBoost = MaxFeedbackWeight
		}
		score += feedbackBoost
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	return RiskAssessment{
		Score: score,
		Tier:  scoreToRiskTier(score),
	}
}

// IsSolveSpeedAnomalous reports whether a positive PoW solve duration (in ms)
// is implausibly fast for browser execution at difficulty >= 4.
func IsSolveSpeedAnomalous(difficulty int, solveMs int64) bool {
	return difficulty >= 4 && solveMs > 0 && solveMs < 8
}

// ApplyRiskEscalation maps a passive RiskAssessment and sitekey grace_escalated flag
// onto bounded PoW parameters while strictly respecting sitekey baselines and safe caps.
// It never lowers difficulty below the sitekey baseline and never blocks requests.
func ApplyRiskEscalation(decision Decision, baseMaxNumber, baseDifficulty int, graceEscalated bool, assessment RiskAssessment) (Decision, RiskTier) {
	if baseMaxNumber <= 0 {
		baseMaxNumber = 50000
	}
	if baseDifficulty <= 0 {
		baseDifficulty = 4
	}
	if !decision.Allowed {
		return decision, RiskTierNormal
	}
	if decision.Whitelisted {
		decision.Tier = 0
		decision.MaxNumber = baseMaxNumber
		decision.Difficulty = baseDifficulty
		return decision, RiskTierNormal
	}

	tier := assessment.Tier
	if tier == "" {
		tier = scoreToRiskTier(assessment.Score)
	}
	if graceEscalated && tier == RiskTierNormal {
		tier = RiskTierElevated
	}
	if decision.Tier >= 2 {
		tier = RiskTierHigh
	} else if decision.Tier == 1 && tier == RiskTierNormal {
		tier = RiskTierElevated
	}

	safeMaxCap := maxInt(RiskMaxSafeMaxNumber, baseMaxNumber)
	safeDiffCap := maxInt(RiskMaxSafeDifficulty, baseDifficulty)

	targetMax := baseMaxNumber
	targetDiff := baseDifficulty
	targetStep := 0

	switch tier {
	case RiskTierElevated:
		targetMax = minInt(safeMaxCap, maxInt(baseMaxNumber, RiskElevatedMaxNumber))
		targetDiff = minInt(safeDiffCap, baseDifficulty+1)
		targetStep = 1
	case RiskTierHigh:
		targetMax = minInt(safeMaxCap, maxInt(baseMaxNumber, RiskHighMaxNumber))
		targetDiff = minInt(safeDiffCap, baseDifficulty+2)
		targetStep = 2
	}

	effMax := maxInt(baseMaxNumber, maxInt(decision.MaxNumber, targetMax))
	effMax = minInt(safeMaxCap, effMax)

	effDiff := maxInt(baseDifficulty, maxInt(decision.Difficulty, targetDiff))
	effDiff = minInt(safeDiffCap, effDiff)

	effTier := maxInt(decision.Tier, targetStep)

	decision.MaxNumber = effMax
	decision.Difficulty = effDiff
	decision.Tier = effTier
	return decision, tier
}

func scoreToRiskTier(score int) RiskTier {
	switch {
	case score >= RiskScoreHighThreshold:
		return RiskTierHigh
	case score >= RiskScoreElevatedThreshold:
		return RiskTierElevated
	default:
		return RiskTierNormal
	}
}

func hasAutomationMarker(val string) bool {
	if val == "" {
		return false
	}
	lower := strings.ToLower(val)
	for _, marker := range automationMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isBrowserLikeRequest(ua string, h http.Header) bool {
	if strings.TrimSpace(h.Get("Sec-Ch-Ua")) != "" || strings.TrimSpace(h.Get("Sec-Fetch-Mode")) != "" {
		return true
	}
	lower := strings.ToLower(ua)
	return strings.Contains(lower, "mozilla/") ||
		strings.Contains(lower, "chrome/") ||
		strings.Contains(lower, "safari/") ||
		strings.Contains(lower, "firefox/") ||
		strings.Contains(lower, "edg/")
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
