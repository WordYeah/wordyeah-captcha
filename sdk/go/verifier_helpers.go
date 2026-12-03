package wordyeah

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// CheckHoneypotAndTiming validates L1 silent signals (honeypot field and minimum dwell time).
func CheckHoneypotAndTiming(honeypotValue string, renderedAtUnixMs int64, minElapsedMs int64, nowUnixMs int64) L1CheckResult {
	if strings.TrimSpace(honeypotValue) != "" {
		return L1CheckResult{OK: false, Reason: "honeypot-filled"}
	}
	if renderedAtUnixMs <= 0 {
		return L1CheckResult{OK: false, Reason: "invalid-timestamp"}
	}
	if minElapsedMs <= 0 {
		minElapsedMs = 800
	}
	if nowUnixMs <= 0 {
		nowUnixMs = time.Now().UnixMilli()
	}
	elapsed := nowUnixMs - renderedAtUnixMs
	if elapsed < 0 {
		return L1CheckResult{OK: false, Reason: "clock-skew"}
	}
	if elapsed < minElapsedMs {
		return L1CheckResult{OK: false, Reason: "submitted-too-fast"}
	}
	return L1CheckResult{OK: true, Reason: "ok"}
}

// LooksLikeWordYeahToken heuristically identifies WordYeah PoW tokens vs Turnstile tokens.
func LooksLikeWordYeahToken(token string) bool {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "wy_") {
		return true
	}
	checkJSON := func(raw []byte) bool {
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return false
		}
		_, hasSig := obj["signature"]
		_, hasChallenge := obj["challenge"]
		_, hasAlg := obj["algorithm"]
		return hasSig || hasChallenge || hasAlg
	}
	if strings.HasPrefix(trimmed, "{") {
		return checkJSON([]byte(trimmed))
	}
	normalized := strings.NewReplacer("-", "+", "_", "/").Replace(trimmed)
	if pad := len(normalized) % 4; pad != 0 {
		normalized += strings.Repeat("=", 4-pad)
	}
	decoded, err := base64.StdEncoding.DecodeString(normalized)
	if err != nil || len(decoded) == 0 || decoded[0] != '{' {
		return false
	}
	return checkJSON(decoded)
}

func (v *Verifier) resolveURL(mode string) string {
	if strings.HasSuffix(v.endpoint, "/siteverify") || strings.Contains(v.endpoint, "/v1/public/challenge/verify") {
		return v.endpoint
	}
	if mode == ModeChallenge {
		return v.endpoint + "/v1/public/challenge/verify"
	}
	return v.endpoint + "/v1/siteverify"
}

func (v *Verifier) transientFailure(failOpen bool, code string, sitekey string) VerifyResult {
	if failOpen {
		return VerifyResult{
			Success:    true,
			Degraded:   true,
			ErrorCodes: []string{code},
			Sitekey:    sitekey,
			Reason:     "degraded-fail-open",
		}
	}
	return VerifyResult{
		Success:    false,
		Degraded:   false,
		ErrorCodes: []string{code},
		Sitekey:    sitekey,
		Reason:     "failed-closed",
	}
}

func (v *Verifier) parseResponse(decoded map[string]any, statusCode int, fallbackSitekey string) VerifyResult {
	success := false
	if val, ok := decoded["success"].(bool); ok {
		success = val
	} else if val, ok := decoded["verified"].(bool); ok {
		success = val
	} else if val, ok := decoded["ok"].(bool); ok {
		success = val
	}
	if statusCode >= 400 {
		success = false
	}

	errorCodes := extractErrorCodes(decoded, v.redact)
	if !success && len(errorCodes) == 0 {
		if statusCode >= 400 {
			errorCodes = []string{fmt.Sprintf("http-%d", statusCode)}
		} else {
			errorCodes = []string{"verification-failed"}
		}
	}

	challengeTs, _ := decoded["challenge_ts"].(string)
	if challengeTs == "" {
		challengeTs, _ = decoded["challengeTs"].(string)
	}
	hostname, _ := decoded["hostname"].(string)
	sitekey, _ := decoded["sitekey"].(string)
	if sitekey == "" {
		sitekey = fallbackSitekey
	}
	var score *float64
	if rawScore, ok := decoded["score"].(float64); ok {
		s := rawScore
		score = &s
	}
	var difficulty *int
	if rawDiff, ok := decoded["difficulty"].(float64); ok {
		d := int(rawDiff)
		difficulty = &d
	}
	provider, _ := decoded["provider"].(string)
	reason, _ := decoded["reason"].(string)
	if reason != "" {
		reason = v.redact(reason)
	}
	degraded, _ := decoded["degraded"].(bool)

	return VerifyResult{
		Success:     success,
		Degraded:    degraded,
		ErrorCodes:  errorCodes,
		ChallengeTs: challengeTs,
		Hostname:    hostname,
		Sitekey:     sitekey,
		Score:       score,
		Difficulty:  difficulty,
		Provider:    provider,
		Reason:      reason,
	}
}

func (v *Verifier) redact(text string) string {
	if v.secret != "" && strings.Contains(text, v.secret) {
		return strings.ReplaceAll(text, v.secret, "[REDACTED]")
	}
	return text
}

func extractErrorCodes(decoded map[string]any, redact func(string) string) []string {
	for _, key := range []string{"error-codes", "error_codes", "errorCodes"} {
		rawList, ok := decoded[key].([]any)
		if !ok {
			continue
		}
		out := make([]string, 0, len(rawList))
		for _, item := range rawList {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, redact(s))
			}
		}
		return out
	}
	return []string{}
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
