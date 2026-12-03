package wordyeah

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	ModeSiteverify           = "siteverify"
	ModeChallenge            = "challenge"
	DefaultTurnstileEndpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	defaultTimeout           = 5 * time.Second
)

// Config configures a WordYeah Captcha server-side Verifier.
type Config struct {
	Endpoint   string
	Secret     string
	Sitekey    string
	Timeout    time.Duration
	FailOpen   bool
	Mode       string
	HTTPClient *http.Client
}

// VerifyOptions allows per-call overrides for verification.
type VerifyOptions struct {
	Sitekey  string
	Timeout  time.Duration
	FailOpen *bool
	Mode     string
}

// TurnstileFallbackConfig configures dual-mode verification with Cloudflare Turnstile.
type TurnstileFallbackConfig struct {
	Provider   string // "auto", "wordyeah", or "turnstile"
	Endpoint   string
	Secret     string
	Timeout    time.Duration
	FailOpen   *bool
	HTTPClient *http.Client
}

// VerifyResult represents the normalized outcome of a captcha verification check.
type VerifyResult struct {
	Success     bool     `json:"success"`
	Degraded    bool     `json:"degraded"`
	ErrorCodes  []string `json:"errorCodes"`
	ChallengeTs string   `json:"challengeTs,omitempty"`
	Hostname    string   `json:"hostname,omitempty"`
	Sitekey     string   `json:"sitekey,omitempty"`
	Score       *float64 `json:"score,omitempty"`
	Difficulty  *int     `json:"difficulty,omitempty"`
	Provider    string   `json:"provider,omitempty"`
	Reason      string   `json:"reason,omitempty"`
}

// L1CheckResult represents the outcome of honeypot and form dwell-time checks.
type L1CheckResult struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason"`
}

// Verifier verifies WordYeah Captcha tokens over HTTP using only the Go standard library.
type Verifier struct {
	endpoint   string
	secret     string
	sitekey    string
	timeout    time.Duration
	failOpen   bool
	mode       string
	httpClient *http.Client
}

// NewVerifier constructs a Verifier from Config.
func NewVerifier(cfg Config) (*Verifier, error) {
	ep := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if ep == "" {
		return nil, errors.New("endpoint is required")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	mode := cfg.Mode
	if mode != ModeSiteverify && mode != ModeChallenge {
		if strings.Contains(ep, "/v1/public/challenge/verify") {
			mode = ModeChallenge
		} else {
			mode = ModeSiteverify
		}
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	return &Verifier{
		endpoint:   ep,
		secret:     strings.TrimSpace(cfg.Secret),
		sitekey:    strings.TrimSpace(cfg.Sitekey),
		timeout:    timeout,
		failOpen:   cfg.FailOpen,
		mode:       mode,
		httpClient: client,
	}, nil
}

// String implements fmt.Stringer without ever exposing the secret.
func (v *Verifier) String() string {
	return fmt.Sprintf("Verifier{endpoint=%q, sitekey=%q, timeout=%s, failOpen=%t, mode=%q}",
		v.endpoint, v.sitekey, v.timeout, v.failOpen, v.mode)
}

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

// Verify verifies a captcha token against WordYeah /v1/siteverify or /v1/public/challenge/verify.
func (v *Verifier) Verify(ctx context.Context, token string, remoteIP string, opts ...VerifyOptions) VerifyResult {
	var opt VerifyOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	sitekey := v.sitekey
	if opt.Sitekey != "" {
		sitekey = opt.Sitekey
	}
	trimmedToken := strings.TrimSpace(token)
	if trimmedToken == "" {
		return VerifyResult{
			Success:    false,
			Degraded:   false,
			ErrorCodes: []string{"missing-input-response"},
			Sitekey:    sitekey,
			Reason:     "missing-token",
		}
	}
	if v.secret == "" {
		return VerifyResult{
			Success:    false,
			Degraded:   false,
			ErrorCodes: []string{"missing-input-secret"},
			Sitekey:    sitekey,
			Reason:     "missing-secret",
		}
	}

	failOpen := v.failOpen
	if opt.FailOpen != nil {
		failOpen = *opt.FailOpen
	}
	timeout := v.timeout
	if opt.Timeout > 0 {
		timeout = opt.Timeout
	}
	mode := v.mode
	if opt.Mode == ModeSiteverify || opt.Mode == ModeChallenge {
		mode = opt.Mode
	}

	targetURL := v.resolveURL(mode)
	var bodyBytes []byte
	var contentType string
	if mode == ModeChallenge {
		payload := map[string]any{
			"secret":   v.secret,
			"token":    trimmedToken,
			"response": trimmedToken,
		}
		if sitekey != "" {
			payload["sitekey"] = sitekey
		}
		if ip := strings.TrimSpace(remoteIP); ip != "" {
			payload["remoteip"] = ip
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			return VerifyResult{
				Success:    false,
				Degraded:   false,
				ErrorCodes: []string{"encode-error"},
				Sitekey:    sitekey,
				Reason:     "encode-error",
			}
		}
		bodyBytes = encoded
		contentType = "application/json"
	} else {
		form := url.Values{}
		form.Set("secret", v.secret)
		form.Set("response", trimmedToken)
		if sitekey != "" {
			form.Set("sitekey", sitekey)
		}
		if ip := strings.TrimSpace(remoteIP); ip != "" {
			form.Set("remoteip", ip)
		}
		bodyBytes = []byte(form.Encode())
		contentType = "application/x-www-form-urlencoded"
	}

	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return v.transientFailure(failOpen, "network-error", sitekey)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		code := "network-error"
		if isTimeoutError(err) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			code = "timeout"
		}
		return v.transientFailure(failOpen, code, sitekey)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 || resp.StatusCode == 0 {
		return v.transientFailure(failOpen, "http-5xx", sitekey)
	}

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		code := "network-error"
		if isTimeoutError(err) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			code = "timeout"
		}
		return v.transientFailure(failOpen, code, sitekey)
	}

	var decoded map[string]any
	if err := json.Unmarshal(rawBody, &decoded); err != nil || decoded == nil {
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			return VerifyResult{
				Success:    false,
				Degraded:   false,
				ErrorCodes: []string{fmt.Sprintf("http-%d", resp.StatusCode)},
				Sitekey:    sitekey,
				Reason:     "http-4xx",
			}
		}
		return v.transientFailure(failOpen, "invalid-response", sitekey)
	}

	return v.parseResponse(decoded, resp.StatusCode, sitekey)
}

// VerifyTurnstileOrWordYeah verifies either a WordYeah token or a Cloudflare Turnstile token.
func (v *Verifier) VerifyTurnstileOrWordYeah(
	ctx context.Context,
	token string,
	remoteIP string,
	cfg TurnstileFallbackConfig,
) VerifyResult {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return VerifyResult{
			Success:    false,
			Degraded:   false,
			ErrorCodes: []string{"missing-input-response"},
			Sitekey:    v.sitekey,
			Reason:     "missing-token",
		}
	}

	hint := cfg.Provider
	if hint == "" {
		hint = "auto"
	}
	tsSecret := strings.TrimSpace(cfg.Secret)
	useTurnstile := hint == "turnstile" || (hint == "auto" && tsSecret != "" && !LooksLikeWordYeahToken(trimmed))
	if useTurnstile {
		ep := strings.TrimSpace(cfg.Endpoint)
		if ep == "" {
			ep = DefaultTurnstileEndpoint
		}
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = v.timeout
		}
		failOpen := v.failOpen
		if cfg.FailOpen != nil {
			failOpen = *cfg.FailOpen
		}
		client := cfg.HTTPClient
		if client == nil {
			client = v.httpClient
		}
		tsVerifier, err := NewVerifier(Config{
			Endpoint:   ep,
			Secret:     tsSecret,
			Timeout:    timeout,
			FailOpen:   failOpen,
			Mode:       ModeSiteverify,
			HTTPClient: client,
		})
		if err != nil {
			return VerifyResult{
				Success:    false,
				Degraded:   false,
				ErrorCodes: []string{"invalid-config"},
				Reason:     "invalid-config",
			}
		}
		res := tsVerifier.Verify(ctx, trimmed, remoteIP)
		if res.Provider == "" {
			res.Provider = "turnstile"
		}
		return res
	}

	return v.Verify(ctx, trimmed, remoteIP)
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
