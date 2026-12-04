package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/config"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
)

var reasonToErrorCode = map[string]string{
	"challenge_expired":             "timeout-or-duplicate",
	"challenge_replayed_or_unknown": "timeout-or-duplicate",
	"malformed_payload":             "invalid-input-response",
	"missing_fields":                "invalid-input-response",
	"invalid_number":                "invalid-input-response",
	"invalid_parameters":            "invalid-input-response",
	"invalid_solution":              "invalid-input-response",
	"invalid_pow_solution":          "invalid-input-response",
	"invalid_signature":             "invalid-input-response",
	"unsupported_provider":          "bad-request",
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	body, status, errMsg := readVerifyPayload(r)
	if errMsg != "" {
		writeJSONError(w, status, errMsg)
		return
	}

	now := s.nowFunc()
	secret := strings.TrimSpace(mapString(body, "secret"))
	sitekeyOpt := strings.TrimSpace(mapString(body, "sitekey"))

	sk, ok := s.verifySecret(secret, sitekeyOpt, now)
	if !ok {
		s.metrics.IncRejected()
		if sitekeyOpt != "" {
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sitekeyOpt, now)
			}
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "invalid_input_secret", "", "", "", now, []string{"invalid-input-secret"}))
		return
	}

	if sk.Suspended {
		s.metrics.IncRejected()
		if rec := s.getUsage(); rec != nil {
			rec.RecordRejected(sk.Sitekey, now)
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "sitekey_suspended", "", sk.Provider, sk.PrimaryHostname, now, []string{"sitekey-suspended"}))
		return
	}

	rawToken := extractVerifyToken(body)
	if rawToken == nil {
		s.metrics.IncRejected()
		if rec := s.getUsage(); rec != nil {
			rec.RecordRejected(sk.Sitekey, now)
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "missing_input_response", "", sk.Provider, sk.PrimaryHostname, now, []string{"missing-input-response"}))
		return
	}

	requestedProvider := strings.TrimSpace(mapString(body, "provider"))
	if requestedProvider == "" {
		requestedProvider = sk.Provider
	}

	res := s.challenge.VerifyPayload(rawToken, requestedProvider, sk.Sitekey, now)
	if !res.Valid {
		s.metrics.IncRejected()
		if rec := s.getUsage(); rec != nil {
			rec.RecordRejected(sk.Sitekey, now)
		}
		code := reasonToErrorCode[res.Reason]
		if code == "" {
			code = "invalid-input-response"
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, res.Reason, res.ChallengeID, res.Provider, sk.PrimaryHostname, now, []string{code}))
		return
	}

	// Atomically consume the challenge token so replays return timeout-or-duplicate.
	ttl := time.Until(time.Unix(res.ExpiresAt, 0).UTC())
	if ttl < time.Duration(sk.TTLSeconds)*time.Second {
		ttl = time.Duration(sk.TTLSeconds) * time.Second
	}
	if ttl < 60*time.Second {
		ttl = 60 * time.Second
	}
	consumed, err := s.store.Consume(r.Context(), res.ReplayKey, ttl)
	if err != nil {
		s.metrics.IncRejected()
		if rec := s.getUsage(); rec != nil {
			rec.RecordRejected(sk.Sitekey, now)
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "internal_store_error", res.ChallengeID, res.Provider, sk.PrimaryHostname, now, []string{"internal-error"}))
		return
	}
	if !consumed {
		s.metrics.IncRejected()
		if rec := s.getUsage(); rec != nil {
			rec.RecordRejected(sk.Sitekey, now)
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "challenge_replayed_or_unknown", res.ChallengeID, res.Provider, sk.PrimaryHostname, now, []string{"timeout-or-duplicate"}))
		return
	}

	s.metrics.IncVerified()
	if rec := s.getUsage(); rec != nil {
		solveMs := resolveSolveMs(res, body, sk.TTLSeconds, now)
		rec.RecordVerifiedWithSolveMs(sk.Sitekey, now, solveMs)
	}
	writeJSON(w, http.StatusOK, buildVerifyResponse(true, "verified", res.ChallengeID, res.Provider, sk.PrimaryHostname, now, nil))
}

func resolveSolveMs(res wycrypto.VerifyResult, body map[string]any, ttlSeconds int, now time.Time) int64 {
	if res.SolveMs > 0 {
		return clampSolveMs(res.SolveMs)
	}
	for _, key := range []string{"solve_ms", "elapsed_ms", "took"} {
		if v, ok := mapInt64(body, key); ok && v > 0 {
			return clampSolveMs(v)
		}
	}
	if res.ExpiresAt > 0 {
		if ttlSeconds <= 0 {
			ttlSeconds = 300
		}
		issuedAt := time.Unix(res.ExpiresAt, 0).UTC().Add(-time.Duration(ttlSeconds) * time.Second)
		return clampSolveMs(now.UTC().Sub(issuedAt).Milliseconds())
	}
	return 0
}

func clampSolveMs(ms int64) int64 {
	const maxSolveMs int64 = 60000
	if ms < 0 {
		return 0
	}
	if ms > maxSolveMs {
		return maxSolveMs
	}
	return ms
}

func mapInt64(m map[string]any, key string) (int64, bool) {
	if m == nil {
		return 0, false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		if f, err := n.Float64(); err == nil {
			return int64(f), true
		}
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case string:
		var parsed int64
		if err := json.Unmarshal([]byte(strings.TrimSpace(n)), &parsed); err == nil {
			return parsed, true
		}
	}
	return 0, false
}

func (s *Server) verifySecret(secret, sitekeyOpt string, now time.Time) (config.SitekeyConfig, bool) {
	if secret == "" {
		return config.SitekeyConfig{}, false
	}
	st := s.loadRuntime()
	if sitekeyOpt != "" {
		sk, ok := st.Sitekeys[sitekeyOpt]
		if !ok || !sk.IsEnabled() {
			return config.SitekeyConfig{}, false
		}
		if matchSitekeySecret(sk, secret, now) {
			return sk, true
		}
		return config.SitekeyConfig{}, false
	}

	// Constant-time scan across all enabled sitekeys to avoid timing side-channels.
	var matched config.SitekeyConfig
	found := false
	for _, sk := range st.Sitekeys {
		if !sk.IsEnabled() {
			continue
		}
		if matchSitekeySecret(sk, secret, now) {
			matched = sk
			found = true
		}
	}
	return matched, found
}

func matchSitekeySecret(sk config.SitekeyConfig, candidate string, now time.Time) bool {
	primaryMatch := wycrypto.ConstantTimeEqual(sk.Secret, candidate)
	prevMatch := false
	if sk.PreviousSecretValidAt(now) {
		prevMatch = wycrypto.ConstantTimeEqual(sk.PreviousSecret, candidate)
	}
	return primaryMatch || prevMatch
}

func readVerifyPayload(r *http.Request) (map[string]any, int, string) {
	raw, status, errMsg := readLimitedBody(r)
	if errMsg != "" {
		return nil, status, errMsg
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return map[string]any{}, http.StatusOK, ""
	}

	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if ct == "application/x-www-form-urlencoded" {
		vals, err := url.ParseQuery(trimmed)
		if err != nil {
			return nil, http.StatusBadRequest, "invalid_form_body"
		}
		out := make(map[string]any, len(vals))
		for k, v := range vals {
			if len(v) > 0 {
				out[k] = v[0]
			} else {
				out[k] = ""
			}
		}
		return out, http.StatusOK, ""
	}

	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, http.StatusBadRequest, "invalid_json"
	}
	if m == nil {
		return nil, http.StatusBadRequest, "request_body_must_be_object"
	}
	return m, http.StatusOK, ""
}

func extractVerifyToken(body map[string]any) any {
	for _, key := range []string{"payload", "token", "response"} {
		v, ok := body[key]
		if !ok || v == nil {
			continue
		}
		if s, isStr := v.(string); isStr {
			if strings.TrimSpace(s) == "" {
				continue
			}
		}
		return v
	}
	return nil
}

func buildVerifyResponse(valid bool, reason, challengeID, provider, hostname string, ts time.Time, errCodes []string) map[string]any {
	codes := []string{}
	if !valid {
		if len(errCodes) > 0 {
			codes = errCodes
		} else {
			codes = []string{"invalid-input-response"}
		}
	}
	return map[string]any{
		"success":      valid,
		"ok":           valid,
		"verified":     valid,
		"reason":       reason,
		"challenge_id": challengeID,
		"challenge_ts": ts.UTC().Format(time.RFC3339),
		"hostname":     hostname,
		"provider":     provider,
		"error-codes":  codes,
	}
}
