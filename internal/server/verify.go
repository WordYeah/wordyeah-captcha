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

	secret := strings.TrimSpace(mapString(body, "secret"))
	sitekeyOpt := strings.TrimSpace(mapString(body, "sitekey"))

	sk, ok := s.verifySecret(secret, sitekeyOpt)
	if !ok {
		s.metrics.IncRejected()
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "invalid_input_secret", "", "", "", s.nowFunc(), []string{"invalid-input-secret"}))
		return
	}

	rawToken := extractVerifyToken(body)
	if rawToken == nil {
		s.metrics.IncRejected()
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "missing_input_response", "", sk.Provider, sk.PrimaryHostname, s.nowFunc(), []string{"missing-input-response"}))
		return
	}

	requestedProvider := strings.TrimSpace(mapString(body, "provider"))
	if requestedProvider == "" {
		requestedProvider = sk.Provider
	}

	now := s.nowFunc()
	res := s.challenge.VerifyPayload(rawToken, requestedProvider, sk.Sitekey, now)
	if !res.Valid {
		s.metrics.IncRejected()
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
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "internal_store_error", res.ChallengeID, res.Provider, sk.PrimaryHostname, now, []string{"internal-error"}))
		return
	}
	if !consumed {
		s.metrics.IncRejected()
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "challenge_replayed_or_unknown", res.ChallengeID, res.Provider, sk.PrimaryHostname, now, []string{"timeout-or-duplicate"}))
		return
	}

	s.metrics.IncVerified()
	writeJSON(w, http.StatusOK, buildVerifyResponse(true, "verified", res.ChallengeID, res.Provider, sk.PrimaryHostname, now, nil))
}

func (s *Server) verifySecret(secret, sitekeyOpt string) (config.SitekeyConfig, bool) {
	if secret == "" {
		return config.SitekeyConfig{}, false
	}
	if sitekeyOpt != "" {
		sk, ok := s.sitekeys[sitekeyOpt]
		if !ok || !sk.IsEnabled() {
			return config.SitekeyConfig{}, false
		}
		if wycrypto.ConstantTimeEqual(sk.Secret, secret) {
			return sk, true
		}
		return config.SitekeyConfig{}, false
	}

	// Constant-time scan across all enabled sitekeys to avoid timing side-channels.
	var matched config.SitekeyConfig
	found := false
	for _, sk := range s.sitekeys {
		if !sk.IsEnabled() {
			continue
		}
		if wycrypto.ConstantTimeEqual(sk.Secret, secret) {
			matched = sk
			found = true
		}
	}
	return matched, found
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
