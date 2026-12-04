package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/config"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
)

func (s *Server) handlePreflight(w http.ResponseWriter, r *http.Request) {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" || strings.EqualFold(origin, "null") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	st := s.loadRuntime()
	if st.IsOriginBlocked(origin, "") || st.IsCIDRBlocked(s.cfg.ExtractClientIP(r)) {
		writePolicyJSONError(w, http.StatusForbidden, "origin_blocked")
		return
	}
	for _, sk := range st.Sitekeys {
		if !sk.IsEnabled() || sk.Suspended {
			continue
		}
		if allowed, _ := config.IsOriginAllowed(sk, origin, ""); allowed {
			applyCORSHeaders(w, r, sk)
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	w.WriteHeader(http.StatusForbidden)
}

func (s *Server) requireSitekeyAndOrigin(r *http.Request, sitekey string) (config.SitekeyConfig, string, string, bool) {
	st := s.loadRuntime()
	sk, ok := st.Sitekeys[sitekey]
	if !ok || !sk.IsEnabled() {
		return config.SitekeyConfig{}, "", "invalid_or_disabled_sitekey", false
	}
	if sk.Suspended {
		return config.SitekeyConfig{}, "", "sitekey_suspended", true
	}
	if st.IsOriginBlocked(r.Header.Get("Origin"), r.Header.Get("Referer")) {
		return config.SitekeyConfig{}, "", "origin_blocked", true
	}
	if st.IsCIDRBlocked(s.cfg.ExtractClientIP(r)) {
		return config.SitekeyConfig{}, "", "origin_blocked", true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Origin")), "null") {
		return config.SitekeyConfig{}, "", "origin_not_allowed", false
	}
	allowed, host := config.IsOriginAllowed(sk, r.Header.Get("Origin"), r.Header.Get("Referer"))
	if !allowed {
		return config.SitekeyConfig{}, "", "origin_not_allowed", false
	}
	return sk, host, "", false
}

func (s *Server) recordIssuedSitekey(challengeID, sitekey string, expiresAt int64, now time.Time) {
	if challengeID == "" || sitekey == "" {
		return
	}
	s.issuedMu.Lock()
	defer s.issuedMu.Unlock()
	if s.issuedSitekeys == nil {
		s.issuedSitekeys = make(map[string]issuedSitekeyEntry)
	}
	if len(s.issuedSitekeys) >= 8192 {
		nowUnix := now.Unix()
		removed := 0
		for k, v := range s.issuedSitekeys {
			if (v.expiresAt > 0 && v.expiresAt < nowUnix) || removed < 64 {
				delete(s.issuedSitekeys, k)
				removed++
				if removed >= 128 {
					break
				}
			}
		}
	}
	s.issuedSitekeys[challengeID] = issuedSitekeyEntry{
		sitekey:   sitekey,
		expiresAt: expiresAt,
	}
}

func (s *Server) lookupIssuedSitekey(challengeID string, now time.Time) (string, bool) {
	if challengeID == "" {
		return "", false
	}
	s.issuedMu.Lock()
	defer s.issuedMu.Unlock()
	entry, ok := s.issuedSitekeys[challengeID]
	if !ok {
		return "", false
	}
	if entry.expiresAt > 0 && entry.expiresAt < now.Unix() {
		delete(s.issuedSitekeys, challengeID)
		return "", false
	}
	return entry.sitekey, true
}

func (s *Server) guardCrossSiteVerify(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next(w, r)
			return
		}
		raw, status, errMsg := readLimitedBody(r)
		if errMsg != "" {
			writeJSONError(w, status, errMsg)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))

		body, ok := parseVerifyBodyBytes(r, raw)
		if !ok {
			next(w, r)
			return
		}

		now := s.nowFunc()
		secret := strings.TrimSpace(mapString(body, "secret"))
		sitekeyOpt := strings.TrimSpace(mapString(body, "sitekey"))
		sk, validSecret := s.verifySecret(secret, sitekeyOpt, now)
		if !validSecret || sk.Suspended {
			next(w, r)
			return
		}

		rawToken := extractVerifyToken(body)
		if rawToken == nil {
			next(w, r)
			return
		}
		decoded, err := wycrypto.DecodeToken(rawToken)
		if err != nil {
			next(w, r)
			return
		}

		skInSalt, challengeID := extractTokenSitekeyAndID(decoded)
		mismatch := false
		if skInSalt != "" && subtle.ConstantTimeCompare([]byte(skInSalt), []byte(sk.Sitekey)) != 1 {
			mismatch = true
		}
		if !mismatch && challengeID != "" {
			if issuedSK, found := s.lookupIssuedSitekey(challengeID, now); found {
				if subtle.ConstantTimeCompare([]byte(issuedSK), []byte(sk.Sitekey)) != 1 {
					mismatch = true
				}
			}
		}

		if mismatch {
			requestedProvider := strings.TrimSpace(mapString(body, "provider"))
			if requestedProvider == "" {
				requestedProvider = sk.Provider
			}
			provider := wycrypto.DetectProvider(requestedProvider, decoded)
			s.metrics.IncRejected()
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sk.Sitekey, now)
			}
			writeJSON(w, http.StatusOK, buildVerifyResponse(false, "sitekey_mismatch", challengeID, provider, sk.PrimaryHostname, now, []string{"invalid-input-response"}))
			return
		}

		next(w, r)
	}
}

func parseVerifyBodyBytes(r *http.Request, raw []byte) (map[string]any, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, false
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if ct == "application/x-www-form-urlencoded" {
		vals, err := url.ParseQuery(trimmed)
		if err != nil {
			return nil, false
		}
		out := make(map[string]any, len(vals))
		for k, v := range vals {
			if len(v) > 0 {
				out[k] = v[0]
			} else {
				out[k] = ""
			}
		}
		return out, true
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

func extractTokenSitekeyAndID(decoded map[string]any) (string, string) {
	var skInSalt string
	if salt := strings.TrimSpace(mapString(decoded, "salt")); salt != "" {
		if idx := strings.IndexByte(salt, '?'); idx >= 0 {
			if q, err := url.ParseQuery(salt[idx+1:]); err == nil {
				skInSalt = strings.TrimSpace(q.Get("sitekey"))
			}
		}
	}
	for _, key := range []string{"challenge", "token", "challenge_id"} {
		if id := strings.TrimSpace(mapString(decoded, key)); id != "" {
			return skInSalt, id
		}
	}
	return skInSalt, ""
}

func etagMatches(ifNoneMatch, etag string) bool {
	if strings.TrimSpace(ifNoneMatch) == "" || etag == "" {
		return false
	}
	for _, part := range strings.Split(ifNoneMatch, ",") {
		cand := strings.TrimSpace(part)
		if cand == "*" || cand == etag || strings.TrimPrefix(cand, "W/") == etag {
			return true
		}
	}
	return false
}

func acceptsGzip(acceptEncoding string) bool {
	if strings.TrimSpace(acceptEncoding) == "" {
		return false
	}
	for _, part := range strings.Split(acceptEncoding, ",") {
		segs := strings.Split(strings.TrimSpace(part), ";")
		if len(segs) == 0 {
			continue
		}
		enc := strings.ToLower(strings.TrimSpace(segs[0]))
		if enc != "gzip" {
			continue
		}
		qZero := false
		for _, param := range segs[1:] {
			kv := strings.SplitN(strings.TrimSpace(param), "=", 2)
			if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "q") {
				if q, err := strconv.ParseFloat(strings.TrimSpace(kv[1]), 64); err == nil && q <= 0 {
					qZero = true
				}
			}
		}
		if !qZero {
			return true
		}
	}
	return false
}

func applyCORSHeaders(w http.ResponseWriter, r *http.Request, sk config.SitekeyConfig) {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" && !strings.EqualFold(origin, "null") {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Vary", "Origin")
		return
	}
	for _, pat := range sk.AllowedOrigins {
		if strings.TrimSpace(pat) == "*" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			return
		}
	}
}

func readLimitedBody(r *http.Request) ([]byte, int, string) {
	if cl := strings.TrimSpace(r.Header.Get("Content-Length")); cl != "" {
		n, err := strconv.ParseInt(cl, 10, 64)
		if err != nil || n < 0 {
			return nil, http.StatusBadRequest, "invalid_content_length"
		}
		if n > maxBodyBytes {
			return nil, http.StatusRequestEntityTooLarge, "request_body_too_large"
		}
	}
	limited := io.LimitReader(r.Body, maxBodyBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, http.StatusBadRequest, "read_body_failed"
	}
	if len(raw) > maxBodyBytes {
		return nil, http.StatusRequestEntityTooLarge, "request_body_too_large"
	}
	return raw, http.StatusOK, ""
}

func readLimitedJSONMap(r *http.Request) (map[string]any, int, string) {
	raw, status, errMsg := readLimitedBody(r)
	if errMsg != "" {
		return nil, status, errMsg
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, http.StatusBadRequest, "empty_request_body"
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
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

func mapString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]any{"detail": detail})
}

func writePolicyJSONError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": code, "detail": code})
}
