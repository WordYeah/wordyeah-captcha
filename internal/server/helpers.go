package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/wordyeah/wordyeah-captcha/internal/config"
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
	allowed, host := config.IsOriginAllowed(sk, r.Header.Get("Origin"), r.Header.Get("Referer"))
	if !allowed {
		return config.SitekeyConfig{}, "", "origin_not_allowed", false
	}
	return sk, host, "", false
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
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]any{"detail": detail})
}

func writePolicyJSONError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": code, "detail": code})
}
