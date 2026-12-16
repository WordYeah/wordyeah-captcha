package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/adaptive"
	"github.com/wordyeah/wordyeah-captcha/internal/config"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
)

const maxPooledJSONBuf = 64 * 1024

var jsonBufPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 512))
	},
}

func getJSONBuf() *bytes.Buffer {
	buf := jsonBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	return buf
}

func putJSONBuf(buf *bytes.Buffer) {
	if buf.Cap() <= maxPooledJSONBuf {
		buf.Reset()
		jsonBufPool.Put(buf)
	}
}

type errorResponse struct {
	Detail string `json:"detail"`
}

type policyErrorResponse struct {
	Error  string `json:"error"`
	Detail string `json:"detail"`
}

type tokenHeader struct {
	Salt        string          `json:"salt"`
	Challenge   string          `json:"challenge"`
	Token       string          `json:"token"`
	ChallengeID string          `json:"challenge_id"`
	Signature   string          `json:"signature"`
	Provider    string          `json:"provider"`
	Number      json.RawMessage `json:"number"`
	Nonce       json.RawMessage `json:"nonce"`
	Challenges  json.RawMessage `json:"challenges"`
}

func (s *Server) handlePreflight(w http.ResponseWriter, r *http.Request) {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" || strings.EqualFold(origin, "null") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	st := s.loadRuntime()
	if st.IsOriginBlocked(origin, "") || st.IsCIDRBlocked(s.cfg.ExtractClientIP(r)) {
		writeNegotiatedSitekeyError(w, r, http.StatusForbidden, "origin_blocked", "", true)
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
	if sk.RequireOrigin && strings.TrimSpace(r.Header.Get("Origin")) == "" && strings.TrimSpace(r.Header.Get("Referer")) == "" {
		return config.SitekeyConfig{}, "", "origin_required", true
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

// guardCrossSiteVerify verifies that the submitted token belongs to the
// authenticated sitekey without burning tokens belonging to another sitekey.
// Returns true if the request was rejected with sitekey_mismatch.
func (s *Server) guardCrossSiteVerify(w http.ResponseWriter, req *verifyRequest, sk config.SitekeyConfig, rawToken any, now time.Time) bool {
	hdr, ok := decodeTokenHeader(rawToken)
	if !ok {
		return false
	}

	skInSalt, challengeID := extractTokenHeaderSitekeyAndID(hdr)
	mismatch := false
	if skInSalt != "" {
		if subtle.ConstantTimeCompare([]byte(skInSalt), []byte(sk.Sitekey)) != 1 {
			mismatch = true
		}
	} else if challengeID != "" {
		if issuedSK, found := s.lookupIssuedSitekey(challengeID, now); found {
			if subtle.ConstantTimeCompare([]byte(issuedSK), []byte(sk.Sitekey)) != 1 {
				mismatch = true
			}
		} else {
			mismatch = true
		}
	}

	if !mismatch {
		return false
	}

	requestedProvider := strings.TrimSpace(req.Provider)
	if requestedProvider == "" {
		requestedProvider = sk.Provider
	}
	provider := detectProviderFromHeader(requestedProvider, hdr)
	s.metrics.IncRejected()
	s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
	if rec := s.getUsage(); rec != nil {
		rec.RecordRejected(sk.Sitekey, now)
	}
	writeJSON(w, http.StatusOK, buildVerifyResponse(false, "sitekey_mismatch", challengeID, provider, sk.PrimaryHostname, now, errInvalidInputResponse))
	return true
}

func decodeTokenHeader(rawToken any) (tokenHeader, bool) {
	s, ok := rawToken.(string)
	if !ok {
		return tokenHeader{}, false
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return tokenHeader{}, false
	}
	if s[0] == '{' {
		var hdr tokenHeader
		if err := json.Unmarshal([]byte(s), &hdr); err != nil {
			return tokenHeader{}, false
		}
		return hdr, true
	}

	var encodings [4]*base64.Encoding
	hasURL := strings.IndexByte(s, '-') >= 0 || strings.IndexByte(s, '_') >= 0
	if hasURL {
		if len(s)%4 == 0 {
			encodings = [4]*base64.Encoding{base64.URLEncoding, base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding}
		} else {
			encodings = [4]*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding}
		}
	} else {
		if len(s)%4 == 0 {
			encodings = [4]*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}
		} else {
			encodings = [4]*base64.Encoding{base64.RawStdEncoding, base64.StdEncoding, base64.RawURLEncoding, base64.URLEncoding}
		}
	}

	buf := getJSONBuf()
	defer putJSONBuf(buf)

	for _, enc := range encodings {
		maxLen := enc.DecodedLen(len(s))
		buf.Reset()
		buf.Grow(maxLen)
		dst := buf.AvailableBuffer()[:maxLen]
		n, err := enc.Decode(dst, []byte(s))
		if err != nil || n == 0 {
			continue
		}
		trimmed := bytes.TrimSpace(dst[:n])
		if len(trimmed) == 0 || trimmed[0] != '{' {
			continue
		}
		var hdr tokenHeader
		if err := json.Unmarshal(trimmed, &hdr); err == nil {
			return hdr, true
		}
	}
	return tokenHeader{}, false
}

func extractTokenHeaderSitekeyAndID(hdr tokenHeader) (string, string) {
	skInSalt := extractSitekeyFromSalt(hdr.Salt)
	if id := strings.TrimSpace(hdr.Challenge); id != "" {
		return skInSalt, id
	}
	if id := strings.TrimSpace(hdr.Token); id != "" {
		return skInSalt, id
	}
	if id := strings.TrimSpace(hdr.ChallengeID); id != "" {
		return skInSalt, id
	}
	if id := strings.TrimSpace(hdr.Signature); id != "" {
		return skInSalt, id
	}
	return skInSalt, ""
}

func extractSitekeyFromSalt(salt string) string {
	salt = strings.TrimSpace(salt)
	idx := strings.IndexByte(salt, '?')
	if idx < 0 {
		return ""
	}
	q := salt[idx+1:]
	for len(q) > 0 {
		var part string
		if amp := strings.IndexByte(q, '&'); amp >= 0 {
			part = q[:amp]
			q = q[amp+1:]
		} else {
			part = q
			q = ""
		}
		if strings.HasPrefix(part, "sitekey=") {
			val := part[len("sitekey="):]
			if strings.IndexAny(val, "%+") >= 0 {
				if unesc, err := url.QueryUnescape(val); err == nil {
					val = unesc
				}
			}
			return strings.TrimSpace(val)
		}
	}
	return ""
}

func detectProviderFromHeader(requested string, hdr tokenHeader) string {
	if len(hdr.Nonce) > 0 && hdr.Token != "" {
		return wycrypto.ProviderCap
	}
	if hdr.Challenge != "" && len(hdr.Number) > 0 {
		return wycrypto.ProviderAltcha
	}
	if len(hdr.Challenges) > 0 || strings.EqualFold(strings.TrimSpace(hdr.Provider), wycrypto.ProviderPowV2) {
		return wycrypto.ProviderPowV2
	}
	p := strings.ToLower(strings.TrimSpace(requested))
	switch p {
	case "", "altcha", wycrypto.ProviderAltcha:
		return wycrypto.ProviderAltcha
	case "cap", wycrypto.ProviderCap:
		return wycrypto.ProviderCap
	case "pow-v2", "powv2", wycrypto.ProviderPowV2:
		return wycrypto.ProviderPowV2
	default:
		return p
	}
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

func readLimitedBodyInto(r *http.Request, buf *bytes.Buffer) ([]byte, int, string) {
	if cl := strings.TrimSpace(r.Header.Get("Content-Length")); cl != "" {
		n, err := strconv.ParseInt(cl, 10, 64)
		if err != nil || n < 0 {
			return nil, http.StatusBadRequest, "invalid_content_length"
		}
		if n > maxBodyBytes {
			return nil, http.StatusRequestEntityTooLarge, "request_body_too_large"
		}
	}
	buf.Reset()
	n, err := io.CopyN(buf, r.Body, maxBodyBytes+1)
	if err != nil && err != io.EOF {
		return nil, http.StatusBadRequest, "read_body_failed"
	}
	if n > maxBodyBytes {
		return nil, http.StatusRequestEntityTooLarge, "request_body_too_large"
	}
	return buf.Bytes(), http.StatusOK, ""
}

func readLimitedJSONStruct(r *http.Request, dst any) (int, string) {
	buf := getJSONBuf()
	defer putJSONBuf(buf)

	raw, status, errMsg := readLimitedBodyInto(r, buf)
	if errMsg != "" {
		return status, errMsg
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return http.StatusBadRequest, "empty_request_body"
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return http.StatusBadRequest, "request_body_must_be_object"
	}
	if trimmed[0] != '{' {
		return http.StatusBadRequest, "invalid_json"
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return http.StatusBadRequest, "invalid_json"
	}
	return http.StatusOK, ""
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	buf := getJSONBuf()
	defer putJSONBuf(buf)

	if err := json.NewEncoder(buf).Encode(payload); err != nil {
		buf.Reset()
		buf.WriteString("{\"detail\":\"internal_encoding_error\"}\n")
		status = http.StatusInternalServerError
	}

	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeJSONError(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, errorResponse{Detail: detail})
}

func writePolicyJSONError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, policyErrorResponse{Error: code, Detail: code})
}

const defaultPublicBaseURL = "https://captcha.wenpai.net"

func derivePublicBaseURL(r *http.Request) string {
	if r == nil {
		return defaultPublicBaseURL
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return defaultPublicBaseURL
	}
	proto := "https"
	if xfp := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); xfp != "" {
		if comma := strings.IndexByte(xfp, ','); comma >= 0 {
			xfp = xfp[:comma]
		}
		p := strings.ToLower(strings.TrimSpace(xfp))
		if p == "http" || p == "https" {
			proto = p
		}
	} else if r.TLS == nil && r.URL != nil && strings.EqualFold(r.URL.Scheme, "http") {
		proto = "http"
	}
	return proto + "://" + host
}
