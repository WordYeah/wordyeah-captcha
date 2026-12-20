package server

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/agentpass"
	"github.com/wordyeah/wordyeah-captcha/internal/edgeshield"
)

func (s *Server) isTrustedEdgePeer(r *http.Request) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return s.cfg.IsTrustedProxy(addr)
}

func edgeOriginalHost(r *http.Request) string {
	for _, h := range []string{"X-Original-Host", "X-Forwarded-Host"} {
		if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
			if idx := strings.IndexByte(v, ','); idx >= 0 {
				v = strings.TrimSpace(v[:idx])
			}
			if v != "" {
				return v
			}
		}
	}
	return strings.TrimSpace(r.Host)
}

func edgeOriginalURI(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("X-Original-URI")); v != "" {
		return v
	}
	if v := strings.TrimSpace(r.URL.Query().Get("uri")); v != "" {
		return v
	}
	return "/"
}

func edgeQueryInt(r *http.Request, key string, def int) int {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return def
	}
	if n, err := strconv.Atoi(raw); err == nil {
		return n
	}
	return def
}

func edgeQueryBool(r *http.Request, key string, def bool) bool {
	raw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get(key)))
	if raw == "" {
		return def
	}
	return raw == "1" || raw == "true" || raw == "yes" || raw == "on"
}

func edgeCookieValue(r *http.Request) string {
	if c, err := r.Cookie(edgeshield.CookieName); err == nil && c != nil {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

// reconstructEdgeOriginalRequest builds a synthetic *http.Request representing the
// original client request forwarded by Nginx auth_request / Caddy forward_auth so
// RFC 9421 (@method, @authority, @path, @query, @scheme) verifies against the client
// request instead of the internal /v1/edge/check subrequest.
func reconstructEdgeOriginalRequest(r *http.Request) *http.Request {
	orig := r.Clone(r.Context())
	method := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Original-Method")))
	if method == "" {
		method = r.Method
	}
	orig.Method = method

	host := edgeOriginalHost(r)
	orig.Host = host

	rawURI := edgeOriginalURI(r)
	u, err := url.ParseRequestURI(rawURI)
	if err != nil {
		u, err = url.Parse(rawURI)
	}
	if err != nil || u == nil {
		u = &url.URL{Path: "/"}
	}
	if u.Path == "" {
		u.Path = "/"
	}
	scheme := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
	if scheme != "http" && scheme != "https" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	u.Scheme = scheme
	u.Host = host
	orig.URL = u
	orig.RequestURI = rawURI
	return orig
}

func (s *Server) verifyEdgeAgent(r *http.Request, sitekey string, now time.Time) (bool, string) {
	rt := s.loadRuntime()
	if rt == nil || rt.AgentVerifier == nil {
		return false, ""
	}
	if tok := strings.TrimSpace(r.Header.Get(agentpass.HeaderAgentPass)); tok != "" {
		res := rt.AgentVerifier.VerifyPassport(tok, sitekey, now)
		if res.Valid {
			return true, "agent_passport"
		}
	}
	if strings.TrimSpace(r.Header.Get("Signature")) != "" &&
		strings.TrimSpace(r.Header.Get("Signature-Input")) != "" {
		origReq := reconstructEdgeOriginalRequest(r)
		res := rt.AgentVerifier.VerifyRFC9421Request(origReq, sitekey, now)
		if res.Valid {
			if res.ReplayKey != "" && s.store != nil {
				ttl := 300 * time.Second
				if res.ExpiresAt > 0 {
					if rem := time.Unix(res.ExpiresAt, 0).UTC().Sub(now); rem > 0 {
						ttl = rem
					}
				}
				if ttl < 60*time.Second {
					ttl = 60 * time.Second
				}
				if ttl > 600*time.Second {
					ttl = 600 * time.Second
				}
				consumed, err := s.store.Consume(r.Context(), res.ReplayKey, ttl)
				if err != nil || !consumed {
					return false, ""
				}
			}
			return true, "rfc9421"
		}
	}
	return false, ""
}

// isCanonicalJA4 checks FoxIO JA4 format: <10-char secA>_<12-hex secB>_<12-hex secC>.
func isCanonicalJA4(raw string) bool {
	if len(raw) != 36 || raw[10] != '_' || raw[23] != '_' {
		return false
	}
	switch raw[0] {
	case 't', 'q', 'd':
	default:
		return false
	}
	if raw[3] != 'd' && raw[3] != 'i' {
		return false
	}
	for i := 4; i < 8; i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	for _, seg := range []string{raw[11:23], raw[24:36]} {
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
	}
	return true
}

func (s *Server) buildEdgeInput(r *http.Request) edgeshield.EvalInput {
	extraRaw := strings.TrimSpace(r.URL.Query().Get("bypass_prefixes"))
	var extras []string
	if extraRaw != "" {
		for _, part := range strings.Split(extraRaw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				extras = append(extras, p)
			}
		}
	}
	proto := strings.TrimSpace(r.Header.Get("X-Original-Protocol"))
	if proto == "" {
		proto = r.Proto
	}
	// Only trust TLS/JA4 and ASN risk headers from an authenticated trusted edge peer.
	// Reverse proxies MUST strip client-sent X-SSL-JA4 and X-WordYeah-ASN-Risk unless
	// explicitly overwritten by a trusted TLS terminator.
	var sslProto, ja4, asnRisk string
	if s.isTrustedEdgePeer(r) {
		sslProto = strings.TrimSpace(r.Header.Get("X-SSL-Protocol"))
		candJA4 := strings.ToLower(strings.TrimSpace(r.Header.Get("X-SSL-JA4")))
		if candJA4 != "" && isCanonicalJA4(candJA4) {
			ja4 = candJA4
		}
		asnRisk = strings.TrimSpace(r.Header.Get("X-WordYeah-ASN-Risk"))
	}
	return edgeshield.EvalInput{
		Host:          edgeOriginalHost(r),
		URI:           edgeOriginalURI(r),
		Method:        strings.TrimSpace(r.Header.Get("X-Original-Method")),
		Protocol:      proto,
		SSLProtocol:   sslProto,
		JA4:           ja4,
		UserAgent:     r.Header.Get("User-Agent"),
		SecChUA:       r.Header.Get("Sec-Ch-Ua"),
		AcceptLang:    r.Header.Get("Accept-Language"),
		SecFetchMode:  r.Header.Get("Sec-Fetch-Mode"),
		ASNRisk:       asnRisk,
		ClientIP:      s.cfg.ExtractClientIP(r),
		CookieValue:   edgeCookieValue(r),
		Threshold:     edgeQueryInt(r, "threshold", edgeshield.DefaultThreshold),
		BaseDiff:      edgeQueryInt(r, "difficulty", edgeshield.DefaultDifficulty),
		UnderAttack:   edgeQueryBool(r, "under_attack", false),
		AllowBots:     edgeQueryBool(r, "allow_bots", true),
		ExtraBypasses: extras,
	}
}

// handleEdgeCheck implements Nginx auth_request / Caddy forward_auth risk-driven verification.
// Returns HTTP 200 to allow, or HTTP 401 when the reverse proxy should serve /v1/edge/challenge.
func (s *Server) handleEdgeCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if !s.isTrustedEdgePeer(r) {
		writeJSONError(w, http.StatusForbidden, "trusted_proxy_required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	in := s.buildEdgeInput(r)
	now := s.nowFunc()

	// 1. Safe static assets and system prefixes never hit HTML interstitials.
	if bypassed, reason := edgeshield.IsStaticOrSystemBypass(in.URI, in.ExtraBypasses); bypassed {
		w.Header().Set("X-WordYeah-Edge-Decision", reason)
		w.WriteHeader(http.StatusOK)
		return
	}

	// 2. Cryptographically verified AI Agents (Ed25519 Passport or RFC 9421) pass directly.
	sitekey := strings.TrimSpace(r.URL.Query().Get("sitekey"))
	if edgeQueryBool(r, "allow_agent_pass", true) {
		if ok, method := s.verifyEdgeAgent(r, sitekey, now); ok {
			w.Header().Set("X-WordYeah-Edge-Decision", "agent_pass")
			w.Header().Set("X-WordYeah-Edge-Auth", method)
			w.WriteHeader(http.StatusOK)
			return
		}
	}

	// 3. Existing signed host-bound clearance cookie (~5us fast path).
	keys := s.challenge.EdgeKeys()
	if in.CookieValue != "" && len(keys) > 0 &&
		edgeshield.VerifyClearanceCookie(in.CookieValue, keys, now.Unix(), in.Host, edgeshield.MaxCookieTTL) {
		w.Header().Set("X-WordYeah-Edge-Decision", "valid_clearance")
		w.WriteHeader(http.StatusOK)
		return
	}

	// 4. Risk assessment including verified search bots and live /24 subnet feedback.
	subnetBoost := 0
	if s.feedback != nil && in.ClientIP.IsValid() {
		subnetBoost = s.feedback.RiskBoost(in.ClientIP, now)
	}
	risk := edgeshield.AssessRisk(in, subnetBoost)

	// Verified search-engine crawlers bypass cleanly unless explicitly disabled.
	if in.AllowBots && risk.Bot.Verified {
		w.Header().Set("X-WordYeah-Edge-Decision", "verified_search_bot")
		w.Header().Set("X-WordYeah-Edge-Bot", risk.Bot.BotName)
		w.WriteHeader(http.StatusOK)
		return
	}

	w.Header().Set("X-WordYeah-Edge-Score", strconv.Itoa(risk.Score))
	if !in.UnderAttack && risk.Score < in.Threshold {
		w.Header().Set("X-WordYeah-Edge-Decision", "low_risk_pass")
		w.WriteHeader(http.StatusOK)
		return
	}

	diff := edgeshield.DynamicDifficulty(in.BaseDiff, risk.Score, in.UnderAttack)
	w.Header().Set("X-WordYeah-Edge-Decision", "challenge_required")
	w.Header().Set("X-WordYeah-Edge-Difficulty", strconv.Itoa(diff))
	w.WriteHeader(http.StatusUnauthorized)
}

func isNonHTMLAjaxOrAPIRequest(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Requested-With")), "XMLHttpRequest") {
		return true
	}
	accept := strings.ToLower(strings.TrimSpace(r.Header.Get("Accept")))
	if accept != "" && !strings.Contains(accept, "text/html") && strings.Contains(accept, "application/json") {
		return true
	}
	return false
}

// handleEdgeChallenge serves the self-contained PoW interstitial HTML page (HTTP 202)
// for GET/HEAD HTML navigations, or a structured 403 JSON challenge-required response
// for non-safe methods (POST/PUT/etc.) and AJAX/JSON API requests.
func (s *Server) handleEdgeChallenge(w http.ResponseWriter, r *http.Request) {
	if !s.isTrustedEdgePeer(r) {
		writeJSONError(w, http.StatusForbidden, "trusted_proxy_required")
		return
	}
	keys := s.challenge.EdgeKeys()
	if len(keys) == 0 {
		writeJSONError(w, http.StatusServiceUnavailable, "edge_shield_unconfigured")
		return
	}

	origMethod := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Original-Method")))
	if origMethod == "" {
		origMethod = r.Method
	}
	isSafeMethod := (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		(origMethod == http.MethodGet || origMethod == http.MethodHead)
	if !isSafeMethod || isNonHTMLAjaxOrAPIRequest(r) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("X-WordYeah-Edge-Shield", "challenge_required")
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":           "edge_challenge_required",
			"reload_required": true,
		})
		return
	}

	in := s.buildEdgeInput(r)
	now := s.nowFunc()
	subnetBoost := 0
	if s.feedback != nil && in.ClientIP.IsValid() {
		subnetBoost = s.feedback.RiskBoost(in.ClientIP, now)
	}
	risk := edgeshield.AssessRisk(in, subnetBoost)
	diff := edgeshield.DynamicDifficulty(in.BaseDiff, risk.Score, in.UnderAttack)
	// Never allow force_difficulty to downgrade below the risk-assessed difficulty.
	if explicit := edgeQueryInt(r, "force_difficulty", 0); explicit >= 1 && explicit <= 6 && explicit > diff {
		diff = explicit
	}

	nonce := edgeshield.RandomNonceHex(16)
	token := edgeshield.SignChallengeToken(keys[0], now.Unix()+edgeshield.DefaultTokenTTL, nonce, diff, in.Host)
	passEndpoint := strings.TrimSpace(r.URL.Query().Get("pass_endpoint"))
	if passEndpoint == "" || !strings.HasPrefix(passEndpoint, "/") || strings.HasPrefix(passEndpoint, "//") {
		passEndpoint = "/_wy_edge/pass"
	}

	cspNonce := strings.TrimSpace(r.Header.Get("X-CSP-Nonce"))
	html := edgeshield.RenderInterstitialHTML(token, nonce, diff, passEndpoint, r.Header.Get("Accept-Language"), cspNonce)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("X-WordYeah-Edge-Shield", "challenge")
	w.Header().Set("X-WordYeah-Edge-Difficulty", strconv.Itoa(diff))
	w.WriteHeader(http.StatusAccepted)
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, html)
	}
}

// handleEdgePass verifies the solved edge PoW token, prevents replay via s.store,
// and mints the signed HttpOnly wy_edge_clearance cookie.
func (s *Server) handleEdgePass(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if !s.isTrustedEdgePeer(r) {
		writeJSONError(w, http.StatusForbidden, "trusted_proxy_required")
		return
	}
	keys := s.challenge.EdgeKeys()
	if len(keys) == 0 {
		writeJSONError(w, http.StatusServiceUnavailable, "edge_shield_unconfigured")
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, 8192))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_body")
		return
	}
	var token, solution string
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var body struct {
			Token    string          `json:"token"`
			Solution json.RawMessage `json:"solution"`
		}
		if err := json.Unmarshal(raw, &body); err == nil {
			token = strings.TrimSpace(body.Token)
			solution = strings.Trim(strings.TrimSpace(string(body.Solution)), `"`)
		}
	} else {
		if vals, err := url.ParseQuery(string(raw)); err == nil {
			token = strings.TrimSpace(vals.Get("token"))
			solution = strings.TrimSpace(vals.Get("solution"))
		}
	}
	if token == "" || solution == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_parameters")
		return
	}

	now := s.nowFunc()
	host := edgeOriginalHost(r)
	nonce, diff, reason := edgeshield.VerifyChallengeToken(token, keys, now.Unix(), host)
	if reason != "" {
		writeJSONError(w, http.StatusForbidden, "invalid_token_"+reason)
		return
	}
	if !edgeshield.VerifyPoW(nonce, solution, diff) {
		writeJSONError(w, http.StatusForbidden, "invalid_pow")
		return
	}

	// Single-use replay check via shared ReplayStore (Redis or Group-Commit FileStore).
	consumed, err := s.store.Consume(r.Context(), "edge:used:"+nonce, time.Duration(edgeshield.DefaultTokenTTL)*time.Second)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "replay_store_error")
		return
	}
	if !consumed {
		writeJSONError(w, http.StatusForbidden, "challenge_replayed")
		return
	}

	cookieTTL := int64(edgeQueryInt(r, "ttl", edgeshield.DefaultCookieTTL))
	if cookieTTL < 60 {
		cookieTTL = 60
	}
	if cookieTTL > edgeshield.MaxCookieTTL {
		cookieTTL = edgeshield.MaxCookieTTL
	}
	cookieVal := edgeshield.SignClearanceCookie(keys[0], now.Unix()+cookieTTL, edgeshield.RandomNonceHex(12), host)
	isHTTPS := strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") || r.TLS != nil
	http.SetCookie(w, &http.Cookie{
		Name:     edgeshield.CookieName,
		Value:    cookieVal,
		Path:     "/",
		MaxAge:   int(cookieTTL),
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleEdgeHoneypot responds with clean HTTP 404 (no AI-slop pages) and records
// the caller's /24 (or /64) subnet in FeedbackStore to escalate future requests.
func (s *Server) handleEdgeHoneypot(w http.ResponseWriter, r *http.Request) {
	if !s.isTrustedEdgePeer(r) {
		writeJSONError(w, http.StatusForbidden, "trusted_proxy_required")
		return
	}
	clientIP := s.cfg.ExtractClientIP(r)
	if !isSelfCheckRequest(r, r.URL.Query().Get("action")) && s.feedback != nil && clientIP.IsValid() && !s.cfg.IsTrustedProxy(clientIP) {
		bot := edgeshield.VerifySearchBot(r.Header.Get("User-Agent"), clientIP)
		if !bot.Verified {
			s.feedback.RecordIP(clientIP, 45, 30*time.Minute, s.nowFunc())
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "Not Found\n")
	}
}
