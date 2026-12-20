package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/adaptive"
	"github.com/wordyeah/wordyeah-captcha/internal/agentpass"
	"github.com/wordyeah/wordyeah-captcha/internal/config"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
)

var (
	emptyErrorCodes         = []string{}
	errInvalidInputSecret   = []string{"invalid-input-secret"}
	errSitekeySuspended     = []string{"sitekey-suspended"}
	errMissingInputResponse = []string{"missing-input-response"}
	errInvalidInputResponse = []string{"invalid-input-response"}
	errInternalError        = []string{"internal-error"}
	errTimeoutOrDuplicate   = []string{"timeout-or-duplicate"}
	errBadRequest           = []string{"bad-request"}
	errActionMismatch       = []string{"action-mismatch"}
	errPayloadHashMismatch  = []string{"payload-hash-mismatch"}

	errAgentBlocked              = []string{"agent-blocked"}
	errAgentPowRequired          = []string{"agent-pow-required"}
	errInvalidAgentPass          = []string{"invalid-agent-passport"}
	errAgentExpired              = []string{"agent-passport-expired"}
	errAgentRevoked              = []string{"agent-passport-revoked"}
	errAgentSitekeyDenied        = []string{"agent-sitekey-not-allowed"}
	errAgentActionDenied         = []string{"agent-action-not-allowed"}
	errAgentRateLimited          = []string{"agent-rate-limited"}
	errAgentDirectoryUntrusted   = []string{"agent-directory-untrusted"}
	errAgentDirectoryUnavailable = []string{"agent-directory-unavailable"}
)

var reasonToErrorCodes = map[string][]string{
	"challenge_expired":             errTimeoutOrDuplicate,
	"challenge_replayed_or_unknown": errTimeoutOrDuplicate,
	"malformed_payload":             errInvalidInputResponse,
	"missing_fields":                errInvalidInputResponse,
	"invalid_number":                errInvalidInputResponse,
	"invalid_parameters":            errInvalidInputResponse,
	"invalid_solution":              errInvalidInputResponse,
	"invalid_pow_solution":          errInvalidInputResponse,
	"invalid_signature":             errInvalidInputResponse,
	"unsupported_provider":          errBadRequest,
	"action_mismatch":               errActionMismatch,
	"payload_hash_mismatch":         errPayloadHashMismatch,
}

var agentReasonToErrorCodes = map[string][]string{
	"invalid_format":           errInvalidAgentPass,
	"unknown_key":              errInvalidAgentPass,
	"invalid_signature":        errInvalidAgentPass,
	"expired":                  errAgentExpired,
	"revoked":                  errAgentRevoked,
	"sitekey_not_allowed":      errAgentSitekeyDenied,
	"agent_action_not_allowed": errAgentActionDenied,
	"agent_rate_limited":       errAgentRateLimited,
	"untrusted_directory":      errAgentDirectoryUntrusted,
	"directory_fetch_failed":   errAgentDirectoryUnavailable,
	"replayed":                 errTimeoutOrDuplicate,
}

type verifyTokenField struct {
	str string
	raw json.RawMessage
}

func (f *verifyTokenField) UnmarshalJSON(data []byte) error {
	b := bytes.TrimSpace(data)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		f.str = ""
		f.raw = nil
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		f.str = s
		f.raw = nil
		return nil
	}
	if b[0] == '{' {
		f.str = string(b)
		f.raw = nil
		return nil
	}
	f.str = ""
	f.raw = append([]byte(nil), b...)
	return nil
}

func (f verifyTokenField) value() any {
	if strings.TrimSpace(f.str) != "" {
		return f.str
	}
	if len(f.raw) > 0 {
		return f.raw
	}
	return nil
}

type flexInt64 struct {
	val int64
	set bool
}

func (f *flexInt64) UnmarshalJSON(data []byte) error {
	b := bytes.TrimSpace(data)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		f.val = 0
		f.set = false
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = parseFlexInt64String(s)
		return nil
	}
	if v, err := strconv.ParseInt(string(b), 10, 64); err == nil {
		f.val = v
		f.set = true
		return nil
	}
	if fv, err := strconv.ParseFloat(string(b), 64); err == nil {
		f.val = int64(fv)
		f.set = true
		return nil
	}
	f.val = 0
	f.set = false
	return nil
}

func parseFlexInt64String(s string) flexInt64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return flexInt64{}
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return flexInt64{val: v, set: true}
	}
	if fv, err := strconv.ParseFloat(s, 64); err == nil {
		return flexInt64{val: int64(fv), set: true}
	}
	return flexInt64{}
}

type verifyRequest struct {
	Secret              string                `json:"secret"`
	Response            verifyTokenField      `json:"response"`
	Token               verifyTokenField      `json:"token"`
	Payload             verifyTokenField      `json:"payload"`
	CaptchaToken        verifyTokenField      `json:"captcha_token"`
	Sitekey             string                `json:"sitekey"`
	Provider            string                `json:"provider"`
	RemoteIP            string                `json:"remoteip"`
	IdempotencyKey      string                `json:"idempotency_key"`
	ExpectedAction      string                `json:"expected_action"`
	Action              string                `json:"action"`
	ExpectedPayloadHash string                `json:"expected_payload_hash"`
	PayloadHash         string                `json:"payload_hash"`
	SolveMs             flexInt64             `json:"solve_ms"`
	ElapsedMs           flexInt64             `json:"elapsed_ms"`
	Took                flexInt64             `json:"took"`
	Signals             adaptive.MicroSignals `json:"signals"`
}

func (req *verifyRequest) extractToken() any {
	if v := req.Payload.value(); v != nil {
		return v
	}
	if v := req.Token.value(); v != nil {
		return v
	}
	if v := req.Response.value(); v != nil {
		return v
	}
	if v := req.CaptchaToken.value(); v != nil {
		return v
	}
	return nil
}

func (req *verifyRequest) effectiveExpectedAction() string {
	if v := strings.TrimSpace(req.ExpectedAction); v != "" {
		return v
	}
	return strings.TrimSpace(req.Action)
}

func (req *verifyRequest) effectiveExpectedPayloadHash() string {
	v := strings.TrimSpace(req.ExpectedPayloadHash)
	if v == "" {
		v = strings.TrimSpace(req.PayloadHash)
	}
	if v == "" {
		return ""
	}
	return strings.ToLower(v)
}

type verifyResponse struct {
	Success       bool     `json:"success"`
	OK            bool     `json:"ok"`
	Verified      bool     `json:"verified"`
	Reason        string   `json:"reason"`
	ChallengeID   string   `json:"challenge_id"`
	ChallengeTS   string   `json:"challenge_ts"`
	Hostname      string   `json:"hostname"`
	Provider      string   `json:"provider"`
	Action        string   `json:"action,omitempty"`
	ErrorCodes    []string `json:"error-codes"`
	PrincipalType string   `json:"principal_type,omitempty"`
	AgentID       string   `json:"agent_id,omitempty"`
	AuthMethod    string   `json:"auth_method,omitempty"`
	SolveAnomaly  bool     `json:"solve_anomaly,omitempty"`
	BehaviorRisk  string   `json:"behavior_risk,omitempty"`
	BehaviorFlags []string `json:"behavior_flags,omitempty"`
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeNegotiatedError(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	req, status, errMsg := readVerifyRequest(r)
	if errMsg != "" {
		writeNegotiatedError(w, r, status, errMsg)
		return
	}

	now := s.nowFunc()
	secret := strings.TrimSpace(req.Secret)
	sitekeyOpt := strings.TrimSpace(req.Sitekey)
	expectedAction := req.effectiveExpectedAction()
	selfCheck := isSelfCheckRequest(r, expectedAction)

	sk, ok := s.verifySecret(secret, sitekeyOpt, now)
	if !ok {
		s.metrics.IncRejected()
		if !selfCheck && sitekeyOpt != "" {
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sitekeyOpt, now)
			}
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "invalid_input_secret", "", "", "", now, errInvalidInputSecret))
		return
	}

	if sk.Suspended {
		s.metrics.IncRejected()
		if !selfCheck {
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sk.Sitekey, now)
			}
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "sitekey_suspended", "", sk.Provider, sk.PrimaryHostname, now, errSitekeySuspended))
		return
	}

	rawToken := req.extractToken()
	rawTokenStr, _ := rawToken.(string)

	// Agent Passport / RFC 9421 fast path.
	agentPassHeader := strings.TrimSpace(r.Header.Get(agentpass.HeaderAgentPass))
	hasRFC9421 := strings.TrimSpace(r.Header.Get("Signature-Input")) != "" && strings.TrimSpace(r.Header.Get("Signature")) != ""
	if agentPassHeader != "" || agentpass.IsPassportToken(rawTokenStr) || hasRFC9421 {
		s.handleVerifyAgent(w, r, sk, agentPassHeader, rawTokenStr, expectedAction, now)
		return
	}

	// IETF Privacy Pass (RFC 9576/9578) one-time unlinkable token fast path.
	if authHeader := strings.TrimSpace(r.Header.Get("Authorization")); hasPrivateTokenAuthHeader(authHeader) {
		s.handleVerifyPrivacyPass(w, r, sk, authHeader, expectedAction, now)
		return
	}

	if rawToken == nil {
		s.metrics.IncRejected()
		if !selfCheck {
			s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sk.Sitekey, now)
			}
		}
		if wantsProblemJSON(r) {
			writeProblemJSON(w, r, newPowRequiredProblem(r, sk.Sitekey, "missing_input_response"))
			return
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "missing_input_response", "", sk.Provider, sk.PrimaryHostname, now, errMissingInputResponse))
		return
	}

	if s.guardCrossSiteVerify(w, &req, sk, rawToken, now) {
		return
	}

	res := s.challenge.VerifyPayload(rawToken, sk.Provider, sk.Sitekey, now)
	if res.Valid && expectedAction == "" && isSelfCheckRequest(r, res.Action) {
		selfCheck = true
	}
	if !res.Valid {
		s.metrics.IncRejected()
		if !selfCheck {
			s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sk.Sitekey, now)
			}
		}
		codes := reasonToErrorCodes[res.Reason]
		if len(codes) == 0 {
			codes = errInvalidInputResponse
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, res.Reason, res.ChallengeID, res.Provider, sk.PrimaryHostname, now, codes))
		return
	}

	if expectedAction != "" && subtle.ConstantTimeCompare([]byte(res.Action), []byte(expectedAction)) != 1 {
		s.metrics.IncRejected()
		if !selfCheck {
			s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sk.Sitekey, now)
			}
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "action_mismatch", res.ChallengeID, res.Provider, sk.PrimaryHostname, now, errActionMismatch))
		return
	}

	expectedPayloadHash := req.effectiveExpectedPayloadHash()
	if expectedPayloadHash != "" && subtle.ConstantTimeCompare([]byte(res.PayloadHash), []byte(expectedPayloadHash)) != 1 {
		s.metrics.IncRejected()
		if !selfCheck {
			s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sk.Sitekey, now)
			}
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "payload_hash_mismatch", res.ChallengeID, res.Provider, sk.PrimaryHostname, now, errPayloadHashMismatch))
		return
	}

	// Atomically consume the challenge token so replays return timeout-or-duplicate.
	ttl := time.Unix(res.ExpiresAt, 0).UTC().Sub(now)
	if ttl < time.Duration(sk.TTLSeconds)*time.Second {
		ttl = time.Duration(sk.TTLSeconds) * time.Second
	}
	if ttl < 60*time.Second {
		ttl = 60 * time.Second
	}
	consumed, err := s.store.Consume(r.Context(), res.ReplayKey, ttl)
	if err != nil {
		s.metrics.IncRejected()
		if !selfCheck {
			s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sk.Sitekey, now)
			}
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "internal_store_error", res.ChallengeID, res.Provider, sk.PrimaryHostname, now, errInternalError))
		return
	}
	if !consumed {
		s.metrics.IncRejected()
		if !selfCheck {
			s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sk.Sitekey, now)
			}
		}
		writeJSON(w, http.StatusOK, buildVerifyResponse(false, "challenge_replayed_or_unknown", res.ChallengeID, res.Provider, sk.PrimaryHostname, now, errTimeoutOrDuplicate))
		return
	}

	solveMs := resolveSolveMs(res, &req, sk.TTLSeconds, now)
	s.metrics.IncVerified()
	if !selfCheck {
		s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeVerified, solveMs, now)
		if rec := s.getUsage(); rec != nil {
			rec.RecordVerifiedWithSolveMs(sk.Sitekey, now, solveMs)
		}
	}
	resp := buildVerifyResponse(true, "verified", res.ChallengeID, res.Provider, sk.PrimaryHostname, now, nil)
	resp.Action = res.Action
	resp.PrincipalType = "human"
	resp.AuthMethod = res.Provider

	solveAnomaly := false
	switch res.Provider {
	case wycrypto.ProviderAltcha:
		// Lucky low ALTCHA numbers (< 500) can legitimately be solved in <8ms by real browsers.
		if res.SolvedNumber >= 500 {
			solveAnomaly = adaptive.IsSolveSpeedAnomalous(sk.Difficulty, solveMs)
		}
	default:
		effDiff := sk.Difficulty
		if res.SolvedDifficulty > 0 {
			effDiff = res.SolvedDifficulty
		}
		solveAnomaly = adaptive.IsSolveSpeedAnomalous(effDiff, solveMs)
	}
	if solveAnomaly {
		resp.SolveAnomaly = true
		if !selfCheck {
			if rec := s.getUsage(); rec != nil {
				if sr, ok := rec.(solveAnomalyRecorder); ok {
					sr.RecordSolveAnomalyAt(sk.Sitekey, now)
				}
			}
		}
	}

	sig := req.Signals
	if !sig.Present {
		sig = extractTokenMicroSignals(rawToken)
	}
	assessment := adaptive.EvaluateMicroSignals(sig, solveAnomaly)
	if assessment.Level != "" && assessment.Level != adaptive.SignalLevelLow {
		resp.BehaviorRisk = assessment.Level
		resp.BehaviorFlags = assessment.Flags
	}

	subnetBoost := assessment.SubnetBoost
	if solveAnomaly && subnetBoost < 15 {
		subnetBoost = 15
	}
	if !selfCheck && subnetBoost > 0 && s.feedback != nil {
		if clientIP := resolveVerifyClientIP(s.cfg, r, req.RemoteIP); clientIP.IsValid() {
			if prefix, err := adaptive.NormalizeFeedbackPrefix(netip.PrefixFrom(clientIP, clientIP.BitLen())); err == nil {
				_ = s.feedback.RecordPrefix(prefix, subnetBoost, 10*time.Minute, now)
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func extractTokenMicroSignals(rawToken any) adaptive.MicroSignals {
	switch v := rawToken.(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return adaptive.MicroSignals{}
		}
		if s[0] == '{' {
			if !strings.Contains(s, `"signals"`) {
				return adaptive.MicroSignals{}
			}
			buf := getJSONBuf()
			defer putJSONBuf(buf)
			buf.WriteString(s)
			sig, _ := adaptive.ExtractSignalsFieldFromObjectJSON(buf.Bytes())
			return sig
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
			srcLen := len(s)
			maxLen := enc.DecodedLen(srcLen)
			var avail []byte
			var stackBuf [2048]byte
			if srcLen+maxLen <= len(stackBuf) {
				avail = stackBuf[:]
			} else {
				buf.Reset()
				buf.Grow(srcLen + maxLen)
				avail = buf.AvailableBuffer()
			}
			src := append(avail[:0], s...)
			dst := avail[srcLen : srcLen+maxLen]
			n, err := enc.Decode(dst, src)
			if err != nil || n == 0 {
				continue
			}
			trimmed := bytes.TrimSpace(dst[:n])
			if len(trimmed) == 0 || trimmed[0] != '{' {
				continue
			}
			sig, _ := adaptive.ExtractSignalsFieldFromObjectJSON(trimmed)
			return sig
		}
		return adaptive.MicroSignals{}
	case json.RawMessage:
		sig, _ := adaptive.ExtractSignalsFieldFromObjectJSON(v)
		return sig
	case []byte:
		sig, _ := adaptive.ExtractSignalsFieldFromObjectJSON(v)
		return sig
	default:
		return adaptive.MicroSignals{}
	}
}

func resolveVerifyClientIP(cfg *config.Config, r *http.Request, remoteIP string) netip.Addr {
	if trimmed := strings.TrimSpace(remoteIP); trimmed != "" {
		if parsed, err := netip.ParseAddr(trimmed); err == nil {
			return parsed.Unmap()
		}
	}
	if cfg != nil && r != nil {
		return cfg.ExtractClientIP(r)
	}
	return netip.Addr{}
}

func (s *Server) handleVerifyAgent(w http.ResponseWriter, r *http.Request, sk config.SitekeyConfig, agentPassHeader, rawTokenStr, expectedAction string, now time.Time) {
	selfCheck := isSelfCheckRequest(r, expectedAction)
	switch sk.EffectiveAgentPolicy() {
	case config.AgentPolicyBlockAgents:
		s.metrics.IncRejected()
		if !selfCheck {
			s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sk.Sitekey, now)
			}
		}
		resp := buildVerifyResponse(false, "agent_blocked_by_policy", "", sk.Provider, sk.PrimaryHostname, now, errAgentBlocked)
		resp.PrincipalType = "unknown_bot"
		writeJSON(w, http.StatusOK, resp)
		return
	case config.AgentPolicyPowOnly:
		s.metrics.IncRejected()
		if !selfCheck {
			s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
			if rec := s.getUsage(); rec != nil {
				rec.RecordRejected(sk.Sitekey, now)
			}
		}
		if wantsProblemJSON(r) {
			writeProblemJSON(w, r, newPowRequiredProblem(r, sk.Sitekey, "agent_pow_required"))
			return
		}
		resp := buildVerifyResponse(false, "agent_pow_required", "", sk.Provider, sk.PrimaryHostname, now, errAgentPowRequired)
		resp.PrincipalType = "unknown_bot"
		writeJSON(w, http.StatusOK, resp)
		return
	}

	rt := s.loadRuntime()
	var ares agentpass.VerifyResult
	if agentPassHeader != "" || agentpass.IsPassportToken(rawTokenStr) {
		if rt.AgentVerifier == nil {
			s.metrics.IncRejected()
			if !selfCheck {
				s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
				if rec := s.getUsage(); rec != nil {
					rec.RecordRejected(sk.Sitekey, now)
				}
			}
			resp := buildVerifyResponse(false, "agent_verifier_unconfigured", "", sk.Provider, sk.PrimaryHostname, now, errInvalidAgentPass)
			resp.PrincipalType = "unknown_bot"
			writeJSON(w, http.StatusOK, resp)
			return
		}
		tok := agentPassHeader
		if tok == "" {
			tok = rawTokenStr
		}
		ares = rt.AgentVerifier.VerifyPassportWithAction(tok, sk.Sitekey, expectedAction, now)
	} else {
		attempted := false
		if rt.AgentVerifier != nil {
			ares = rt.AgentVerifier.VerifyRFC9421Request(r, sk.Sitekey, now)
			attempted = true
		}
		if !ares.Valid && strings.TrimSpace(r.Header.Get(agentpass.HeaderSignatureAgent)) != "" && len(sk.TrustedAgentDirectories) > 0 {
			if dc := s.getDirectoryClient(); dc != nil {
				ares = dc.VerifyFederatedRFC9421(r.Context(), r, sk.Sitekey, sk.TrustedAgentDirectories, now)
				attempted = true
			}
		}
		if !attempted {
			s.metrics.IncRejected()
			if !selfCheck {
				s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
				if rec := s.getUsage(); rec != nil {
					rec.RecordRejected(sk.Sitekey, now)
				}
			}
			resp := buildVerifyResponse(false, "agent_verifier_unconfigured", "", sk.Provider, sk.PrimaryHostname, now, errInvalidAgentPass)
			resp.PrincipalType = "unknown_bot"
			writeJSON(w, http.StatusOK, resp)
			return
		}
	}

	if ares.Valid && expectedAction == "" && isSelfCheckRequest(r, ares.Action) {
		selfCheck = true
	}

	if ares.Valid {
		if ares.ReplayKey != "" && s.store != nil {
			ttl := time.Duration(300) * time.Second
			if ares.ExpiresAt > 0 {
				if rem := time.Unix(ares.ExpiresAt, 0).UTC().Sub(now); rem > 0 {
					ttl = rem
				}
			}
			if ttl < 60*time.Second {
				ttl = 60 * time.Second
			}
			if ttl > 600*time.Second {
				ttl = 600 * time.Second
			}
			consumed, err := s.store.Consume(r.Context(), ares.ReplayKey, ttl)
			if err != nil {
				s.metrics.IncRejected()
				if !selfCheck {
					s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
					if rec := s.getUsage(); rec != nil {
						rec.RecordRejected(sk.Sitekey, now)
					}
				}
				resp := buildVerifyResponse(false, "internal_store_error", ares.JTI, ares.AuthMethod, sk.PrimaryHostname, now, errInternalError)
				resp.PrincipalType = "unknown_bot"
				resp.AgentID = ares.AgentID
				resp.AuthMethod = ares.AuthMethod
				writeJSON(w, http.StatusOK, resp)
				return
			}
			if !consumed {
				s.metrics.IncRejected()
				if !selfCheck {
					s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
					if rec := s.getUsage(); rec != nil {
						rec.RecordRejected(sk.Sitekey, now)
					}
				}
				resp := buildVerifyResponse(false, "replayed", ares.JTI, ares.AuthMethod, sk.PrimaryHostname, now, errTimeoutOrDuplicate)
				resp.PrincipalType = "unknown_bot"
				resp.AgentID = ares.AgentID
				resp.AuthMethod = ares.AuthMethod
				writeJSON(w, http.StatusOK, resp)
				return
			}
		}
		s.metrics.IncAgentVerified()
		if !selfCheck {
			s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeAgentVerified, 0, now)
			if rec := s.getUsage(); rec != nil {
				rec.RecordVerified(sk.Sitekey, now)
				if ar, ok := rec.(agentVerifiedRecorder); ok {
					ar.RecordAgentVerifiedAt(sk.Sitekey, now)
				}
			}
		}
		resp := buildVerifyResponse(true, "verified", ares.JTI, ares.AuthMethod, sk.PrimaryHostname, now, nil)
		resp.Action = ares.Action
		resp.PrincipalType = agentpass.PrincipalVerifiedAgent
		resp.AgentID = ares.AgentID
		resp.AuthMethod = ares.AuthMethod
		writeJSON(w, http.StatusOK, resp)
		return
	}

	s.metrics.IncRejected()
	if !selfCheck {
		s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
		if rec := s.getUsage(); rec != nil {
			rec.RecordRejected(sk.Sitekey, now)
		}
	}
	codes := agentReasonToErrorCodes[ares.Reason]
	if len(codes) == 0 {
		codes = errInvalidAgentPass
	}
	resp := buildVerifyResponse(false, ares.Reason, ares.JTI, ares.AuthMethod, sk.PrimaryHostname, now, codes)
	resp.PrincipalType = "unknown_bot"
	resp.AgentID = ares.AgentID
	resp.AuthMethod = ares.AuthMethod
	writeJSON(w, http.StatusOK, resp)
}

func resolveSolveMs(res wycrypto.VerifyResult, req *verifyRequest, ttlSeconds int, now time.Time) int64 {
	if res.SolveMs > 0 {
		return clampSolveMs(res.SolveMs)
	}
	if req != nil {
		if req.SolveMs.set && req.SolveMs.val > 0 {
			return clampSolveMs(req.SolveMs.val)
		}
		if req.ElapsedMs.set && req.ElapsedMs.val > 0 {
			return clampSolveMs(req.ElapsedMs.val)
		}
		if req.Took.set && req.Took.val > 0 {
			return clampSolveMs(req.Took.val)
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

func readVerifyRequest(r *http.Request) (verifyRequest, int, string) {
	buf := getJSONBuf()
	defer putJSONBuf(buf)

	raw, status, errMsg := readLimitedBodyInto(r, buf)
	if errMsg != "" {
		return verifyRequest{}, status, errMsg
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return verifyRequest{}, http.StatusOK, ""
	}

	ct := r.Header.Get("Content-Type")
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = ct[:semi]
	}
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "application/x-www-form-urlencoded" {
		req, err := parseVerifyForm(string(trimmed))
		if err != nil {
			return verifyRequest{}, http.StatusBadRequest, "invalid_form_body"
		}
		return req, http.StatusOK, ""
	}

	if bytes.Equal(trimmed, []byte("null")) {
		return verifyRequest{}, http.StatusBadRequest, "request_body_must_be_object"
	}
	if trimmed[0] != '{' {
		return verifyRequest{}, http.StatusBadRequest, "invalid_json"
	}
	var req verifyRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return verifyRequest{}, http.StatusBadRequest, "invalid_json"
	}
	return req, http.StatusOK, ""
}

func parseVerifyForm(trimmed string) (verifyRequest, error) {
	vals, err := url.ParseQuery(trimmed)
	if err != nil {
		return verifyRequest{}, err
	}
	var req verifyRequest
	req.Secret = vals.Get("secret")
	req.Response.str = vals.Get("response")
	req.Token.str = vals.Get("token")
	req.Payload.str = vals.Get("payload")
	req.CaptchaToken.str = vals.Get("captcha_token")
	req.Sitekey = vals.Get("sitekey")
	req.Provider = vals.Get("provider")
	req.RemoteIP = vals.Get("remoteip")
	req.IdempotencyKey = vals.Get("idempotency_key")
	req.ExpectedAction = vals.Get("expected_action")
	req.Action = vals.Get("action")
	req.ExpectedPayloadHash = vals.Get("expected_payload_hash")
	req.PayloadHash = vals.Get("payload_hash")
	req.SolveMs = parseFlexInt64String(vals.Get("solve_ms"))
	req.ElapsedMs = parseFlexInt64String(vals.Get("elapsed_ms"))
	req.Took = parseFlexInt64String(vals.Get("took"))
	if rawSig := strings.TrimSpace(vals.Get("signals")); rawSig != "" {
		if parsedSig, err := adaptive.ParseMicroSignalsJSON([]byte(rawSig)); err == nil {
			req.Signals = parsedSig
		}
	}
	return req, nil
}

func buildVerifyResponse(valid bool, reason, challengeID, provider, hostname string, ts time.Time, errCodes []string) verifyResponse {
	codes := emptyErrorCodes
	if !valid {
		if len(errCodes) > 0 {
			codes = errCodes
		} else {
			codes = errInvalidInputResponse
		}
	}
	return verifyResponse{
		Success:     valid,
		OK:          valid,
		Verified:    valid,
		Reason:      reason,
		ChallengeID: challengeID,
		ChallengeTS: ts.UTC().Format(time.RFC3339),
		Hostname:    hostname,
		Provider:    provider,
		ErrorCodes:  codes,
	}
}
