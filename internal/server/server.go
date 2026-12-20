package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/adaptive"
	"github.com/wordyeah/wordyeah-captcha/internal/agentpass"
	"github.com/wordyeah/wordyeah-captcha/internal/config"
	"github.com/wordyeah/wordyeah-captcha/internal/controlplane"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
	"github.com/wordyeah/wordyeah-captcha/internal/metrics"
	"github.com/wordyeah/wordyeah-captcha/internal/privacypass"
	"github.com/wordyeah/wordyeah-captcha/internal/store"
	"github.com/wordyeah/wordyeah-captcha/web"
)

const (
	maxBodyBytes         = 32 * 1024
	HeaderAutoPilotState = "X-WordYeah-AutoPilot-State"
	HeaderSelfCheck      = "X-WordYeah-Self-Check"
	SelfCheckAction      = "wy_self_check"
)

func isSelfCheckRequest(r *http.Request, action string) bool {
	if r != nil {
		for _, v := range r.Header.Values(HeaderSelfCheck) {
			if strings.TrimSpace(v) == "1" {
				return true
			}
		}
	}
	return strings.TrimSpace(action) == SelfCheckAction
}

type widgetAsset struct {
	raw  []byte
	gz   []byte
	etag string
}

type issuedSitekeyEntry struct {
	sitekey   string
	expiresAt int64
}

// UsageRecorder captures privacy-preserving per-sitekey minute integer counters.
type UsageRecorder interface {
	RecordIssued(sitekey string, now time.Time)
	RecordVerified(sitekey string, now time.Time)
	RecordVerifiedWithSolveMs(sitekey string, now time.Time, solveMs int64)
	RecordRejected(sitekey string, now time.Time)
	RecordDegraded(sitekey string, now time.Time)
	RecordRateLimited(sitekey string, now time.Time)
	RecordEscalated(sitekey string, now time.Time)
}

type agentVerifiedRecorder interface {
	RecordAgentVerifiedAt(sitekey string, now time.Time)
}

type solveAnomalyRecorder interface {
	RecordSolveAnomalyAt(sitekey string, now time.Time)
}

type usageHolder struct {
	rec UsageRecorder
}

// Server handles all WordYeah Captcha HTTP API routes.
type Server struct {
	cfg            *config.Config
	runtime        atomic.Pointer[controlplane.RuntimeState]
	ppVerifier     atomic.Pointer[privacypass.Verifier]
	usage          atomic.Pointer[usageHolder]
	dirMu          sync.RWMutex
	dirClient      *agentpass.DirectoryClient
	challenge      *wycrypto.Service
	store          store.ReplayStore
	limiter        *adaptive.Limiter
	autoPilot      *adaptive.AutoPilot
	feedback       *adaptive.FeedbackStore
	metrics        *metrics.Registry
	nowFunc        func() time.Time
	mux            *http.ServeMux
	handler        http.Handler
	widget         widgetAsset
	issuedMu       sync.Mutex
	issuedSitekeys map[string]issuedSitekeyEntry
}

// New constructs a configured HTTP Server.
func New(cfg *config.Config, challengeSvc *wycrypto.Service, replayStore store.ReplayStore, limiter *adaptive.Limiter, reg *metrics.Registry) *Server {
	if limiter == nil {
		limiter = adaptive.NewLimiter()
	}
	if reg == nil {
		reg = metrics.NewRegistry()
	}

	s := &Server{
		cfg:            cfg,
		dirClient:      agentpass.NewDirectoryClient(),
		challenge:      challengeSvc,
		store:          replayStore,
		limiter:        limiter,
		autoPilot:      adaptive.NewAutoPilot(adaptive.AutoPilotConfig{}),
		feedback:       adaptive.NewFeedbackStore(),
		metrics:        reg,
		nowFunc:        func() time.Time { return time.Now().UTC() },
		mux:            http.NewServeMux(),
		issuedSitekeys: make(map[string]issuedSitekeyEntry),
	}
	s.runtime.Store(controlplane.NewStaticState(cfg.Sitekeys))
	s.widget = s.buildWidgetAsset()
	s.registerRoutes()
	s.handler = s.wrapTraceparent(s.mux)
	return s
}

// SetDirectoryClient overrides the federated RFC 9421 directory client (used for testing).
func (s *Server) SetDirectoryClient(dc *agentpass.DirectoryClient) {
	s.dirMu.Lock()
	s.dirClient = dc
	s.dirMu.Unlock()
}

func (s *Server) getDirectoryClient() *agentpass.DirectoryClient {
	s.dirMu.RLock()
	dc := s.dirClient
	s.dirMu.RUnlock()
	return dc
}

// AutoPilot returns the server's EWMA Auto-Pilot adaptive defense engine.
func (s *Server) AutoPilot() *adaptive.AutoPilot {
	return s.autoPilot
}

// FeedbackStore returns the server's zero-PII subnet feedback store.
func (s *Server) FeedbackStore() *adaptive.FeedbackStore {
	return s.feedback
}

// SetRuntimeState atomically replaces the active sitekey and blocklist snapshot.
func (s *Server) SetRuntimeState(st *controlplane.RuntimeState) {
	if st == nil {
		return
	}
	s.runtime.Store(st)
	s.ppVerifier.Store(buildPrivacyPassVerifier(st.AgentPublicKeys))
}

// RuntimeState returns the currently active immutable RuntimeState.
func (s *Server) RuntimeState() *controlplane.RuntimeState {
	return s.loadRuntime()
}

// SetUsageRecorder attaches an optional minute-level usage aggregator.
func (s *Server) SetUsageRecorder(rec UsageRecorder) {
	if rec == nil {
		s.usage.Store(nil)
		return
	}
	s.usage.Store(&usageHolder{rec: rec})
}

func (s *Server) loadRuntime() *controlplane.RuntimeState {
	st := s.runtime.Load()
	if st == nil {
		return &controlplane.RuntimeState{Sitekeys: map[string]config.SitekeyConfig{}}
	}
	return st
}

func (s *Server) getUsage() UsageRecorder {
	h := s.usage.Load()
	if h == nil {
		return nil
	}
	return h.rec
}

// Handler returns the root http.Handler wrapped with lightweight W3C traceparent validation.
func (s *Server) Handler() http.Handler {
	if s.handler != nil {
		return s.handler
	}
	return s.wrapTraceparent(s.mux)
}

func (s *Server) wrapTraceparent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tp, _, ok := extractValidTraceparent(r); ok {
			w.Header().Set(HeaderTraceparent, tp)
		}
		next.ServeHTTP(w, r)
	})
}

type healthResponse struct {
	Status   string `json:"status"`
	Store    string `json:"store"`
	Sitekeys int    `json:"sitekeys"`
	Error    string `json:"error,omitempty"`
}

type issueRequest struct {
	Sitekey     string `json:"sitekey"`
	Provider    string `json:"provider"`
	Action      string `json:"action"`
	PayloadHash string `json:"payload_hash"`
}

type degradePolicyResponse struct {
	Status           string `json:"status"`
	TimeoutMs        int    `json:"timeout_ms"`
	FallbackEndpoint string `json:"fallback_endpoint"`
	FallbackStatus   int    `json:"fallback_status"`
	FallbackAction   string `json:"fallback_action"`
	PreserveContent  bool   `json:"preserve_content"`
}

var defaultDegradePolicy = degradePolicyResponse{
	Status:           "pending_moderation",
	TimeoutMs:        5000,
	FallbackEndpoint: "/v1/public/challenge/degrade",
	FallbackStatus:   http.StatusAccepted,
	FallbackAction:   "pending_moderation",
	PreserveContent:  true,
}

type issueResponse struct {
	ChallengeID    string                `json:"challenge_id"`
	Provider       string                `json:"provider"`
	Action         string                `json:"action,omitempty"`
	EscalationTier int                   `json:"escalation_tier"`
	Challenge      map[string]any        `json:"challenge"`
	ExpiresAt      int64                 `json:"expires_at"`
	DegradePolicy  degradePolicyResponse `json:"degrade_policy"`
}

type degradeRequest struct {
	Sitekey  string `json:"sitekey"`
	Provider string `json:"provider"`
	Scene    string `json:"scene"`
	Reason   string `json:"reason"`
	Action   string `json:"action,omitempty"`
}

type degradeResponse struct {
	Status          string `json:"status"`
	PreserveContent bool   `json:"preserve_content"`
	Provider        string `json:"provider"`
	Scene           string `json:"scene"`
	Reason          string `json:"reason"`
	Sitekey         string `json:"sitekey"`
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/healthz", s.handleHealth)
	s.mux.HandleFunc("/readyz", s.handleReady)
	s.mux.HandleFunc("/metrics", s.handleMetrics)
	s.mux.HandleFunc("/.well-known/wordyeah-agent.json", s.handleWellKnownAgent)
	s.mux.HandleFunc("/.well-known/http-message-signatures-directory", s.handleSignatureDirectory)

	// Canonical public routes + short v1 aliases
	s.mux.HandleFunc("/v1/public/widget.js", s.handleWidgetJS)
	s.mux.HandleFunc("/v1/widget.js", s.handleWidgetJS)

	s.mux.HandleFunc("/v1/public/challenge/issue", s.handleIssue)
	s.mux.HandleFunc("/v1/challenge", s.handleIssue)

	s.mux.HandleFunc("/v1/public/challenge/verify", s.instrumentVerify(s.handleVerify))
	s.mux.HandleFunc("/v1/verify", s.instrumentVerify(s.handleVerify))
	s.mux.HandleFunc("/v1/siteverify", s.instrumentVerify(s.handleVerify))

	s.mux.HandleFunc("/v1/public/challenge/degrade", s.handleDegrade)
	s.mux.HandleFunc("/v1/degrade", s.handleDegrade)

	// Authenticated internal content-safety subnet feedback loop
	s.mux.HandleFunc("/internal/v1/risk/feedback", s.handleRiskFeedback)

	// Go-native risk-driven Edge Shield (standard Nginx auth_request / Caddy forward_auth)
	s.mux.HandleFunc("/v1/edge/check", s.handleEdgeCheck)
	s.mux.HandleFunc("/v1/edge/challenge", s.handleEdgeChallenge)
	s.mux.HandleFunc("/v1/edge/pass", s.handleEdgePass)
	s.mux.HandleFunc("/v1/edge/honeypot", s.handleEdgeHoneypot)
}

type riskFeedbackRequest struct {
	Prefix     string `json:"prefix"`
	Reason     string `json:"reason"`
	Severity   string `json:"severity"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

type riskFeedbackResponse struct {
	Accepted         bool   `json:"accepted"`
	NormalizedPrefix string `json:"normalized_prefix"`
	RiskBoost        int    `json:"risk_boost"`
	ActivePrefixes   int    `json:"active_prefixes"`
}

func (s *Server) handleRiskFeedback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	buf := getJSONBuf()
	defer putJSONBuf(buf)

	raw, status, errMsg := readLimitedBodyInto(r, buf)
	if errMsg != "" {
		writeJSONError(w, status, errMsg)
		return
	}

	hmacSecret := strings.TrimSpace(s.cfg.ControlPlane.HMACSecret)
	if hmacSecret == "" {
		hmacSecret = strings.TrimSpace(s.cfg.HMACSecret)
	}
	sigHeader := r.Header.Get(controlplane.SignatureHeader)
	if strings.TrimSpace(sigHeader) == "" {
		writeJSONError(w, http.StatusUnauthorized, "missing_signature")
		return
	}
	if hmacSecret == "" || !controlplane.VerifySignature(hmacSecret, raw, sigHeader) {
		writeJSONError(w, http.StatusUnauthorized, "invalid_signature")
		return
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeJSONError(w, http.StatusBadRequest, "empty_request_body")
		return
	}
	if bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}

	var req riskFeedbackRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}

	rawPrefix := strings.TrimSpace(req.Prefix)
	if rawPrefix == "" || !strings.Contains(rawPrefix, "/") {
		writeJSONError(w, http.StatusBadRequest, "invalid_prefix")
		return
	}
	parsedPrefix, err := netip.ParsePrefix(rawPrefix)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_prefix")
		return
	}
	normPrefix, err := adaptive.NormalizeFeedbackPrefix(parsedPrefix)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_prefix")
		return
	}

	var weight int
	switch strings.ToLower(strings.TrimSpace(req.Severity)) {
	case "low":
		weight = 15
	case "medium":
		weight = 30
	case "high":
		weight = 45
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid_severity")
		return
	}

	if req.TTLSeconds < 0 {
		writeJSONError(w, http.StatusBadRequest, "invalid_ttl")
		return
	}
	ttl := 30 * time.Minute
	if req.TTLSeconds > 0 {
		if req.TTLSeconds > 86400 {
			ttl = 24 * time.Hour
		} else {
			ttl = time.Duration(req.TTLSeconds) * time.Second
		}
	}

	now := s.nowFunc()
	if err := s.feedback.RecordPrefix(normPrefix, weight, ttl, now); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_prefix")
		return
	}

	writeJSON(w, http.StatusAccepted, riskFeedbackResponse{
		Accepted:         true,
		NormalizedPrefix: normPrefix.String(),
		RiskBoost:        s.feedback.RiskBoost(normPrefix.Addr(), now),
		ActivePrefixes:   s.feedback.ActiveCount(now),
	})
}

func (s *Server) handleWellKnownAgent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	rt := s.loadRuntime()
	baseURL := derivePublicBaseURL(r)
	body := agentpass.BuildWellKnownAgentDoc(baseURL, rt.AgentPublicKeys)

	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "public, max-age=300")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

func (s *Server) handleSignatureDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	rt := s.loadRuntime()
	body := agentpass.BuildSignatureDirectoryDoc(rt.AgentPublicKeys)

	h := w.Header()
	h.Set("Content-Type", "application/http-message-signatures-directory+json")
	h.Set("Cache-Control", "public, max-age=300")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	writeJSON(w, http.StatusOK, healthResponse{
		Status:   "ok",
		Store:    s.store.Name(),
		Sitekeys: len(s.loadRuntime().Sitekeys),
	})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if err := s.store.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, healthResponse{
			Status:   "unready",
			Store:    s.store.Name(),
			Sitekeys: len(s.loadRuntime().Sitekeys),
			Error:    "store_unavailable",
		})
		return
	}
	writeJSON(w, http.StatusOK, healthResponse{
		Status:   "ok",
		Store:    s.store.Name(),
		Sitekeys: len(s.loadRuntime().Sitekeys),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	s.metrics.SetStoreDegraded(s.store != nil && strings.Contains(s.store.Name(), "+fallback"))
	if s.autoPilot != nil {
		st := s.autoPilot.StatsAt(s.nowFunc())
		s.metrics.SetAutoPilotCounts(st.ElevatedCount, st.UnderAttackCount)
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, s.metrics.RenderPrometheus())
	}
}

func (s *Server) handleWidgetJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	asset := s.widget
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("ETag", asset.etag)
	w.Header().Set("Vary", "Accept-Encoding")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if etagMatches(r.Header.Get("If-None-Match"), asset.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if acceptsGzip(r.Header.Get("Accept-Encoding")) && len(asset.gz) > 0 {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(len(asset.gz)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(asset.gz)
		}
		return
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(asset.raw)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(asset.raw)
	}
}

func (s *Server) buildWidgetAsset() widgetAsset {
	raw := s.loadWidgetAsset()
	sum := sha256.Sum256(raw)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`

	var gzBuf bytes.Buffer
	if zw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression); err == nil {
		if _, err := zw.Write(raw); err == nil && zw.Close() == nil {
			return widgetAsset{
				raw:  raw,
				gz:   gzBuf.Bytes(),
				etag: etag,
			}
		}
	}
	return widgetAsset{raw: raw, etag: etag}
}

func (s *Server) loadWidgetAsset() []byte {
	if p := strings.TrimSpace(s.cfg.WidgetPath); p != "" {
		if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
			return data
		}
	}
	if data, err := os.ReadFile("web/wordyeah-challenge.min.js"); err == nil && len(data) > 0 {
		return data
	}
	if data, err := os.ReadFile("web/wordyeah-challenge.js"); err == nil && len(data) > 0 {
		return data
	}
	return web.DefaultWidgetJS
}

func (s *Server) handleIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		s.handlePreflight(w, r)
		return
	}
	if r.Method != http.MethodPost {
		writeNegotiatedError(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	start := time.Now()
	defer func() { s.metrics.ObserveRequestDuration("issue", time.Since(start)) }()

	var req issueRequest
	if status, errMsg := readLimitedJSONStruct(r, &req); errMsg != "" {
		writeNegotiatedError(w, r, status, errMsg)
		return
	}
	sitekey := strings.TrimSpace(req.Sitekey)
	if sitekey == "" {
		writeNegotiatedError(w, r, http.StatusBadRequest, "missing_sitekey")
		return
	}

	sk, _, errCode, isPolicyErr := s.requireSitekeyAndOrigin(r, sitekey)
	if errCode != "" {
		writeNegotiatedSitekeyError(w, r, http.StatusForbidden, errCode, sitekey, isPolicyErr)
		return
	}
	applyCORSHeaders(w, r, sk)

	now := s.nowFunc()
	selfCheck := isSelfCheckRequest(r, req.Action)
	clientIP := s.cfg.ExtractClientIP(r)
	whitelisted := s.cfg.IsWhitelistedIP(clientIP)
	decision := s.limiter.Evaluate(
		sk.Sitekey,
		clientIP,
		whitelisted,
		sk.RateLimitPerMinute,
		sk.MaxNumber,
		sk.Difficulty,
	)
	if !decision.Allowed {
		s.metrics.IncRateLimited()
		if !selfCheck {
			s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRateLimited, 0, now)
			if rec := s.getUsage(); rec != nil {
				rec.RecordRateLimited(sk.Sitekey, now)
			}
		}
		w.Header().Set("Retry-After", strconv.Itoa(decision.RetryAfterSec))
		if wantsProblemJSON(r) {
			writeProblemJSON(w, r, ProblemDetail{
				Type:       problemTypeURI("rate_limited"),
				Title:      problemTitle("rate_limited", http.StatusTooManyRequests),
				Status:     http.StatusTooManyRequests,
				Detail:     "rate_limit_exceeded",
				Error:      "rate_limited",
				Sitekey:    sk.Sitekey,
				RetryAfter: decision.RetryAfterSec,
			})
			return
		}
		writeJSONError(w, http.StatusTooManyRequests, "rate_limit_exceeded")
		return
	}

	trustedProxy := s.cfg.IsTrustedProxy(parseRemotePeerAddr(r.RemoteAddr))
	feedbackBoost := 0
	if s.feedback != nil {
		feedbackBoost = s.feedback.RiskBoost(clientIP, now)
	}
	assessment := adaptive.AssessRiskWithFeedback(r, decision.Tier, trustedProxy, feedbackBoost)
	decision, riskTier := adaptive.ApplyRiskEscalation(
		decision,
		sk.MaxNumber,
		sk.Difficulty,
		sk.GraceEscalated,
		assessment,
	)

	provider := sk.Provider
	if reqProv := strings.TrimSpace(req.Provider); reqProv != "" {
		if wycrypto.NormalizeProvider(reqProv) != wycrypto.NormalizeProvider(sk.Provider) {
			if wantsProblemJSON(r) {
				writeRequestProblemError(w, r, http.StatusBadRequest, "provider_not_allowed", sk.Sitekey)
				return
			}
			writeJSONError(w, http.StatusBadRequest, "provider_not_allowed")
			return
		}
	}

	var apDec adaptive.AutoPilotDecision
	if !decision.Whitelisted {
		apDec = s.autoPilot.Evaluate(sk.Sitekey, decision.Difficulty, decision.MaxNumber, provider, sk.AutoPilotEnabled, now)
		if apDec.Tier > 0 {
			decision.Difficulty = apDec.Difficulty
			decision.MaxNumber = apDec.MaxNumber
			if apDec.Provider != "" {
				provider = apDec.Provider
			}
			if apDec.Tier > decision.Tier {
				decision.Tier = apDec.Tier
			}
		}
	}

	issued, err := s.challenge.Issue(wycrypto.IssueOptions{
		Provider:    provider,
		Sitekey:     sk.Sitekey,
		MaxNumber:   decision.MaxNumber,
		Difficulty:  decision.Difficulty,
		TTLSeconds:  sk.TTLSeconds,
		Now:         now,
		Action:      req.Action,
		PayloadHash: req.PayloadHash,
	})
	if err != nil {
		if wantsProblemJSON(r) {
			writeRequestProblemError(w, r, http.StatusBadRequest, "unsupported_provider", sk.Sitekey)
			return
		}
		writeJSONError(w, http.StatusBadRequest, "unsupported_provider")
		return
	}
	if issued.Provider == wycrypto.ProviderCap {
		s.recordIssuedSitekey(issued.ChallengeID, sk.Sitekey, issued.ExpiresAt, now)
	}

	s.metrics.IncIssued()
	s.metrics.IncIssueRiskTier(string(riskTier))
	if !selfCheck {
		if !decision.Whitelisted {
			s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeIssued, 0, now)
		}
		if rec := s.getUsage(); rec != nil {
			rec.RecordIssued(sk.Sitekey, now)
		}
	}
	if decision.Tier > 0 {
		s.metrics.IncEscalations()
		if !selfCheck {
			if rec := s.getUsage(); rec != nil {
				rec.RecordEscalated(sk.Sitekey, now)
			}
		}
	}

	apState := apDec.State
	if apState == "" {
		apState = adaptive.StateNormal
	}
	w.Header().Set(adaptive.HeaderRiskTier, string(riskTier))
	w.Header().Set(HeaderAutoPilotState, apState)
	writeJSON(w, http.StatusOK, issueResponse{
		ChallengeID:    issued.ChallengeID,
		Provider:       issued.Provider,
		Action:         issued.Action,
		EscalationTier: decision.Tier,
		Challenge:      issued.Challenge,
		ExpiresAt:      issued.ExpiresAt,
		DegradePolicy:  defaultDegradePolicy,
	})
}

func (s *Server) handleDegrade(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		s.handlePreflight(w, r)
		return
	}
	if r.Method != http.MethodPost {
		writeNegotiatedError(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	var req degradeRequest
	if status, errMsg := readLimitedJSONStruct(r, &req); errMsg != "" {
		writeNegotiatedError(w, r, status, errMsg)
		return
	}
	sitekey := strings.TrimSpace(req.Sitekey)
	if sitekey == "" {
		writeNegotiatedError(w, r, http.StatusBadRequest, "missing_sitekey")
		return
	}

	sk, _, errCode, isPolicyErr := s.requireSitekeyAndOrigin(r, sitekey)
	if errCode != "" {
		writeNegotiatedSitekeyError(w, r, http.StatusForbidden, errCode, sitekey, isPolicyErr)
		return
	}
	applyCORSHeaders(w, r, sk)

	provider := sk.Provider
	scene := strings.TrimSpace(req.Scene)
	if scene == "" {
		scene = "public_challenge"
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "challenge_client_degraded"
	}

	now := s.nowFunc()
	s.metrics.IncDegraded()
	if !isSelfCheckRequest(r, req.Action) {
		s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeDegraded, 0, now)
		if rec := s.getUsage(); rec != nil {
			rec.RecordDegraded(sk.Sitekey, now)
		}
	}
	writeJSON(w, http.StatusAccepted, degradeResponse{
		Status:          "pending_moderation",
		PreserveContent: true,
		Provider:        provider,
		Scene:           scene,
		Reason:          reason,
		Sitekey:         sk.Sitekey,
	})
}

type verifyCaptureWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

var verifyCapturePool = sync.Pool{
	New: func() any {
		cw := &verifyCaptureWriter{}
		cw.body.Grow(512)
		return cw
	},
}

func (w *verifyCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *verifyCaptureWriter) Write(p []byte) (int, error) {
	w.body.Write(p)
	return w.ResponseWriter.Write(p)
}

func (s *Server) instrumentVerify(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next(w, r)
			return
		}
		start := time.Now()
		cw := verifyCapturePool.Get().(*verifyCaptureWriter)
		cw.ResponseWriter = w
		cw.status = http.StatusOK
		cw.body.Reset()
		next(cw, r)
		outcome := classifyVerifyOutcome(cw.status, cw.body.Bytes())
		cw.ResponseWriter = nil
		if cw.body.Cap() <= maxPooledJSONBuf {
			cw.body.Reset()
			verifyCapturePool.Put(cw)
		}
		s.metrics.ObserveRequestDuration("verify", time.Since(start))
		s.metrics.IncVerifyResult(outcome)
	}
}

func classifyVerifyOutcome(status int, body []byte) string {
	if status >= 500 {
		return "error"
	}
	if status >= 400 {
		return "invalid"
	}
	switch {
	case bytes.Contains(body, []byte(`"success":true`)):
		return "ok"
	case bytes.Contains(body, []byte(`"reason":"challenge_replayed_or_unknown"`)):
		return "replay"
	case bytes.Contains(body, []byte(`"reason":"challenge_expired"`)):
		return "expired"
	case bytes.Contains(body, []byte(`"reason":"internal_store_error"`)):
		return "error"
	default:
		return "invalid"
	}
}

func parseRemotePeerAddr(remoteAddr string) netip.Addr {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return netip.Addr{}
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}
