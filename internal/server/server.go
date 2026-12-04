package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/wordyeah/wordyeah-captcha/internal/config"
	"github.com/wordyeah/wordyeah-captcha/internal/controlplane"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
	"github.com/wordyeah/wordyeah-captcha/internal/metrics"
	"github.com/wordyeah/wordyeah-captcha/internal/store"
	"github.com/wordyeah/wordyeah-captcha/web"
)

const maxBodyBytes = 32 * 1024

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

type usageHolder struct {
	rec UsageRecorder
}

// Server handles all WordYeah Captcha HTTP API routes.
type Server struct {
	cfg            *config.Config
	runtime        atomic.Pointer[controlplane.RuntimeState]
	usage          atomic.Pointer[usageHolder]
	challenge      *wycrypto.Service
	store          store.ReplayStore
	limiter        *adaptive.Limiter
	metrics        *metrics.Registry
	nowFunc        func() time.Time
	mux            *http.ServeMux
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
		challenge:      challengeSvc,
		store:          replayStore,
		limiter:        limiter,
		metrics:        reg,
		nowFunc:        func() time.Time { return time.Now().UTC() },
		mux:            http.NewServeMux(),
		issuedSitekeys: make(map[string]issuedSitekeyEntry),
	}
	s.runtime.Store(controlplane.NewStaticState(cfg.Sitekeys))
	s.widget = s.buildWidgetAsset()
	s.registerRoutes()
	return s
}

// SetRuntimeState atomically replaces the active sitekey and blocklist snapshot.
func (s *Server) SetRuntimeState(st *controlplane.RuntimeState) {
	if st == nil {
		return
	}
	s.runtime.Store(st)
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

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/healthz", s.handleHealth)
	s.mux.HandleFunc("/readyz", s.handleReady)
	s.mux.HandleFunc("/metrics", s.handleMetrics)

	// Canonical public routes + short v1 aliases
	s.mux.HandleFunc("/v1/public/widget.js", s.handleWidgetJS)
	s.mux.HandleFunc("/v1/widget.js", s.handleWidgetJS)

	s.mux.HandleFunc("/v1/public/challenge/issue", s.handleIssue)
	s.mux.HandleFunc("/v1/challenge", s.handleIssue)

	s.mux.HandleFunc("/v1/public/challenge/verify", s.instrumentVerify(s.guardCrossSiteVerify(s.handleVerify)))
	s.mux.HandleFunc("/v1/verify", s.instrumentVerify(s.guardCrossSiteVerify(s.handleVerify)))
	s.mux.HandleFunc("/v1/siteverify", s.instrumentVerify(s.guardCrossSiteVerify(s.handleVerify)))

	s.mux.HandleFunc("/v1/public/challenge/degrade", s.handleDegrade)
	s.mux.HandleFunc("/v1/degrade", s.handleDegrade)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"store":    s.store.Name(),
		"sitekeys": len(s.loadRuntime().Sitekeys),
	})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if err := s.store.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":   "unready",
			"store":    s.store.Name(),
			"sitekeys": len(s.loadRuntime().Sitekeys),
			"error":    "store_unavailable",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"store":    s.store.Name(),
		"sitekeys": len(s.loadRuntime().Sitekeys),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	s.metrics.SetStoreDegraded(s.store != nil && strings.Contains(s.store.Name(), "+fallback"))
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
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	start := time.Now()
	defer func() { s.metrics.ObserveRequestDuration("issue", time.Since(start)) }()

	body, status, errMsg := readLimitedJSONMap(r)
	if errMsg != "" {
		writeJSONError(w, status, errMsg)
		return
	}
	sitekey := strings.TrimSpace(mapString(body, "sitekey"))
	if sitekey == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_sitekey")
		return
	}

	sk, _, errCode, isPolicyErr := s.requireSitekeyAndOrigin(r, sitekey)
	if errCode != "" {
		if isPolicyErr {
			writePolicyJSONError(w, http.StatusForbidden, errCode)
		} else {
			writeJSONError(w, http.StatusForbidden, errCode)
		}
		return
	}
	applyCORSHeaders(w, r, sk)

	now := s.nowFunc()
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
		if rec := s.getUsage(); rec != nil {
			rec.RecordRateLimited(sk.Sitekey, now)
		}
		w.Header().Set("Retry-After", strconv.Itoa(decision.RetryAfterSec))
		writeJSONError(w, http.StatusTooManyRequests, "rate_limit_exceeded")
		return
	}

	trustedProxy := s.cfg.IsTrustedProxy(parseRemotePeerAddr(r.RemoteAddr))
	assessment := adaptive.AssessRisk(r, decision.Tier, trustedProxy)
	decision, riskTier := adaptive.ApplyRiskEscalation(
		decision,
		sk.MaxNumber,
		sk.Difficulty,
		sk.GraceEscalated,
		assessment,
	)

	provider := sk.Provider
	if reqProv := strings.TrimSpace(mapString(body, "provider")); reqProv != "" {
		provider = strings.ToLower(reqProv)
	}

	issued, err := s.challenge.Issue(wycrypto.IssueParams{
		Provider:   provider,
		Sitekey:    sk.Sitekey,
		MaxNumber:  decision.MaxNumber,
		Difficulty: decision.Difficulty,
		TTLSeconds: sk.TTLSeconds,
		Now:        now,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "unsupported_provider")
		return
	}
	if issued.Provider == wycrypto.ProviderCap {
		s.recordIssuedSitekey(issued.ChallengeID, sk.Sitekey, issued.ExpiresAt, now)
	}

	s.metrics.IncIssued()
	s.metrics.IncIssueRiskTier(string(riskTier))
	if rec := s.getUsage(); rec != nil {
		rec.RecordIssued(sk.Sitekey, now)
	}
	if decision.Tier > 0 {
		s.metrics.IncEscalations()
		if rec := s.getUsage(); rec != nil {
			rec.RecordEscalated(sk.Sitekey, now)
		}
	}

	w.Header().Set(adaptive.HeaderRiskTier, string(riskTier))
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id":    issued.ChallengeID,
		"provider":        issued.Provider,
		"escalation_tier": decision.Tier,
		"challenge":       issued.Challenge,
		"expires_at":      issued.ExpiresAt,
		"degrade_policy": map[string]any{
			"status":            "pending_moderation",
			"timeout_ms":        5000,
			"fallback_endpoint": "/v1/public/challenge/degrade",
			"fallback_status":   http.StatusAccepted,
			"fallback_action":   "pending_moderation",
			"preserve_content":  true,
		},
	})
}

func (s *Server) handleDegrade(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		s.handlePreflight(w, r)
		return
	}
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	body, status, errMsg := readLimitedJSONMap(r)
	if errMsg != "" {
		writeJSONError(w, status, errMsg)
		return
	}
	sitekey := strings.TrimSpace(mapString(body, "sitekey"))
	if sitekey == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_sitekey")
		return
	}

	sk, _, errCode, isPolicyErr := s.requireSitekeyAndOrigin(r, sitekey)
	if errCode != "" {
		if isPolicyErr {
			writePolicyJSONError(w, http.StatusForbidden, errCode)
		} else {
			writeJSONError(w, http.StatusForbidden, errCode)
		}
		return
	}
	applyCORSHeaders(w, r, sk)

	provider := strings.ToLower(strings.TrimSpace(mapString(body, "provider")))
	if provider == "" {
		provider = sk.Provider
	}
	scene := strings.TrimSpace(mapString(body, "scene"))
	if scene == "" {
		scene = "public_challenge"
	}
	reason := strings.TrimSpace(mapString(body, "reason"))
	if reason == "" {
		reason = "challenge_client_degraded"
	}

	s.metrics.IncDegraded()
	if rec := s.getUsage(); rec != nil {
		rec.RecordDegraded(sk.Sitekey, s.nowFunc())
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":           "pending_moderation",
		"preserve_content": true,
		"provider":         provider,
		"scene":            scene,
		"reason":           reason,
		"sitekey":          sk.Sitekey,
	})
}

type verifyCaptureWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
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
		cw := &verifyCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		next(cw, r)
		s.metrics.ObserveRequestDuration("verify", time.Since(start))
		s.metrics.IncVerifyResult(classifyVerifyOutcome(cw.status, cw.body.Bytes()))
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
