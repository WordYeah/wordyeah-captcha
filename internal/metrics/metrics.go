package metrics

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var (
	durationBucketBoundsUs = [6]int64{1000, 5000, 10000, 25000, 50000, 100000}
	durationBucketLabels   = [6]string{"1", "5", "10", "25", "50", "100"}
)

type durationHistogram struct {
	buckets   [7]atomic.Uint64
	sumMicros atomic.Uint64
}

func (h *durationHistogram) observe(d time.Duration) {
	us := d.Microseconds()
	if us < 0 {
		us = 0
	}
	h.sumMicros.Add(uint64(us))
	for i, bound := range durationBucketBoundsUs {
		if us <= bound {
			h.buckets[i].Add(1)
			return
		}
	}
	h.buckets[6].Add(1)
}

func (h *durationHistogram) render(b *strings.Builder, endpoint string) {
	var cum uint64
	for i, le := range durationBucketLabels {
		cum += h.buckets[i].Load()
		fmt.Fprintf(b, "wordyeah_request_duration_ms_bucket{endpoint=%q,le=%q} %d\n", endpoint, le, cum)
	}
	cum += h.buckets[6].Load()
	fmt.Fprintf(b, "wordyeah_request_duration_ms_bucket{endpoint=%q,le=\"+Inf\"} %d\n", endpoint, cum)
	sumMs := float64(h.sumMicros.Load()) / 1000.0
	fmt.Fprintf(b, "wordyeah_request_duration_ms_sum{endpoint=%q} %s\n", endpoint, strconv.FormatFloat(sumMs, 'f', -1, 64))
	fmt.Fprintf(b, "wordyeah_request_duration_ms_count{endpoint=%q} %d\n", endpoint, cum)
}

// Registry stores lock-free Prometheus counters, histograms, and gauges for WordYeah Captcha.
type Registry struct {
	issued        atomic.Uint64
	verified      atomic.Uint64
	rejected      atomic.Uint64
	degraded      atomic.Uint64
	escalations   atomic.Uint64
	rateLimited   atomic.Uint64
	agentVerified atomic.Uint64

	riskNormal   atomic.Uint64
	riskElevated atomic.Uint64
	riskHigh     atomic.Uint64

	verifyOK      atomic.Uint64
	verifyReplay  atomic.Uint64
	verifyInvalid atomic.Uint64
	verifyExpired atomic.Uint64
	verifyError   atomic.Uint64

	issueDuration  durationHistogram
	verifyDuration durationHistogram

	storeDegraded        atomic.Uint64
	autoPilotElevated    atomic.Uint64
	autoPilotUnderAttack atomic.Uint64
}

// NewRegistry initializes a new metrics Registry.
func NewRegistry() *Registry {
	return &Registry{}
}

func (r *Registry) IncIssued()        { r.issued.Add(1) }
func (r *Registry) IncVerified()      { r.verified.Add(1) }
func (r *Registry) IncRejected()      { r.rejected.Add(1) }
func (r *Registry) IncDegraded()      { r.degraded.Add(1) }
func (r *Registry) IncEscalations()   { r.escalations.Add(1) }
func (r *Registry) IncRateLimited()   { r.rateLimited.Add(1) }
func (r *Registry) IncAgentVerified() { r.agentVerified.Add(1) }

// SetAutoPilotCounts updates the active Auto-Pilot sitekey state gauges.
func (r *Registry) SetAutoPilotCounts(elevated, underAttack int) {
	if elevated < 0 {
		elevated = 0
	}
	if underAttack < 0 {
		underAttack = 0
	}
	r.autoPilotElevated.Store(uint64(elevated))
	r.autoPilotUnderAttack.Store(uint64(underAttack))
}

// IncIssueRiskTier increments the issue counter for the L1.5 risk tier.
func (r *Registry) IncIssueRiskTier(tier string) {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "elevated":
		r.riskElevated.Add(1)
	case "high":
		r.riskHigh.Add(1)
	default:
		r.riskNormal.Add(1)
	}
}

// IncVerifyResult increments the verification counter for the given outcome.
func (r *Registry) IncVerifyResult(result string) {
	switch strings.ToLower(strings.TrimSpace(result)) {
	case "ok":
		r.verifyOK.Add(1)
	case "replay":
		r.verifyReplay.Add(1)
	case "invalid":
		r.verifyInvalid.Add(1)
	case "expired":
		r.verifyExpired.Add(1)
	default:
		r.verifyError.Add(1)
	}
}

// ObserveRequestDuration records request latency in milliseconds for issue or verify endpoints.
func (r *Registry) ObserveRequestDuration(endpoint string, d time.Duration) {
	switch strings.ToLower(strings.TrimSpace(endpoint)) {
	case "issue":
		r.issueDuration.observe(d)
	case "verify":
		r.verifyDuration.observe(d)
	}
}

// SetStoreDegraded updates the store fallback gauge (1 when degraded, 0 when healthy).
func (r *Registry) SetStoreDegraded(degraded bool) {
	if degraded {
		r.storeDegraded.Store(1)
		return
	}
	r.storeDegraded.Store(0)
}

// RenderPrometheus formats all metrics in standard Prometheus text exposition format.
func (r *Registry) RenderPrometheus() string {
	var b strings.Builder
	writeCounter(&b, "wordyeah_challenges_issued_total", "Total PoW challenges issued.", r.issued.Load())
	writeCounter(&b, "wordyeah_challenges_verified_total", "Total PoW challenges successfully verified.", r.verified.Load())
	writeCounter(&b, "wordyeah_challenges_rejected_total", "Total PoW verification requests rejected.", r.rejected.Load())
	writeCounter(&b, "wordyeah_challenges_degraded_total", "Total client challenge degradations recorded.", r.degraded.Load())
	writeCounter(&b, "wordyeah_escalations_total", "Total challenges issued with adaptive tier escalation.", r.escalations.Load())
	writeCounter(&b, "wordyeah_rate_limited_total", "Total challenge issue requests rejected by rate limits.", r.rateLimited.Load())
	writeCounter(&b, "wordyeah_agent_verified_total", "Total AI agent requests verified via Agent Passport or RFC 9421.", r.agentVerified.Load())

	b.WriteString("# HELP wordyeah_issue_risk_tier_total Total PoW challenges issued by L1.5 risk tier.\n")
	b.WriteString("# TYPE wordyeah_issue_risk_tier_total counter\n")
	fmt.Fprintf(&b, "wordyeah_issue_risk_tier_total{tier=\"normal\"} %d\n", r.riskNormal.Load())
	fmt.Fprintf(&b, "wordyeah_issue_risk_tier_total{tier=\"elevated\"} %d\n", r.riskElevated.Load())
	fmt.Fprintf(&b, "wordyeah_issue_risk_tier_total{tier=\"high\"} %d\n", r.riskHigh.Load())

	b.WriteString("# HELP wordyeah_verify_result_total Total challenge verification requests by outcome.\n")
	b.WriteString("# TYPE wordyeah_verify_result_total counter\n")
	fmt.Fprintf(&b, "wordyeah_verify_result_total{result=\"ok\"} %d\n", r.verifyOK.Load())
	fmt.Fprintf(&b, "wordyeah_verify_result_total{result=\"replay\"} %d\n", r.verifyReplay.Load())
	fmt.Fprintf(&b, "wordyeah_verify_result_total{result=\"invalid\"} %d\n", r.verifyInvalid.Load())
	fmt.Fprintf(&b, "wordyeah_verify_result_total{result=\"expired\"} %d\n", r.verifyExpired.Load())
	fmt.Fprintf(&b, "wordyeah_verify_result_total{result=\"error\"} %d\n", r.verifyError.Load())

	b.WriteString("# HELP wordyeah_request_duration_ms Request duration in milliseconds by endpoint.\n")
	b.WriteString("# TYPE wordyeah_request_duration_ms histogram\n")
	r.issueDuration.render(&b, "issue")
	r.verifyDuration.render(&b, "verify")

	b.WriteString("# HELP wordyeah_store_degraded Replay store degraded fallback status (1=degraded, 0=healthy).\n")
	b.WriteString("# TYPE wordyeah_store_degraded gauge\n")
	fmt.Fprintf(&b, "wordyeah_store_degraded %d\n", r.storeDegraded.Load())

	b.WriteString("# HELP wordyeah_autopilot_elevated_sites Number of sitekeys currently in Auto-Pilot elevated state.\n")
	b.WriteString("# TYPE wordyeah_autopilot_elevated_sites gauge\n")
	fmt.Fprintf(&b, "wordyeah_autopilot_elevated_sites %d\n", r.autoPilotElevated.Load())

	b.WriteString("# HELP wordyeah_autopilot_under_attack_sites Number of sitekeys currently in Auto-Pilot under_attack state.\n")
	b.WriteString("# TYPE wordyeah_autopilot_under_attack_sites gauge\n")
	fmt.Fprintf(&b, "wordyeah_autopilot_under_attack_sites %d\n", r.autoPilotUnderAttack.Load())
	return b.String()
}

func writeCounter(b *strings.Builder, name, help string, val uint64) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s counter\n", name)
	fmt.Fprintf(b, "%s %d\n", name, val)
}
