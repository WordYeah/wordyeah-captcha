package metrics

import (
	"fmt"
	"strings"
	"sync/atomic"
)

// Registry stores lock-free Prometheus counters for WordYeah Captcha.
type Registry struct {
	issued      atomic.Uint64
	verified    atomic.Uint64
	rejected    atomic.Uint64
	degraded    atomic.Uint64
	escalations atomic.Uint64
	rateLimited atomic.Uint64
}

// NewRegistry initializes a new metrics Registry.
func NewRegistry() *Registry {
	return &Registry{}
}

func (r *Registry) IncIssued()      { r.issued.Add(1) }
func (r *Registry) IncVerified()    { r.verified.Add(1) }
func (r *Registry) IncRejected()    { r.rejected.Add(1) }
func (r *Registry) IncDegraded()    { r.degraded.Add(1) }
func (r *Registry) IncEscalations() { r.escalations.Add(1) }
func (r *Registry) IncRateLimited() { r.rateLimited.Add(1) }

// RenderPrometheus formats all counters in standard Prometheus text exposition format.
func (r *Registry) RenderPrometheus() string {
	var b strings.Builder
	writeCounter(&b, "wordyeah_challenges_issued_total", "Total PoW challenges issued.", r.issued.Load())
	writeCounter(&b, "wordyeah_challenges_verified_total", "Total PoW challenges successfully verified.", r.verified.Load())
	writeCounter(&b, "wordyeah_challenges_rejected_total", "Total PoW verification requests rejected.", r.rejected.Load())
	writeCounter(&b, "wordyeah_challenges_degraded_total", "Total client challenge degradations recorded.", r.degraded.Load())
	writeCounter(&b, "wordyeah_escalations_total", "Total challenges issued with adaptive tier escalation.", r.escalations.Load())
	writeCounter(&b, "wordyeah_rate_limited_total", "Total challenge issue requests rejected by rate limits.", r.rateLimited.Load())
	return b.String()
}

func writeCounter(b *strings.Builder, name, help string, val uint64) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s counter\n", name)
	fmt.Fprintf(b, "%s %d\n", name, val)
}
