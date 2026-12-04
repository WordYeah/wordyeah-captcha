package metrics

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRegistryRenderPrometheusFormatAndSeries(t *testing.T) {
	reg := NewRegistry()
	reg.IncIssued()
	reg.IncVerified()
	reg.IncRejected()
	reg.IncDegraded()
	reg.IncEscalations()
	reg.IncRateLimited()

	reg.IncIssueRiskTier("normal")
	reg.IncIssueRiskTier("elevated")
	reg.IncIssueRiskTier("high")
	reg.IncIssueRiskTier("high")

	reg.IncVerifyResult("ok")
	reg.IncVerifyResult("replay")
	reg.IncVerifyResult("invalid")
	reg.IncVerifyResult("expired")
	reg.IncVerifyResult("error")

	reg.ObserveRequestDuration("issue", 500*time.Microsecond)
	reg.ObserveRequestDuration("issue", 12*time.Millisecond)
	reg.ObserveRequestDuration("verify", 4*time.Millisecond)
	reg.ObserveRequestDuration("verify", 150*time.Millisecond)
	reg.SetStoreDegraded(true)

	out := reg.RenderPrometheus()
	wantLines := []string{
		"# TYPE wordyeah_challenges_issued_total counter",
		"wordyeah_challenges_issued_total 1",
		"wordyeah_challenges_verified_total 1",
		"wordyeah_challenges_rejected_total 1",
		"wordyeah_challenges_degraded_total 1",
		"wordyeah_escalations_total 1",
		"wordyeah_rate_limited_total 1",
		"# TYPE wordyeah_issue_risk_tier_total counter",
		`wordyeah_issue_risk_tier_total{tier="normal"} 1`,
		`wordyeah_issue_risk_tier_total{tier="elevated"} 1`,
		`wordyeah_issue_risk_tier_total{tier="high"} 2`,
		"# TYPE wordyeah_verify_result_total counter",
		`wordyeah_verify_result_total{result="ok"} 1`,
		`wordyeah_verify_result_total{result="replay"} 1`,
		`wordyeah_verify_result_total{result="invalid"} 1`,
		`wordyeah_verify_result_total{result="expired"} 1`,
		`wordyeah_verify_result_total{result="error"} 1`,
		"# TYPE wordyeah_request_duration_ms histogram",
		`wordyeah_request_duration_ms_bucket{endpoint="issue",le="1"} 1`,
		`wordyeah_request_duration_ms_bucket{endpoint="issue",le="5"} 1`,
		`wordyeah_request_duration_ms_bucket{endpoint="issue",le="10"} 1`,
		`wordyeah_request_duration_ms_bucket{endpoint="issue",le="25"} 2`,
		`wordyeah_request_duration_ms_bucket{endpoint="issue",le="50"} 2`,
		`wordyeah_request_duration_ms_bucket{endpoint="issue",le="100"} 2`,
		`wordyeah_request_duration_ms_bucket{endpoint="issue",le="+Inf"} 2`,
		`wordyeah_request_duration_ms_sum{endpoint="issue"} 12.5`,
		`wordyeah_request_duration_ms_count{endpoint="issue"} 2`,
		`wordyeah_request_duration_ms_bucket{endpoint="verify",le="1"} 0`,
		`wordyeah_request_duration_ms_bucket{endpoint="verify",le="5"} 1`,
		`wordyeah_request_duration_ms_bucket{endpoint="verify",le="100"} 1`,
		`wordyeah_request_duration_ms_bucket{endpoint="verify",le="+Inf"} 2`,
		`wordyeah_request_duration_ms_sum{endpoint="verify"} 154`,
		`wordyeah_request_duration_ms_count{endpoint="verify"} 2`,
		"# TYPE wordyeah_store_degraded gauge",
		"wordyeah_store_degraded 1",
	}

	for _, line := range wantLines {
		if !strings.Contains(out, line) {
			t.Errorf("missing expected Prometheus line %q in output:\n%s", line, out)
		}
	}

	reg.SetStoreDegraded(false)
	if !strings.Contains(reg.RenderPrometheus(), "wordyeah_store_degraded 0\n") {
		t.Fatalf("expected wordyeah_store_degraded 0 after recovery")
	}
}

func TestRegistryConcurrentUpdatesRaceFree(t *testing.T) {
	reg := NewRegistry()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				reg.IncIssueRiskTier("normal")
				reg.IncVerifyResult("ok")
				reg.ObserveRequestDuration("issue", time.Duration(j)*time.Millisecond)
				reg.ObserveRequestDuration("verify", time.Duration(id+1)*time.Millisecond)
				reg.SetStoreDegraded(j%2 == 0)
			}
		}(i)
	}
	wg.Wait()

	out := reg.RenderPrometheus()
	if !strings.Contains(out, `wordyeah_issue_risk_tier_total{tier="normal"} 800`) {
		t.Fatalf("unexpected concurrent risk tier count:\n%s", out)
	}
	if !strings.Contains(out, `wordyeah_verify_result_total{result="ok"} 800`) {
		t.Fatalf("unexpected concurrent verify count:\n%s", out)
	}
	if !strings.Contains(out, `wordyeah_request_duration_ms_count{endpoint="issue"} 800`) {
		t.Fatalf("unexpected concurrent issue histogram count:\n%s", out)
	}
}
