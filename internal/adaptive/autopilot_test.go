package adaptive

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestAutoPilotCalmTrafficStaysNormal(t *testing.T) {
	ap := NewAutoPilot(AutoPilotConfig{
		BucketWindow: time.Minute,
		Cooldown:     15 * time.Minute,
	})
	base := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)

	// Tiny traffic with 100% rejection below minSamples (20) must NOT false-alarm.
	for i := 0; i < 15; i++ {
		ap.Record("tiny-site", OutcomeRejected, 120, base.Add(time.Duration(i)*time.Second))
	}
	tinyDec := ap.Evaluate("tiny-site", 4, 50000, ProviderAltchaV1, true, base.Add(20*time.Second))
	if tinyDec.State != StateNormal || tinyDec.Tier != 0 {
		t.Fatalf("tiny site false-alarmed: got state=%s tier=%d", tinyDec.State, tinyDec.Tier)
	}

	// Steady healthy traffic (50 verified + 2 rejected per minute = 3.8% anomaly) across 5 minutes.
	for m := 0; m < 5; m++ {
		ts := base.Add(time.Duration(m) * time.Minute)
		for i := 0; i < 50; i++ {
			ap.Record("calm-site", OutcomeVerified, 250, ts.Add(time.Duration(i)*time.Second))
		}
		for i := 0; i < 2; i++ {
			ap.Record("calm-site", OutcomeRejected, 180, ts.Add(55*time.Second))
		}
	}

	dec := ap.Evaluate("calm-site", 4, 50000, ProviderAltchaV1, true, base.Add(4*time.Minute+59*time.Second))
	if dec.State != StateNormal || dec.Tier != 0 {
		t.Fatalf("calm site escalated unexpectedly: %+v", dec)
	}
	if dec.Difficulty != 4 || dec.MaxNumber != 50000 || dec.Provider != ProviderAltchaV1 {
		t.Fatalf("calm site baseline altered: %+v", dec)
	}
}

func TestAutoPilotEscalatesOnAnomalyAndBurst(t *testing.T) {
	ap := NewAutoPilot(AutoPilotConfig{
		BucketWindow: time.Minute,
		Cooldown:     15 * time.Minute,
	})
	base := time.Date(2026, 12, 5, 1, 0, 0, 0, time.UTC)

	// 1. Anomaly escalation: normal -> elevated (30% anomaly, 30 samples) -> under_attack (60% anomaly, 50 samples).
	for i := 0; i < 21; i++ {
		ap.Record("site-anomaly", OutcomeVerified, 200, base.Add(time.Duration(i)*time.Second))
	}
	for i := 0; i < 9; i++ {
		ap.Record("site-anomaly", OutcomeRejected, 90, base.Add(time.Duration(21+i)*time.Second))
	}

	dec1 := ap.Evaluate("site-anomaly", 4, 50000, ProviderAltchaV1, true, base.Add(35*time.Second))
	if dec1.State != StateElevated || dec1.Tier != 1 {
		t.Fatalf("expected elevated tier 1, got %+v", dec1)
	}
	if dec1.Difficulty != 5 {
		t.Fatalf("expected difficulty 5 (+1), got %d", dec1.Difficulty)
	}
	if dec1.Provider != ProviderWordYeah2 {
		t.Fatalf("expected provider upgrade to %s, got %s", ProviderWordYeah2, dec1.Provider)
	}

	// Escalate to under_attack in next minute with high rejection + rate limits.
	m2 := base.Add(time.Minute)
	for i := 0; i < 20; i++ {
		ap.Record("site-anomaly", OutcomeVerified, 200, m2.Add(time.Duration(i)*time.Second))
	}
	for i := 0; i < 20; i++ {
		ap.Record("site-anomaly", OutcomeRejected, 80, m2.Add(time.Duration(20+i)*time.Second))
	}
	for i := 0; i < 10; i++ {
		ap.Record("site-anomaly", OutcomeRateLimited, 0, m2.Add(time.Duration(40+i)*time.Second))
	}

	// Also verify difficulty cap <= 6 when baseDifficulty is 5 (+2 would be 7, must cap at 6).
	dec2 := ap.Evaluate("site-anomaly", 5, 50000, ProviderAltchaV1, true, m2.Add(55*time.Second))
	if dec2.State != StateUnderAttack || dec2.Tier != 2 {
		t.Fatalf("expected under_attack tier 2, got %+v", dec2)
	}
	if dec2.Difficulty != 6 {
		t.Fatalf("expected difficulty capped at 6, got %d", dec2.Difficulty)
	}
	if dec2.MaxNumber > RiskMaxSafeMaxNumber {
		t.Fatalf("expected maxNumber <= %d, got %d", RiskMaxSafeMaxNumber, dec2.MaxNumber)
	}
	if dec2.Provider != ProviderWordYeah2 {
		t.Fatalf("expected provider %s, got %s", ProviderWordYeah2, dec2.Provider)
	}

	// 2. Burst spike escalation: establish 40 RPM baseline, then burst 200 RPM (5x -> elevated), then 360 RPM (9x -> under_attack).
	for m := 0; m < 3; m++ {
		ts := base.Add(time.Duration(m) * time.Minute)
		for i := 0; i < 40; i++ {
			ap.Record("site-burst", OutcomeVerified, 220, ts.Add(time.Duration(i)*time.Second))
		}
	}
	burst1 := base.Add(3 * time.Minute)
	for i := 0; i < 200; i++ {
		ap.Record("site-burst", OutcomeVerified, 210, burst1.Add(time.Duration(i%50)*time.Second))
	}
	bDec1 := ap.Evaluate("site-burst", 4, 50000, ProviderAltchaV1, true, burst1.Add(55*time.Second))
	if bDec1.State != StateElevated || bDec1.Tier != 1 {
		t.Fatalf("expected burst elevated tier 1, got %+v", bDec1)
	}
	for i := 0; i < 160; i++ {
		ap.Record("site-burst", OutcomeVerified, 210, burst1.Add(56*time.Second))
	}
	bDec2 := ap.Evaluate("site-burst", 4, 50000, ProviderAltchaV1, true, burst1.Add(58*time.Second))
	if bDec2.State != StateUnderAttack || bDec2.Tier != 2 {
		t.Fatalf("expected burst under_attack tier 2, got %+v", bDec2)
	}
	if bDec2.Difficulty != 6 || bDec2.Provider != ProviderWordYeah2 {
		t.Fatalf("unexpected burst tier 2 decision: %+v", bDec2)
	}
}

func TestAutoPilotAutoRecoveryAfterCooldown(t *testing.T) {
	cooldown := 15 * time.Minute
	ap := NewAutoPilot(AutoPilotConfig{
		BucketWindow: time.Minute,
		Cooldown:     cooldown,
	})
	base := time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC)

	// Push sitekey directly into under_attack.
	for i := 0; i < 10; i++ {
		ap.Record("recover-site", OutcomeVerified, 200, base.Add(time.Duration(i)*time.Second))
	}
	for i := 0; i < 40; i++ {
		ap.Record("recover-site", OutcomeRejected, 100, base.Add(time.Duration(10+i)*time.Second))
	}
	dec := ap.Evaluate("recover-site", 4, 50000, ProviderAltchaV1, true, base.Add(55*time.Second))
	if dec.State != StateUnderAttack || dec.Tier != 2 {
		t.Fatalf("expected under_attack before recovery, got %+v", dec)
	}

	// Minute 1..15: continuous calm traffic (0% anomaly).
	// Calm starts at minute 1 (base + 1m). At minute 15 (14m elapsed), still under_attack.
	for m := 1; m <= 15; m++ {
		ts := base.Add(time.Duration(m) * time.Minute)
		for i := 0; i < 20; i++ {
			ap.Record("recover-site", OutcomeVerified, 210, ts.Add(time.Duration(i)*time.Second))
		}
	}
	midDec := ap.Evaluate("recover-site", 4, 50000, ProviderAltchaV1, true, base.Add(15*time.Minute+30*time.Second))
	if midDec.State != StateUnderAttack || midDec.Tier != 2 {
		t.Fatalf("expected still under_attack before full 15m cooldown, got %+v", midDec)
	}

	// Minute 16 (15m continuous calm): steps down under_attack -> elevated.
	t16 := base.Add(16 * time.Minute)
	for i := 0; i < 20; i++ {
		ap.Record("recover-site", OutcomeVerified, 210, t16.Add(time.Duration(i)*time.Second))
	}
	step1 := ap.Evaluate("recover-site", 4, 50000, ProviderAltchaV1, true, t16.Add(30*time.Second))
	if step1.State != StateElevated || step1.Tier != 1 {
		t.Fatalf("expected step-down to elevated after 1x cooldown, got %+v", step1)
	}

	// Continue calm traffic through minute 31 (another 15m cooldown): steps down elevated -> normal.
	for m := 17; m <= 31; m++ {
		ts := base.Add(time.Duration(m) * time.Minute)
		for i := 0; i < 20; i++ {
			ap.Record("recover-site", OutcomeVerified, 210, ts.Add(time.Duration(i)*time.Second))
		}
	}
	step2 := ap.Evaluate("recover-site", 4, 50000, ProviderAltchaV1, true, base.Add(31*time.Minute+30*time.Second))
	if step2.State != StateNormal || step2.Tier != 0 {
		t.Fatalf("expected full recovery to normal after 2x cooldown, got %+v", step2)
	}
	if step2.Difficulty != 4 || step2.Provider != ProviderAltchaV1 {
		t.Fatalf("expected restored baseline after recovery, got %+v", step2)
	}
}

func TestAutoPilotDisabledRespectsBaseline(t *testing.T) {
	ap := NewAutoPilot(AutoPilotConfig{
		BucketWindow: time.Minute,
		Cooldown:     15 * time.Minute,
	})
	base := time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC)

	// Record heavy attack traffic passively.
	for i := 0; i < 50; i++ {
		ap.Record("disabled-site", OutcomeRejected, 90, base.Add(time.Duration(i)*time.Second))
	}

	// When disabled, Evaluate MUST return baseline unchanged with normal/tier 0.
	dec := ap.Evaluate("disabled-site", 4, 50000, ProviderAltchaV1, false, base.Add(55*time.Second))
	if dec.State != StateNormal || dec.Tier != 0 {
		t.Fatalf("disabled autopilot must return normal/tier 0, got %+v", dec)
	}
	if dec.Difficulty != 4 || dec.MaxNumber != 50000 || dec.Provider != ProviderAltchaV1 {
		t.Fatalf("disabled autopilot altered baseline: %+v", dec)
	}
	// Passively observed stats at current timestamp should still reflect the recorded traffic.
	stats := ap.StatsAt(base.Add(55 * time.Second))
	if stats.TrackedSitekeys != 1 || stats.UnderAttackCount != 1 {
		t.Fatalf("expected passive observation in StatsAt(), got %+v", stats)
	}
}

func TestAutoPilotNeverDowngradesHighBaselineAndDecaysIdleStats(t *testing.T) {
	ap := NewAutoPilot(AutoPilotConfig{
		BucketWindow: time.Minute,
		Cooldown:     15 * time.Minute,
	})
	base := time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC)

	// Push sitekey into elevated (tier 1) then under_attack (tier 2).
	for i := 0; i < 15; i++ {
		ap.Record("high-base-site", OutcomeVerified, 200, base.Add(time.Duration(i)*time.Second))
	}
	for i := 0; i < 10; i++ {
		ap.Record("high-base-site", OutcomeRejected, 80, base.Add(time.Duration(15+i)*time.Second))
	}
	dec1 := ap.Evaluate("high-base-site", 7, 2000000, ProviderAltchaV1, true, base.Add(30*time.Second))
	if dec1.Tier != 1 || dec1.Difficulty != 7 || dec1.MaxNumber != 2000000 {
		t.Fatalf("tier 1 must never downgrade high baseline (7, 2000000), got %+v", dec1)
	}

	for i := 0; i < 40; i++ {
		ap.Record("high-base-site", OutcomeRejected, 80, base.Add(time.Duration(31+i%20)*time.Second))
	}
	dec2 := ap.Evaluate("high-base-site", 7, 2000000, ProviderAltchaV1, true, base.Add(55*time.Second))
	if dec2.Tier != 2 || dec2.Difficulty != 7 || dec2.MaxNumber != 2000000 {
		t.Fatalf("tier 2 must never downgrade high baseline (7, 2000000), got %+v", dec2)
	}

	// Idle site must decay in StatsAt after 1x cooldown (under_attack -> elevated) and 2x cooldown (-> normal).
	midStats := ap.StatsAt(base.Add(17 * time.Minute))
	if midStats.UnderAttackCount != 0 || midStats.ElevatedCount != 1 {
		t.Fatalf("expected idle site to step down to elevated after 1x cooldown, got %+v", midStats)
	}
	idleStats := ap.StatsAt(base.Add(35 * time.Minute))
	if idleStats.UnderAttackCount != 0 || idleStats.ElevatedCount != 0 || idleStats.Sites["high-base-site"].State != StateNormal {
		t.Fatalf("expected idle site to decay back to normal in StatsAt, got %+v", idleStats)
	}
}

func TestAutoPilotMemoryBoundOOMProof(t *testing.T) {
	ap := NewAutoPilot(AutoPilotConfig{
		MaxSitekeys:  4096,
		BucketWindow: time.Minute,
	})
	base := time.Date(2026, 12, 5, 4, 0, 0, 0, time.UTC)

	for i := 0; i < 10000; i++ {
		key := fmt.Sprintf("site-%05d", i)
		ap.Record(key, OutcomeIssued, 0, base.Add(time.Duration(i)*time.Millisecond))
	}

	stats := ap.Stats()
	if stats.TrackedSitekeys > 4096 {
		t.Fatalf("memory bound violated: TrackedSitekeys=%d > 4096", stats.TrackedSitekeys)
	}
	if stats.TrackedSitekeys == 0 {
		t.Fatalf("expected non-zero tracked sitekeys")
	}
}

func TestAutoPilotConcurrentRace(t *testing.T) {
	ap := NewAutoPilot(AutoPilotConfig{
		BucketWindow: time.Minute,
		Cooldown:     15 * time.Minute,
	})
	base := time.Date(2026, 12, 5, 5, 0, 0, 0, time.UTC)
	keys := make([]string, 32)
	for i := range keys {
		keys[i] = fmt.Sprintf("race-site-%02d", i)
	}

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				k := keys[(id+i)%len(keys)]
				now := base.Add(time.Duration(i) * time.Second)
				outcome := OutcomeVerified
				if i%3 == 0 {
					outcome = OutcomeRejected
				} else if i%7 == 0 {
					outcome = OutcomeRateLimited
				}
				ap.Record(k, outcome, int64(100+i%50), now)
				_ = ap.Evaluate(k, 4, 50000, ProviderAltchaV1, true, now)
				if i%100 == 0 {
					_ = ap.Stats()
				}
			}
		}(g)
	}
	wg.Wait()

	stats := ap.Stats()
	if stats.TrackedSitekeys != len(keys) {
		t.Fatalf("expected %d tracked keys, got %d", len(keys), stats.TrackedSitekeys)
	}
}

func BenchmarkAutoPilotRecord(b *testing.B) {
	ap := NewAutoPilot(AutoPilotConfig{
		BucketWindow: time.Minute,
		Cooldown:     15 * time.Minute,
	})
	now := time.Date(2026, 12, 5, 6, 0, 0, 0, time.UTC)
	// Warm steady-state key so map entry already exists.
	ap.Record("bench-site", OutcomeVerified, 200, now)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ap.Record("bench-site", OutcomeVerified, 200, now)
	}
}

func BenchmarkAutoPilotEvaluate(b *testing.B) {
	ap := NewAutoPilot(AutoPilotConfig{
		BucketWindow: time.Minute,
		Cooldown:     15 * time.Minute,
	})
	now := time.Date(2026, 12, 5, 6, 0, 0, 0, time.UTC)
	for i := 0; i < 25; i++ {
		ap.Record("bench-site", OutcomeVerified, 200, now)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ap.Evaluate("bench-site", 4, 50000, ProviderAltchaV1, true, now)
	}
}
