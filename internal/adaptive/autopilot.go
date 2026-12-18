package adaptive

import (
	"math"
	"sync"
	"time"
)

const (
	// Auto-Pilot state names returned in decisions and metrics.
	StateNormal      = "normal"
	StateElevated    = "elevated"
	StateUnderAttack = "under_attack"

	// Provider identifiers for adaptive PoW algorithm upgrade.
	ProviderAltchaV1  = "altcha-sha256-v1"
	ProviderWordYeah2 = "wordyeah-pow-v2"

	autoPilotShardCount = 16

	defaultAutoPilotAlpha                       = 0.25
	defaultAutoPilotBucketWindow                = 1 * time.Minute
	defaultAutoPilotCooldown                    = 15 * time.Minute
	defaultAutoPilotMaxSitekeys                 = 4096
	defaultAutoPilotMinSamplesElevated          = 20
	defaultAutoPilotMinSamplesUnderAttack       = 40
	defaultAutoPilotElevatedAnomalyThreshold    = 0.25
	defaultAutoPilotUnderAttackAnomalyThreshold = 0.50
	defaultAutoPilotRecoveryAnomalyThreshold    = 0.12
	defaultAutoPilotBurstBaselineMinRPM         = 30.0
	defaultAutoPilotBurstCurrentMinRPM          = 120.0
	defaultAutoPilotElevatedBurstMultiplier     = 4.0
	defaultAutoPilotUnderAttackBurstMultiplier  = 8.0
	defaultAutoPilotMaxDifficulty               = RiskMaxSafeDifficulty
	defaultAutoPilotMaxNumberCap                = RiskMaxSafeMaxNumber
	defaultAutoPilotBaseDifficulty              = 4
	defaultAutoPilotBaseMaxNumber               = 50000

	// Reason constants (compile-time strings keep hot path at 0 allocs/op).
	reasonNormal                = "normal"
	reasonDisabled              = "autopilot_disabled"
	reasonAnomalyElevated       = "anomaly_rate_elevated"
	reasonAnomalyUnderAttack    = "anomaly_rate_under_attack"
	reasonBurstElevated         = "burst_spike_elevated"
	reasonBurstUnderAttack      = "burst_spike_under_attack"
	reasonCooldownRecoveryHold  = "cooldown_recovery_hold"
	maxDecayGapWindows          = 60
)

// Outcome classifies a per-sitekey traffic event observed by AutoPilot.
type Outcome uint8

const (
	OutcomeIssued Outcome = iota
	OutcomeVerified
	OutcomeRejected
	OutcomeRateLimited
	OutcomeDegraded
	OutcomeAgentVerified
)

// AutoPilotConfig configures the EWMA Auto-Pilot adaptive defense engine.
// Zero-valued fields fall back to safe production defaults.
type AutoPilotConfig struct {
	Alpha                       float64
	BucketWindow                time.Duration
	Cooldown                    time.Duration
	MaxSitekeys                 int
	MinSamplesElevated          int
	MinSamplesUnderAttack       int
	ElevatedAnomalyThreshold    float64
	UnderAttackAnomalyThreshold float64
	RecoveryAnomalyThreshold    float64
	BurstBaselineMinRPM         float64
	BurstCurrentMinRPM          float64
	ElevatedBurstMultiplier     float64
	UnderAttackBurstMultiplier  float64
	MaxDifficulty               int
	MaxNumberCap                int
}

func normalizeAutoPilotConfig(cfg AutoPilotConfig) AutoPilotConfig {
	if cfg.Alpha <= 0 || cfg.Alpha > 1 {
		cfg.Alpha = defaultAutoPilotAlpha
	}
	if cfg.BucketWindow <= 0 {
		cfg.BucketWindow = defaultAutoPilotBucketWindow
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = defaultAutoPilotCooldown
	}
	if cfg.MaxSitekeys <= 0 {
		cfg.MaxSitekeys = defaultAutoPilotMaxSitekeys
	}
	if cfg.MaxSitekeys < autoPilotShardCount {
		cfg.MaxSitekeys = autoPilotShardCount
	}
	if cfg.MinSamplesElevated <= 0 {
		cfg.MinSamplesElevated = defaultAutoPilotMinSamplesElevated
	}
	if cfg.MinSamplesUnderAttack <= 0 {
		cfg.MinSamplesUnderAttack = defaultAutoPilotMinSamplesUnderAttack
	}
	if cfg.ElevatedAnomalyThreshold <= 0 || cfg.ElevatedAnomalyThreshold > 1 {
		cfg.ElevatedAnomalyThreshold = defaultAutoPilotElevatedAnomalyThreshold
	}
	if cfg.UnderAttackAnomalyThreshold <= 0 || cfg.UnderAttackAnomalyThreshold > 1 {
		cfg.UnderAttackAnomalyThreshold = defaultAutoPilotUnderAttackAnomalyThreshold
	}
	if cfg.RecoveryAnomalyThreshold <= 0 || cfg.RecoveryAnomalyThreshold >= cfg.ElevatedAnomalyThreshold {
		cfg.RecoveryAnomalyThreshold = defaultAutoPilotRecoveryAnomalyThreshold
		if cfg.RecoveryAnomalyThreshold >= cfg.ElevatedAnomalyThreshold {
			cfg.RecoveryAnomalyThreshold = cfg.ElevatedAnomalyThreshold * 0.5
		}
	}
	if cfg.BurstBaselineMinRPM <= 0 {
		cfg.BurstBaselineMinRPM = defaultAutoPilotBurstBaselineMinRPM
	}
	if cfg.BurstCurrentMinRPM <= 0 {
		cfg.BurstCurrentMinRPM = defaultAutoPilotBurstCurrentMinRPM
	}
	if cfg.ElevatedBurstMultiplier <= 0 {
		cfg.ElevatedBurstMultiplier = defaultAutoPilotElevatedBurstMultiplier
	}
	if cfg.UnderAttackBurstMultiplier <= 0 {
		cfg.UnderAttackBurstMultiplier = defaultAutoPilotUnderAttackBurstMultiplier
	}
	if cfg.MaxDifficulty <= 0 {
		cfg.MaxDifficulty = defaultAutoPilotMaxDifficulty
	}
	if cfg.MaxNumberCap <= 0 {
		cfg.MaxNumberCap = defaultAutoPilotMaxNumberCap
	}
	return cfg
}

// AutoPilotDecision is the adaptive defense policy returned by AutoPilot.Evaluate.
type AutoPilotDecision struct {
	State       string
	Tier        int
	Difficulty  int
	MaxNumber   int
	Provider    string
	AnomalyRate float64
	Reason      string
}

// SitekeySummary is a point-in-time snapshot of one sitekey for /metrics.
type SitekeySummary struct {
	State           string
	Tier            int
	EWMAAnomalyRate float64
	EWMARPM         float64
	EWMASolveMs     float64
	Reason          string
	LastSeen        time.Time
}

// AutoPilotStats aggregates global and per-sitekey telemetry for /metrics.
type AutoPilotStats struct {
	TrackedSitekeys  int
	ElevatedCount    int
	UnderAttackCount int
	Sites            map[string]SitekeySummary
}

type siteTrafficState struct {
	// Current active bucket counters.
	windowStartUnix int64
	issued          uint32
	verified        uint32
	rejected        uint32
	rateLimited     uint32
	degraded        uint32
	agentVerified   uint32
	totalEvents     uint32
	solveMsSum      int64
	solveCount      uint32

	// EWMA smoothed metrics across completed buckets.
	hasEWMA         bool
	ewmaAnomalyRate float64
	ewmaRPM         float64
	ewmaSolveMs     float64

	// State machine & recovery tracking.
	tier        uint8 // 0=normal, 1=elevated, 2=under_attack
	reason      string
	calmSinceNs int64 // unix nanos; 0 means not currently in calm recovery
	lastSeenNs  int64 // unix nanos for LRU eviction
}

type autoPilotShard struct {
	mu         sync.Mutex
	maxEntries int
	entries    map[string]*siteTrafficState
}

// AutoPilot is a zero-GPU, memory-bounded EWMA adaptive defense engine.
// It observes per-sitekey outcomes, escalates PoW difficulty and provider under
// anomaly or burst attacks, and automatically steps down after calm cooldown.
type AutoPilot struct {
	cfg           AutoPilotConfig
	bucketSec     int64
	rpmScale      float64
	cooldownNs    int64
	shards        [autoPilotShardCount]autoPilotShard
}

// NewAutoPilot constructs an AutoPilot with 16 lock-striped shards bounded by cfg.MaxSitekeys.
func NewAutoPilot(cfg AutoPilotConfig) *AutoPilot {
	norm := normalizeAutoPilotConfig(cfg)
	bucketSec := int64(norm.BucketWindow / time.Second)
	if bucketSec <= 0 {
		bucketSec = 1
	}
	ap := &AutoPilot{
		cfg:        norm,
		bucketSec:  bucketSec,
		rpmScale:   60.0 / norm.BucketWindow.Seconds(),
		cooldownNs: int64(norm.Cooldown),
	}
	baseCap := norm.MaxSitekeys / autoPilotShardCount
	rem := norm.MaxSitekeys % autoPilotShardCount
	for i := range ap.shards {
		shardCap := baseCap
		if i < rem {
			shardCap++
		}
		prealloc := shardCap
		if prealloc > 64 {
			prealloc = 64
		}
		ap.shards[i].maxEntries = shardCap
		ap.shards[i].entries = make(map[string]*siteTrafficState, prealloc)
	}
	return ap
}

// Record ingests a single traffic outcome for sitekey at timestamp now.
// On steady-state tracked keys, Record performs 0 heap allocations.
func (a *AutoPilot) Record(sitekey string, outcome Outcome, solveMs int64, now time.Time) {
	if a == nil || sitekey == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNs := now.UnixNano()
	curWin := a.bucketStart(now.Unix())

	s := &a.shards[fnv64a(sitekey)&(autoPilotShardCount-1)]
	s.mu.Lock()
	st, ok := s.entries[sitekey]
	if !ok {
		if len(s.entries) >= s.maxEntries {
			evictOldestSitekeyLocked(s.entries)
		}
		st = &siteTrafficState{
			windowStartUnix: curWin,
			reason:          reasonNormal,
			lastSeenNs:      nowNs,
		}
		s.entries[sitekey] = st
	} else {
		a.advanceWindowLocked(st, curWin, nowNs)
		st.lastSeenNs = nowNs
	}

	switch outcome {
	case OutcomeIssued:
		st.issued++
	case OutcomeVerified:
		st.verified++
	case OutcomeRejected:
		st.rejected++
	case OutcomeRateLimited:
		st.rateLimited++
	case OutcomeDegraded:
		st.degraded++
	case OutcomeAgentVerified:
		st.agentVerified++
	}
	st.totalEvents++
	if solveMs > 0 {
		st.solveMsSum += solveMs
		st.solveCount++
	}

	a.updateStateLocked(st, nowNs)
	s.mu.Unlock()
}

// Evaluate computes the current adaptive defense decision for sitekey.
// When enabled is false, it returns the baseline parameters unchanged with State "normal" and Tier 0.
// On steady-state calls, Evaluate performs 0 heap allocations.
func (a *AutoPilot) Evaluate(sitekey string, baseDifficulty int, baseMaxNumber int, baseProvider string, enabled bool, now time.Time) AutoPilotDecision {
	if baseDifficulty <= 0 {
		baseDifficulty = defaultAutoPilotBaseDifficulty
	}
	if baseMaxNumber <= 0 {
		baseMaxNumber = defaultAutoPilotBaseMaxNumber
	}

	if a == nil || sitekey == "" {
		return AutoPilotDecision{
			State:      StateNormal,
			Tier:       0,
			Difficulty: baseDifficulty,
			MaxNumber:  baseMaxNumber,
			Provider:   baseProvider,
			Reason:     reasonNormal,
		}
	}

	if !enabled {
		return AutoPilotDecision{
			State:       StateNormal,
			Tier:        0,
			Difficulty:  baseDifficulty,
			MaxNumber:   baseMaxNumber,
			Provider:    baseProvider,
			AnomalyRate: a.peekAnomalyRate(sitekey),
			Reason:      reasonDisabled,
		}
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNs := now.UnixNano()
	curWin := a.bucketStart(now.Unix())

	s := &a.shards[fnv64a(sitekey)&(autoPilotShardCount-1)]
	s.mu.Lock()
	st, ok := s.entries[sitekey]
	if !ok {
		s.mu.Unlock()
		return AutoPilotDecision{
			State:      StateNormal,
			Tier:       0,
			Difficulty: baseDifficulty,
			MaxNumber:  baseMaxNumber,
			Provider:   baseProvider,
			Reason:     reasonNormal,
		}
	}

	a.advanceWindowLocked(st, curWin, nowNs)
	a.updateStateLocked(st, nowNs)
	tier := int(st.tier)
	anomaly := a.reportedAnomalyLocked(st)
	reason := st.reason
	s.mu.Unlock()

	if tier == 0 {
		return AutoPilotDecision{
			State:       StateNormal,
			Tier:        0,
			Difficulty:  baseDifficulty,
			MaxNumber:   baseMaxNumber,
			Provider:    baseProvider,
			AnomalyRate: anomaly,
			Reason:      reason,
		}
	}

	effProvider := baseProvider
	if effProvider == ProviderAltchaV1 {
		effProvider = ProviderWordYeah2
	}

	effDiff := baseDifficulty
	effMax := baseMaxNumber
	stateName := StateElevated

	diffCap := maxInt(a.cfg.MaxDifficulty, baseDifficulty)
	maxNumCap := maxInt(a.cfg.MaxNumberCap, baseMaxNumber)
	if tier == 1 {
		effDiff = minInt(diffCap, baseDifficulty+1)
		effMax = minInt(maxNumCap, maxInt(baseMaxNumber, RiskElevatedMaxNumber))
		stateName = StateElevated
	} else {
		tier = 2
		effDiff = minInt(diffCap, baseDifficulty+2)
		effMax = minInt(maxNumCap, maxInt(baseMaxNumber, RiskHighMaxNumber))
		stateName = StateUnderAttack
	}

	return AutoPilotDecision{
		State:       stateName,
		Tier:        tier,
		Difficulty:  effDiff,
		MaxNumber:   effMax,
		Provider:    effProvider,
		AnomalyRate: anomaly,
		Reason:      reason,
	}
}

// Stats returns a snapshot of tracked sitekeys as of time.Now().UTC(), decaying
// idle sites so /metrics does not report stale elevated or under_attack pressure.
func (a *AutoPilot) Stats() AutoPilotStats {
	return a.StatsAt(time.Now().UTC())
}

// StatsAt returns a point-in-time snapshot of tracked sitekeys as of now, advancing
// idle windows and cooldown recovery timers before reading each site's state.
func (a *AutoPilot) StatsAt(now time.Time) AutoPilotStats {
	out := AutoPilotStats{
		Sites: make(map[string]SitekeySummary),
	}
	if a == nil {
		return out
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNs := now.UnixNano()
	curWin := a.bucketStart(now.Unix())
	for i := range a.shards {
		s := &a.shards[i]
		s.mu.Lock()
		for k, st := range s.entries {
			if nowNs >= st.lastSeenNs {
				a.advanceWindowLocked(st, curWin, nowNs)
				a.updateStateLocked(st, nowNs)
			}
			out.TrackedSitekeys++
			switch st.tier {
			case 1:
				out.ElevatedCount++
			case 2:
				out.UnderAttackCount++
			}
			out.Sites[k] = SitekeySummary{
				State:           tierToState(st.tier),
				Tier:            int(st.tier),
				EWMAAnomalyRate: st.ewmaAnomalyRate,
				EWMARPM:         st.ewmaRPM,
				EWMASolveMs:     st.ewmaSolveMs,
				Reason:          st.reason,
				LastSeen:        time.Unix(0, st.lastSeenNs).UTC(),
			}
		}
		s.mu.Unlock()
	}
	return out
}

func (a *AutoPilot) peekAnomalyRate(sitekey string) float64 {
	s := &a.shards[fnv64a(sitekey)&(autoPilotShardCount-1)]
	s.mu.Lock()
	st, ok := s.entries[sitekey]
	if !ok {
		s.mu.Unlock()
		return 0
	}
	rate := a.reportedAnomalyLocked(st)
	s.mu.Unlock()
	return rate
}

func (a *AutoPilot) bucketStart(unixSec int64) int64 {
	return (unixSec / a.bucketSec) * a.bucketSec
}

// advanceWindowLocked folds completed bucket counters into EWMA metrics whenever
// time moves into a newer bucket.
func (a *AutoPilot) advanceWindowLocked(st *siteTrafficState, curWin int64, nowNs int64) {
	if curWin <= st.windowStartUnix {
		return
	}

	elapsedBuckets := (curWin - st.windowStartUnix) / a.bucketSec
	alpha := a.cfg.Alpha

	// 1. Fold the just-finished bucket into EWMA.
	samples := st.verified + st.rejected + st.rateLimited
	winAnomaly := 0.0
	if samples > 0 {
		winAnomaly = float64(st.rejected+st.rateLimited) / float64(samples)
	}
	winRPM := float64(st.totalEvents) * a.rpmScale

	if st.totalEvents > 0 {
		if !st.hasEWMA {
			st.ewmaRPM = winRPM
			if samples > 0 {
				st.ewmaAnomalyRate = winAnomaly
			}
			st.hasEWMA = true
		} else {
			st.ewmaRPM = alpha*winRPM + (1-alpha)*st.ewmaRPM
			if samples > 0 {
				st.ewmaAnomalyRate = alpha*winAnomaly + (1-alpha)*st.ewmaAnomalyRate
			} else {
				st.ewmaAnomalyRate *= (1 - alpha)
			}
		}
		if st.solveCount > 0 {
			winSolveMs := float64(st.solveMsSum) / float64(st.solveCount)
			if st.ewmaSolveMs == 0 {
				st.ewmaSolveMs = winSolveMs
			} else {
				st.ewmaSolveMs = alpha*winSolveMs + (1-alpha)*st.ewmaSolveMs
			}
		}
	} else if st.hasEWMA {
		// Finished bucket was completely idle: decay EWMA toward zero.
		st.ewmaRPM *= (1 - alpha)
		st.ewmaAnomalyRate *= (1 - alpha)
	}

	// If the finished bucket was calm while escalated and calmSince wasn't started yet,
	// anchor calmSince at the end of that finished bucket.
	// Likewise, if there are one or more completely empty gap buckets after a non-calm
	// bucket, the site has been idle (calm) since the start of the first empty gap bucket.
	gapBuckets := elapsedBuckets - 1
	if st.tier > 0 && st.calmSinceNs == 0 {
		finishedCalm := (samples == 0) || (winAnomaly < a.cfg.RecoveryAnomalyThreshold)
		if finishedCalm || gapBuckets > 0 {
			finishedEndNs := (st.windowStartUnix + a.bucketSec) * int64(time.Second)
			if finishedEndNs > nowNs {
				finishedEndNs = nowNs
			}
			st.calmSinceNs = finishedEndNs
		}
	}

	// 2. Apply exponential decay for any additional completely empty gap buckets.
	if gapBuckets > 0 && st.hasEWMA {
		if gapBuckets > maxDecayGapWindows {
			gapBuckets = maxDecayGapWindows
		}
		decay := math.Pow(1-alpha, float64(gapBuckets))
		st.ewmaRPM *= decay
		st.ewmaAnomalyRate *= decay
	}

	// 3. Reset current bucket counters.
	st.windowStartUnix = curWin
	st.issued = 0
	st.verified = 0
	st.rejected = 0
	st.rateLimited = 0
	st.degraded = 0
	st.agentVerified = 0
	st.totalEvents = 0
	st.solveMsSum = 0
	st.solveCount = 0
}

// updateStateLocked evaluates escalation and auto-recovery cooldown transitions.
func (a *AutoPilot) updateStateLocked(st *siteTrafficState, nowNs int64) {
	curSamples := int(st.verified + st.rejected + st.rateLimited)
	curAnomaly := 0.0
	if curSamples > 0 {
		curAnomaly = float64(st.rejected+st.rateLimited) / float64(curSamples)
	}
	curRPM := float64(st.totalEvents) * a.rpmScale

	// Determine burst spike against established EWMA baseline RPM.
	burstTier := uint8(0)
	if st.hasEWMA && st.ewmaRPM >= a.cfg.BurstBaselineMinRPM && curRPM >= a.cfg.BurstCurrentMinRPM {
		ratio := curRPM / st.ewmaRPM
		if ratio >= a.cfg.UnderAttackBurstMultiplier {
			burstTier = 2
		} else if ratio >= a.cfg.ElevatedBurstMultiplier {
			burstTier = 1
		}
	}

	// Determine anomaly-rate escalation gated by minimum samples.
	anomalyTier := uint8(0)
	effectiveAnomaly := st.ewmaAnomalyRate
	if curSamples > 0 && curAnomaly > effectiveAnomaly {
		effectiveAnomaly = curAnomaly
	}

	if curSamples >= a.cfg.MinSamplesUnderAttack && effectiveAnomaly >= a.cfg.UnderAttackAnomalyThreshold {
		anomalyTier = 2
	} else if curSamples >= a.cfg.MinSamplesElevated && effectiveAnomaly >= a.cfg.ElevatedAnomalyThreshold {
		anomalyTier = 1
	}

	targetTier := anomalyTier
	targetReason := reasonNormal
	if anomalyTier == 2 {
		targetReason = reasonAnomalyUnderAttack
	} else if anomalyTier == 1 {
		targetReason = reasonAnomalyElevated
	}

	if burstTier > targetTier {
		targetTier = burstTier
		if burstTier == 2 {
			targetReason = reasonBurstUnderAttack
		} else {
			targetReason = reasonBurstElevated
		}
	}

	// Escalation path: immediately step up and clear recovery timer.
	if targetTier > st.tier {
		st.tier = targetTier
		st.reason = targetReason
		st.calmSinceNs = 0
		return
	}

	// If still at or above current escalated threat level, stay escalated and reset calm timer.
	if st.tier > 0 && targetTier == st.tier {
		st.reason = targetReason
		st.calmSinceNs = 0
		return
	}

	// Below escalation threshold while escalated: check calm hysteresis for auto-recovery.
	if st.tier > 0 {
		isCalm := burstTier == 0 && (curSamples == 0 || curAnomaly < a.cfg.RecoveryAnomalyThreshold)
		if !isCalm {
			// In the deadband [RecoveryThreshold, ElevatedThreshold): hold tier and reset cooldown.
			st.calmSinceNs = 0
			return
		}
		if st.calmSinceNs == 0 {
			st.calmSinceNs = nowNs
			return
		}
		elapsed := nowNs - st.calmSinceNs
		if elapsed >= a.cooldownNs {
			steps := elapsed / a.cooldownNs
			if steps >= int64(st.tier) {
				st.tier = 0
				st.reason = reasonNormal
				st.calmSinceNs = 0
			} else {
				st.tier -= uint8(steps)
				st.calmSinceNs += steps * a.cooldownNs
				st.reason = reasonCooldownRecoveryHold
			}
		}
		return
	}

	st.reason = reasonNormal
}

func (a *AutoPilot) reportedAnomalyLocked(st *siteTrafficState) float64 {
	curSamples := st.verified + st.rejected + st.rateLimited
	if curSamples == 0 {
		return st.ewmaAnomalyRate
	}
	curAnomaly := float64(st.rejected+st.rateLimited) / float64(curSamples)
	if !st.hasEWMA {
		return curAnomaly
	}
	blended := a.cfg.Alpha*curAnomaly + (1-a.cfg.Alpha)*st.ewmaAnomalyRate
	if curAnomaly > blended && int(curSamples) >= a.cfg.MinSamplesElevated {
		return curAnomaly
	}
	return blended
}

func tierToState(tier uint8) string {
	switch tier {
	case 1:
		return StateElevated
	case 2:
		return StateUnderAttack
	default:
		return StateNormal
	}
}

func evictOldestSitekeyLocked(entries map[string]*siteTrafficState) {
	var oldestKey string
	var oldestNs int64
	first := true
	for k, v := range entries {
		if first || v.lastSeenNs < oldestNs {
			oldestKey = k
			oldestNs = v.lastSeenNs
			first = false
		}
	}
	if !first {
		delete(entries, oldestKey)
	}
}
