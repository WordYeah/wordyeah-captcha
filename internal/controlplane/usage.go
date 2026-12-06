package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/config"
)

const (
	defaultMaxUsageBuckets  = 10000
	defaultUsageMaxRetries  = 3
	defaultUsageBackoff     = 200 * time.Millisecond
	defaultUsageFlushPeriod = 30 * time.Second
	maxSolveMs              = int64(60000)
)

// UsageBucket holds integer-only minute-aggregated counts for a single sitekey.
// Visitor IPs, User-Agents, and form payloads are never recorded.
type UsageBucket struct {
	Sitekey       string `json:"sitekey"`
	MinuteUTC     string `json:"minute_utc"`
	Issued        int64  `json:"issued"`
	Verified      int64  `json:"verified"`
	Rejected      int64  `json:"rejected"`
	Degraded      int64  `json:"degraded"`
	RateLimited   int64  `json:"rate_limited"`
	Escalated     int64  `json:"escalated"`
	AvgSolveMs    int64  `json:"avg_solve_ms,omitempty"`
	AgentVerified int64  `json:"agent_verified,omitempty"`
	SolveAnomaly  int64  `json:"solve_anomaly,omitempty"`
}

// UsageBatch matches the POST /internal/v1/usage/batch wire contract.
// When Buckets is empty, the payload acts as a signed liveness heartbeat.
type UsageBatch struct {
	NodeID           string        `json:"node_id"`
	Region           string        `json:"region,omitempty"`
	Version          string        `json:"version,omitempty"`
	UptimeSeconds    int64         `json:"uptime_seconds,omitempty"`
	SnapshotRevision int64         `json:"snapshot_revision,omitempty"`
	SentAt           string        `json:"sent_at"`
	Buckets          []UsageBucket `json:"buckets"`
}

type usageKey struct {
	sitekey    string
	minuteUnix int64
}

type atomicBucket struct {
	issued        atomic.Int64
	verified      atomic.Int64
	rejected      atomic.Int64
	degraded      atomic.Int64
	rateLimited   atomic.Int64
	escalated     atomic.Int64
	solveMsSum    atomic.Int64
	solveMsCount  atomic.Int64
	agentVerified atomic.Int64
	solveAnomaly  atomic.Int64
}

// UsageAggregator accumulates minute-level integer metrics per sitekey in memory
// and flushes signed batches (or empty-bucket heartbeats during idle periods)
// to the control plane with bounded retries and memory cap.
type UsageAggregator struct {
	cfg           config.ControlPlaneConfig
	client        *http.Client
	flushInterval time.Duration
	maxBuckets    int
	maxRetries    int
	retryBackoff  time.Duration
	nowFunc       func() time.Time
	startedAt     time.Time

	metaMu     sync.RWMutex
	region     string
	version    string
	revisionFn func() int64

	mu      sync.RWMutex
	buckets map[usageKey]*atomicBucket
}

// NewUsageAggregator constructs a UsageAggregator for the given control-plane config.
func NewUsageAggregator(cfg config.ControlPlaneConfig) *UsageAggregator {
	flushInterval := defaultUsageFlushPeriod
	if d, err := cfg.SyncDuration(); err == nil && d > 0 {
		flushInterval = d
	}
	now := time.Now().UTC()
	return &UsageAggregator{
		cfg:           cfg,
		client:        &http.Client{Timeout: defaultHTTPTimeout},
		flushInterval: flushInterval,
		maxBuckets:    defaultMaxUsageBuckets,
		maxRetries:    defaultUsageMaxRetries,
		retryBackoff:  defaultUsageBackoff,
		nowFunc:       func() time.Time { return time.Now().UTC() },
		startedAt:     now,
		region:        strings.TrimSpace(cfg.Region),
		buckets:       make(map[usageKey]*atomicBucket),
	}
}

// SetNodeMeta configures optional region and version metadata included in usage/heartbeat batches.
func (u *UsageAggregator) SetNodeMeta(region, version string) {
	u.metaMu.Lock()
	defer u.metaMu.Unlock()
	if trimmed := strings.TrimSpace(region); trimmed != "" {
		u.region = trimmed
	}
	if trimmed := strings.TrimSpace(version); trimmed != "" {
		u.version = trimmed
	}
}

// SetRevisionProvider attaches a callback returning the currently applied snapshot revision.
func (u *UsageAggregator) SetRevisionProvider(fn func() int64) {
	u.metaMu.Lock()
	defer u.metaMu.Unlock()
	u.revisionFn = fn
}

// RecordIssued increments the issued counter for (sitekey, minute_utc).
func (u *UsageAggregator) RecordIssued(sitekey string, now time.Time) {
	if b := u.getOrCreate(sitekey, now); b != nil {
		b.issued.Add(1)
	}
}

// RecordVerified increments the verified counter for (sitekey, minute_utc).
func (u *UsageAggregator) RecordVerified(sitekey string, now time.Time) {
	if b := u.getOrCreate(sitekey, now); b != nil {
		b.verified.Add(1)
	}
}

// RecordVerifiedWithSolveMs increments the verified counter and accumulates
// solve duration (clamped to [0, 60000] ms) for (sitekey, minute_utc).
func (u *UsageAggregator) RecordVerifiedWithSolveMs(sitekey string, now time.Time, solveMs int64) {
	if b := u.getOrCreate(sitekey, now); b != nil {
		b.verified.Add(1)
		clamped := clampSolveMs(solveMs)
		b.solveMsSum.Add(clamped)
		b.solveMsCount.Add(1)
	}
}

// RecordRejected increments the rejected counter for (sitekey, minute_utc).
func (u *UsageAggregator) RecordRejected(sitekey string, now time.Time) {
	if b := u.getOrCreate(sitekey, now); b != nil {
		b.rejected.Add(1)
	}
}

// RecordDegraded increments the degraded counter for (sitekey, minute_utc).
func (u *UsageAggregator) RecordDegraded(sitekey string, now time.Time) {
	if b := u.getOrCreate(sitekey, now); b != nil {
		b.degraded.Add(1)
	}
}

// RecordRateLimited increments the rate_limited counter for (sitekey, minute_utc).
func (u *UsageAggregator) RecordRateLimited(sitekey string, now time.Time) {
	if b := u.getOrCreate(sitekey, now); b != nil {
		b.rateLimited.Add(1)
	}
}

// RecordEscalated increments the escalated counter for (sitekey, minute_utc).
func (u *UsageAggregator) RecordEscalated(sitekey string, now time.Time) {
	if b := u.getOrCreate(sitekey, now); b != nil {
		b.escalated.Add(1)
	}
}

// RecordAgentVerified increments the agent_verified counter for sitekey at the current aggregator time.
func (u *UsageAggregator) RecordAgentVerified(sitekey string) {
	u.RecordAgentVerifiedAt(sitekey, u.currentNow())
}

// RecordAgentVerifiedAt increments the agent_verified counter for (sitekey, minute_utc).
func (u *UsageAggregator) RecordAgentVerifiedAt(sitekey string, now time.Time) {
	if b := u.getOrCreate(sitekey, now); b != nil {
		b.agentVerified.Add(1)
	}
}

// RecordSolveAnomaly increments the solve_anomaly counter for sitekey at the current aggregator time.
func (u *UsageAggregator) RecordSolveAnomaly(sitekey string) {
	u.RecordSolveAnomalyAt(sitekey, u.currentNow())
}

// RecordSolveAnomalyAt increments the solve_anomaly counter for (sitekey, minute_utc).
func (u *UsageAggregator) RecordSolveAnomalyAt(sitekey string, now time.Time) {
	if b := u.getOrCreate(sitekey, now); b != nil {
		b.solveAnomaly.Add(1)
	}
}

func (u *UsageAggregator) currentNow() time.Time {
	if u != nil && u.nowFunc != nil {
		return u.nowFunc().UTC()
	}
	return time.Now().UTC()
}

// PendingBuckets returns the number of active minute buckets buffered in memory.
func (u *UsageAggregator) PendingBuckets() int {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return len(u.buckets)
}

func (u *UsageAggregator) getOrCreate(sitekey string, now time.Time) *atomicBucket {
	if u == nil {
		return nil
	}
	sitekey = strings.TrimSpace(sitekey)
	if sitekey == "" {
		return nil
	}
	key := usageKey{
		sitekey:    sitekey,
		minuteUnix: now.UTC().Truncate(time.Minute).Unix(),
	}

	u.mu.RLock()
	b, ok := u.buckets[key]
	u.mu.RUnlock()
	if ok {
		return b
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if b, ok = u.buckets[key]; ok {
		return b
	}
	if u.maxBuckets > 0 && len(u.buckets) >= u.maxBuckets {
		u.evictOldestLocked(len(u.buckets) - u.maxBuckets + 1)
	}
	b = &atomicBucket{}
	u.buckets[key] = b
	return b
}

// FlushOnce drains buffered minute buckets and posts them to /internal/v1/usage/batch.
// Even when no buckets are buffered (idle period), a signed empty-bucket heartbeat is
// posted so the control plane keeps the node marked online.
// On failure after bounded retries, unsent counts are merged back within maxBuckets.
func (u *UsageAggregator) FlushOnce(ctx context.Context) error {
	drained := u.drainBuckets()
	if drained == nil {
		drained = make([]UsageBucket, 0)
	}

	now := u.nowFunc().UTC()
	uptimeSec := int64(now.Sub(u.startedAt).Seconds())
	if uptimeSec < 0 {
		uptimeSec = 0
	}

	u.metaMu.RLock()
	region := u.region
	version := u.version
	revFn := u.revisionFn
	u.metaMu.RUnlock()

	var snapshotRev int64
	if revFn != nil {
		snapshotRev = revFn()
	}

	batch := UsageBatch{
		NodeID:           u.cfg.NodeID,
		Region:           region,
		Version:          version,
		UptimeSeconds:    uptimeSec,
		SnapshotRevision: snapshotRev,
		SentAt:           now.Format(time.RFC3339),
		Buckets:          drained,
	}
	payload, err := json.Marshal(batch)
	if err != nil {
		if len(drained) > 0 {
			u.requeue(drained)
		}
		return fmt.Errorf("marshal usage batch: %w", err)
	}

	endpoint := strings.TrimRight(u.cfg.URL, "/") + "/internal/v1/usage/batch"
	attempts := u.maxRetries
	if attempts <= 0 {
		attempts = 1
	}

	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			backoff := u.retryBackoff * time.Duration(1<<(attempt-1))
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				if len(drained) > 0 {
					u.requeue(drained)
				}
				return ctx.Err()
			case <-timer.C:
			}
		}
		if err := u.postBatch(ctx, endpoint, payload); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}

	if len(drained) > 0 {
		u.requeue(drained)
	}
	return lastErr
}

// Start runs the periodic flush loop in a background goroutine until ctx is canceled.
func (u *UsageAggregator) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(u.flushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				reqCtx, cancel := context.WithTimeout(ctx, defaultHTTPTimeout*2)
				err := u.FlushOnce(reqCtx)
				cancel()
				if err != nil && ctx.Err() == nil {
					log.Printf("wordyeah-captcha: usage flush failed (buffered for retry): %v", err)
				}
			}
		}
	}()
}

func (u *UsageAggregator) postBatch(ctx context.Context, endpoint string, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build usage request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if u.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+u.cfg.Token)
	}
	if u.cfg.NodeID != "" {
		req.Header.Set("X-WordYeah-Node-ID", u.cfg.NodeID)
	}
	if u.cfg.HMACSecret != "" {
		req.Header.Set(SignatureHeader, SignPayload(u.cfg.HMACSecret, payload))
	}

	resp, err := u.client.Do(req)
	if err != nil {
		return fmt.Errorf("post usage batch: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected usage batch status: %d", resp.StatusCode)
	}
	return nil
}

func (u *UsageAggregator) drainBuckets() []UsageBucket {
	u.mu.Lock()
	if len(u.buckets) == 0 {
		u.mu.Unlock()
		return nil
	}
	old := u.buckets
	u.buckets = make(map[usageKey]*atomicBucket)
	u.mu.Unlock()

	out := make([]UsageBucket, 0, len(old))
	for k, c := range old {
		var avgSolveMs int64
		if cnt := c.solveMsCount.Load(); cnt > 0 {
			avgSolveMs = c.solveMsSum.Load() / cnt
		}
		b := UsageBucket{
			Sitekey:       k.sitekey,
			MinuteUTC:     time.Unix(k.minuteUnix, 0).UTC().Format(time.RFC3339),
			Issued:        c.issued.Load(),
			Verified:      c.verified.Load(),
			Rejected:      c.rejected.Load(),
			Degraded:      c.degraded.Load(),
			RateLimited:   c.rateLimited.Load(),
			Escalated:     c.escalated.Load(),
			AvgSolveMs:    avgSolveMs,
			AgentVerified: c.agentVerified.Load(),
			SolveAnomaly:  c.solveAnomaly.Load(),
		}
		if b.Issued == 0 && b.Verified == 0 && b.Rejected == 0 &&
			b.Degraded == 0 && b.RateLimited == 0 && b.Escalated == 0 &&
			b.AgentVerified == 0 && b.SolveAnomaly == 0 {
			continue
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MinuteUTC != out[j].MinuteUTC {
			return out[i].MinuteUTC < out[j].MinuteUTC
		}
		return out[i].Sitekey < out[j].Sitekey
	})
	return out
}

func (u *UsageAggregator) requeue(failed []UsageBucket) {
	u.mu.Lock()
	defer u.mu.Unlock()

	for _, b := range failed {
		ts, err := time.Parse(time.RFC3339, b.MinuteUTC)
		if err != nil {
			continue
		}
		key := usageKey{
			sitekey:    b.Sitekey,
			minuteUnix: ts.UTC().Truncate(time.Minute).Unix(),
		}
		c, ok := u.buckets[key]
		if !ok {
			if u.maxBuckets > 0 && len(u.buckets) >= u.maxBuckets {
				u.evictOldestLocked(len(u.buckets) - u.maxBuckets + 1)
			}
			c = &atomicBucket{}
			u.buckets[key] = c
		}
		c.issued.Add(b.Issued)
		c.verified.Add(b.Verified)
		c.rejected.Add(b.Rejected)
		c.degraded.Add(b.Degraded)
		c.rateLimited.Add(b.RateLimited)
		c.escalated.Add(b.Escalated)
		c.agentVerified.Add(b.AgentVerified)
		c.solveAnomaly.Add(b.SolveAnomaly)
		if b.AvgSolveMs > 0 && b.Verified > 0 {
			c.solveMsSum.Add(b.AvgSolveMs * b.Verified)
			c.solveMsCount.Add(b.Verified)
		}
	}
}

func (u *UsageAggregator) evictOldestLocked(count int) {
	if count <= 0 || len(u.buckets) == 0 {
		return
	}
	keys := make([]usageKey, 0, len(u.buckets))
	for k := range u.buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].minuteUnix != keys[j].minuteUnix {
			return keys[i].minuteUnix < keys[j].minuteUnix
		}
		return keys[i].sitekey < keys[j].sitekey
	})
	if count > len(keys) {
		count = len(keys)
	}
	for i := 0; i < count; i++ {
		delete(u.buckets, keys[i])
	}
}

func clampSolveMs(ms int64) int64 {
	if ms < 0 {
		return 0
	}
	if ms > maxSolveMs {
		return maxSolveMs
	}
	return ms
}
