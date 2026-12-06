package controlplane

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/config"
)

func TestUsageAggregatorAvgSolveMsAndClamping(t *testing.T) {
	const (
		syncToken  = "avg-token"
		hmacSecret = "avg-hmac-secret"
	)

	var (
		mu       sync.Mutex
		failOnce = true
		received []UsageBatch
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/v1/usage/batch" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if !VerifySignature(hmacSecret, body, r.Header.Get(SignatureHeader)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if failOnce {
			failOnce = false
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var batch UsageBatch
		if err := json.Unmarshal(body, &batch); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received = append(received, batch)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	agg := NewUsageAggregator(config.ControlPlaneConfig{
		URL:        ts.URL,
		Token:      syncToken,
		HMACSecret: hmacSecret,
		NodeID:     "cn-edge-01",
		Region:     "cn",
	})
	agg.retryBackoff = 5 * time.Millisecond
	agg.maxRetries = 2

	tsMin := time.Date(2026, 12, 4, 8, 15, 10, 0, time.UTC)

	// Samples: -200 -> 0, 500 -> 500, 1500 -> 1500, 999999 -> 60000
	// Expected average: (0 + 500 + 1500 + 60000) / 4 = 15500
	agg.RecordVerifiedWithSolveMs("wy_pk_solve", tsMin, -200)
	agg.RecordVerifiedWithSolveMs("wy_pk_solve", tsMin, 500)
	agg.RecordVerifiedWithSolveMs("wy_pk_solve", tsMin, 1500)
	agg.RecordVerifiedWithSolveMs("wy_pk_solve", tsMin, 999999)

	// First attempt fails with 502 and requeues; retry succeeds preserving AvgSolveMs.
	if err := agg.FlushOnce(context.Background()); err != nil {
		t.Fatalf("FlushOnce failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 || len(received[0].Buckets) != 1 {
		t.Fatalf("expected 1 batch with 1 bucket, got %+v", received)
	}
	b := received[0].Buckets[0]
	if b.Verified != 4 {
		t.Fatalf("expected verified=4, got %d", b.Verified)
	}
	if b.AvgSolveMs != 15500 {
		t.Fatalf("expected avg_solve_ms=15500, got %d", b.AvgSolveMs)
	}
}

func TestUsageAggregatorIdleHeartbeat(t *testing.T) {
	const (
		syncToken  = "hb-token"
		hmacSecret = "hb-hmac-secret"
	)

	var (
		mu       sync.Mutex
		received []UsageBatch
		rawPayld []string
		nodeHdrs []string
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/v1/usage/batch" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+syncToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if !VerifySignature(hmacSecret, body, r.Header.Get(SignatureHeader)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var batch UsageBatch
		if err := json.Unmarshal(body, &batch); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, batch)
		rawPayld = append(rawPayld, string(body))
		nodeHdrs = append(nodeHdrs, r.Header.Get("X-WordYeah-Node-ID"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	baseNow := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	agg := NewUsageAggregator(config.ControlPlaneConfig{
		URL:        ts.URL,
		Token:      syncToken,
		HMACSecret: hmacSecret,
		NodeID:     "captcha.wuyan.org",
		Region:     "global",
	})
	agg.startedAt = baseNow
	agg.nowFunc = func() time.Time { return baseNow.Add(125 * time.Second) }
	agg.SetNodeMeta("global", "v1.4.2")
	agg.SetRevisionProvider(func() int64 { return 42 })

	// Zero traffic recorded: FlushOnce must still send an empty-buckets heartbeat POST.
	if err := agg.FlushOnce(context.Background()); err != nil {
		t.Fatalf("idle heartbeat FlushOnce failed: %v", err)
	}

	mu.Lock()
	if len(received) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 idle heartbeat batch, got %d", len(received))
	}
	hb := received[0]
	raw := rawPayld[0]
	hdr := nodeHdrs[0]
	mu.Unlock()

	if hb.NodeID != "captcha.wuyan.org" || hdr != "captcha.wuyan.org" {
		t.Fatalf("unexpected node_id=%q header=%q", hb.NodeID, hdr)
	}
	if hb.Region != "global" || hb.Version != "v1.4.2" {
		t.Fatalf("unexpected metadata: region=%q version=%q", hb.Region, hb.Version)
	}
	if hb.UptimeSeconds != 125 || hb.SnapshotRevision != 42 {
		t.Fatalf("unexpected uptime=%d revision=%d", hb.UptimeSeconds, hb.SnapshotRevision)
	}
	if hb.Buckets == nil || len(hb.Buckets) != 0 {
		t.Fatalf("expected empty non-nil buckets slice, got %#v (raw=%s)", hb.Buckets, raw)
	}

	// Verify periodic Start loop also fires idle heartbeats without traffic.
	agg.flushInterval = 15 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agg.Start(ctx)

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		count := len(received)
		mu.Unlock()
		if count >= 2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	finalCount := len(received)
	mu.Unlock()
	t.Fatalf("expected periodic Start loop to emit idle heartbeat, total received=%d", finalCount)
}

func TestUsageAggregatorAgentVerifiedAndSolveAnomaly(t *testing.T) {
	const (
		syncToken  = "agent-telemetry-token"
		hmacSecret = "agent-telemetry-hmac-secret"
	)

	var (
		mu        sync.Mutex
		failOnce  = true
		received  []UsageBatch
		rawBodies []string
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/v1/usage/batch" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if !VerifySignature(hmacSecret, body, r.Header.Get(SignatureHeader)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if failOnce {
			failOnce = false
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var batch UsageBatch
		if err := json.Unmarshal(body, &batch); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received = append(received, batch)
		rawBodies = append(rawBodies, string(body))
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	fixedNow := time.Date(2026, 12, 6, 4, 30, 15, 0, time.UTC)
	agg := NewUsageAggregator(config.ControlPlaneConfig{
		URL:        ts.URL,
		Token:      syncToken,
		HMACSecret: hmacSecret,
		NodeID:     "hk2-edge-01",
		Region:     "global",
	})
	agg.nowFunc = func() time.Time { return fixedNow }
	agg.retryBackoff = 5 * time.Millisecond
	agg.maxRetries = 2

	// Concurrent agent_verified & solve_anomaly increments, plus a bucket that ONLY has agent_verified.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			agg.RecordAgentVerified("wy_pk_agent_only")
			agg.RecordAgentVerified("wy_pk_mixed")
			agg.RecordSolveAnomaly("wy_pk_mixed")
		}()
	}
	wg.Wait()
	agg.RecordIssued("wy_pk_human_only", fixedNow)

	// Force a failed flush first (maxRetries=1) so requeue preservation of AgentVerified/SolveAnomaly is exercised!
	agg.maxRetries = 1
	if err := agg.FlushOnce(context.Background()); err == nil {
		t.Fatalf("expected initial 503 flush failure to test requeue")
	}
	agg.RecordAgentVerified("wy_pk_mixed")

	// Second FlushOnce succeeds and delivers merged counts.
	if err := agg.FlushOnce(context.Background()); err != nil {
		t.Fatalf("second FlushOnce failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 || len(received[0].Buckets) != 3 {
		t.Fatalf("expected 1 batch with 3 buckets, got %+v", received)
	}

	bySitekey := make(map[string]UsageBucket, 3)
	for _, b := range received[0].Buckets {
		bySitekey[b.Sitekey] = b
	}

	agentOnly := bySitekey["wy_pk_agent_only"]
	if agentOnly.AgentVerified != 10 || agentOnly.SolveAnomaly != 0 || agentOnly.Issued != 0 {
		t.Fatalf("unexpected wy_pk_agent_only bucket: %+v", agentOnly)
	}

	mixed := bySitekey["wy_pk_mixed"]
	if mixed.AgentVerified != 11 || mixed.SolveAnomaly != 10 {
		t.Fatalf("unexpected wy_pk_mixed bucket after requeue+merge: %+v", mixed)
	}

	humanOnly := bySitekey["wy_pk_human_only"]
	if humanOnly.Issued != 1 || humanOnly.AgentVerified != 0 || humanOnly.SolveAnomaly != 0 {
		t.Fatalf("unexpected wy_pk_human_only bucket: %+v", humanOnly)
	}

	// Verify omitempty omits zero agent_verified / solve_anomaly on human_only bucket while serializing non-zero keys.
	humanJSON, _ := json.Marshal(humanOnly)
	if string(humanJSON) == "" || jsonContainsKey(humanJSON, "agent_verified") || jsonContainsKey(humanJSON, "solve_anomaly") {
		t.Fatalf("expected omitempty to omit zero agent_verified/solve_anomaly, got %s", string(humanJSON))
	}
	mixedJSON, _ := json.Marshal(mixed)
	if !jsonContainsKey(mixedJSON, "agent_verified") || !jsonContainsKey(mixedJSON, "solve_anomaly") {
		t.Fatalf("expected non-zero agent_verified/solve_anomaly in JSON, got %s", string(mixedJSON))
	}
}

func jsonContainsKey(raw []byte, key string) bool {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return false
	}
	_, ok := m[key]
	return ok
}
