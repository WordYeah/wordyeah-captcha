package controlplane

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/config"
)

func boolPtr(b bool) *bool { return &b }

func TestSyncerETag304TamperRejectAndCacheFailSafe(t *testing.T) {
	const (
		syncToken  = "sync-token-test"
		hmacSecret = "sync-hmac-secret-test"
	)

	var (
		mu          sync.Mutex
		mode        = "ok_v1"
		currentETag = `"rev-1"`
		reqCount    atomic.Int32
	)

	snapV1 := SnapshotPayload{
		SchemaVersion: 1,
		Revision:      1,
		GeneratedAt:   "2026-12-03T09:00:00Z",
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:        "wy_pk_alpha",
				Secret:         "wy_sk_alpha",
				Enabled:        boolPtr(true),
				AllowedOrigins: []string{"https://blog.wuyan.org"},
			},
		},
		BlockedOrigins: []string{"https://abuse.invalid"},
		BlockedCIDRs:   []string{"198.51.100.0/24"},
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		if r.URL.Path != "/internal/v1/snapshot" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+syncToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		mu.Lock()
		curMode := mode
		etag := currentETag
		mu.Unlock()

		switch curMode {
		case "ok_v1":
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			raw, _ := json.Marshal(snapV1)
			w.Header().Set("ETag", etag)
			w.Header().Set(SignatureHeader, SignPayload(hmacSecret, raw))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
		case "tampered":
			snapBad := snapV1
			snapBad.Revision = 2
			snapBad.Sitekeys = nil
			raw, _ := json.Marshal(snapBad)
			w.Header().Set("ETag", `"rev-2"`)
			w.Header().Set(SignatureHeader, SignPayload("wrong-secret", raw))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
		case "down":
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer ts.Close()

	cachePath := filepath.Join(t.TempDir(), "snapshot-cache.json")
	var applied atomic.Int32
	syncer, err := NewSyncer(config.ControlPlaneConfig{
		URL:          ts.URL,
		Token:        syncToken,
		HMACSecret:   hmacSecret,
		NodeID:       "node-01",
		SyncInterval: "10s",
		CachePath:    cachePath,
	}, func(*RuntimeState) {
		applied.Add(1)
	})
	if err != nil {
		t.Fatalf("NewSyncer: %v", err)
	}

	// 1. Initial sync succeeds, applies state, and writes local cache file.
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatalf("initial SyncOnce: %v", err)
	}
	if applied.Load() != 1 || syncer.State().Revision != 1 {
		t.Fatalf("expected revision 1 applied once, got rev=%d applied=%d", syncer.State().Revision, applied.Load())
	}

	// 2. Second sync sends If-None-Match and receives 304 Not Modified.
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatalf("304 SyncOnce: %v", err)
	}
	if applied.Load() != 1 {
		t.Fatalf("expected 304 not to re-apply state, got applied=%d", applied.Load())
	}

	// 3. Tampered signature is rejected and existing in-memory state stays intact.
	mu.Lock()
	mode = "tampered"
	mu.Unlock()
	if err := syncer.SyncOnce(context.Background()); err == nil {
		t.Fatalf("expected tampered snapshot to fail verification")
	}
	if len(syncer.State().Sitekeys) != 1 || syncer.State().Revision != 1 {
		t.Fatalf("tampered snapshot corrupted runtime state: %+v", syncer.State())
	}

	// 4. Control plane outage keeps serving in-memory state.
	mu.Lock()
	mode = "down"
	mu.Unlock()
	if err := syncer.SyncOnce(context.Background()); err == nil {
		t.Fatalf("expected 503 outage to return error")
	}
	if len(syncer.State().Sitekeys) != 1 {
		t.Fatalf("outage cleared runtime state")
	}

	// 5. Simulate process restart while control plane is completely unreachable:
	// LoadCache must restore last verified snapshot from disk.
	ts.Close()
	restarted, err := NewSyncer(config.ControlPlaneConfig{
		URL:          ts.URL,
		Token:        syncToken,
		HMACSecret:   hmacSecret,
		NodeID:       "node-01",
		SyncInterval: "10s",
		CachePath:    cachePath,
	}, nil)
	if err != nil {
		t.Fatalf("NewSyncer restart: %v", err)
	}
	restored, err := restarted.LoadCache()
	if err != nil || restored == nil {
		t.Fatalf("LoadCache failed: st=%v err=%v", restored, err)
	}
	if restored.Revision != 1 || len(restored.Sitekeys) != 1 || len(restored.BlockedCIDRs) != 1 {
		t.Fatalf("unexpected restored cache state: %+v", restored)
	}
	if err := restarted.SyncOnce(context.Background()); err == nil {
		t.Fatalf("expected unreachable control plane error")
	}
	if len(restarted.State().Sitekeys) != 1 {
		t.Fatalf("unreachable sync cleared restored cache state")
	}
}

func TestUsageAggregatorConcurrentFlushRetryAndCap(t *testing.T) {
	const (
		syncToken  = "usage-token"
		hmacSecret = "usage-hmac-secret"
	)

	var (
		mu       sync.Mutex
		failNext = 1
		received []UsageBatch
		rawLogs  []string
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

		mu.Lock()
		defer mu.Unlock()
		if failNext > 0 {
			failNext--
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var batch UsageBatch
		if err := json.Unmarshal(body, &batch); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received = append(received, batch)
		rawLogs = append(rawLogs, string(body))
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	agg := NewUsageAggregator(config.ControlPlaneConfig{
		URL:        ts.URL,
		Token:      syncToken,
		HMACSecret: hmacSecret,
		NodeID:     "edge-01",
	})
	agg.retryBackoff = 5 * time.Millisecond
	agg.maxRetries = 3

	tsMin := time.Date(2026, 12, 3, 9, 0, 42, 0, time.UTC)

	// Concurrent increments across goroutines under -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			agg.RecordIssued("wy_pk_abc123", tsMin)
			agg.RecordVerified("wy_pk_abc123", tsMin)
			agg.RecordRejected("wy_pk_abc123", tsMin)
			agg.RecordDegraded("wy_pk_abc123", tsMin)
			agg.RecordRateLimited("wy_pk_abc123", tsMin)
			agg.RecordEscalated("wy_pk_abc123", tsMin)
		}()
	}
	wg.Wait()

	// First attempt returns 502, second succeeds via bounded retry.
	if err := agg.FlushOnce(context.Background()); err != nil {
		t.Fatalf("FlushOnce failed after retry: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 || len(received[0].Buckets) != 1 {
		t.Fatalf("expected 1 batch with 1 bucket, got %+v", received)
	}
	b := received[0].Buckets[0]
	if received[0].NodeID != "edge-01" || b.MinuteUTC != "2026-12-03T09:00:00Z" {
		t.Fatalf("unexpected batch metadata: %+v", received[0])
	}
	if b.Issued != 16 || b.Verified != 16 || b.Rejected != 16 || b.Degraded != 16 || b.RateLimited != 16 || b.Escalated != 16 {
		t.Fatalf("unexpected counters: %+v", b)
	}
	if strings.Contains(rawLogs[0], "ip") || strings.Contains(rawLogs[0], "user_agent") {
		t.Fatalf("usage batch must not include visitor IP or UA fields: %s", rawLogs[0])
	}

	// Verify OOM memory cap evicts oldest buckets when exceeding maxBuckets.
	capped := NewUsageAggregator(config.ControlPlaneConfig{
		URL:    "http://127.0.0.1:1",
		NodeID: "edge-02",
	})
	capped.maxBuckets = 3
	capped.maxRetries = 1
	base := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 6; i++ {
		capped.RecordIssued("wy_pk_cap", base.Add(time.Duration(i)*time.Minute))
	}
	if capped.PendingBuckets() > 3 {
		t.Fatalf("expected pending buckets <= 3, got %d", capped.PendingBuckets())
	}
	// Failed flush requeues within cap without exceeding maxBuckets.
	_ = capped.FlushOnce(context.Background())
	if capped.PendingBuckets() > 3 {
		t.Fatalf("requeue exceeded maxBuckets cap: %d", capped.PendingBuckets())
	}
}
