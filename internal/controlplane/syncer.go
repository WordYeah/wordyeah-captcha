package controlplane

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/config"
)

const defaultHTTPTimeout = 5 * time.Second

// Syncer periodically pulls signed snapshots from the control plane and applies
// them atomically without ever clearing valid state on failure.
type Syncer struct {
	cfg      config.ControlPlaneConfig
	interval time.Duration
	client   *http.Client
	state    atomic.Pointer[RuntimeState]
	onApply  func(*RuntimeState)

	etagMu sync.Mutex
	etag   string
}

// NewSyncer constructs a snapshot Syncer for the given control-plane configuration.
func NewSyncer(cfg config.ControlPlaneConfig, onApply func(*RuntimeState)) (*Syncer, error) {
	if !cfg.Enabled() {
		return nil, errors.New("control_plane.url is required")
	}
	interval, err := cfg.SyncDuration()
	if err != nil {
		return nil, err
	}
	return &Syncer{
		cfg:      cfg,
		interval: interval,
		client:   &http.Client{Timeout: defaultHTTPTimeout},
		onApply:  onApply,
	}, nil
}

// State returns the most recently applied valid RuntimeState, or nil if none yet.
func (s *Syncer) State() *RuntimeState {
	return s.state.Load()
}

// LoadCache attempts to restore the last verified snapshot from cfg.CachePath.
func (s *Syncer) LoadCache() (*RuntimeState, error) {
	if strings.TrimSpace(s.cfg.CachePath) == "" {
		return nil, nil
	}
	st, err := LoadCacheFile(s.cfg.CachePath)
	if err != nil {
		return nil, err
	}
	s.applyState(st)
	return st, nil
}

// SyncOnce fetches /internal/v1/snapshot once, verifies HMAC-SHA256, and swaps
// the runtime state atomically on 200 OK. Returns nil on 304 Not Modified.
func (s *Syncer) SyncOnce(ctx context.Context) error {
	endpoint := strings.TrimRight(s.cfg.URL, "/") + "/internal/v1/snapshot"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build snapshot request: %w", err)
	}
	if s.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.cfg.Token)
	}
	if s.cfg.NodeID != "" {
		req.Header.Set("X-WordYeah-Node-ID", s.cfg.NodeID)
	}
	if etag := s.getETag(); etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch snapshot: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected snapshot status: %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSnapshotBytes+1))
	if err != nil {
		return fmt.Errorf("read snapshot body: %w", err)
	}
	if len(raw) > maxSnapshotBytes {
		return errors.New("snapshot payload exceeds size limit")
	}

	sigHeader := resp.Header.Get(SignatureHeader)
	if !VerifySignature(s.cfg.HMACSecret, raw, sigHeader) {
		return errors.New("invalid snapshot signature")
	}

	st, err := ParseSnapshot(raw)
	if err != nil {
		return err
	}

	s.applyState(st)
	if etag := strings.TrimSpace(resp.Header.Get("ETag")); etag != "" {
		s.setETag(etag)
	}
	if s.cfg.CachePath != "" {
		if err := SaveCacheAtomic(s.cfg.CachePath, raw); err != nil {
			log.Printf("wordyeah-captcha: control-plane cache write warning: %v", err)
		}
	}
	return nil
}

// Start runs the periodic sync loop in a background goroutine until ctx is canceled.
func (s *Syncer) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				reqCtx, cancel := context.WithTimeout(ctx, defaultHTTPTimeout)
				err := s.SyncOnce(reqCtx)
				cancel()
				if err != nil && ctx.Err() == nil {
					log.Printf("wordyeah-captcha: control-plane sync failed (keeping cached state): %v", err)
				}
			}
		}
	}()
}

func (s *Syncer) applyState(st *RuntimeState) {
	s.state.Store(st)
	if s.onApply != nil {
		s.onApply(st)
	}
}

func (s *Syncer) getETag() string {
	s.etagMu.Lock()
	defer s.etagMu.Unlock()
	return s.etag
}

func (s *Syncer) setETag(etag string) {
	s.etagMu.Lock()
	s.etag = etag
	s.etagMu.Unlock()
}
