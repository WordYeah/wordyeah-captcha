package store

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"
)

const defaultResilientCooldown = 30 * time.Second

// ResilientStore wraps a primary ReplayStore (e.g. RedisStore) with an
// automatic circuit-breaker fallback to a local ReplayStore (FileStore or
// MemoryStore) so primary outages never fail verification requests.
type ResilientStore struct {
	primary  ReplayStore
	fallback ReplayStore
	cooldown time.Duration
	nowFunc  func() time.Time

	mu            sync.Mutex
	degraded      bool
	openUntil     time.Time
	probeInFlight bool
}

// NewResilientStore returns a ReplayStore that fails over from primary to
// fallback for cooldown whenever primary returns an error, then probes primary
// again once cooldown elapses.
func NewResilientStore(primary, fallback ReplayStore, cooldown time.Duration) *ResilientStore {
	if cooldown <= 0 {
		cooldown = defaultResilientCooldown
	}
	return &ResilientStore{
		primary:  primary,
		fallback: fallback,
		cooldown: cooldown,
		nowFunc:  func() time.Time { return time.Now().UTC() },
	}
}

// Consume attempts atomic one-time consumption on the primary store when
// healthy, failing over directly to the fallback store if primary errors or
// while the circuit breaker is open.
func (r *ResilientStore) Consume(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if r.primary == nil {
		if r.fallback == nil {
			return false, errors.New("resilient store has no configured backend")
		}
		return r.fallback.Consume(ctx, key, ttl)
	}

	r.mu.Lock()
	if r.degraded {
		now := r.nowFunc()
		if now.Before(r.openUntil) || r.probeInFlight {
			r.mu.Unlock()
			return r.consumeFallback(ctx, key, ttl)
		}
		// Cooldown expired: allow one half-open probe against primary.
		r.probeInFlight = true
		r.mu.Unlock()

		ok, err := r.primary.Consume(ctx, key, ttl)

		r.mu.Lock()
		r.probeInFlight = false
		if err == nil {
			r.degraded = false
			r.openUntil = time.Time{}
			r.mu.Unlock()
			log.Printf("wordyeah-captcha: replay store %s recovered; closing circuit breaker", r.primary.Name())
			return ok, nil
		}
		r.openUntil = r.nowFunc().Add(r.cooldown)
		r.mu.Unlock()
		log.Printf("wordyeah-captcha: replay store %s probe failed (%v); continuing fallback to %s for %s",
			r.primary.Name(), err, r.fallbackName(), r.cooldown)
		return r.consumeFallback(ctx, key, ttl)
	}
	r.mu.Unlock()

	ok, err := r.primary.Consume(ctx, key, ttl)
	if err == nil {
		return ok, nil
	}

	r.mu.Lock()
	wasDegraded := r.degraded
	r.degraded = true
	r.openUntil = r.nowFunc().Add(r.cooldown)
	r.mu.Unlock()
	if !wasDegraded {
		log.Printf("wordyeah-captcha: replay store %s failed (%v); falling back to %s for %s",
			r.primary.Name(), err, r.fallbackName(), r.cooldown)
	}
	return r.consumeFallback(ctx, key, ttl)
}

func (r *ResilientStore) consumeFallback(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if r.fallback == nil {
		return false, errors.New("resilient store fallback is nil")
	}
	return r.fallback.Consume(ctx, key, ttl)
}

// Ping reports ready if the active backend (primary when healthy, or fallback
// when degraded) is healthy.
func (r *ResilientStore) Ping(ctx context.Context) error {
	if r.primary == nil {
		if r.fallback == nil {
			return errors.New("resilient store has no configured backend")
		}
		return r.fallback.Ping(ctx)
	}

	r.mu.Lock()
	open := r.degraded && r.nowFunc().Before(r.openUntil)
	r.mu.Unlock()

	if open && r.fallback != nil {
		return r.fallback.Ping(ctx)
	}
	if err := r.primary.Ping(ctx); err != nil {
		if r.fallback != nil {
			return r.fallback.Ping(ctx)
		}
		return err
	}
	return nil
}

// Name returns primary.Name() when healthy, or primary+fallback(fallback)
// when degraded.
func (r *ResilientStore) Name() string {
	if r.primary == nil {
		return r.fallbackName()
	}
	r.mu.Lock()
	degraded := r.degraded
	r.mu.Unlock()
	if !degraded || r.fallback == nil {
		return r.primary.Name()
	}
	return r.primary.Name() + "+fallback(" + r.fallback.Name() + ")"
}

// Close closes both primary and fallback stores.
func (r *ResilientStore) Close() error {
	var errs []error
	if r.primary != nil {
		if err := r.primary.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if r.fallback != nil {
		if err := r.fallback.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r *ResilientStore) fallbackName() string {
	if r.fallback == nil {
		return "none"
	}
	return r.fallback.Name()
}
