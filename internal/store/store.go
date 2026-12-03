package store

import (
	"context"
	"time"
)

// ReplayStore provides atomic one-time consumption of challenge tokens
// to prevent replay attacks across concurrent requests and restarts.
type ReplayStore interface {
	// Consume atomically marks key as used for the given ttl.
	// Returns (true, nil) if this call was the first consumer.
	// Returns (false, nil) if key was already consumed and has not expired.
	Consume(ctx context.Context, key string, ttl time.Duration) (bool, error)

	// Ping checks backend health for /readyz.
	Ping(ctx context.Context) error

	// Name returns the store backend label ("memory", "file", or "redis").
	Name() string

	// Close releases underlying resources.
	Close() error
}
