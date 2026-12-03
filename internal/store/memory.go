package store

import (
	"context"
	"sync"
	"time"
)

// MemoryStore is a concurrency-safe in-memory replay store with periodic TTL cleanup.
type MemoryStore struct {
	mu      sync.Mutex
	entries map[string]time.Time
	nowFunc func() time.Time
	stopCh  chan struct{}
	once    sync.Once
}

// NewMemoryStore creates an in-memory replay store and starts background eviction.
func NewMemoryStore(cleanupInterval time.Duration) *MemoryStore {
	if cleanupInterval <= 0 {
		cleanupInterval = time.Minute
	}
	m := &MemoryStore{
		entries: make(map[string]time.Time),
		nowFunc: func() time.Time { return time.Now().UTC() },
		stopCh:  make(chan struct{}),
	}
	go m.cleanupLoop(cleanupInterval)
	return m
}

func (m *MemoryStore) Consume(_ context.Context, key string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := m.nowFunc()

	m.mu.Lock()
	defer m.mu.Unlock()

	if exp, exists := m.entries[key]; exists && now.Before(exp) {
		return false, nil
	}
	m.entries[key] = now.Add(ttl)
	return true, nil
}

func (m *MemoryStore) Ping(_ context.Context) error {
	return nil
}

func (m *MemoryStore) Name() string {
	return "memory"
}

func (m *MemoryStore) Close() error {
	m.once.Do(func() {
		close(m.stopCh)
	})
	return nil
}

func (m *MemoryStore) cleanupLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.pruneExpired()
		}
	}
}

func (m *MemoryStore) pruneExpired() {
	now := m.nowFunc()
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, exp := range m.entries {
		if !now.Before(exp) {
			delete(m.entries, k)
		}
	}
}
