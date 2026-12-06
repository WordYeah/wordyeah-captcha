package adaptive

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	feedbackShardCount  = 16
	maxPrefixes         = 8192
	maxPrefixesPerShard = maxPrefixes / feedbackShardCount

	MinFeedbackWeight = 1
	MaxFeedbackWeight = 50

	MinFeedbackTTL = time.Minute
	MaxFeedbackTTL = 24 * time.Hour

	minIPv4PrefixBits = 24
	maxIPv4PrefixBits = 32
	minIPv6PrefixBits = 48
	maxIPv6PrefixBits = 128
)

// ErrInvalidFeedbackPrefix indicates an unparseable or overly broad CIDR block.
var ErrInvalidFeedbackPrefix = errors.New("invalid or overly broad feedback prefix")

// subnetKey stores strictly masked network prefix bits (/24 for IPv4, /64 for IPv6).
// Host bits and interface identifiers are stripped prior to construction so raw
// visitor IPs are never retained in memory.
type subnetKey struct {
	hi  uint64
	ver uint8
}

type feedbackEntry struct {
	expiresAt int64
	seq       uint64
	weight    uint8
}

type feedbackShard struct {
	mu      sync.RWMutex
	count   atomic.Uint32
	entries map[subnetKey]feedbackEntry
}

// FeedbackStore is a 16-shard lock-striped, OOM-proof store of temporary
// subnet-level (/24 IPv4, /64 IPv6) risk boosts fed by downstream content-safety
// signals and solve-speed anomaly detection.
type FeedbackStore struct {
	shards [feedbackShardCount]feedbackShard
	seq    atomic.Uint64
}

// NewFeedbackStore constructs an initialized 16-shard FeedbackStore capped at 8,192 prefixes.
func NewFeedbackStore() *FeedbackStore {
	fs := &FeedbackStore{}
	for i := range fs.shards {
		fs.shards[i].entries = make(map[subnetKey]feedbackEntry, 32)
	}
	return fs
}

// NormalizeFeedbackPrefix validates that prefix is within /24../32 for IPv4 or
// /48../128 for IPv6 (rejecting /0 or giant supernets) and normalizes it to a
// masked /24 (IPv4) or /64 (IPv6) prefix.
func NormalizeFeedbackPrefix(prefix netip.Prefix) (netip.Prefix, error) {
	if !prefix.IsValid() {
		return netip.Prefix{}, ErrInvalidFeedbackPrefix
	}
	addr := prefix.Addr()
	bits := prefix.Bits()
	if addr.Is4In6() {
		addr = addr.Unmap()
		bits -= 96
	}
	addr = addr.WithZone("")
	if addr.Is4() {
		if bits < minIPv4PrefixBits || bits > maxIPv4PrefixBits {
			return netip.Prefix{}, ErrInvalidFeedbackPrefix
		}
		return netip.PrefixFrom(addr, 24).Masked(), nil
	}
	if bits < minIPv6PrefixBits || bits > maxIPv6PrefixBits {
		return netip.Prefix{}, ErrInvalidFeedbackPrefix
	}
	return netip.PrefixFrom(addr, 64).Masked(), nil
}

// RecordPrefix validates and masks prefix to /24 (IPv4) or /64 (IPv6), clamps
// weight to 1..50 and ttl to 1m..24h, and records or accumulates (capped at 50)
// the subnet risk boost.
func (f *FeedbackStore) RecordPrefix(prefix netip.Prefix, weight int, ttl time.Duration, now time.Time) error {
	if f == nil {
		return errors.New("nil feedback store")
	}
	norm, err := NormalizeFeedbackPrefix(prefix)
	if err != nil {
		return err
	}
	f.recordNormalizedAddr(norm.Addr(), weight, ttl, now)
	return nil
}

// RecordIP masks addr to /24 (IPv4) or /64 (IPv6) and records a temporary
// risk boost with weight clamped to 1..50 and ttl clamped to 1m..24h.
func (f *FeedbackStore) RecordIP(addr netip.Addr, weight int, ttl time.Duration, now time.Time) {
	if f == nil || !addr.IsValid() {
		return
	}
	f.recordNormalizedAddr(addr, weight, ttl, now)
}

// RiskBoost returns the active risk boost (0..50) for addr's /24 or /64 subnet.
// Executes with 0 heap allocations on lookup.
func (f *FeedbackStore) RiskBoost(addr netip.Addr, now time.Time) int {
	if f == nil {
		return 0
	}
	key, shardIdx, ok := addrToSubnetKey(addr)
	if !ok {
		return 0
	}
	s := &f.shards[shardIdx]
	if s.count.Load() == 0 {
		return 0
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNano := now.UnixNano()

	s.mu.RLock()
	entry, found := s.entries[key]
	s.mu.RUnlock()
	if !found || entry.expiresAt <= nowNano {
		return 0
	}
	if int(entry.weight) > MaxFeedbackWeight {
		return MaxFeedbackWeight
	}
	return int(entry.weight)
}

// ActiveCount returns the total number of non-expired subnet prefixes across all shards.
func (f *FeedbackStore) ActiveCount(now time.Time) int {
	if f == nil {
		return 0
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNano := now.UnixNano()
	total := 0
	for i := range f.shards {
		s := &f.shards[i]
		if s.count.Load() == 0 {
			continue
		}
		s.mu.RLock()
		for _, entry := range s.entries {
			if entry.expiresAt > nowNano {
				total++
			}
		}
		s.mu.RUnlock()
	}
	return total
}

func (f *FeedbackStore) recordNormalizedAddr(addr netip.Addr, weight int, ttl time.Duration, now time.Time) {
	key, shardIdx, ok := addrToSubnetKey(addr)
	if !ok {
		return
	}
	weight = clampFeedbackWeight(weight)
	ttl = clampFeedbackTTL(ttl)
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNano := now.UnixNano()
	expNano := now.Add(ttl).UnixNano()

	s := &f.shards[shardIdx]
	s.mu.Lock()
	if cur, exists := s.entries[key]; exists && cur.expiresAt > nowNano {
		sum := int(cur.weight) + weight
		if sum > MaxFeedbackWeight {
			sum = MaxFeedbackWeight
		}
		if cur.expiresAt > expNano {
			expNano = cur.expiresAt
		}
		s.entries[key] = feedbackEntry{
			expiresAt: expNano,
			seq:       cur.seq,
			weight:    uint8(sum),
		}
		s.count.Store(uint32(len(s.entries)))
		s.mu.Unlock()
		return
	}

	if _, exists := s.entries[key]; !exists && len(s.entries) >= maxPrefixesPerShard {
		evictFeedbackShardLocked(s.entries, nowNano)
	}
	s.entries[key] = feedbackEntry{
		expiresAt: expNano,
		seq:       f.seq.Add(1),
		weight:    uint8(weight),
	}
	s.count.Store(uint32(len(s.entries)))
	s.mu.Unlock()
}

func evictFeedbackShardLocked(entries map[subnetKey]feedbackEntry, nowNano int64) {
	for k, v := range entries {
		if v.expiresAt <= nowNano {
			delete(entries, k)
		}
	}
	for len(entries) >= maxPrefixesPerShard {
		var oldestKey subnetKey
		var oldestSeq uint64
		first := true
		for k, v := range entries {
			if first || v.seq < oldestSeq {
				oldestKey = k
				oldestSeq = v.seq
				first = false
			}
		}
		if first {
			return
		}
		delete(entries, oldestKey)
	}
}

func addrToSubnetKey(addr netip.Addr) (subnetKey, uint8, bool) {
	if !addr.IsValid() {
		return subnetKey{}, 0, false
	}
	ip := addr.Unmap()
	if ip.Is4() {
		b := ip.As4()
		hi := uint64(b[0])<<16 | uint64(b[1])<<8 | uint64(b[2])
		shard := uint8((hi ^ (hi >> 8) ^ (hi >> 16)) & (feedbackShardCount - 1))
		return subnetKey{hi: hi, ver: 4}, shard, true
	}
	b := ip.As16()
	hi := binary.BigEndian.Uint64(b[:8])
	shard := uint8((hi ^ (hi >> 16) ^ (hi >> 32) ^ (hi >> 48)) & (feedbackShardCount - 1))
	return subnetKey{hi: hi, ver: 6}, shard, true
}

func clampFeedbackWeight(w int) int {
	if w < MinFeedbackWeight {
		return MinFeedbackWeight
	}
	if w > MaxFeedbackWeight {
		return MaxFeedbackWeight
	}
	return w
}

func clampFeedbackTTL(d time.Duration) time.Duration {
	if d < MinFeedbackTTL {
		return MinFeedbackTTL
	}
	if d > MaxFeedbackTTL {
		return MaxFeedbackTTL
	}
	return d
}
