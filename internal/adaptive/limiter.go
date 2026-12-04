package adaptive

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"net/netip"
	"sync"
	"time"
)

const (
	windowDuration          = 60 * time.Second
	windowSeconds           = int64(60)
	subnetTier1Threshold    = 12
	subnetTier2Threshold    = 25
	globalBurstThreshold    = 200
	maxEscalatedAltchaBound = 500000
	maxEscalatedCapDiff     = 6

	limiterShardCount  = 64
	maxEntriesPerShard = 1024
	maxLimiterEntries  = limiterShardCount * maxEntriesPerShard

	sitekeyShardCount  = 16
	maxSitekeysPerPart = 1024

	counterKindIP     uint8 = 0
	counterKindSubnet uint8 = 1
)

// Decision is the result of evaluating rate limits and adaptive difficulty.
type Decision struct {
	Allowed       bool
	RetryAfterSec int
	Tier          int
	MaxNumber     int
	Difficulty    int
	IPHash        string
	SubnetHash    string
	Whitelisted   bool
}

type counterKey struct {
	kind    uint8
	sitekey string
	hash    string
}

// windowCounter is a fixed-size two-bucket approximate sliding-window counter.
type windowCounter struct {
	prevCount   uint32
	currCount   uint32
	windowStart int64
}

func (c *windowCounter) advance(curWin int64) {
	if c.windowStart == curWin {
		return
	}
	if c.windowStart == curWin-windowSeconds {
		c.prevCount = c.currCount
		c.currCount = 0
		c.windowStart = curWin
		return
	}
	c.prevCount = 0
	c.currCount = 0
	c.windowStart = curWin
}

func (c *windowCounter) estimate(elapsed int64) int {
	est := int(c.currCount)
	if c.prevCount > 0 {
		rem := windowSeconds - elapsed
		if rem > 0 {
			est += int((uint64(c.prevCount) * uint64(rem)) / uint64(windowSeconds))
		}
	}
	return est
}

type limiterShard struct {
	mu      sync.Mutex
	entries map[counterKey]windowCounter
}

type sitekeyShard struct {
	mu      sync.Mutex
	entries map[string]windowCounter
}

// Limiter implements 3-level sliding-window rate limiting and adaptive
// difficulty escalation using salted IP and subnet (/24 IPv4, /64 IPv6) hashes.
// Plaintext IPs are never stored.
type Limiter struct {
	salt         []byte
	macPool      sync.Pool
	shards       [limiterShardCount]limiterShard
	sitekeyParts [sitekeyShardCount]sitekeyShard
	nowFunc      func() time.Time
}

type pooledMAC struct {
	h   hash.Hash
	buf [64]byte
	sum [sha256.Size]byte
}

// NewLimiter creates a Limiter with a fresh per-process random salt.
func NewLimiter() *Limiter {
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	l := &Limiter{
		salt:    salt,
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
	l.macPool.New = func() any {
		return &pooledMAC{
			h: hmac.New(sha256.New, l.salt),
		}
	}
	for i := range l.shards {
		l.shards[i].entries = make(map[counterKey]windowCounter, 64)
	}
	for i := range l.sitekeyParts {
		l.sitekeyParts[i].entries = make(map[string]windowCounter, 16)
	}
	return l
}

// Evaluate checks per-IP rate limits, records the request under salted IP,
// salted subnet (/24 or /64), and sitekey counters, and computes adaptive PoW parameters.
func (l *Limiter) Evaluate(sitekey string, ip netip.Addr, whitelisted bool, rateLimitPerMin, baseMaxNumber, baseDifficulty int) Decision {
	now := l.nowFunc()
	ipHash, ipShardIdx := l.hashIPWithShard(ip)
	subnetHash, subShardIdx := l.hashSubnetWithShard(ip)

	if whitelisted {
		return Decision{
			Allowed:     true,
			Tier:        0,
			MaxNumber:   baseMaxNumber,
			Difficulty:  baseDifficulty,
			IPHash:      ipHash,
			SubnetHash:  subnetHash,
			Whitelisted: true,
		}
	}

	if rateLimitPerMin <= 0 {
		rateLimitPerMin = 60
	}

	nowSec := now.Unix()
	curWin := (nowSec / windowSeconds) * windowSeconds
	elapsed := nowSec - curWin

	ipKey := counterKey{kind: counterKindIP, sitekey: sitekey, hash: ipHash}
	ipCount, allowed := l.checkAndIncShard(ipShardIdx, ipKey, curWin, elapsed, rateLimitPerMin)
	if !allowed {
		retry := int(windowSeconds - elapsed)
		if retry < 1 {
			retry = 1
		}
		return Decision{
			Allowed:       false,
			RetryAfterSec: retry,
			IPHash:        ipHash,
			SubnetHash:    subnetHash,
		}
	}

	subKey := counterKey{kind: counterKindSubnet, sitekey: sitekey, hash: subnetHash}
	subCount := l.incShard(subShardIdx, subKey, curWin, elapsed)
	skCount := l.incSitekey(sitekey, curWin, elapsed)

	tier := computeTier(ipCount, subCount, skCount)
	effMax, effDiff := scaleDifficulty(baseMaxNumber, baseDifficulty, tier)

	return Decision{
		Allowed:    true,
		Tier:       tier,
		MaxNumber:  effMax,
		Difficulty: effDiff,
		IPHash:     ipHash,
		SubnetHash: subnetHash,
	}
}

func (l *Limiter) checkAndIncShard(shardIdx uint8, key counterKey, curWin, elapsed int64, limit int) (int, bool) {
	s := &l.shards[shardIdx]
	s.mu.Lock()
	c, exists := s.entries[key]
	if exists {
		c.advance(curWin)
	} else {
		c.windowStart = curWin
	}
	est := c.estimate(elapsed)
	if est >= limit {
		if exists {
			s.entries[key] = c
		}
		s.mu.Unlock()
		return est, false
	}
	if !exists && len(s.entries) >= maxEntriesPerShard {
		evictShardLocked(s.entries, curWin, maxEntriesPerShard/16)
	}
	c.currCount++
	s.entries[key] = c
	count := c.estimate(elapsed)
	s.mu.Unlock()
	return count, true
}

func (l *Limiter) incShard(shardIdx uint8, key counterKey, curWin, elapsed int64) int {
	s := &l.shards[shardIdx]
	s.mu.Lock()
	c, exists := s.entries[key]
	if exists {
		c.advance(curWin)
	} else {
		if len(s.entries) >= maxEntriesPerShard {
			evictShardLocked(s.entries, curWin, maxEntriesPerShard/16)
		}
		c.windowStart = curWin
	}
	c.currCount++
	s.entries[key] = c
	count := c.estimate(elapsed)
	s.mu.Unlock()
	return count
}

func (l *Limiter) incSitekey(sitekey string, curWin, elapsed int64) int {
	s := &l.sitekeyParts[fnv64a(sitekey)&(sitekeyShardCount-1)]
	s.mu.Lock()
	c, exists := s.entries[sitekey]
	if exists {
		c.advance(curWin)
	} else {
		if len(s.entries) >= maxSitekeysPerPart {
			evictSitekeyLocked(s.entries, curWin, maxSitekeysPerPart/16)
		}
		c.windowStart = curWin
	}
	c.currCount++
	s.entries[sitekey] = c
	count := c.estimate(elapsed)
	s.mu.Unlock()
	return count
}

func evictShardLocked(entries map[counterKey]windowCounter, curWin int64, target int) {
	if target < 1 {
		target = 1
	}
	expireCutoff := curWin - windowSeconds
	for k, c := range entries {
		if c.windowStart < expireCutoff {
			delete(entries, k)
		}
	}
	if len(entries) < maxEntriesPerShard {
		return
	}
	var minStart int64
	first := true
	for _, c := range entries {
		if first || c.windowStart < minStart {
			minStart = c.windowStart
			first = false
		}
	}
	evicted := 0
	for k, c := range entries {
		if c.windowStart == minStart {
			delete(entries, k)
			evicted++
			if evicted >= target {
				return
			}
		}
	}
	for k := range entries {
		delete(entries, k)
		evicted++
		if evicted >= target {
			return
		}
	}
}

func evictSitekeyLocked(entries map[string]windowCounter, curWin int64, target int) {
	if target < 1 {
		target = 1
	}
	expireCutoff := curWin - windowSeconds
	for k, c := range entries {
		if c.windowStart < expireCutoff {
			delete(entries, k)
		}
	}
	if len(entries) < maxSitekeysPerPart {
		return
	}
	evicted := 0
	for k := range entries {
		delete(entries, k)
		evicted++
		if evicted >= target {
			return
		}
	}
}

func (l *Limiter) trackedEntries() int {
	total := 0
	for i := range l.shards {
		l.shards[i].mu.Lock()
		total += len(l.shards[i].entries)
		l.shards[i].mu.Unlock()
	}
	return total
}

// HashIP returns a salted HMAC-SHA256 hex digest of an IP address.
func (l *Limiter) HashIP(ip netip.Addr) string {
	h, _ := l.hashIPWithShard(ip)
	return h
}

// HashSubnet returns a salted HMAC-SHA256 hex digest of the IP's /24 (IPv4) or /64 (IPv6) prefix.
func (l *Limiter) HashSubnet(ip netip.Addr) string {
	h, _ := l.hashSubnetWithShard(ip)
	return h
}

var (
	unknownIPBytes     = []byte("unknown")
	unknownSubnetBytes = []byte("unknown-subnet")
)

func (l *Limiter) hashIPWithShard(ip netip.Addr) (string, uint8) {
	pm := l.macPool.Get().(*pooledMAC)
	var data []byte
	if !ip.IsValid() {
		data = unknownIPBytes
	} else {
		data = ip.Unmap().AppendTo(pm.buf[:0])
	}
	h, shard := pm.hashAndShard(data)
	l.macPool.Put(pm)
	return h, shard
}

func (l *Limiter) hashSubnetWithShard(ip netip.Addr) (string, uint8) {
	pm := l.macPool.Get().(*pooledMAC)
	var data []byte
	if !ip.IsValid() {
		data = unknownSubnetBytes
	} else {
		ip = ip.Unmap()
		bits := 64
		if ip.Is4() {
			bits = 24
		}
		pfx := netip.PrefixFrom(ip, bits).Masked()
		data = pfx.AppendTo(pm.buf[:0])
	}
	h, shard := pm.hashAndShard(data)
	l.macPool.Put(pm)
	return h, shard
}

func (pm *pooledMAC) hashAndShard(val []byte) (string, uint8) {
	pm.h.Reset()
	_, _ = pm.h.Write(val)
	sum := pm.h.Sum(pm.sum[:0])

	var hexBuf [32]byte
	hex.Encode(hexBuf[:], sum[:16])
	return string(hexBuf[:]), sum[0] & (limiterShardCount - 1)
}

func fnv64a(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

func computeTier(ipCount, subnetCount, sitekeyCount int) int {
	ipTier := 0
	if ipCount >= 7 {
		ipTier = 2
	} else if ipCount >= 4 {
		ipTier = 1
	}

	subnetTier := 0
	if subnetCount >= subnetTier2Threshold {
		subnetTier = 2
	} else if subnetCount >= subnetTier1Threshold {
		subnetTier = 1
	}

	tier := ipTier
	if subnetTier > tier {
		tier = subnetTier
	}
	if sitekeyCount >= globalBurstThreshold {
		tier++
	}
	if tier > 2 {
		tier = 2
	}
	return tier
}

func scaleDifficulty(baseMax, baseDiff, tier int) (int, int) {
	if baseMax <= 0 {
		baseMax = 50000
	}
	if baseDiff <= 0 {
		baseDiff = 4
	}
	switch tier {
	case 1:
		return minInt(maxEscalatedAltchaBound, baseMax*4), minInt(maxEscalatedCapDiff, baseDiff+1)
	case 2:
		return minInt(maxEscalatedAltchaBound, baseMax*10), minInt(maxEscalatedCapDiff, baseDiff+2)
	default:
		return baseMax, baseDiff
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
