package adaptive

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"sync"
	"time"
)

const (
	windowDuration          = 60 * time.Second
	subnetTier1Threshold    = 12
	subnetTier2Threshold    = 25
	globalBurstThreshold    = 200
	maxEscalatedAltchaBound = 500000
	maxEscalatedCapDiff     = 6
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

// Limiter implements 3-level sliding-window rate limiting and adaptive
// difficulty escalation using salted IP and subnet (/24 IPv4, /64 IPv6) hashes.
// Plaintext IPs are never stored.
type Limiter struct {
	mu          sync.Mutex
	salt        []byte
	ipHits      map[string][]time.Time
	subnetHits  map[string][]time.Time
	sitekeyHits map[string][]time.Time
	nowFunc     func() time.Time
	lastCleanup time.Time
}

// NewLimiter creates a Limiter with a fresh per-process random salt.
func NewLimiter() *Limiter {
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	now := time.Now().UTC()
	return &Limiter{
		salt:        salt,
		ipHits:      make(map[string][]time.Time),
		subnetHits:  make(map[string][]time.Time),
		sitekeyHits: make(map[string][]time.Time),
		nowFunc:     func() time.Time { return time.Now().UTC() },
		lastCleanup: now,
	}
}

// Evaluate checks per-IP rate limits, records the request under salted IP,
// salted subnet (/24 or /64), and sitekey counters, and computes adaptive PoW parameters.
func (l *Limiter) Evaluate(sitekey string, ip netip.Addr, whitelisted bool, rateLimitPerMin, baseMaxNumber, baseDifficulty int) Decision {
	now := l.nowFunc()
	ipHash := l.HashIP(ip)
	subnetHash := l.HashSubnet(ip)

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

	ipKey := sitekey + ":" + ipHash
	subKey := sitekey + ":" + subnetHash

	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastCleanup) >= 2*time.Minute {
		l.pruneAllLocked(now)
		l.lastCleanup = now
	}

	ipWindow := pruneSlice(l.ipHits[ipKey], now)
	if len(ipWindow) >= rateLimitPerMin {
		l.ipHits[ipKey] = ipWindow
		retry := retryAfterSeconds(ipWindow[0], now)
		return Decision{
			Allowed:       false,
			RetryAfterSec: retry,
			IPHash:        ipHash,
			SubnetHash:    subnetHash,
		}
	}

	ipWindow = append(ipWindow, now)
	l.ipHits[ipKey] = ipWindow

	subWindow := append(pruneSlice(l.subnetHits[subKey], now), now)
	l.subnetHits[subKey] = subWindow

	skWindow := append(pruneSlice(l.sitekeyHits[sitekey], now), now)
	l.sitekeyHits[sitekey] = skWindow

	tier := computeTier(len(ipWindow), len(subWindow), len(skWindow))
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

// HashIP returns a salted HMAC-SHA256 hex digest of an IP address.
func (l *Limiter) HashIP(ip netip.Addr) string {
	if !ip.IsValid() {
		return l.saltedHash("unknown")
	}
	return l.saltedHash(ip.Unmap().String())
}

// HashSubnet returns a salted HMAC-SHA256 hex digest of the IP's /24 (IPv4) or /64 (IPv6) prefix.
func (l *Limiter) HashSubnet(ip netip.Addr) string {
	if !ip.IsValid() {
		return l.saltedHash("unknown-subnet")
	}
	ip = ip.Unmap()
	bits := 64
	if ip.Is4() {
		bits = 24
	}
	pfx := netip.PrefixFrom(ip, bits).Masked()
	return l.saltedHash(pfx.String())
}

func (l *Limiter) saltedHash(val string) string {
	mac := hmac.New(sha256.New, l.salt)
	mac.Write([]byte(val))
	return hex.EncodeToString(mac.Sum(nil))[:32]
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

func pruneSlice(hits []time.Time, now time.Time) []time.Time {
	cutoff := now.Add(-windowDuration)
	idx := 0
	for idx < len(hits) && !hits[idx].After(cutoff) {
		idx++
	}
	if idx == 0 {
		return hits
	}
	if idx >= len(hits) {
		return nil
	}
	out := make([]time.Time, len(hits)-idx)
	copy(out, hits[idx:])
	return out
}

func (l *Limiter) pruneAllLocked(now time.Time) {
	for k, v := range l.ipHits {
		if kept := pruneSlice(v, now); len(kept) == 0 {
			delete(l.ipHits, k)
		} else {
			l.ipHits[k] = kept
		}
	}
	for k, v := range l.subnetHits {
		if kept := pruneSlice(v, now); len(kept) == 0 {
			delete(l.subnetHits, k)
		} else {
			l.subnetHits[k] = kept
		}
	}
	for k, v := range l.sitekeyHits {
		if kept := pruneSlice(v, now); len(kept) == 0 {
			delete(l.sitekeyHits, k)
		} else {
			l.sitekeyHits[k] = kept
		}
	}
}

func retryAfterSeconds(oldest, now time.Time) int {
	rem := windowDuration - now.Sub(oldest)
	sec := int(rem.Seconds()) + 1
	if sec < 1 {
		sec = 1
	}
	return sec
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
