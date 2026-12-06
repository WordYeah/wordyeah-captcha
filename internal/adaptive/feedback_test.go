package adaptive

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFeedbackStoreMaskingAccumulationAndClamping(t *testing.T) {
	fs := NewFeedbackStore()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)

	// RecordIP masks IPv4 host bits to /24 (zero raw IP retention).
	fs.RecordIP(netip.MustParseAddr("203.0.113.42"), 20, 15*time.Minute, now)
	if got := fs.RiskBoost(netip.MustParseAddr("203.0.113.1"), now); got != 20 {
		t.Fatalf("expected sibling IP in /24 to share boost=20, got %d", got)
	}
	if got := fs.RiskBoost(netip.MustParseAddr("203.0.114.1"), now); got != 0 {
		t.Fatalf("expected adjacent /24 to have boost=0, got %d", got)
	}

	// Accumulates active entries capped at 50.
	if err := fs.RecordPrefix(netip.MustParsePrefix("203.0.113.99/32"), 40, 30*time.Minute, now); err != nil {
		t.Fatalf("RecordPrefix /32 failed: %v", err)
	}
	if got := fs.RiskBoost(netip.MustParseAddr("203.0.113.200"), now); got != 50 {
		t.Fatalf("expected accumulated boost capped at 50, got %d", got)
	}

	// IPv6 masks to /64 and clamps weight < 1 -> 1 and > 50 -> 50.
	fs.RecordIP(netip.MustParseAddr("2001:db8:abcd:1234::dead:beef"), 0, 10*time.Second, now)
	if got := fs.RiskBoost(netip.MustParseAddr("2001:db8:abcd:1234::1"), now); got != 1 {
		t.Fatalf("expected weight clamped to 1 on /64 sibling, got %d", got)
	}
	// TTL < 1m was clamped to 1m, so at +30s it must still be active, and at +61s expired.
	if got := fs.RiskBoost(netip.MustParseAddr("2001:db8:abcd:1234::1"), now.Add(30*time.Second)); got != 1 {
		t.Fatalf("expected clamped 1m TTL to remain active at +30s, got %d", got)
	}
	if got := fs.RiskBoost(netip.MustParseAddr("2001:db8:abcd:1234::1"), now.Add(61*time.Second)); got != 0 {
		t.Fatalf("expected entry to expire after 61s, got %d", got)
	}

	// TTL > 24h clamped to 24h.
	if err := fs.RecordPrefix(netip.MustParsePrefix("2001:db8:9999::/48"), 999, 72*time.Hour, now); err != nil {
		t.Fatalf("RecordPrefix IPv6 /48 failed: %v", err)
	}
	if got := fs.RiskBoost(netip.MustParseAddr("2001:db8:9999:0::5"), now.Add(23*time.Hour)); got != 50 {
		t.Fatalf("expected boost=50 at +23h, got %d", got)
	}
	if got := fs.RiskBoost(netip.MustParseAddr("2001:db8:9999:0::5"), now.Add(24*time.Hour+time.Second)); got != 0 {
		t.Fatalf("expected 24h clamped TTL to expire at +24h1s, got %d", got)
	}
}

func TestFeedbackStoreRejectsBroadPrefixes(t *testing.T) {
	fs := NewFeedbackStore()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)

	badPrefixes := []netip.Prefix{
		{},
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("203.0.113.0/23"),
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2001:db8::/47"),
	}
	for _, pfx := range badPrefixes {
		if err := fs.RecordPrefix(pfx, 30, 10*time.Minute, now); err == nil {
			t.Fatalf("expected overly broad or invalid prefix %v to be rejected", pfx)
		}
	}
	if got := fs.ActiveCount(now); got != 0 {
		t.Fatalf("expected 0 active prefixes after rejected inputs, got %d", got)
	}
}

func TestFeedbackStoreMaxPrefixesOOMCapAndEviction(t *testing.T) {
	fs := NewFeedbackStore()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)

	// Insert 10,000 unique /24 prefixes; cap must never exceed maxPrefixes (8,192),
	// and earliest prefixes must be evicted first.
	const totalInserted = 10000
	for i := 0; i < totalInserted; i++ {
		b1 := byte((i >> 8) & 0xff)
		b2 := byte(i & 0xff)
		pfx := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, b1, b2, 0}), 24)
		if err := fs.RecordPrefix(pfx, 25, 30*time.Minute, now); err != nil {
			t.Fatalf("RecordPrefix(%v): %v", pfx, err)
		}
	}

	active := fs.ActiveCount(now)
	if active != maxPrefixes {
		t.Fatalf("expected active prefixes capped at %d, got %d", maxPrefixes, active)
	}

	// First inserted prefix (i=0 -> 10.0.0.1) must have been evicted as oldest.
	if got := fs.RiskBoost(netip.AddrFrom4([4]byte{10, 0, 0, 1}), now); got != 0 {
		t.Fatalf("expected oldest prefix 10.0.0.0/24 to be evicted, got boost=%d", got)
	}
	// Latest inserted prefix (i=9999) must still be active.
	lastIdx := totalInserted - 1
	lastIP := netip.AddrFrom4([4]byte{10, byte((lastIdx >> 8) & 0xff), byte(lastIdx & 0xff), 7})
	if got := fs.RiskBoost(lastIP, now); got != 25 {
		t.Fatalf("expected newest prefix %v to remain active with boost=25, got %d", lastIP, got)
	}
}

func TestFeedbackStoreZeroAllocsLookup(t *testing.T) {
	fs := NewFeedbackStore()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	hitIP := netip.MustParseAddr("198.51.100.77")
	missIP := netip.MustParseAddr("198.51.101.77")
	hitIPv6 := netip.MustParseAddr("2001:db8:1111:2222::99")
	fs.RecordIP(hitIP, 35, 30*time.Minute, now)
	fs.RecordIP(hitIPv6, 45, 30*time.Minute, now)

	allocsHit := testing.AllocsPerRun(1000, func() {
		if fs.RiskBoost(hitIP, now) != 35 {
			t.Fatal("unexpected hit boost")
		}
	})
	allocsMiss := testing.AllocsPerRun(1000, func() {
		if fs.RiskBoost(missIP, now) != 0 {
			t.Fatal("unexpected miss boost")
		}
	})
	allocsV6 := testing.AllocsPerRun(1000, func() {
		if fs.RiskBoost(hitIPv6, now) != 45 {
			t.Fatal("unexpected ipv6 boost")
		}
	})
	if allocsHit != 0 || allocsMiss != 0 || allocsV6 != 0 {
		t.Fatalf("expected 0 allocs/op on RiskBoost, got hit=%v miss=%v v6=%v", allocsHit, allocsMiss, allocsV6)
	}
}

func TestFeedbackStoreConcurrentRaceSafety(t *testing.T) {
	fs := NewFeedbackStore()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				ip := netip.MustParseAddr(fmt.Sprintf("172.16.%d.%d", (id*13+j)%256, (j%250)+1))
				if j%4 == 0 {
					fs.RecordIP(ip, 15, 5*time.Minute, now)
				}
				_ = fs.RiskBoost(ip, now)
			}
			_ = fs.ActiveCount(now)
		}(g)
	}
	wg.Wait()
}

func BenchmarkFeedbackRiskBoostHit(b *testing.B) {
	fs := NewFeedbackStore()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	for i := 0; i < 1024; i++ {
		fs.RecordIP(netip.AddrFrom4([4]byte{198, byte(i >> 8), byte(i & 0xff), 1}), 30, 30*time.Minute, now)
	}
	target := netip.AddrFrom4([4]byte{198, 1, 2, 42})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if fs.RiskBoost(target, now) != 30 {
			b.Fatal("expected boost=30")
		}
	}
}

func BenchmarkFeedbackRiskBoostMiss(b *testing.B) {
	fs := NewFeedbackStore()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	target := netip.AddrFrom4([4]byte{203, 0, 113, 42})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if fs.RiskBoost(target, now) != 0 {
			b.Fatal("expected boost=0")
		}
	}
}

func BenchmarkFeedbackRiskBoostParallel(b *testing.B) {
	fs := NewFeedbackStore()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	ips := make([]netip.Addr, 256)
	for i := range ips {
		ip := netip.AddrFrom4([4]byte{203, 0, byte(i), 10})
		ips[i] = ip
		if i%2 == 0 {
			fs.RecordIP(ip, 30, 30*time.Minute, now)
		}
	}
	var idx atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			ip := ips[idx.Add(1)&255]
			_ = fs.RiskBoost(ip, now)
		}
	})
}
