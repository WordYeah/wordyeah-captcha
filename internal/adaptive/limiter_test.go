package adaptive

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
)

func TestLimiterPerIPEscalationAndRateLimit(t *testing.T) {
	lim := NewLimiter()
	ip := netip.MustParseAddr("203.0.113.10")

	for i := 1; i <= 8; i++ {
		d := lim.Evaluate("sk1", ip, false, 8, 50000, 4)
		if !d.Allowed {
			t.Fatalf("req %d should be allowed", i)
		}
		switch {
		case i <= 3 && d.Tier != 0:
			t.Fatalf("req %d expected tier 0, got %d", i, d.Tier)
		case i >= 4 && i <= 6 && (d.Tier != 1 || d.MaxNumber != 200000 || d.Difficulty != 5):
			t.Fatalf("req %d expected tier 1 (200000/5), got tier=%d max=%d diff=%d", i, d.Tier, d.MaxNumber, d.Difficulty)
		case i >= 7 && (d.Tier != 2 || d.MaxNumber != 500000 || d.Difficulty != 6):
			t.Fatalf("req %d expected tier 2 (500000/6), got tier=%d max=%d diff=%d", i, d.Tier, d.MaxNumber, d.Difficulty)
		}
	}

	// 9th request exceeds rate_limit_per_minute=8.
	blocked := lim.Evaluate("sk1", ip, false, 8, 50000, 4)
	if blocked.Allowed || blocked.RetryAfterSec < 1 {
		t.Fatalf("expected 429 block with Retry-After >= 1, got %+v", blocked)
	}
}

func TestLimiterIPv4Slash24AndIPv6Slash64SubnetEscalation(t *testing.T) {
	lim := NewLimiter()

	// 25 distinct IPs inside the same IPv4 /24 subnet.
	for i := 1; i <= 25; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i))
		d := lim.Evaluate("sk_sub4", ip, false, 60, 50000, 4)
		if !d.Allowed {
			t.Fatalf("ip %v should be allowed", ip)
		}
		if i == 11 && d.Tier != 0 {
			t.Fatalf("11th distinct IP in /24 should still be tier 0, got %d", d.Tier)
		}
		if i == 12 && d.Tier != 1 {
			t.Fatalf("12th distinct IP in /24 should escalate to tier 1, got %d", d.Tier)
		}
		if i == 25 && d.Tier != 2 {
			t.Fatalf("25th distinct IP in /24 should escalate to tier 2, got %d", d.Tier)
		}
	}

	// 12 distinct IPs inside the same IPv6 /64 subnet.
	for i := 1; i <= 12; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:abcd:1234::%x", i))
		d := lim.Evaluate("sk_sub6", ip, false, 60, 50000, 4)
		if i == 12 && d.Tier != 1 {
			t.Fatalf("12th distinct IP in /64 should escalate to tier 1, got %d", d.Tier)
		}
	}
}

func TestLimiterGlobalBurstAndWhitelistBypass(t *testing.T) {
	lim := NewLimiter()

	// Whitelisted IP stays at tier 0 and is never rate limited.
	wlIP := netip.MustParseAddr("192.0.2.50")
	for i := 0; i < 15; i++ {
		d := lim.Evaluate("sk_wl", wlIP, true, 5, 50000, 4)
		if !d.Allowed || d.Tier != 0 || !d.Whitelisted {
			t.Fatalf("whitelisted IP should bypass limits at tier 0, got %+v", d)
		}
	}

	// 200 distinct /24 subnets trigger sitekey global burst guard (+1 tier).
	for i := 1; i <= 200; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("10.%d.%d.1", i/256, i%256))
		d := lim.Evaluate("sk_global", ip, false, 60, 50000, 4)
		if i == 200 && d.Tier != 1 {
			t.Fatalf("200th sitekey req should trigger global burst tier 1, got %d", d.Tier)
		}
	}
}

func TestLimiterConcurrentRaceSafety(t *testing.T) {
	lim := NewLimiter()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", (id%5)+1))
			for j := 0; j < 10; j++ {
				lim.Evaluate("sk_race", ip, false, 100, 50000, 4)
			}
		}(i)
	}
	wg.Wait()
}
