package edgeshield

import (
	"net/netip"
	"strings"
)

type botProfile struct {
	name     string
	markers  []string
	prefixes []netip.Prefix
}

// BotCheckResult reports whether a User-Agent claims to be a search crawler
// and whether the source IP matches that crawler's published CIDR ranges.
type BotCheckResult struct {
	IsBotUA  bool
	Verified bool
	Spoofed  bool
	BotName  string
}

var officialBotProfiles = buildOfficialBotProfiles()

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func buildOfficialBotProfiles() []botProfile {
	return []botProfile{
		{
			name:    "googlebot",
			markers: []string{"googlebot", "adsbot-google", "google-inspectiontool", "apis-google"},
			prefixes: mustParsePrefixes([]string{
				"66.249.64.0/19", "64.233.160.0/19", "72.14.192.0/18",
				"209.85.128.0/17", "192.178.4.0/22", "34.100.182.96/28", "34.101.50.144/28",
				"2001:4860:4801::/48",
			}),
		},
		{
			name:    "bingbot",
			markers: []string{"bingbot", "adidxbot", "bingpreview"},
			prefixes: mustParsePrefixes([]string{
				"40.77.167.0/24", "40.77.188.0/22", "40.77.202.0/24",
				"157.55.39.0/24", "207.46.13.0/24", "52.167.144.0/24", "13.66.139.0/24",
				"2620:1ec:c11::/48", "2a01:111:f403::/48",
			}),
		},
		{
			name:     "applebot",
			markers:  []string{"applebot"},
			prefixes: mustParsePrefixes([]string{"17.0.0.0/8", "2620:149:a44::/48"}),
		},
		{
			name:    "baiduspider",
			markers: []string{"baiduspider"},
			prefixes: mustParsePrefixes([]string{
				"180.76.15.0/24", "180.76.5.0/24", "180.76.6.0/24",
				"220.181.108.0/24", "220.181.51.0/24", "116.179.32.0/21", "123.125.71.0/24",
				"2400:da00::/32",
			}),
		},
		{
			name:    "duckduckbot",
			markers: []string{"duckduckbot"},
			prefixes: mustParsePrefixes([]string{
				"20.191.45.212/32", "40.88.21.235/32", "40.76.173.151/32",
				"40.76.163.7/32", "20.185.79.47/32", "52.142.26.175/32",
				"20.185.79.15/32", "52.142.24.149/32", "40.76.162.208/32",
				"40.76.163.23/32", "40.76.162.191/32", "40.76.162.247/32",
			}),
		},
		{
			name:    "yandexbot",
			markers: []string{"yandexbot", "yandeximages", "yandexmobilebot"},
			prefixes: mustParsePrefixes([]string{
				"5.255.253.0/24", "77.88.5.0/24", "87.250.224.0/24",
				"95.108.213.0/24", "141.8.142.0/24", "213.180.203.0/24",
				"2a02:6b8::/32",
			}),
		},
		{
			name:    "sogou",
			markers: []string{"sogou web spider", "sogou inst spider"},
			prefixes: mustParsePrefixes([]string{
				"106.38.241.0/24", "123.126.113.0/24", "49.7.20.0/22",
			}),
		},
	}
}

// VerifySearchBot checks if ua claims to be a major search crawler and validates
// clientIP against official CIDR blocks. Unverified claims are marked Spoofed.
func VerifySearchBot(ua string, clientIP netip.Addr) BotCheckResult {
	lv := strings.ToLower(strings.TrimSpace(ua))
	if lv == "" {
		return BotCheckResult{}
	}
	for i := range officialBotProfiles {
		p := &officialBotProfiles[i]
		matched := false
		for _, m := range p.markers {
			if strings.Contains(lv, m) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if !clientIP.IsValid() {
			return BotCheckResult{IsBotUA: true, Spoofed: true, BotName: p.name}
		}
		unmapped := clientIP.Unmap()
		for _, pref := range p.prefixes {
			if pref.Contains(unmapped) {
				return BotCheckResult{IsBotUA: true, Verified: true, BotName: p.name}
			}
		}
		return BotCheckResult{IsBotUA: true, Spoofed: true, BotName: p.name}
	}
	return BotCheckResult{}
}
