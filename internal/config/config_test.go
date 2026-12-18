package config

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadYAMLAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yamlContent := `
bind: "127.0.0.1:9090"
hmac_secret: "yaml-secret"
hmac_previous_secrets:
  - "old-key-1"
  - "old-key-2"
trusted_proxies:
  - "127.0.0.1"
  - "10.0.0.0/8"
ip_whitelist:
  - "203.0.113.5"
  - "198.51.100.0/24"
sitekeys:
  - sitekey: "sk_one"
    secret: "sec_one"
    provider: "cap-sha256-v1"
    allowed_origins:
      - "https://example.com"
      - "*.example.org"
    maxnumber: 80000
    difficulty: 5
    ttl_seconds: 180
    rate_limit_per_minute: 30
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	t.Setenv("WORDYEAH_BIND", "127.0.0.1:8181")
	t.Setenv("WORDYEAH_HMAC_SECRET", "env-override-secret")

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Bind != "127.0.0.1:8181" {
		t.Fatalf("expected env bind override, got %q", cfg.Bind)
	}
	if cfg.HMACSecret != "env-override-secret" {
		t.Fatalf("expected env hmac override, got %q", cfg.HMACSecret)
	}
	if len(cfg.HMACPreviousSecrets) != 2 || cfg.HMACPreviousSecrets[0] != "old-key-1" {
		t.Fatalf("unexpected previous secrets: %#v", cfg.HMACPreviousSecrets)
	}
	if len(cfg.Sitekeys) != 1 || cfg.Sitekeys[0].Sitekey != "sk_one" || cfg.Sitekeys[0].Difficulty != 5 {
		t.Fatalf("unexpected sitekeys: %#v", cfg.Sitekeys)
	}
	if !cfg.IsWhitelistedIP(netip.MustParseAddr("198.51.100.42")) {
		t.Fatalf("expected 198.51.100.42 to be whitelisted")
	}
	if cfg.IsWhitelistedIP(netip.MustParseAddr("192.0.2.1")) {
		t.Fatalf("did not expect 192.0.2.1 to be whitelisted")
	}
}

func TestIsOriginAllowedStrict(t *testing.T) {
	sk := SitekeyConfig{
		Sitekey: "sk_test",
		Secret:  "sec_test",
		AllowedOrigins: []string{
			"https://example.com",
			"*.example.org",
			"app.test.local",
		},
	}

	cases := []struct {
		name    string
		origin  string
		referer string
		want    bool
	}{
		{"exact origin", "https://example.com", "", true},
		{"wrong scheme", "http://example.com", "", false},
		{"wildcard subdomain", "https://sub.example.org", "", true},
		{"deep wildcard subdomain", "https://a.b.example.org", "", true},
		{"wildcard apex rejected", "https://example.org", "", false},
		{"prefix spoof rejected", "https://evilexample.org", "", false},
		{"suffix spoof rejected", "https://example.com.evil.net", "", false},
		{"userinfo spoof rejected", "https://example.com@evil.net", "", false},
		{"userinfo spoof with path", "https://example.com@evil.net/login", "", false},
		{"null origin rejected", "null", "", false},
		{"exact host via referer", "", "https://app.test.local/form", true},
		{"empty origin and referer", "", "", false},
		// P0-5: malformed short scheme-only Origin/Referer must never panic
		{"scheme-only http:", "http:", "", false},
		{"scheme-only https:", "https:", "", false},
		{"truncated referer http:/", "", "http:/", false},
		{"empty host http://", "http://", "", false},
		{"empty host https://", "https://", "", false},
		{"uppercase scheme-only HTTP:", "HTTP:", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := IsOriginAllowed(sk, tc.origin, tc.referer)
			if got != tc.want {
				t.Fatalf("IsOriginAllowed(%q, %q) = %v, want %v", tc.origin, tc.referer, got, tc.want)
			}
			// Also ensure IsOriginBlocked never panics on malformed origins.
			_ = IsOriginBlocked([]string{"evil.example"}, tc.origin, tc.referer)
		})
	}
}

func TestExtractClientIPTrustedProxies(t *testing.T) {
	cfg := &Config{
		TrustedProxies: []string{"127.0.0.1", "::1", "10.0.0.0/8"},
	}
	if err := cfg.Finalize(); err != nil {
		t.Fatalf("Finalize: %v", err)
	}

	// Untrusted peer: ignore spoofed X-Forwarded-For.
	reqUntrusted, _ := http.NewRequest(http.MethodPost, "/v1/public/challenge/issue", nil)
	reqUntrusted.RemoteAddr = "198.51.100.9:54321"
	reqUntrusted.Header.Set("X-Forwarded-For", "203.0.113.10")
	if got := cfg.ExtractClientIP(reqUntrusted); got != netip.MustParseAddr("198.51.100.9") {
		t.Fatalf("untrusted peer used XFF: got %v", got)
	}

	// Trusted peer: use first hop of X-Forwarded-For.
	reqTrusted, _ := http.NewRequest(http.MethodPost, "/v1/public/challenge/issue", nil)
	reqTrusted.RemoteAddr = "10.1.2.3:44321"
	reqTrusted.Header.Set("X-Forwarded-For", "203.0.113.10, 10.1.2.3")
	if got := cfg.ExtractClientIP(reqTrusted); got != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("trusted peer did not use first XFF hop: got %v", got)
	}

	// Trusted peer with X-Real-IP fallback.
	reqXRI, _ := http.NewRequest(http.MethodPost, "/v1/public/challenge/issue", nil)
	reqXRI.RemoteAddr = "127.0.0.1:44321"
	reqXRI.Header.Set("X-Real-IP", "2001:db8::42")
	if got := cfg.ExtractClientIP(reqXRI); got != netip.MustParseAddr("2001:db8::42") {
		t.Fatalf("trusted peer did not use X-Real-IP: got %v", got)
	}

	// Spoofed leftmost X-Forwarded-For must NOT override the rightmost untrusted client hop.
	reqSpoofedLeft, _ := http.NewRequest(http.MethodPost, "/v1/public/challenge/issue", nil)
	reqSpoofedLeft.RemoteAddr = "127.0.0.1:44321"
	reqSpoofedLeft.Header.Set("X-Forwarded-For", "203.0.113.5, 198.51.100.77, 10.1.2.3")
	if got := cfg.ExtractClientIP(reqSpoofedLeft); got != netip.MustParseAddr("198.51.100.77") {
		t.Fatalf("spoofed leftmost XFF bypassed right-to-left walk: got %v, want 198.51.100.77", got)
	}

	// Multiple X-Forwarded-For headers walked right-to-left.
	reqMultiXFF, _ := http.NewRequest(http.MethodPost, "/v1/public/challenge/issue", nil)
	reqMultiXFF.RemoteAddr = "127.0.0.1:44321"
	reqMultiXFF.Header.Add("X-Forwarded-For", "203.0.113.5")
	reqMultiXFF.Header.Add("X-Forwarded-For", "198.51.100.88, 10.2.3.4")
	if got := cfg.ExtractClientIP(reqMultiXFF); got != netip.MustParseAddr("198.51.100.88") {
		t.Fatalf("multi-header XFF expected 198.51.100.88, got %v", got)
	}
}

func TestParseYAMLMultipleSitekeysAfterAllowedOrigins(t *testing.T) {
	yamlSrc := `
bind: "127.0.0.1:16197"
hmac_secret: "test_secret_32_bytes_long_value!"
sitekeys:
  - sitekey: "wy_pk_first"
    secret: "wy_sk_first"
    provider: "altcha-sha256-v1"
    allowed_origins:
      - "https://first.example.com"
  - sitekey: "wy_pk_second"
    secret: "wy_sk_second"
    provider: "wordyeah-pow-v2"
    allowed_origins:
      - "https://second.example.com"
`
	var cfg Config
	if err := parseYAMLConfig(yamlSrc, &cfg); err != nil {
		t.Fatalf("parseYAMLConfig failed: %v", err)
	}
	if len(cfg.Sitekeys) != 2 {
		t.Fatalf("expected 2 sitekeys, got %d: %+v", len(cfg.Sitekeys), cfg.Sitekeys)
	}
	if cfg.Sitekeys[0].Sitekey != "wy_pk_first" || cfg.Sitekeys[0].Provider != "altcha-sha256-v1" || len(cfg.Sitekeys[0].AllowedOrigins) != 1 {
		t.Fatalf("unexpected first sitekey: %+v", cfg.Sitekeys[0])
	}
	if cfg.Sitekeys[1].Sitekey != "wy_pk_second" || cfg.Sitekeys[1].Provider != "wordyeah-pow-v2" || len(cfg.Sitekeys[1].AllowedOrigins) != 1 {
		t.Fatalf("unexpected second sitekey: %+v", cfg.Sitekeys[1])
	}
}

func TestParseYAMLRequireOriginAndTrustedAgentDirectories(t *testing.T) {
	yamlSrc := `
bind: "127.0.0.1:16197"
hmac_secret: "test_secret_32_bytes_long_value!"
sitekeys:
  - sitekey: "wy_pk_fed_1"
    secret: "wy_sk_fed_1"
    require_origin: true
    allowed_origins:
      - "https://shop.example.com"
    trusted_agent_directories:
      - "  HTTPS://Agent.Example.COM/  "
      - "https://agent.example.com:443"
      - "  Bot.Partner.IO/  "
      - "bot.partner.io"
  - sitekey: "wy_pk_fed_2"
    secret: "wy_sk_fed_2"
    require_origin: false
    trusted_agent_directories: ["https://Alpha.Agent.NET:8443/", "alpha.agent.net"]
`
	var cfg Config
	if err := parseYAMLConfig(yamlSrc, &cfg); err != nil {
		t.Fatalf("parseYAMLConfig failed: %v", err)
	}
	if err := cfg.Finalize(); err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}
	if len(cfg.Sitekeys) != 2 {
		t.Fatalf("expected 2 sitekeys, got %d", len(cfg.Sitekeys))
	}

	sk1 := cfg.Sitekeys[0]
	if !sk1.RequireOrigin {
		t.Fatalf("expected sk1 RequireOrigin=true")
	}
	wantDirs1 := []string{"https://agent.example.com", "bot.partner.io"}
	if len(sk1.TrustedAgentDirectories) != len(wantDirs1) ||
		sk1.TrustedAgentDirectories[0] != wantDirs1[0] ||
		sk1.TrustedAgentDirectories[1] != wantDirs1[1] {
		t.Fatalf("unexpected normalized sk1 TrustedAgentDirectories: got %#v, want %#v",
			sk1.TrustedAgentDirectories, wantDirs1)
	}

	sk2 := cfg.Sitekeys[1]
	if sk2.RequireOrigin {
		t.Fatalf("expected sk2 RequireOrigin=false")
	}
	wantDirs2 := []string{"https://alpha.agent.net:8443", "alpha.agent.net"}
	if len(sk2.TrustedAgentDirectories) != len(wantDirs2) ||
		sk2.TrustedAgentDirectories[0] != wantDirs2[0] ||
		sk2.TrustedAgentDirectories[1] != wantDirs2[1] {
		t.Fatalf("unexpected normalized sk2 TrustedAgentDirectories: got %#v, want %#v",
			sk2.TrustedAgentDirectories, wantDirs2)
	}
}
