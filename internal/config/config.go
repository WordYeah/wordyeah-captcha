package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultBindAddr           = "127.0.0.1:8080"
	DefaultProvider           = "altcha-sha256-v1"
	DefaultMaxNumber          = 50000
	DefaultDifficulty         = 4
	DefaultTTLSeconds         = 300
	DefaultRateLimitPerMinute = 60
	DefaultTrustedProxies     = "127.0.0.1,::1"

	AgentPolicyAllowVerified = "allow_verified"
	AgentPolicyPowOnly       = "pow_only"
	AgentPolicyBlockAgents   = "block_agents"
)

// SitekeyConfig holds per-sitekey settings.
type SitekeyConfig struct {
	Sitekey                 string   `json:"sitekey"`
	Secret                  string   `json:"secret"`
	PreviousSecret          string   `json:"previous_secret,omitempty"`
	PreviousSecretExpiresAt string   `json:"previous_secret_expires_at,omitempty"`
	Enabled                 *bool    `json:"enabled,omitempty"`
	Suspended               bool     `json:"suspended,omitempty"`
	SuspendReason           string   `json:"suspend_reason,omitempty"`
	Plan                    string   `json:"plan,omitempty"`
	Provider                string   `json:"provider,omitempty"`
	AllowedOrigins          []string `json:"allowed_origins,omitempty"`
	MaxNumber               int      `json:"maxnumber,omitempty"`
	Difficulty              int      `json:"difficulty,omitempty"`
	TTLSeconds              int      `json:"ttl_seconds,omitempty"`
	RateLimitPerMinute      int      `json:"rate_limit_per_minute,omitempty"`
	WhiteLabelAllowed       bool     `json:"white_label_allowed,omitempty"`
	GraceEscalated          bool     `json:"grace_escalated,omitempty"`
	PrimaryHostname         string   `json:"primary_hostname,omitempty"`
	AgentPolicy             string   `json:"agent_policy,omitempty"`
	AutoPilotEnabled        bool     `json:"autopilot_enabled,omitempty"`
	RequireOrigin           bool     `json:"require_origin,omitempty"`
	TrustedAgentDirectories []string `json:"trusted_agent_directories,omitempty"`
}

// EffectiveAgentPolicy returns the normalized agent policy (defaulting to allow_verified).
func (s SitekeyConfig) EffectiveAgentPolicy() string {
	p := strings.ToLower(strings.TrimSpace(s.AgentPolicy))
	if p == "" {
		return AgentPolicyAllowVerified
	}
	return p
}

// IsEnabled reports whether this sitekey is active (defaults to true).
func (s SitekeyConfig) IsEnabled() bool {
	if s.Enabled == nil {
		return true
	}
	return *s.Enabled
}

// PreviousSecretValidAt reports whether PreviousSecret is configured and not expired at now.
func (s SitekeyConfig) PreviousSecretValidAt(now time.Time) bool {
	if strings.TrimSpace(s.PreviousSecret) == "" {
		return false
	}
	raw := strings.TrimSpace(s.PreviousSecretExpiresAt)
	if raw == "" {
		return true
	}
	exp, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		exp, err = time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return false
		}
	}
	return !now.UTC().After(exp.UTC())
}

// Config is the complete runtime configuration for the server.
type Config struct {
	Bind                string             `json:"bind"`
	HMACSecret          string             `json:"hmac_secret"`
	HMACPreviousSecrets []string           `json:"hmac_previous_secrets"`
	TrustedProxies      []string           `json:"trusted_proxies"`
	IPWhitelist         []string           `json:"ip_whitelist"`
	StorePath           string             `json:"store_path"`
	RedisAddr           string             `json:"redis_addr"`
	RedisPassword       string             `json:"redis_password"`
	RedisDB             int                `json:"redis_db"`
	WidgetPath          string             `json:"widget_path"`
	ControlPlane        ControlPlaneConfig `json:"control_plane"`
	Sitekeys            []SitekeyConfig    `json:"sitekeys"`

	trustedNets []netip.Prefix
	whitelisted []netip.Prefix
}

// Load builds a Config from an optional YAML/JSON file and environment variables.
// Environment variables always override file values.
func Load(configPath string) (*Config, error) {
	cfg := &Config{
		Bind:           DefaultBindAddr,
		TrustedProxies: splitCSV(DefaultTrustedProxies),
	}

	if configPath == "" {
		configPath = strings.TrimSpace(os.Getenv("WORDYEAH_CONFIG_FILE"))
	}
	if configPath != "" {
		if err := loadConfigFile(configPath, cfg); err != nil {
			return nil, fmt.Errorf("load config file %s: %w", configPath, err)
		}
	}

	if v := strings.TrimSpace(os.Getenv("WORDYEAH_BIND")); v != "" {
		cfg.Bind = v
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_HMAC_SECRET")); v != "" {
		cfg.HMACSecret = v
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_HMAC_PREVIOUS_SECRETS")); v != "" {
		cfg.HMACPreviousSecrets = splitCSV(v)
	}
	if v, ok := os.LookupEnv("WORDYEAH_TRUSTED_PROXIES"); ok {
		cfg.TrustedProxies = splitCSV(v)
	}
	if v, ok := os.LookupEnv("WORDYEAH_IP_WHITELIST"); ok {
		cfg.IPWhitelist = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_STORE_PATH")); v != "" {
		cfg.StorePath = v
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_REDIS_ADDR")); v != "" {
		cfg.RedisAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_REDIS_PASSWORD")); v != "" {
		cfg.RedisPassword = v
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_REDIS_DB")); v != "" {
		db, err := strconv.Atoi(v)
		if err != nil || db < 0 {
			return nil, fmt.Errorf("invalid WORDYEAH_REDIS_DB: %q", v)
		}
		cfg.RedisDB = db
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_WIDGET_PATH")); v != "" {
		cfg.WidgetPath = v
	}
	applyControlPlaneEnv(&cfg.ControlPlane)

	if sitekeysFile := strings.TrimSpace(os.Getenv("WORDYEAH_SITEKEYS_FILE")); sitekeysFile != "" {
		sks, err := loadSitekeysFile(sitekeysFile)
		if err != nil {
			return nil, fmt.Errorf("load WORDYEAH_SITEKEYS_FILE: %w", err)
		}
		cfg.Sitekeys = sks
	}
	if sitekeysJSON := strings.TrimSpace(os.Getenv("WORDYEAH_SITEKEYS_JSON")); sitekeysJSON != "" {
		sks, err := parseSitekeysJSON([]byte(sitekeysJSON))
		if err != nil {
			return nil, fmt.Errorf("parse WORDYEAH_SITEKEYS_JSON: %w", err)
		}
		cfg.Sitekeys = sks
	}

	if err := cfg.Finalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Finalize normalizes defaults and parses CIDR lists.
func (c *Config) Finalize() error {
	if strings.TrimSpace(c.Bind) == "" {
		c.Bind = DefaultBindAddr
	}
	var err error
	c.trustedNets, err = ParsePrefixes(c.TrustedProxies)
	if err != nil {
		return fmt.Errorf("invalid trusted_proxies: %w", err)
	}
	c.whitelisted, err = ParsePrefixes(c.IPWhitelist)
	if err != nil {
		return fmt.Errorf("invalid ip_whitelist: %w", err)
	}
	if err := c.ControlPlane.finalize(); err != nil {
		return err
	}

	return NormalizeSitekeys(c.Sitekeys)
}

// NormalizeSitekeys validates and fills default values for a slice of sitekeys in place.
func NormalizeSitekeys(sitekeys []SitekeyConfig) error {
	seen := make(map[string]struct{}, len(sitekeys))
	for i := range sitekeys {
		sk := &sitekeys[i]
		sk.Sitekey = strings.TrimSpace(sk.Sitekey)
		sk.Secret = strings.TrimSpace(sk.Secret)
		sk.PreviousSecret = strings.TrimSpace(sk.PreviousSecret)
		sk.PreviousSecretExpiresAt = strings.TrimSpace(sk.PreviousSecretExpiresAt)
		sk.SuspendReason = strings.TrimSpace(sk.SuspendReason)
		sk.Plan = strings.TrimSpace(sk.Plan)
		if sk.Sitekey == "" {
			return errors.New("sitekey entry missing sitekey field")
		}
		if sk.Secret == "" {
			return fmt.Errorf("sitekey %q missing secret field", sk.Sitekey)
		}
		if _, dup := seen[sk.Sitekey]; dup {
			return fmt.Errorf("duplicate sitekey %q", sk.Sitekey)
		}
		seen[sk.Sitekey] = struct{}{}

		if strings.TrimSpace(sk.Provider) == "" {
			sk.Provider = DefaultProvider
		}
		sk.Provider = strings.ToLower(strings.TrimSpace(sk.Provider))
		if sk.MaxNumber <= 0 {
			sk.MaxNumber = DefaultMaxNumber
		}
		if sk.Difficulty <= 0 {
			sk.Difficulty = DefaultDifficulty
		}
		if sk.TTLSeconds <= 0 {
			sk.TTLSeconds = DefaultTTLSeconds
		}
		if sk.RateLimitPerMinute <= 0 {
			sk.RateLimitPerMinute = DefaultRateLimitPerMinute
		}
		if sk.PrimaryHostname == "" {
			sk.PrimaryHostname = derivePrimaryHostname(sk.AllowedOrigins)
		}
		sk.AgentPolicy = strings.ToLower(strings.TrimSpace(sk.AgentPolicy))
		if sk.AgentPolicy == "" {
			sk.AgentPolicy = AgentPolicyAllowVerified
		}
		switch sk.AgentPolicy {
		case AgentPolicyAllowVerified, AgentPolicyPowOnly, AgentPolicyBlockAgents:
		default:
			return fmt.Errorf("sitekey %q has invalid agent_policy %q", sk.Sitekey, sk.AgentPolicy)
		}
		sk.TrustedAgentDirectories = normalizeTrustedAgentDirectories(sk.TrustedAgentDirectories)
	}
	return nil
}

func normalizeTrustedAgentDirectories(entries []string) []string {
	if len(entries) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		s := strings.ToLower(strings.TrimSpace(raw))
		s = strings.TrimRight(s, "/")
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "https://") {
			if u, err := parseStrictOriginURL(s); err == nil {
				host := strings.ToLower(u.Hostname())
				port := u.Port()
				if strings.Contains(host, ":") {
					host = "[" + host + "]"
				}
				if port != "" && port != "443" {
					s = "https://" + host + ":" + port
				} else {
					s = "https://" + host
				}
			}
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func loadConfigFile(path string, cfg *Config) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '{' {
		return json.Unmarshal(trimmed, cfg)
	}
	return parseYAMLConfig(string(trimmed), cfg)
}

func loadSitekeysFile(path string) ([]SitekeyConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' || trimmed[0] == '{' {
		return parseSitekeysJSON(trimmed)
	}
	tmp := &Config{}
	if err := parseYAMLConfig(string(trimmed), tmp); err != nil {
		return nil, err
	}
	return tmp.Sitekeys, nil
}

func parseSitekeysJSON(raw []byte) ([]SitekeyConfig, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var list []SitekeyConfig
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var wrapper struct {
		Sitekeys []SitekeyConfig `json:"sitekeys"`
	}
	if err := json.Unmarshal(trimmed, &wrapper); err != nil {
		return nil, err
	}
	return wrapper.Sitekeys, nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// ParsePrefixes parses IP addresses and CIDR blocks into normalized netip.Prefix entries.
func ParsePrefixes(entries []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(entries))
	for _, item := range entries {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			pfx, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("parse CIDR %q: %w", item, err)
			}
			out = append(out, pfx.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("parse IP %q: %w", item, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func derivePrimaryHostname(origins []string) string {
	for _, o := range origins {
		o = strings.TrimSpace(o)
		if o == "" || o == "*" {
			continue
		}
		host := extractOriginHost(o)
		if host != "" {
			return host
		}
	}
	return ""
}
