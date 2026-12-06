package config

import (
	"fmt"
	"strconv"
	"strings"
)

// parseYAMLConfig parses a clean subset of YAML for WordYeah Captcha config files
// without requiring any external third-party YAML dependency.
func parseYAMLConfig(src string, cfg *Config) error {
	lines := strings.Split(src, "\n")
	var (
		section        string
		subList        string
		currentSK      *SitekeyConfig
		inSitekeys     bool
		inControlPlane bool
	)

	flushSK := func() {
		if currentSK != nil {
			cfg.Sitekeys = append(cfg.Sitekeys, *currentSK)
			currentSK = nil
		}
	}

	for lineNo, rawLine := range lines {
		line := stripYAMLComment(rawLine)
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := countLeadingSpaces(line)
		trimmed := strings.TrimSpace(line)

		if indent == 0 {
			flushSK()
			inSitekeys = false
			inControlPlane = false
			subList = ""
			section = ""

			key, val, ok := splitYAMLKV(trimmed)
			if !ok {
				return fmt.Errorf("yaml line %d: expected key: value", lineNo+1)
			}
			switch key {
			case "bind":
				cfg.Bind = unquoteYAML(val)
			case "hmac_secret":
				cfg.HMACSecret = unquoteYAML(val)
			case "store_path":
				cfg.StorePath = unquoteYAML(val)
			case "redis_addr":
				cfg.RedisAddr = unquoteYAML(val)
			case "redis_password":
				cfg.RedisPassword = unquoteYAML(val)
			case "redis_db":
				n, err := strconv.Atoi(unquoteYAML(val))
				if err != nil {
					return fmt.Errorf("yaml line %d: invalid redis_db", lineNo+1)
				}
				cfg.RedisDB = n
			case "widget_path":
				cfg.WidgetPath = unquoteYAML(val)
			case "hmac_previous_secrets":
				if val != "" {
					cfg.HMACPreviousSecrets = parseInlineList(val)
				} else {
					cfg.HMACPreviousSecrets = nil
					section = key
				}
			case "trusted_proxies":
				if val != "" {
					cfg.TrustedProxies = parseInlineList(val)
				} else {
					cfg.TrustedProxies = nil
					section = key
				}
			case "ip_whitelist":
				if val != "" {
					cfg.IPWhitelist = parseInlineList(val)
				} else {
					cfg.IPWhitelist = nil
					section = key
				}
			case "control_plane":
				inControlPlane = true
			case "sitekeys":
				inSitekeys = true
			default:
				return fmt.Errorf("yaml line %d: unknown top-level key %q", lineNo+1, key)
			}
			continue
		}

		if inControlPlane {
			if err := applyControlPlaneKV(&cfg.ControlPlane, trimmed, lineNo+1); err != nil {
				return err
			}
			continue
		}

		// Indented lines under top-level string lists.
		if section != "" && strings.HasPrefix(trimmed, "- ") {
			item := unquoteYAML(strings.TrimSpace(trimmed[2:]))
			switch section {
			case "hmac_previous_secrets":
				cfg.HMACPreviousSecrets = append(cfg.HMACPreviousSecrets, item)
			case "trusted_proxies":
				cfg.TrustedProxies = append(cfg.TrustedProxies, item)
			case "ip_whitelist":
				cfg.IPWhitelist = append(cfg.IPWhitelist, item)
			}
			continue
		}

		if !inSitekeys {
			return fmt.Errorf("yaml line %d: unexpected indentation", lineNo+1)
		}

		// Sitekey list item start: "  - sitekey: ..." or "  -"
		// Check sitekey-level indent (<= 2) BEFORE nested subList items so a second
		// sitekey following allowed_origins is never swallowed into AllowedOrigins.
		if strings.HasPrefix(trimmed, "-") && (subList == "" || indent <= 2) {
			subList = ""
			flushSK()
			currentSK = &SitekeyConfig{}
			rest := strings.TrimSpace(trimmed[1:])
			if rest != "" {
				if err := applySitekeyKV(currentSK, rest, &subList, lineNo+1); err != nil {
					return err
				}
			}
			continue
		}

		// Nested list items under allowed_origins or trusted_agent_directories.
		if subList == "allowed_origins" && strings.HasPrefix(trimmed, "- ") {
			if currentSK == nil {
				return fmt.Errorf("yaml line %d: list item without sitekey", lineNo+1)
			}
			currentSK.AllowedOrigins = append(currentSK.AllowedOrigins, unquoteYAML(strings.TrimSpace(trimmed[2:])))
			continue
		}
		if subList == "trusted_agent_directories" && strings.HasPrefix(trimmed, "- ") {
			if currentSK == nil {
				return fmt.Errorf("yaml line %d: list item without sitekey", lineNo+1)
			}
			currentSK.TrustedAgentDirectories = append(currentSK.TrustedAgentDirectories, unquoteYAML(strings.TrimSpace(trimmed[2:])))
			continue
		}

		subList = ""
		if currentSK == nil {
			return fmt.Errorf("yaml line %d: field outside sitekey item", lineNo+1)
		}
		if err := applySitekeyKV(currentSK, trimmed, &subList, lineNo+1); err != nil {
			return err
		}
	}

	flushSK()
	return nil
}

func applyControlPlaneKV(cp *ControlPlaneConfig, line string, lineNo int) error {
	key, val, ok := splitYAMLKV(line)
	if !ok {
		return fmt.Errorf("yaml line %d: expected key: value", lineNo)
	}
	switch key {
	case "url":
		cp.URL = unquoteYAML(val)
	case "token":
		cp.Token = unquoteYAML(val)
	case "hmac_secret":
		cp.HMACSecret = unquoteYAML(val)
	case "node_id":
		cp.NodeID = unquoteYAML(val)
	case "sync_interval":
		cp.SyncInterval = unquoteYAML(val)
	case "cache_path":
		cp.CachePath = unquoteYAML(val)
	default:
		return fmt.Errorf("yaml line %d: unknown control_plane key %q", lineNo, key)
	}
	return nil
}

func applySitekeyKV(sk *SitekeyConfig, line string, subList *string, lineNo int) error {
	key, val, ok := splitYAMLKV(line)
	if !ok {
		return fmt.Errorf("yaml line %d: expected key: value", lineNo)
	}
	switch key {
	case "sitekey":
		sk.Sitekey = unquoteYAML(val)
	case "secret":
		sk.Secret = unquoteYAML(val)
	case "previous_secret":
		sk.PreviousSecret = unquoteYAML(val)
	case "previous_secret_expires_at":
		sk.PreviousSecretExpiresAt = unquoteYAML(val)
	case "provider":
		sk.Provider = unquoteYAML(val)
	case "plan":
		sk.Plan = unquoteYAML(val)
	case "suspend_reason":
		sk.SuspendReason = unquoteYAML(val)
	case "primary_hostname":
		sk.PrimaryHostname = unquoteYAML(val)
	case "agent_policy":
		sk.AgentPolicy = unquoteYAML(val)
	case "autopilot_enabled":
		b, err := strconv.ParseBool(unquoteYAML(val))
		if err != nil {
			return fmt.Errorf("yaml line %d: invalid autopilot_enabled bool", lineNo)
		}
		sk.AutoPilotEnabled = b
	case "require_origin":
		b, err := strconv.ParseBool(unquoteYAML(val))
		if err != nil {
			return fmt.Errorf("yaml line %d: invalid require_origin bool", lineNo)
		}
		sk.RequireOrigin = b
	case "enabled":
		b, err := strconv.ParseBool(unquoteYAML(val))
		if err != nil {
			return fmt.Errorf("yaml line %d: invalid enabled bool", lineNo)
		}
		sk.Enabled = &b
	case "suspended":
		b, err := strconv.ParseBool(unquoteYAML(val))
		if err != nil {
			return fmt.Errorf("yaml line %d: invalid suspended bool", lineNo)
		}
		sk.Suspended = b
	case "white_label_allowed":
		b, err := strconv.ParseBool(unquoteYAML(val))
		if err != nil {
			return fmt.Errorf("yaml line %d: invalid white_label_allowed bool", lineNo)
		}
		sk.WhiteLabelAllowed = b
	case "grace_escalated":
		b, err := strconv.ParseBool(unquoteYAML(val))
		if err != nil {
			return fmt.Errorf("yaml line %d: invalid grace_escalated bool", lineNo)
		}
		sk.GraceEscalated = b
	case "maxnumber":
		n, err := strconv.Atoi(unquoteYAML(val))
		if err != nil {
			return fmt.Errorf("yaml line %d: invalid maxnumber", lineNo)
		}
		sk.MaxNumber = n
	case "difficulty":
		n, err := strconv.Atoi(unquoteYAML(val))
		if err != nil {
			return fmt.Errorf("yaml line %d: invalid difficulty", lineNo)
		}
		sk.Difficulty = n
	case "ttl_seconds":
		n, err := strconv.Atoi(unquoteYAML(val))
		if err != nil {
			return fmt.Errorf("yaml line %d: invalid ttl_seconds", lineNo)
		}
		sk.TTLSeconds = n
	case "rate_limit_per_minute":
		n, err := strconv.Atoi(unquoteYAML(val))
		if err != nil {
			return fmt.Errorf("yaml line %d: invalid rate_limit_per_minute", lineNo)
		}
		sk.RateLimitPerMinute = n
	case "allowed_origins":
		if val != "" {
			sk.AllowedOrigins = parseInlineList(val)
		} else {
			*subList = "allowed_origins"
		}
	case "trusted_agent_directories":
		if val != "" {
			sk.TrustedAgentDirectories = parseInlineList(val)
		} else {
			*subList = "trusted_agent_directories"
		}
	default:
		return fmt.Errorf("yaml line %d: unknown sitekey key %q", lineNo, key)
	}
	return nil
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == '#' && !inSingle && !inDouble {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}
	return line
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func splitYAMLKV(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(s[:idx])
	val := strings.TrimSpace(s[idx+1:])
	return key, val, true
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func parseInlineList(val string) []string {
	val = strings.TrimSpace(val)
	if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
		inner := strings.TrimSpace(val[1 : len(val)-1])
		if inner == "" {
			return nil
		}
		parts := strings.Split(inner, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if item := unquoteYAML(p); item != "" {
				out = append(out, item)
			}
		}
		return out
	}
	if item := unquoteYAML(val); item != "" {
		return []string{item}
	}
	return nil
}
