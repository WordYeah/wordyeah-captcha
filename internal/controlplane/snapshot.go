package controlplane

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/wordyeah/wordyeah-captcha/internal/agentpass"
	"github.com/wordyeah/wordyeah-captcha/internal/config"
)

const (
	SignatureHeader  = "X-WordYeah-Signature"
	SignaturePrefix  = "sha256="
	maxSnapshotBytes = 16 * 1024 * 1024
)

// SnapshotPayload matches the /internal/v1/snapshot wire contract.
type SnapshotPayload struct {
	SchemaVersion    int                        `json:"schema_version"`
	Revision         int64                      `json:"revision"`
	GeneratedAt      string                     `json:"generated_at"`
	Sitekeys         []config.SitekeyConfig     `json:"sitekeys"`
	BlockedOrigins   []string                   `json:"blocked_origins"`
	BlockedCIDRs     []string                   `json:"blocked_cidrs"`
	AgentPublicKeys  []agentpass.PublicKeyEntry `json:"agent_public_keys,omitempty"`
	RevokedAgentJTIs []string                   `json:"revoked_agent_jtis,omitempty"`
}

// RuntimeState is an immutable, lock-free snapshot of active sitekeys and blocklists.
type RuntimeState struct {
	Revision        int64
	GeneratedAt     string
	Sitekeys        map[string]config.SitekeyConfig
	BlockedOrigins  []string
	BlockedCIDRs    []netip.Prefix
	AgentPublicKeys []agentpass.PublicKeyEntry
	AgentVerifier   *agentpass.Verifier
}

// NewStaticState builds a RuntimeState from local static sitekeys (standalone mode).
func NewStaticState(sitekeys []config.SitekeyConfig) *RuntimeState {
	m := make(map[string]config.SitekeyConfig, len(sitekeys))
	for _, sk := range sitekeys {
		cp := sk
		if len(sk.AllowedOrigins) > 0 {
			cp.AllowedOrigins = append([]string(nil), sk.AllowedOrigins...)
		}
		if len(sk.TrustedAgentDirectories) > 0 {
			cp.TrustedAgentDirectories = append([]string(nil), sk.TrustedAgentDirectories...)
		}
		m[sk.Sitekey] = cp
	}
	return &RuntimeState{
		Sitekeys: m,
	}
}

// BuildRuntimeState validates a SnapshotPayload and compiles it into an immutable RuntimeState.
func BuildRuntimeState(snap SnapshotPayload) (*RuntimeState, error) {
	if snap.SchemaVersion != 0 && snap.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported snapshot schema_version: %d", snap.SchemaVersion)
	}
	sitekeys := make([]config.SitekeyConfig, len(snap.Sitekeys))
	for i, sk := range snap.Sitekeys {
		cp := sk
		if len(sk.AllowedOrigins) > 0 {
			cp.AllowedOrigins = append([]string(nil), sk.AllowedOrigins...)
		}
		if len(sk.TrustedAgentDirectories) > 0 {
			cp.TrustedAgentDirectories = append([]string(nil), sk.TrustedAgentDirectories...)
		}
		sitekeys[i] = cp
	}
	if err := config.NormalizeSitekeys(sitekeys); err != nil {
		return nil, fmt.Errorf("normalize snapshot sitekeys: %w", err)
	}
	blockedCIDRs, err := config.ParsePrefixes(snap.BlockedCIDRs)
	if err != nil {
		return nil, fmt.Errorf("parse snapshot blocked_cidrs: %w", err)
	}

	skMap := make(map[string]config.SitekeyConfig, len(sitekeys))
	for _, sk := range sitekeys {
		skMap[sk.Sitekey] = sk
	}
	blockedOrigins := make([]string, 0, len(snap.BlockedOrigins))
	for _, o := range snap.BlockedOrigins {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			blockedOrigins = append(blockedOrigins, trimmed)
		}
	}

	var agentKeys []agentpass.PublicKeyEntry
	var agentVerifier *agentpass.Verifier
	if len(snap.AgentPublicKeys) > 0 {
		agentKeys = make([]agentpass.PublicKeyEntry, len(snap.AgentPublicKeys))
		for i, k := range snap.AgentPublicKeys {
			cp := k
			if len(k.AllowedSitekeys) > 0 {
				cp.AllowedSitekeys = append([]string(nil), k.AllowedSitekeys...)
			}
			agentKeys[i] = cp
		}
		agentVerifier = agentpass.NewVerifier(agentKeys, snap.RevokedAgentJTIs)
	}

	return &RuntimeState{
		Revision:        snap.Revision,
		GeneratedAt:     strings.TrimSpace(snap.GeneratedAt),
		Sitekeys:        skMap,
		BlockedOrigins:  blockedOrigins,
		BlockedCIDRs:    blockedCIDRs,
		AgentPublicKeys: agentKeys,
		AgentVerifier:   agentVerifier,
	}, nil
}

// ParseSnapshot parses raw JSON bytes into a compiled RuntimeState.
func ParseSnapshot(raw []byte) (*RuntimeState, error) {
	var snap SnapshotPayload
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("decode snapshot json: %w", err)
	}
	return BuildRuntimeState(snap)
}

// IsCIDRBlocked reports whether addr matches any blocked CIDR prefix.
func (r *RuntimeState) IsCIDRBlocked(addr netip.Addr) bool {
	if r == nil || len(r.BlockedCIDRs) == 0 || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range r.BlockedCIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// IsOriginBlocked reports whether Origin or Referer matches any blocked origin pattern.
func (r *RuntimeState) IsOriginBlocked(originHeader, refererHeader string) bool {
	if r == nil || len(r.BlockedOrigins) == 0 {
		return false
	}
	return config.IsOriginBlocked(r.BlockedOrigins, originHeader, refererHeader)
}

// SignPayload returns the X-WordYeah-Signature header value ("sha256=<hex>").
func SignPayload(secret string, raw []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(raw)
	return SignaturePrefix + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature verifies an X-WordYeah-Signature header in constant time.
func VerifySignature(secret string, raw []byte, sigHeader string) bool {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return false
	}
	sigHeader = strings.TrimSpace(sigHeader)
	if !strings.HasPrefix(sigHeader, SignaturePrefix) {
		return false
	}
	hexPart := strings.TrimPrefix(sigHeader, SignaturePrefix)
	expected, err := hex.DecodeString(hexPart)
	if err != nil || len(expected) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(raw)
	actual := mac.Sum(nil)
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// SaveCacheAtomic atomically writes the verified snapshot JSON to disk.
func SaveCacheAtomic(path string, raw []byte) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("mkdir cache dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".wy-snapshot-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp cache file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp cache file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp cache file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp cache file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp cache file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename cache file: %w", err)
	}
	cleanup = false
	return nil
}

// LoadCacheFile reads and parses a persisted snapshot cache file from disk.
func LoadCacheFile(path string) (*RuntimeState, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("empty cache path")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseSnapshot(raw)
}
