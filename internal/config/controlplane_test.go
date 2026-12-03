package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestControlPlaneYAMLAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yamlContent := `
bind: "127.0.0.1:8080"
hmac_secret: "local-secret"
control_plane:
  url: "https://console.wuyan.org/"
  token: "yaml-token"
  hmac_secret: "yaml-hmac"
  node_id: "node-yaml-01"
  sync_interval: "15s"
  cache_path: "/tmp/wy-cache-yaml.json"
sitekeys:
  - sitekey: "wy_pk_demo"
    secret: "wy_sk_primary"
    previous_secret: "wy_sk_prev"
    previous_secret_expires_at: "2026-12-04T09:00:00Z"
    suspended: false
    plan: "free"
    white_label_allowed: false
    grace_escalated: false
    allowed_origins:
      - "https://blog.wuyan.org"
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	t.Setenv("WORDYEAH_CONTROL_PLANE_URL", "https://cp.wuyan.org/")
	t.Setenv("WORDYEAH_CONTROL_PLANE_TOKEN", "env-token")
	t.Setenv("WORDYEAH_CONTROL_PLANE_HMAC_SECRET", "env-hmac")
	t.Setenv("WORDYEAH_CONTROL_PLANE_NODE_ID", "node-env-02")
	t.Setenv("WORDYEAH_CONTROL_PLANE_SYNC_INTERVAL", "20s")
	t.Setenv("WORDYEAH_CONTROL_PLANE_CACHE_PATH", "/tmp/wy-cache-env.json")

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !cfg.ControlPlane.Enabled() {
		t.Fatalf("expected ControlPlane.Enabled() == true")
	}
	if cfg.ControlPlane.URL != "https://cp.wuyan.org" {
		t.Fatalf("unexpected URL: %q", cfg.ControlPlane.URL)
	}
	if cfg.ControlPlane.Token != "env-token" || cfg.ControlPlane.HMACSecret != "env-hmac" {
		t.Fatalf("unexpected token/hmac: %+v", cfg.ControlPlane)
	}
	if cfg.ControlPlane.NodeID != "node-env-02" || cfg.ControlPlane.CachePath != "/tmp/wy-cache-env.json" {
		t.Fatalf("unexpected node/cache: %+v", cfg.ControlPlane)
	}
	dur, err := cfg.ControlPlane.SyncDuration()
	if err != nil || dur != 20*time.Second {
		t.Fatalf("expected 20s sync interval, got %v (err=%v)", dur, err)
	}
	if len(cfg.Sitekeys) != 1 || cfg.Sitekeys[0].PreviousSecret != "wy_sk_prev" {
		t.Fatalf("unexpected sitekeys: %+v", cfg.Sitekeys)
	}
}

func TestControlPlaneDisabledByDefault(t *testing.T) {
	cfg := &Config{Bind: "127.0.0.1:8080"}
	if err := cfg.Finalize(); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	if cfg.ControlPlane.Enabled() {
		t.Fatalf("expected control plane disabled when URL is empty")
	}
}

func TestPreviousSecretValidAt(t *testing.T) {
	sk := SitekeyConfig{
		Sitekey:                 "wy_pk_rot",
		Secret:                  "wy_sk_new",
		PreviousSecret:          "wy_sk_old",
		PreviousSecretExpiresAt: "2026-12-04T09:00:00Z",
	}
	before := time.Date(2026, 12, 4, 8, 59, 59, 0, time.UTC)
	exact := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	after := time.Date(2026, 12, 4, 9, 0, 1, 0, time.UTC)

	if !sk.PreviousSecretValidAt(before) {
		t.Fatalf("expected previous secret valid before expiry")
	}
	if !sk.PreviousSecretValidAt(exact) {
		t.Fatalf("expected previous secret valid at exact expiry")
	}
	if sk.PreviousSecretValidAt(after) {
		t.Fatalf("expected previous secret expired after deadline")
	}

	badExpiry := sk
	badExpiry.PreviousSecretExpiresAt = "not-a-timestamp"
	if badExpiry.PreviousSecretValidAt(before) {
		t.Fatalf("expected malformed expiry timestamp to fail closed")
	}
}

func TestIsOriginBlocked(t *testing.T) {
	blocked := []string{"https://abuse.invalid", "*.spam.invalid"}
	if !IsOriginBlocked(blocked, "https://abuse.invalid", "") {
		t.Fatalf("expected exact origin blocked")
	}
	if !IsOriginBlocked(blocked, "", "https://sub.spam.invalid/form") {
		t.Fatalf("expected wildcard referer blocked")
	}
	if IsOriginBlocked(blocked, "https://blog.wuyan.org", "") {
		t.Fatalf("did not expect clean origin to be blocked")
	}
}
