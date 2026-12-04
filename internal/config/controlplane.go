package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const DefaultControlPlaneSyncInterval = 30 * time.Second

// ControlPlaneConfig configures optional control-plane snapshot sync and usage reporting.
// When URL is empty, the server runs in standalone self-hosted mode with zero background sync.
type ControlPlaneConfig struct {
	URL          string `json:"url,omitempty"`
	Token        string `json:"token,omitempty"`
	HMACSecret   string `json:"hmac_secret,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	Region       string `json:"region,omitempty"`
	SyncInterval string `json:"sync_interval,omitempty"`
	CachePath    string `json:"cache_path,omitempty"`
}

// Enabled reports whether control-plane synchronization is active.
func (c ControlPlaneConfig) Enabled() bool {
	return strings.TrimSpace(c.URL) != ""
}

// SyncDuration parses SyncInterval as a Go duration or integer seconds.
func (c ControlPlaneConfig) SyncDuration() (time.Duration, error) {
	raw := strings.TrimSpace(c.SyncInterval)
	if raw == "" {
		return DefaultControlPlaneSyncInterval, nil
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs <= 0 {
			return 0, fmt.Errorf("control_plane.sync_interval must be positive")
		}
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid control_plane.sync_interval: %q", raw)
	}
	return d, nil
}

func applyControlPlaneEnv(cp *ControlPlaneConfig) {
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_CONTROL_PLANE_URL")); v != "" {
		cp.URL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_CONTROL_PLANE_TOKEN")); v != "" {
		cp.Token = v
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_CONTROL_PLANE_HMAC_SECRET")); v != "" {
		cp.HMACSecret = v
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_CONTROL_PLANE_NODE_ID")); v != "" {
		cp.NodeID = v
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_CONTROL_PLANE_REGION")); v != "" {
		cp.Region = v
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_CONTROL_PLANE_SYNC_INTERVAL")); v != "" {
		cp.SyncInterval = v
	}
	if v := strings.TrimSpace(os.Getenv("WORDYEAH_CONTROL_PLANE_CACHE_PATH")); v != "" {
		cp.CachePath = v
	}
}

func (c *ControlPlaneConfig) finalize() error {
	c.URL = strings.TrimRight(strings.TrimSpace(c.URL), "/")
	c.Token = strings.TrimSpace(c.Token)
	c.HMACSecret = strings.TrimSpace(c.HMACSecret)
	c.NodeID = strings.TrimSpace(c.NodeID)
	c.Region = strings.TrimSpace(c.Region)
	c.SyncInterval = strings.TrimSpace(c.SyncInterval)
	c.CachePath = strings.TrimSpace(c.CachePath)
	if !c.Enabled() {
		return nil
	}
	if _, err := c.SyncDuration(); err != nil {
		return err
	}
	if c.NodeID == "" {
		if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
			c.NodeID = strings.TrimSpace(host)
		} else {
			c.NodeID = "node-unknown"
		}
	}
	return nil
}
