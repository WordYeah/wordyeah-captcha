package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/wordyeah/wordyeah-captcha/internal/adaptive"
	"github.com/wordyeah/wordyeah-captcha/internal/config"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
	"github.com/wordyeah/wordyeah-captcha/internal/metrics"
	"github.com/wordyeah/wordyeah-captcha/internal/server"
	"github.com/wordyeah/wordyeah-captcha/internal/store"
)

const (
	defaultInitConfigPath = "wordyeah-captcha.yaml"
	defaultInitStorePath  = "./wordyeah-replay.log"
	minHMACSecretBytes    = 16
	builtinStandards      = "wordyeah-pow-v2, RFC-9421, RFC-9457, RFC-9576, W3C-Trace-Context, WCAG-2.2-AA"
)

type cliFlags struct {
	configPath     string
	healthcheck    bool
	showVersion    bool
	checkConfig    bool
	initConfig     bool
	initOut        string
	force          bool
	quickstart     bool
	quickstartBind string
}

func parseFlags(args []string, stderr io.Writer) (*cliFlags, error) {
	f := &cliFlags{}
	fs := flag.NewFlagSet("wordyeah-captcha", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVar(&f.configPath, "config", "", "Path to YAML or JSON config file (overrides WORDYEAH_CONFIG_FILE)")
	fs.BoolVar(&f.healthcheck, "healthcheck", false, "Run an HTTP health check against the configured bind address and exit")
	fs.BoolVar(&f.showVersion, "version", false, "Print version, GOOS/GOARCH, and built-in standards, then exit")
	fs.BoolVar(&f.checkConfig, "check-config", false, "Validate configuration and exit without binding any port")
	fs.BoolVar(&f.initConfig, "init", false, "Generate a starter YAML config file (mode 0600) with CSPRNG secrets and exit")
	fs.StringVar(&f.initOut, "init-out", defaultInitConfigPath, "Output file path for -init")
	fs.BoolVar(&f.force, "force", false, "Allow -init to overwrite an existing config file")
	fs.BoolVar(&f.quickstart, "quickstart", false, "Start a zero-config local demo server with in-memory replay store")
	fs.StringVar(&f.quickstartBind, "quickstart-bind", config.DefaultBindAddr, "Bind address for -quickstart")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q (prefix CLI flags with '-')", fs.Arg(0))
	}

	modes := 0
	for _, enabled := range []bool{f.showVersion, f.initConfig, f.checkConfig, f.healthcheck, f.quickstart} {
		if enabled {
			modes++
		}
	}
	if modes > 1 {
		return nil, errors.New("flags -version, -init, -check-config, -healthcheck, and -quickstart are mutually exclusive")
	}
	return f, nil
}

// runOneshotCLI handles non-daemon CLI flags (-version, -init, -check-config, -healthcheck).
// When handled is false, the caller should proceed with starting the HTTP server.
func runOneshotCLI(f *cliFlags, ver string, stdout, stderr io.Writer) (handled bool, exitCode int) {
	switch {
	case f.showVersion:
		printVersion(stdout, ver)
		return true, 0

	case f.initConfig:
		if err := runInitConfig(f.initOut, f.force, stdout); err != nil {
			fmt.Fprintf(stderr, "wordyeah-captcha: init error: %v\n", err)
			return true, 1
		}
		return true, 0

	case f.checkConfig:
		return true, runCheckConfig(f.configPath, stdout, stderr)

	case f.healthcheck:
		cfg, err := config.Load(f.configPath)
		if err != nil {
			fmt.Fprintf(stderr, "wordyeah-captcha: config error: %v\n", err)
			return true, 1
		}
		if err := runHealthcheck(cfg.Bind); err != nil {
			fmt.Fprintf(stderr, "healthcheck failed: %v\n", err)
			return true, 1
		}
		return true, 0

	default:
		return false, 0
	}
}

func printVersion(w io.Writer, ver string) {
	v := strings.TrimSpace(ver)
	if v == "" {
		v = "dev"
	}
	fmt.Fprintf(w, "wordyeah-captcha %s (%s/%s)\n", v, runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(w, "standards: %s\n", builtinStandards)
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("crypto/rand read: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func generateCSPRNGCredentials() (hmacSecret, sitekey, secret string, err error) {
	hmacSecret, err = randomHex(32)
	if err != nil {
		return "", "", "", err
	}
	pkHex, err := randomHex(12)
	if err != nil {
		return "", "", "", err
	}
	skHex, err := randomHex(16)
	if err != nil {
		return "", "", "", err
	}
	return hmacSecret, "wy_pk_" + pkHex, "wy_sk_" + skHex, nil
}

func runInitConfig(outPath string, force bool, stdout io.Writer) error {
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		outPath = defaultInitConfigPath
	}

	if info, err := os.Lstat(outPath); err == nil {
		if info.IsDir() {
			return fmt.Errorf("target path %q is a directory", outPath)
		}
		if !force {
			return fmt.Errorf("file %q already exists (pass -force to overwrite)", outPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %q: %w", outPath, err)
	}

	hmacSecret, sitekey, secret, err := generateCSPRNGCredentials()
	if err != nil {
		return err
	}

	parentDir := filepath.Dir(outPath)
	if parentDir != "." && parentDir != "" {
		if err := os.MkdirAll(parentDir, 0o700); err != nil {
			return fmt.Errorf("create parent directory %q: %w", parentDir, err)
		}
	}

	yamlBody := renderStarterYAML(hmacSecret, sitekey, secret)

	openFlags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		openFlags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(outPath, openFlags, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("file %q already exists (pass -force to overwrite)", outPath)
		}
		return fmt.Errorf("open %q: %w", outPath, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod %q: %w", outPath, err)
	}
	if _, err := io.WriteString(f, yamlBody); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %q: %w", outPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %q: %w", outPath, err)
	}
	if err := os.Chmod(outPath, 0o600); err != nil {
		return fmt.Errorf("enforce 0600 on %q: %w", outPath, err)
	}

	fmt.Fprintf(stdout, "Generated WordYeah Captcha config: %s (mode 0600)\n", outPath)
	fmt.Fprintf(stdout, "Sitekey: %s\n", sitekey)
	fmt.Fprintf(stdout, "Security note: keep %s private (0600) and never expose hmac_secret or %s in client-side code or git.\n\n", outPath, secret[:9]+"...")
	fmt.Fprintf(stdout, "1. Validate and start the server:\n")
	fmt.Fprintf(stdout, "   ./wordyeah-captcha -check-config -config %s\n", outPath)
	fmt.Fprintf(stdout, "   ./wordyeah-captcha -config %s\n\n", outPath)
	fmt.Fprintf(stdout, "2. Issue a test PoW challenge:\n")
	fmt.Fprintf(stdout, "   curl -sS -X POST http://127.0.0.1:8080/v1/public/challenge/issue \\\n")
	fmt.Fprintf(stdout, "     -H \"Origin: http://127.0.0.1:8080\" \\\n")
	fmt.Fprintf(stdout, "     -H \"Content-Type: application/json\" \\\n")
	fmt.Fprintf(stdout, "     -d '{\"sitekey\":\"%s\"}'\n\n", sitekey)
	fmt.Fprintf(stdout, "3. Minimal HTML embed snippet:\n")
	fmt.Fprintf(stdout, "   <div class=\"wordyeah-challenge\" data-sitekey=\"%s\" data-endpoint=\"http://127.0.0.1:8080/v1/public/challenge/issue\"></div>\n", sitekey)
	fmt.Fprintf(stdout, "   <script src=\"http://127.0.0.1:8080/v1/public/widget.js\" async defer></script>\n")
	return nil
}

func renderStarterYAML(hmacSecret, sitekey, secret string) string {
	var b strings.Builder
	b.WriteString("# Generated by `wordyeah-captcha -init` (permissions 0600)\n")
	b.WriteString("# Keep hmac_secret and sitekey secret confidential; do not commit this file to version control.\n\n")
	b.WriteString("bind: \"127.0.0.1:8080\"\n")
	fmt.Fprintf(&b, "hmac_secret: %q\n", hmacSecret)
	b.WriteString("hmac_previous_secrets: []\n")
	b.WriteString("trusted_proxies:\n")
	b.WriteString("  - \"127.0.0.1\"\n")
	b.WriteString("  - \"::1\"\n")
	b.WriteString("ip_whitelist: []\n")
	fmt.Fprintf(&b, "store_path: %q\n", defaultInitStorePath)
	b.WriteString("redis_addr: \"\"\n")
	b.WriteString("redis_db: 0\n")
	b.WriteString("widget_path: \"\"\n\n")
	b.WriteString("sitekeys:\n")
	fmt.Fprintf(&b, "  - sitekey: %q\n", sitekey)
	fmt.Fprintf(&b, "    secret: %q\n", secret)
	b.WriteString("    enabled: true\n")
	fmt.Fprintf(&b, "    provider: %q\n", wycrypto.ProviderPowV2)
	b.WriteString("    allowed_origins:\n")
	b.WriteString("      - \"http://127.0.0.1:8080\"\n")
	b.WriteString("      - \"http://localhost:8080\"\n")
	b.WriteString("    require_origin: false\n")
	b.WriteString("    difficulty: 4\n")
	b.WriteString("    maxnumber: 50000\n")
	b.WriteString("    ttl_seconds: 300\n")
	b.WriteString("    rate_limit_per_minute: 120\n")
	b.WriteString("    autopilot_enabled: true\n")
	b.WriteString("    agent_policy: \"allow_verified\"\n")
	return b.String()
}

type configCheckReport struct {
	Bind            string
	HMACSecretBytes int
	ControlPlane    bool
	ControlPlaneURL string
	TotalSitekeys   int
	ValidSitekeys   int
	StoreMode       string
	Errors          []string
}

func runCheckConfig(configPath string, stdout, stderr io.Writer) int {
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stdout, "config_check: FAIL\n")
		fmt.Fprintf(stdout, "error: %v\n", err)
		fmt.Fprintf(stderr, "wordyeah-captcha: check-config failed: %v\n", err)
		return 1
	}

	rep := validateLoadedConfig(cfg)
	status := "PASS"
	if len(rep.Errors) > 0 {
		status = "FAIL"
	}

	fmt.Fprintf(stdout, "config_check: %s\n", status)
	fmt.Fprintf(stdout, "bind: %s\n", rep.Bind)
	if rep.HMACSecretBytes >= minHMACSecretBytes {
		fmt.Fprintf(stdout, "hmac_secret: ok (%d bytes)\n", rep.HMACSecretBytes)
	} else {
		fmt.Fprintf(stdout, "hmac_secret: invalid (%d bytes, minimum %d)\n", rep.HMACSecretBytes, minHMACSecretBytes)
	}
	if rep.ControlPlane {
		fmt.Fprintf(stdout, "control_plane: enabled (%s)\n", rep.ControlPlaneURL)
	} else {
		fmt.Fprintf(stdout, "control_plane: disabled\n")
	}
	fmt.Fprintf(stdout, "sitekeys: %d valid active (%d total)\n", rep.ValidSitekeys, rep.TotalSitekeys)
	fmt.Fprintf(stdout, "store: %s\n", rep.StoreMode)

	for _, e := range rep.Errors {
		fmt.Fprintf(stdout, "error: %s\n", e)
		fmt.Fprintf(stderr, "wordyeah-captcha: check-config error: %s\n", e)
	}
	if len(rep.Errors) > 0 {
		return 1
	}
	return 0
}

func validateLoadedConfig(cfg *config.Config) configCheckReport {
	rep := configCheckReport{
		Bind:            strings.TrimSpace(cfg.Bind),
		ControlPlane:    cfg.ControlPlane.Enabled(),
		ControlPlaneURL: strings.TrimSpace(cfg.ControlPlane.URL),
		TotalSitekeys:   len(cfg.Sitekeys),
	}

	secret := strings.TrimSpace(cfg.HMACSecret)
	rep.HMACSecretBytes = len(secret)
	if secret == "" {
		rep.Errors = append(rep.Errors, "hmac_secret is empty; run 'wordyeah-captcha --init' to generate a random secret or set WORDYEAH_HMAC_SECRET")
	} else if len(secret) < minHMACSecretBytes {
		rep.Errors = append(rep.Errors, fmt.Sprintf("hmac_secret must be at least %d bytes (got %d bytes); run 'wordyeah-captcha --init' to generate a 32-byte hex secret", minHMACSecretBytes, len(secret)))
	}

	for i, sk := range cfg.Sitekeys {
		skID := strings.TrimSpace(sk.Sitekey)
		skSecret := strings.TrimSpace(sk.Secret)
		prov := strings.ToLower(strings.TrimSpace(sk.Provider))

		entryOK := true
		if skID == "" {
			rep.Errors = append(rep.Errors, fmt.Sprintf("sitekeys[%d] is missing sitekey", i))
			entryOK = false
		}
		if skSecret == "" {
			label := skID
			if label == "" {
				label = fmt.Sprintf("sitekeys[%d]", i)
			}
			rep.Errors = append(rep.Errors, fmt.Sprintf("sitekey %q is missing secret", label))
			entryOK = false
		}
		if !isSupportedProvider(prov) {
			label := skID
			if label == "" {
				label = fmt.Sprintf("sitekeys[%d]", i)
			}
			rep.Errors = append(rep.Errors, fmt.Sprintf("sitekey %q has invalid provider %q (supported: wordyeah-pow-v2, altcha-sha256-v1, cap-sha256-v1)", label, sk.Provider))
			entryOK = false
		}
		if entryOK && sk.IsEnabled() && !sk.Suspended {
			rep.ValidSitekeys++
		}
	}

	if !rep.ControlPlane && rep.ValidSitekeys == 0 {
		rep.Errors = append(rep.Errors, "configuration requires either control_plane.url or at least 1 active valid sitekey")
	}

	storePath := strings.TrimSpace(cfg.StorePath)
	if storePath == "" {
		if strings.TrimSpace(cfg.RedisAddr) != "" {
			rep.StoreMode = fmt.Sprintf("redis (%s) + memory fallback", strings.TrimSpace(cfg.RedisAddr))
		} else {
			rep.StoreMode = "memory"
		}
	} else {
		if err := checkStorePathWritable(storePath); err != nil {
			rep.StoreMode = fmt.Sprintf("file (%s, unwritable)", storePath)
			rep.Errors = append(rep.Errors, err.Error())
		} else if strings.TrimSpace(cfg.RedisAddr) != "" {
			rep.StoreMode = fmt.Sprintf("redis (%s) + file (%s, writable)", strings.TrimSpace(cfg.RedisAddr), storePath)
		} else {
			rep.StoreMode = fmt.Sprintf("file (%s, writable)", storePath)
		}
	}

	return rep
}

func isSupportedProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case wycrypto.ProviderPowV2, wycrypto.ProviderAltcha, wycrypto.ProviderCap:
		return true
	default:
		return false
	}
}

func checkStorePathWritable(storePath string) error {
	cleaned := filepath.Clean(strings.TrimSpace(storePath))
	if st, err := os.Stat(cleaned); err == nil {
		if st.IsDir() {
			return fmt.Errorf("store_path %q points to a directory, expected a file path", storePath)
		}
		f, openErr := os.OpenFile(cleaned, os.O_WRONLY|os.O_APPEND, 0)
		if openErr != nil {
			return fmt.Errorf("store_path %q is not writable: %w", storePath, openErr)
		}
		_ = f.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat store_path %q: %w", storePath, err)
	}

	parentDir := filepath.Dir(cleaned)
	pInfo, err := os.Stat(parentDir)
	if err != nil {
		return fmt.Errorf("store_path parent directory %q is not accessible: %w", parentDir, err)
	}
	if !pInfo.IsDir() {
		return fmt.Errorf("store_path parent %q is not a directory", parentDir)
	}

	tmp, err := os.CreateTemp(parentDir, ".wordyeah-check-*")
	if err != nil {
		return fmt.Errorf("store_path parent directory %q is not writable: %w", parentDir, err)
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(tmpName)
	return nil
}

func buildQuickstartConfig(bindAddr string) (*config.Config, error) {
	bind := strings.TrimSpace(bindAddr)
	if bind == "" {
		bind = config.DefaultBindAddr
	}

	hmacSecret, sitekey, secret, err := generateCSPRNGCredentials()
	if err != nil {
		return nil, err
	}

	enabled := true
	cfg := &config.Config{
		Bind:           bind,
		HMACSecret:     hmacSecret,
		TrustedProxies: []string{"127.0.0.1", "::1"},
		StorePath:      "",
		RedisAddr:      "",
		Sitekeys: []config.SitekeyConfig{
			{
				Sitekey:            sitekey,
				Secret:             secret,
				Enabled:            &enabled,
				Provider:           wycrypto.ProviderPowV2,
				AllowedOrigins:     quickstartAllowedOrigins(bind),
				MaxNumber:          50000,
				Difficulty:         4,
				TTLSeconds:         300,
				RateLimitPerMinute: 120,
				AutoPilotEnabled:   true,
				AgentPolicy:        config.AgentPolicyAllowVerified,
			},
		},
	}
	if err := cfg.Finalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func quickstartAllowedOrigins(bind string) []string {
	port := "8080"
	host := "127.0.0.1"
	if h, p, err := net.SplitHostPort(strings.TrimSpace(bind)); err == nil {
		if p != "" && p != "0" {
			port = p
		}
		if h != "" {
			host = strings.Trim(h, "[]")
		}
	}
	origins := []string{
		"http://127.0.0.1:" + port,
		"http://localhost:" + port,
	}
	if host != "" && host != "127.0.0.1" && host != "localhost" && host != "0.0.0.0" && host != "::" {
		custom := "http://" + net.JoinHostPort(host, port)
		origins = append(origins, custom)
	}
	return origins
}

func quickstartDisplayBaseURL(addr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "http://127.0.0.1:8080"
	}
	h := strings.Trim(host, "[]")
	if h == "" || h == "0.0.0.0" || h == "::" {
		h = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(h, port)
}

func formatQuickstartBanner(boundAddr string, sk config.SitekeyConfig) string {
	base := quickstartDisplayBaseURL(boundAddr)
	var b strings.Builder
	b.WriteString("wordyeah-captcha quickstart ready (in-memory store, ephemeral CSPRNG keys)\n")
	fmt.Fprintf(&b, "  provider:  %s\n", sk.Provider)
	fmt.Fprintf(&b, "  sitekey:   %s\n", sk.Sitekey)
	fmt.Fprintf(&b, "  secret:    %s\n", sk.Secret)
	fmt.Fprintf(&b, "  healthz:   %s/healthz\n", base)
	fmt.Fprintf(&b, "  agent:     %s/.well-known/wordyeah-agent.json\n", base)
	fmt.Fprintf(&b, "  widget.js: %s/v1/public/widget.js\n", base)
	fmt.Fprintf(&b, "  try issue: curl -sS -X POST %s/v1/public/challenge/issue -H \"Origin: %s\" -H \"Content-Type: application/json\" -d '{\"sitekey\":\"%s\"}'", base, base, sk.Sitekey)
	return b.String()
}

func newServerComponents(cfg *config.Config) (*server.Server, store.ReplayStore, *wycrypto.KeyRing, error) {
	keyRing, err := wycrypto.NewKeyRing(cfg.HMACSecret, cfg.HMACPreviousSecrets)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("hmac keyring error: %w", err)
	}
	replayStore, err := initStore(cfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("store init error: %w", err)
	}
	challengeSvc := wycrypto.NewService(keyRing)
	limiter := adaptive.NewLimiter()
	reg := metrics.NewRegistry()
	srv := server.New(cfg, challengeSvc, replayStore, limiter, reg)
	return srv, replayStore, keyRing, nil
}
