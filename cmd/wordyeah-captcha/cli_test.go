package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/wordyeah/wordyeah-captcha/internal/config"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
)

func execOneshot(t *testing.T, args ...string) (handled bool, code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	flags, err := parseFlags(args, &errBuf)
	if err != nil {
		if !strings.Contains(errBuf.String(), err.Error()) {
			errBuf.WriteString("wordyeah-captcha: " + err.Error() + "\n")
		}
		return true, 2, outBuf.String(), errBuf.String()
	}
	handled, code = runOneshotCLI(flags, "v0.9.2-test", &outBuf, &errBuf)
	return handled, code, outBuf.String(), errBuf.String()
}

func clearWordYeahEnv(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "WORDYEAH_") {
			if idx := strings.IndexByte(kv, '='); idx > 0 {
				t.Setenv(kv[:idx], "")
				_ = os.Unsetenv(kv[:idx])
			}
		}
	}
}

func TestCLIVersionOutputAndExitCode(t *testing.T) {
	for _, flagArg := range []string{"-version", "--version"} {
		handled, code, stdout, stderr := execOneshot(t, flagArg)
		if !handled || code != 0 {
			t.Fatalf("%s expected handled=true code=0, got handled=%v code=%d stderr=%q", flagArg, handled, code, stderr)
		}
		if stderr != "" {
			t.Fatalf("expected empty stderr, got %q", stderr)
		}
		wantArch := runtime.GOOS + "/" + runtime.GOARCH
		for _, token := range []string{
			"wordyeah-captcha v0.9.2-test",
			wantArch,
			"wordyeah-pow-v2, RFC-9421, RFC-9457, RFC-9576, W3C-Trace-Context, WCAG-2.2-AA",
		} {
			if !strings.Contains(stdout, token) {
				t.Fatalf("version stdout missing %q:\n%s", token, stdout)
			}
		}
	}
}

func TestCLIInitPermissionsRandomnessAndOverwriteGuard(t *testing.T) {
	clearWordYeahEnv(t)
	dir := t.TempDir()
	out1 := filepath.Join(dir, "wy1.yaml")
	out2 := filepath.Join(dir, "wy2.yaml")

	handled, code, stdout, stderr := execOneshot(t, "-init", "-init-out", out1)
	if !handled || code != 0 {
		t.Fatalf("first -init failed: code=%d stderr=%q", code, stderr)
	}

	// Verify stdout guides: startup command, curl command, HTML script snippet, and secret notice.
	for _, expected := range []string{
		"./wordyeah-captcha -config " + out1,
		"curl -sS -X POST http://127.0.0.1:8080/v1/public/challenge/issue",
		"<script src=\"http://127.0.0.1:8080/v1/public/widget.js\" async defer></script>",
		"hmac_secret",
	} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("-init stdout missing %q:\n%s", expected, stdout)
		}
	}

	// Verify strict 0600 permissions on Unix platforms.
	if runtime.GOOS != "windows" {
		st, err := os.Stat(out1)
		if err != nil {
			t.Fatalf("stat %s: %v", out1, err)
		}
		if gotPerm := st.Mode().Perm(); gotPerm != 0o600 {
			t.Fatalf("expected file mode 0600, got %04o", gotPerm)
		}
	}

	raw1, err := os.ReadFile(out1)
	if err != nil {
		t.Fatalf("read %s: %v", out1, err)
	}

	cfg1, err := config.Load(out1)
	if err != nil {
		t.Fatalf("config.Load(%s) failed: %v", out1, err)
	}
	if cfg1.Bind != "127.0.0.1:8080" {
		t.Fatalf("expected bind 127.0.0.1:8080, got %q", cfg1.Bind)
	}
	if cfg1.StorePath != "./wordyeah-replay.log" {
		t.Fatalf("expected store_path ./wordyeah-replay.log, got %q", cfg1.StorePath)
	}
	if len(cfg1.HMACSecret) != 64 {
		t.Fatalf("expected 64-char hex hmac_secret, got len=%d (%q)", len(cfg1.HMACSecret), cfg1.HMACSecret)
	}
	if decoded, err := hex.DecodeString(cfg1.HMACSecret); err != nil || len(decoded) != 32 {
		t.Fatalf("expected valid 32-byte hex hmac_secret, err=%v", err)
	}
	if len(cfg1.Sitekeys) != 1 {
		t.Fatalf("expected 1 sitekey, got %d", len(cfg1.Sitekeys))
	}
	sk1 := cfg1.Sitekeys[0]
	if !strings.HasPrefix(sk1.Sitekey, "wy_pk_") || len(sk1.Sitekey) != len("wy_pk_")+24 {
		t.Fatalf("expected wy_pk_<24hex>, got %q", sk1.Sitekey)
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(sk1.Sitekey, "wy_pk_")); err != nil {
		t.Fatalf("sitekey suffix is not valid hex: %v", err)
	}
	if !strings.HasPrefix(sk1.Secret, "wy_sk_") || len(sk1.Secret) != len("wy_sk_")+32 {
		t.Fatalf("expected wy_sk_<32hex>, got %q", sk1.Secret)
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(sk1.Secret, "wy_sk_")); err != nil {
		t.Fatalf("secret suffix is not valid hex: %v", err)
	}
	if sk1.Provider != wycrypto.ProviderPowV2 || sk1.Difficulty != 4 || sk1.MaxNumber != 50000 || sk1.TTLSeconds != 300 || sk1.RateLimitPerMinute != 120 {
		t.Fatalf("unexpected starter sitekey defaults: %+v", sk1)
	}

	// Second run on existing file without -force must refuse overwrite and keep file intact.
	handled, code, _, stderr = execOneshot(t, "-init", "-init-out", out1)
	if !handled || code == 0 {
		t.Fatalf("expected non-zero exit code without -force, got code=%d", code)
	}
	if !strings.Contains(stderr, "already exists") {
		t.Fatalf("expected already exists message in stderr, got %q", stderr)
	}
	afterRefusal, err := os.ReadFile(out1)
	if err != nil {
		t.Fatalf("read after refusal: %v", err)
	}
	if !bytes.Equal(raw1, afterRefusal) {
		t.Fatalf("existing config file was modified despite missing -force")
	}

	// Second independent init verifies CSPRNG uniqueness across runs.
	handled, code, _, stderr = execOneshot(t, "-init", "-init-out", out2)
	if !handled || code != 0 {
		t.Fatalf("second -init to out2 failed: code=%d stderr=%q", code, stderr)
	}
	cfg2, err := config.Load(out2)
	if err != nil {
		t.Fatalf("config.Load(%s) failed: %v", out2, err)
	}
	if cfg1.HMACSecret == cfg2.HMACSecret || sk1.Sitekey == cfg2.Sitekeys[0].Sitekey || sk1.Secret == cfg2.Sitekeys[0].Secret {
		t.Fatalf("CSPRNG secrets collided across two -init runs")
	}

	// Relax permissions to 0644, then overwrite with -force and verify 0600 is restored.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(out1, 0o644); err != nil {
			t.Fatalf("chmod 0644: %v", err)
		}
	}
	handled, code, _, stderr = execOneshot(t, "-init", "-init-out", out1, "-force")
	if !handled || code != 0 {
		t.Fatalf("-init -force failed: code=%d stderr=%q", code, stderr)
	}
	cfg1Forced, err := config.Load(out1)
	if err != nil {
		t.Fatalf("config.Load forced %s: %v", out1, err)
	}
	if cfg1Forced.HMACSecret == cfg1.HMACSecret {
		t.Fatalf("expected -force to regenerate hmac_secret")
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(out1)
		if err != nil {
			t.Fatalf("stat after -force: %v", err)
		}
		if gotPerm := st.Mode().Perm(); gotPerm != 0o600 {
			t.Fatalf("expected 0600 after -force overwrite, got %04o", gotPerm)
		}
	}
}

func TestCLICheckConfigValidAndInvalidCases(t *testing.T) {
	clearWordYeahEnv(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "wordyeah-captcha.yaml")

	// 1. Config generated by -init passes -check-config (store_path resolved in dir via WORDYEAH_STORE_PATH).
	_, code, _, stderr := execOneshot(t, "-init", "-init-out", cfgPath)
	if code != 0 {
		t.Fatalf("-init failed: %s", stderr)
	}

	existingJournal := filepath.Join(dir, "existing-replay.log")
	sentinel := []byte("preserve-existing-journal-line\n")
	if err := os.WriteFile(existingJournal, sentinel, 0o600); err != nil {
		t.Fatalf("write sentinel journal: %v", err)
	}
	t.Setenv("WORDYEAH_STORE_PATH", existingJournal)

	handled, code, stdout, stderr := execOneshot(t, "-check-config", "-config", cfgPath)
	if !handled || code != 0 {
		t.Fatalf("expected -check-config PASS on -init file, got code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "config_check: PASS") {
		t.Fatalf("expected config_check: PASS in stdout:\n%s", stdout)
	}
	// Ensure existing journal file was neither truncated nor modified.
	afterCheck, err := os.ReadFile(existingJournal)
	if err != nil || !bytes.Equal(sentinel, afterCheck) {
		t.Fatalf("existing store_path file was modified during -check-config")
	}

	// 2. Repository config.example.yaml parses and passes -check-config.
	examplePath := filepath.Join("..", "..", "config.example.yaml")
	_, code, stdout, stderr = execOneshot(t, "-check-config", "-config", examplePath)
	if code != 0 {
		t.Fatalf("expected config.example.yaml to pass -check-config, got code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Reset store_path env override for failure matrix tests.
	clearWordYeahEnv(t)

	// 3. Missing hmac_secret fails and hints --init.
	noSecretCfg := filepath.Join(dir, "no-secret.yaml")
	_ = os.WriteFile(noSecretCfg, []byte(`
bind: "127.0.0.1:8080"
hmac_secret: ""
sitekeys:
  - sitekey: "wy_pk_test"
    secret: "wy_sk_test"
    provider: "wordyeah-pow-v2"
    allowed_origins: ["http://127.0.0.1:8080"]
`), 0o600)
	_, code, stdout, stderr = execOneshot(t, "-check-config", "-config", noSecretCfg)
	if code != 1 || !strings.Contains(stdout, "config_check: FAIL") || !strings.Contains(stderr, "--init") {
		t.Fatalf("expected missing hmac_secret failure with --init hint, got code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 4. Short hmac_secret (< 16 bytes) fails.
	shortSecretCfg := filepath.Join(dir, "short-secret.yaml")
	_ = os.WriteFile(shortSecretCfg, []byte(`
bind: "127.0.0.1:8080"
hmac_secret: "short-15-bytes!"
sitekeys:
  - sitekey: "wy_pk_test"
    secret: "wy_sk_test"
    provider: "wordyeah-pow-v2"
    allowed_origins: ["http://127.0.0.1:8080"]
`), 0o600)
	_, code, stdout, _ = execOneshot(t, "-check-config", "-config", shortSecretCfg)
	if code != 1 || !strings.Contains(stdout, "at least 16 bytes") {
		t.Fatalf("expected short hmac_secret failure, got code=%d stdout=%q", code, stdout)
	}

	// 5. Invalid provider fails.
	badProviderCfg := filepath.Join(dir, "bad-provider.yaml")
	_ = os.WriteFile(badProviderCfg, []byte(`
bind: "127.0.0.1:8080"
hmac_secret: "0123456789abcdef0123456789abcdef"
sitekeys:
  - sitekey: "wy_pk_test"
    secret: "wy_sk_test"
    provider: "unsupported-pow-v99"
    allowed_origins: ["http://127.0.0.1:8080"]
`), 0o600)
	_, code, stdout, _ = execOneshot(t, "-check-config", "-config", badProviderCfg)
	if code != 1 || !strings.Contains(stdout, "invalid provider") {
		t.Fatalf("expected invalid provider failure, got code=%d stdout=%q", code, stdout)
	}

	// 6. Empty sitekeys without control_plane fails.
	emptySitekeysCfg := filepath.Join(dir, "empty-sitekeys.yaml")
	_ = os.WriteFile(emptySitekeysCfg, []byte(`
bind: "127.0.0.1:8080"
hmac_secret: "0123456789abcdef0123456789abcdef"
`), 0o600)
	_, code, stdout, _ = execOneshot(t, "-check-config", "-config", emptySitekeysCfg)
	if code != 1 || !strings.Contains(stdout, "at least 1 active valid sitekey") {
		t.Fatalf("expected empty sitekeys failure, got code=%d stdout=%q", code, stdout)
	}

	// 7. Control plane enabled with valid hmac_secret and 0 static sitekeys passes.
	cpCfg := filepath.Join(dir, "cp-only.yaml")
	_ = os.WriteFile(cpCfg, []byte(`
bind: "127.0.0.1:8080"
hmac_secret: "0123456789abcdef0123456789abcdef"
control_plane:
  url: "https://cp.example.com"
  token: "cp_tok_123"
`), 0o600)
	_, code, stdout, stderr = execOneshot(t, "-check-config", "-config", cpCfg)
	if code != 0 {
		t.Fatalf("expected control_plane config to pass, got code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 8. Unwritable / non-existent store_path parent directory fails cleanly.
	badStoreCfg := filepath.Join(dir, "bad-store.yaml")
	_ = os.WriteFile(badStoreCfg, []byte(`
bind: "127.0.0.1:8080"
hmac_secret: "0123456789abcdef0123456789abcdef"
store_path: "`+filepath.Join(dir, "missing-subdir", "replay.log")+`"
sitekeys:
  - sitekey: "wy_pk_test"
    secret: "wy_sk_test"
    provider: "wordyeah-pow-v2"
    allowed_origins: ["http://127.0.0.1:8080"]
`), 0o600)
	_, code, stdout, _ = execOneshot(t, "-check-config", "-config", badStoreCfg)
	if code != 1 || !strings.Contains(stdout, "store_path") {
		t.Fatalf("expected missing store_path parent failure, got code=%d stdout=%q", code, stdout)
	}

	// 9. Sitekey missing secret fails cleanly.
	missingSiteSecretCfg := filepath.Join(dir, "missing-site-secret.yaml")
	_ = os.WriteFile(missingSiteSecretCfg, []byte(`
bind: "127.0.0.1:8080"
hmac_secret: "0123456789abcdef0123456789abcdef"
sitekeys:
  - sitekey: "wy_pk_only"
    secret: ""
    provider: "wordyeah-pow-v2"
`), 0o600)
	_, code, stdout, _ = execOneshot(t, "-check-config", "-config", missingSiteSecretCfg)
	if code != 1 || !strings.Contains(stdout, "config_check: FAIL") {
		t.Fatalf("expected missing sitekey secret failure, got code=%d stdout=%q", code, stdout)
	}
}

func TestQuickstartEndToEndHealthzAndChallengeIssue(t *testing.T) {
	clearWordYeahEnv(t)

	flags, err := parseFlags([]string{"-quickstart"}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("parseFlags(-quickstart): %v", err)
	}
	if !flags.quickstart || flags.quickstartBind != "127.0.0.1:8080" {
		t.Fatalf("unexpected quickstart flags: %+v", flags)
	}

	cfg, err := buildQuickstartConfig(flags.quickstartBind)
	if err != nil {
		t.Fatalf("buildQuickstartConfig: %v", err)
	}
	rep := validateLoadedConfig(cfg)
	if len(rep.Errors) != 0 {
		t.Fatalf("quickstart config failed validation: %v", rep.Errors)
	}
	if cfg.StorePath != "" || len(cfg.Sitekeys) != 1 {
		t.Fatalf("unexpected quickstart config: %+v", cfg)
	}
	sk := cfg.Sitekeys[0]
	if sk.Provider != wycrypto.ProviderPowV2 {
		t.Fatalf("expected provider %s, got %s", wycrypto.ProviderPowV2, sk.Provider)
	}
	wantOrigins := []string{"http://127.0.0.1:8080", "http://localhost:8080"}
	if len(sk.AllowedOrigins) != 2 || sk.AllowedOrigins[0] != wantOrigins[0] || sk.AllowedOrigins[1] != wantOrigins[1] {
		t.Fatalf("unexpected allowed_origins: %#v", sk.AllowedOrigins)
	}

	banner := formatQuickstartBanner("127.0.0.1:8080", sk)
	for _, item := range []string{
		sk.Sitekey,
		"http://127.0.0.1:8080/healthz",
		"http://127.0.0.1:8080/.well-known/wordyeah-agent.json",
		"http://127.0.0.1:8080/v1/public/widget.js",
	} {
		if !strings.Contains(banner, item) {
			t.Fatalf("quickstart banner missing %q:\n%s", item, banner)
		}
	}

	srv, replayStore, _, err := newServerComponents(cfg)
	if err != nil {
		t.Fatalf("newServerComponents: %v", err)
	}
	defer replayStore.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /healthz
	healthResp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status=%d", healthResp.StatusCode)
	}
	var healthBody struct {
		Status   string `json:"status"`
		Store    string `json:"store"`
		Sitekeys int    `json:"sitekeys"`
	}
	if err := json.NewDecoder(healthResp.Body).Decode(&healthBody); err != nil {
		t.Fatalf("decode /healthz: %v", err)
	}
	if healthBody.Status != "ok" || healthBody.Store != "memory" || healthBody.Sitekeys != 1 {
		t.Fatalf("unexpected /healthz payload: %+v", healthBody)
	}

	// 2. /.well-known/wordyeah-agent.json and /v1/public/widget.js
	for _, route := range []string{"/.well-known/wordyeah-agent.json", "/v1/public/widget.js"} {
		resp, err := http.Get(ts.URL + route)
		if err != nil {
			t.Fatalf("GET %s: %v", route, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", route, resp.StatusCode)
		}
	}

	// 3. /v1/public/challenge/issue
	reqBody := bytes.NewBufferString(`{"sitekey":"` + sk.Sitekey + `"}`)
	issueReq, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/public/challenge/issue", reqBody)
	if err != nil {
		t.Fatalf("new issue request: %v", err)
	}
	issueReq.Header.Set("Content-Type", "application/json")
	issueReq.Header.Set("Origin", "http://127.0.0.1:8080")

	issueResp, err := http.DefaultClient.Do(issueReq)
	if err != nil {
		t.Fatalf("POST /v1/public/challenge/issue: %v", err)
	}
	defer issueResp.Body.Close()
	if issueResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /v1/public/challenge/issue, got %d", issueResp.StatusCode)
	}
	var issued struct {
		ChallengeID string         `json:"challenge_id"`
		Provider    string         `json:"provider"`
		Challenge   map[string]any `json:"challenge"`
	}
	if err := json.NewDecoder(issueResp.Body).Decode(&issued); err != nil {
		t.Fatalf("decode issue response: %v", err)
	}
	if issued.Provider != wycrypto.ProviderPowV2 || issued.ChallengeID == "" || len(issued.Challenge) == 0 {
		t.Fatalf("unexpected issued challenge: %+v", issued)
	}
}

func TestMutuallyExclusiveModeFlagsRejected(t *testing.T) {
	_, code, _, stderr := execOneshot(t, "-check-config", "-quickstart")
	if code == 0 || !strings.Contains(stderr, "mutually exclusive") {
		t.Fatalf("expected mutually exclusive flags error, got code=%d stderr=%q", code, stderr)
	}
}
