package wordyeah

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testSecret = "wy_go_secret_sensitive_333"

func newMockServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		bodyBytes, _ := io.ReadAll(r.Body)
		raw := string(bodyBytes)

		switch r.URL.Path {
		case "/v1/siteverify":
			vals, _ := url.ParseQuery(raw)
			token := vals.Get("response")
			switch token {
			case "valid-token":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":      true,
					"challenge_ts": "2026-12-03T08:00:00Z",
					"hostname":     "captcha.example.com",
					"sitekey":      vals.Get("sitekey"),
					"score":        0.96,
					"difficulty":   4,
					"provider":     "altcha-sha256-v1",
					"error-codes":  []string{},
				})
			case "reject-token":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":     false,
					"error-codes": []string{"timeout-or-duplicate"},
					"reason":      "duplicate token for " + vals.Get("secret"),
				})
			case "slow-token":
				time.Sleep(250 * time.Millisecond)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
			case "server-503":
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "unavailable"})
			default:
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":     false,
					"error-codes": []string{"invalid-input-secret"},
				})
			}
		case "/v1/public/challenge/verify":
			var data map[string]any
			_ = json.Unmarshal(bodyBytes, &data)
			if data["token"] == "wy_go_json_ok" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":      true,
					"verified":     true,
					"challenge_ts": "2026-12-03T08:01:00Z",
					"hostname":     "captcha.example.com",
					"sitekey":      "sk_json",
					"difficulty":   5,
					"provider":     "cap-sha256-v1",
					"error-codes":  []string{},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":     false,
				"error-codes": []string{"invalid-solution"},
			})
		case "/turnstile/siteverify":
			vals, _ := url.ParseQuery(raw)
			ok := vals.Get("response") == "0.ts-token"
			errCodes := []string{}
			if !ok {
				errCodes = []string{"invalid-input-response"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":      ok,
				"hostname":     "captcha.example.com",
				"challenge_ts": "2026-12-03T08:02:00Z",
				"error-codes":  errCodes,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "not-found"})
		}
	}))
}

func TestSiteverifySuccess(t *testing.T) {
	srv := newMockServer(t)
	defer srv.Close()

	v, err := NewVerifier(Config{
		Endpoint: srv.URL,
		Secret:   testSecret,
		Sitekey:  "sk_demo",
	})
	if err != nil {
		t.Fatalf("NewVerifier error: %v", err)
	}

	res := v.Verify(context.Background(), "valid-token", "203.0.113.10")
	if !res.Success || res.Degraded {
		t.Fatalf("expected success=true degraded=false, got %+v", res)
	}
	if res.ChallengeTs != "2026-12-03T08:00:00Z" || res.Hostname != "captcha.example.com" || res.Sitekey != "sk_demo" {
		t.Fatalf("unexpected metadata: %+v", res)
	}
	if res.Score == nil || *res.Score != 0.96 || res.Difficulty == nil || *res.Difficulty != 4 {
		t.Fatalf("unexpected score/difficulty: %+v", res)
	}
}

func TestChallengeVerifyJSON(t *testing.T) {
	srv := newMockServer(t)
	defer srv.Close()

	v, err := NewVerifier(Config{
		Endpoint: srv.URL + "/v1/public/challenge/verify",
		Secret:   testSecret,
		Sitekey:  "sk_json",
	})
	if err != nil {
		t.Fatalf("NewVerifier error: %v", err)
	}

	res := v.Verify(context.Background(), "wy_go_json_ok", "203.0.113.11")
	if !res.Success || res.Provider != "cap-sha256-v1" || res.Difficulty == nil || *res.Difficulty != 5 {
		t.Fatalf("unexpected JSON verify result: %+v", res)
	}
}

func TestExplicitRejectionNeverFailsOpenAndRedactsSecret(t *testing.T) {
	srv := newMockServer(t)
	defer srv.Close()

	v, err := NewVerifier(Config{
		Endpoint: srv.URL,
		Secret:   testSecret,
		FailOpen: true,
	})
	if err != nil {
		t.Fatalf("NewVerifier error: %v", err)
	}

	res := v.Verify(context.Background(), "reject-token", "")
	if res.Success || res.Degraded {
		t.Fatalf("explicit rejection must never fail open: %+v", res)
	}
	encoded, _ := json.Marshal(res)
	if strings.Contains(string(encoded), testSecret) {
		t.Fatalf("secret leaked in VerifyResult: %s", string(encoded))
	}
	if strings.Contains(v.String(), testSecret) {
		t.Fatalf("secret leaked in Verifier.String(): %s", v.String())
	}

	res403 := v.Verify(context.Background(), "bad-secret", "")
	if res403.Success || res403.Degraded {
		t.Fatalf("HTTP 403 must never fail open: %+v", res403)
	}
}

func TestTransient5xxAndTimeoutPolicies(t *testing.T) {
	srv := newMockServer(t)
	defer srv.Close()

	closed, _ := NewVerifier(Config{
		Endpoint: srv.URL,
		Secret:   testSecret,
		Timeout:  80 * time.Millisecond,
		FailOpen: false,
	})
	opened, _ := NewVerifier(Config{
		Endpoint: srv.URL,
		Secret:   testSecret,
		Timeout:  80 * time.Millisecond,
		FailOpen: true,
	})

	r503Closed := closed.Verify(context.Background(), "server-503", "")
	if r503Closed.Success || r503Closed.Degraded || len(r503Closed.ErrorCodes) == 0 || r503Closed.ErrorCodes[0] != "http-5xx" {
		t.Fatalf("unexpected 503 fail-closed result: %+v", r503Closed)
	}

	r503Open := opened.Verify(context.Background(), "server-503", "")
	if !r503Open.Success || !r503Open.Degraded || len(r503Open.ErrorCodes) == 0 || r503Open.ErrorCodes[0] != "http-5xx" {
		t.Fatalf("unexpected 503 fail-open result: %+v", r503Open)
	}

	rToClosed := closed.Verify(context.Background(), "slow-token", "")
	if rToClosed.Success || rToClosed.Degraded || len(rToClosed.ErrorCodes) == 0 || rToClosed.ErrorCodes[0] != "timeout" {
		t.Fatalf("unexpected timeout fail-closed result: %+v", rToClosed)
	}

	rToOpen := opened.Verify(context.Background(), "slow-token", "")
	if !rToOpen.Success || !rToOpen.Degraded || len(rToOpen.ErrorCodes) == 0 || rToOpen.ErrorCodes[0] != "timeout" {
		t.Fatalf("unexpected timeout fail-open result: %+v", rToOpen)
	}
}

func TestDualModeTurnstileOrWordYeah(t *testing.T) {
	srv := newMockServer(t)
	defer srv.Close()

	v, _ := NewVerifier(Config{
		Endpoint: srv.URL + "/v1/public/challenge/verify",
		Secret:   testSecret,
	})

	tsRes := v.VerifyTurnstileOrWordYeah(context.Background(), "0.ts-token", "203.0.113.12", TurnstileFallbackConfig{
		Endpoint: srv.URL + "/turnstile/siteverify",
		Secret:   "ts_secret_123",
	})
	if !tsRes.Success || tsRes.Provider != "turnstile" {
		t.Fatalf("expected turnstile verification success, got %+v", tsRes)
	}

	wyRes := v.VerifyTurnstileOrWordYeah(context.Background(), "wy_go_json_ok", "203.0.113.12", TurnstileFallbackConfig{
		Endpoint: srv.URL + "/turnstile/siteverify",
		Secret:   "ts_secret_123",
	})
	if !wyRes.Success || wyRes.Provider != "cap-sha256-v1" {
		t.Fatalf("expected wordyeah verification success, got %+v", wyRes)
	}

	b64Tok := base64.StdEncoding.EncodeToString([]byte(`{"signature":"abc"}`))
	if !LooksLikeWordYeahToken(b64Tok) {
		t.Fatalf("expected base64 PoW JSON to be detected as WordYeah token")
	}
}

func TestL1HoneypotAndTiming(t *testing.T) {
	if res := CheckHoneypotAndTiming("", 1000, 800, 2000); !res.OK || res.Reason != "ok" {
		t.Fatalf("expected ok, got %+v", res)
	}
	if res := CheckHoneypotAndTiming("spam", 1000, 800, 2000); res.OK || res.Reason != "honeypot-filled" {
		t.Fatalf("expected honeypot-filled, got %+v", res)
	}
	if res := CheckHoneypotAndTiming("", 1500, 800, 2000); res.OK || res.Reason != "submitted-too-fast" {
		t.Fatalf("expected submitted-too-fast, got %+v", res)
	}
	if res := CheckHoneypotAndTiming("", 2500, 800, 2000); res.OK || res.Reason != "clock-skew" {
		t.Fatalf("expected clock-skew, got %+v", res)
	}
}
