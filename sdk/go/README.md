# WordYeah Captcha Go SDK

Zero-dependency Go 1.22+ server-side verification SDK built exclusively on the Go standard library (`net/http`).

## Quick Start

```go
package main

import (
	"context"
	"os"
	"time"

	wordyeah "github.com/wordyeah/wordyeah-captcha/sdk/go"
)

func verifyForm(ctx context.Context, token, remoteIP string) bool {
	v, err := wordyeah.NewVerifier(wordyeah.Config{
		Endpoint: "https://captcha.example.com",
		Secret:   os.Getenv("WORDYEAH_SECRET"),
		Sitekey:  "sk_public_demo",
		Timeout:  5 * time.Second,
		FailOpen: false, // Set true for comments/login; keep false for signup/payment.
	})
	if err != nil {
		return false
	}
	res := v.Verify(ctx, token, remoteIP)
	return res.Success
}
```

## 5-Minute Migration from Cloudflare Turnstile

Point `Endpoint` to `https://captcha.example.com/v1/siteverify` or use `VerifyTurnstileOrWordYeah` during migration:

```go
res := v.VerifyTurnstileOrWordYeah(ctx, token, remoteIP, wordyeah.TurnstileFallbackConfig{
	Secret: os.Getenv("TURNSTILE_SECRET"),
})
```

## Running Tests

```bash
cd sdk/go && go test -race -v ./...
```
