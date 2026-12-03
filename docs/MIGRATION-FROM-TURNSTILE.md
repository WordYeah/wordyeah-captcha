# 5-Minute Migration Guide: Cloudflare Turnstile to WordYeah Captcha

WordYeah Captcha implements a drop-in compatible `POST /v1/siteverify` endpoint (supporting both `application/x-www-form-urlencoded` and `application/json`) so you can migrate from Cloudflare Turnstile with minimal backend changes and zero downtime.

## Step 1: Start WordYeah Captcha Behind Your Reverse Proxy (2 Minutes)

Start the container on loopback `127.0.0.1:18765` using `deploy/proxy/docker-compose.yml` and mount `/_challenge/{widget.js,issue,degrade}` in your Nginx, OpenResty, or Caddy config (see `deploy/proxy/`).

Verify local health:

```bash
curl -sS http://127.0.0.1:18765/healthz
```

## Step 2: Switch the Backend Verify URL (1 Minute)

WordYeah Captcha accepts the exact same `secret`, `response`, and `remoteip` fields as Turnstile and returns the same `success`, `challenge_ts`, `hostname`, and `error-codes` JSON fields.

Before (Turnstile):

```bash
POST https://challenges.cloudflare.com/turnstile/v0/siteverify
Content-Type: application/x-www-form-urlencoded

secret=YOUR_TURNSTILE_SECRET&response=TOKEN&remoteip=203.0.113.10
```

After (WordYeah Captcha):

```bash
POST http://127.0.0.1:18765/v1/siteverify
Content-Type: application/x-www-form-urlencoded

secret=YOUR_WORDYEAH_SECRET&response=TOKEN&remoteip=203.0.113.10
```

## Step 3: Zero-Downtime Dual-Mode Rollout (Optional)

If cached pages or mobile clients may still submit Turnstile tokens during rollout, use the `verifyTurnstileOrWordYeah` helper built into every SDK (`sdk/php`, `sdk/typescript`, `sdk/python`, `sdk/go`).

Example (TypeScript):

```ts
import { verifyTurnstileOrWordYeah } from "./sdk/typescript/index.mjs";

const outcome = await verifyTurnstileOrWordYeah({
  wordyeahToken: req.body["wordyeah_token"],
  turnstileToken: req.body["cf-turnstile-response"],
  remoteIp: req.ip,
  wordyeah: {
    verifyUrl: "http://127.0.0.1:18765/v1/siteverify",
    secret: process.env.WORDYEAH_SECRET!
  },
  turnstile: {
    verifyUrl: "https://challenges.cloudflare.com/turnstile/v0/siteverify",
    secret: process.env.TURNSTILE_SECRET!
  }
});

if (!outcome.success) {
  return res.status(403).json({ error: "captcha_failed", codes: outcome["error-codes"] });
}
```

Once your metrics confirm Turnstile submissions have dropped to zero, remove the Turnstile fallback credentials.

## Step 4: Swap the Frontend Widget Tag (2 Minutes)

Before (Turnstile):

```html
<div class="cf-turnstile" data-sitekey="0x4AAAA..."></div>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
```

After (WordYeah Captcha):

```html
<div
  class="wordyeah-challenge"
  data-sitekey="demo-sitekey"
  data-endpoint="/_challenge/issue"
></div>
<script src="/_challenge/widget.js" async defer></script>
```

## Step 5: Verify Replay Protection & CSP

1. Submit a form and confirm your backend logs `success: true` from `http://127.0.0.1:18765/v1/siteverify`.
2. Replay the same token and confirm `success: false` with `"error-codes": ["timeout-or-duplicate"]`.
3. If your site enforces a strict Content-Security-Policy, you can now remove `challenges.cloudflare.com` from `script-src` and `frame-src`. Pass `data-nonce="..."` if `style-src` requires nonces.
