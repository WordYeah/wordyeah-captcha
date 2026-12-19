# 5-Minute Migration Guide: Cloudflare Turnstile to WordYeah Captcha (`v0.9.4`)

WordYeah Captcha (`v0.9.4`) implements a drop-in compatible `POST /v1/siteverify` endpoint (supporting both `application/x-www-form-urlencoded` and `application/json`) so you can migrate from Cloudflare Turnstile with minimal backend changes and zero downtime.

## Step 1: Choose an Official Edge or Start Self-Hosted (`v0.9.4`)

You can verify against the official edges (`https://captcha.wenpai.net` for Mainland China, `https://captcha.wuyan.org` for Global) or start your own instance:

```sh
# Option A: Single static binary
curl -fsSL https://wuyan.org/install.sh | sh
wordyeah-captcha -init && wordyeah-captcha -config wordyeah-captcha.yaml

# Option B: Paired stack (wordyeah-captcha + wordyeah-console)
cd deploy/quickstart && bash init-env.sh && docker compose up -d
```

Verify local health when self-hosting:

```bash
curl -sS http://127.0.0.1:8080/healthz
```

## Step 2: Switch the Backend Verify URL & Form Field (1 Minute)

WordYeah Captcha accepts the exact same `secret`, `response`, and `remoteip` fields as Turnstile and returns standard `success`, `challenge_ts`, `hostname`, `action`, and `error-codes` JSON fields. By default, the frontend widget submits the solved token in **`wordyeah-token`** (instead of `cf-turnstile-response`).

Before (Turnstile):

```text
POST https://challenges.cloudflare.com/turnstile/v0/siteverify
Content-Type: application/x-www-form-urlencoded

secret=YOUR_TURNSTILE_SECRET&response=<cf-turnstile-response>&remoteip=203.0.113.10
```

After (WordYeah Captcha):

```text
POST https://captcha.wuyan.org/v1/siteverify
Content-Type: application/x-www-form-urlencoded

secret=YOUR_WORDYEAH_SECRET&response=<wordyeah-token>&remoteip=203.0.113.10
```

## Step 3: Zero-Downtime Dual-Mode Rollout (Optional)

If cached pages or mobile clients may still submit Turnstile tokens during rollout, use the `verifyTurnstileOrWordYeah` helper built into all four server SDKs (`sdk/go`, `sdk/php`, `sdk/python`, `sdk/typescript`). It automatically detects WordYeah tokens versus Turnstile tokens and routes verification accordingly.

Example (`@wordyeah/captcha-sdk` in TypeScript / Node.js):

```ts
import { WordYeahVerifier } from "@wordyeah/captcha-sdk";

const verifier = new WordYeahVerifier({
  endpoint: "https://captcha.wuyan.org",
  secret: process.env.WORDYEAH_SECRET!,
  sitekey: "wy_pk_your_sitekey",
});

const token = req.body["wordyeah-token"] || req.body["cf-turnstile-response"] || "";
const outcome = await verifier.verifyTurnstileOrWordYeah(token, req.ip, {
  secret: process.env.TURNSTILE_SECRET,
});

if (!outcome.success) {
  return res.status(403).json({ error: "captcha_failed", codes: outcome.errorCodes });
}
```

Once metrics confirm Turnstile submissions have dropped to zero, switch to `verifier.verify(req.body["wordyeah-token"], req.ip)` and remove `TURNSTILE_SECRET`.

## Step 4: Swap the Frontend Widget Tag (2 Minutes)

Ensure the container carries **`data-wordyeah-challenge`** (required for automatic initialization) and loads **`/v1/public/widget.js`**:

Before (Turnstile):

```html
<div class="cf-turnstile" data-sitekey="0x4AAAA..."></div>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
```

After (WordYeah Captcha):

```html
<div
  data-wordyeah-challenge
  data-sitekey="wy_pk_your_sitekey"
  data-action="login"
></div>
<script src="https://captcha.wuyan.org/v1/public/widget.js" defer></script>
```

- Self-hosted same-origin alternative: `<script src="/v1/public/widget.js" defer></script>` (default challenge issue path is `/v1/public/challenge/issue`; override via `data-endpoint` if mounted under a prefix).
- Legacy field-name tip: If you cannot change your backend form parser from `cf-turnstile-response` immediately, add `data-input-name="cf-turnstile-response"` on the `<div data-wordyeah-challenge>` element during transition.

## Step 5: Verify Replay Protection & CSP

1. Submit a form on `https://your-site.org` and confirm your backend receives `success: true` from `/v1/siteverify`.
2. Replay the exact same `wordyeah-token` payload and confirm `/v1/siteverify` returns `success: false` with `"error-codes": ["timeout-or-duplicate"]`.
3. Update Content-Security-Policy: remove `challenges.cloudflare.com` from `script-src` and `frame-src` (if self-hosting on `https://your-site.org`, only `'self'` is needed for `script-src` and `connect-src`; pass `data-nonce="..."` if `style-src` enforces nonces).
