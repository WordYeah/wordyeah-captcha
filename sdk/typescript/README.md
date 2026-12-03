# WordYeah Captcha TypeScript / Node.js SDK

Zero-dependency Node.js 18+ ESM server-side verification SDK for WordYeah Captcha with full TypeScript declarations.

## Quick Start

```js
import { WordYeahVerifier, checkHoneypotAndTiming } from '@wordyeah/captcha-sdk';

const verifier = new WordYeahVerifier({
  endpoint: 'https://captcha.example.com',
  secret: process.env.WORDYEAH_SECRET,
  sitekey: 'sk_public_demo',
  timeoutMs: 5000,
  failOpen: false, // Set true for comments/login degradation; keep false for signup/payment.
});

const l1 = checkHoneypotAndTiming(req.body.website, Number(req.body.renderedAtMs));
if (!l1.ok) {
  return res.status(400).json({ error: l1.reason });
}

const result = await verifier.verify(req.body['cf-turnstile-response'], req.ip);
if (!result.success) {
  return res.status(403).json({ error: result.errorCodes });
}
```

## 5-Minute Migration from Cloudflare Turnstile

Point `endpoint` to `https://captcha.example.com/v1/siteverify` or use `verifyTurnstileOrWordYeah()` during rollout:

```js
const result = await verifier.verifyTurnstileOrWordYeah(token, req.ip, {
  secret: process.env.TURNSTILE_SECRET,
});
```

## Running Tests

```bash
node --test sdk/typescript/test/*.test.mjs
```
