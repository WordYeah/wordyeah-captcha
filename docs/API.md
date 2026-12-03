# HTTP API Reference

Base URL for private backend calls: `http://127.0.0.1:18765`
Public same-origin prefix via reverse proxy: `https://captcha.example.com/_challenge`

## 1. Health & Metrics (Private)

### `GET /healthz` and `GET /readyz`

Returns service liveness and active replay store backend.

```json
{
  "status": "ok",
  "store": "file",
  "sitekeys": 1
}
```

`store` is one of `memory`, `file`, or `redis`.

### `GET /metrics`

Exposes Prometheus text format metrics (block on public reverse proxies):

- `wordyeah_challenges_issued_total`
- `wordyeah_challenges_verified_total`
- `wordyeah_challenges_rejected_total`
- `wordyeah_challenges_degraded_total`
- `wordyeah_escalations_total`
- `wordyeah_rate_limited_total`

## 2. Public Endpoints (Exposed via Reverse Proxy)

### `GET /v1/public/widget.js`

Reverse proxy path: `GET /_challenge/widget.js`

- Content-Type: `application/javascript; charset=utf-8`
- Cache-Control: `public, max-age=3600`
- Serves the embedded `web/wordyeah-challenge.js` (or file at `WORDYEAH_WIDGET_PATH`).

### `POST /v1/public/challenge/issue`

Reverse proxy path: `POST /_challenge/issue` (also handles `OPTIONS` CORS preflight).

- Request body limit: `32 KB`
- Validates enabled `sitekey` and strict `Origin` / `Referer` allowlist (exact host/origin or `*.domain` wildcard; rejects userinfo/prefix spoofing with HTTP `403`).

Request:

```json
{
  "sitekey": "demo-sitekey"
}
```

Response (`200 OK`):

```json
{
  "challenge_id": "ch_8f3b21c4a901",
  "provider": "altcha-sha256-v1",
  "escalation_tier": 0,
  "challenge": {
    "algorithm": "SHA-256",
    "challenge": "4d9a...",
    "maxnumber": 50000,
    "salt": "a1b2c3d4?expires=1796284000&sitekey=demo-sitekey",
    "signature": "9f8e..."
  },
  "expires_at": 1796284000,
  "degrade_policy": {
    "status": "pending_moderation",
    "preserve_content": true
  }
}
```

Error responses:
- `403 Forbidden`: unknown/disabled `sitekey` or disallowed `Origin`/`Referer`.
- `429 Too Many Requests`: per-IP rolling limit exceeded (`Retry-After` header included).

### `POST /v1/public/challenge/degrade`

Reverse proxy path: `POST /_challenge/degrade`

Records a client-side degradation event (for example, solve timeout on a constrained device), increments `wordyeah_challenges_degraded_total`, and returns HTTP `202 Accepted`.

Request:

```json
{
  "sitekey": "demo-sitekey",
  "reason": "client_timeout"
}
```

Response (`202 Accepted`):

```json
{
  "status": "pending_moderation",
  "preserve_content": true,
  "reason": "client_timeout"
}
```

## 3. Private Verification Endpoints (Backend-to-Backend Only)

Both `POST /v1/public/challenge/verify` and `POST /v1/siteverify` execute the same verification pipeline. `POST /v1/siteverify` is drop-in compatible with Cloudflare Turnstile.

- Accepts `application/json` (`{"secret", "sitekey", "token" | "response", "remoteip" | "remoteIp"}`)
- Accepts `application/x-www-form-urlencoded` (`secret=...&response=...&remoteip=...`)
- Uses constant-time comparison (`crypto/subtle.ConstantTimeCompare`) for `secret`.
- Verifies HMAC signature, expiry timestamp, SHA-256 PoW solution, and atomically consumes the token in the replay store.

Example request (JSON):

```bash
curl -sS -X POST http://127.0.0.1:18765/v1/siteverify \
  -H "Content-Type: application/json" \
  -d '{
    "secret": "replace-with-strong-secret",
    "response": "<base64-payload-from-widget>",
    "remoteip": "203.0.113.10"
  }'
```

Example request (Form-encoded, Turnstile drop-in):

```bash
curl -sS -X POST http://127.0.0.1:18765/v1/siteverify \
  -d "secret=replace-with-strong-secret" \
  -d "response=<base64-payload-from-widget>" \
  -d "remoteip=203.0.113.10"
```

Response (`200 OK`, valid):

```json
{
  "success": true,
  "ok": true,
  "verified": true,
  "reason": "verified",
  "challenge_ts": "2026-12-03T07:45:00Z",
  "hostname": "captcha.example.com",
  "provider": "altcha-sha256-v1",
  "error-codes": []
}
```

Response (`200 OK`, replayed or expired):

```json
{
  "success": false,
  "ok": false,
  "verified": false,
  "reason": "replayed",
  "challenge_ts": "2026-12-03T07:45:00Z",
  "hostname": "captcha.example.com",
  "provider": "altcha-sha256-v1",
  "error-codes": ["timeout-or-duplicate"]
}
```

### Standard `error-codes`

| Code | Meaning |
| :--- | :--- |
| `missing-input-secret` | `secret` parameter was omitted |
| `invalid-input-secret` | `secret` did not match any configured sitekey |
| `missing-input-response` | `token` / `response` parameter was omitted |
| `invalid-input-response` | Malformed payload, invalid HMAC signature, or wrong SHA-256 solution |
| `timeout-or-duplicate` | Challenge expired or token was already consumed |

## 4. Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `WORDYEAH_BIND` | `127.0.0.1:8080` | Listen address (recommended: `127.0.0.1:18765` behind reverse proxy) |
| `WORDYEAH_SITEKEYS_JSON` | `""` | Inline JSON array of sitekey configurations |
| `WORDYEAH_SITEKEYS_FILE` | `""` | Path to JSON file of sitekey configurations |
| `WORDYEAH_HMAC_SECRET` | ephemeral 32B | Server HMAC-SHA256 signing key (set explicitly in production) |
| `WORDYEAH_TRUSTED_PROXIES` | `127.0.0.1,::1` | Comma-separated proxy IPs trusted for `X-Forwarded-For` / `X-Real-IP` |
| `WORDYEAH_STORE_PATH` | `""` | Path to durable file replay journal (in-memory if unset and Redis unset) |
| `WORDYEAH_REDIS_ADDR` | `""` | Optional Redis `host:port` for multi-node atomic replay protection |
| `WORDYEAH_WIDGET_PATH` | embedded | Optional override path for serving `wordyeah-challenge.js` |
