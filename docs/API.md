# HTTP API & Edge Shield Reference (`v0.9.4`)

- Private backend / loopback base URL: `http://127.0.0.1:18765` (default bind `127.0.0.1:8080`)
- Official public CAPTCHA edges: `https://captcha.wenpai.net` (Mainland China) and `https://captcha.wuyan.org` (Global)
- Self-hosted origin example: `https://your-site.org`

## 1. Health & Metrics (Internal / Loopback Only)

Block `/healthz`, `/readyz`, and `/metrics` on public reverse proxies (`return 404`) and scrape them only over loopback or an internal network.

### `GET` / `HEAD /healthz` and `GET` / `HEAD /readyz`

Returns service liveness (`200 OK`, or `503 Service Unavailable` on `/readyz` if the active store ping fails):

```json
{
  "status": "ok",
  "store": "file",
  "sitekeys": 1
}
```

### `GET` / `HEAD /metrics`

Exposes Prometheus text format (`0.0.4`) counters and gauges including `wordyeah_challenges_issued_total`, `wordyeah_challenges_verified_total`, `wordyeah_challenges_rejected_total`, `wordyeah_challenges_degraded_total`, `wordyeah_escalations_total`, and `wordyeah_rate_limited_total`.

## 2. Public Challenge & Discovery Endpoints

### `GET` / `HEAD /v1/public/widget.js` (Alias: `/v1/widget.js`)

Serves the browser verification widget (`web/wordyeah-challenge.min.js`: **`12,354 B` raw / `5,818 B` gzip**, i.e., **`12.1 KB` minified / `5.7 KB` gzip**, or custom file at `WORDYEAH_WIDGET_PATH`):

- `Content-Type: application/javascript; charset=utf-8`
- `Cache-Control: public, max-age=3600`
- Supports `ETag` (`304 Not Modified`) and pre-compressed `Content-Encoding: gzip` (`Vary: Accept-Encoding`).

### `POST /v1/public/challenge/issue` (Alias: `/v1/challenge`)

Issues a signed Proof-of-Work challenge (`wordyeah-pow-v2`, `altcha-sha256-v1`, or `cap-sha256-v1`), optionally bound to `action` and `payload_hash`. Also handles `OPTIONS` CORS preflight.

- Request body limit: `32 KB`
- Enforces active `sitekey`, strict `Origin` / `Referer` allowlist (`allowed_origins`), rolling 60s per-IP / subnet rate limits, passive risk scoring, `FeedbackStore` subnet boosts, and EWMA Auto-Pilot escalation.

Request:

```json
{
  "sitekey": "wy_pk_your_sitekey",
  "action": "comment"
}
```

Response (`200 OK`):

```json
{
  "challenge_id": "ch_8f3b21c4a901",
  "provider": "wordyeah-pow-v2",
  "action": "comment",
  "escalation_tier": 0,
  "challenge": {
    "algorithm": "SHA-256",
    "version": 2,
    "salt": "a1b2c3d4...",
    "count": 4,
    "submax": 12500,
    "challenges": ["4d9a...", "7c12...", "e803...", "19bf..."],
    "signature": "9f8e..."
  },
  "expires_at": 1796284000,
  "degrade_policy": {
    "status": "pending_moderation",
    "timeout_ms": 5000,
    "fallback_endpoint": "/v1/public/challenge/degrade",
    "fallback_status": 202,
    "fallback_action": "pending_moderation",
    "preserve_content": true
  }
}
```

Error responses (supports RFC 9457 `application/problem+json` negotiation when `Accept: application/problem+json` is sent):
- `400 Bad Request`: missing `sitekey`, malformed JSON, or disallowed `provider`.
- `403 Forbidden`: unknown, disabled, or suspended `sitekey`, or disallowed `Origin`/`Referer`.
- `429 Too Many Requests`: per-IP rolling limit exceeded (`Retry-After` header included).

### `POST /v1/public/challenge/degrade` (Alias: `/v1/degrade`)

Records a client-side degradation event (such as solve timeout on a constrained device), increments `wordyeah_challenges_degraded_total`, and returns HTTP `202 Accepted` so form text is preserved for moderation:

```json
{
  "status": "pending_moderation",
  "preserve_content": true,
  "provider": "wordyeah-pow-v2",
  "scene": "public_challenge",
  "reason": "timeout",
  "sitekey": "wy_pk_your_sitekey"
}
```

### `GET` / `HEAD /.well-known/wordyeah-agent.json`

Publishes the machine-readable WordYeah AI Agent discovery manifest (`application/json`, `Cache-Control: public, max-age=300`) advertising supported PoW providers, RFC 9421 signature directory URL, and Privacy Pass support.

### `GET` / `HEAD /.well-known/http-message-signatures-directory`

Publishes active Ed25519 verification public keys in `application/http-message-signatures-directory+json` format for federated RFC 9421 / Web Bot Auth verification.

## 3. Server-Side Verification Endpoint

### `POST /v1/siteverify` (Aliases: `/v1/public/challenge/verify`, `/v1/verify`)

Verifies a browser PoW token (submitted by default in the **`wordyeah-token`** form field), an AI Agent Passport (`X-WordYeah-Agent-Pass` or token value), an RFC 9421 signed request (`Signature-Input` + `Signature`), or an IETF Privacy Pass token (`Authorization: PrivateToken token=...`).

- Accepts `application/json` (`{"secret", "response" | "token" | "payload" | "captcha_token", "remoteip", "sitekey", "action" | "expected_action", "payload_hash" | "expected_payload_hash"}`).
- Accepts `application/x-www-form-urlencoded` (`secret=...&response=...&remoteip=...`, drop-in compatible with Cloudflare Turnstile).
- Compares `secret` (including `previous_secret` rotation grace window), `action`, and `payload_hash` in constant time (`crypto/subtle.ConstantTimeCompare`), verifies cryptographic proof, and atomically consumes the token once in the replay store.

Example request:

```bash
curl -sS -X POST https://captcha.wuyan.org/v1/siteverify \
  -H "Content-Type: application/json" \
  -d '{
    "secret": "replace-with-strong-secret",
    "response": "<wordyeah-token-from-form>",
    "remoteip": "203.0.113.10",
    "action": "comment"
  }'
```

Valid response (`200 OK`):

```json
{
  "success": true,
  "ok": true,
  "verified": true,
  "reason": "verified",
  "challenge_id": "ch_8f3b21c4a901",
  "challenge_ts": "2026-12-19T05:30:00Z",
  "hostname": "your-site.org",
  "provider": "wordyeah-pow-v2",
  "action": "comment",
  "error-codes": []
}
```

Rejected / replayed response (`200 OK`):

```json
{
  "success": false,
  "ok": false,
  "verified": false,
  "reason": "challenge_replayed_or_unknown",
  "challenge_id": "ch_8f3b21c4a901",
  "challenge_ts": "2026-12-19T05:30:05Z",
  "hostname": "your-site.org",
  "provider": "wordyeah-pow-v2",
  "error-codes": ["timeout-or-duplicate"]
}
```

### Complete 19 `error-codes` (`internal/server/verify.go`)

| Error Code | Trigger Condition |
| :--- | :--- |
| `invalid-input-secret` | Missing or invalid `secret` for the target sitekey |
| `sitekey-suspended` | Target sitekey is currently suspended by policy |
| `missing-input-response` | Token (`response` / `token` / `payload` / `captcha_token`) was omitted |
| `invalid-input-response` | Malformed token, invalid HMAC signature, or invalid SHA-256 PoW solution |
| `timeout-or-duplicate` | Challenge or signature expired, or token/nonce was already consumed |
| `bad-request` | Unsupported challenge provider or malformed verification parameters |
| `action-mismatch` | Token `action` did not match `action` / `expected_action` |
| `payload-hash-mismatch` | Token `payload_hash` did not match `payload_hash` / `expected_payload_hash` |
| `internal-error` | Replay store backend returned an internal error (fail-closed) |
| `agent-blocked` | Sitekey `agent_policy` is set to `block_agents` |
| `agent-pow-required` | Sitekey `agent_policy` requires PoW (`pow_only`) before agent access |
| `invalid-agent-passport` | Malformed Agent Passport, unknown signing key, or invalid Ed25519 signature |
| `agent-passport-expired` | Agent Passport `exp` timestamp has passed |
| `agent-passport-revoked` | Agent Passport ID is listed in the active revocation snapshot |
| `agent-sitekey-not-allowed` | Agent Passport is not authorized for this `sitekey` |
| `agent-action-not-allowed` | Agent Passport scope does not permit the requested `action` |
| `agent-rate-limited` | Agent exceeded its per-passport or per-sitekey rate limit |
| `agent-directory-untrusted` | Federated RFC 9421 `Signature-Agent` host is not in `trusted_agent_directories` |
| `agent-directory-unavailable` | Federated RFC 9421 key directory fetch timed out or failed |

## 4. Go-Native Edge Shield & Subnet Risk Feedback

### `WORDYEAH_TRUSTED_PROXIES` Boundary

All `/v1/edge/*` endpoints are designed strictly for reverse-proxy subrequests (Nginx `auth_request` or Caddy `forward_auth`). `wordyeah-captcha` verifies that the immediate TCP peer (`r.RemoteAddr`) matches `WORDYEAH_TRUSTED_PROXIES` (default `127.0.0.1,::1`):

- Any direct call from an untrusted peer immediately receives HTTP `403 Forbidden` with `{"error":"trusted_proxy_required"}`.
- `X-Forwarded-For`, `X-Real-IP`, `X-SSL-Protocol`, `X-SSL-JA4` (validated against canonical 36-char FoxIO JA4 format), and `X-WordYeah-ASN-Risk` are read **only** when the peer matches `WORDYEAH_TRUSTED_PROXIES`. Reverse proxies must strip client-supplied `X-SSL-JA4` and `X-WordYeah-ASN-Risk` unless overwritten by a trusted TLS terminator.

### `GET` / `HEAD /v1/edge/check`

Evaluates the forwarded request (`X-Original-URI`, `X-Original-Host`, `X-Original-Method`, `X-Original-Protocol`, `Cookie`):

- Returns **`200 OK`** (`X-WordYeah-Edge-Decision` set to `static_bypass`, `system_bypass`, `agent_pass`, `valid_clearance`, `verified_search_bot`, or `low_risk_pass`) when traffic should pass straight to the upstream application.
- Returns **`401 Unauthorized`** (`X-WordYeah-Edge-Decision: challenge_required`, `X-WordYeah-Edge-Difficulty: <1..6>`) when risk score meets `threshold` (default `35`) or `under_attack=1` is active.

### `GET` / `HEAD /v1/edge/challenge`

Invoked by the proxy when `/v1/edge/check` returns `401`:

- For browser **`GET` / `HEAD`** HTML navigations (`X-Original-Method` is `GET` or `HEAD` and not `XMLHttpRequest` / JSON-only `Accept`): returns **`202 Accepted`** (`text/html; charset=utf-8`, `Cache-Control: no-store`, `X-Robots-Tag: noindex, nofollow`) containing a self-contained bilingual SHA-256 PoW interstitial (supports `X-CSP-Nonce` and `?pass_endpoint=/_wy_edge/pass`).
- For non-safe methods (`POST`, `PUT`, `PATCH`, `DELETE`) or AJAX / JSON API calls: returns **`403 Forbidden`** with `{"error":"edge_challenge_required","reload_required":true}` instead of HTML.

### `POST /v1/edge/pass`

Accepts `{ "token", "solution" }` (JSON or `application/x-www-form-urlencoded`, max `8 KB`), verifies the host-bound challenge signature and SHA-256 PoW solution, atomically consumes `edge:used:<nonce>` in the replay store, and responds `200 OK` (`{"ok":true}`) with `Set-Cookie: wy_edge_clearance=<exp.nonce.sig>; Path=/; HttpOnly; SameSite=Lax` (`Secure` enabled automatically over HTTPS; TTL clamped to `60..1800` seconds).

### `ANY /v1/edge/honeypot`

Invisible scraper trap endpoint (mount on a `Disallow` path in `robots.txt`, e.g., `/_wy_trap/archive-index`):

- Always responds with a clean `404 Not Found` (`X-Robots-Tag: noindex, nofollow`).
- Masks the caller's IP to an IPv4 `/24` or IPv6 `/64` prefix and records a **`+45` risk boost for 30 minutes** in `FeedbackStore` (verified search-engine crawlers are automatically exempted).

### `POST /internal/v1/risk/feedback`

Authenticated backend-to-edge subnet feedback loop allowing moderation engines (such as `wordyeah` or OpenResty `wordyeah_honeypot.lua`) to raise PoW difficulty for abusive subnets without storing raw visitor IPs:

- Requires header `X-WordYeah-Signature: sha256=<hex>` computed with `WORDYEAH_CONTROL_PLANE_HMAC_SECRET` (falling back to `WORDYEAH_HMAC_SECRET`); missing or invalid signatures return `401 Unauthorized`.
- Normalizes IPv4 `/24../32` inputs to masked `/24` and IPv6 `/48../128` inputs to masked `/64` (rejecting overly broad supernets like `/0` with `400 invalid_prefix`).
- Maps `severity` to risk boost weights: **`low` = `15`**, **`medium` = `30`**, **`high` = `45`** (`ttl_seconds` clamped to `60..86400`, default `1800`).
- Returns **`202 Accepted`**:

```json
{
  "accepted": true,
  "normalized_prefix": "203.0.113.0/24",
  "risk_boost": 45,
  "active_prefixes": 1
}
```

## 5. Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `WORDYEAH_BIND` | `127.0.0.1:8080` | HTTP listen address (`127.0.0.1:18765` recommended behind reverse proxy) |
| `WORDYEAH_CONFIG_FILE` | `""` | Path to YAML or JSON config file (same as `-config`) |
| `WORDYEAH_HMAC_SECRET` | ephemeral 32B | Primary HMAC-SHA256 signing secret (required in root `docker-compose.yml` & production) |
| `WORDYEAH_HMAC_PREVIOUS_SECRETS` | `""` | Comma-separated previous HMAC secrets for zero-downtime key rotation |
| `WORDYEAH_TRUSTED_PROXIES` | `127.0.0.1,::1` | Comma-separated proxy IPs/CIDRs trusted for `/v1/edge/*` and `X-Forwarded-For` / `X-Real-IP` |
| `WORDYEAH_IP_WHITELIST` | `""` | Comma-separated IPs/CIDRs exempt from per-IP rate limiting and Auto-Pilot escalation |
| `WORDYEAH_SITEKEYS_JSON` | `""` | Inline JSON array of sitekey configurations |
| `WORDYEAH_SITEKEYS_FILE` | `""` | Path to JSON file of sitekey configurations |
| `WORDYEAH_STORE_PATH` | `""` | Path to durable file replay journal (in-memory if unset and Redis unset) |
| `WORDYEAH_REDIS_ADDR` | `""` | Optional Redis `host:port` for multi-node atomic replay protection |
| `WORDYEAH_REDIS_PASSWORD` | `""` | Optional Redis password |
| `WORDYEAH_REDIS_DB` | `0` | Optional Redis logical database index |
| `WORDYEAH_WIDGET_PATH` | embedded | Optional disk override path for `/v1/public/widget.js` |
| `WORDYEAH_CONTROL_PLANE_URL` | `""` | Optional `wordyeah-console` base URL for signed snapshot sync & usage reporting |
| `WORDYEAH_CONTROL_PLANE_TOKEN` | `""` | Bearer sync token for control-plane communication |
| `WORDYEAH_CONTROL_PLANE_HMAC_SECRET` | `""` | HMAC secret for verifying control-plane snapshots and `/internal/v1/risk/feedback` |
