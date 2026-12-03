# WordYeah Captcha Architecture

WordYeah Captcha is a self-hosted, zero-external-domain Proof-of-Work (PoW) verification service built around a single static Go binary, a `<= 8KB` browser widget, and multi-language server SDKs.

## 1. Design Principles

1. **Zero external runtime domains**: The browser loads `/_challenge/widget.js` and calls `/_challenge/issue` and `/_challenge/degrade` on the same origin as the host site. No third-party DNS lookups, CDNs, or tracking scripts are contacted during verification.
2. **Zero cookies and zero fingerprinting**: The widget never reads or writes `document.cookie`, never loads WebAssembly, and never collects canvas, WebGL, or audio fingerprints.
3. **Strict edge/backend separation**: Public reverse proxies expose only `/_challenge/widget.js`, `/_challenge/issue`, and `/_challenge/degrade`. Verification endpoints (`/v1/siteverify` and `/v1/public/challenge/verify`) and `/metrics` remain bound to loopback (`127.0.0.1:18765`) or a private internal network.
4. **Defense in depth**: PoW raises the CPU cost of automated spam while remaining fast for humans. Production deployments pair it with Layer 1 silent form checks (honeypot and minimum fill time) and Layer 3 rate limiting, WAF rules, and moderation queues.

## 2. Request Flow

```text
Browser (captcha.example.com)
  |
  |-- 1. GET /_challenge/widget.js ----------------> Reverse Proxy ---> 127.0.0.1:18765/v1/public/widget.js
  |-- 2. POST /_challenge/issue {sitekey} ---------> Reverse Proxy ---> 127.0.0.1:18765/v1/public/challenge/issue
  |-- 3. Solve SHA-256 PoW in inline Blob Worker
  |      (silent fallback to chunked main thread if CSP blocks blob:)
  |-- 4. Submit form + token ----------------------> Application Backend
                                                        |
                                                        |-- 5. POST http://127.0.0.1:18765/v1/siteverify
                                                        |      {secret, response, remoteip}
                                                        |<-- 6. {success: true, ...} (atomic one-time consume)
```

If client-side solving times out or fails on a restricted device, the widget notifies `POST /_challenge/degrade`, which returns HTTP `202` with `{"status":"pending_moderation","preserve_content":true}` so user input is preserved instead of silently lost.

## 3. Cryptographic Protocols

WordYeah Captcha supports two SHA-256 challenge formats signed with a server-side HMAC-SHA256 key (`WORDYEAH_HMAC_SECRET`):

### ALTCHA (`altcha-sha256-v1`)
- Server generates a random salt formatted as `<hex>?expires=<unix>&sitekey=<sitekey>`.
- Server selects a uniform random integer `n` in `[0, maxnumber]`.
- Server computes `challenge = hex(sha256(salt + strconv.Itoa(n)))`.
- Server signs `signature = hex(hmac_sha256(hmac_key, challenge))`.
- Client searches `n` in `[0, maxnumber]` until `sha256(salt + n) == challenge`, then submits a base64-encoded JSON payload containing `{algorithm, challenge, number, salt, signature}`.

### Cap.js (`cap-sha256-v1`)
- Server generates a random `token`, `salt`, `difficulty`, and `expires_at`.
- Server signs `signature = hex(hmac_sha256(hmac_key, token + ":" + salt + ":" + difficulty + ":" + expires_at))`.
- Client finds a nonce producing a SHA-256 hash matching the required leading-zero difficulty.

## 4. Three-Level Adaptive Rate Limiting & Difficulty Escalation

Client IPs are extracted from `X-Forwarded-For` (first hop) or `X-Real-IP` only when the immediate TCP peer is listed in `WORDYEAH_TRUSTED_PROXIES` (default `127.0.0.1,::1`). Raw IPs are never stored in memory or logs; the server hashes IPs and subnets with a per-process random salt.

1. **Per-IP rolling 60s window**: Enforces `rate_limit_per_minute` (default `60`). Requests above the limit receive HTTP `429` with `Retry-After`.
2. **Per-subnet rolling 60s aggregation**: Aggregates salted hashes of IPv4 `/24` and IPv6 `/64` prefixes. Subnet bursts (`>= 12` req/min -> tier 1, `>= 25` req/min -> tier 2) escalate difficulty for the entire noisy subnet.
3. **Per-sitekey global burst guard**: When a sitekey exceeds `200` req/min globally, difficulty temporarily increases by `+1` tier.

### Escalation Tiers

| Tier | Trigger Condition | ALTCHA `maxnumber` | Cap.js `difficulty` |
| :--- | :--- | :--- | :--- |
| Tier 0 | Normal (`1..3` req/min) | `base` (default `50,000`) | `base` (default `4`) |
| Tier 1 | `4..6` req/min or subnet `>= 12` req/min | `min(500,000, base * 4)` | `min(6, base + 1)` |
| Tier 2 | `7+` req/min or subnet `>= 25` req/min | `min(500,000, base * 10)` | `min(6, base + 2)` |

## 5. One-Time Replay Store

Every verified `challenge_id` / `signature` is atomically recorded with its expiry TTL:

- **Single-node default (durable file journal)**: Append-only file store (`WORDYEAH_STORE_PATH`) backed by an in-memory index with automatic TTL compaction. Requires zero CGo and zero external databases.
- **Multi-node cluster (optional Redis)**: Configured via `WORDYEAH_REDIS_ADDR` using atomic `SET key 1 NX EX <ttl>` over raw RESP.

Any second verification attempt with a previously consumed token fails closed with `success: false` and `error-codes: ["timeout-or-duplicate"]`.

## 6. Security Boundaries

PoW CAPTCHA is an economic rate-limiter, not an absolute proof of human identity:
- Determined attackers with dedicated CPU/GPU farms can still solve individual SHA-256 challenges, though at significantly higher compute cost per request.
- Always pair WordYeah Captcha with Layer 1 form hygiene (honeypot field, minimum submission time), per-account/per-IP application limits, and server-side content moderation for untrusted submissions.
