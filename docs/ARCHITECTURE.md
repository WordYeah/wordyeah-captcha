# WordYeah Captcha Architecture (`v0.9.4`)

WordYeah Captcha (`v0.9.4`) is a self-hosted, privacy-first Proof-of-Work (PoW) verification and edge defense engine built as a single static Go binary (`CGO_ENABLED=0`), paired with a **`5.7 KB (gzip)` / `12.1 KB (minified)`** browser widget (`web/wordyeah-challenge.min.js`: `12,354 B raw`, `5,818 B gzip`), 8 official SDKs, and 2 native integrations.

## 1. Design Principles

1. **Zero third-party tracking & flexible topology**: Browsers load `/v1/public/widget.js` and call `/v1/public/challenge/issue` and `/v1/public/challenge/degrade` either on the host site's own origin (`https://your-site.org`) or via dual-node failover across `https://captcha.wenpai.net` and `https://captcha.wuyan.org`.
2. **Zero widget cookies and zero device fingerprinting**: The widget never reads or writes `document.cookie`, `localStorage`, or `IndexedDB`, never loads WebAssembly, and never collects Canvas, WebGL, audio, or font fingerprints. Transient micro-signals (`dwell_ms`, `interacted`, `webdriver`, `hidden`) are evaluated with zero heap allocations and zero persistence.
3. **Strict edge / backend trust boundary**: Public proxies expose only public `/v1/public/*` and `/.well-known/*` routes. Edge Shield subrequest routes (`/v1/edge/*`) require a peer matching `WORDYEAH_TRUSTED_PROXIES` (otherwise returning `403 trusted_proxy_required`), while `/internal/v1/risk/feedback` requires `X-WordYeah-Signature` HMAC authentication and `/metrics` remains internal.
4. **AI Agent-Native open standards**: Cryptographically authenticated AI agents verify via Ed25519 Agent Passports, federated RFC 9421 HTTP Message Signatures (`/.well-known/http-message-signatures-directory`), RFC 9457 `application/problem+json` PoW negotiation, or unlinkable IETF Privacy Pass tokens (RFC 9576 / RFC 9578).

## 2. Form Verification Request Flow

```text
Browser (https://your-site.org)
  |
  |-- 1. GET /v1/public/widget.js -------------> Edge / Proxy ---> wordyeah-captcha
  |-- 2. Auto-init [data-wordyeah-challenge]
  |-- 3. POST /v1/public/challenge/issue ------> Edge / Proxy ---> wordyeah-captcha
  |-- 4. Solve SHA-256 PoW in Blob Worker pool
  |      (silent fallback to chunked main thread + pure-JS SHA-256 if CSP/HTTP restricts)
  |-- 5. Write hidden <input name="wordyeah-token"> & submit form -> App Backend
                                                                       |
                                                                       |-- 6. POST /v1/siteverify
                                                                       |      {secret, response, remoteip, action}
                                                                       |<-- 7. {success: true, ...} (atomic consume)
```

If solving times out on a constrained device, the widget reports to `POST /v1/public/challenge/degrade` (HTTP `202` with `{"status":"pending_moderation","preserve_content":true}`) so user content is preserved for review rather than lost.

## 3. Go-Native & OpenResty Edge Shield Flow

For whole-site or high-risk route protection before requests reach upstream applications, WordYeah Captcha provides two complementary edge layers:

1. **Go-Native Edge Shield (`/v1/edge/*` via Nginx `auth_request` or Caddy `forward_auth`)**:
   - `GET/HEAD /v1/edge/check` passes static assets, verified AI Agents (Passport / RFC 9421), valid host-bound `wy_edge_clearance` cookies, verified search-engine crawler IPv4/IPv6 CIDRs, and low-risk browsers (`200 OK`), while flagging suspicious traffic with `401 Unauthorized`.
   - `GET/HEAD /v1/edge/challenge` serves a `202 Accepted` bilingual PoW interstitial for browser `GET`/`HEAD` navigations, or `403 {"error":"edge_challenge_required","reload_required":true}` for non-safe HTTP methods and AJAX/JSON requests.
   - `POST /v1/edge/pass` verifies the solved challenge once in the replay store and sets an `HttpOnly`, host-bound `wy_edge_clearance` cookie.
   - `ANY /v1/edge/honeypot` returns `404` and records a 30-minute `+45` subnet boost on the caller's masked IPv4 `/24` or IPv6 `/64` prefix.
2. **OpenResty Lua Edge Shield (`integrations/openresty-edge-shield`, `v0.2.0`)**:
   - Runs directly inside OpenResty workers with pure-Lua JA4/JA4H fingerprinting (`wordyeah_ja4.lua`), official search-bot CIDR & cached rDNS verification (`wordyeah_bot_verify.lua`), and asynchronous HMAC subnet feedback (`wordyeah_honeypot.lua` -> `POST /internal/v1/risk/feedback`).

## 4. Cryptographic Challenge & Token Protocols

- **`wordyeah-pow-v2` (Erlang-k multi-subpuzzle SHA-256)**: Splits work into `K` deterministic subpuzzles (`salt:idx:n`) solved across a 1..4 Web Worker pool for predictable variance and high throughput, with HMAC-SHA256 binding over `sitekey`, `expires`, `action`, and `payload_hash`.
- **ALTCHA (`altcha-sha256-v1`)**: Server signs `challenge = hex(sha256(salt + n))` with `WORDYEAH_HMAC_SECRET`; client searches `[0, maxnumber]` and returns Base64 JSON `{algorithm, challenge, number, salt, signature}`.
- **Cap.js (`cap-sha256-v1`)**: Server signs `token:salt:difficulty:expires_at`; client finds a nonce producing `difficulty` leading hex zeros.
- **IETF Privacy Pass (RFC 9576 / RFC 9578)**: Fixed 170-byte public-verifiable Ed25519 token with 256-bit random `nonce` and workspace-scoped `context_digest`, redeemed once via `Authorization: PrivateToken`.
- **AI Agent Passport & RFC 9421**: Ed25519-signed agent credentials (`X-WordYeah-Agent-Pass`) and federated HTTP Message Signatures verified against reconstructed client `@method`, `@authority`, and `@path`.

## 5. Adaptive Rate Limiting, EWMA Auto-Pilot & Subnet Feedback

Client IPs are extracted from `X-Forwarded-For` or `X-Real-IP` only when the immediate TCP peer matches `WORDYEAH_TRUSTED_PROXIES`. Raw visitor IPs are never written to disk:

1. **Rolling 60s salted limiter (`internal/adaptive/limiter.go`)**: Per-IP rate cap (`rate_limit_per_minute`, HTTP `429` with `Retry-After`), salted IPv4 `/24` & IPv6 `/64` subnet burst tiers, and per-sitekey burst escalation.
2. **Zero-PII subnet `FeedbackStore` (`internal/adaptive/feedback.go`)**: 16-shard, 8,192-prefix memory store holding temporary risk boosts (`1..50`, TTL `1m..24h`) keyed strictly by masked `/24` (IPv4) or `/64` (IPv6) prefixes, fed by `/v1/edge/honeypot`, `/internal/v1/risk/feedback`, and headless micro-signal / solve-speed anomalies.
3. **EWMA Auto-Pilot (`internal/adaptive/autopilot.go`)**: Tracks per-sitekey Traffic velocity and verification ratios to escalate difficulty automatically during volumetric attacks and decay cleanly back to baseline afterward.

## 6. One-Time Replay Store

Every verified PoW challenge, Edge Shield pass nonce, Privacy Pass nonce, and RFC 9421 signature replay key is atomically consumed with TTL:

- **Single-node default (`internal/store/file.go`)**: Append-only durable journal (`WORDYEAH_STORE_PATH`) with in-memory index and background compaction (zero CGo, zero external DB).
- **Multi-replica cluster (`internal/store/redis.go`)**: Atomic Redis `SET key 1 NX EX <ttl>` (`WORDYEAH_REDIS_ADDR`) with automatic resilient fallback.

Any second verification attempt fails closed with `success: false` and `error-codes: ["timeout-or-duplicate"]`.
