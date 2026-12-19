# WordYeah Captcha

[简体中文](./README.zh-CN.md) | [API Reference](./docs/API.md) | [Architecture](./docs/ARCHITECTURE.md) | [Widget & SDKs](./docs/WIDGET-AND-SDK.md) | [Turnstile Migration](./docs/MIGRATION-FROM-TURNSTILE.md) | [llms.txt](./llms.txt)

Self-hosted, privacy-first Proof-of-Work (PoW) CAPTCHA server, Go-native Edge Shield, AI Agent Passport / RFC 9421 verifier, **`5.7 KB (gzip)` / `12.1 KB (minified)`** browser widget (`web/wordyeah-challenge.min.js`: `12,354 B raw`, `5,818 B gzip`), and 8 official SDKs. Compatible with `wordyeah-pow-v2`, ALTCHA (`altcha-sha256-v1`), Cap.js (`cap-sha256-v1`), IETF Privacy Pass (RFC 9576 / RFC 9578), and Cloudflare Turnstile `POST /v1/siteverify`.

> **Canonical Repository**: The original source of truth is hosted on **FeiCode** (`https://feicode.com/wordyeah/wordyeah-captcha`). The **GitHub `WordYeah` organization** repository (`https://github.com/WordYeah/wordyeah-captcha`) is an official read-only mirror.

## Why WordYeah Captcha

- **Flexible deployment & zero third-party tracking**: Serve `/v1/public/widget.js`, `/v1/public/challenge/issue`, and `/v1/public/challenge/degrade` directly from your own origin (or via same-origin `/_challenge/*` reverse proxy), or connect to the official edges (`https://captcha.wenpai.net` and `https://captcha.wuyan.org`) with automatic dual-node failover.
- **Privacy by design**: No `document.cookie` in the widget, no WebAssembly, no device fingerprinting, and no plaintext IP storage (per-process salted IP/subnet hashes and masked IPv4 `/24` or IPv6 `/64` prefixes only).
- **Single static Go binary (`v0.9.4`)**: Zero CGo required. Uses a durable local replay journal by default and supports optional Redis for multi-replica clusters.
- **Go-native Edge Shield & AI Agent standards**: Built-in Nginx `auth_request` / Caddy `forward_auth` endpoints (`/v1/edge/*`), HMAC subnet risk feedback (`/internal/v1/risk/feedback`), Ed25519 AI Agent Passports, RFC 9421 HTTP Message Signatures, RFC 9457 `application/problem+json`, and RFC 9576/9578 Privacy Pass tokens.
- **Drop-in Turnstile compatibility & graceful degradation**: Backend `POST /v1/siteverify` accepts both `application/json` and `application/x-www-form-urlencoded`. Restricted or timed-out clients report to `/v1/public/challenge/degrade` (HTTP `202`) so user form content is preserved for moderation.

## Quickstart (`v0.9.4`)

Choose the deployment path matching your environment:

### Option A: 10-Second Single-Binary Installer (`install.sh`)

Install the static `wordyeah-captcha` binary (`v0.9.4`) with automatic CN (`feicode.com`) / Global (`github.com` / `wuyan.org`) mirror failover and mandatory `SHA256SUMS.txt` verification:

```sh
curl -fsSL https://wuyan.org/install.sh | sh
wordyeah-captcha -quickstart
```

Production single-binary setup (`0600` CSPRNG secrets + preflight validation):

```sh
wordyeah-captcha -init
wordyeah-captcha -check-config -config wordyeah-captcha.yaml
wordyeah-captcha -config wordyeah-captcha.yaml
```

Install both `wordyeah-captcha` and embedded-UI `wordyeah-console`, upgrade atomically, or roll back:

```sh
curl -fsSL https://wuyan.org/install.sh | sh -s -- --component all
curl -fsSL https://wuyan.org/install.sh | sh -s -- --upgrade
curl -fsSL https://wuyan.org/install.sh | sh -s -- --rollback
```

### Option B: 15-Second Paired Stack (`deploy/quickstart`)

Launch paired `wordyeah-captcha` (`:8080`) + `wordyeah-console` (`:8081`, embedded SPA UI & local PBKDF2 admin auth) with automatically generated `0600` CSPRNG secrets:

```bash
cd deploy/quickstart && bash init-env.sh && docker compose up -d
# Optional Redis replay store for multi-replica clusters:
# docker compose --profile redis up -d
```

### Option C: Standalone Root `docker-compose.yml`

The root `docker-compose.yml` runs `wordyeah-captcha` standalone on `:8080` and fails closed unless `WORDYEAH_HMAC_SECRET` is explicitly exported first:

```bash
export WORDYEAH_HMAC_SECRET="$(openssl rand -hex 32)"
docker compose up -d
```

### Air-Gapped / Intranet Offline Install

Download `wordyeah-captcha-v0.9.4-linux-amd64.tar.gz` (or `arm64`) and `SHA256SUMS.txt` from [FeiCode Releases](https://feicode.com/wordyeah/wordyeah-captcha/releases/tag/v0.9.4) or [GitHub Releases](https://github.com/WordYeah/wordyeah-captcha/releases), transfer to your internal host, and install with zero outbound network access:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
sh install.sh --from-file ./wordyeah-captcha-v0.9.4-linux-amd64.tar.gz --systemd
```

### CLI Flags Quick Reference

| Flag | Description |
| :--- | :--- |
| `-version` | Print version (`v0.9.4`), `GOOS/GOARCH`, and built-in standards (`wordyeah-pow-v2`, RFC 9421/9457/9576, W3C Trace Context, WCAG 2.2 AA) |
| `-quickstart` | Start zero-config local demo server with in-memory replay store and ephemeral CSPRNG keys (`-quickstart-bind`) |
| `-init` | Generate starter YAML (`0600`) with CSPRNG secrets (`-init-out`, `-force`) |
| `-check-config` | Validate config, secret entropy, active sitekeys, and replay journal writability without binding a port |
| `-healthcheck` | Probe `/healthz` on configured bind address (used by `FROM scratch` Docker healthcheck) |
| `-config <path>` | Load YAML or JSON config file |

## Widget Embed & CSS Customization

The widget auto-initializes on elements carrying the **`data-wordyeah-challenge`** attribute (a plain CSS class without `data-wordyeah-challenge` will not auto-mount) and writes the solved token into a hidden **`wordyeah-token`** form input (override via `data-input-name`):

```html
<style>
  [data-wordyeah-challenge] {
    --wy-accent: #3858e9;
    --wy-radius: 8px;
  }
</style>
<form method="POST" action="/submit">
  <div
    data-wordyeah-challenge
    data-sitekey="wy_pk_your_sitekey"
    data-action="comment"
    data-lang="en"
    data-brand=""
    data-nonce="YOUR_CSP_NONCE"
  ></div>
  <button type="submit">Submit</button>
</form>
<script src="https://captcha.wuyan.org/v1/public/widget.js" defer></script>
```

- For self-hosted or same-origin deployments, load `<script src="/v1/public/widget.js" defer></script>` (default issue path is `/v1/public/challenge/issue`; override via `data-endpoint`).
- On the backend, read form field `wordyeah-token` and verify it via `POST /v1/siteverify` with `{ secret, response, remoteip, action }`.
- `data-brand="Human Check"` sets a custom right-side badge; `data-brand=""` or `data-whitelabel="true"` hides the badge for white-label sites.
- `data-nonce` attaches your Content-Security-Policy nonce to the injected `<style>` tag. Dark mode (`prefers-color-scheme: dark`) and Windows High Contrast (`forced-colors: active`) are supported out of the box.

## Go-Native Edge Shield & Subnet Risk Feedback

In addition to form-level verification, `wordyeah-captcha` (`v0.9.4`) ships a built-in risk-driven HTTP Edge Shield for standard Nginx `auth_request` (`deploy/proxy/nginx-edge-shield.conf`) and Caddy 2 `forward_auth` (`deploy/proxy/caddy-edge-shield.Caddyfile`) with zero extra daemons:

- **`WORDYEAH_TRUSTED_PROXIES` security boundary**: All `/v1/edge/*` routes require the immediate TCP peer to match `WORDYEAH_TRUSTED_PROXIES` (default `127.0.0.1,::1`); untrusted callers receive HTTP `403` (`{"error":"trusted_proxy_required"}`). Client-supplied `X-SSL-JA4` and `X-WordYeah-ASN-Risk` headers are honored only from trusted proxy peers.
- **`GET` / `HEAD /v1/edge/check`**: Subrequest risk check returning `200 OK` (static/system bypass, verified AI Agent Passport or RFC 9421 signature, valid host-bound `wy_edge_clearance` cookie, verified search-engine bot CIDR, or low-risk human browser) or `401 Unauthorized` when a challenge is required.
- **`GET` / `HEAD /v1/edge/challenge`**: Serves a self-contained bilingual HTML PoW interstitial (`202 Accepted`) for browser `GET`/`HEAD` navigations; returns `403 Forbidden` (`{"error":"edge_challenge_required","reload_required":true}`) for non-safe HTTP methods (`POST`/`PUT`/etc.) or AJAX/JSON requests.
- **`POST /v1/edge/pass`**: Verifies the solved edge challenge token, consumes the nonce once in the replay store, and issues an `HttpOnly`, host-bound `wy_edge_clearance` cookie.
- **`ANY /v1/edge/honeypot`**: Returns a clean `404 Not Found` (`X-Robots-Tag: noindex, nofollow`) and applies a `+45` risk score boost for 30 minutes to the caller's masked IPv4 `/24` or IPv6 `/64` prefix (verified search bots are exempted).
- **`POST /internal/v1/risk/feedback`**: HMAC-authenticated (`X-WordYeah-Signature`) downstream content-safety feedback endpoint accepting masked IPv4 `/24` or IPv6 `/64` prefixes with severity `low` (`+15`), `medium` (`+30`), or `high` (`+45`) and returning `202 Accepted`.

## Official SDKs (8) & Native Integrations (2)

### Official SDKs (`sdk/`)

| Path | Package / Module | Target Runtime |
| :--- | :--- | :--- |
| [`sdk/go`](./sdk/go) | `github.com/wordyeah/wordyeah-captcha/sdk/go` | Go 1.22+ stdlib server verifier & Turnstile dual-mode helper |
| [`sdk/php`](./sdk/php) | `wordyeah/captcha-sdk` | PHP 7.4+ / 8.4 zero-dependency server verifier |
| [`sdk/python`](./sdk/python) | `wordyeah-captcha` | Python 3.9+ stdlib (`urllib.request`) server verifier |
| [`sdk/typescript`](./sdk/typescript) | `@wordyeah/captcha-sdk` | Node.js 18+ / TypeScript ESM server verifier |
| [`sdk/react`](./sdk/react) | `@wordyeah/captcha-react` | React 18/19 component, `useWordYeahCaptcha` hook & dual-node loader |
| [`sdk/vue`](./sdk/vue) | `@wordyeah/captcha-vue` | Vue 3 component (`v-model`), composable & dual-node loader |
| [`sdk/agent-fetch`](./sdk/agent-fetch) | `@wordyeah/agent-fetch` | Node.js 18+ AI Agent client (Agent Passport, RFC 9421 Ed25519, RFC 9457 PoW retry) |
| [`sdk/python-agent`](./sdk/python-agent) | `wordyeah_agent.py` | Python AI Agent client (Agent Passport, optional RFC 9421 Ed25519, PoW solver) |

### Native Integrations (`integrations/`)

- **[`integrations/discourse-wordyeah-captcha`](./integrations/discourse-wordyeah-captcha)**: Zero-gem Discourse plugin protecting **`POST /u` new user registration** (`UsersController#create`) with `captcha.wenpai.net` / `captcha.wuyan.org` dual-node failover and 3-second Fail-Open protection.
- **[`integrations/openresty-edge-shield`](./integrations/openresty-edge-shield)**: High-throughput OpenResty Lua suite (`wordyeah_edge_shield.lua` `v0.2.0`) featuring **pure-Lua JA4 / JA4H TLS & HTTP fingerprinting** (`wordyeah_ja4.lua`), **official search-engine crawler IPv4/IPv6 CIDR & optional cached rDNS verification** (`wordyeah_bot_verify.lua`), and invisible subnet honeypot feedback (`wordyeah_honeypot.lua`).

## Reverse Proxy & Kubernetes Templates

Bind WordYeah Captcha to loopback (`127.0.0.1:18765` or `:8080`) behind your HTTPS proxy (`https://your-site.org`). Keep `/metrics` and `/internal/*` blocked (`404`) on the public edge.

- Paired Quickstart Compose: [`deploy/quickstart/docker-compose.yml`](./deploy/quickstart/docker-compose.yml)
- Nginx & Go-Native Edge Shield: [`deploy/proxy/nginx.conf`](./deploy/proxy/nginx.conf) & [`deploy/proxy/nginx-edge-shield.conf`](./deploy/proxy/nginx-edge-shield.conf)
- OpenResty: [`deploy/proxy/openresty.conf`](./deploy/proxy/openresty.conf)
- Caddy 2 & Go-Native Edge Shield: [`deploy/proxy/caddy.Caddyfile`](./deploy/proxy/caddy.Caddyfile) & [`deploy/proxy/caddy-edge-shield.Caddyfile`](./deploy/proxy/caddy-edge-shield.Caddyfile)
- Hardened Systemd: [`deploy/systemd/wordyeah-captcha.service`](./deploy/systemd/wordyeah-captcha.service)
- Kubernetes Quickstart: [`deploy/k8s/quickstart.yaml`](./deploy/k8s/quickstart.yaml)

## Comparison

| Capability | WordYeah Captcha (`v0.9.4`) | Cloudflare Turnstile | ALTCHA (OSS) | Cap.js |
| :--- | :--- | :--- | :--- | :--- |
| Hosting model | Self-hosted single Go binary (MIT) or managed edge | Managed SaaS (Cloudflare) | Self-hosted library / Sentinel | Self-hosted Node / standalone |
| External domains at runtime | None when self-hosted | `challenges.cloudflare.com` | None | None |
| Browser widget size | **`5.7 KB (gzip)` / `12.1 KB (minified)`** | Managed external bundle | ~20 KB+ (Web Component) | ~15 KB+ (with WASM solver) |
| Uses WebAssembly | No (Web Crypto + pure-JS SHA-256 fallback) | Internal proprietary checks | No | Yes |
| Cookies / fingerprinting | None in widget | Risk telemetry & cookies | None | None |
| Turnstile `/v1/siteverify` drop-in | Yes | Native | No | Partial / custom |
| AI Agent Passport & RFC 9421 / 9576 | Built-in | Enterprise Bot Auth | No | No |
| Built-in Go / Lua Edge Shield | Yes (`/v1/edge/*` + OpenResty JA4/JA4H) | Cloudflare WAF only | Sentinel edition | No |
| Built-in HTTP 202 degrade policy | Yes | No | No | No |

## Interactive Playground & Benchmarks

Run the zero-dependency interactive playground offline:

```bash
node demo/server.mjs --mock
# Open http://127.0.0.1:18780
```

Run widget quality gates and reproducible benchmarks:

```bash
node web/verify-widget.mjs
node bench/benchmark.mjs --offline-pow
node bench/benchmark.mjs --url http://127.0.0.1:18765 --sitekey demo-sitekey --secret demo-secret
```

## Documentation

- [Architecture & Protocol](./docs/ARCHITECTURE.md)
- [HTTP API & Edge Shield Reference](./docs/API.md)
- [Widget, 8 Official SDKs & Native Integrations Guide](./docs/WIDGET-AND-SDK.md)
- [Production Deployment Guide](./docs/DEPLOYMENT.md)
- [5-Minute Migration from Cloudflare Turnstile](./docs/MIGRATION-FROM-TURNSTILE.md)
- [Benchmark Suite & Methodology](./docs/BENCHMARK.md)
- [PIPL / DSL / GDPR Zero-Cookie Whitepaper](./docs/compliance/privacy-zero-cookie.md)
- [WCAG 2.2 AA Accessibility Report (VPAT 2.4)](./docs/compliance/wcag-2.2-aa-vpat.md)
- [Changelog](./CHANGELOG.md), [Security Policy](./SECURITY.md) & [Privacy Policy](./PRIVACY.md)

## License

MIT License. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
