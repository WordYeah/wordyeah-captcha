# WordYeah Captcha

[简体中文](./README.zh-CN.md) | [API Reference](./docs/API.md) | [Architecture](./docs/ARCHITECTURE.md) | [Turnstile Migration](./docs/MIGRATION-FROM-TURNSTILE.md) | [llms.txt](./llms.txt)

Self-hosted, zero-external-domain Proof-of-Work (PoW) CAPTCHA server, `<= 8KB` browser widget, and multi-language SDKs. Compatible with ALTCHA (`altcha-sha256-v1`), Cap.js (`cap-sha256-v1`), and Cloudflare Turnstile `/v1/siteverify`.

> **Canonical Repository**: The original source of truth is hosted on **FeiCode** (`https://feicode.com/wordyeah/wordyeah-captcha`). The **GitHub `WordYeah` organization** repository (`https://github.com/WordYeah/wordyeah-captcha`) is an official read-only mirror.

## Why WordYeah Captcha

- **Zero external domains**: Serve `/_challenge/widget.js`, `/_challenge/issue`, and `/_challenge/degrade` directly from your own origin. Works reliably behind strict firewalls, private intranets, and restrictive CSP policies.
- **Privacy by design**: No `document.cookie`, no WebAssembly, no device fingerprinting, and no plaintext IP storage (per-process salted IP and subnet hashes only).
- **Single static Go binary**: Zero CGo required. Uses a durable local replay journal by default and supports optional Redis for multi-replica deployments.
- **Drop-in Turnstile compatibility**: Backend `POST /v1/siteverify` accepts both `application/x-www-form-urlencoded` and `application/json` with standard `success` and `error-codes` responses.
- **Graceful degradation**: Slow or restricted clients can report to `/_challenge/degrade` (HTTP `202`) so form content is preserved for moderation instead of lost.

## 10-Second Single-Binary Quickstart (`v0.9.3`)

Install a zero-dependency static binary with automatic CN (`feicode.com`) / Global (`github.com`) mirror failover and mandatory `SHA256SUMS.txt` verification:

```sh
curl -fsSL https://wuyan.org/install.sh | sh
wordyeah-captcha -quickstart
```

Production single-binary deployment (`0600` CSPRNG secrets + preflight validation):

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

### Air-Gapped / Intranet Offline Install

Download `wordyeah-captcha-v0.9.3-linux-amd64.tar.gz` (or `arm64`) and `SHA256SUMS.txt` from [FeiCode Releases](https://feicode.com/wordyeah/wordyeah-captcha/releases/tag/v0.9.3) or [GitHub Releases](https://github.com/WordYeah/wordyeah-captcha/releases), transfer to your internal host, and install with zero outbound network access:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
sh install.sh --from-file ./wordyeah-captcha-v0.9.3-linux-amd64.tar.gz --systemd
```

### 15-Second All-in-One Docker Compose (`deploy/quickstart`)

Launch paired `wordyeah-captcha` + `wordyeah-console` (embedded UI & local PBKDF2 admin login) with generated `0600` CSPRNG secrets:

```bash
cd deploy/quickstart
bash init-env.sh
docker compose up -d
# Optional Redis replay store for multi-replica clusters:
# docker compose --profile redis up -d
```

### CLI Flags Quick Reference

| Flag | Description |
| :--- | :--- |
| `-version` | Print version, `GOOS/GOARCH`, and built-in standards (`wordyeah-pow-v2`, RFC 9421/9457/9576, W3C Trace Context, WCAG 2.2 AA) |
| `-quickstart` | Start zero-config local demo server with in-memory replay store and ephemeral CSPRNG keys (`-quickstart-bind`) |
| `-init` | Generate starter YAML (`0600`) with CSPRNG secrets (`-init-out`, `-force`) |
| `-check-config` | Validate config, secret entropy, active sitekeys, and replay journal writability without binding a port |
| `-healthcheck` | Probe `/healthz` on configured bind address (used by `FROM scratch` Docker healthcheck) |
| `-config <path>` | Load YAML or JSON config file |

## Same-Origin Reverse Proxy & Kubernetes

Bind WordYeah Captcha to `127.0.0.1:18765` and expose only the three public `/_challenge/*` routes on your HTTPS domain (`captcha.wuyan.org`). Keep `/v1/siteverify`, `/v1/public/challenge/verify`, and `/metrics` returning `404` on the public edge.

Ready-to-use templates:
- All-in-One Quickstart Compose: [`deploy/quickstart/docker-compose.yml`](./deploy/quickstart/docker-compose.yml)
- Nginx: [`deploy/proxy/nginx.conf`](./deploy/proxy/nginx.conf)
- OpenResty: [`deploy/proxy/openresty.conf`](./deploy/proxy/openresty.conf)
- Caddy 2: [`deploy/proxy/caddy.Caddyfile`](./deploy/proxy/caddy.Caddyfile)
- Hardened Systemd: [`deploy/systemd/wordyeah-captcha.service`](./deploy/systemd/wordyeah-captcha.service)
- Kubernetes Quickstart: [`deploy/k8s/quickstart.yaml`](./deploy/k8s/quickstart.yaml)

## Widget Embed & CSS Customization

```html
<style>
  .wordyeah-challenge {
    --wy-accent: #3858e9;
    --wy-radius: 8px;
  }
</style>
<div
  class="wordyeah-challenge"
  data-sitekey="demo-sitekey"
  data-endpoint="/_challenge/issue"
  data-lang="en"
  data-brand=""
  data-nonce="YOUR_CSP_NONCE"
></div>
<script src="/_challenge/widget.js" async defer></script>
```

- `data-brand="Human Check"` sets a custom right-side badge; `data-brand=""` hides the badge completely for white-label sites.
- `data-nonce` attaches your Content-Security-Policy nonce to the injected `<style id="wy-s">` tag.
- Dark mode follows `@media (prefers-color-scheme: dark)` automatically, and `--wy-bg`, `--wy-border`, and `--wy-fg` can be overridden per theme.

## Comparison

| Capability | WordYeah Captcha | Cloudflare Turnstile | ALTCHA (OSS) | Cap.js |
| :--- | :--- | :--- | :--- | :--- |
| Hosting model | Self-hosted single Go binary | Managed SaaS (Cloudflare) | Self-hosted library / sentinel | Self-hosted Node / standalone |
| External domains at runtime | None (same-origin) | `challenges.cloudflare.com` | None | None |
| Browser widget size | `<= 8KB` raw (`<= 3KB` gzip) | Managed external bundle | ~20KB+ (Web Component) | ~15KB+ (with WASM solver) |
| Uses WebAssembly | No (Web Crypto SHA-256) | Internal proprietary checks | No | Yes |
| Cookies / fingerprinting | None | Risk telemetry & cookies | None | None |
| Turnstile `/v1/siteverify` drop-in | Yes | Native | No | Partial / custom |
| Adaptive `/24` & `/64` escalation | Built-in (3 tiers) | Managed ML scoring | Sentinel edition | Custom |
| Built-in HTTP 202 degrade policy | Yes | No | No | No |

## Security Boundaries & Multi-Layer Defense

Proof-of-Work CAPTCHA raises the CPU cost per automated request, making bulk spam and credential stuffing expensive without tracking users. It cannot stop a determined attacker willing to spend dedicated compute on targeted submissions. For production forms, combine three layers:

1. **Layer 1 (Silent form checks)**: Use `checkHoneypotAndTiming` from `sdk/{php,typescript,python,go}` to reject instant bot posts and filled honeypot fields before verification.
2. **Layer 2 (WordYeah Captcha PoW)**: Same-origin SHA-256 challenge with adaptive per-IP, `/24` / `/64` subnet, and global sitekey escalation plus one-time replay protection.
3. **Layer 3 (Application & edge controls)**: Rate limits per account/route, WAF rules, and moderation queues for degraded (`HTTP 202`) or high-risk submissions.

## Interactive Playground & Benchmarks

Run the zero-dependency interactive playground offline (mock HMAC-SHA256 issuer/verifier included):

```bash
node demo/server.mjs --mock
# Open http://127.0.0.1:18780
```

Or connect it to a live server at `http://127.0.0.1:18765`:

```bash
node demo/server.mjs --upstream http://127.0.0.1:18765 --sitekey demo-sitekey --secret demo-secret
```

Run reproducible benchmarks:

```bash
# Offline SHA-256 PoW latency across 50k / 200k / 500k
node bench/benchmark.mjs --offline-pow

# Live server QPS, P50/P95, and replay rejection check
node bench/benchmark.mjs --url http://127.0.0.1:18765 --sitekey demo-sitekey --secret demo-secret
```

## Documentation

- [Architecture & Protocol](./docs/ARCHITECTURE.md)
- [HTTP API Reference](./docs/API.md)
- [Widget & 4-Language SDK Guide](./docs/WIDGET-AND-SDK.md)
- [Production Deployment Guide](./docs/DEPLOYMENT.md)
- [5-Minute Migration from Cloudflare Turnstile](./docs/MIGRATION-FROM-TURNSTILE.md)
- [Benchmark Suite & Methodology](./docs/BENCHMARK.md)
- [Changelog](./CHANGELOG.md)
- [Security Policy](./SECURITY.md) & [Privacy Policy](./PRIVACY.md)

## License

MIT License. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
