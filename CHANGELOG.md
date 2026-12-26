# Changelog

All notable changes to WordYeah Captcha will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [0.9.5] - 2026-12-26

### Changed
- Upgraded public brand wording to **WordYeah Verify（无言核验）** and **WordYeah Edge Shield（无言边缘盾）** across widget UI and Edge Shield challenge templates while preserving full backwards compatibility for existing domains, REST routes, and `data-wordyeah-challenge` attributes.
- Exposed structured host state attributes (`data-wy-mode`, `data-wy-whitelabel`, `data-wy-brand`, `data-wy-state`) and Edge Shield `<meta name="wordyeah-edgeshield" content="1">` marker for automated visual/DOM verification.
- Isolated console self-check requests (`X-WordYeah-Self-Check: 1`) from real customer traffic telemetry.
- Aligned default `install.sh` target version and CLI `-version` string to `v0.9.5`.

## [0.9.4] - 2026-12-19

### Added
- Go-native risk-driven HTTP Edge Shield (`GET/HEAD /v1/edge/check`, `GET/HEAD /v1/edge/challenge`, `POST /v1/edge/pass`, `ANY /v1/edge/honeypot`) for standard Nginx `auth_request` and Caddy 2 `forward_auth`, enforced behind `WORDYEAH_TRUSTED_PROXIES`.
- Authenticated subnet risk feedback endpoint (`POST /internal/v1/risk/feedback` with `X-WordYeah-Signature` HMAC verification and masked IPv4 `/24` & IPv6 `/64` `FeedbackStore` prefixes).
- OpenResty Edge Shield `v0.2.0` (`integrations/openresty-edge-shield`) with pure-Lua JA4/JA4H fingerprinting (`wordyeah_ja4.lua`), official IPv4/IPv6 search-bot CIDR & rDNS verification (`wordyeah_bot_verify.lua`), and honeypot subnet feedback (`wordyeah_honeypot.lua`), alongside the Discourse `POST /u` signup plugin (`integrations/discourse-wordyeah-captcha`).
- Complete 8-SDK suite under `sdk/` (`go`, `php`, `python`, `typescript`, `react`, `vue`, `agent-fetch`, `python-agent`), AI Agent Passport / RFC 9421 (`/.well-known/wordyeah-agent.json`, `/.well-known/http-message-signatures-directory`), RFC 9457 `application/problem+json`, and IETF Privacy Pass (RFC 9576 / RFC 9578).
- Single-binary CLI flags (`-version`, `-quickstart`, `-init`, `-check-config`, `-healthcheck`), dual-mirror POSIX installer (`scripts/install.sh`), and 15-second paired stack (`deploy/quickstart/`).

### Changed
- Hardened Edge Shield path boundary checks, header anti-spoofing (`X-SSL-JA4`, `X-WordYeah-ASN-Risk`), IPv6 host binding, RFC 9421 subrequest reconstruction & replay consumption, and structured `403` JSON responses for non-safe HTTP methods and AJAX requests.
- Synced `web/wordyeah-challenge.min.js` (`12,354 B` raw / `5,818 B` gzip, `12.1 KB` minified / `5.7 KB` gzip) with pure-JS SHA-256 fallback, silent CSP Blob Worker main-thread fallback, `[data-wordyeah-challenge]` auto-initialization, and default `wordyeah-token` hidden input contract.

## [0.2.0] - 2026-12-03

### Added
- Optional `control_plane` hot-reload snapshot sync (`GET /internal/v1/snapshot` with `ETag` + `X-WordYeah-Signature` HMAC verification, `atomic.Pointer` zero-lock swap, and local cache fail-safe on control-plane outage).
- Per-sitekey `previous_secret` smooth rotation with expiry grace window, instant `suspended` / `blocked_origins` / `blocked_cidrs` kill-switch enforcement, and zero-IP minute-aggregated usage batch reporter (`POST /internal/v1/usage/batch`).

## [0.1.2] - 2026-12-03

### Added
- Automated multi-arch container image (`ghcr.io/wordyeah/wordyeah-captcha`) and cross-platform binary release workflow (`.github/workflows/release.yml`).
- Live 32-concurrency Redis 7 benchmark results in `docs/BENCHMARK.md` (14,961.2 QPS issue throughput, 100% atomic replay rejection).

### Changed
- Standardized open-source domain references to `wuyan.org` (`captcha.wuyan.org`, `member@wuyan.org`).

## [0.1.1] - 2026-12-03

### Changed
- Redesigned interactive playground (`demo/index.html`) and embedded widget (`web/wordyeah-challenge.js`) with unified 400 font-weight hierarchy, flat paper-ink palette (`#f6f6f8` / `#ffffff` / `#e5e5ea` / `#3858e9` accent), zero shadows, and progressive disclosure for developer payloads.
- Clarified repository origin in documentation: FeiCode (`feicode.com/wordyeah/wordyeah-captcha`) is the authoritative original source and GitHub (`github.com/WordYeah/wordyeah-captcha`) is the official push mirror.

## [0.1.0] - 2026-12-03

### Added
- Initial open-source repository setup with MIT license (`LICENSE`), attribution (`NOTICE`), security policy (`SECURITY.md`), and privacy policy (`PRIVACY.md`).
