# Changelog

All notable changes to WordYeah Captcha will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

### Added
- Bilingual documentation (`README.md`, `README.zh-CN.md`), AI project map (`llms.txt`), and six technical guides under `docs/` (`ARCHITECTURE.md`, `API.md`, `WIDGET-AND-SDK.md`, `DEPLOYMENT.md`, `MIGRATION-FROM-TURNSTILE.md`, `BENCHMARK.md`).
- Same-origin reverse proxy templates (`deploy/proxy/nginx.conf`, `deploy/proxy/openresty.conf`, `deploy/proxy/caddy.Caddyfile`), Docker Compose template (`deploy/proxy/docker-compose.yml`), and hardened systemd service files (`deploy/systemd/`).
- Zero-CDN interactive playground (`demo/index.html`) and zero-dependency Node.js demo server (`demo/server.mjs`) with both live proxy mode and `--mock` offline PoW mode.
- Zero-dependency Node.js 20+ reproducible benchmark suite (`bench/benchmark.mjs`) covering offline SHA-256 PoW latency, live `/v1/public/challenge/issue` and `/v1/siteverify` throughput, and one-time replay rejection checks.

## [0.2.0] - 2026-12-03

### Added
- Optional `control_plane` hot-reload snapshot sync (`GET /internal/v1/snapshot` with `ETag` + `X-WordYeah-Signature` HMAC verification, `atomic.Pointer` zero-lock swap, and local cache fail-safe on control-plane outage).
- Per-sitekey `previous_secret` smooth rotation with expiry grace window, instant `suspended` / `blocked_origins` / `blocked_cidrs` kill-switch enforcement, and zero-IP minute-aggregated usage batch reporter (`POST /internal/v1/usage/batch`).

## [0.1.2] - 2026-12-03

### Added
- Automated multi-arch container image (`ghcr.io/wordyeah/wordyeah-captcha`) and cross-platform binary release workflow (`.github/workflows/release.yml`).
- Live 32-concurrency Redis 7 benchmark results in `docs/BENCHMARK.md` (14,961.2 QPS issue throughput, 100% atomic replay rejection).

### Changed
- Standardized open-source example domain references to `wuyan.org` (`captcha.wuyan.org`, `member@wuyan.org`).

## [0.1.1] - 2026-12-03

### Changed
- Redesigned interactive playground (`demo/index.html`) and embedded widget (`web/wordyeah-challenge.js`, 5,665 B raw / 3,050 B gzip) with unified 400 font-weight hierarchy, flat paper-ink palette (`#f6f6f8` / `#ffffff` / `#e5e5ea` / `#3858e9` accent), zero shadows, progressive disclosure for developer payloads, and pure Chinese/English copy without placeholder domains.
- Clarified repository origin in documentation: FeiCode (`feicode.com/wordyeah/wordyeah-captcha`) is the authoritative original source and GitHub (`github.com/WordYeah/wordyeah-captcha`) is the official push mirror.

## [0.1.0] - 2026-12-03

### Added
- Initial open-source repository setup with MIT license (`LICENSE`), attribution (`NOTICE`), security policy (`SECURITY.md`), and privacy policy (`PRIVACY.md`).
