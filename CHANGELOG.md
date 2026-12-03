# Changelog

All notable changes to WordYeah Captcha will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

### Added
- Bilingual documentation (`README.md`, `README.zh-CN.md`), AI project map (`llms.txt`), and six technical guides under `docs/` (`ARCHITECTURE.md`, `API.md`, `WIDGET-AND-SDK.md`, `DEPLOYMENT.md`, `MIGRATION-FROM-TURNSTILE.md`, `BENCHMARK.md`).
- Same-origin reverse proxy templates (`deploy/proxy/nginx.conf`, `deploy/proxy/openresty.conf`, `deploy/proxy/caddy.Caddyfile`), Docker Compose template (`deploy/proxy/docker-compose.yml`), and hardened systemd service files (`deploy/systemd/`).
- Zero-CDN interactive playground (`demo/index.html`) and zero-dependency Node.js demo server (`demo/server.mjs`) with both live proxy mode and `--mock` offline PoW mode.
- Zero-dependency Node.js 20+ reproducible benchmark suite (`bench/benchmark.mjs`) covering offline SHA-256 PoW latency, live `/v1/public/challenge/issue` and `/v1/siteverify` throughput, and one-time replay rejection checks.

## [0.1.0] - 2026-12-03

### Added
- Initial open-source repository setup with MIT license (`LICENSE`), attribution (`NOTICE`), security policy (`SECURITY.md`), and privacy policy (`PRIVACY.md`).
