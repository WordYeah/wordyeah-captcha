# Production Deployment Guide (`v0.9.4`)

WordYeah Captcha (`v0.9.4`) binds to loopback (`127.0.0.1:18765` or `127.0.0.1:8080`) behind your HTTPS reverse proxy (`your-site.org`). This keeps `/metrics` and `/internal/*` unreachable from the public internet while serving public challenge endpoints and internal Edge Shield subrequests.

## 1. Choose Your Deployment Mode

### Mode A: Single Static Binary (`install.sh`)

```sh
curl -fsSL https://wuyan.org/install.sh | sh
wordyeah-captcha -init
wordyeah-captcha -check-config -config wordyeah-captcha.yaml
wordyeah-captcha -config wordyeah-captcha.yaml
```

### Mode B: Paired Control Plane + Edge Stack (`deploy/quickstart`)

Starts both `wordyeah-console` (`:8081`, embedded SPA UI + local PBKDF2 admin auth) and `wordyeah-captcha` (`:8080`, HMAC snapshot sync) with generated `0600` CSPRNG secrets:

```bash
cd deploy/quickstart && bash init-env.sh && docker compose up -d
```

### Mode C: Standalone Edge Docker Compose

- **Repository root `docker-compose.yml`**: Runs `wordyeah-captcha` standalone (`:8080`) and **requires setting `WORDYEAH_HMAC_SECRET` beforehand** (otherwise Compose exits immediately with a missing-variable error):

```bash
export WORDYEAH_HMAC_SECRET="$(openssl rand -hex 32)"
docker compose up -d
```

- **Loopback reverse-proxy template (`deploy/proxy/docker-compose.yml`)**: Binds `127.0.0.1:18765:8080` and supports optional multi-replica Redis (`--profile redis`):

```bash
export WORDYEAH_HMAC_SECRET="$(openssl rand -hex 32)"
export WORDYEAH_REDIS_ADDR="redis:6379"
docker compose -f deploy/proxy/docker-compose.yml --profile redis up -d
curl -sS http://127.0.0.1:18765/healthz
```

Every replica in a multi-node cluster MUST share the exact same `WORDYEAH_HMAC_SECRET` and `WORDYEAH_REDIS_ADDR`.

## 2. Reverse Proxy & Edge Shield Templates

Choose the template matching your edge proxy:

- **Nginx (Challenge Proxy)**: `deploy/proxy/nginx.conf`
- **Nginx (Go-Native Edge Shield `auth_request`)**: `deploy/proxy/nginx-edge-shield.conf`
- **OpenResty (Challenge Proxy + `resty.limit.req`)**: `deploy/proxy/openresty.conf`
- **OpenResty (Full Lua JA4/JA4H + Search-Bot Edge Shield `v0.2.0`)**: `integrations/openresty-edge-shield/`
- **Caddy 2 (Challenge Proxy)**: `deploy/proxy/caddy.Caddyfile`
- **Caddy 2 (Go-Native Edge Shield `forward_auth`)**: `deploy/proxy/caddy-edge-shield.Caddyfile`

### Public vs. Trusted-Proxy Route Exposure Policy

| Endpoint | Exposure | Policy |
| :--- | :--- | :--- |
| `GET /v1/public/widget.js` | Public (`/_challenge/widget.js` optional alias) | Allow (`Cache-Control: public, max-age=3600`) |
| `POST /v1/public/challenge/issue` | Public (`/_challenge/issue` optional alias) | Allow (`max body 32KB`, `Cache-Control: no-store`) |
| `POST /v1/public/challenge/degrade` | Public (`/_challenge/degrade` optional alias) | Allow (`max body 32KB`, `Cache-Control: no-store`) |
| `GET /.well-known/wordyeah-agent.json` | Public | Allow (`Cache-Control: public, max-age=300`) |
| `GET /.well-known/http-message-signatures-directory` | Public | Allow (`Cache-Control: public, max-age=300`) |
| `GET/HEAD /v1/edge/check` | Internal proxy subrequest only | Requires `WORDYEAH_TRUSTED_PROXIES` (`200` allow / `401` challenge) |
| `GET/HEAD /v1/edge/challenge` | Internal proxy error handler | Requires `WORDYEAH_TRUSTED_PROXIES` (`202` HTML / `403` JSON on POST/AJAX) |
| `POST /v1/edge/pass` | Proxied via `/_wy_edge/pass` | Requires `WORDYEAH_TRUSTED_PROXIES` (sets `HttpOnly` `wy_edge_clearance`) |
| `ANY /v1/edge/honeypot` | Proxied trap route (e.g. `/_wy_trap/*`) | Requires `WORDYEAH_TRUSTED_PROXIES` (`404` + `+45` `/24` or `/64` boost) |
| `POST /v1/siteverify` | Backend-to-backend (or public on dedicated verify edge) | Block on same-origin app proxies if verifying strictly over loopback |
| `POST /internal/v1/risk/feedback` | Internal backend / Lua edge only | Requires `X-WordYeah-Signature` HMAC (`202 Accepted`); block on public edge |
| `GET /metrics` | Internal Prometheus scrape only | Return `404` on public edge |

## 3. Bare-Metal Systemd Deployment

Templates live in `deploy/systemd/` (or install automatically via `sh install.sh --systemd`):

```bash
sudo useradd --system --home-dir /var/lib/wordyeah-captcha --shell /usr/sbin/nologin wordyeah
sudo install -d -o wordyeah -g wordyeah -m 750 /var/lib/wordyeah-captcha /etc/wordyeah-captcha
sudo install -m 755 bin/wordyeah-captcha /usr/local/bin/wordyeah-captcha
sudo cp deploy/systemd/wordyeah-captcha.env.example /etc/wordyeah-captcha/wordyeah-captcha.env
sudo chmod 600 /etc/wordyeah-captcha/wordyeah-captcha.env
sudo cp deploy/systemd/wordyeah-captcha.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now wordyeah-captcha
```

## 4. `WORDYEAH_TRUSTED_PROXIES` Security Boundary

`WORDYEAH_TRUSTED_PROXIES` defaults to `127.0.0.1,::1`. Only add IP addresses or CIDRs of reverse proxies you directly control:

1. Direct calls to `/v1/edge/check`, `/v1/edge/challenge`, `/v1/edge/pass`, or `/v1/edge/honeypot` from any non-trusted IP fail closed with HTTP `403` (`{"error":"trusted_proxy_required"}`).
2. `X-Forwarded-For`, `X-Real-IP`, `X-SSL-JA4`, and `X-WordYeah-ASN-Risk` are ignored when the TCP peer is untrusted, preventing attackers from spoofing per-IP rate limits, `/24` & `/64` subnet escalation, or TLS fingerprints.
3. Always clear client-supplied `X-SSL-JA4` and `X-WordYeah-ASN-Risk` at your edge proxy unless overwritten by your own TLS terminator (`deploy/proxy/nginx-edge-shield.conf` and `deploy/proxy/caddy-edge-shield.Caddyfile` do this by default).

## 5. Pre-Launch Checklist

1. Generate a persistent 32-byte random `WORDYEAH_HMAC_SECRET` (`wordyeah-captcha -init` or `openssl rand -hex 32`) and verify with `wordyeah-captcha -check-config`.
2. Configure strict `allowed_origins` per sitekey (for example `["https://your-site.org"]`).
3. Confirm your public edge proxy returns HTTP `404` for `/metrics` and `/internal/v1/risk/feedback` on `your-site.org`.
4. Confirm `curl -s http://127.0.0.1:18765/healthz` returns `{"status":"ok",...}`.
5. Add internal Prometheus scraping for `http://127.0.0.1:18765/metrics` and alert on sustained spikes in `wordyeah_rate_limited_total` or `wordyeah_challenges_degraded_total`.
