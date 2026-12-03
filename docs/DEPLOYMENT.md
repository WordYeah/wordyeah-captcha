# Production Deployment Guide

WordYeah Captcha is designed to bind to loopback (`127.0.0.1:18765`) behind your existing HTTPS reverse proxy. This keeps `/v1/siteverify` and `/metrics` unreachable from the public internet while exposing `/_challenge/*` on your site's own domain.

## 1. Docker Compose (Recommended 30-Second Setup)

Templates live in `deploy/proxy/docker-compose.yml`.

```bash
export WORDYEAH_HMAC_SECRET="$(openssl rand -hex 32)"
docker compose -f deploy/proxy/docker-compose.yml up -d
curl -sS http://127.0.0.1:18765/healthz
```

### Multi-Replica Deployment with Redis

When running two or more `wordyeah-captcha` replicas behind a load balancer, share the replay store via Redis:

```bash
export WORDYEAH_HMAC_SECRET="$(openssl rand -hex 32)"
export WORDYEAH_REDIS_ADDR="redis:6379"
docker compose -f deploy/proxy/docker-compose.yml --profile redis up -d
```

Every replica MUST share the exact same `WORDYEAH_HMAC_SECRET` and `WORDYEAH_REDIS_ADDR`.

## 2. Same-Origin Reverse Proxy Templates

Choose the template matching your edge proxy:

- **Nginx**: `deploy/proxy/nginx.conf`
- **OpenResty**: `deploy/proxy/openresty.conf` (adds lightweight `resty.limit.req` edge burst protection)
- **Caddy 2**: `deploy/proxy/caddy.Caddyfile`

### Route Exposure Policy

| Public Path | Upstream Target | Edge Policy |
| :--- | :--- | :--- |
| `GET /_challenge/widget.js` | `/v1/public/widget.js` | Allow (`Cache-Control: public, max-age=3600`) |
| `POST /_challenge/issue` | `/v1/public/challenge/issue` | Allow (`max body 32KB`, `Cache-Control: no-store`) |
| `POST /_challenge/degrade` | `/v1/public/challenge/degrade` | Allow (`max body 32KB`, `Cache-Control: no-store`) |
| `/_challenge/verify` | blocked | Return `404` |
| `/v1/siteverify` | blocked | Return `404` |
| `/v1/public/challenge/verify` | blocked | Return `404` |
| `/metrics` | blocked | Return `404` (scrape on `127.0.0.1:18765/metrics` internally) |

## 3. Bare-Metal Systemd Deployment

Templates live in `deploy/systemd/`:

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

## 4. `TRUSTED_PROXIES` Safety

`WORDYEAH_TRUSTED_PROXIES` defaults to `127.0.0.1,::1`. Only add IP addresses of reverse proxies you control. If a client connects directly from an untrusted IP, `X-Forwarded-For` and `X-Real-IP` headers are ignored so attackers cannot spoof per-IP or `/24` subnet rate limits.

## 5. Pre-Launch Checklist

1. Set a persistent 32-byte random `WORDYEAH_HMAC_SECRET` (do not rely on the ephemeral startup secret in production).
2. Configure strict `origins` per sitekey (for example `["https://captcha.example.com"]`).
3. Confirm `curl -i https://captcha.example.com/v1/siteverify` returns `404`.
4. Confirm `curl -s http://127.0.0.1:18765/healthz` returns `{"status":"ok",...}`.
5. Add Prometheus scraping for `http://127.0.0.1:18765/metrics` and alert on sustained spikes in `wordyeah_rate_limited_total` or `wordyeah_challenges_degraded_total`.
