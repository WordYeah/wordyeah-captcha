# WordYeah Captcha v0.9.4 15-Second All-in-One Quickstart

Deploy a paired `wordyeah-console` control plane (`:8081`, embedded single-binary UI) and `wordyeah-captcha` (`v0.9.4`) verification edge (`:8080`, automatic HMAC-signed snapshot sync) in one command chain:

```bash
cd deploy/quickstart && bash init-env.sh && docker compose up -d
```

> Note: If you only want a standalone `wordyeah-captcha` container using the repository root `docker-compose.yml` (without `wordyeah-console`), export `WORDYEAH_HMAC_SECRET` first (`export WORDYEAH_HMAC_SECRET="$(openssl rand -hex 32)" && docker compose up -d`). For a single static binary without Docker, run `curl -fsSL https://wuyan.org/install.sh | sh`.

## 1. Generate 0600 Cryptographic Secrets & Optional Local Admin Password

`bash init-env.sh` creates `.env` (`chmod 0600`) with CSPRNG secrets. To configure your administrator PBKDF2 password hash in `.env` (keep single quotes around `WORDYEAH_ADMIN_PASSWORD_HASH='...'` so Docker Compose preserves `$` separators):

```bash
cd deploy/quickstart
bash init-env.sh
docker compose build wordyeah-console
printf 'YourStrongPassword!' | docker compose run --rm --no-deps wordyeah-console -hash-password
```

## 2. Start the Paired Stack

```bash
docker compose up -d --build
```

Optional multi-replica Redis replay store:

```bash
# Set WORDYEAH_REDIS_ADDR=redis:6379 in .env, then run:
docker compose --profile redis up -d --build
```

## 3. Verify Control Plane and Edge Endpoints

```bash
curl -fsS http://127.0.0.1:8081/healthz
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/.well-known/wordyeah-agent.json
```

Open `http://localhost:8081` in your browser to sign in with `WORDYEAH_ADMIN_EMAIL` and create your first sitekey. When deploying behind an HTTPS reverse proxy (`deploy/proxy/`, for example `https://your-site.org`), update `WORDYEAH_PUBLIC_URL` to your `https://` origin and set `WORDYEAH_COOKIE_SECURE=true`.
