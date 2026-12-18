# WordYeah v0.9.3 15-Second All-in-One Quickstart

Deploy a paired `wordyeah-console` control plane (`:8081`, embedded single-binary UI) and `wordyeah-captcha` verification edge (`:8080`, automatic HMAC-signed snapshot sync) in 3 steps.

## 1. Generate 0600 Cryptographic Secrets

```bash
cd deploy/quickstart
bash init-env.sh
```

Set your administrator PBKDF2 password hash in `.env` (keep single quotes around `WORDYEAH_ADMIN_PASSWORD_HASH='...'` so Docker Compose preserves `$` separators):

```bash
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

Open `http://localhost:8081` in your browser to sign in with `WORDYEAH_ADMIN_EMAIL` and create your first sitekey. When deploying behind an HTTPS reverse proxy (`deploy/proxy/`), update `WORDYEAH_PUBLIC_URL` to your `https://` origin and set `WORDYEAH_COOKIE_SECURE=true`.
