# discourse-wordyeah-captcha

Native Discourse plugin for WordYeah Captcha with dual-node automatic failover (`captcha.wenpai.net` -> `captcha.wuyan.org`) and 3-second Fail-Open protection. Built for self-hosted Discourse forums (including Discourse 2026.11+ and `meta.cyberforums.com`) with zero Google/Cloudflare external dependencies and zero extra Ruby gems.

## Features

- **Zero extra gems**: Server-side verification uses Ruby standard library `Net::HTTP` with strict 3-second open/read timeouts.
- **Dual-node failover**:
  - Frontend loads `wordyeah_captcha_widget_url` once globally and automatically falls back to `wordyeah_captcha_fallback_widget_url` on `onerror`.
  - Backend POSTs `{ secret, response }` to `wordyeah_captcha_verify_url` and retries once on `wordyeah_captcha_fallback_verify_url` when the primary node times out or returns HTTP 5xx.
- **3-second Fail-Open**: When `wordyeah_captcha_fail_open` is `true` (default) and both nodes are unavailable, signup continues with a redacted warning log so forum registration never stalls during transient network incidents.
- **Secret isolation**: `wordyeah_captcha_secret` is marked `secret: true` (server-only, never exposed to browser clients) and redacted from warning logs and `inspect` output.
- **Bilingual locales**: Ships with both `en` and `zh_CN` server and client translations.

## Installation (Docker `containers/app.yml`)

Add the plugin clone hook to your Discourse `containers/app.yml` (or copy `integrations/discourse-wordyeah-captcha` into `/var/www/discourse/plugins/discourse-wordyeah-captcha`):

```yaml
hooks:
  after_code:
    - exec:
        cd: $home/plugins
        cmd:
          - git clone https://github.com/wordyeah/wordyeah-captcha.git /tmp/wordyeah-captcha && cp -r /tmp/wordyeah-captcha/integrations/discourse-wordyeah-captcha . && rm -rf /tmp/wordyeah-captcha
```

Then rebuild the container:

```bash
cd /var/discourse
./launcher rebuild app
```

## Site Settings

Configure the plugin under **Admin -> Settings -> Plugins** (search `wordyeah_captcha`):

| Setting | Default | Client Visible | Notes |
| --- | --- | --- | --- |
| `wordyeah_captcha_enabled` | `false` | Yes | Master toggle for the plugin. |
| `wordyeah_captcha_sitekey` | `""` | Yes | Public sitekey issued by WordYeah Captcha. |
| `wordyeah_captcha_secret` | `""` | **No (`secret: true`)** | Server-side secret key; never exposed to clients or logs. |
| `wordyeah_captcha_endpoint` | `https://captcha.wenpai.net/v1/public/challenge/issue` | Yes | Primary challenge issue API URL. |
| `wordyeah_captcha_fallback_endpoint` | `https://captcha.wuyan.org/v1/public/challenge/issue` | Yes | Fallback challenge issue API URL. |
| `wordyeah_captcha_widget_url` | `https://captcha.wenpai.net/v1/public/widget.js` | Yes | Primary browser widget script URL. |
| `wordyeah_captcha_fallback_widget_url` | `https://captcha.wuyan.org/v1/public/widget.js` | Yes | Fallback browser widget script URL. |
| `wordyeah_captcha_verify_url` | `https://captcha.wenpai.net/v1/siteverify` | No | Primary backend verification endpoint. |
| `wordyeah_captcha_fallback_verify_url` | `https://captcha.wuyan.org/v1/siteverify` | No | Fallback backend verification endpoint. |
| `wordyeah_captcha_protect_signup` | `true` | Yes | Enforces verification on `UsersController#create` (`POST /u`). |
| `wordyeah_captcha_fail_open` | `true` | No | Allows signup if both verify nodes time out or return 5xx. |

## Verification & Local Tests

Run the standalone zero-dependency Ruby test suite and syntax checks from the repository root:

```bash
ruby -c integrations/discourse-wordyeah-captcha/plugin.rb
ruby -c integrations/discourse-wordyeah-captcha/lib/wordyeah_captcha/verifier.rb
ruby integrations/discourse-wordyeah-captcha/test/verify_verifier.rb
node --check integrations/discourse-wordyeah-captcha/assets/javascripts/discourse/initializers/wordyeah-captcha.js
```
