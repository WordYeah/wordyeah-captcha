# Widget, Official SDKs & Native Integrations Guide (`v0.9.4`)

## 1. Frontend Widget (`web/wordyeah-challenge.min.js`)

The browser widget served by `GET /v1/public/widget.js` (alias `/v1/widget.js`) is a zero-dependency JavaScript bundle engineered for strict privacy, WCAG 2.2 AA accessibility, and small transfer size:

- **Measured bundle size (`v0.9.4`)**: **`5.7 KB (gzip)` / `12.1 KB (minified)`** (`web/wordyeah-challenge.min.js`: `12,354 B` raw, `5,818 B` gzip; unminified source `web/wordyeah-challenge.js`: `16,847 B` raw, `6,542 B` gzip `-6`).
- **Zero cookies, zero WASM, zero fingerprinting**: Enforced in CI by `node web/verify-widget.mjs`. Uses Web Crypto `SHA-256` with a built-in pure-JS RFC 6234 `SHA-256` fallback for non-HTTPS or restricted WebViews.
- **Parallel Blob Worker pool with silent CSP fallback**: Solves `wordyeah-pow-v2` across 1..4 `Blob` Web Workers (`altcha-sha256-v1` / `cap-sha256-v1` in a single Worker), falling back automatically to chunked main-thread execution (`setTimeout(0)` every 2,000 hashes) when strict CSP blocks `blob:` workers.
- **Dual-node failover**: When `data-endpoint` points to `https://captcha.wenpai.net/...` or `https://captcha.wuyan.org/...`, network timeouts or HTTP `5xx` errors automatically fail over once to the peer edge (relative paths such as `/v1/public/challenge/issue` stay 100% same-origin).

### HTML Auto-Initialization Contract

Auto-initialization queries **`[data-wordyeah-challenge]`**. Using only a CSS class without the `data-wordyeah-challenge` attribute will not initialize the widget. Solved tokens are written to a hidden Light DOM `<input type="hidden" name="wordyeah-token">` inside your `<form>`:

```html
<form method="POST" action="/contact">
  <input type="email" name="email" required>
  <!-- Optional Layer 1 silent honeypot -->
  <input type="text" name="website_hp" tabindex="-1" autocomplete="off" style="display:none">
  <input type="hidden" name="form_rendered_at" value="1796283800000">

  <div
    data-wordyeah-challenge
    data-sitekey="wy_pk_your_sitekey"
    data-action="contact"
    data-lang="zh"
    data-brand="无言验证"
    data-nonce="YOUR_CSP_NONCE"
  ></div>

  <button type="submit">Submit</button>
</form>
<script src="https://captcha.wenpai.net/v1/public/widget.js" defer></script>
```

For self-hosted same-origin deployments on `https://your-site.org`, load `<script src="/v1/public/widget.js" defer></script>`.

### Data Attributes & CSS Custom Properties

| Attribute / CSS Variable | Default | Purpose |
| :--- | :--- | :--- |
| `data-wordyeah-challenge` | required for auto-init | Marks container for automatic widget mounting on `DOMContentLoaded` |
| `data-sitekey` | required | Public sitekey configured on `wordyeah-captcha` or `wordyeah-console` |
| `data-input-name` | `wordyeah-token` | Name of the hidden `<input type="hidden">` submitted with the form |
| `data-endpoint` / `data-issue-url` | `/v1/public/challenge/issue` | Challenge issue endpoint URL |
| `data-fallback-endpoint` | auto (`wenpai.net` <-> `wuyan.org`) | Explicit failover issue URL (`""` on relative same-origin paths) |
| `data-degrade-endpoint` | derived from `data-endpoint` | Override URL for HTTP `202` degradation notifications |
| `data-action` | `""` | Action label (`[\w.:-]{1,64}`) cryptographically bound into the token |
| `data-mode` | `checkbox` | Interaction mode: `checkbox`, `auto`, or `invisible` |
| `data-theme` | `auto` | Color theme: `auto`, `light`, or `dark` |
| `data-lang` | `auto` (`zh` / `en`) | UI language (auto-detected from `<html lang>` or `navigator.language`) |
| `data-brand` | `无言验证` (`zh`) / `WordYeah` (`en`) | Custom badge text; set `data-brand=""` or `data-whitelabel="true"` to hide |
| `data-timeout-ms` | `3500` (issue) / `5000` (solve) | Custom network fetch and PoW solve timeout in milliseconds |
| `data-fail-closed` | `false` | When `true`, network/timeout errors enter error state instead of HTTP `202` degrade |
| `data-nonce` | none | Attaches CSP `nonce` attribute to the injected `<style>` element |
| `--wy-accent` | `#3858e9` (light) / `#5b7cfa` (dark) | Focus ring, spinner, and hover accent color |
| `--wy-radius` | `8px` | Card border radius |
| `--wy-bg`, `--wy-border`, `--wy-fg`, `--wy-muted` | light/dark auto | Surface, border, primary text, and secondary badge colors |

### JavaScript API & DOM CustomEvents

```js
const widgetId = window.wordyeahChallenge.render("#captcha-slot", {
  sitekey: "wy_pk_your_sitekey",
  endpoint: "/v1/public/challenge/issue",
  action: "comment",
  nonce: "YOUR_CSP_NONCE",
  onSuccess(token) {
    console.log("Verified wordyeah-token:", token);
  },
  onError(err) {
    console.error("Challenge error:", err);
  },
  onTimeout() {
    console.warn("Challenge timed out");
  },
  onDegrade(detail) {
    console.warn("Degraded to pending_moderation:", detail);
  },
});

// Reset widget state for form re-submission:
window.wordyeahChallenge.reset(widgetId);
```

Dispatched bubbling DOM CustomEvents on the host element:
- `wordyeah:verified` (`event.detail.token`, `event.detail.id`)
- `wordyeah:error` (`event.detail.error`, `event.detail.id`)
- `wordyeah:degraded` (`event.detail`, with backwards-compatible `wordyeah:degrade` alias)

## 2. Official SDK Matrix (8 SDKs under `sdk/`)

All 8 official SDKs are zero-dependency packages built on standard runtimes:

| Directory | Package / Module | Role |
| :--- | :--- | :--- |
| `sdk/go` | `github.com/wordyeah/wordyeah-captcha/sdk/go` | Go 1.22+ server verifier (`NewVerifier`, `VerifyTurnstileOrWordYeah`, `CheckHoneypotAndTiming`) |
| `sdk/php` | `wordyeah/captcha-sdk` | PHP 7.4+ / 8.4 server verifier (`WordYeah\Captcha\Verifier`) |
| `sdk/python` | `wordyeah-captcha` | Python 3.9+ server verifier (`WordYeahVerifier`, `check_honeypot_and_timing`) |
| `sdk/typescript` | `@wordyeah/captcha-sdk` | Node.js 18+ / TypeScript ESM server verifier (`WordYeahVerifier`) |
| `sdk/react` | `@wordyeah/captcha-react` | React 18/19 `<WordYeahCaptcha />`, `useWordYeahCaptcha`, and dual-node loader |
| `sdk/vue` | `@wordyeah/captcha-vue` | Vue 3 `<WordYeahCaptcha />` (`v-model`), `useWordYeahCaptcha`, and dual-node loader |
| `sdk/agent-fetch` | `@wordyeah/agent-fetch` | Node.js 18+ AI Agent client (`createAgentFetch`, `signRFC9421Request`, `solveWordYeahPoW`) |
| `sdk/python-agent` | `wordyeah_agent.py` | Python AI Agent client (`WordYeahAgentClient`, `sign_rfc9421_request`, `solve_wordyeah_pow`) |

### Server Verification Examples (Reading `wordyeah-token`)

#### Go (`sdk/go`)

```go
v, err := wordyeah.NewVerifier(wordyeah.Config{
	Endpoint: "https://captcha.wuyan.org",
	Secret:   os.Getenv("WORDYEAH_SECRET"),
	Sitekey:  "wy_pk_your_sitekey",
	Timeout:  5 * time.Second,
})
if err != nil {
	http.Error(w, "verifier init error", http.StatusInternalServerError)
	return
}
l1 := wordyeah.CheckHoneypotAndTiming(r.FormValue("website_hp"), renderedAtMs, 800, 0)
if !l1.OK {
	http.Error(w, l1.Reason, http.StatusBadRequest)
	return
}
res := v.Verify(r.Context(), r.FormValue("wordyeah-token"), clientIP)
if !res.Success {
	http.Error(w, "verification failed", http.StatusForbidden)
	return
}
```

#### PHP (`sdk/php` - `wordyeah/captcha-sdk`)

```php
<?php
use WordYeah\Captcha\Verifier;

$l1 = Verifier::checkHoneypotAndTiming($_POST['website_hp'] ?? '', (int) ($_POST['form_rendered_at'] ?? 0));
if (!$l1['ok']) {
    http_response_code(400);
    exit('Rejected: ' . $l1['reason']);
}

$verifier = new Verifier('https://captcha.wenpai.net', getenv('WORDYEAH_SECRET'), [
    'sitekey' => 'wy_pk_your_sitekey',
    'timeoutMs' => 5000,
    'failOpen' => false,
]);

$result = $verifier->verify($_POST['wordyeah-token'] ?? '', $_SERVER['REMOTE_ADDR'] ?? null);
if (!$result->success) {
    http_response_code(403);
    exit('Verification failed');
}
```

#### Python (`sdk/python` - `wordyeah-captcha`)

```python
import os
from wordyeah_captcha import WordYeahVerifier, check_honeypot_and_timing

l1 = check_honeypot_and_timing(form.get("website_hp"), int(form.get("form_rendered_at", 0)))
if not l1.ok:
    raise PermissionError(l1.reason)

verifier = WordYeahVerifier(
    endpoint="https://captcha.wenpai.net",
    secret=os.environ["WORDYEAH_SECRET"],
    sitekey="wy_pk_your_sitekey",
    timeout=5.0,
)
result = verifier.verify(form.get("wordyeah-token", ""), remote_ip=client_ip)
if not result.success:
    raise PermissionError(result.error_codes)
```

#### TypeScript / Node.js (`sdk/typescript` - `@wordyeah/captcha-sdk`)

```ts
import { WordYeahVerifier, checkHoneypotAndTiming } from "@wordyeah/captcha-sdk";

const l1 = checkHoneypotAndTiming(req.body.website_hp, Number(req.body.form_rendered_at), 800);
if (!l1.ok) return res.status(400).json({ error: l1.reason });

const verifier = new WordYeahVerifier({
  endpoint: "https://captcha.wuyan.org",
  secret: process.env.WORDYEAH_SECRET!,
  sitekey: "wy_pk_your_sitekey",
});

const result = await verifier.verify(req.body["wordyeah-token"], req.ip);
if (!result.success) return res.status(403).json({ error: result.errorCodes });
```

### Frontend Framework SDKs (`sdk/react` & `sdk/vue`)

Both `@wordyeah/captcha-react` and `@wordyeah/captcha-vue` deduplicate `/v1/public/widget.js` injection across multiple components, automatically fail over from `https://captcha.wenpai.net/v1/public/widget.js` to `https://captcha.wuyan.org/v1/public/widget.js`, and expose `reset()` plus `useWordYeahCaptcha()` state hooks. See [`sdk/react/README.md`](../sdk/react/README.md) and [`sdk/vue/README.md`](../sdk/vue/README.md).

### AI Agent Client SDKs (`sdk/agent-fetch` & `sdk/python-agent`)

- **`@wordyeah/agent-fetch` (`sdk/agent-fetch`)**: Wraps native `fetch` to attach `X-WordYeah-Agent-Pass` or RFC 9421 Ed25519 headers (`Signature-Input`, `Signature`, `Signature-Agent`), automatically intercepts HTTP `403` `application/problem+json` (`https://wuyan.org/probs/pow-required`), solves `wordyeah-pow-v2` or `altcha-sha256-v1` in `node:crypto`, and retries once with `X-WordYeah-Captcha-Token`.
- **`wordyeah_agent.py` (`sdk/python-agent`)**: Zero-pip-dependency Python equivalent (`WordYeahAgentClient`, `solve_wordyeah_pow`, and optional `sign_rfc9421_request` when `cryptography` is installed).

## 3. Native Integrations (`integrations/`)

1. **[`integrations/discourse-wordyeah-captcha`](../integrations/discourse-wordyeah-captcha)**: Zero-gem Discourse plugin protecting **`POST /u` new user registration** (`UsersController#create`). Includes `captcha.wenpai.net` -> `captcha.wuyan.org` dual-node failover on both widget and backend `/v1/siteverify`, server-only `secret: true` isolation, bilingual (`en` / `zh_CN`) locales, and 3-second Fail-Open resilience.
2. **[`integrations/openresty-edge-shield`](../integrations/openresty-edge-shield)**: OpenResty Lua edge defense module (`wordyeah_edge_shield.lua` `v0.2.0`) providing:
   - **Pure-Lua JA4 & JA4H fingerprinting** (`wordyeah_ja4.lua`) via `ssl_client_hello_by_lua_block` with zero C patches or external databases;
   - **Verified search-engine crawler validation** (`wordyeah_bot_verify.lua`) checking official IPv4/IPv6 CIDRs and optional cached rDNS (`Googlebot`, `Bingbot`, `Applebot`, `Baiduspider`, `DuckDuckBot`, `YandexBot`, `Sogou`) with `+50` spoofing penalty;
   - **Invisible honeypot trap** (`wordyeah_honeypot.lua`) sending HMAC-signed `/24` & `/64` subnet risk boosts to `POST /internal/v1/risk/feedback`.
