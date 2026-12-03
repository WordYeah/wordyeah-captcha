# Widget & Multi-Language SDK Guide

## 1. Frontend Widget (`web/wordyeah-challenge.js`)

The browser widget is a single zero-dependency JavaScript file designed for strict privacy and small transfer size:

- **Size budget**: `<= 8,192` bytes uncompressed and `<= 3,072` bytes gzipped.
- **Zero external URLs**: No `http://` or `https://` strings appear anywhere in the script.
- **Zero WASM, zero cookies, zero fingerprinting**: Uses standard Web Crypto `SHA-256`.
- **Inline Blob Web Worker with silent fallback**: Solves PoW inside a `Blob` Web Worker to keep the UI responsive at 60fps even under escalated `500,000` iteration challenges. If strict CSP blocks `blob:` workers or a restricted WebView fails to spawn a Worker, the widget silently falls back to chunked main-thread Web Crypto (`setTimeout(0)` every 2,000 iterations).
- **Accessibility**: Status label uses `role="status"` and `aria-live="polite"`; button exposes `aria-busy="true|false"` and `:focus-visible` outline (`2px solid var(--wy-accent); outline-offset: 2px`).

### HTML Embedding

```html
<form method="POST" action="/contact">
  <input type="email" name="email" required>
  <!-- Optional Layer 1 honeypot (keep visually hidden via CSS) -->
  <input type="text" name="website_hp" tabindex="-1" autocomplete="off" style="display:none">
  <input type="hidden" name="form_rendered_at" value="1796283800000">

  <div
    class="wordyeah-challenge"
    data-sitekey="demo-sitekey"
    data-endpoint="/_challenge/issue"
    data-lang="zh"
    data-brand="无言验证"
    data-nonce="YOUR_CSP_NONCE"
  ></div>

  <button type="submit">Submit</button>
</form>
<script src="/_challenge/widget.js" async defer></script>
```

### Data Attributes & CSS Variables

| Attribute / Variable | Default | Purpose |
| :--- | :--- | :--- |
| `data-sitekey` | required | Public sitekey configured on the server |
| `data-endpoint` / `data-issue-url` | `/_challenge/issue` | Same-origin challenge issue path |
| `data-lang` | auto (`zh` / `en`) | Widget UI language |
| `data-brand` | `无言验证` (`zh`) / `WordYeah` (`en`) | Custom right-side label; set `data-brand=""` to hide completely (white-label) |
| `data-nonce` | none | Attaches CSP `nonce` attribute to injected `<style id="wy-s">` |
| `--wy-accent` | `#16a34a` | Focus ring, spinner, and verified check accent color |
| `--wy-radius` | `8px` | Container and checkbox border radius |
| `--wy-bg`, `--wy-border`, `--wy-fg` | light/dark auto | Surface, border, and foreground colors (`prefers-color-scheme: dark` supported automatically) |

### JavaScript API & CustomEvents

```js
window.wordyeahChallenge.render("#captcha-slot", {
  sitekey: "demo-sitekey",
  endpoint: "/_challenge/issue",
  nonce: "YOUR_CSP_NONCE",
  onSuccess(token) {
    console.log("Verified token:", token);
  },
  onError(err) {
    console.error("Challenge error:", err);
  },
  onTimeout() {
    console.warn("Challenge timed out");
  },
  onDegrade(payload) {
    console.warn("Degraded to pending_moderation:", payload);
  }
});

// Programmatic reset or manual solve
window.wordyeahChallenge.reset("#captcha-slot");
```

The container also dispatches standard DOM CustomEvents:
- `wordyeah:verified` (`event.detail.token`)
- `wordyeah:error` (`event.detail.error`)
- `wordyeah:degrade` (`event.detail`)

## 2. Server SDKs (`sdk/`)

All four SDKs use zero heavy third-party dependencies, fail closed on network or timeout errors (default 5s timeout), and expose the same three primitives:

1. `verify(token, remoteIp?)`: Calls `/v1/siteverify` (or `/v1/public/challenge/verify`).
2. `verifyTurnstileOrWordYeah(...)`: Dual-mode helper for gradual migration from Cloudflare Turnstile.
3. `checkHoneypotAndTiming(honeypotValue, renderedAtUnixMs, minElapsedMs = 800)`: Layer 1 silent signal check returning `{ ok, reason }`.

### PHP (`sdk/php/WordYeahCaptcha.php`)

```php
<?php
require_once __DIR__ . '/sdk/php/WordYeahCaptcha.php';

$client = new WordYeahCaptcha('http://127.0.0.1:18765/v1/siteverify', getenv('WORDYEAH_SECRET'));
$l1 = WordYeahCaptcha::checkHoneypotAndTiming($_POST['website_hp'] ?? '', (int)($_POST['form_rendered_at'] ?? 0));
if (!$l1['ok']) {
    http_response_code(400);
    exit('Rejected: ' . $l1['reason']);
}

$result = $client->verify($_POST['wordyeah_token'] ?? '', $_SERVER['REMOTE_ADDR'] ?? null);
if (!$result['success']) {
    http_response_code(403);
    exit('Verification failed');
}
```

### TypeScript / Node.js (`sdk/typescript/index.mjs`)

```ts
import { WordYeahCaptcha, checkHoneypotAndTiming } from "./sdk/typescript/index.mjs";

const l1 = checkHoneypotAndTiming(req.body.website_hp, Number(req.body.form_rendered_at), 800);
if (!l1.ok) return res.status(400).json(l1);

const captcha = new WordYeahCaptcha({
  verifyUrl: "http://127.0.0.1:18765/v1/siteverify",
  secret: process.env.WORDYEAH_SECRET!
});

const result = await captcha.verify(req.body.wordyeah_token, req.ip);
if (!result.success) return res.status(403).json(result);
```

### Python (`sdk/python/wordyeah_captcha.py`)

```python
from wordyeah_captcha import WordYeahCaptcha, check_honeypot_and_timing

l1 = check_honeypot_and_timing(form.get("website_hp", ""), int(form.get("form_rendered_at", 0)))
if not l1["ok"]:
    return {"error": l1["reason"]}, 400

client = WordYeahCaptcha(
    verify_url="http://127.0.0.1:18765/v1/siteverify",
    secret=os.environ["WORDYEAH_SECRET"],
)
result = client.verify(form.get("wordyeah_token", ""), remote_ip=request.remote_addr)
if not result["success"]:
    return {"error": "verification_failed"}, 403
```

### Go (`sdk/go/client.go`)

```go
l1 := wordyeah.CheckHoneypotAndTiming(r.FormValue("website_hp"), renderedAtMs, 800)
if !l1.OK {
    http.Error(w, l1.Reason, http.StatusBadRequest)
    return
}

client := wordyeah.NewClient("http://127.0.0.1:18765/v1/siteverify", os.Getenv("WORDYEAH_SECRET"))
res, err := client.Verify(r.Context(), r.FormValue("wordyeah_token"), clientIP)
if err != nil || !res.Success {
    http.Error(w, "verification failed", http.StatusForbidden)
    return
}
```
