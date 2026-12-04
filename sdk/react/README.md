# @wordyeah/captcha-react

Zero-dependency ESM React 18/19 component, hook, and script loader for WordYeah Captcha. Uses `React.createElement` directly so it works without JSX compilation and includes full TypeScript declarations.

## Features

- Zero runtime dependencies (peer dependency `react >= 18`).
- Automatic global script deduplication across multiple widgets on the same page.
- Automatic script failover from `https://captcha.wenpai.net/v1/public/widget.js` to `https://captcha.wuyan.org/v1/public/widget.js`.
- Imperative `reset()` ref handle for clean form re-submission.
- Full cleanup of DOM event listeners on unmount.

## Quick Start

```tsx
import { useRef, useState } from 'react';
import { WordYeahCaptcha, type WordYeahCaptchaHandle } from '@wordyeah/captcha-react';

export function LoginForm() {
  const captchaRef = useRef<WordYeahCaptchaHandle>(null);
  const [token, setToken] = useState('');

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    });
    if (!res.ok) {
      setToken('');
      captchaRef.current?.reset();
    }
  }

  return (
    <form onSubmit={handleSubmit}>
      <WordYeahCaptcha
        ref={captchaRef}
        sitekey="sk_public_demo"
        theme="auto"
        mode="checkbox"
        onVerify={(t) => setToken(t)}
        onDegraded={(detail) => console.warn('Captcha degraded:', detail)}
        onError={(err) => console.error('Captcha error:', err)}
      />
      <button type="submit" disabled={!token}>
        Sign in
      </button>
    </form>
  );
}
```

## Using the `useWordYeahCaptcha` Hook

```tsx
import { WordYeahCaptcha, useWordYeahCaptcha } from '@wordyeah/captcha-react';

export function CommentBox() {
  const { token, state, degradedReason, reset, bind } = useWordYeahCaptcha();

  return (
    <div>
      <WordYeahCaptcha sitekey="sk_public_demo" {...bind} />
      <p>Status: {state}{degradedReason ? ` (${degradedReason})` : ''}</p>
      <button type="button" onClick={reset}>Reset</button>
      <input type="hidden" name="wordyeah-token" value={token} />
    </div>
  );
}
```

## Props

| Prop | Type | Default | Mapped Attribute |
| --- | --- | --- | --- |
| `sitekey` | `string` | required | `data-sitekey` |
| `endpoint` | `string` | `https://captcha.wenpai.net/v1/public/challenge/issue` | `data-endpoint` |
| `fallbackEndpoint` | `string` | `https://captcha.wuyan.org/v1/public/challenge/issue` | `data-fallback-endpoint` |
| `scriptUrl` | `string` | `https://captcha.wenpai.net/v1/public/widget.js` | script loader primary URL |
| `fallbackScriptUrl` | `string` | `https://captcha.wuyan.org/v1/public/widget.js` | script loader fallback URL |
| `timeoutMs` | `number` | `3500` | `data-timeout-ms` |
| `mode` | `'checkbox' \| 'auto' \| 'invisible'` | `'checkbox'` | `data-mode` |
| `theme` | `'auto' \| 'light' \| 'dark'` | `'auto'` | `data-theme` |
| `whitelabel` | `boolean` | `false` | `data-whitelabel` |
| `failClosed` | `boolean` | `false` | `data-fail-closed` |
| `onVerify` | `(token: string) => void` | `undefined` | `wordyeah:verified` |
| `onDegraded` | `(detail) => void` | `undefined` | `wordyeah:degraded` |
| `onError` | `(err) => void` | `undefined` | `wordyeah:error` |

## Custom Script Loading

```js
import { loadWordYeahScript } from '@wordyeah/captcha-react';

await loadWordYeahScript(
  'https://captcha.wenpai.net/v1/public/widget.js',
  'https://captcha.wuyan.org/v1/public/widget.js',
);
```
