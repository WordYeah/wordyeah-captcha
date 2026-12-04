# @wordyeah/captcha-vue

Zero-dependency ESM Vue 3 component, composable, and script loader for WordYeah Captcha. Built with `defineComponent` and `h` so it runs directly without an SFC build step, and includes full TypeScript declarations.

## Features

- Zero runtime dependencies (peer dependency `vue >= 3.3`).
- Automatic global script deduplication across multiple widgets on the same page.
- Automatic script failover from `https://captcha.wenpai.net/v1/public/widget.js` to `https://captcha.wuyan.org/v1/public/widget.js`.
- Supports `v-model` via `update:modelValue`, plus `verify`, `degraded`, and `error` events.
- Exposes `reset()` on the component instance and provides the `useWordYeahCaptcha` composable.
- Full cleanup of DOM event listeners in `onBeforeUnmount`.

## Quick Start

```vue
<script setup lang="ts">
import { ref } from 'vue';
import { WordYeahCaptcha, type WordYeahCaptchaInstance } from '@wordyeah/captcha-vue';

const captchaRef = ref<WordYeahCaptchaInstance | null>(null);
const token = ref('');

async function handleSubmit() {
  const res = await fetch('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: token.value }),
  });
  if (!res.ok) {
    captchaRef.value?.reset();
  }
}
</script>

<template>
  <form @submit.prevent="handleSubmit">
    <WordYeahCaptcha
      ref="captchaRef"
      v-model="token"
      sitekey="sk_public_demo"
      theme="auto"
      mode="checkbox"
      @degraded="(detail) => console.warn('Captcha degraded:', detail)"
      @error="(err) => console.error('Captcha error:', err)"
    />
    <button type="submit" :disabled="!token">Sign in</button>
  </form>
</template>
```

## Using the `useWordYeahCaptcha` Composable

```vue
<script setup lang="ts">
import { WordYeahCaptcha, useWordYeahCaptcha } from '@wordyeah/captcha-vue';

const { token, state, degradedReason, reset, bind } = useWordYeahCaptcha();
</script>

<template>
  <div>
    <WordYeahCaptcha sitekey="sk_public_demo" v-bind="bind" />
    <p>Status: {{ state }} <span v-if="degradedReason">({{ degradedReason }})</span></p>
    <button type="button" @click="reset">Reset</button>
    <input type="hidden" name="wordyeah-token" :value="token" />
  </div>
</template>
```

## Props & Events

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

Emitted events:

- `verify(token: string)` when `wordyeah:verified` fires.
- `update:modelValue(token: string)` when `wordyeah:verified` fires (or `''` on `wordyeah:error` / `reset()`).
- `degraded(detail)` when `wordyeah:degraded` fires.
- `error(err)` when `wordyeah:error` or script loading fails.
