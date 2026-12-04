import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import module from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

// ---------------------------------------------------------------------------
// Lightweight DOM + Script + Window environment factory
// ---------------------------------------------------------------------------
function createMockElement(tagName) {
  const attrs = new Map();
  const listeners = new Map();
  const children = [];
  const el = {
    tagName: String(tagName).toUpperCase(),
    attrs,
    listeners,
    children,
    parentNode: null,
    innerHTML: '',
    src: '',
    async: false,
    defer: false,
    onload: null,
    onerror: null,
    setAttribute(k, v) {
      attrs.set(k, String(v));
    },
    getAttribute(k) {
      return attrs.has(k) ? attrs.get(k) : null;
    },
    appendChild(child) {
      child.parentNode = el;
      children.push(child);
      return child;
    },
    removeChild(child) {
      const idx = children.indexOf(child);
      if (idx >= 0) children.splice(idx, 1);
      child.parentNode = null;
      return child;
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      if (listeners.has(type)) {
        listeners.get(type).delete(fn);
        if (listeners.get(type).size === 0) listeners.delete(type);
      }
    },
    dispatchEvent(event) {
      const set = listeners.get(event.type);
      if (!set) return true;
      for (const fn of Array.from(set)) {
        fn(event);
      }
      return true;
    },
    listenerCount(type) {
      if (type) return listeners.has(type) ? listeners.get(type).size : 0;
      let total = 0;
      for (const set of listeners.values()) total += set.size;
      return total;
    },
  };
  return el;
}

function installMockDom() {
  const head = createMockElement('head');
  const body = createMockElement('body');
  const injectedScripts = [];

  const origAppend = head.appendChild;
  head.appendChild = (child) => {
    if (child.tagName === 'SCRIPT') injectedScripts.push(child);
    return origAppend(child);
  };

  const doc = {
    head,
    body,
    documentElement: head,
    createElement: createMockElement,
  };

  const win = {
    document: doc,
    wordyeahChallenge: undefined,
  };

  globalThis.window = win;
  globalThis.document = doc;

  return { win, doc, head, injectedScripts };
}

function flushMicrotasks(ticks = 6) {
  let p = Promise.resolve();
  for (let i = 0; i < ticks; i += 1) {
    p = p.then(() => undefined);
  }
  return p;
}

// ---------------------------------------------------------------------------
// Register virtual ESM shims for 'react' and 'vue' via Node module hooks
// ---------------------------------------------------------------------------
const reactShimSource = `
let activeCtx = null;

function nextHook(init) {
  const ctx = activeCtx;
  if (!ctx) throw new Error('Hook called outside render');
  const idx = ctx.hookIndex++;
  if (idx >= ctx.hooks.length) {
    ctx.hooks.push(init());
  }
  return ctx.hooks[idx];
}

export function createElement(type, props, ...children) {
  return { type, props: props || {}, children };
}

export function forwardRef(renderFn) {
  return { $$typeof: 'react.forward_ref', render: renderFn };
}

export function useRef(initialValue) {
  return nextHook(() => ({ current: initialValue }));
}

export function useState(initialValue) {
  const hook = nextHook(() => ({
    value: typeof initialValue === 'function' ? initialValue() : initialValue,
  }));
  const setState = (next) => {
    hook.value = typeof next === 'function' ? next(hook.value) : next;
  };
  return [hook.value, setState];
}

export function useCallback(fn, deps) {
  const hook = nextHook(() => ({ fn, deps }));
  hook.fn = fn;
  hook.deps = deps;
  return fn;
}

export function useMemo(factory, deps) {
  const hook = nextHook(() => ({ value: factory(), deps }));
  hook.value = factory();
  hook.deps = deps;
  return hook.value;
}

export function useEffect(effect, deps) {
  const ctx = activeCtx;
  const hook = nextHook(() => ({ effect, deps, cleanup: null }));
  hook.effect = effect;
  hook.deps = deps;
  ctx.pendingEffects.push(hook);
}

export function useImperativeHandle(ref, createHandle) {
  const ctx = activeCtx;
  const hook = nextHook(() => ({}));
  ctx.pendingImperative.push(() => {
    if (!ref) return;
    const handle = createHandle();
    if (typeof ref === 'function') ref(handle);
    else ref.current = handle;
  });
  return hook;
}

export function __mountComponent(comp, props, forwardedRef, domEl) {
  const ctx = {
    hooks: [],
    hookIndex: 0,
    pendingEffects: [],
    pendingImperative: [],
  };
  activeCtx = ctx;
  const vnode = comp.render(props, forwardedRef);
  activeCtx = null;

  if (vnode && vnode.props && vnode.props.ref && typeof vnode.props.ref === 'object') {
    vnode.props.ref.current = domEl;
  }
  for (const [k, v] of Object.entries(vnode.props || {})) {
    if (k.startsWith('data-') && v !== undefined) {
      domEl.setAttribute(k, String(v));
    }
  }
  for (const runImp of ctx.pendingImperative) runImp();
  for (const eff of ctx.pendingEffects) {
    eff.cleanup = eff.effect() || null;
  }

  return {
    vnode,
    unmount() {
      for (const eff of ctx.pendingEffects) {
        if (typeof eff.cleanup === 'function') eff.cleanup();
      }
    },
  };
}

export function __runHook(hookFn, ...args) {
  const ctx = {
    hooks: [],
    hookIndex: 0,
    pendingEffects: [],
    pendingImperative: [],
  };
  function render() {
    ctx.hookIndex = 0;
    ctx.pendingEffects = [];
    ctx.pendingImperative = [];
    activeCtx = ctx;
    const res = hookFn(...args);
    activeCtx = null;
    return res;
  }
  return { render };
}

export default {
  createElement,
  forwardRef,
  useRef,
  useState,
  useCallback,
  useMemo,
  useEffect,
  useImperativeHandle,
};
`;

const vueShimSource = `
let activeInstance = null;

export function defineComponent(options) {
  return options;
}

export function h(tag, props, children) {
  return { tag, props: props || {}, children };
}

export function ref(initialValue) {
  return { value: initialValue };
}

export function onMounted(fn) {
  if (activeInstance) activeInstance.mounted.push(fn);
}

export function onBeforeUnmount(fn) {
  if (activeInstance) activeInstance.beforeUnmount.push(fn);
}

export function watch(source, cb) {
  if (activeInstance) activeInstance.watchers.push({ source, cb });
}

export function __mountVueComponent(comp, rawProps, domEl) {
  const resolvedProps = {};
  for (const [key, def] of Object.entries(comp.props || {})) {
    if (rawProps[key] !== undefined) {
      resolvedProps[key] = rawProps[key];
    } else if (def && 'default' in def) {
      resolvedProps[key] = typeof def.default === 'function' ? def.default() : def.default;
    }
  }

  const emitted = [];
  let exposed = {};
  const instance = {
    mounted: [],
    beforeUnmount: [],
    watchers: [],
  };

  activeInstance = instance;
  const renderFn = comp.setup(resolvedProps, {
    emit(event, ...args) {
      emitted.push({ event, args });
    },
    expose(obj) {
      exposed = obj || {};
    },
  });
  activeInstance = null;

  const vnode = renderFn();
  if (vnode && vnode.props && vnode.props.ref && typeof vnode.props.ref === 'object') {
    vnode.props.ref.value = domEl;
  }
  for (const [k, v] of Object.entries(vnode.props || {})) {
    if (k.startsWith('data-') && v !== undefined) {
      domEl.setAttribute(k, String(v));
    }
  }

  for (const fn of instance.mounted) fn();

  return {
    vnode,
    emitted,
    exposed,
    unmount() {
      for (const fn of instance.beforeUnmount) fn();
    },
  };
}
`;

module.registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'react') {
      return { url: 'virtual:react-shim', shortCircuit: true };
    }
    if (specifier === 'vue') {
      return { url: 'virtual:vue-shim', shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === 'virtual:react-shim') {
      return { format: 'module', source: reactShimSource, shortCircuit: true };
    }
    if (url === 'virtual:vue-shim') {
      return { format: 'module', source: vueShimSource, shortCircuit: true };
    }
    return nextLoad(url, context);
  },
});

// ---------------------------------------------------------------------------
// Test runner
// ---------------------------------------------------------------------------
const results = [];
async function test(name, fn) {
  try {
    await fn();
    results.push({ name, ok: true });
    console.log(`PASS: ${name}`);
  } catch (err) {
    results.push({ name, ok: false, err });
    console.error(`FAIL: ${name}\n  ${err && err.stack ? err.stack : err}`);
  }
}

const reactShim = await import('react');
const vueShim = await import('vue');
const reactSdk = await import(pathToFileURL(path.join(repoRoot, 'sdk/react/index.mjs')).href);
const vueSdk = await import(pathToFileURL(path.join(repoRoot, 'sdk/vue/index.mjs')).href);

// 1. Static checks: package.json, node --check, governance rules, web/ parity
await test('package.json files are valid ESM with zero runtime dependencies', () => {
  for (const [rel, expectedName, peerPkg] of [
    ['sdk/react/package.json', '@wordyeah/captcha-react', 'react'],
    ['sdk/vue/package.json', '@wordyeah/captcha-vue', 'vue'],
  ]) {
    const raw = fs.readFileSync(path.join(repoRoot, rel), 'utf8');
    const pkg = JSON.parse(raw);
    assert.equal(pkg.name, expectedName);
    assert.equal(pkg.type, 'module');
    assert.equal(pkg.exports['.'].import, './index.mjs');
    assert.equal(pkg.exports['.'].types, './index.d.ts');
    assert.ok(pkg.peerDependencies && pkg.peerDependencies[peerPkg]);
    assert.equal(pkg.dependencies, undefined);
  }
});

await test('node --check passes on sdk/react/index.mjs and sdk/vue/index.mjs', () => {
  execFileSync(process.execPath, ['--check', path.join(repoRoot, 'sdk/react/index.mjs')]);
  execFileSync(process.execPath, ['--check', path.join(repoRoot, 'sdk/vue/index.mjs')]);
});

await test('governance check: zero em-dashes and zero banned buzzwords in SDK files', () => {
  const files = [
    'sdk/react/package.json',
    'sdk/react/index.mjs',
    'sdk/react/index.d.ts',
    'sdk/react/README.md',
    'sdk/vue/package.json',
    'sdk/vue/index.mjs',
    'sdk/vue/index.d.ts',
    'sdk/vue/README.md',
  ];
  const banned = ['\u2014', '\u95ed\u73af', '\u8d4b\u80fd', '\u6293\u624b', '\u843d\u5730', '\u9897\u7c92\u5ea6'];
  for (const rel of files) {
    const content = fs.readFileSync(path.join(repoRoot, rel), 'utf8');
    for (const token of banned) {
      assert.equal(content.includes(token), false, `${rel} contains banned token: ${token}`);
    }
  }
});

await test('web/wordyeah-challenge.js parity: event names and data-* attributes match', () => {
  const widgetSrc = fs.readFileSync(path.join(repoRoot, 'web/wordyeah-challenge.js'), 'utf8');
  assert.ok(widgetSrc.includes('emit("verified"'));
  assert.ok(widgetSrc.includes('emit("degraded"'));
  assert.ok(widgetSrc.includes('emit("error"'));
  assert.ok(widgetSrc.includes('[data-wordyeah-challenge]'));
  for (const key of ['sitekey', 'endpoint', 'fallbackEndpoint', 'timeoutMs', 'mode', 'theme', 'whitelabel', 'failClosed']) {
    assert.ok(widgetSrc.includes(`"${key}"`), `widget missing ${key}`);
  }
});

// 2. React SDK behavioral tests
await test('React SDK: exports, prop-to-data-* mapping, and default URLs', () => {
  assert.equal(typeof reactSdk.loadWordYeahScript, 'function');
  assert.equal(typeof reactSdk.useWordYeahCaptcha, 'function');
  assert.equal(reactSdk.WordYeahCaptcha.$$typeof, 'react.forward_ref');
  assert.equal(reactSdk.default, reactSdk.WordYeahCaptcha);
  assert.equal(reactSdk.DEFAULT_ENDPOINT, 'https://captcha.wenpai.net/v1/public/challenge/issue');
  assert.equal(reactSdk.DEFAULT_FALLBACK_ENDPOINT, 'https://captcha.wuyan.org/v1/public/challenge/issue');
  assert.equal(reactSdk.DEFAULT_SCRIPT_URL, 'https://captcha.wenpai.net/v1/public/widget.js');
  assert.equal(reactSdk.DEFAULT_FALLBACK_SCRIPT_URL, 'https://captcha.wuyan.org/v1/public/widget.js');

  const { injectedScripts } = installMockDom();
  const el = createMockElement('div');
  const mounted = reactShim.__mountComponent(
    reactSdk.WordYeahCaptcha,
    {
      sitekey: 'sk_react_01',
      mode: 'auto',
      theme: 'dark',
      whitelabel: true,
      failClosed: true,
      timeoutMs: 4200,
    },
    null,
    el,
  );

  assert.equal(el.getAttribute('data-wordyeah-challenge'), '');
  assert.equal(el.getAttribute('data-sitekey'), 'sk_react_01');
  assert.equal(el.getAttribute('data-endpoint'), 'https://captcha.wenpai.net/v1/public/challenge/issue');
  assert.equal(el.getAttribute('data-fallback-endpoint'), 'https://captcha.wuyan.org/v1/public/challenge/issue');
  assert.equal(el.getAttribute('data-timeout-ms'), '4200');
  assert.equal(el.getAttribute('data-mode'), 'auto');
  assert.equal(el.getAttribute('data-theme'), 'dark');
  assert.equal(el.getAttribute('data-whitelabel'), 'true');
  assert.equal(el.getAttribute('data-fail-closed'), 'true');
  assert.equal(injectedScripts.length, 1);

  mounted.unmount();
  assert.equal(el.listenerCount(), 0);
});

await test('React SDK: global script deduplication + primary-to-fallback failover', async () => {
  const { win, injectedScripts } = installMockDom();
  const renders = [];
  const el1 = createMockElement('div');
  const el2 = createMockElement('div');

  const m1 = reactShim.__mountComponent(reactSdk.WordYeahCaptcha, { sitekey: 'sk_1' }, null, el1);
  const m2 = reactShim.__mountComponent(reactSdk.WordYeahCaptcha, { sitekey: 'sk_2' }, null, el2);

  // Deduplication: only 1 primary script injected for 2 widgets
  assert.equal(injectedScripts.length, 1);
  assert.equal(injectedScripts[0].src, 'https://captcha.wenpai.net/v1/public/widget.js');

  // Simulate primary script failure -> automatic failover to wuyan.org
  injectedScripts[0].onerror();
  await flushMicrotasks();

  assert.equal(injectedScripts.length, 2);
  assert.equal(injectedScripts[1].src, 'https://captcha.wuyan.org/v1/public/widget.js');

  // Fallback script loads and exposes window.wordyeahChallenge
  win.wordyeahChallenge = {
    render(el, opts) {
      renders.push({ el, opts });
      return `wyc-${renders.length}`;
    },
    reset() {},
  };
  injectedScripts[1].onload();
  await flushMicrotasks();

  assert.equal(renders.length, 2);
  assert.equal(renders[0].opts.sitekey, 'sk_1');
  assert.equal(renders[1].opts.sitekey, 'sk_2');

  m1.unmount();
  m2.unmount();
  assert.equal(el1.listenerCount(), 0);
  assert.equal(el2.listenerCount(), 0);
});

await test('React SDK: callbacks (verify, degraded, error), reset(), and unmount cleanup', async () => {
  const { win } = installMockDom();
  const resetCalls = [];
  const renderCalls = [];
  win.wordyeahChallenge = {
    render(el, opts) {
      renderCalls.push({ el, opts });
      return `wyc-${renderCalls.length}`;
    },
    reset(id) {
      resetCalls.push(id);
    },
  };

  const events = { verified: [], degraded: [], error: [] };
  const refObj = { current: null };
  const el = createMockElement('div');

  const mounted = reactShim.__mountComponent(
    reactSdk.WordYeahCaptcha,
    {
      sitekey: 'sk_cb',
      onVerify: (t) => events.verified.push(t),
      onDegraded: (d) => events.degraded.push(d),
      onError: (e) => events.error.push(e),
    },
    refObj,
    el,
  );
  await flushMicrotasks();

  assert.equal(renderCalls.length, 1);
  assert.equal(el.listenerCount(), 3);

  el.dispatchEvent({ type: 'wordyeah:verified', detail: { id: 'wyc-1', token: 'tok_abc' } });
  el.dispatchEvent({ type: 'wordyeah:degraded', detail: { id: 'wyc-1', sitekey: 'sk_cb', reason: 'timeout', degraded: true } });
  el.dispatchEvent({ type: 'wordyeah:error', detail: { id: 'wyc-1', error: 'insecure_context' } });

  assert.deepEqual(events.verified, ['tok_abc']);
  assert.equal(events.degraded.length, 1);
  assert.equal(events.degraded[0].reason, 'timeout');
  assert.equal(events.error.length, 1);
  assert.equal(events.error[0].error, 'insecure_context');

  // Imperative reset handle
  assert.equal(typeof refObj.current.reset, 'function');
  refObj.current.reset();
  assert.deepEqual(resetCalls, ['wyc-1']);

  // Unmount removes all listeners
  mounted.unmount();
  assert.equal(el.listenerCount(), 0);
  el.dispatchEvent({ type: 'wordyeah:verified', detail: { id: 'wyc-1', token: 'tok_after_unmount' } });
  assert.deepEqual(events.verified, ['tok_abc']);
});

await test('React SDK: useWordYeahCaptcha hook state transitions and reset', () => {
  const runner = reactShim.__runHook(reactSdk.useWordYeahCaptcha);
  let state = runner.render();
  let widgetResetCount = 0;
  state.ref.current = { reset: () => { widgetResetCount += 1; } };

  assert.equal(state.token, '');
  assert.equal(state.state, 'idle');

  state.onVerify('tok_hook_1');
  state = runner.render();
  assert.equal(state.token, 'tok_hook_1');
  assert.equal(state.state, 'verified');

  state.onDegraded({ reason: 'timeout', degraded: true });
  state = runner.render();
  assert.equal(state.state, 'degraded');
  assert.equal(state.degradedReason, 'timeout');

  state.reset();
  state = runner.render();
  assert.equal(state.token, '');
  assert.equal(state.state, 'idle');
  assert.equal(state.degradedReason, null);
  assert.equal(widgetResetCount, 1);
});

await test('React SDK: both primary and fallback script errors trigger onError and allow retry', async () => {
  const { injectedScripts } = installMockDom();
  const errors = [];
  const el = createMockElement('div');

  const m = reactShim.__mountComponent(
    reactSdk.WordYeahCaptcha,
    { sitekey: 'sk_fail', onError: (e) => errors.push(e) },
    null,
    el,
  );
  injectedScripts[0].onerror();
  await flushMicrotasks();
  injectedScripts[1].onerror();
  await flushMicrotasks();

  assert.equal(errors.length, 1);
  assert.equal(errors[0].error, 'script_load_failed');

  // Cache cleared on total failure -> retry injects a new script
  const retryPromise = reactSdk.loadWordYeahScript();
  assert.equal(injectedScripts.length, 3);
  injectedScripts[2].onload();
  await retryPromise;

  m.unmount();
});

// 3. Vue 3 SDK behavioral tests
await test('Vue 3 SDK: exports, prop-to-data-* mapping, and deduplicated failover', async () => {
  assert.equal(typeof vueSdk.loadWordYeahScript, 'function');
  assert.equal(typeof vueSdk.useWordYeahCaptcha, 'function');
  assert.equal(vueSdk.WordYeahCaptcha.name, 'WordYeahCaptcha');
  assert.equal(vueSdk.default, vueSdk.WordYeahCaptcha);

  const { win, injectedScripts } = installMockDom();
  const renders = [];
  const el1 = createMockElement('div');
  const el2 = createMockElement('div');

  const m1 = vueShim.__mountVueComponent(
    vueSdk.WordYeahCaptcha,
    {
      sitekey: 'sk_vue_1',
      mode: 'invisible',
      theme: 'light',
      whitelabel: true,
      failClosed: true,
      timeoutMs: 4100,
    },
    el1,
  );
  const m2 = vueShim.__mountVueComponent(vueSdk.WordYeahCaptcha, { sitekey: 'sk_vue_2' }, el2);

  assert.equal(el1.getAttribute('data-wordyeah-challenge'), '');
  assert.equal(el1.getAttribute('data-sitekey'), 'sk_vue_1');
  assert.equal(el1.getAttribute('data-endpoint'), 'https://captcha.wenpai.net/v1/public/challenge/issue');
  assert.equal(el1.getAttribute('data-fallback-endpoint'), 'https://captcha.wuyan.org/v1/public/challenge/issue');
  assert.equal(el1.getAttribute('data-timeout-ms'), '4100');
  assert.equal(el1.getAttribute('data-mode'), 'invisible');
  assert.equal(el1.getAttribute('data-theme'), 'light');
  assert.equal(el1.getAttribute('data-whitelabel'), 'true');
  assert.equal(el1.getAttribute('data-fail-closed'), 'true');

  // Deduplication: only 1 script injected
  assert.equal(injectedScripts.length, 1);
  assert.equal(injectedScripts[0].src, 'https://captcha.wenpai.net/v1/public/widget.js');

  // Failover to wuyan.org
  injectedScripts[0].onerror();
  await flushMicrotasks();
  assert.equal(injectedScripts.length, 2);
  assert.equal(injectedScripts[1].src, 'https://captcha.wuyan.org/v1/public/widget.js');

  win.wordyeahChallenge = {
    render(el, opts) {
      renders.push({ el, opts });
      return `wyc-v-${renders.length}`;
    },
    reset() {},
  };
  injectedScripts[1].onload();
  await flushMicrotasks();

  assert.equal(renders.length, 2);
  m1.unmount();
  m2.unmount();
  assert.equal(el1.listenerCount(), 0);
  assert.equal(el2.listenerCount(), 0);
});

await test('Vue 3 SDK: emits (verify, degraded, error, update:modelValue), reset(), and unmount cleanup', async () => {
  const { win } = installMockDom();
  const resetCalls = [];
  const renderCalls = [];
  win.wordyeahChallenge = {
    render(el, opts) {
      renderCalls.push({ el, opts });
      return `wyc-v-${renderCalls.length}`;
    },
    reset(id) {
      resetCalls.push(id);
    },
  };

  const el = createMockElement('div');
  const mounted = vueShim.__mountVueComponent(
    vueSdk.WordYeahCaptcha,
    { sitekey: 'sk_vue_ev', mode: 'checkbox' },
    el,
  );
  await flushMicrotasks();

  assert.equal(el.listenerCount(), 3);

  el.dispatchEvent({ type: 'wordyeah:verified', detail: { id: 'wyc-v-1', token: 'tok_vue_1' } });
  el.dispatchEvent({ type: 'wordyeah:degraded', detail: { id: 'wyc-v-1', sitekey: 'sk_vue_ev', reason: 'timeout', degraded: true } });
  el.dispatchEvent({ type: 'wordyeah:error', detail: { id: 'wyc-v-1', error: 'network_error' } });

  const eventNames = mounted.emitted.map((e) => e.event);
  assert.deepEqual(eventNames, ['update:modelValue', 'verify', 'degraded', 'update:modelValue', 'error']);
  assert.equal(mounted.emitted[0].args[0], 'tok_vue_1');
  assert.equal(mounted.emitted[1].args[0], 'tok_vue_1');
  assert.equal(mounted.emitted[2].args[0].reason, 'timeout');
  assert.equal(mounted.emitted[3].args[0], '');
  assert.equal(mounted.emitted[4].args[0].error, 'network_error');

  // Exposed reset()
  assert.equal(typeof mounted.exposed.reset, 'function');
  mounted.exposed.reset();
  assert.deepEqual(resetCalls, ['wyc-v-1']);
  assert.equal(mounted.emitted[mounted.emitted.length - 1].event, 'update:modelValue');
  assert.equal(mounted.emitted[mounted.emitted.length - 1].args[0], '');

  // Clean unmount
  mounted.unmount();
  assert.equal(el.listenerCount(), 0);
});

await test('Vue 3 SDK: useWordYeahCaptcha composable returns { token, state, degradedReason, reset }', () => {
  const composable = vueSdk.useWordYeahCaptcha();
  let widgetResetCount = 0;
  composable.widgetRef.value = { reset: () => { widgetResetCount += 1; } };

  assert.equal(composable.token.value, '');
  assert.equal(composable.state.value, 'idle');
  assert.equal(composable.degradedReason.value, null);

  composable.onVerify('tok_comp_1');
  assert.equal(composable.token.value, 'tok_comp_1');
  assert.equal(composable.state.value, 'verified');

  composable.onDegraded({ reason: 'insecure_context', degraded: true });
  assert.equal(composable.state.value, 'degraded');
  assert.equal(composable.degradedReason.value, 'insecure_context');

  composable.reset();
  assert.equal(composable.token.value, '');
  assert.equal(composable.state.value, 'idle');
  assert.equal(composable.degradedReason.value, null);
  assert.equal(widgetResetCount, 1);
});

const failed = results.filter((r) => !r.ok);
console.log(`\nSummary: ${results.length - failed.length}/${results.length} passed`);
if (failed.length > 0) {
  process.exitCode = 1;
}
