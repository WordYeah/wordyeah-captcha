import { defineComponent, h, onBeforeUnmount, onMounted, ref, watch } from 'vue';

export const DEFAULT_ENDPOINT = 'https://captcha.wenpai.net/v1/public/challenge/issue';
export const DEFAULT_FALLBACK_ENDPOINT = 'https://captcha.wuyan.org/v1/public/challenge/issue';
export const DEFAULT_SCRIPT_URL = 'https://captcha.wenpai.net/v1/public/widget.js';
export const DEFAULT_FALLBACK_SCRIPT_URL = 'https://captcha.wuyan.org/v1/public/widget.js';
export const DEFAULT_TIMEOUT_MS = 3500;

const docLoaderMap = new WeakMap();

function getLoaderCache(doc) {
  let cache = docLoaderMap.get(doc);
  if (!cache) {
    cache = new Map();
    docLoaderMap.set(doc, cache);
  }
  return cache;
}

function injectScript(doc, url, nonce) {
  return new Promise((resolve, reject) => {
    const script = doc.createElement('script');
    script.src = url;
    script.async = true;
    script.defer = true;
    script.setAttribute('data-wordyeah-sdk', 'true');
    if (nonce) {
      script.setAttribute('nonce', nonce);
    }

    const cleanup = () => {
      script.onload = null;
      script.onerror = null;
    };

    script.onload = () => {
      cleanup();
      resolve(script);
    };

    script.onerror = () => {
      cleanup();
      if (script.parentNode) {
        script.parentNode.removeChild(script);
      }
      reject(new Error(`Failed to load WordYeah script from ${url}`));
    };

    const target = doc.head || doc.documentElement || doc.body;
    if (!target) {
      reject(new Error('No DOM container available to inject WordYeah script'));
      return;
    }
    target.appendChild(script);
  });
}

/**
 * Loads the WordYeah Captcha widget script once per document with automatic
 * failover to fallbackUrl if primaryUrl fails to load.
 */
export function loadWordYeahScript(
  primaryUrl = DEFAULT_SCRIPT_URL,
  fallbackUrl = DEFAULT_FALLBACK_SCRIPT_URL,
  options = {},
) {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return Promise.reject(new Error('loadWordYeahScript requires a browser environment'));
  }

  if (window.wordyeahChallenge && typeof window.wordyeahChallenge.render === 'function') {
    return Promise.resolve(window.wordyeahChallenge);
  }

  const cache = getLoaderCache(document);
  const key = `${primaryUrl}|${fallbackUrl || ''}`;
  if (cache.has(key)) {
    return cache.get(key);
  }

  const nonce = options && options.nonce ? String(options.nonce) : '';

  const promise = injectScript(document, primaryUrl, nonce)
    .catch((primaryErr) => {
      if (fallbackUrl && fallbackUrl !== primaryUrl) {
        return injectScript(document, fallbackUrl, nonce);
      }
      throw primaryErr;
    })
    .then(() => window.wordyeahChallenge || true)
    .catch((err) => {
      cache.delete(key);
      throw err;
    });

  cache.set(key, promise);
  return promise;
}

function buildRenderOptions(props) {
  const opts = {
    sitekey: props.sitekey,
    endpoint: props.endpoint,
    fallbackEndpoint: props.fallbackEndpoint,
    timeoutMs: props.timeoutMs,
    mode: props.mode,
    theme: props.theme,
    whitelabel: Boolean(props.whitelabel),
    failClosed: Boolean(props.failClosed),
  };
  if (props.lang !== undefined) opts.lang = props.lang;
  if (props.inputName !== undefined) opts.inputName = props.inputName;
  if (props.brand !== undefined) opts.brand = props.brand;
  if (props.nonce !== undefined) opts.nonce = props.nonce;
  if (props.provider !== undefined) opts.provider = props.provider;
  if (props.degradeEndpoint !== undefined) opts.degradeEndpoint = props.degradeEndpoint;
  return opts;
}

export const WordYeahCaptcha = defineComponent({
  name: 'WordYeahCaptcha',
  props: {
    sitekey: { type: String, required: true },
    endpoint: { type: String, default: DEFAULT_ENDPOINT },
    fallbackEndpoint: { type: String, default: DEFAULT_FALLBACK_ENDPOINT },
    scriptUrl: { type: String, default: DEFAULT_SCRIPT_URL },
    fallbackScriptUrl: { type: String, default: DEFAULT_FALLBACK_SCRIPT_URL },
    timeoutMs: { type: Number, default: DEFAULT_TIMEOUT_MS },
    mode: { type: String, default: 'checkbox' },
    theme: { type: String, default: 'auto' },
    whitelabel: { type: Boolean, default: false },
    failClosed: { type: Boolean, default: false },
    lang: { type: String, default: undefined },
    inputName: { type: String, default: undefined },
    brand: { type: String, default: undefined },
    nonce: { type: String, default: undefined },
    provider: { type: String, default: undefined },
    degradeEndpoint: { type: String, default: undefined },
    modelValue: { type: String, default: '' },
  },
  emits: ['verify', 'degraded', 'error', 'update:modelValue'],
  setup(props, { emit, expose }) {
    const containerRef = ref(null);
    let instanceId = null;
    let activeCleanup = null;

    function detachListeners() {
      if (activeCleanup) {
        activeCleanup();
        activeCleanup = null;
      }
    }

    function mountWidget() {
      detachListeners();
      const el = containerRef.value;
      if (!el) return;

      let cancelled = false;

      const handleVerified = (event) => {
        const token = event && event.detail && typeof event.detail.token === 'string'
          ? event.detail.token
          : '';
        emit('update:modelValue', token);
        emit('verify', token);
      };

      const handleDegraded = (event) => {
        emit('degraded', event ? event.detail : null);
      };

      const handleError = (event) => {
        emit('update:modelValue', '');
        emit('error', event ? event.detail : { error: 'unknown_error' });
      };

      el.addEventListener('wordyeah:verified', handleVerified);
      el.addEventListener('wordyeah:degraded', handleDegraded);
      el.addEventListener('wordyeah:error', handleError);

      activeCleanup = () => {
        cancelled = true;
        el.removeEventListener('wordyeah:verified', handleVerified);
        el.removeEventListener('wordyeah:degraded', handleDegraded);
        el.removeEventListener('wordyeah:error', handleError);
        instanceId = null;
      };

      // Mark element before script injection so widget auto-init does not double-render.
      el._wy = 1;

      loadWordYeahScript(props.scriptUrl, props.fallbackScriptUrl, { nonce: props.nonce })
        .then(() => {
          if (cancelled) return;
          const api = typeof window !== 'undefined' ? window.wordyeahChallenge : null;
          if (api && typeof api.render === 'function') {
            el.innerHTML = '';
            instanceId = api.render(el, buildRenderOptions(props));
          }
        })
        .catch((err) => {
          if (cancelled) return;
          emit('update:modelValue', '');
          emit('error', {
            error: 'script_load_failed',
            message: err && err.message ? err.message : String(err),
          });
        });
    }

    function reset() {
      emit('update:modelValue', '');
      const el = containerRef.value;
      const api = typeof window !== 'undefined' ? window.wordyeahChallenge : null;
      if (!api) return;

      if (instanceId && typeof api.reset === 'function') {
        api.reset(instanceId);
        if ((props.mode === 'auto' || props.mode === 'invisible') && el && typeof api.render === 'function') {
          el.innerHTML = '';
          el._wy = 1;
          instanceId = api.render(el, buildRenderOptions(props));
        }
        return;
      }

      if (el && typeof api.render === 'function') {
        el.innerHTML = '';
        el._wy = 1;
        instanceId = api.render(el, buildRenderOptions(props));
      }
    }

    expose({ reset });

    onMounted(() => {
      mountWidget();
    });

    onBeforeUnmount(() => {
      detachListeners();
    });

    watch(
      () => [
        props.sitekey,
        props.endpoint,
        props.fallbackEndpoint,
        props.scriptUrl,
        props.fallbackScriptUrl,
        props.timeoutMs,
        props.mode,
        props.theme,
        props.whitelabel,
        props.failClosed,
        props.lang,
        props.inputName,
        props.brand,
        props.nonce,
        props.provider,
        props.degradeEndpoint,
      ],
      () => {
        if (containerRef.value) {
          mountWidget();
        }
      },
    );

    return () => {
      const attrs = {
        ref: containerRef,
        'data-wordyeah-challenge': '',
        'data-sitekey': props.sitekey,
        'data-endpoint': props.endpoint,
        'data-fallback-endpoint': props.fallbackEndpoint,
        'data-timeout-ms': String(props.timeoutMs),
        'data-mode': props.mode,
        'data-theme': props.theme,
        'data-whitelabel': props.whitelabel ? 'true' : 'false',
        'data-fail-closed': props.failClosed ? 'true' : 'false',
      };
      if (props.lang !== undefined) attrs['data-lang'] = props.lang;
      if (props.inputName !== undefined) attrs['data-input-name'] = props.inputName;
      if (props.brand !== undefined) attrs['data-brand'] = props.brand;
      if (props.nonce !== undefined) attrs['data-nonce'] = props.nonce;
      if (props.provider !== undefined) attrs['data-provider'] = props.provider;
      if (props.degradeEndpoint !== undefined) attrs['data-degrade-endpoint'] = props.degradeEndpoint;

      return h('div', attrs);
    };
  },
});

/**
 * Vue 3 composable for managing WordYeahCaptcha state and imperative resets.
 */
export function useWordYeahCaptcha(options = {}) {
  const token = ref('');
  const state = ref('idle');
  const degradedReason = ref(null);
  const error = ref(null);
  const widgetRef = ref(null);

  function onVerify(nextToken) {
    token.value = nextToken || '';
    state.value = 'verified';
    degradedReason.value = null;
    error.value = null;
    if (options && typeof options.onVerify === 'function') {
      options.onVerify(token.value);
    }
  }

  function onDegraded(detail) {
    state.value = 'degraded';
    degradedReason.value = detail && detail.reason ? String(detail.reason) : null;
    if (options && typeof options.onDegraded === 'function') {
      options.onDegraded(detail);
    }
  }

  function onError(err) {
    token.value = '';
    state.value = 'error';
    error.value = err;
    if (options && typeof options.onError === 'function') {
      options.onError(err);
    }
  }

  function reset() {
    token.value = '';
    state.value = 'idle';
    degradedReason.value = null;
    error.value = null;
    if (widgetRef.value && typeof widgetRef.value.reset === 'function') {
      widgetRef.value.reset();
    }
  }

  const bind = {
    ref: widgetRef,
    onVerify,
    onDegraded,
    onError,
  };

  return {
    token,
    state,
    degradedReason,
    error,
    reset,
    widgetRef,
    onVerify,
    onDegraded,
    onError,
    bind,
  };
}

export default WordYeahCaptcha;
