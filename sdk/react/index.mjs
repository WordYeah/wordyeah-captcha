import React, {
  forwardRef,
  useCallback,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from 'react';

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

export const WordYeahCaptcha = forwardRef(function WordYeahCaptcha(props, ref) {
  const {
    sitekey,
    endpoint = DEFAULT_ENDPOINT,
    fallbackEndpoint = DEFAULT_FALLBACK_ENDPOINT,
    scriptUrl = DEFAULT_SCRIPT_URL,
    fallbackScriptUrl = DEFAULT_FALLBACK_SCRIPT_URL,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    mode = 'checkbox',
    theme = 'auto',
    whitelabel = false,
    failClosed = false,
    lang,
    inputName,
    brand,
    nonce,
    provider,
    degradeEndpoint,
    className,
    style,
    id,
    onVerify,
    onDegraded,
    onError,
  } = props;

  const containerRef = useRef(null);
  const instanceIdRef = useRef(null);
  const callbacksRef = useRef({ onVerify, onDegraded, onError });
  callbacksRef.current = { onVerify, onDegraded, onError };

  const renderOptionsRef = useRef(null);
  renderOptionsRef.current = buildRenderOptions({
    sitekey,
    endpoint,
    fallbackEndpoint,
    timeoutMs,
    mode,
    theme,
    whitelabel,
    failClosed,
    lang,
    inputName,
    brand,
    nonce,
    provider,
    degradeEndpoint,
  });

  const reset = useCallback(() => {
    const el = containerRef.current;
    const api = typeof window !== 'undefined' ? window.wordyeahChallenge : null;
    if (!api) return;

    if (instanceIdRef.current && typeof api.reset === 'function') {
      api.reset(instanceIdRef.current);
      if ((mode === 'auto' || mode === 'invisible') && el && typeof api.render === 'function') {
        el.innerHTML = '';
        el._wy = 1;
        instanceIdRef.current = api.render(el, renderOptionsRef.current);
      }
      return;
    }

    if (el && typeof api.render === 'function') {
      el.innerHTML = '';
      el._wy = 1;
      instanceIdRef.current = api.render(el, renderOptionsRef.current);
    }
  }, [mode]);

  useImperativeHandle(ref, () => ({ reset }), [reset]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return undefined;

    let cancelled = false;

    const handleVerified = (event) => {
      const token = event && event.detail && typeof event.detail.token === 'string'
        ? event.detail.token
        : '';
      if (callbacksRef.current.onVerify) {
        callbacksRef.current.onVerify(token);
      }
    };

    const handleDegraded = (event) => {
      if (callbacksRef.current.onDegraded) {
        callbacksRef.current.onDegraded(event ? event.detail : null);
      }
    };

    const handleError = (event) => {
      if (callbacksRef.current.onError) {
        callbacksRef.current.onError(event ? event.detail : { error: 'unknown_error' });
      }
    };

    el.addEventListener('wordyeah:verified', handleVerified);
    el.addEventListener('wordyeah:degraded', handleDegraded);
    el.addEventListener('wordyeah:error', handleError);

    // Mark element before script injection so widget auto-init does not double-render.
    el._wy = 1;

    loadWordYeahScript(scriptUrl, fallbackScriptUrl, { nonce })
      .then(() => {
        if (cancelled) return;
        const api = typeof window !== 'undefined' ? window.wordyeahChallenge : null;
        if (api && typeof api.render === 'function') {
          el.innerHTML = '';
          instanceIdRef.current = api.render(el, renderOptionsRef.current);
        }
      })
      .catch((err) => {
        if (cancelled) return;
        if (callbacksRef.current.onError) {
          callbacksRef.current.onError({
            error: 'script_load_failed',
            message: err && err.message ? err.message : String(err),
          });
        }
      });

    return () => {
      cancelled = true;
      el.removeEventListener('wordyeah:verified', handleVerified);
      el.removeEventListener('wordyeah:degraded', handleDegraded);
      el.removeEventListener('wordyeah:error', handleError);
      instanceIdRef.current = null;
    };
  }, [
    sitekey,
    endpoint,
    fallbackEndpoint,
    scriptUrl,
    fallbackScriptUrl,
    timeoutMs,
    mode,
    theme,
    whitelabel,
    failClosed,
    lang,
    inputName,
    brand,
    nonce,
    provider,
    degradeEndpoint,
  ]);

  const divProps = {
    ref: containerRef,
    id,
    className,
    style,
    'data-wordyeah-challenge': '',
    'data-sitekey': sitekey,
    'data-endpoint': endpoint,
    'data-fallback-endpoint': fallbackEndpoint,
    'data-timeout-ms': String(timeoutMs),
    'data-mode': mode,
    'data-theme': theme,
    'data-whitelabel': whitelabel ? 'true' : 'false',
    'data-fail-closed': failClosed ? 'true' : 'false',
  };

  if (lang !== undefined) divProps['data-lang'] = lang;
  if (inputName !== undefined) divProps['data-input-name'] = inputName;
  if (brand !== undefined) divProps['data-brand'] = brand;
  if (nonce !== undefined) divProps['data-nonce'] = nonce;
  if (provider !== undefined) divProps['data-provider'] = provider;
  if (degradeEndpoint !== undefined) divProps['data-degrade-endpoint'] = degradeEndpoint;

  return React.createElement('div', divProps);
});

/**
 * Convenience React hook for managing WordYeahCaptcha state and imperative resets.
 */
export function useWordYeahCaptcha(options = {}) {
  const widgetRef = useRef(null);
  const optionsRef = useRef(options);
  optionsRef.current = options;

  const [token, setToken] = useState('');
  const [state, setState] = useState('idle');
  const [degradedReason, setDegradedReason] = useState(null);
  const [error, setError] = useState(null);

  const onVerify = useCallback((nextToken) => {
    setToken(nextToken || '');
    setState('verified');
    setDegradedReason(null);
    setError(null);
    if (optionsRef.current && typeof optionsRef.current.onVerify === 'function') {
      optionsRef.current.onVerify(nextToken);
    }
  }, []);

  const onDegraded = useCallback((detail) => {
    setState('degraded');
    setDegradedReason(detail && detail.reason ? String(detail.reason) : null);
    if (optionsRef.current && typeof optionsRef.current.onDegraded === 'function') {
      optionsRef.current.onDegraded(detail);
    }
  }, []);

  const onError = useCallback((err) => {
    setToken('');
    setState('error');
    setError(err);
    if (optionsRef.current && typeof optionsRef.current.onError === 'function') {
      optionsRef.current.onError(err);
    }
  }, []);

  const reset = useCallback(() => {
    setToken('');
    setState('idle');
    setDegradedReason(null);
    setError(null);
    if (widgetRef.current && typeof widgetRef.current.reset === 'function') {
      widgetRef.current.reset();
    }
  }, []);

  const bind = useMemo(
    () => ({
      ref: widgetRef,
      onVerify,
      onDegraded,
      onError,
    }),
    [onVerify, onDegraded, onError],
  );

  return {
    ref: widgetRef,
    token,
    state,
    degradedReason,
    error,
    reset,
    onVerify,
    onDegraded,
    onError,
    bind,
  };
}

export default WordYeahCaptcha;
