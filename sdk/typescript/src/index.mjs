export const DEFAULT_TURNSTILE_ENDPOINT = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

function inferMode(endpoint) {
  return endpoint.includes('/v1/public/challenge/verify') ? 'challenge' : 'siteverify';
}

function resolveUrl(endpoint, mode) {
  const clean = endpoint.replace(/\/+$/, '');
  if (clean.endsWith('/siteverify') || clean.includes('/v1/public/challenge/verify')) {
    return clean;
  }
  return mode === 'challenge'
    ? `${clean}/v1/public/challenge/verify`
    : `${clean}/v1/siteverify`;
}

function redact(text, secret) {
  if (typeof text !== 'string' || !secret) {
    return text;
  }
  return text.split(secret).join('[REDACTED]');
}

export function looksLikeWordYeahToken(token) {
  const trimmed = typeof token === 'string' ? token.trim() : '';
  if (!trimmed) {
    return false;
  }
  if (trimmed.startsWith('wy_')) {
    return true;
  }
  const tryParse = (raw) => {
    try {
      const parsed = JSON.parse(raw);
      return Boolean(parsed && typeof parsed === 'object' && ('signature' in parsed || 'challenge' in parsed || 'algorithm' in parsed));
    } catch {
      return false;
    }
  };
  if (trimmed.startsWith('{')) {
    return tryParse(trimmed);
  }
  try {
    const decoded = Buffer.from(trimmed.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    if (decoded.startsWith('{')) {
      return tryParse(decoded);
    }
  } catch {
    return false;
  }
  return false;
}

export function checkHoneypotAndTiming(
  honeypotValue,
  renderedAtUnixMs,
  minElapsedMs = 800,
  nowUnixMs = Date.now(),
) {
  if (typeof honeypotValue === 'string' && honeypotValue.trim() !== '') {
    return { ok: false, reason: 'honeypot-filled' };
  }
  if (typeof renderedAtUnixMs !== 'number' || !Number.isFinite(renderedAtUnixMs) || renderedAtUnixMs <= 0) {
    return { ok: false, reason: 'invalid-timestamp' };
  }
  const elapsed = nowUnixMs - renderedAtUnixMs;
  if (elapsed < 0) {
    return { ok: false, reason: 'clock-skew' };
  }
  if (elapsed < minElapsedMs) {
    return { ok: false, reason: 'submitted-too-fast' };
  }
  return { ok: true, reason: 'ok' };
}

function makeResult(fields) {
  return {
    success: Boolean(fields.success),
    degraded: Boolean(fields.degraded),
    errorCodes: Array.isArray(fields.errorCodes) ? [...fields.errorCodes] : [],
    challengeTs: fields.challengeTs ?? null,
    hostname: fields.hostname ?? null,
    sitekey: fields.sitekey ?? null,
    score: typeof fields.score === 'number' ? fields.score : null,
    difficulty: typeof fields.difficulty === 'number' ? fields.difficulty : null,
    provider: fields.provider ?? null,
    reason: fields.reason ?? null,
  };
}

export class WordYeahVerifier {
  #secret;

  constructor(options) {
    if (!options || typeof options.endpoint !== 'string' || !options.endpoint.trim()) {
      throw new Error('endpoint is required');
    }
    this.endpoint = options.endpoint.trim().replace(/\/+$/, '');
    this.#secret = typeof options.secret === 'string' ? options.secret.trim() : '';
    this.sitekey = typeof options.sitekey === 'string' && options.sitekey.trim() ? options.sitekey.trim() : null;
    this.timeoutMs = typeof options.timeoutMs === 'number' && options.timeoutMs > 0 ? options.timeoutMs : 5000;
    this.failOpen = Boolean(options.failOpen);
    this.mode = options.mode === 'challenge' || options.mode === 'siteverify'
      ? options.mode
      : inferMode(this.endpoint);
    this.fetchImpl = typeof options.fetch === 'function' ? options.fetch : globalThis.fetch;
  }

  toJSON() {
    return {
      endpoint: this.endpoint,
      sitekey: this.sitekey,
      timeoutMs: this.timeoutMs,
      failOpen: this.failOpen,
      mode: this.mode,
    };
  }

  async verify(token, remoteIp = null, overrides = {}) {
    const trimmedToken = typeof token === 'string' ? token.trim() : '';
    const sitekey = overrides.sitekey !== undefined ? (overrides.sitekey || null) : this.sitekey;
    if (!trimmedToken) {
      return makeResult({
        success: false,
        degraded: false,
        errorCodes: ['missing-input-response'],
        sitekey,
        reason: 'missing-token',
      });
    }
    if (!this.#secret) {
      return makeResult({
        success: false,
        degraded: false,
        errorCodes: ['missing-input-secret'],
        sitekey,
        reason: 'missing-secret',
      });
    }

    const failOpen = overrides.failOpen !== undefined ? Boolean(overrides.failOpen) : this.failOpen;
    const timeoutMs = typeof overrides.timeoutMs === 'number' && overrides.timeoutMs > 0
      ? overrides.timeoutMs
      : this.timeoutMs;
    const mode = overrides.mode === 'challenge' || overrides.mode === 'siteverify'
      ? overrides.mode
      : this.mode;
    const url = resolveUrl(this.endpoint, mode);

    let body;
    let contentType;
    if (mode === 'challenge') {
      const payload = {
        secret: this.#secret,
        token: trimmedToken,
        response: trimmedToken,
      };
      if (sitekey) payload.sitekey = sitekey;
      if (typeof remoteIp === 'string' && remoteIp.trim()) payload.remoteip = remoteIp.trim();
      body = JSON.stringify(payload);
      contentType = 'application/json';
    } else {
      const params = new URLSearchParams();
      params.set('secret', this.#secret);
      params.set('response', trimmedToken);
      if (sitekey) params.set('sitekey', sitekey);
      if (typeof remoteIp === 'string' && remoteIp.trim()) params.set('remoteip', remoteIp.trim());
      body = params.toString();
      contentType = 'application/x-www-form-urlencoded';
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response;
    try {
      response = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': contentType,
          Accept: 'application/json',
        },
        body,
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      const isTimeout = Boolean(err && (err.name === 'AbortError' || err.name === 'TimeoutError'));
      return this.#transientFailure(failOpen, isTimeout ? 'timeout' : 'network-error', sitekey);
    }
    clearTimeout(timer);

    if (response.status >= 500 || response.status === 0) {
      return this.#transientFailure(failOpen, 'http-5xx', sitekey);
    }

    let decoded;
    try {
      decoded = await response.json();
    } catch {
      if (response.status >= 400 && response.status < 500) {
        return makeResult({
          success: false,
          degraded: false,
          errorCodes: [`http-${response.status}`],
          sitekey,
          reason: 'http-4xx',
        });
      }
      return this.#transientFailure(failOpen, 'invalid-response', sitekey);
    }

    if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) {
      return this.#transientFailure(failOpen, 'invalid-response', sitekey);
    }

    let success = false;
    if ('success' in decoded) {
      success = Boolean(decoded.success);
    } else if ('verified' in decoded) {
      success = Boolean(decoded.verified);
    } else if ('ok' in decoded) {
      success = Boolean(decoded.ok);
    }
    if (response.status >= 400) {
      success = false;
    }

    const rawErrors = Array.isArray(decoded['error-codes'])
      ? decoded['error-codes']
      : Array.isArray(decoded.error_codes)
        ? decoded.error_codes
        : Array.isArray(decoded.errorCodes)
          ? decoded.errorCodes
          : [];

    const errorCodes = rawErrors
      .filter((item) => typeof item === 'string' && item.length > 0)
      .map((item) => redact(item, this.#secret));

    if (!success && errorCodes.length === 0) {
      errorCodes.push(response.status >= 400 ? `http-${response.status}` : 'verification-failed');
    }

    return makeResult({
      success,
      degraded: Boolean(decoded.degraded),
      errorCodes,
      challengeTs: typeof decoded.challenge_ts === 'string'
        ? decoded.challenge_ts
        : (typeof decoded.challengeTs === 'string' ? decoded.challengeTs : null),
      hostname: typeof decoded.hostname === 'string' ? decoded.hostname : null,
      sitekey: typeof decoded.sitekey === 'string' ? decoded.sitekey : sitekey,
      score: typeof decoded.score === 'number' ? decoded.score : null,
      difficulty: typeof decoded.difficulty === 'number' ? decoded.difficulty : null,
      provider: typeof decoded.provider === 'string' ? decoded.provider : null,
      reason: typeof decoded.reason === 'string' ? redact(decoded.reason, this.#secret) : null,
    });
  }

  async verifyTurnstileOrWordYeah(token, remoteIp = null, turnstileConfig = {}) {
    const trimmed = typeof token === 'string' ? token.trim() : '';
    if (!trimmed) {
      return makeResult({
        success: false,
        degraded: false,
        errorCodes: ['missing-input-response'],
        sitekey: this.sitekey,
        reason: 'missing-token',
      });
    }

    const providerHint = turnstileConfig.provider || 'auto';
    const tsSecret = typeof turnstileConfig.secret === 'string' ? turnstileConfig.secret.trim() : '';
    const useTurnstile = providerHint === 'turnstile'
      || (providerHint === 'auto' && tsSecret.length > 0 && !looksLikeWordYeahToken(trimmed));

    if (useTurnstile) {
      const tsVerifier = new WordYeahVerifier({
        endpoint: turnstileConfig.endpoint || DEFAULT_TURNSTILE_ENDPOINT,
        secret: tsSecret,
        timeoutMs: turnstileConfig.timeoutMs ?? this.timeoutMs,
        failOpen: turnstileConfig.failOpen ?? this.failOpen,
        mode: 'siteverify',
        fetch: turnstileConfig.fetch ?? this.fetchImpl,
      });
      const res = await tsVerifier.verify(trimmed, remoteIp);
      return res.provider ? res : { ...res, provider: 'turnstile' };
    }

    return this.verify(trimmed, remoteIp);
  }

  #transientFailure(failOpen, code, sitekey) {
    if (failOpen) {
      return makeResult({
        success: true,
        degraded: true,
        errorCodes: [code],
        sitekey,
        reason: 'degraded-fail-open',
      });
    }
    return makeResult({
      success: false,
      degraded: false,
      errorCodes: [code],
      sitekey,
      reason: 'failed-closed',
    });
  }
}

export function createVerifier(options) {
  return new WordYeahVerifier(options);
}
