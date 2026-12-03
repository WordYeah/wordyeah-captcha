import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  WordYeahVerifier,
  checkHoneypotAndTiming,
  looksLikeWordYeahToken,
} from '../src/index.mjs';

const SECRET = 'wy_ts_secret_sensitive_777';

let server;
let baseUrl;

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
    });
    req.on('end', () => resolve(data));
  });
}

describe('WordYeahVerifier (TypeScript/ESM SDK)', () => {
  before(async () => {
    server = http.createServer(async (req, res) => {
      const body = await readBody(req);
      res.setHeader('Content-Type', 'application/json');

      if (req.url === '/v1/siteverify') {
        const params = new URLSearchParams(body);
        const token = params.get('response') || '';
        if (token === 'valid-token') {
          res.writeHead(200);
          res.end(JSON.stringify({
            success: true,
            challenge_ts: '2026-12-03T08:00:00Z',
            hostname: 'captcha.example.com',
            sitekey: params.get('sitekey') || 'sk_demo',
            score: 0.92,
            difficulty: 4,
            provider: 'altcha-sha256-v1',
            'error-codes': [],
          }));
          return;
        }
        if (token === 'reject-token') {
          res.writeHead(200);
          res.end(JSON.stringify({
            success: false,
            'error-codes': ['timeout-or-duplicate'],
            reason: `rejected for secret ${params.get('secret') || ''}`,
          }));
          return;
        }
        if (token === 'slow-token') {
          setTimeout(() => {
            res.writeHead(200);
            res.end(JSON.stringify({ success: true }));
          }, 300);
          return;
        }
        if (token === 'server-503') {
          res.writeHead(503);
          res.end(JSON.stringify({ error: 'unavailable' }));
          return;
        }
        res.writeHead(403);
        res.end(JSON.stringify({ success: false, 'error-codes': ['invalid-input-secret'] }));
        return;
      }

      if (req.url === '/v1/public/challenge/verify') {
        const data = JSON.parse(body || '{}');
        if (data.token === 'wy_json_ok') {
          res.writeHead(200);
          res.end(JSON.stringify({
            success: true,
            verified: true,
            challenge_ts: '2026-12-03T08:01:00Z',
            hostname: 'captcha.example.com',
            sitekey: 'sk_json',
            difficulty: 5,
            provider: 'cap-sha256-v1',
            'error-codes': [],
          }));
          return;
        }
        res.writeHead(200);
        res.end(JSON.stringify({ success: false, 'error-codes': ['invalid-solution'] }));
        return;
      }

      if (req.url === '/turnstile/siteverify') {
        const params = new URLSearchParams(body);
        const ok = params.get('response') === '0.ts-token';
        res.writeHead(200);
        res.end(JSON.stringify({
          success: ok,
          hostname: 'captcha.example.com',
          challenge_ts: '2026-12-03T08:02:00Z',
          'error-codes': ok ? [] : ['invalid-input-response'],
        }));
        return;
      }

      res.writeHead(404);
      res.end(JSON.stringify({ error: 'not-found' }));
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('verifies /v1/siteverify successfully and parses all metadata', async () => {
    const verifier = new WordYeahVerifier({ endpoint: baseUrl, secret: SECRET, sitekey: 'sk_demo' });
    const res = await verifier.verify('valid-token', '203.0.113.10');
    assert.equal(res.success, true);
    assert.equal(res.degraded, false);
    assert.deepEqual(res.errorCodes, []);
    assert.equal(res.challengeTs, '2026-12-03T08:00:00Z');
    assert.equal(res.hostname, 'captcha.example.com');
    assert.equal(res.sitekey, 'sk_demo');
    assert.equal(res.score, 0.92);
    assert.equal(res.difficulty, 4);
  });

  it('verifies /v1/public/challenge/verify JSON endpoint', async () => {
    const verifier = new WordYeahVerifier({
      endpoint: `${baseUrl}/v1/public/challenge/verify`,
      secret: SECRET,
      sitekey: 'sk_json',
    });
    const res = await verifier.verify('wy_json_ok', '203.0.113.11');
    assert.equal(res.success, true);
    assert.equal(res.difficulty, 5);
    assert.equal(res.provider, 'cap-sha256-v1');
  });

  it('never fails open on explicit rejection and redacts secret', async () => {
    const verifier = new WordYeahVerifier({ endpoint: baseUrl, secret: SECRET, failOpen: true });
    const res = await verifier.verify('reject-token');
    assert.equal(res.success, false);
    assert.equal(res.degraded, false);
    assert.deepEqual(res.errorCodes, ['timeout-or-duplicate']);
    assert.equal(JSON.stringify(res).includes(SECRET), false);
    assert.equal(JSON.stringify(verifier).includes(SECRET), false);

    const res403 = await verifier.verify('bad-secret');
    assert.equal(res403.success, false);
    assert.equal(res403.degraded, false);
  });

  it('handles HTTP 5xx and timeout according to failOpen vs failClosed', async () => {
    const closed = new WordYeahVerifier({ endpoint: baseUrl, secret: SECRET, timeoutMs: 80, failOpen: false });
    const open = new WordYeahVerifier({ endpoint: baseUrl, secret: SECRET, timeoutMs: 80, failOpen: true });

    const r503Closed = await closed.verify('server-503');
    assert.equal(r503Closed.success, false);
    assert.equal(r503Closed.degraded, false);
    assert.deepEqual(r503Closed.errorCodes, ['http-5xx']);

    const r503Open = await open.verify('server-503');
    assert.equal(r503Open.success, true);
    assert.equal(r503Open.degraded, true);
    assert.deepEqual(r503Open.errorCodes, ['http-5xx']);

    const rTimeoutClosed = await closed.verify('slow-token');
    assert.equal(rTimeoutClosed.success, false);
    assert.equal(rTimeoutClosed.degraded, false);
    assert.deepEqual(rTimeoutClosed.errorCodes, ['timeout']);

    const rTimeoutOpen = await open.verify('slow-token');
    assert.equal(rTimeoutOpen.success, true);
    assert.equal(rTimeoutOpen.degraded, true);
    assert.deepEqual(rTimeoutOpen.errorCodes, ['timeout']);
  });

  it('supports dual-mode verifyTurnstileOrWordYeah', async () => {
    const verifier = new WordYeahVerifier({
      endpoint: `${baseUrl}/v1/public/challenge/verify`,
      secret: SECRET,
    });
    const tsRes = await verifier.verifyTurnstileOrWordYeah('0.ts-token', '203.0.113.12', {
      endpoint: `${baseUrl}/turnstile/siteverify`,
      secret: 'ts_secret_123',
    });
    assert.equal(tsRes.success, true);
    assert.equal(tsRes.provider, 'turnstile');

    const wyRes = await verifier.verifyTurnstileOrWordYeah('wy_json_ok', '203.0.113.12', {
      endpoint: `${baseUrl}/turnstile/siteverify`,
      secret: 'ts_secret_123',
    });
    assert.equal(wyRes.success, true);
    assert.equal(wyRes.provider, 'cap-sha256-v1');
    assert.equal(looksLikeWordYeahToken(Buffer.from('{"signature":"abc"}').toString('base64')), true);
  });

  it('validates L1 honeypot and form timing helper', () => {
    assert.deepEqual(checkHoneypotAndTiming('', 1000, 800, 2000), { ok: true, reason: 'ok' });
    assert.deepEqual(checkHoneypotAndTiming('spam', 1000, 800, 2000), { ok: false, reason: 'honeypot-filled' });
    assert.deepEqual(checkHoneypotAndTiming('', 1500, 800, 2000), { ok: false, reason: 'submitted-too-fast' });
    assert.deepEqual(checkHoneypotAndTiming('', 2500, 800, 2000), { ok: false, reason: 'clock-skew' });
  });
});
