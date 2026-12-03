#!/usr/bin/env node
/**
 * Zero-dependency local demo server for WordYeah Captcha.
 *
 * Modes:
 *   1. Proxy mode (default): proxies /_challenge/* to a running wordyeah-captcha
 *      server (default http://127.0.0.1:18765) and performs server-side /v1/siteverify
 *      at /api/demo-verify so the secret key never touches browser JavaScript.
 *   2. Offline mock mode (--mock): runs an in-process ALTCHA HMAC-SHA256 issuer,
 *      real SHA-256 PoW verifier with one-time replay protection, and HTTP 202
 *      degrade handler so you can preview the entire flow without the Go binary.
 *
 * Usage:
 *   node demo/server.mjs --mock
 *   node demo/server.mjs --upstream http://127.0.0.1:18765 --sitekey demo-sitekey --secret demo-secret
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const INDEX_PATH = path.join(__dirname, "index.html");

function parseArgs(argv) {
  const opts = {
    port: 18780,
    host: "127.0.0.1",
    upstream: "http://127.0.0.1:18765",
    sitekey: "demo-sitekey",
    secret: "demo-secret",
    mock: false,
    maxnumber: 50000
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--mock") opts.mock = true;
    else if (a === "--port" && argv[i + 1]) opts.port = Number(argv[++i]);
    else if (a === "--host" && argv[i + 1]) opts.host = argv[++i];
    else if (a === "--upstream" && argv[i + 1]) opts.upstream = argv[++i].replace(/\/+$/, "");
    else if (a === "--sitekey" && argv[i + 1]) opts.sitekey = argv[++i];
    else if (a === "--secret" && argv[i + 1]) opts.secret = argv[++i];
    else if (a === "--maxnumber" && argv[i + 1]) opts.maxnumber = Number(argv[++i]);
  }
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
const mockHmacKey = crypto.randomBytes(32);
const consumedSignatures = new Map();

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function hmacHex(input) {
  return crypto.createHmac("sha256", mockHmacKey).update(input).digest("hex");
}

function cleanupConsumed() {
  const now = Date.now();
  for (const [k, exp] of consumedSignatures.entries()) {
    if (exp <= now) consumedSignatures.delete(k);
  }
}

function readJsonBody(req, limitBytes = 32768) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        reject(new Error("body_too_large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("invalid_json"));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(body);
}

function mockIssue(sitekey) {
  const expiresAt = Math.floor(Date.now() / 1000) + 120;
  const saltHex = crypto.randomBytes(12).toString("hex");
  const salt = `${saltHex}?expires=${expiresAt}&sitekey=${encodeURIComponent(sitekey)}`;
  const secretNumber = crypto.randomInt(0, opts.maxnumber + 1);
  const challenge = sha256Hex(salt + String(secretNumber));
  const signature = hmacHex(challenge);
  return {
    challenge_id: `mock-${crypto.randomBytes(8).toString("hex")}`,
    provider: "altcha-sha256-v1",
    escalation_tier: 0,
    expires_at: expiresAt,
    challenge: {
      algorithm: "SHA-256",
      challenge,
      maxnumber: opts.maxnumber,
      salt,
      signature
    },
    degrade_policy: {
      status: "pending_moderation",
      preserve_content: true
    }
  };
}

function mockVerify(token) {
  cleanupConsumed();
  const base = {
    success: false,
    ok: false,
    verified: false,
    reason: "invalid_token",
    challenge_ts: new Date().toISOString(),
    hostname: "localhost",
    provider: "altcha-sha256-v1",
    "error-codes": ["invalid-input-response"]
  };

  if (!token || typeof token !== "string") return base;

  let decoded;
  try {
    const raw = token.trim().startsWith("{") ? token : Buffer.from(token, "base64").toString("utf8");
    decoded = JSON.parse(raw);
  } catch {
    return base;
  }

  const { algorithm, challenge, number, salt, signature } = decoded || {};
  if (algorithm !== "SHA-256" || !challenge || typeof number !== "number" || !salt || !signature) {
    return base;
  }

  const expectedSig = hmacHex(String(challenge));
  const sigBuf = Buffer.from(String(signature), "utf8");
  const expBuf = Buffer.from(expectedSig, "utf8");
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return { ...base, reason: "invalid_signature", "error-codes": ["invalid-input-response"] };
  }

  const params = new URLSearchParams(String(salt).split("?")[1] || "");
  const expSec = Number(params.get("expires") || 0);
  if (!expSec || expSec < Math.floor(Date.now() / 1000)) {
    return { ...base, reason: "expired", "error-codes": ["timeout-or-duplicate"] };
  }

  if (consumedSignatures.has(signature)) {
    return { ...base, reason: "replayed", "error-codes": ["timeout-or-duplicate"] };
  }

  const computed = sha256Hex(String(salt) + String(number));
  if (computed !== String(challenge).toLowerCase()) {
    return { ...base, reason: "invalid_solution", "error-codes": ["invalid-input-response"] };
  }

  consumedSignatures.set(signature, expSec * 1000 + 60000);
  return {
    success: true,
    ok: true,
    verified: true,
    reason: "verified",
    challenge_ts: new Date().toISOString(),
    hostname: "localhost",
    provider: "altcha-sha256-v1",
    "error-codes": []
  };
}

async function proxyJson(targetUrl, bodyObj, req) {
  const upstreamRes = await fetch(targetUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Origin": req.headers.origin || `http://${opts.host}:${opts.port}`,
      "X-Forwarded-For": req.socket.remoteAddress || "127.0.0.1"
    },
    body: JSON.stringify(bodyObj)
  });
  const text = await upstreamRes.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: upstreamRes.status, json };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${opts.host}:${opts.port}`);

  if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
    const html = fs.readFileSync(INDEX_PATH, "utf8");
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(html);
    return;
  }

  if (req.method === "GET" && url.pathname === "/favicon.ico") {
    res.writeHead(204);
    res.end();
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/demo-info") {
    sendJson(res, 200, {
      mode: opts.mock ? "mock" : "proxy",
      upstream: opts.mock ? null : opts.upstream,
      sitekey: opts.sitekey
    });
    return;
  }

  if (req.method === "GET" && url.pathname === "/_challenge/widget.js") {
    if (opts.mock) {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end("/* WordYeah Captcha mock widget placeholder for offline demo */\n");
      return;
    }
    try {
      const upstreamRes = await fetch(`${opts.upstream}/v1/public/widget.js`);
      const script = await upstreamRes.text();
      res.writeHead(upstreamRes.status, {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "public, max-age=3600"
      });
      res.end(script);
    } catch (err) {
      sendJson(res, 502, { error: "upstream_unreachable", detail: String(err.message || err) });
    }
    return;
  }

  if (req.method === "POST" && url.pathname === "/_challenge/issue") {
    try {
      const body = await readJsonBody(req);
      const sitekey = body.sitekey || opts.sitekey;
      if (opts.mock) {
        sendJson(res, 200, mockIssue(sitekey));
        return;
      }
      const { status, json } = await proxyJson(`${opts.upstream}/v1/public/challenge/issue`, { sitekey }, req);
      sendJson(res, status, json);
    } catch (err) {
      sendJson(res, 400, { error: String(err.message || err) });
    }
    return;
  }

  if (req.method === "POST" && url.pathname === "/_challenge/degrade") {
    try {
      const body = await readJsonBody(req);
      const sitekey = body.sitekey || opts.sitekey;
      if (opts.mock) {
        sendJson(res, 202, {
          status: "pending_moderation",
          preserve_content: true,
          reason: body.reason || "client_timeout"
        });
        return;
      }
      const { status, json } = await proxyJson(`${opts.upstream}/v1/public/challenge/degrade`, { sitekey, reason: body.reason || "client_timeout" }, req);
      sendJson(res, status, json);
    } catch (err) {
      sendJson(res, 400, { error: String(err.message || err) });
    }
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/demo-verify") {
    try {
      const body = await readJsonBody(req);
      const token = body.token || body.response;
      if (opts.mock) {
        sendJson(res, 200, mockVerify(token));
        return;
      }
      const { status, json } = await proxyJson(`${opts.upstream}/v1/siteverify`, {
        secret: opts.secret,
        sitekey: body.sitekey || opts.sitekey,
        response: token,
        remoteip: req.socket.remoteAddress || "127.0.0.1"
      }, req);
      sendJson(res, status, json);
    } catch (err) {
      sendJson(res, 400, { error: String(err.message || err) });
    }
    return;
  }

  sendJson(res, 404, { error: "not_found" });
});

server.listen(opts.port, opts.host, () => {
  const modeLabel = opts.mock ? "OFFLINE MOCK" : `PROXY -> ${opts.upstream}`;
  console.log(`WordYeah Captcha demo listening at http://${opts.host}:${opts.port} (${modeLabel})`);
});
