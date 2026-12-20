#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const widgetPath = path.resolve(__dirname, "wordyeah-challenge.js");
const minPath = path.resolve(__dirname, "wordyeah-challenge.min.js");

const MAX_MIN_RAW_BYTES = 13800; // <= 13,800 B hard gate
const MAX_MIN_GZIP_BYTES = 5800; // <= 5,800 B hard gate
const MAX_SRC_RAW_BYTES = 20992; // readable source gate
const MAX_SRC_GZIP_BYTES = 6656; // 6.5 KB readable source

function checkFileGates(filePath, label, isMin) {
  execFileSync(process.execPath, ["--check", filePath], { stdio: "pipe" });
  const buf = fs.readFileSync(filePath);
  const src = buf.toString("utf8");
  const rawBytes = buf.length;
  const gzipBytes = zlib.gzipSync(buf, { level: 9 }).length;
  const rawLimit = isMin ? MAX_MIN_RAW_BYTES : MAX_SRC_RAW_BYTES;
  const gzipLimit = isMin ? MAX_MIN_GZIP_BYTES : MAX_SRC_GZIP_BYTES;

  console.log(`[gate] ${label}: raw=${rawBytes} B (limit ${rawLimit} B), gzip=${gzipBytes} B (limit ${gzipLimit} B)`);
  assert.ok(rawBytes <= rawLimit, `${label} raw size ${rawBytes} exceeds ${rawLimit}`);
  assert.ok(gzipBytes <= gzipLimit, `${label} gzip size ${gzipBytes} exceeds ${gzipLimit}`);

  // Zero unexpected external URLs (only the two official failover origins allowed), zero WASM, zero cookie, zero external fonts
  assert.ok(!src.includes("http://"), `${label} must not contain http://`);
  const strippedOfficial = src
    .replaceAll("https://captcha.wenpai.net/", "")
    .replaceAll("https://captcha.wuyan.org/", "");
  assert.ok(!strippedOfficial.includes("https://"), `${label} must not contain unexpected https:// URLs`);
  assert.ok(!src.includes("WebAssembly"), `${label} must not reference WebAssembly`);
  assert.ok(!src.includes("document.cookie"), `${label} must not touch document.cookie`);
  assert.ok(src.includes("font-family:inherit"), `${label} must use font-family:inherit`);

  // Zero-fingerprint & zero-persistent-storage hard bans
  for (const forbidden of [
    "getContext",
    "toDataURL",
    "getImageData",
    "WEBGL_debug_renderer_info",
    "WebGLRenderingContext",
    "AudioContext",
    "OfflineAudioContext",
    "document.fonts",
    "FontFace",
    "screen.width",
    "screen.height",
    "colorDepth",
    "availWidth",
    "devicePixelRatio",
    "navigator.plugins",
    "navigator.mimeTypes",
    "userAgentData",
    "getBattery",
    "localStorage",
    "sessionStorage",
    "indexedDB"
  ]) {
    assert.ok(!src.includes(forbidden), `${label} must not contain fingerprinting/storage API: ${forbidden}`);
  }

  // Required capabilities, micro-signal markers, and WCAG 2.2 AA accessibility markers
  for (const token of [
    "Blob",
    "Worker",
    "nonce",
    "AbortController",
    "isSecureContext",
    "attachShadow",
    "signals",
    "dwell_ms",
    "interacted",
    "webdriver",
    "visibilityState",
    "isTrusted",
    "pointerdown",
    "focusin",
    "passive",
    'role="checkbox"',
    "aria-checked",
    "aria-describedby",
    'tabindex="0"',
    'role="status"',
    'aria-live="polite"',
    "aria-busy",
    "focus-visible",
    "--wy-accent",
    "--wy-radius",
    "--wy-bg",
    "--wy-border",
    "--wy-fg",
    "font-weight:400",
    "prefers-reduced-motion:reduce",
    "prefers-color-scheme:dark",
    "forced-colors:active",
    "Canvas",
    "CanvasText",
    "Highlight",
    "ButtonText",
    "无言核验",
    "WordYeah",
    "data-wy-mode",
    "data-wy-whitelabel",
    "data-wy-brand",
    "data-wy-state"
  ]) {
    assert.ok(src.includes(token), `${label} missing required token: ${token}`);
  }
  assert.ok(!src.includes("无言验证"), `${label} must upgrade default brand to 无言核验`);
  return { src, rawBytes, gzipBytes };
}

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

function createMockDom({ lang = "zh-CN", workerBehavior = "throw_csp", isSecureContext = true, hasCrypto = true, hardwareConcurrency = 4, enableShadowDom = false, webdriver = false, visibilityState = "visible" } = {}) {
  const headChildren = [];
  const stylesById = new Map();
  const docListeners = new Map();
  const recordedPassiveOpts = [];

  function makeEl(tag, attrs = {}) {
    const el = {
      tagName: tag.toUpperCase(),
      attrs: { ...attrs },
      style: { cssText: "" },
      children: [],
      listeners: new Map(),
      textContent: "",
      value: "",
      name: "",
      disabled: false,
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === "id") stylesById.set(String(v), this);
      },
      getAttribute(k) {
        return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
      },
      hasAttribute(k) {
        return Object.prototype.hasOwnProperty.call(this.attrs, k);
      },
      addEventListener(type, fn, opts) {
        if (!this.listeners.has(type)) this.listeners.set(type, []);
        this.listeners.get(type).push(fn);
        if (opts && typeof opts === "object") recordedPassiveOpts.push({ type, passive: opts.passive });
      },
      dispatchEvent(ev) {
        for (const fn of this.listeners.get(ev.type) || []) fn(ev);
        return true;
      },
      get firstChild() {
        return this.children[0] || null;
      },
      appendChild(child) {
        this.children.push(child);
        return child;
      },
      get lastChild() {
        return this.children[this.children.length - 1] || null;
      }
    };
    if (enableShadowDom) {
      el.shadowRoot = null;
      el.attachShadow = function (init) {
        const sr = makeEl("#shadow-root");
        sr.mode = init && init.mode;
        el.shadowRoot = sr;
        return sr;
      };
    }

    let inner = "";
    Object.defineProperty(el, "innerHTML", {
      get: () => inner,
      set: (html) => {
        inner = html;
        if (!html) {
          el.children = [];
          return;
        }
        const div = makeEl("div");
        const tMatch = html.match(/t="([^"]+)"/);
        const mMatch = html.match(/m="([^"]+)"/);
        if (tMatch) div.setAttribute("t", tMatch[1]);
        if (mMatch) div.setAttribute("m", mMatch[1]);
        div.setAttribute("s", "idle");

        const btnAttrs = { type: "button", "aria-busy": "false" };
        if (html.includes('tabindex="0"')) btnAttrs.tabindex = "0";
        if (html.includes('role="checkbox"')) btnAttrs.role = "checkbox";
        if (html.includes('aria-checked="false"')) btnAttrs["aria-checked"] = "false";
        const descMatch = html.match(/aria-describedby="([^"]+)"/);
        if (descMatch) btnAttrs["aria-describedby"] = descMatch[1];
        const btn = makeEl("button", btnAttrs);
        const icon = makeEl("span", { class: "wyi", "aria-hidden": "true" });
        const statusAttrs = { class: "wy-challenge-status", role: "status", "aria-live": "polite" };
        const statusIdMatch = html.match(/<span[^>]*id="([^"]+)"[^>]*role="status"/);
        if (statusIdMatch) statusAttrs.id = statusIdMatch[1];
        const status = makeEl("span", statusAttrs);
        btn.children = [icon, status];

        const badge = makeEl("span", { class: "wyb" });
        const dot = makeEl("span", { class: "wyd", "aria-hidden": "true" });
        const brandText = makeEl("span");
        badge.children = [dot, brandText];

        div.children = html.includes('type="hidden"')
          ? [btn, badge, makeEl("input", { type: "hidden" })]
          : [btn, badge];
        el.children = [div];
      }
    });
    return el;
  }

  const document = {
    readyState: "complete",
    visibilityState,
    documentElement: { lang },
    head: {
      appendChild(node) {
        headChildren.push(node);
        if (node.id) stylesById.set(node.id, node);
      }
    },
    createElement(tag) {
      const node = makeEl(tag);
      Object.defineProperty(node, "id", {
        get: () => node.attrs.id || "",
        set: (v) => node.setAttribute("id", v)
      });
      return node;
    },
    getElementById(id) {
      return stylesById.get(id) || null;
    },
    querySelectorAll() {
      return [];
    },
    addEventListener(type, fn, opts) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
      if (opts && typeof opts === "object") recordedPassiveOpts.push({ type, passive: opts.passive });
    },
    dispatchEvent(ev) {
      for (const fn of docListeners.get(ev.type) || []) fn(ev);
      return true;
    }
  };

  class MockCustomEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.detail = init.detail;
      this.bubbles = !!init.bubbles;
    }
  }

  let workerCreated = 0;
  let workerTerminated = 0;
  let workerRevoked = 0;
  let workerErrorPrevented = 0;
  const blobRegistry = new Map();
  let blobSeq = 0;

  class MockWorker {
    constructor(blobUrl) {
      workerCreated++;
      this._blobUrl = blobUrl;
      if (workerBehavior === "throw_csp") {
        throw new Error("Refused to create a worker from 'blob:...' because it violates CSP");
      }
    }
    postMessage(data) {
      if (workerBehavior === "silent_hang") {
        // Mimics Safari/WebKit or sandboxed iframe CSP silently blocking blob: Worker
        return;
      }
      if (workerBehavior === "error_event" && this.onerror) {
        setTimeout(() => this.onerror({
          message: "worker failed",
          preventDefault: () => { workerErrorPrevented++; }
        }), 0);
        return;
      }
      if (workerBehavior === "execute") {
        if (!this._workerCtx) {
          const blob = blobRegistry.get(this._blobUrl);
          const code = blob ? blob.parts.join("") : "";
          this._workerCtx = {
            isSecureContext,
            crypto: hasCrypto ? globalThis.crypto : undefined,
            TextEncoder,
            Uint8Array,
            Promise,
            Date,
            JSON,
            btoa: (s) => Buffer.from(s, "utf8").toString("base64"),
            postMessage: (msg) => {
              if (this.onmessage) this.onmessage({ data: msg });
            }
          };
          vm.runInNewContext(code, this._workerCtx);
        }
        const ctx = this._workerCtx;
        Promise.resolve().then(() => ctx.onmessage({ data }));
      }
    }
    terminate() {
      workerTerminated++;
    }
  }

  const sandbox = {
    console,
    setTimeout,
    clearTimeout,
    AbortController: globalThis.AbortController,
    TextEncoder,
    Uint8Array,
    Promise,
    Date,
    JSON,
    isSecureContext,
    btoa: (s) => Buffer.from(s, "utf8").toString("base64"),
    atob: (s) => Buffer.from(s, "base64").toString("utf8"),
    crypto: hasCrypto ? globalThis.crypto : undefined,
    navigator: { language: lang, hardwareConcurrency, webdriver },
    CustomEvent: MockCustomEvent,
    Blob: class MockBlob {
      constructor(parts, opts) {
        this.parts = parts;
        this.opts = opts;
      }
    },
    URL: {
      createObjectURL: (blob) => {
        const u = `blob:mock-worker-${++blobSeq}`;
        blobRegistry.set(u, blob);
        return u;
      },
      revokeObjectURL: (u) => {
        workerRevoked++;
        blobRegistry.delete(u);
      }
    },
    Worker: MockWorker,
    document,
    fetch: async () => ({ ok: true, status: 200, json: async () => ({}) })
  };
  sandbox.window = sandbox;

  return {
    sandbox,
    document,
    makeEl,
    headChildren,
    getPassiveOpts: () => recordedPassiveOpts,
    getWorkerStats: () => ({ workerCreated, workerTerminated, workerRevoked, workerErrorPrevented })
  };
}

async function runRuntimeTests(src, label, { isMin = false } = {}) {
  const salt = "test-salt-altcha:";
  const answer = 37;
  const challengeHex = sha256Hex(salt + answer);

  // 1. ALTCHA & Cap.js live solve + CSP Worker fallback
  const env1 = createMockDom({ lang: "zh-CN", workerBehavior: "throw_csp" });
  vm.runInNewContext(src, env1.sandbox);
  const api = env1.sandbox.wordyeahChallenge;
  assert.ok(api && typeof api.solve === "function" && typeof api.render === "function" && typeof api.reset === "function");

  const altchaToken = await api.solve({
    provider: "altcha",
    algorithm: "SHA-256",
    salt,
    challenge: challengeHex,
    maxnumber: 1000,
    signature: "sig-altcha-1"
  }, { timeoutMs: 3000 });
  const altchaDecoded = JSON.parse(Buffer.from(altchaToken, "base64").toString("utf8"));
  assert.equal(altchaDecoded.number, answer);
  assert.equal(altchaDecoded.challenge, challengeHex);
  assert.equal(altchaDecoded.signature, "sig-altcha-1");
  assert.ok(env1.getWorkerStats().workerCreated >= 1, "Worker should be attempted before CSP fallback");
  assert.ok(env1.getWorkerStats().workerRevoked >= 1, "Blob URL must be revoked on CSP error");

  const capToken = await api.solve({
    provider: "cap",
    token: "cap-tok-1",
    salt: "cap-salt-1",
    difficulty: 2,
    expires_at: 1893456000,
    signature: "sig-cap-1"
  }, { timeoutMs: 3000 });
  const capDecoded = JSON.parse(Buffer.from(capToken, "base64").toString("utf8"));
  assert.equal(capDecoded.token, "cap-tok-1");
  assert.equal(capDecoded.difficulty, 2);
  const capHash = sha256Hex(`cap-tok-1:cap-salt-1:${capDecoded.nonce}`);
  assert.ok(capHash.startsWith("00"), `Cap hash ${capHash} must start with 00`);

  // 1b. Inline Blob Web Worker real execution + cleanup (terminate & revokeObjectURL)
  const envWorker = createMockDom({ lang: "en-US", workerBehavior: "execute" });
  vm.runInNewContext(src, envWorker.sandbox);
  const workerTok = await envWorker.sandbox.wordyeahChallenge.solve({
    provider: "altcha",
    algorithm: "SHA-256",
    salt,
    challenge: challengeHex,
    maxnumber: 1000,
    signature: "sig-worker-1"
  }, { timeoutMs: 3000 });
  assert.equal(JSON.parse(Buffer.from(workerTok, "base64").toString("utf8")).number, answer);
  const wStats = envWorker.getWorkerStats();
  assert.equal(wStats.workerCreated, 1, "Should create 1 inline Blob worker");
  assert.equal(wStats.workerTerminated, 1, "Should terminate worker on completion");
  assert.equal(wStats.workerRevoked, 1, "Should revoke Blob URL on completion");

  // Timeout rejection test
  let timedOutCode = null;
  try {
    await api.solve({
      provider: "cap",
      token: "hard-tok",
      salt: "hard-salt",
      difficulty: 12,
      expires_at: 1893456000,
      signature: "sig-hard"
    }, { timeoutMs: 30 });
  } catch (err) {
    timedOutCode = err && err.code;
  }
  assert.equal(timedOutCode, "timeout", "Unsolvable challenge must reject with timeout");

  // 2. Render test: CSP nonce, theme, lang, brand, WCAG, keyboard, forced-colors, aria-describedby, and timeout degrade flow
  const env2 = createMockDom({ lang: "en-US", workerBehavior: "error_event" });
  const degradedPayloads = [];
  env2.sandbox.fetch = async (url, init) => {
    if (url.endsWith("/issue")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          provider: "cap",
          token: "slow-tok",
          salt: "slow-salt",
          difficulty: 12,
          expires_at: 1893456000,
          signature: "sig-slow"
        })
      };
    }
    if (url.endsWith("/degrade")) {
      degradedPayloads.push(JSON.parse(init.body));
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    throw new Error("unexpected url: " + url);
  };
  vm.runInNewContext(src, env2.sandbox);

  const elEn = env2.makeEl("div", {
    "data-sitekey": "pk_test_123",
    "data-nonce": "csp-nonce-xyz",
    "data-theme": "dark",
    "data-lang": "en",
    "data-mode": "checkbox",
    "data-timeout-ms": "25"
  });
  let timeoutCbCalled = false;
  let degradeCbCalled = false;
  let degradeEvCalled = false;
  let degradedEvDetail = null;
  elEn.addEventListener("wordyeah:degrade", () => { degradeEvCalled = true; });
  elEn.addEventListener("wordyeah:degraded", (ev) => { degradedEvDetail = ev.detail; });

  env2.sandbox.wordyeahChallenge.render(elEn, {
    onTimeout: () => { timeoutCbCalled = true; },
    onDegrade: () => { degradeCbCalled = true; }
  });

  const styleNode = env2.document.getElementById("wy-s");
  assert.ok(styleNode, "Style tag must be injected");
  assert.equal(styleNode.getAttribute("nonce"), "csp-nonce-xyz", "CSP nonce must be attached to style tag");
  assert.ok(styleNode.textContent.includes("@media (forced-colors:active)"), "Fallback style must include @media (forced-colors:active)");
  for (const sysColor of ["Canvas", "CanvasText", "Highlight", "ButtonText"]) {
    assert.ok(styleNode.textContent.includes(sysColor), `Fallback forced-colors style must include ${sysColor}`);
  }

  const card = elEn.firstChild;
  assert.equal(elEn.getAttribute("data-wy-mode"), "checkbox");
  assert.equal(elEn.getAttribute("data-wy-whitelabel"), "false");
  assert.equal(elEn.getAttribute("data-wy-brand"), "WordYeah");
  assert.equal(elEn.getAttribute("data-wy-state"), "idle");
  assert.equal(card.getAttribute("t"), "dark");
  assert.equal(card.getAttribute("m"), "checkbox");
  assert.equal(card.children[1].lastChild.textContent, "WordYeah");
  assert.equal(card.firstChild.getAttribute("tabindex"), "0", "Trigger button must have tabindex=0");
  assert.equal(card.firstChild.getAttribute("role"), "checkbox", "Trigger button must have role=checkbox");
  const statusEl = card.firstChild.lastChild;
  assert.equal(statusEl.getAttribute("role"), "status");
  assert.equal(statusEl.getAttribute("aria-live"), "polite");
  const descId = card.firstChild.getAttribute("aria-describedby");
  assert.ok(descId && descId.length > 0, "Checkbox button must define non-empty aria-describedby");
  assert.equal(statusEl.getAttribute("id"), descId, "Status span id must match button aria-describedby");

  for (const fn of card.firstChild.listeners.get("click") || []) {
    await fn();
  }
  assert.equal(timeoutCbCalled, true, "onTimeout should fire on timeout");
  assert.equal(degradeCbCalled, true, "onDegrade should fire on timeout");
  assert.equal(degradeEvCalled, true, "wordyeah:degrade event should fire");
  assert.equal(degradedEvDetail && degradedEvDetail.reason, "timeout", "wordyeah:degraded event should fire with reason");
  assert.equal(card.getAttribute("s"), "dg", "Card state should be dg");
  assert.equal(elEn.getAttribute("data-wy-state"), "dg", "Host data-wy-state should be dg");
  assert.equal(degradedPayloads.length, 1, "Degrade endpoint should be called");

  // White-label brand="" + invisible mode + keyboard trigger test
  const elWl = env2.makeEl("div", {
    "data-sitekey": "pk_wl",
    "data-brand": "",
    "data-mode": "invisible",
    "data-lang": "zh"
  });
  env2.sandbox.fetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      provider: "altcha",
      algorithm: "SHA-256",
      salt,
      challenge: challengeHex,
      maxnumber: 1000,
      signature: "sig-wl"
    })
  });
  let verifiedToken = null;
  let wlError = null;
  const wlDone = new Promise((resolve) => {
    env2.sandbox.wordyeahChallenge.render(elWl, {
      onSuccess: (tok) => { verifiedToken = tok; resolve(); },
      onError: (e) => { wlError = e; resolve(); },
      onDegrade: (m) => { wlError = m; resolve(); }
    });
    setTimeout(resolve, 1500);
  });
  assert.equal(elWl.firstChild.children[1].style.display, "none", "White-label brand='' must hide badge");
  assert.equal(elWl.firstChild.getAttribute("m"), "invisible");
  assert.equal(elWl.getAttribute("data-wy-mode"), "invisible");
  assert.equal(elWl.getAttribute("data-wy-whitelabel"), "false");
  assert.equal(elWl.getAttribute("data-wy-brand"), "");
  assert.notEqual(
    elWl.firstChild.firstChild.getAttribute("aria-describedby"),
    descId,
    "Each widget instance must receive a unique aria-describedby ID"
  );
  await wlDone;
  assert.equal(wlError, null, `Invisible mode errored: ${JSON.stringify(wlError)}`);
  assert.ok(verifiedToken, "Invisible mode must auto-solve and return token");
  assert.equal(elWl.firstChild.lastChild.value, verifiedToken, "Hidden input must store solved token");
  assert.equal(elWl.firstChild.getAttribute("s"), "ok");
  assert.equal(elWl.getAttribute("data-wy-state"), "ok");

  // Explicit data-whitelabel="true" + auto mode host semantic attributes
  const elTrueWl = env2.makeEl("div", {
    "data-sitekey": "pk_true_wl",
    "data-whitelabel": "true",
    "data-auto": "true",
    "data-lang": "zh"
  });
  env2.sandbox.wordyeahChallenge.render(elTrueWl);
  assert.equal(elTrueWl.getAttribute("data-wy-mode"), "auto");
  assert.equal(elTrueWl.getAttribute("data-wy-whitelabel"), "true");
  assert.equal(elTrueWl.getAttribute("data-wy-brand"), "");

  // 3. Dual-node automatic failover: primary 500 -> official fallback 200 (wenpai.net -> wuyan.org)
  const envFo = createMockDom({ lang: "zh-CN", workerBehavior: "throw_csp" });
  const foUrls = [];
  envFo.sandbox.fetch = async (url) => {
    foUrls.push(url);
    if (url === "https://captcha.wenpai.net/v1/public/challenge/issue") {
      return { ok: false, status: 500, json: async () => ({ error: "boom" }) };
    }
    if (url === "https://captcha.wuyan.org/v1/public/challenge/issue") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          provider: "altcha",
          algorithm: "SHA-256",
          salt,
          challenge: challengeHex,
          maxnumber: 1000,
          signature: "sig-fo-1"
        })
      };
    }
    throw new Error("unexpected failover url: " + url);
  };
  vm.runInNewContext(src, envFo.sandbox);
  const elFo = envFo.makeEl("div", {
    "data-sitekey": "pk_fo",
    "data-endpoint": "https://captcha.wenpai.net/v1/public/challenge/issue",
    "data-mode": "checkbox"
  });
  let foToken = null;
  envFo.sandbox.wordyeahChallenge.render(elFo, { onSuccess: (t) => { foToken = t; } });
  // Trigger via Enter keydown to also verify WCAG keyboard support
  let prevented = false;
  for (const fn of elFo.firstChild.firstChild.listeners.get("keydown") || []) {
    fn({ key: "Enter", preventDefault: () => { prevented = true; } });
  }
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(prevented, true, "Enter keydown must call preventDefault");
  assert.deepEqual(foUrls, [
    "https://captcha.wenpai.net/v1/public/challenge/issue",
    "https://captcha.wuyan.org/v1/public/challenge/issue"
  ], "Must automatically fail over from captcha.wenpai.net to captcha.wuyan.org");
  assert.ok(foToken, "Fallback node should produce verified token");
  assert.equal(elFo.firstChild.getAttribute("s"), "ok");

  // 3b. Reverse official failover on timeout (wuyan.org timeout -> wenpai.net 200)
  const foUrls2 = [];
  envFo.sandbox.fetch = async (url) => {
    foUrls2.push(url);
    if (url === "https://captcha.wuyan.org/v1/public/challenge/issue") {
      return new Promise(() => {}); // hangs until AbortController timeout
    }
    if (url === "https://captcha.wenpai.net/v1/public/challenge/issue") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          provider: "altcha",
          algorithm: "SHA-256",
          salt,
          challenge: challengeHex,
          maxnumber: 1000,
          signature: "sig-fo-2"
        })
      };
    }
    throw new Error("unexpected reverse failover url: " + url);
  };
  const elFo2 = envFo.makeEl("div", {
    "data-sitekey": "pk_fo2",
    "data-endpoint": "https://captcha.wuyan.org/v1/public/challenge/issue",
    "data-timeout-ms": "35",
    "data-mode": "checkbox"
  });
  let foToken2 = null;
  envFo.sandbox.wordyeahChallenge.render(elFo2, { onSuccess: (t) => { foToken2 = t; } });
  for (const fn of elFo2.firstChild.firstChild.listeners.get("click") || []) {
    await fn();
  }
  assert.deepEqual(foUrls2, [
    "https://captcha.wuyan.org/v1/public/challenge/issue",
    "https://captcha.wenpai.net/v1/public/challenge/issue"
  ], "Must automatically fail over from captcha.wuyan.org to captcha.wenpai.net on timeout");
  assert.ok(foToken2, "Reverse fallback node should produce verified token");

  // 4. Both-fail graceful wordyeah:degraded (fail-open) vs data-fail-closed="true" + error/retry readable status updates
  const envBoth = createMockDom({ lang: "en-US", workerBehavior: "throw_csp" });
  const bothCalls = [];
  envBoth.sandbox.fetch = async (url) => {
    bothCalls.push(url);
    return { ok: false, status: 503, json: async () => ({ error: "unavailable" }) };
  };
  vm.runInNewContext(src, envBoth.sandbox);

  const elOpen = envBoth.makeEl("div", {
    "data-sitekey": "pk_both_open",
    "data-endpoint": "https://captcha.wenpai.net/v1/public/challenge/issue",
    "data-mode": "checkbox"
  });
  let openDegraded = null;
  elOpen.addEventListener("wordyeah:degraded", (ev) => { openDegraded = ev.detail; });
  envBoth.sandbox.wordyeahChallenge.render(elOpen);
  for (const fn of elOpen.firstChild.firstChild.listeners.get("click") || []) {
    await fn();
  }
  assert.equal(openDegraded && openDegraded.sitekey, "pk_both_open", "Both-fail must emit wordyeah:degraded");
  assert.equal(openDegraded && openDegraded.reason, "http_503");
  assert.equal(elOpen.firstChild.getAttribute("s"), "dg");

  // Custom same-origin endpoint must NOT hit external official nodes when data-fallback-endpoint is unset
  bothCalls.length = 0;
  const elLocal = envBoth.makeEl("div", {
    "data-sitekey": "pk_local",
    "data-endpoint": "/_challenge/issue",
    "data-mode": "checkbox"
  });
  let localDegraded = null;
  elLocal.addEventListener("wordyeah:degraded", (ev) => { localDegraded = ev.detail; });
  envBoth.sandbox.wordyeahChallenge.render(elLocal);
  for (const fn of elLocal.firstChild.firstChild.listeners.get("click") || []) {
    await fn();
  }
  assert.ok(bothCalls.every((u) => !u.includes("https://")), `Same-origin endpoint must not call external nodes: ${JSON.stringify(bothCalls)}`);
  assert.equal(localDegraded && localDegraded.sitekey, "pk_local");

  // data-fail-closed="true" must NOT fail-open degrade, must update aria-describedby status text & aria-invalid, and recover on retry
  const elClosed = envBoth.makeEl("div", {
    "data-sitekey": "pk_closed",
    "data-endpoint": "/_challenge/issue",
    "data-fail-closed": "true",
    "data-lang": "en",
    "data-mode": "checkbox"
  });
  let closedDegraded = false;
  let closedError = null;
  elClosed.addEventListener("wordyeah:degraded", () => { closedDegraded = true; });
  elClosed.addEventListener("wordyeah:error", (ev) => { closedError = ev.detail; });
  envBoth.sandbox.wordyeahChallenge.render(elClosed);
  const closedBtn = elClosed.firstChild.firstChild;
  const closedStatus = closedBtn.lastChild;
  assert.equal(closedBtn.getAttribute("aria-describedby"), closedStatus.getAttribute("id"));
  assert.equal(closedStatus.textContent, "Click to verify");

  for (const fn of closedBtn.listeners.get("click") || []) {
    await fn();
  }
  assert.equal(closedDegraded, false, "fail-closed must not emit wordyeah:degraded");
  assert.ok(closedError, "fail-closed must emit wordyeah:error");
  assert.equal(elClosed.firstChild.getAttribute("s"), "err");
  assert.equal(elClosed.getAttribute("data-wy-state"), "err");
  assert.equal(closedBtn.getAttribute("aria-invalid"), "true", "Error state must set aria-invalid=true");
  assert.ok(closedStatus.textContent.toLowerCase().includes("retry"), "Error state must update describedby status with retry guidance");

  // Retry succeeds and updates aria-describedby status to Verified
  envBoth.sandbox.fetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      provider: "altcha",
      algorithm: "SHA-256",
      salt,
      challenge: challengeHex,
      maxnumber: 1000,
      signature: "sig-retry-ok"
    })
  });
  for (const fn of closedBtn.listeners.get("click") || []) {
    await fn();
  }
  assert.equal(elClosed.firstChild.getAttribute("s"), "ok");
  assert.equal(elClosed.getAttribute("data-wy-state"), "ok");
  assert.equal(closedBtn.getAttribute("aria-checked"), "true");
  assert.equal(closedBtn.getAttribute("aria-invalid"), "false");
  assert.equal(closedStatus.textContent, "Verified");

  // 4b. Wave 2C: data-action & options.action sanitization and forwarding to /v1/public/challenge/issue
  const envAction = createMockDom({ lang: "zh-CN", workerBehavior: "throw_csp", enableShadowDom: true });
  const issuedBodies = [];
  envAction.sandbox.fetch = async (url, init) => {
    if (url.endsWith("/issue")) {
      issuedBodies.push(JSON.parse(init.body));
      return {
        ok: true,
        status: 200,
        json: async () => ({
          provider: "altcha",
          algorithm: "SHA-256",
          salt,
          challenge: challengeHex,
          maxnumber: 1000,
          signature: "sig-action-1"
        })
      };
    }
    throw new Error("unexpected action url: " + url);
  };
  vm.runInNewContext(src, envAction.sandbox);

  // Case A: data-action with unsafe chars + >64 length trimmed to <=64 [a-zA-Z0-9._:-]
  const rawDirtyAction = "  user.login:step_1-prod/<script>alert(1)</script>" + "x".repeat(60);
  const expectedCleanAction = rawDirtyAction.replace(/[^a-zA-Z0-9._:-]/g, "").slice(0, 64);
  const elAct1 = envAction.makeEl("div", {
    "data-sitekey": "pk_act_1",
    "data-action": rawDirtyAction,
    "data-mode": "checkbox"
  });
  envAction.sandbox.wordyeahChallenge.render(elAct1);
  const act1Style = elAct1.shadowRoot.children.find((n) => n.tagName === "STYLE");
  assert.ok(act1Style.textContent.includes("@media (forced-colors:active)"), "ShadowRoot style must include @media (forced-colors:active)");
  for (const fn of elAct1.shadowRoot.firstChild.firstChild.listeners.get("click") || []) {
    await fn();
  }
  assert.equal(issuedBodies.length, 1);
  assert.equal(issuedBodies[0].action.length, 64, "Sanitized action must be capped at 64 chars");
  assert.equal(issuedBodies[0].action, expectedCleanAction, "data-action must be sanitized and passed in issue body");
  assert.match(issuedBodies[0].action, /^[a-zA-Z0-9._:-]{1,64}$/);

  // Case B: options.action overrides data-action
  const elAct2 = envAction.makeEl("div", {
    "data-sitekey": "pk_act_2",
    "data-action": "ignored_attr_action",
    "data-mode": "checkbox"
  });
  envAction.sandbox.wordyeahChallenge.render(elAct2, { action: "checkout:submit_v2" });
  for (const fn of elAct2.shadowRoot.firstChild.firstChild.listeners.get("click") || []) {
    await fn();
  }
  assert.equal(issuedBodies.length, 2);
  assert.equal(issuedBodies[1].action, "checkout:submit_v2", "options.action must take precedence");

  // Case C: empty or all-invalid data-action omits `action` field completely
  const elAct3 = envAction.makeEl("div", {
    "data-sitekey": "pk_act_3",
    "data-action": "   !@#$%^&*()   ",
    "data-mode": "checkbox"
  });
  envAction.sandbox.wordyeahChallenge.render(elAct3);
  for (const fn of elAct3.shadowRoot.firstChild.firstChild.listeners.get("click") || []) {
    await fn();
  }
  assert.equal(issuedBodies.length, 3);
  assert.equal("action" in issuedBodies[2], false, "Empty sanitized action must omit action key from issue body");

  // 5. Silent CSP Blob Worker block fallback (P1-9) & w.onerror preventDefault()
  {
    const envHang = createMockDom({ lang: "en-US", workerBehavior: "silent_hang" });
    vm.runInNewContext(src, envHang.sandbox);
    const t0 = Date.now();
    const hangTok = await envHang.sandbox.wordyeahChallenge.solve({
      provider: "altcha",
      algorithm: "SHA-256",
      salt,
      challenge: challengeHex,
      maxnumber: 1000,
      signature: "sig-hang-1"
    }, { timeoutMs: 2500 });
    const hangMs = Date.now() - t0;
    assert.equal(JSON.parse(Buffer.from(hangTok, "base64").toString("utf8")).number, answer, "Silent-hang worker must fall back to main thread and solve");
    assert.ok(hangMs < 1500, `Silent-hang fallback took too long (${hangMs}ms)`);
    assert.ok(envHang.getWorkerStats().workerTerminated >= 1, "Hung worker must be terminated on fallback");
    assert.ok(envHang.getWorkerStats().workerRevoked >= 1, "Hung worker Blob URL must be revoked");

    const envErrPrevent = createMockDom({ lang: "en-US", workerBehavior: "error_event" });
    vm.runInNewContext(src, envErrPrevent.sandbox);
    const errTok = await envErrPrevent.sandbox.wordyeahChallenge.solve({
      provider: "altcha",
      algorithm: "SHA-256",
      salt,
      challenge: challengeHex,
      maxnumber: 1000,
      signature: "sig-err-prevent"
    }, { timeoutMs: 2500 });
    assert.equal(JSON.parse(Buffer.from(errTok, "base64").toString("utf8")).number, answer);
    assert.ok(envErrPrevent.getWorkerStats().workerErrorPrevented >= 1, "worker.onerror must call e.preventDefault()");
  }

  // 6. wordyeah-pow-v2 multi-worker parallel solver + CSP fallback + E2E hidden token payload verification
  const v2Salt = "v2-salt-hex?expires=1893456000&sitekey=pk_pow_v2";
  const v2Answers = [13, 42, 7, 119, 88, 251];
  const v2Challenges = v2Answers.map((n, i) => sha256Hex(`${v2Salt}:${i}:${n}`));
  const v2Payload = {
    algorithm: "SHA-256",
    version: 2,
    salt: v2Salt,
    count: v2Answers.length,
    submax: 500,
    challenges: v2Challenges,
    signature: "sig-pow-v2-1"
  };

  // 6a. Parallel multi-worker pool execution (hardwareConcurrency=4, count=6 => 4 workers spawned, terminated, 1 Blob URL revoked)
  const envV2Pool = createMockDom({ lang: "en-US", workerBehavior: "execute", hardwareConcurrency: 4 });
  vm.runInNewContext(src, envV2Pool.sandbox);
  const v2TokenPool = await envV2Pool.sandbox.wordyeahChallenge.solve(
    { provider: "wordyeah-pow-v2", ...v2Payload },
    { timeoutMs: 3000 }
  );
  const v2DecodedPool = JSON.parse(Buffer.from(v2TokenPool, "base64").toString("utf8"));
  assert.equal(v2DecodedPool.algorithm, "SHA-256");
  assert.equal(v2DecodedPool.version, 2);
  assert.equal(v2DecodedPool.salt, v2Salt);
  assert.equal(v2DecodedPool.count, v2Answers.length);
  assert.equal(v2DecodedPool.submax, 500);
  assert.equal(v2DecodedPool.signature, "sig-pow-v2-1");
  assert.deepEqual(v2DecodedPool.challenges, v2Challenges);
  assert.deepEqual(v2DecodedPool.solutions, v2Answers, "Multi-worker pool must solve all PoW v2 sub-puzzles accurately");
  for (let i = 0; i < v2Answers.length; i++) {
    assert.equal(sha256Hex(`${v2Salt}:${i}:${v2DecodedPool.solutions[i]}`), v2Challenges[i]);
  }
  const v2PoolStats = envV2Pool.getWorkerStats();
  assert.equal(v2PoolStats.workerCreated, 4, "PoW v2 pool must spawn min(hardwareConcurrency, 4, count)=4 workers");
  assert.equal(v2PoolStats.workerTerminated, 4, "PoW v2 pool must terminate all 4 workers on completion");
  assert.equal(v2PoolStats.workerRevoked, 1, "PoW v2 pool must revoke shared Blob URL on completion");

  // 6b. CSP SecurityError fallback to chunked async main-thread Web Crypto solving
  const envV2Csp = createMockDom({ lang: "zh-CN", workerBehavior: "throw_csp", hardwareConcurrency: 4 });
  vm.runInNewContext(src, envV2Csp.sandbox);
  const v2TokenCsp = await envV2Csp.sandbox.wordyeahChallenge.solve(v2Payload, { timeoutMs: 3000 });
  const v2DecodedCsp = JSON.parse(Buffer.from(v2TokenCsp, "base64").toString("utf8"));
  assert.deepEqual(v2DecodedCsp.solutions, v2Answers, "PoW v2 CSP fallback must solve all sub-puzzles on main thread");
  assert.ok(envV2Csp.getWorkerStats().workerRevoked >= 1, "PoW v2 CSP fallback must revoke Blob URL");

  // 6c. End-to-end render() with wordyeah-pow-v2 server response and cf-turnstile-response hidden field
  const envV2E2E = createMockDom({ lang: "en-US", workerBehavior: "execute", hardwareConcurrency: 3 });
  envV2E2E.sandbox.fetch = async (url) => {
    if (url.endsWith("/issue")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          challenge_id: "ch-v2-e2e",
          provider: "wordyeah-pow-v2",
          challenge: v2Payload
        })
      };
    }
    throw new Error("unexpected v2 url: " + url);
  };
  vm.runInNewContext(src, envV2E2E.sandbox);
  const elV2 = envV2E2E.makeEl("div", {
    "data-sitekey": "pk_pow_v2",
    "data-input-name": "cf-turnstile-response",
    "data-mode": "checkbox"
  });
  let v2SuccessTok = null;
  let v2SuccessMeta = null;
  envV2E2E.sandbox.wordyeahChallenge.render(elV2, {
    onSuccess: (tok, meta) => {
      v2SuccessTok = tok;
      v2SuccessMeta = meta;
    }
  });
  for (const fn of elV2.firstChild.firstChild.listeners.get("click") || []) {
    await fn();
  }
  assert.ok(v2SuccessTok, "PoW v2 render flow must produce solved token");
  assert.equal(v2SuccessMeta && v2SuccessMeta.provider, "wordyeah-pow-v2");
  assert.equal(elV2.firstChild.lastChild.name, "cf-turnstile-response");
  assert.equal(elV2.firstChild.lastChild.value, v2SuccessTok);
  assert.equal(elV2.firstChild.getAttribute("s"), "ok");
  const v2E2EDecoded = JSON.parse(Buffer.from(v2SuccessTok, "base64").toString("utf8"));
  assert.deepEqual(v2E2EDecoded.solutions, v2Answers);
  const v2E2EStats = envV2E2E.getWorkerStats();
  assert.equal(v2E2EStats.workerCreated, 3, "hardwareConcurrency=3 should spawn 3 workers");
  assert.equal(v2E2EStats.workerTerminated, 3, "All 3 workers must be terminated");
  assert.equal(v2E2EStats.workerRevoked, 1, "Shared Blob URL must be revoked");

  // 6d. PoW v2 silent CSP worker hang falls back to main thread cleanly
  {
    const envV2Hang = createMockDom({ lang: "en-US", workerBehavior: "silent_hang", hardwareConcurrency: 2 });
    vm.runInNewContext(src, envV2Hang.sandbox);
    const v2HangTok = await envV2Hang.sandbox.wordyeahChallenge.solve(
      { provider: "wordyeah-pow-v2", ...v2Payload },
      { timeoutMs: 2500 }
    );
    const v2HangDec = JSON.parse(Buffer.from(v2HangTok, "base64").toString("utf8"));
    assert.deepEqual(v2HangDec.solutions, v2Answers, "PoW v2 silent-hang worker pool must fall back to main thread");
    assert.equal(envV2Hang.getWorkerStats().workerTerminated, 2, "All hung PoW v2 workers must be terminated");
  }

  // 7. Pure-JS RFC-6234 SHA-256 bit-for-bit verification against Node crypto (both .js and .min.js)
  {
    assert.equal(typeof api.sha256, "function", `${label} must expose pure-JS sha256`);
    const shaVectors = [
      "",
      "abc",
      "a".repeat(55),
      "a".repeat(56),
      "a".repeat(64),
      "a".repeat(128),
      "无言验证WordYeah2026"
    ];
    for (const vec of shaVectors) {
      assert.equal(api.sha256(vec), sha256Hex(vec), `Pure-JS SHA-256 mismatch for length=${vec.length}`);
    }
    const rawUtf8 = new TextEncoder().encode("prefix-无言验证WordYeah2026-suffix");
    const slicedUtf8 = rawUtf8.subarray(7, rawUtf8.length - 7);
    assert.equal(
      api.sha256(slicedUtf8),
      sha256Hex("无言验证WordYeah2026"),
      "Pure-JS SHA-256 must match on sliced Uint8Array with non-zero byteOffset"
    );

    // 8. Non-HTTPS / crypto.subtle === undefined: solve ALL 3 protocols in BOTH main-thread and inline Blob Workers
    for (const workerBehavior of ["throw_csp", "execute"]) {
      const envNoCrypto = createMockDom({
        lang: "zh-CN",
        workerBehavior,
        isSecureContext: false,
        hasCrypto: false,
        hardwareConcurrency: 3
      });
      vm.runInNewContext(src, envNoCrypto.sandbox);
      const ncApi = envNoCrypto.sandbox.wordyeahChallenge;

      // 8a. altcha-sha256-v1 without crypto.subtle
      const altTok = await ncApi.solve({
        provider: "altcha",
        algorithm: "SHA-256",
        salt,
        challenge: challengeHex,
        maxnumber: 1000,
        signature: "sig-altcha-nocrypto"
      }, { timeoutMs: 3000 });
      const altDec = JSON.parse(Buffer.from(altTok, "base64").toString("utf8"));
      assert.equal(altDec.number, answer, `ALTCHA (${workerBehavior}) pure-JS fallback must solve accurately`);

      // 8b. cap-sha256-v1 without crypto.subtle
      const capTok = await ncApi.solve({
        provider: "cap",
        token: "cap-nocrypto",
        salt: "cap-salt-nc",
        difficulty: 2,
        expires_at: 1893456000,
        signature: "sig-cap-nc"
      }, { timeoutMs: 3000 });
      const capDec = JSON.parse(Buffer.from(capTok, "base64").toString("utf8"));
      assert.ok(
        sha256Hex(`cap-nocrypto:cap-salt-nc:${capDec.nonce}`).startsWith("00"),
        `Cap (${workerBehavior}) pure-JS fallback must satisfy difficulty`
      );

      // 8c. wordyeah-pow-v2 without crypto.subtle
      const v2Tok = await ncApi.solve(
        { provider: "wordyeah-pow-v2", ...v2Payload },
        { timeoutMs: 3000 }
      );
      const v2Dec = JSON.parse(Buffer.from(v2Tok, "base64").toString("utf8"));
      assert.deepEqual(
        v2Dec.solutions,
        v2Answers,
        `wordyeah-pow-v2 (${workerBehavior}) pure-JS fallback must solve all sub-puzzles`
      );
    }

    // 9. Shadow DOM isolation + Light DOM hidden <input> form submission + HTTP non-degraded E2E
    const envShadow = createMockDom({
      lang: "zh-CN",
      workerBehavior: "execute",
      isSecureContext: false,
      hasCrypto: false,
      enableShadowDom: true
    });
    envShadow.sandbox.fetch = async (url) => {
      if (url.endsWith("/issue")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            provider: "wordyeah-pow-v2",
            challenge: v2Payload
          })
        };
      }
      throw new Error("unexpected shadow url: " + url);
    };
    vm.runInNewContext(src, envShadow.sandbox);
    const elShadow = envShadow.makeEl("div", {
      "data-sitekey": "pk_shadow_http",
      "data-nonce": "nonce-shadow-1",
      "data-theme": "auto",
      "data-input-name": "wordyeah_token",
      "data-mode": "checkbox"
    });
    let shadowVerified = null;
    let shadowDegraded = false;
    elShadow.addEventListener("wordyeah:verified", (ev) => { shadowVerified = ev.detail; });
    elShadow.addEventListener("wordyeah:degraded", () => { shadowDegraded = true; });

    const shadowId = envShadow.sandbox.wordyeahChallenge.render(elShadow);
    assert.equal(elShadow.getAttribute("data-wy-mode"), "checkbox");
    assert.equal(elShadow.getAttribute("data-wy-whitelabel"), "false");
    assert.equal(elShadow.getAttribute("data-wy-brand"), "无言核验");
    assert.equal(elShadow.getAttribute("data-wy-state"), "idle");
    assert.ok(elShadow.shadowRoot, "Host element must attach open ShadowRoot");
    assert.equal(elShadow.shadowRoot.mode, "open", "ShadowRoot must be open mode");
    assert.equal(envShadow.headChildren.length, 0, "Shadow DOM mode must NOT pollute document.head with global style");

    const shadowCard = elShadow.shadowRoot.firstChild;
    assert.equal(shadowCard.children[1].lastChild.textContent, "无言核验", "Default ZH brand must be 无言核验");
    const shadowStyle = elShadow.shadowRoot.children.find((n) => n.tagName === "STYLE");
    assert.ok(shadowStyle, "Scoped <style> must be mounted inside ShadowRoot");
    assert.equal(shadowStyle.getAttribute("nonce"), "nonce-shadow-1", "CSP nonce must be set on ShadowRoot <style>");
    assert.ok(shadowStyle.textContent.includes("prefers-reduced-motion:reduce"), "ShadowRoot style must support reduced motion");
    assert.ok(shadowStyle.textContent.includes("prefers-color-scheme:dark"), "ShadowRoot style must support dark color scheme");
    assert.ok(shadowStyle.textContent.includes("@media (forced-colors:active)"), "ShadowRoot style must support Windows High Contrast forced-colors");
    assert.ok(shadowStyle.textContent.includes("font-weight:400"), "ShadowRoot style must enforce font-weight:400");

    const shadowBtn = shadowCard.firstChild;
    assert.equal(shadowBtn.getAttribute("role"), "checkbox", "Trigger button must have role=checkbox");
    assert.equal(shadowBtn.getAttribute("aria-checked"), "false", "Trigger button must start with aria-checked=false");
    assert.equal(shadowBtn.getAttribute("tabindex"), "0", "Trigger button must have tabindex=0");
    assert.equal(shadowBtn.lastChild.getAttribute("aria-live"), "polite", "Status span must have aria-live=polite");
    assert.equal(
      shadowBtn.getAttribute("aria-describedby"),
      shadowBtn.lastChild.getAttribute("id"),
      "Shadow checkbox aria-describedby must match status span id"
    );

    // Verify NO <input> inside ShadowRoot and hidden <input> IS in host Light DOM for native <form> submission
    const shadowInputs = shadowCard.children.filter((n) => n.tagName === "INPUT");
    assert.equal(shadowInputs.length, 0, "Hidden <input> must NOT be inside ShadowRoot");
    assert.equal(elShadow.children.length, 1, "Host Light DOM must contain hidden <input>");
    const lightInput = elShadow.children[0];
    assert.equal(lightInput.tagName, "INPUT");
    assert.equal(lightInput.getAttribute("type"), "hidden");
    assert.equal(lightInput.name, "wordyeah_token");

    // Click checkbox on non-HTTPS origin (crypto.subtle === undefined) -> transitions through busy to ok via pure-JS SHA-256!
    let sawBusyOnHost = false;
    const origFetch = envShadow.sandbox.fetch;
    envShadow.sandbox.fetch = async (url, init) => {
      if (elShadow.getAttribute("data-wy-state") === "busy") sawBusyOnHost = true;
      return origFetch(url, init);
    };
    for (const fn of shadowBtn.listeners.get("click") || []) {
      await fn();
    }
    assert.equal(sawBusyOnHost, true, "Host data-wy-state must transition to busy while solving");
    assert.equal(shadowDegraded, false, "HTTP origin must NOT degrade when pure-JS SHA-256 fallback is available");
    assert.ok(shadowVerified && shadowVerified.token, "HTTP Shadow DOM widget must emit wordyeah:verified with token");
    assert.equal(shadowCard.getAttribute("s"), "ok");
    assert.equal(elShadow.getAttribute("data-wy-state"), "ok");
    assert.equal(shadowBtn.getAttribute("aria-checked"), "true", "Verified checkbox must set aria-checked=true");
    assert.equal(lightInput.value, shadowVerified.token, "Light DOM hidden <input> must hold solved token for form submission");

    // Reset clears Light DOM hidden input and resets aria-checked to false
    envShadow.sandbox.wordyeahChallenge.reset(shadowId);
    assert.equal(lightInput.value, "", "reset() must clear Light DOM hidden input");
    assert.equal(shadowBtn.getAttribute("aria-checked"), "false", "reset() must reset aria-checked to false");
    assert.equal(shadowCard.getAttribute("s"), "idle");
    assert.equal(elShadow.getAttribute("data-wy-state"), "idle");
  }

  console.log(`[runtime] ${label}: ALL PASSED`);
}

const mainCheck = checkFileGates(widgetPath, "web/wordyeah-challenge.js", false);
await runRuntimeTests(mainCheck.src, "web/wordyeah-challenge.js");

if (fs.existsSync(minPath)) {
  const minCheck = checkFileGates(minPath, "web/wordyeah-challenge.min.js", true);
  await runRuntimeTests(minCheck.src, "web/wordyeah-challenge.min.js", { isMin: true });
}
