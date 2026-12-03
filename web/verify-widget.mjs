#!/usr/bin/env node
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const widgetPath = path.resolve(__dirname, "wordyeah-challenge.js");
const minPath = path.resolve(__dirname, "wordyeah-challenge.min.js");

const MAX_RAW_BYTES = 8192;
const MAX_GZIP_BYTES = 3072;

function checkFileGates(filePath, label) {
  const buf = fs.readFileSync(filePath);
  const src = buf.toString("utf8");
  const rawBytes = buf.length;
  const gzipBytes = zlib.gzipSync(buf, { level: 9 }).length;

  console.log(`[gate] ${label}: raw=${rawBytes} B (limit ${MAX_RAW_BYTES} B), gzip=${gzipBytes} B (limit ${MAX_GZIP_BYTES} B)`);
  assert.ok(rawBytes <= MAX_RAW_BYTES, `${label} raw size ${rawBytes} exceeds ${MAX_RAW_BYTES}`);
  assert.ok(gzipBytes <= MAX_GZIP_BYTES, `${label} gzip size ${gzipBytes} exceeds ${MAX_GZIP_BYTES}`);

  // Zero external URLs, zero WASM, zero cookie, zero external fonts
  assert.ok(!src.includes("http://"), `${label} must not contain http://`);
  assert.ok(!src.includes("https://"), `${label} must not contain https://`);
  assert.ok(!src.includes("WebAssembly"), `${label} must not reference WebAssembly`);
  assert.ok(!src.includes("document.cookie"), `${label} must not touch document.cookie`);
  assert.ok(src.includes("font-family:inherit"), `${label} must use font-family:inherit`);

  // Required capabilities and accessibility markers
  for (const token of [
    "Blob",
    "Worker",
    "nonce",
    'role="status"',
    'aria-live="polite"',
    "aria-busy",
    "focus-visible",
    "--wy-accent",
    "--wy-radius",
    "--wy-bg",
    "--wy-border",
    "--wy-fg",
    "prefers-color-scheme:dark",
    "无言验证",
    "WordYeah"
  ]) {
    assert.ok(src.includes(token), `${label} missing required token: ${token}`);
  }
  return { src, rawBytes, gzipBytes };
}

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

function createMockDom({ lang = "zh-CN", workerBehavior = "throw_csp" } = {}) {
  const headChildren = [];
  const stylesById = new Map();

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
      addEventListener(type, fn) {
        if (!this.listeners.has(type)) this.listeners.set(type, []);
        this.listeners.get(type).push(fn);
      },
      dispatchEvent(ev) {
        for (const fn of this.listeners.get(ev.type) || []) fn(ev);
        return true;
      },
      get firstChild() {
        return this.children[0] || null;
      },
      get lastChild() {
        return this.children[this.children.length - 1] || null;
      }
    };

    let inner = "";
    Object.defineProperty(el, "innerHTML", {
      get: () => inner,
      set: (html) => {
        inner = html;
        // Parse the known widget template structure deterministically
        const div = makeEl("div");
        const tMatch = html.match(/t="([^"]+)"/);
        const mMatch = html.match(/m="([^"]+)"/);
        if (tMatch) div.setAttribute("t", tMatch[1]);
        if (mMatch) div.setAttribute("m", mMatch[1]);
        div.setAttribute("s", "idle");

        const btn = makeEl("button", { type: "button", "aria-busy": "false" });
        const icon = makeEl("span", { class: "wyi", "aria-hidden": "true" });
        const status = makeEl("span", { class: "wy-challenge-status", role: "status", "aria-live": "polite" });
        btn.children = [icon, status];

        const badge = makeEl("span", { class: "wyb" });
        const dot = makeEl("span", { class: "wyd", "aria-hidden": "true" });
        const brandText = makeEl("span");
        badge.children = [dot, brandText];

        const input = makeEl("input", { type: "hidden" });
        div.children = [btn, badge, input];
        el.children = [div];
      }
    });
    return el;
  }

  const document = {
    readyState: "complete",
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
    addEventListener() {}
  };

  class MockCustomEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.detail = init.detail;
      this.bubbles = !!init.bubbles;
    }
  }

  let workerCreated = 0;
  let workerRevoked = 0;
  class MockWorker {
    constructor() {
      workerCreated++;
      if (workerBehavior === "throw_csp") {
        throw new Error("Refused to create a worker from 'blob:...' because it violates CSP");
      }
    }
    postMessage() {
      if (workerBehavior === "error_event" && this.onerror) {
        setTimeout(() => this.onerror(new Error("worker failed")), 0);
      }
    }
    terminate() {}
  }

  const sandbox = {
    console,
    setTimeout,
    clearTimeout,
    TextEncoder,
    Uint8Array,
    Promise,
    Date,
    JSON,
    btoa: (s) => Buffer.from(s, "utf8").toString("base64"),
    atob: (s) => Buffer.from(s, "base64").toString("utf8"),
    crypto: globalThis.crypto,
    navigator: { language: lang },
    CustomEvent: MockCustomEvent,
    Blob: class MockBlob {
      constructor(parts, opts) {
        this.parts = parts;
        this.opts = opts;
      }
    },
    URL: {
      createObjectURL: () => "blob:mock-worker",
      revokeObjectURL: () => {
        workerRevoked++;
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
    getWorkerStats: () => ({ workerCreated, workerRevoked })
  };
}

async function runRuntimeTests(src) {
  // 1. ALTCHA & Cap.js live solve + CSP Worker fallback
  const env1 = createMockDom({ lang: "zh-CN", workerBehavior: "throw_csp" });
  vm.runInNewContext(src, env1.sandbox);
  const api = env1.sandbox.wordyeahChallenge;
  assert.ok(api && typeof api.solve === "function" && typeof api.render === "function" && typeof api.reset === "function");

  // Live ALTCHA solve
  const salt = "test-salt-altcha:";
  const answer = 37;
  const challengeHex = sha256Hex(salt + answer);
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

  // Live Cap.js solve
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

  // 2. Render test: CSP nonce, theme, lang, brand, WCAG, and timeout degrade flow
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
  elEn.addEventListener("wordyeah:degrade", () => {
    degradeEvCalled = true;
  });

  env2.sandbox.wordyeahChallenge.render(elEn, {
    onTimeout: () => {
      timeoutCbCalled = true;
    },
    onDegrade: () => {
      degradeCbCalled = true;
    }
  });

  const styleNode = env2.document.getElementById("wy-s");
  assert.ok(styleNode, "Style tag must be injected");
  assert.equal(styleNode.getAttribute("nonce"), "csp-nonce-xyz", "CSP nonce must be attached to style tag");

  const card = elEn.firstChild;
  assert.equal(card.getAttribute("t"), "dark");
  assert.equal(card.getAttribute("m"), "checkbox");
  assert.equal(card.children[1].lastChild.textContent, "WordYeah");
  const statusEl = card.firstChild.lastChild;
  assert.equal(statusEl.getAttribute("role"), "status");
  assert.equal(statusEl.getAttribute("aria-live"), "polite");

  // Trigger click -> should time out and degrade
  for (const fn of card.firstChild.listeners.get("click") || []) {
    await fn();
  }
  assert.equal(timeoutCbCalled, true, "onTimeout should fire on timeout");
  assert.equal(degradeCbCalled, true, "onDegrade should fire on timeout");
  assert.equal(degradeEvCalled, true, "wordyeah:degrade event should fire");
  assert.equal(card.getAttribute("s"), "dg", "Card state should be dg");
  assert.equal(degradedPayloads.length, 1, "Degrade endpoint should be called");

  // White-label brand="" + invisible mode + Chinese default brand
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
      onSuccess: (tok) => {
        verifiedToken = tok;
        resolve();
      },
      onError: (e) => {
        wlError = e;
        resolve();
      },
      onDegrade: (m) => {
        wlError = m;
        resolve();
      }
    });
    setTimeout(resolve, 1500);
  });
  assert.equal(elWl.firstChild.children[1].style.display, "none", "White-label brand='' must hide badge");
  assert.equal(elWl.firstChild.getAttribute("m"), "invisible");
  await wlDone;
  assert.equal(wlError, null, `Invisible mode errored: ${JSON.stringify(wlError)}`);
  assert.ok(verifiedToken, "Invisible mode must auto-solve and return token");
  assert.equal(elWl.firstChild.lastChild.value, verifiedToken, "Hidden input must store solved token");
  assert.equal(elWl.firstChild.getAttribute("s"), "ok");

  console.log("[runtime] ALTCHA solve, Cap.js solve, CSP worker fallback, timeout degrade, nonce, WCAG, white-label, invisible mode: ALL PASSED");
}

const mainCheck = checkFileGates(widgetPath, "web/wordyeah-challenge.js");
if (fs.existsSync(minPath)) {
  checkFileGates(minPath, "web/wordyeah-challenge.min.js");
}
await runRuntimeTests(mainCheck.src);
