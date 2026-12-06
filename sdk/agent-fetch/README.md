# `@wordyeah/agent-fetch`

Zero-dependency Node.js 18+ ESM client SDK for AI agents interacting with WordYeah Captcha protected origins and APIs. Built exclusively on `node:crypto` and native `fetch`.

零依赖 Node.js 18+ ESM 智能体客户端 SDK，仅使用内置 `node:crypto` 与原生 `fetch`，支持 WordYeah Agent Passport、RFC 9421 Ed25519 HTTP 消息签名，以及 RFC 9457 `pow-required` 自动算力求解与单次安全重试。

## Features / 核心特性

- **Zero Dependencies / 零外部依赖**: Uses only `node:crypto`, `node:perf_hooks`, and built-in `fetch`.
- **Dual PoW Solver / 双协议算力求解**: `solveWordYeahPoW` solves both `wordyeah-pow-v2` (K-subpuzzle Erlang-k SHA-256) and `altcha-sha256-v1`, returning a `/v1/siteverify`-compatible Base64 JSON token and `solveMs`.
- **RFC 9421 Ed25519 Signing / HTTP 消息签名**: `signRFC9421Request` constructs the exact `("@authority" "@method" "@path")` signature base expected by WordYeah edge and origin verifiers, outputting `Signature-Input`, `Signature`, and optional `Signature-Agent`.
- **Automatic Single-Retry PoW / 自动单次算力重试**: `createAgentFetch` intercepts HTTP 403 `application/problem+json` (`https://wuyan.org/probs/pow-required` or `issue_url`), fetches a challenge, solves it locally, attaches `X-WordYeah-Captcha-Token`, and retries at most once.

## Quick Start / 快速上手

```js
import { createAgentFetch, signRFC9421Request, solveWordYeahPoW } from "@wordyeah/agent-fetch";

const agentFetch = createAgentFetch({
  agentPassport: process.env.WORDYEAH_AGENT_PASSPORT,
  sitekey: "wy_pk_demo",
  rfc9421: {
    keyId: "agent-prod-key-1",
    privateKeyPem: process.env.AGENT_ED25519_PRIVATE_KEY_PEM,
    signatureAgent: "https://agent.example.com"
  }
});

const response = await agentFetch("https://api.example.com/v1/search", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ q: "wordyeah" })
});
const data = await response.json();
```

## Direct API / 独立函数调用

### `solveWordYeahPoW(issueResp)`

Accepts the JSON response from `POST /v1/public/challenge/issue` (or its inner `challenge` object) and returns `{ token, provider, solveMs, payload }`.

```js
const issueRes = await fetch("https://captcha.wenpai.net/v1/public/challenge/issue", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ sitekey: "wy_pk_demo", provider: "wordyeah-pow-v2" })
});
const { token, solveMs } = solveWordYeahPoW(await issueRes.json());
```

### `signRFC9421Request(options)`

Signs an outbound HTTP request with an Ed25519 private key and returns an HTTP header map (`Signature-Input`, `Signature`, and optional `Signature-Agent`).

```js
const sigHeaders = signRFC9421Request({
  method: "GET",
  url: "https://api.example.com/v1/items",
  keyId: "agent-prod-key-1",
  privateKeyPem: process.env.AGENT_ED25519_PRIVATE_KEY_PEM,
  signatureAgent: "https://agent.example.com"
});
```

## Test / 运行测试

```bash
node --test sdk/agent-fetch/test.mjs
```
