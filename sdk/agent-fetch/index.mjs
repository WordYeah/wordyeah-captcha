import crypto from "node:crypto";
import { performance } from "node:perf_hooks";

export const HEADER_AGENT_PASS = "X-WordYeah-Agent-Pass";
export const HEADER_CAPTCHA_TOKEN = "X-WordYeah-Captcha-Token";
export const PROBLEM_TYPE_POW_REQUIRED = "https://wuyan.org/probs/pow-required";

const POW_V2_MAX_COUNT = 16;
const POW_V2_MAX_SUBMAX = 10_000_000;

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function normalizeProvider(raw, challengeObj) {
  const p = String(raw || (challengeObj && challengeObj.provider) || "").trim().toLowerCase();
  if (
    p === "wordyeah-pow-v2" ||
    p === "pow-v2" ||
    p === "powv2" ||
    (challengeObj && (Array.isArray(challengeObj.challenges) || Number(challengeObj.version) === 2))
  ) {
    return "wordyeah-pow-v2";
  }
  if (p === "" || p === "altcha" || p === "altcha-sha256-v1") {
    return "altcha-sha256-v1";
  }
  return p;
}

function escapeStructuredString(val) {
  return String(val).replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function formatSignatureAgent(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (s.startsWith('"')) return s;
  return `"${escapeStructuredString(s)}"`;
}

/**
 * Solves a WordYeah PoW challenge (`wordyeah-pow-v2` or `altcha-sha256-v1`)
 * issued by `/v1/public/challenge/issue` and returns a `/v1/siteverify`-compatible
 * Base64 JSON token along with `solveMs`.
 */
export function solveWordYeahPoW(issueResp) {
  if (!issueResp || typeof issueResp !== "object") {
    throw new TypeError("issueResp must be a non-null challenge object");
  }

  const ch =
    issueResp.challenge && typeof issueResp.challenge === "object" && !Array.isArray(issueResp.challenge)
      ? issueResp.challenge
      : issueResp;

  const provider = normalizeProvider(issueResp.provider, ch);
  const t0 = performance.now();

  if (provider === "wordyeah-pow-v2") {
    const salt = String(ch.salt || "").trim();
    const signature = String(ch.signature || "").trim();
    const challenges = Array.isArray(ch.challenges) ? ch.challenges : [];
    const count = ch.count !== undefined ? Math.floor(Number(ch.count)) : challenges.length;
    const submax = ch.submax !== undefined ? Math.floor(Number(ch.submax)) : 50000;

    if (
      !salt ||
      !signature ||
      !Number.isInteger(count) ||
      count < 1 ||
      count > POW_V2_MAX_COUNT ||
      challenges.length !== count ||
      !Number.isInteger(submax) ||
      submax < 1 ||
      submax > POW_V2_MAX_SUBMAX
    ) {
      throw new Error("Invalid wordyeah-pow-v2 challenge parameters");
    }

    const solutions = new Array(count);
    for (let i = 0; i < count; i++) {
      const target = String(challenges[i] || "").trim().toLowerCase();
      if (target.length !== 64) {
        throw new Error(`Invalid wordyeah-pow-v2 sub-challenge digest at index ${i}`);
      }
      const prefix = `${salt}:${i}:`;
      let found = -1;
      for (let n = 0; n <= submax; n++) {
        if (sha256Hex(prefix + n) === target) {
          found = n;
          break;
        }
      }
      if (found < 0) {
        const err = new Error(`Unable to solve wordyeah-pow-v2 sub-puzzle ${i} within submax=${submax}`);
        err.code = "POW_UNSOLVED";
        throw err;
      }
      solutions[i] = found;
    }

    const solveMs = Math.max(0, Math.round(performance.now() - t0));
    const payload = {
      algorithm: String(ch.algorithm || "SHA-256"),
      provider: "wordyeah-pow-v2",
      version: 2,
      salt,
      count,
      submax,
      challenges: challenges.map((item) => String(item).trim()),
      solutions,
      signature,
      solve_ms: solveMs
    };
    const token = Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
    return { token, provider: "wordyeah-pow-v2", solveMs, payload };
  }

  if (provider === "altcha-sha256-v1") {
    const salt = String(ch.salt || "");
    const target = String(ch.challenge || "").trim().toLowerCase();
    const signature = String(ch.signature || "").trim();
    const maxnumber = ch.maxnumber !== undefined && Number(ch.maxnumber) >= 0 ? Math.floor(Number(ch.maxnumber)) : 50000;

    if (!salt || target.length !== 64 || !signature) {
      throw new Error("Invalid altcha-sha256-v1 challenge parameters");
    }

    let found = -1;
    for (let n = 0; n <= maxnumber; n++) {
      if (sha256Hex(salt + n) === target) {
        found = n;
        break;
      }
    }
    if (found < 0) {
      const err = new Error(`Unable to solve altcha-sha256-v1 challenge within maxnumber=${maxnumber}`);
      err.code = "POW_UNSOLVED";
      throw err;
    }

    const solveMs = Math.max(0, Math.round(performance.now() - t0));
    const payload = {
      algorithm: String(ch.algorithm || "SHA-256"),
      challenge: String(ch.challenge).trim(),
      number: found,
      salt,
      signature,
      took: solveMs,
      solve_ms: solveMs
    };
    const token = Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
    return { token, provider: "altcha-sha256-v1", solveMs, payload };
  }

  throw new Error(`Unsupported WordYeah PoW provider: ${provider}`);
}

/**
 * Generates IETF RFC 9421 Ed25519 HTTP Message Signature headers matching
 * `internal/agentpass` (`("@authority" "@method" "@path")` in exact order).
 */
export function signRFC9421Request({
  method = "GET",
  url,
  keyId,
  privateKeyPem,
  signatureAgent,
  created,
  expires
} = {}) {
  if (!url) {
    throw new TypeError("url is required for signRFC9421Request");
  }
  const cleanKeyId = String(keyId || "").trim();
  if (!cleanKeyId) {
    throw new TypeError("keyId is required for signRFC9421Request");
  }
  if (!privateKeyPem) {
    throw new TypeError("privateKeyPem is required for signRFC9421Request");
  }

  const parsedUrl = url instanceof URL ? url : new URL(String(url));
  const authority = parsedUrl.host.toLowerCase();
  const upperMethod = String(method || "GET").trim().toUpperCase();
  if (!authority || !upperMethod) {
    throw new Error("RFC 9421 signing requires non-empty authority and method");
  }
  const pathComp = parsedUrl.pathname || "/";

  const createdSec =
    created instanceof Date
      ? Math.floor(created.getTime() / 1000)
      : created !== undefined && created !== null
        ? Math.floor(Number(created))
        : Math.floor(Date.now() / 1000);
  if (!Number.isFinite(createdSec)) {
    throw new TypeError("created must be a valid Unix timestamp in seconds or Date");
  }

  let sigParams = `("@authority" "@method" "@path");created=${createdSec}`;
  if (expires !== undefined && expires !== null) {
    const expiresSec = expires instanceof Date ? Math.floor(expires.getTime() / 1000) : Math.floor(Number(expires));
    if (!Number.isFinite(expiresSec)) {
      throw new TypeError("expires must be a valid Unix timestamp in seconds or Date");
    }
    sigParams += `;expires=${expiresSec}`;
  }
  sigParams += `;keyid="${escapeStructuredString(cleanKeyId)}";alg="ed25519"`;

  const signatureBase =
    `"@authority": ${authority}\n` +
    `"@method": ${upperMethod}\n` +
    `"@path": ${pathComp}\n` +
    `"@signature-params": ${sigParams}`;

  const keyObj =
    privateKeyPem && typeof privateKeyPem === "object" && privateKeyPem.type === "private"
      ? privateKeyPem
      : crypto.createPrivateKey(privateKeyPem);
  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new Error(`Expected ed25519 private key, got ${keyObj.asymmetricKeyType || "unknown"}`);
  }

  const sigBytes = crypto.sign(null, Buffer.from(signatureBase, "utf8"), keyObj);
  const signatureInput = `sig1=${sigParams}`;
  const signature = `sig1=:${sigBytes.toString("base64")}:`;

  const out = {
    "Signature-Input": signatureInput,
    Signature: signature
  };
  const formattedAgent = formatSignatureAgent(signatureAgent);
  if (formattedAgent) {
    out["Signature-Agent"] = formattedAgent;
  }

  Object.defineProperties(out, {
    headers: { value: { ...out }, enumerable: false },
    signatureInput: { value: signatureInput, enumerable: false },
    signature: { value: signature, enumerable: false },
    signatureBase: { value: signatureBase, enumerable: false },
    created: { value: createdSec, enumerable: false }
  });

  return out;
}

function isPowRequiredProblem(res, problem) {
  if (!res || res.status !== 403 || !problem || typeof problem !== "object") {
    return false;
  }
  if (problem.type === PROBLEM_TYPE_POW_REQUIRED) {
    return true;
  }
  return typeof problem.issue_url === "string" && problem.issue_url.trim().length > 0;
}

/**
 * Wraps `fetch` with WordYeah Agent Passport injection, RFC 9421 Ed25519 signing,
 * and automatic single-retry PoW resolution on HTTP 403 `application/problem+json`
 * (`https://wuyan.org/probs/pow-required` or `issue_url`).
 */
export function createAgentFetch(options = {}) {
  const fetchImpl = options.fetch || globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new TypeError("A fetch implementation is required (Node.js 18+ global fetch or options.fetch)");
  }

  const {
    agentPassport,
    rfc9421,
    sitekey: defaultSitekey = "",
    provider: defaultProvider = "",
    action: defaultAction = "",
    issueUrl: fallbackIssueUrl = "/v1/public/challenge/issue",
    autoSolvePoW = true
  } = options;

  return async function agentFetch(input, init = {}) {
    let targetUrl;
    let method;
    const baseHeaders = new Headers();
    let reusableBody = init.body;
    const restInit = { ...init };
    delete restInit.headers;
    delete restInit.body;
    delete restInit.method;

    if (typeof Request !== "undefined" && input instanceof Request) {
      targetUrl = input.url;
      method = init.method || input.method || "GET";
      input.headers.forEach((v, k) => baseHeaders.set(k, v));
      if (init.headers) {
        new Headers(init.headers).forEach((v, k) => baseHeaders.set(k, v));
      }
      if (reusableBody === undefined && input.body !== null && method !== "GET" && method !== "HEAD") {
        reusableBody = Buffer.from(await input.clone().arrayBuffer());
      }
    } else {
      targetUrl = input instanceof URL ? input.toString() : String(input);
      method = init.method || "GET";
      if (init.headers) {
        new Headers(init.headers).forEach((v, k) => baseHeaders.set(k, v));
      }
    }

    const sendOnce = async (extraHeaders) => {
      const headers = new Headers(baseHeaders);
      if (agentPassport) {
        const passVal = typeof agentPassport === "function" ? await agentPassport() : agentPassport;
        if (passVal && !headers.has(HEADER_AGENT_PASS)) {
          headers.set(HEADER_AGENT_PASS, String(passVal).trim());
        }
      }
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) {
          if (v !== undefined && v !== null) headers.set(k, String(v));
        }
      }
      if (rfc9421 && rfc9421.keyId && rfc9421.privateKeyPem) {
        const sigHeaders = signRFC9421Request({
          method,
          url: targetUrl,
          keyId: rfc9421.keyId,
          privateKeyPem: rfc9421.privateKeyPem,
          signatureAgent: rfc9421.signatureAgent
        });
        for (const [k, v] of Object.entries(sigHeaders)) {
          headers.set(k, v);
        }
      }
      const reqInit = { ...restInit, method, headers };
      if (reusableBody !== undefined) {
        reqInit.body = reusableBody;
      }
      return fetchImpl(targetUrl, reqInit);
    };

    const initialRes = await sendOnce(null);
    if (autoSolvePoW === false || initialRes.status !== 403) {
      return initialRes;
    }

    const contentType = String(initialRes.headers.get("content-type") || "").toLowerCase();
    if (!contentType.includes("application/problem+json")) {
      return initialRes;
    }

    let problem = null;
    try {
      problem = await initialRes.clone().json();
    } catch {
      return initialRes;
    }

    if (!isPowRequiredProblem(initialRes, problem)) {
      return initialRes;
    }

    const rawIssue =
      (typeof problem.issue_url === "string" && problem.issue_url.trim()) || fallbackIssueUrl;
    const resolvedIssueUrl = new URL(rawIssue, targetUrl).toString();

    const issuePayload = {};
    const sk = problem.sitekey || defaultSitekey;
    const prov = problem.provider || defaultProvider;
    const act = problem.action || defaultAction;
    if (sk) issuePayload.sitekey = String(sk);
    if (prov) issuePayload.provider = String(prov);
    if (act) issuePayload.action = String(act);

    const issueHeaders = new Headers({ "Content-Type": "application/json", Accept: "application/json" });
    if (rfc9421 && rfc9421.keyId && rfc9421.privateKeyPem) {
      const issueSig = signRFC9421Request({
        method: "POST",
        url: resolvedIssueUrl,
        keyId: rfc9421.keyId,
        privateKeyPem: rfc9421.privateKeyPem,
        signatureAgent: rfc9421.signatureAgent
      });
      for (const [k, v] of Object.entries(issueSig)) {
        issueHeaders.set(k, v);
      }
    }

    const issueRes = await fetchImpl(resolvedIssueUrl, {
      method: "POST",
      headers: issueHeaders,
      body: JSON.stringify(issuePayload)
    });
    if (!issueRes.ok) {
      throw new Error(`WordYeah PoW challenge issue request failed with HTTP ${issueRes.status}`);
    }

    const issuedJson = await issueRes.json();
    const solved = solveWordYeahPoW(issuedJson);

    // Strictly 1 retry with solved token attached; never recurse.
    return sendOnce({ [HEADER_CAPTCHA_TOKEN]: solved.token });
  };
}
