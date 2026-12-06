import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import test from "node:test";

import {
  HEADER_AGENT_PASS,
  HEADER_CAPTCHA_TOKEN,
  PROBLEM_TYPE_POW_REQUIRED,
  createAgentFetch,
  signRFC9421Request,
  solveWordYeahPoW
} from "./index.mjs";

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

function hmacHex(secret, msg) {
  return crypto.createHmac("sha256", secret).update(msg, "utf8").digest("hex");
}

function issueTestPowV2(secret, sitekey = "wy_pk_agent_test", solutions = [19, 84, 3, 211], submax = 400) {
  const expires = Math.floor(Date.now() / 1000) + 300;
  const count = solutions.length;
  const salt = `${crypto.randomBytes(16).toString("hex")}?expires=${expires}&sitekey=${sitekey}&count=${count}&submax=${submax}`;
  const challenges = solutions.map((sol, idx) => sha256Hex(`${salt}:${idx}:${sol}`));
  const signature = hmacHex(secret, `${salt}|${challenges.join(",")}`);
  return {
    challenge_id: signature,
    provider: "wordyeah-pow-v2",
    expires_at: expires,
    challenge: {
      algorithm: "SHA-256",
      version: 2,
      salt,
      count,
      submax,
      challenges,
      signature
    }
  };
}

function issueTestAltcha(secret, sitekey = "wy_pk_altcha_test", answer = 127, maxnumber = 500) {
  const expires = Math.floor(Date.now() / 1000) + 300;
  const salt = `${crypto.randomBytes(12).toString("hex")}?expires=${expires}&sitekey=${sitekey}&maxnumber=${maxnumber}`;
  const challenge = sha256Hex(`${salt}${answer}`);
  const signature = hmacHex(secret, challenge);
  return {
    challenge_id: challenge,
    provider: "altcha-sha256-v1",
    expires_at: expires,
    challenge: {
      algorithm: "SHA-256",
      challenge,
      maxnumber,
      salt,
      signature
    }
  };
}

test("solveWordYeahPoW solves wordyeah-pow-v2 and produces siteverify-compatible Base64 JSON", () => {
  const hmacSecret = "test-hmac-secret-v2";
  const expectedSolutions = [11, 205, 67, 319];
  const issued = issueTestPowV2(hmacSecret, "wy_pk_v2", expectedSolutions, 400);

  const res = solveWordYeahPoW(issued);
  assert.equal(res.provider, "wordyeah-pow-v2");
  assert.equal(typeof res.solveMs, "number");
  assert.ok(res.solveMs >= 0);

  const decoded = JSON.parse(Buffer.from(res.token, "base64").toString("utf8"));
  assert.equal(decoded.algorithm, "SHA-256");
  assert.equal(decoded.provider, "wordyeah-pow-v2");
  assert.equal(decoded.version, 2);
  assert.equal(decoded.count, 4);
  assert.equal(decoded.submax, 400);
  assert.equal(decoded.salt, issued.challenge.salt);
  assert.equal(decoded.signature, issued.challenge.signature);
  assert.deepEqual(decoded.solutions, expectedSolutions);
  assert.equal(decoded.solve_ms, res.solveMs);
});

test("solveWordYeahPoW solves altcha-sha256-v1 envelope and direct challenge object", () => {
  const hmacSecret = "test-hmac-secret-altcha";
  const issued = issueTestAltcha(hmacSecret, "wy_pk_altcha", 93, 300);

  const res = solveWordYeahPoW(issued);
  assert.equal(res.provider, "altcha-sha256-v1");
  assert.ok(res.solveMs >= 0);

  const decoded = JSON.parse(Buffer.from(res.token, "base64").toString("utf8"));
  assert.equal(decoded.algorithm, "SHA-256");
  assert.equal(decoded.number, 93);
  assert.equal(decoded.challenge, issued.challenge.challenge);
  assert.equal(decoded.salt, issued.challenge.salt);
  assert.equal(decoded.signature, issued.challenge.signature);

  const directRes = solveWordYeahPoW(issued.challenge);
  const directDecoded = JSON.parse(Buffer.from(directRes.token, "base64").toString("utf8"));
  assert.equal(directDecoded.number, 93);
});

test("signRFC9421Request generates byte-exact RFC 9421 Ed25519 signature base and verifies", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });

  const signed = signRFC9421Request({
    method: "post",
    url: "https://API.Example.com:8443/v1/agent/data?cursor=10",
    keyId: "agent-ed25519-k1",
    privateKeyPem,
    signatureAgent: "https://agent.wenpai.org",
    created: 1796522200
  });

  const expectedSigParams =
    '("@authority" "@method" "@path");created=1796522200;keyid="agent-ed25519-k1";alg="ed25519"';
  const expectedBase =
    '"@authority": api.example.com:8443\n' +
    '"@method": POST\n' +
    '"@path": /v1/agent/data\n' +
    `"@signature-params": ${expectedSigParams}`;

  assert.equal(signed.signatureBase, expectedBase);
  assert.equal(signed["Signature-Input"], `sig1=${expectedSigParams}`);
  assert.equal(signed["Signature-Agent"], '"https://agent.wenpai.org"');
  assert.match(signed.Signature, /^sig1=:[A-Za-z0-9+/=]+:$/);

  const b64 = signed.Signature.slice("sig1=:".length, -1);
  const sigBuf = Buffer.from(b64, "base64");
  assert.equal(sigBuf.length, 64);
  assert.equal(
    crypto.verify(null, Buffer.from(expectedBase, "utf8"), publicKey, sigBuf),
    true,
    "Ed25519 public key must verify RFC 9421 signature base"
  );
});

test("createAgentFetch injects Passport + RFC 9421 headers and auto-solves RFC 9457 pow-required once", async (t) => {
  const hmacSecret = "stub-server-hmac";
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });

  const stats = {
    protectedHits: 0,
    loopHits: 0,
    issueHits: 0,
    lastIssueBody: null
  };

  let baseUrl = "";
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const reqUrl = new URL(req.url, baseUrl);

      if (reqUrl.pathname === "/v1/public/challenge/issue") {
        stats.issueHits++;
        stats.lastIssueBody = rawBody ? JSON.parse(rawBody) : {};
        const provider = stats.lastIssueBody.provider || "wordyeah-pow-v2";
        const issued =
          provider === "altcha-sha256-v1"
            ? issueTestAltcha(hmacSecret, stats.lastIssueBody.sitekey || "wy_pk_stub", 44, 200)
            : issueTestPowV2(hmacSecret, stats.lastIssueBody.sitekey || "wy_pk_stub", [9, 77, 140, 22], 250);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(issued));
        return;
      }

      if (reqUrl.pathname === "/protected/resource") {
        stats.protectedHits++;

        // Verify Agent Passport header
        const passHdr = req.headers[HEADER_AGENT_PASS.toLowerCase()];
        if (passHdr !== "wy_ap_v1.mock_payload.mock_sig") {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "missing_passport" }));
          return;
        }

        // Verify RFC 9421 Ed25519 signature against actual incoming request
        const sigInput = String(req.headers["signature-input"] || "");
        const sigHdr = String(req.headers["signature"] || "");
        const sigAgent = String(req.headers["signature-agent"] || "");
        if (!sigInput.startsWith("sig1=") || !sigHdr.startsWith("sig1=:") || sigAgent !== '"https://agent.wenpai.org"') {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "missing_rfc9421" }));
          return;
        }
        const sigParams = sigInput.slice("sig1=".length);
        const expectedBase =
          `"@authority": ${String(req.headers.host).toLowerCase()}\n` +
          `"@method": ${req.method.toUpperCase()}\n` +
          `"@path": ${reqUrl.pathname}\n` +
          `"@signature-params": ${sigParams}`;
        const sigBytes = Buffer.from(sigHdr.slice("sig1=:".length, -1), "base64");
        if (!crypto.verify(null, Buffer.from(expectedBase, "utf8"), publicKey, sigBytes)) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "bad_rfc9421_signature" }));
          return;
        }

        // Require PoW token when absent
        const powToken = req.headers[HEADER_CAPTCHA_TOKEN.toLowerCase()];
        if (!powToken) {
          res.writeHead(403, { "Content-Type": "application/problem+json; charset=utf-8" });
          res.end(
            JSON.stringify({
              type: PROBLEM_TYPE_POW_REQUIRED,
              title: "Proof of Work Required",
              status: 403,
              sitekey: "wy_pk_stub",
              action: "agent:read_resource",
              issue_url: `${baseUrl}/v1/public/challenge/issue`
            })
          );
          return;
        }

        const decoded = JSON.parse(Buffer.from(String(powToken), "base64").toString("utf8"));
        for (let i = 0; i < decoded.count; i++) {
          const check = sha256Hex(`${decoded.salt}:${i}:${decoded.solutions[i]}`);
          if (check !== decoded.challenges[i]) {
            res.writeHead(403, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "invalid_pow" }));
            return;
          }
        }

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, echoBody: rawBody, provider: decoded.provider }));
        return;
      }

      if (reqUrl.pathname === "/protected/always-403") {
        stats.loopHits++;
        res.writeHead(403, { "Content-Type": "application/problem+json" });
        res.end(
          JSON.stringify({
            type: PROBLEM_TYPE_POW_REQUIRED,
            title: "Still Required",
            status: 403,
            sitekey: "wy_pk_loop",
            provider: "altcha-sha256-v1",
            issue_url: "/v1/public/challenge/issue"
          })
        );
        return;
      }

      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${addr.port}`;

  const agentFetch = createAgentFetch({
    agentPassport: "wy_ap_v1.mock_payload.mock_sig",
    rfc9421: {
      keyId: "agent-k1",
      privateKeyPem,
      signatureAgent: "https://agent.wenpai.org"
    }
  });

  const okRes = await agentFetch(`${baseUrl}/protected/resource`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query: "status" })
  });
  assert.equal(okRes.status, 200);
  const okBody = await okRes.json();
  assert.equal(okBody.ok, true);
  assert.equal(okBody.provider, "wordyeah-pow-v2");
  assert.equal(okBody.echoBody, JSON.stringify({ query: "status" }));
  assert.equal(stats.protectedHits, 2, "Should hit protected endpoint once, solve PoW, and retry once");
  assert.equal(stats.issueHits, 1, "Should fetch challenge from issue_url once");
  assert.equal(stats.lastIssueBody.sitekey, "wy_pk_stub");
  assert.equal(stats.lastIssueBody.action, "agent:read_resource");

  // Verify single-retry guard (never loops infinitely if upstream keeps returning 403 pow-required)
  const loopRes = await agentFetch(`${baseUrl}/protected/always-403`);
  assert.equal(loopRes.status, 403);
  assert.equal(stats.loopHits, 2, "Must retry at most 1 time and never loop");
  assert.equal(stats.issueHits, 2, "Relative issue_url with altcha-sha256-v1 must also be fetched once");
});
