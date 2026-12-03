#!/usr/bin/env node
/**
 * WordYeah Captcha Reproducible Benchmark Suite (Zero-Dependency Node.js 20+).
 *
 * Modes:
 *   1. Offline SHA-256 PoW solve benchmark across maxnumber tiers:
 *        node bench/benchmark.mjs --offline-pow
 *   2. Live HTTP benchmark against a running wordyeah-captcha server:
 *        node bench/benchmark.mjs \
 *          --url http://127.0.0.1:18765 \
 *          --sitekey demo-sitekey \
 *          --secret demo-secret \
 *          --concurrency 8 \
 *          --duration 5
 *
 * Measures:
 *   - Offline PoW: P50 / P95 / P99 / Mean solve latency for maxnumber 50k, 200k, 500k
 *   - Live Issue:  POST /v1/public/challenge/issue QPS, P50, P95, P99, error rate
 *   - Live E2E:    Issue -> SHA-256 solve -> POST /v1/siteverify QPS, P50, P95, P99
 *   - Replay Gate: Re-submitting a consumed token must return success=false
 */

import crypto from "node:crypto";
import os from "node:os";
import { performance } from "node:perf_hooks";

function parseArgs(argv) {
  const opts = {
    offlinePow: false,
    url: "http://127.0.0.1:18765",
    sitekey: "demo-sitekey",
    secret: "demo-secret",
    origin: "https://captcha.example.com",
    concurrency: 8,
    duration: 5,
    samples: 15,
    json: false
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--offline-pow") opts.offlinePow = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--url" && argv[i + 1]) opts.url = argv[++i].replace(/\/+$/, "");
    else if (a === "--sitekey" && argv[i + 1]) opts.sitekey = argv[++i];
    else if (a === "--secret" && argv[i + 1]) opts.secret = argv[++i];
    else if (a === "--origin" && argv[i + 1]) opts.origin = argv[++i];
    else if (a === "--concurrency" && argv[i + 1]) opts.concurrency = Math.max(1, Number(argv[++i]));
    else if (a === "--duration" && argv[i + 1]) opts.duration = Math.max(1, Number(argv[++i]));
    else if (a === "--samples" && argv[i + 1]) opts.samples = Math.max(3, Number(argv[++i]));
    else if (a === "--help" || a === "-h") {
      console.log([
        "WordYeah Captcha Benchmark Suite",
        "",
        "Options:",
        "  --offline-pow          Run local SHA-256 PoW latency benchmark (50k, 200k, 500k)",
        "  --samples <N>          Samples per difficulty tier for --offline-pow (default: 15)",
        "  --url <URL>            Target server URL (default: http://127.0.0.1:18765)",
        "  --sitekey <KEY>        Sitekey for live HTTP benchmark (default: demo-sitekey)",
        "  --secret <SECRET>      Secret for /v1/siteverify (default: demo-secret)",
        "  --origin <ORIGIN>      Origin header sent to issue endpoint (default: https://captcha.example.com)",
        "  --concurrency <N>      Concurrent workers for live HTTP benchmark (default: 8)",
        "  --duration <SEC>       Duration in seconds per live phase (default: 5)",
        "  --json                 Output raw JSON instead of Markdown tables"
      ].join("\n"));
      process.exit(0);
    }
  }
  return opts;
}

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function summarize(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  return {
    count: sorted.length,
    mean: sorted.length ? sum / sorted.length : 0,
    p50: percentile(sorted, 50),
    p95: percentile(sorted, 95),
    p99: percentile(sorted, 99),
    min: sorted[0] || 0,
    max: sorted[sorted.length - 1] || 0
  };
}

function fmtMs(v) {
  return `${v.toFixed(2)} ms`;
}

function solveAltchaSync(salt, targetChallenge, maxnumber) {
  const target = String(targetChallenge).toLowerCase();
  const limit = Number(maxnumber);
  for (let n = 0; n <= limit; n++) {
    if (sha256Hex(salt + String(n)) === target) {
      return n;
    }
  }
  return -1;
}

function runOfflinePow(samples) {
  const tiers = [50000, 200000, 500000];
  const results = [];

  for (const maxnumber of tiers) {
    const latencies = [];
    const iterationsList = [];

    for (let i = 0; i < samples; i++) {
      const salt = `${crypto.randomBytes(12).toString("hex")}?expires=${Math.floor(Date.now() / 1000) + 120}&sitekey=bench`;
      // Spread target solutions evenly across the range to keep small sample sizes deterministic and unbiased.
      const secretN = Math.floor(((i + 0.5) / samples) * maxnumber);
      const target = sha256Hex(salt + String(secretN));

      const t0 = performance.now();
      const found = solveAltchaSync(salt, target, maxnumber);
      const elapsed = performance.now() - t0;

      if (found !== secretN) {
        throw new Error(`PoW verification mismatch at maxnumber=${maxnumber}: expected ${secretN}, got ${found}`);
      }
      latencies.push(elapsed);
      iterationsList.push(found + 1);
    }

    const stats = summarize(latencies);
    const iterStats = summarize(iterationsList);
    results.push({
      maxnumber,
      samples,
      mean_ms: Number(stats.mean.toFixed(2)),
      p50_ms: Number(stats.p50.toFixed(2)),
      p95_ms: Number(stats.p95.toFixed(2)),
      p99_ms: Number(stats.p99.toFixed(2)),
      avg_iterations: Math.round(iterStats.mean),
      hashes_per_sec: Math.round((iterStats.mean / (stats.mean / 1000)) || 0)
    });
  }

  return results;
}

async function runLiveIssuePhase(opts) {
  const deadline = performance.now() + opts.duration * 1000;
  const latencies = [];
  let okCount = 0;
  let errCount = 0;
  const tStart = performance.now();

  async function worker() {
    while (performance.now() < deadline) {
      const t0 = performance.now();
      try {
        const res = await fetch(`${opts.url}/v1/public/challenge/issue`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Origin": opts.origin
          },
          body: JSON.stringify({ sitekey: opts.sitekey })
        });
        const elapsed = performance.now() - t0;
        if (res.ok) {
          await res.json();
          latencies.push(elapsed);
          okCount++;
        } else {
          errCount++;
        }
      } catch {
        errCount++;
      }
    }
  }

  await Promise.all(Array.from({ length: opts.concurrency }, () => worker()));
  const totalSec = (performance.now() - tStart) / 1000;
  const stats = summarize(latencies);

  return {
    phase: "issue",
    concurrency: opts.concurrency,
    duration_sec: Number(totalSec.toFixed(2)),
    ok: okCount,
    errors: errCount,
    qps: Number((okCount / totalSec).toFixed(1)),
    p50_ms: Number(stats.p50.toFixed(2)),
    p95_ms: Number(stats.p95.toFixed(2)),
    p99_ms: Number(stats.p99.toFixed(2))
  };
}

async function runLiveE2EPhase(opts) {
  const deadline = performance.now() + opts.duration * 1000;
  const totalLatencies = [];
  const verifyLatencies = [];
  let okCount = 0;
  let errCount = 0;
  let sampleConsumedToken = null;
  const tStart = performance.now();

  async function worker() {
    while (performance.now() < deadline) {
      const t0 = performance.now();
      try {
        const issueRes = await fetch(`${opts.url}/v1/public/challenge/issue`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Origin": opts.origin
          },
          body: JSON.stringify({ sitekey: opts.sitekey })
        });
        if (!issueRes.ok) {
          errCount++;
          continue;
        }
        const issued = await issueRes.json();
        const ch = issued.challenge;
        if (!ch || !ch.salt || !ch.challenge) {
          errCount++;
          continue;
        }

        const solution = solveAltchaSync(ch.salt, ch.challenge, ch.maxnumber || 50000);
        if (solution < 0) {
          errCount++;
          continue;
        }

        const token = Buffer.from(JSON.stringify({
          algorithm: ch.algorithm || "SHA-256",
          challenge: ch.challenge,
          number: solution,
          salt: ch.salt,
          signature: ch.signature
        })).toString("base64");

        const tv0 = performance.now();
        const verifyRes = await fetch(`${opts.url}/v1/siteverify`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            secret: opts.secret,
            sitekey: opts.sitekey,
            response: token,
            remoteip: "127.0.0.1"
          })
        });
        const verifyMs = performance.now() - tv0;
        const verifyData = await verifyRes.json();
        const totalMs = performance.now() - t0;

        if (verifyRes.ok && verifyData.success === true) {
          okCount++;
          verifyLatencies.push(verifyMs);
          totalLatencies.push(totalMs);
          if (!sampleConsumedToken) sampleConsumedToken = token;
        } else {
          errCount++;
        }
      } catch {
        errCount++;
      }
    }
  }

  await Promise.all(Array.from({ length: opts.concurrency }, () => worker()));
  const totalSec = (performance.now() - tStart) / 1000;
  const totalStats = summarize(totalLatencies);
  const verifyStats = summarize(verifyLatencies);

  let replayRejected = false;
  let replayErrorCodes = [];
  if (sampleConsumedToken) {
    try {
      const replayRes = await fetch(`${opts.url}/v1/siteverify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          secret: opts.secret,
          sitekey: opts.sitekey,
          response: sampleConsumedToken,
          remoteip: "127.0.0.1"
        })
      });
      const replayData = await replayRes.json();
      replayRejected = replayData.success === false;
      replayErrorCodes = replayData["error-codes"] || [];
    } catch {
      replayRejected = false;
    }
  }

  return {
    phase: "e2e_solve_and_siteverify",
    concurrency: opts.concurrency,
    duration_sec: Number(totalSec.toFixed(2)),
    ok: okCount,
    errors: errCount,
    qps: Number((okCount / totalSec).toFixed(1)),
    e2e_p50_ms: Number(totalStats.p50.toFixed(2)),
    e2e_p95_ms: Number(totalStats.p95.toFixed(2)),
    verify_p50_ms: Number(verifyStats.p50.toFixed(2)),
    verify_p95_ms: Number(verifyStats.p95.toFixed(2)),
    replay_rejected: replayRejected,
    replay_error_codes: replayErrorCodes
  };
}

function printOfflineMarkdown(envInfo, rows) {
  console.log("### Environment");
  console.log(`- Runtime: Node.js ${envInfo.node}`);
  console.log(`- CPU: ${envInfo.cpu} (${envInfo.cores} cores, ${envInfo.platform}/${envInfo.arch})`);
  console.log("");
  console.log("### Offline SHA-256 PoW Solve Latency (ALTCHA `altcha-sha256-v1`)");
  console.log("");
  console.log("| maxnumber | Samples | Mean | P50 | P95 | P99 | Hash Rate |");
  console.log("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
  for (const r of rows) {
    console.log(`| ${r.maxnumber.toLocaleString("en-US")} | ${r.samples} | ${fmtMs(r.mean_ms)} | ${fmtMs(r.p50_ms)} | ${fmtMs(r.p95_ms)} | ${fmtMs(r.p99_ms)} | ${r.hashes_per_sec.toLocaleString("en-US")} H/s |`);
  }
}

function printLiveMarkdown(envInfo, issueRes, e2eRes) {
  console.log("### Environment");
  console.log(`- Runtime: Node.js ${envInfo.node}`);
  console.log(`- CPU: ${envInfo.cpu} (${envInfo.cores} cores, ${envInfo.platform}/${envInfo.arch})`);
  console.log("");
  console.log("### Live Server Throughput & Latency");
  console.log("");
  console.log("| Phase | Concurrency | OK | Errors | QPS | P50 | P95 |");
  console.log("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |");
  console.log(`| Issue (\`/v1/public/challenge/issue\`) | ${issueRes.concurrency} | ${issueRes.ok} | ${issueRes.errors} | ${issueRes.qps} | ${fmtMs(issueRes.p50_ms)} | ${fmtMs(issueRes.p95_ms)} |`);
  console.log(`| Verify (\`/v1/siteverify\` RTT) | ${e2eRes.concurrency} | ${e2eRes.ok} | ${e2eRes.errors} | ${e2eRes.qps} | ${fmtMs(e2eRes.verify_p50_ms)} | ${fmtMs(e2eRes.verify_p95_ms)} |`);
  console.log(`| E2E (Issue + Solve + Verify) | ${e2eRes.concurrency} | ${e2eRes.ok} | ${e2eRes.errors} | ${e2eRes.qps} | ${fmtMs(e2eRes.e2e_p50_ms)} | ${fmtMs(e2eRes.e2e_p95_ms)} |`);
  console.log("");
  console.log(`- Replay Rejection Check: **${e2eRes.replay_rejected ? "PASS" : "FAIL"}** (\`error-codes\`: ${JSON.stringify(e2eRes.replay_error_codes)})`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const cpus = os.cpus() || [];
  const envInfo = {
    node: process.version,
    platform: os.platform(),
    arch: os.arch(),
    cores: cpus.length,
    cpu: cpus[0] ? cpus[0].model.trim() : "unknown"
  };

  if (opts.offlinePow) {
    const rows = runOfflinePow(opts.samples);
    if (opts.json) {
      console.log(JSON.stringify({ mode: "offline-pow", env: envInfo, results: rows }, null, 2));
    } else {
      printOfflineMarkdown(envInfo, rows);
    }
    return;
  }

  const issueRes = await runLiveIssuePhase(opts);
  const e2eRes = await runLiveE2EPhase(opts);
  if (opts.json) {
    console.log(JSON.stringify({ mode: "live-http", env: envInfo, issue: issueRes, e2e: e2eRes }, null, 2));
  } else {
    printLiveMarkdown(envInfo, issueRes, e2eRes);
  }

  if (!e2eRes.replay_rejected && e2eRes.ok > 0) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
