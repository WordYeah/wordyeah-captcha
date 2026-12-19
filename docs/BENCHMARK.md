# WordYeah Captcha Benchmarks (`v0.9.4`)

All benchmarks are reproducible with zero external dependencies using `bench/benchmark.mjs` (Node.js 20+) and `bench/repro.sh`.

## 1. Frontend Widget Size Budget

Measured on `v0.9.4` (`node web/verify-widget.mjs` & `gzip`):

| Asset | Raw Bytes | Gzip (`-6` / `-9`) | Published Metric |
| :--- | ---: | ---: | :--- |
| `web/wordyeah-challenge.min.js` | `12,354 B` | `5,818 B` | **`12.1 KB (minified)` / `5.7 KB (gzip)`** |
| `web/wordyeah-challenge.js` | `16,847 B` | `6,542 B` / `6,530 B` | Unminified readable source |

## 2. Offline SHA-256 PoW Solve Latency

Measured locally with `node bench/benchmark.mjs --offline-pow` (Node.js `v22.17.1`, Apple M3 Ultra, 28 cores, `darwin/arm64`, single-threaded Node.js `crypto.createHash("sha256")`):

| `maxnumber` | Samples | Mean | P50 | P95 | P99 | Hash Rate |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 50,000 | 15 | 15.10 ms | 13.54 ms | 28.69 ms | 28.69 ms | 1,656,129 H/s |
| 200,000 | 15 | 62.88 ms | 66.69 ms | 129.50 ms | 129.50 ms | 1,590,377 H/s |
| 500,000 | 15 | 153.98 ms | 151.33 ms | 288.20 ms | 288.20 ms | 1,623,576 H/s |

Note: Browser Web Crypto (`crypto.subtle.digest`) runs asynchronously with per-call IPC overhead, so browser solve times are typically 80 ms to 350 ms for `maxnumber=50000` depending on device CPU. Running inside the widget's inline Blob Web Worker pool (1..4 workers for `wordyeah-pow-v2`) keeps the browser main thread responsive even during escalated tiers.

### Reproduce Offline PoW Benchmark

```bash
node bench/benchmark.mjs --offline-pow
# Optional: increase sample count or emit JSON
node bench/benchmark.mjs --offline-pow --samples 50 --json
```

## 3. Live Go Server HTTP Throughput & Latency

Measured locally against the compiled static Go binary (`CGO_ENABLED=0`) with `bench/benchmark.mjs` (`Node.js v23.11.0`, Apple M3 Ultra, 28 cores, `darwin/arm64`, ALTCHA `maxnumber=50000`, 5s sustained per phase):

| Phase | Concurrency | Store Mode | QPS | P50 | P95 | Replay Rejection |
| :--- | ---: | :--- | ---: | ---: | ---: | :--- |
| Issue (`POST /v1/public/challenge/issue`) | 8 | File journal | 15,365.8 | 0.39 ms | 1.55 ms | N/A |
| Verify (`POST /v1/siteverify` RTT) | 8 | File journal | 74.1 | 53.67 ms | 106.77 ms | PASS (`timeout-or-duplicate`) |
| E2E (Issue + Solve + Verify) | 8 | File journal | 74.1 | 106.33 ms | 190.71 ms | PASS (`timeout-or-duplicate`) |
| Issue (`POST /v1/public/challenge/issue`) | 16 | Memory | 15,064.4 | 0.82 ms | 2.45 ms | N/A |
| Verify (`POST /v1/siteverify` RTT) | 16 | Memory | 73.8 | 100.80 ms | 205.15 ms | PASS (`timeout-or-duplicate`) |
| E2E (Issue + Solve + Verify) | 16 | Memory | 73.8 | 212.67 ms | 277.31 ms | PASS (`timeout-or-duplicate`) |
| Issue (`POST /v1/public/challenge/issue`) | 32 | Redis 7 | 14,961.2 | 1.77 ms | 3.72 ms | N/A |
| Verify (`POST /v1/siteverify` RTT) | 32 | Redis 7 | 75.3 | 206.36 ms | 397.86 ms | PASS (`timeout-or-duplicate`) |
| E2E (Issue + Solve + Verify) | 32 | Redis 7 | 75.3 | 427.79 ms | 510.61 ms | PASS (`timeout-or-duplicate`) |

On a 4-core Linux `x86_64` host (`DURATION_SEC=5 bash bench/repro.sh`), standalone server-only microbenchmarks achieve `~31,509 req/s` on `/v1/public/challenge/issue`, `~29,736 req/s` on `wordyeah-pow-v2` verification, and `~25,810 req/s` on Redis-backed `/v1/siteverify` within `11.7-14.1 MB` RSS.

### Reproduce Live Server Benchmark

1. Start `wordyeah-captcha` listening on `127.0.0.1:18765` with a test sitekey (`demo-sitekey` / `demo-secret`) allowing `https://your-site.org`.
2. Run the benchmark suite:

```bash
node bench/benchmark.mjs \
  --url http://127.0.0.1:18765 \
  --sitekey demo-sitekey \
  --secret demo-secret \
  --origin https://your-site.org \
  --concurrency 8 \
  --duration 10
```

3. Confirm the output reports `Replay Rejection Check: PASS` with `error-codes: ["timeout-or-duplicate"]`.
