# WordYeah Captcha Benchmarks

All benchmarks are reproducible with zero external dependencies using `bench/benchmark.mjs` (Node.js 20+).

## 1. Offline SHA-256 PoW Solve Latency

Measured locally with `node bench/benchmark.mjs --offline-pow` (Node.js `v22.17.1`, Apple M3 Ultra, 28 cores, `darwin/arm64`, single-threaded Node.js `crypto.createHash("sha256")`):

| `maxnumber` | Samples | Mean | P50 | P95 | P99 | Hash Rate |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 50,000 | 15 | 15.10 ms | 13.54 ms | 28.69 ms | 28.69 ms | 1,656,129 H/s |
| 200,000 | 15 | 62.88 ms | 66.69 ms | 129.50 ms | 129.50 ms | 1,590,377 H/s |
| 500,000 | 15 | 153.98 ms | 151.33 ms | 288.20 ms | 288.20 ms | 1,623,576 H/s |

Note: Browser Web Crypto (`crypto.subtle.digest`) runs asynchronously with per-call IPC overhead, so browser solve times are typically higher than native Node.js OpenSSL SHA-256 (often 80 ms to 350 ms for `maxnumber=50000` depending on device CPU). Running inside the widget's inline Blob Web Worker keeps the browser main thread responsive during higher difficulty tiers.

### Reproduce Offline PoW Benchmark

```bash
node bench/benchmark.mjs --offline-pow
# Optional: increase sample count or emit JSON
node bench/benchmark.mjs --offline-pow --samples 50 --json
```

## 2. Live Go Server HTTP Throughput & Latency

Live HTTP numbers against the compiled Go binary (`wordyeah-captcha`) will be populated after the server binary is assembled and benchmarked on target hardware.

| Phase | Concurrency | Store Mode | QPS | P50 | P95 | Replay Rejection |
| :--- | ---: | :--- | ---: | ---: | ---: | :--- |
| Issue (`POST /v1/public/challenge/issue`) | 8 | File journal | Pending live run | Pending live run | Pending live run | N/A |
| Verify (`POST /v1/siteverify` RTT) | 8 | File journal | Pending live run | Pending live run | Pending live run | Pending live run |
| E2E (Issue + Solve + Verify) | 8 | File journal | Pending live run | Pending live run | Pending live run | Pending live run |
| Issue (`POST /v1/public/challenge/issue`) | 32 | Redis | Pending live run | Pending live run | Pending live run | N/A |
| Verify (`POST /v1/siteverify` RTT) | 32 | Redis | Pending live run | Pending live run | Pending live run | Pending live run |

### Reproduce Live Server Benchmark

1. Start `wordyeah-captcha` listening on `127.0.0.1:18765` with a test sitekey (`demo-sitekey` / `demo-secret`) allowing `https://captcha.example.com`.
2. Run the benchmark suite:

```bash
node bench/benchmark.mjs \
  --url http://127.0.0.1:18765 \
  --sitekey demo-sitekey \
  --secret demo-secret \
  --origin https://captcha.example.com \
  --concurrency 8 \
  --duration 10
```

3. Verify the output reports `Replay Rejection Check: PASS` with `error-codes: ["timeout-or-duplicate"]`.
