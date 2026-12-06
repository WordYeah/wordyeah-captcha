#!/usr/bin/env bash
# WordYeah Captcha v0.9.0 Reproducible End-to-End Benchmark Harness
# Zero-modification standalone runner for Linux and macOS.
#
# Environment Variables:
#   GOMAXPROCS    Go runtime max OS threads for server (default: 4)
#   PORT          Local TCP port; tries 18099 if unset, else picks a random free port
#   CONCURRENCY   Concurrent HTTP benchmark workers (default: 64)
#   DURATION_SEC  Duration in seconds per live HTTP benchmark phase (default: 5)
#   SKIP_REDIS    Set to 1/true to force local FileStore; unset/auto probes 127.0.0.1:6379

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

export GOMAXPROCS="${GOMAXPROCS:-4}"
CONCURRENCY="${CONCURRENCY:-64}"
DURATION_SEC="${DURATION_SEC:-5}"
SKIP_REDIS_RAW="${SKIP_REDIS:-auto}"
REDIS_HOST="${REDIS_HOST:-127.0.0.1}"
REDIS_PORT="${REDIS_PORT:-6379}"

for cmd in go node ps awk; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "ERROR: required command '${cmd}' not found in PATH." >&2
    exit 1
  fi
done

BASE_TMP="${TMPDIR:-/tmp}"
BASE_TMP="${BASE_TMP%/}"
BENCH_WORK_DIR="$(mktemp -d "${BASE_TMP}/wy-bench.XXXXXX")"
export TMPDIR="${BENCH_WORK_DIR}"

SERVER_PID=""
SAMPLER_PID=""

cleanup() {
  local exit_code=$?
  set +e
  if [[ -n "${SAMPLER_PID}" ]]; then
    kill "${SAMPLER_PID}" >/dev/null 2>&1 || true
    wait "${SAMPLER_PID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${SERVER_PID}" ]]; then
    kill -TERM "${SERVER_PID}" >/dev/null 2>&1 || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      if ! kill -0 "${SERVER_PID}" >/dev/null 2>&1; then
        break
      fi
      sleep 0.1
    done
    kill -KILL "${SERVER_PID}" >/dev/null 2>&1 || true
    wait "${SERVER_PID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${BENCH_WORK_DIR}" && -d "${BENCH_WORK_DIR}" ]]; then
    rm -rf "${BENCH_WORK_DIR}"
  fi
  exit "${exit_code}"
}
trap cleanup EXIT INT TERM

pick_port() {
  if [[ -n "${PORT:-}" ]]; then
    echo "${PORT}"
    return 0
  fi
  node -e '
    const net = require("node:net");
    function tryBind(port, fallback) {
      const srv = net.createServer();
      srv.unref();
      srv.on("error", () => {
        if (fallback) tryBind(0, false);
        else process.exit(1);
      });
      srv.listen(port, "127.0.0.1", () => {
        const chosen = srv.address().port;
        srv.close(() => console.log(chosen));
      });
    }
    tryBind(18099, true);
  '
}

probe_redis() {
  local mode
  mode="$(printf '%s' "${SKIP_REDIS_RAW}" | tr '[:upper:]' '[:lower:]')"
  if [[ "${mode}" == "1" || "${mode}" == "true" || "${mode}" == "yes" || "${mode}" == "on" ]]; then
    echo "disabled_by_env"
    return 0
  fi
  if node -e '
    const net = require("node:net");
    const host = process.argv[1];
    const port = Number(process.argv[2]);
    const sock = net.createConnection({ host, port });
    const timer = setTimeout(() => { sock.destroy(); process.exit(1); }, 400);
    sock.on("connect", () => { sock.write("PING\r\n"); });
    sock.on("data", (buf) => {
      clearTimeout(timer);
      const ok = buf.toString("utf8").startsWith("+PONG");
      sock.end();
      process.exit(ok ? 0 : 1);
    });
    sock.on("error", () => { clearTimeout(timer); process.exit(1); });
  ' "${REDIS_HOST}" "${REDIS_PORT}" >/dev/null 2>&1; then
    echo "redis_active"
  else
    echo "redis_unavailable"
  fi
}

read_rss_kb() {
  local pid="$1"
  local val
  val="$(ps -o rss= -p "${pid}" 2>/dev/null | awk '{print $1}' || true)"
  if [[ "${val}" =~ ^[0-9]+$ ]]; then
    echo "${val}"
  else
    echo "0"
  fi
}

SELECTED_PORT="$(pick_port)"
REDIS_STATE="$(probe_redis)"

REDIS_ADDR_CFG=""
STORE_LABEL="file-journal (local temporary store)"
if [[ "${REDIS_STATE}" == "redis_active" ]]; then
  REDIS_ADDR_CFG="${REDIS_HOST}:${REDIS_PORT}"
  STORE_LABEL="redis (${REDIS_ADDR_CFG}) + file fallback"
elif [[ "${REDIS_STATE}" == "disabled_by_env" ]]; then
  STORE_LABEL="file-journal (SKIP_REDIS=${SKIP_REDIS_RAW})"
else
  STORE_LABEL="file-journal (127.0.0.1:${REDIS_PORT} not detected)"
fi

cd "${REPO_ROOT}"
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${TMPDIR}/wy-bench" ./cmd/wordyeah-captcha
BIN_BYTES="$(wc -c < "${TMPDIR}/wy-bench" | awk '{print $1}')"

CFG_FILE="${TMPDIR}/bench-config.yaml"
STORE_FILE="${TMPDIR}/replay.journal"
SERVER_LOG="${TMPDIR}/server.log"
RSS_LOG="${TMPDIR}/rss-samples.txt"
OFFLINE_JSON="${TMPDIR}/offline.json"
LIVE_JSON="${TMPDIR}/live.json"

cat > "${CFG_FILE}" <<EOF
bind: "127.0.0.1:${SELECTED_PORT}"
hmac_secret: "wy-repro-bench-hmac-secret-32bytes-2026"
hmac_previous_secrets: []
trusted_proxies:
  - "127.0.0.1"
  - "::1"
ip_whitelist:
  - "127.0.0.1"
  - "::1"
store_path: "${STORE_FILE}"
redis_addr: "${REDIS_ADDR_CFG}"
redis_db: 0
widget_path: ""

sitekeys:
  - sitekey: "demo-sitekey"
    secret: "demo-secret"
    enabled: true
    provider: "altcha-sha256-v1"
    allowed_origins:
      - "https://captcha.example.com"
    maxnumber: 50000
    difficulty: 4
    ttl_seconds: 300
    rate_limit_per_minute: 10000000
EOF

"${TMPDIR}/wy-bench" -config "${CFG_FILE}" >"${SERVER_LOG}" 2>&1 &
SERVER_PID=$!

READY=0
for _ in $(seq 1 50); do
  if ! kill -0 "${SERVER_PID}" >/dev/null 2>&1; then
    echo "ERROR: wordyeah-captcha exited prematurely during startup. Server log:" >&2
    cat "${SERVER_LOG}" >&2 || true
    exit 1
  fi
  if "${TMPDIR}/wy-bench" -config "${CFG_FILE}" -healthcheck >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.1
done

if [[ "${READY}" -ne 1 ]]; then
  echo "ERROR: timed out waiting for http://127.0.0.1:${SELECTED_PORT}/healthz. Server log:" >&2
  cat "${SERVER_LOG}" >&2 || true
  exit 1
fi

IDLE_RSS_KB="$(read_rss_kb "${SERVER_PID}")"
echo "${IDLE_RSS_KB}" > "${RSS_LOG}"

(
  while kill -0 "${SERVER_PID}" >/dev/null 2>&1; do
    ps -o rss= -p "${SERVER_PID}" 2>/dev/null | awk '{if ($1 ~ /^[0-9]+$/) print $1}' >> "${RSS_LOG}" || true
    sleep 0.2
  done
) &
SAMPLER_PID=$!

node "${REPO_ROOT}/bench/benchmark.mjs" \
  --offline-pow \
  --samples 10 \
  --json > "${OFFLINE_JSON}"

node "${REPO_ROOT}/bench/benchmark.mjs" \
  --url "http://127.0.0.1:${SELECTED_PORT}" \
  --sitekey "demo-sitekey" \
  --secret "demo-secret" \
  --origin "https://captcha.example.com" \
  --concurrency "${CONCURRENCY}" \
  --duration "${DURATION_SEC}" \
  --json > "${LIVE_JSON}"

POST_RSS_KB="$(read_rss_kb "${SERVER_PID}")"
echo "${POST_RSS_KB}" >> "${RSS_LOG}"

if [[ -n "${SAMPLER_PID}" ]]; then
  kill "${SAMPLER_PID}" >/dev/null 2>&1 || true
  wait "${SAMPLER_PID}" >/dev/null 2>&1 || true
  SAMPLER_PID=""
fi

PEAK_RSS_KB="$(awk 'BEGIN{m=0} /^[0-9]+$/ {if ($1>m) m=$1} END{print m}' "${RSS_LOG}")"
GO_VER="$(go version | awk '{print $3 " (" $4 ")"}')"

node - "${OFFLINE_JSON}" "${LIVE_JSON}" "${GO_VER}" "${GOMAXPROCS}" "${SELECTED_PORT}" "${STORE_LABEL}" "${BIN_BYTES}" "${IDLE_RSS_KB}" "${PEAK_RSS_KB}" "${POST_RSS_KB}" <<'NODE_REPORT'
const fs = require("node:fs");

const [
  offlinePath,
  livePath,
  goVer,
  gomaxprocs,
  port,
  storeLabel,
  binBytesRaw,
  idleRssKbRaw,
  peakRssKbRaw,
  postRssKbRaw
] = process.argv.slice(2);

const offline = JSON.parse(fs.readFileSync(offlinePath, "utf8"));
const live = JSON.parse(fs.readFileSync(livePath, "utf8"));

const fmtMiB = (kb) => `${(Number(kb) / 1024).toFixed(2)} MiB`;
const fmtBinMiB = (b) => `${(Number(b) / (1024 * 1024)).toFixed(2)} MiB`;
const fmtMs = (v) => (typeof v === "number" && Number.isFinite(v) ? `${v.toFixed(2)} ms` : "N/A");

const env = live.env || offline.env || {};
const iss = live.issue;
const e2e = live.e2e;

console.log("## WordYeah Captcha Reproducible Benchmark Report");
console.log("");
console.log("### 1. Runtime & Resource Footprint");
console.log("");
console.log("| Metric | Value |");
console.log("| :--- | :--- |");
console.log(`| Go Toolchain | \`${goVer}\` (\`CGO_ENABLED=0\`, \`GOMAXPROCS=${gomaxprocs}\`) |`);
console.log(`| Node.js Harness | \`${env.node || process.version}\` on \`${env.platform || process.platform}/${env.arch || process.arch}\` |`);
console.log(`| Host CPU | ${env.cpu || "unknown"} (${env.cores || "?"} logical cores) |`);
console.log(`| Endpoint & Store | \`http://127.0.0.1:${port}\` / \`${storeLabel}\` |`);
console.log(`| Static Binary Size | ${fmtBinMiB(binBytesRaw)} (${Number(binBytesRaw).toLocaleString("en-US")} B) |`);
console.log(`| Server RSS (Idle / Peak / Post-Load) | **${fmtMiB(idleRssKbRaw)}** / **${fmtMiB(peakRssKbRaw)}** / **${fmtMiB(postRssKbRaw)}** |`);
console.log("");
console.log("### 2. Live HTTP Throughput & Latency");
console.log("");
console.log("| Phase | Concurrency | OK | Errors | Throughput (QPS) | P50 | P95 | P99 | Peak RSS |");
console.log("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
console.log(
  `| Issue (\`POST /v1/public/challenge/issue\`) | ${iss.concurrency} | ${iss.ok} | ${iss.errors} | **${iss.qps.toFixed(1)}** | ${fmtMs(iss.p50_ms)} | ${fmtMs(iss.p95_ms)} | ${fmtMs(iss.p99_ms)} | ${fmtMiB(peakRssKbRaw)} |`
);
console.log(
  `| Verify (\`POST /v1/siteverify\` RTT)* | ${e2e.concurrency} | ${e2e.ok} | ${e2e.errors} | **${e2e.qps.toFixed(1)}** | ${fmtMs(e2e.verify_p50_ms)} | ${fmtMs(e2e.verify_p95_ms)} | ${fmtMs(e2e.verify_p99_ms)} | ${fmtMiB(peakRssKbRaw)} |`
);
console.log(
  `| E2E (Issue + SHA-256 Solve + Verify)* | ${e2e.concurrency} | ${e2e.ok} | ${e2e.errors} | **${e2e.qps.toFixed(1)}** | ${fmtMs(e2e.e2e_p50_ms)} | ${fmtMs(e2e.e2e_p95_ms)} | ${fmtMs(e2e.e2e_p99_ms)} | ${fmtMiB(peakRssKbRaw)} |`
);
console.log("");
console.log(
  `- Replay Rejection Gate: **${e2e.replay_rejected ? "PASS" : "FAIL"}** (\`error-codes\`: \`${JSON.stringify(e2e.replay_error_codes || [])}\`)`
);
console.log(
  "- *Note: E2E workers run synchronous SHA-256 PoW solving in the single-process Node.js harness; `bench/benchmark.mjs` emits P50/P95 for Verify/E2E and P50/P95/P99 for Issue and Offline PoW.*"
);
console.log("");
console.log("### 3. Offline SHA-256 PoW Solve Latency (`altcha-sha256-v1`)");
console.log("");
console.log("| `maxnumber` | Samples | Mean | P50 | P95 | P99 | Hash Rate |");
console.log("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
for (const r of offline.results || []) {
  console.log(
    `| ${Number(r.maxnumber).toLocaleString("en-US")} | ${r.samples} | ${fmtMs(r.mean_ms)} | ${fmtMs(r.p50_ms)} | ${fmtMs(r.p95_ms)} | ${fmtMs(r.p99_ms)} | ${Number(r.hashes_per_sec).toLocaleString("en-US")} H/s |`
  );
}

if (!iss.ok || iss.errors > 0 || !e2e.ok || e2e.errors > 0 || !e2e.replay_rejected) {
  console.error("ERROR: benchmark verification gate failed (non-zero HTTP errors or replay gate failure).");
  process.exit(1);
}
NODE_REPORT
