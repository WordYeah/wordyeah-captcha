#!/usr/bin/env bash
# WordYeah install.sh 全量端到端自动化测试套件
# 使用本地内联 Python ThreadingHTTPServer 模拟双源 Release 站点，零外网依赖

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SH="$(cd "${SCRIPT_DIR}/.." && pwd)/install.sh"

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
TEST_ROOT="$(mktemp -d "${TMP_BASE}/wy-install-e2e.XXXXXX")"
SERVER_PIDS=()

cleanup() {
    local pid
    for pid in "${SERVER_PIDS[@]:-}"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    if [ -n "$TEST_ROOT" ] && [ -d "$TEST_ROOT" ]; then
        chmod -R u+w "$TEST_ROOT" 2>/dev/null || true
        rm -rf "$TEST_ROOT"
    fi
}
trap cleanup EXIT INT TERM

pass() {
    printf '[PASS] %s\n' "$*"
}

fail() {
    printf '[FAIL] %s\n' "$*" >&2
    exit 1
}

assert_eq() {
    local expected="$1"
    local actual="$2"
    local msg="$3"
    if [ "$expected" != "$actual" ]; then
        fail "${msg}: 期望 '${expected}', 实际 '${actual}'"
    fi
}

assert_contains() {
    local haystack="$1"
    local needle="$2"
    local msg="$3"
    if [[ "$haystack" != *"$needle"* ]]; then
        fail "${msg}: 输出中未包含 '${needle}'\n实际输出:\n${haystack}"
    fi
}

compute_sha256() {
    local f="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$f" | awk '{print tolower($1)}'
    else
        shasum -a 256 "$f" | awk '{print tolower($1)}'
    fi
}

detect_host_target() {
    local os arch
    case "$(uname -s)" in
        Linux) os="linux" ;;
        Darwin) os="darwin" ;;
        *) fail "测试不支持当前系统: $(uname -s)" ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *) fail "测试不支持当前架构: $(uname -m)" ;;
    esac
    HOST_OS="$os"
    HOST_ARCH="$arch"
}

make_mock_binary() {
    local out_path="$1"
    local bin_name="$2"
    local ver="$3"
    mkdir -p "$(dirname "$out_path")"
    cat > "$out_path" <<EOF
#!/bin/sh
if [ "\${1:-}" = "-version" ] || [ "\${1:-}" = "--version" ]; then
    printf '%s %s (%s/%s)\n' "${bin_name}" "${ver}" "${HOST_OS}" "${HOST_ARCH}"
    exit 0
fi
if [ "\${1:-}" = "-check-config" ]; then
    printf 'config ok\n'
    exit 0
fi
printf '%s %s running\n' "${bin_name}" "${ver}"
EOF
    chmod 0755 "$out_path"
}

seed_release_dir() {
    local mirror_root="$1"
    local repo="$2"
    local ver="$3"
    local bin_name="$4"
    local rel_dir="${mirror_root}/wordyeah/${repo}/releases/download/${ver}"
    local asset_name="${bin_name}-${ver}-${HOST_OS}-${HOST_ARCH}"
    mkdir -p "$rel_dir"
    make_mock_binary "${rel_dir}/${asset_name}" "$bin_name" "$ver"
    local sum
    sum="$(compute_sha256 "${rel_dir}/${asset_name}")"
    printf '%s  %s\n' "$sum" "$asset_name" > "${rel_dir}/SHA256SUMS.txt"
}

start_mock_server() {
    local serve_dir="$1"
    local mode="${2:-200}"
    local port_file
    port_file="$(mktemp "${TEST_ROOT}/port.XXXXXX")"
    rm -f "$port_file"

    python3 - "$serve_dir" "$mode" "$port_file" >/dev/null 2>&1 <<'PY' &
import http.server
import os
import socketserver
import sys

serve_dir = sys.argv[1]
mode = sys.argv[2]
port_file = sys.argv[3]

class ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=serve_dir, **kwargs)

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if mode == "503":
            self.send_response(503)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Service Unavailable\n")
            return
        super().do_GET()

    def do_HEAD(self):
        if mode == "503":
            self.send_response(503)
            self.end_headers()
            return
        super().do_HEAD()

httpd = ThreadedServer(("127.0.0.1", 0), Handler)
port = httpd.server_address[1]
tmp_path = port_file + ".tmp"
with open(tmp_path, "w", encoding="utf-8") as fh:
    fh.write(str(port))
os.replace(tmp_path, port_file)
httpd.serve_forever()
PY
    local pid=$!
    SERVER_PIDS+=("$pid")

    local waited=0
    while [ ! -s "$port_file" ]; do
        sleep 0.05
        waited=$((waited + 1))
        if [ "$waited" -gt 100 ]; then
            fail "本地模拟 HTTP 服务启动超时"
        fi
    done
    STARTED_PORT="$(cat "$port_file")"
}

detect_host_target
[ -x "$INSTALL_SH" ] || fail "scripts/install.sh 不存在或缺少可执行权限"

# ---------------------------------------------------------------------------
# 场景 1: --help 与 --dry-run 正常退出 0 且不创建目标文件
# ---------------------------------------------------------------------------
help_out="$(sh "$INSTALL_SH" --help)"
assert_contains "$help_out" "--component" "场景 1: --help 应包含 --component 说明"
assert_contains "$help_out" "--from-file" "场景 1: --help 应包含 --from-file 说明"

dry_prefix="${TEST_ROOT}/sc1-nonexistent/bin"
dry_sys_dir="${TEST_ROOT}/sc1-nonexistent/systemd"
dry_out="$(sh "$INSTALL_SH" --dry-run --prefix "$dry_prefix" --systemd --systemd-dir "$dry_sys_dir" --version v0.9.2)"
assert_contains "$dry_out" "[DRY-RUN]" "场景 1: --dry-run 应打印预演标识"
assert_contains "$dry_out" "${dry_prefix}" "场景 1: --dry-run 应展示目标路径"
[ ! -e "$dry_prefix" ] || fail "场景 1: --dry-run 不应创建目标安装目录"
[ ! -e "$dry_sys_dir" ] || fail "场景 1: --dry-run 不应创建 systemd 目录"
pass "场景 1: --help 与 --dry-run 退出码 0 且零磁盘写入"

# ---------------------------------------------------------------------------
# 场景 2: 正常在线安装 captcha + SHA256 校验通过 + 二进制可执行输出版本 (+ 无权限回退)
# ---------------------------------------------------------------------------
cn_good_root="${TEST_ROOT}/mirror_cn_good"
seed_release_dir "$cn_good_root" "wordyeah-captcha" "v0.9.2" "wordyeah-captcha"
seed_release_dir "$cn_good_root" "wordyeah-console" "v0.9.2" "wordyeah-console"
start_mock_server "$cn_good_root" "200"
CN_GOOD_URL="http://127.0.0.1:${STARTED_PORT}/wordyeah"

sc2_prefix="${TEST_ROOT}/sc2/bin"
WORDYEAH_CN_BASE_URL="$CN_GOOD_URL" WORDYEAH_GLOBAL_BASE_URL="http://127.0.0.1:1/wordyeah" \
    sh "$INSTALL_SH" --component captcha --version v0.9.2 --mirror auto --prefix "$sc2_prefix"

[ -x "${sc2_prefix}/wordyeah-captcha" ] || fail "场景 2: 安装后二进制不存在或不可执行"
sc2_ver="$("${sc2_prefix}/wordyeah-captcha" -version)"
assert_contains "$sc2_ver" "wordyeah-captcha v0.9.2" "场景 2: 安装后的二进制版本输出应匹配 v0.9.2"

sc2_all_prefix="${TEST_ROOT}/sc2_all/bin"
WORDYEAH_CN_BASE_URL="$CN_GOOD_URL" \
    sh "$INSTALL_SH" --component all --version v0.9.2 --mirror cn --prefix "$sc2_all_prefix"
[ -x "${sc2_all_prefix}/wordyeah-captcha" ] || fail "场景 2b: --component all 未安装 wordyeah-captcha"
[ -x "${sc2_all_prefix}/wordyeah-console" ] || fail "场景 2b: --component all 未安装 wordyeah-console"

if [ "$(id -u)" -ne 0 ]; then
    ro_parent="${TEST_ROOT}/sc2_ro"
    mkdir -p "$ro_parent"
    chmod 0555 "$ro_parent"
    fake_home="${TEST_ROOT}/sc2_home"
    mkdir -p "$fake_home"
    fb_out="$(HOME="$fake_home" PATH="/usr/bin:/bin" WORDYEAH_CN_BASE_URL="$CN_GOOD_URL" \
        sh "$INSTALL_SH" --version v0.9.2 --mirror cn --prefix "${ro_parent}/bin" 2>&1)"
    [ -x "${fake_home}/.local/bin/wordyeah-captcha" ] || fail "场景 2: 无写权限时应自动回退至 \$HOME/.local/bin"
    assert_contains "$fb_out" "PATH" "场景 2: 回退至 \$HOME/.local/bin 时应提示 PATH"
fi
pass "场景 2: 在线安装 captcha、SHA256 校验、版本执行与目录无权限回退验证通过"

# ---------------------------------------------------------------------------
# 场景 3: 双源自动回退 (CN 源返回 503 及不可达时自动切换至 Global 源并成功安装)
# ---------------------------------------------------------------------------
cn_503_root="${TEST_ROOT}/mirror_cn_503"
mkdir -p "$cn_503_root"
start_mock_server "$cn_503_root" "503"
CN_503_URL="http://127.0.0.1:${STARTED_PORT}/wordyeah"

global_root="${TEST_ROOT}/mirror_global"
seed_release_dir "$global_root" "wordyeah-captcha" "v0.9.2" "wordyeah-captcha"
start_mock_server "$global_root" "200"
GLOBAL_GOOD_URL="http://127.0.0.1:${STARTED_PORT}/wordyeah"

sc3a_prefix="${TEST_ROOT}/sc3a/bin"
sc3a_out="$(WORDYEAH_CN_BASE_URL="$CN_503_URL" WORDYEAH_GLOBAL_BASE_URL="$GLOBAL_GOOD_URL" \
    sh "$INSTALL_SH" --mirror auto --version v0.9.2 --prefix "$sc3a_prefix" 2>&1)"
assert_contains "$sc3a_out" "自动切换至 Global 源" "场景 3a: CN 503 时应输出回退提示"
[ -x "${sc3a_prefix}/wordyeah-captcha" ] || fail "场景 3a: CN 503 回退 Global 后应成功安装"
assert_contains "$("${sc3a_prefix}/wordyeah-captcha" -version)" "v0.9.2" "场景 3a: 版本应为 v0.9.2"

sc3b_prefix="${TEST_ROOT}/sc3b/bin"
WORDYEAH_CN_BASE_URL="http://127.0.0.1:1/wordyeah" WORDYEAH_GLOBAL_BASE_URL="$GLOBAL_GOOD_URL" \
    sh "$INSTALL_SH" --mirror auto --version v0.9.2 --prefix "$sc3b_prefix" >/dev/null 2>&1
[ -x "${sc3b_prefix}/wordyeah-captcha" ] || fail "场景 3b: CN 端口不可达时回退 Global 后应成功安装"
pass "场景 3: CN 源 503 与不可达双场景自动回退 Global 源验证通过"

# ---------------------------------------------------------------------------
# 场景 4: 篡改拦截 (下载文件与 SHA256SUMS.txt 不符，拒绝安装且不破坏已有旧二进制)
# ---------------------------------------------------------------------------
tamper_root="${TEST_ROOT}/mirror_tamper"
seed_release_dir "$tamper_root" "wordyeah-captcha" "v0.9.2" "wordyeah-captcha"
# 故意篡改二进制内容，使其与 SHA256SUMS.txt 记录不符
printf '\n# tampered payload\n' >> \
    "${tamper_root}/wordyeah/wordyeah-captcha/releases/download/v0.9.2/wordyeah-captcha-v0.9.2-${HOST_OS}-${HOST_ARCH}"
start_mock_server "$tamper_root" "200"
TAMPER_URL="http://127.0.0.1:${STARTED_PORT}/wordyeah"

sc4_prefix="${TEST_ROOT}/sc4/bin"
make_mock_binary "${sc4_prefix}/wordyeah-captcha" "wordyeah-captcha" "v0.9.1-safe"

set +e
sc4_out="$(WORDYEAH_MIRROR_URL="$TAMPER_URL" \
    sh "$INSTALL_SH" --upgrade --version v0.9.2 --prefix "$sc4_prefix" 2>&1)"
sc4_rc=$?
set -e

if [ "$sc4_rc" -eq 0 ]; then
    fail "场景 4: 哈希被篡改时安装脚本必须返回非 0 退出码"
fi
assert_contains "$sc4_out" "SHA256" "场景 4: 篡改拦截应提示 SHA256 错误"
assert_contains "$("${sc4_prefix}/wordyeah-captcha" -version)" "v0.9.1-safe" "场景 4: 已有旧二进制绝不可被破坏"
[ ! -e "${sc4_prefix}/wordyeah-captcha.prev" ] || fail "场景 4: 校验失败前不应生成无效升级替换"
pass "场景 4: SHA256 篡改拦截生效，返回码 ${sc4_rc}，既有旧二进制完好无损"

# ---------------------------------------------------------------------------
# 场景 5: 离线安装 --from-file (从本地 .tar.gz 离线包安装，严禁发起任何网络请求)
# ---------------------------------------------------------------------------
offline_pkg_dir="${TEST_ROOT}/sc5_pkg"
mkdir -p "${offline_pkg_dir}/deploy/systemd"
make_mock_binary "${offline_pkg_dir}/wordyeah-captcha" "wordyeah-captcha" "v0.9.2-offline"
printf 'bind: 127.0.0.1:18765\n' > "${offline_pkg_dir}/config.example.yaml"
offline_tar="${TEST_ROOT}/wordyeah-captcha-v0.9.2-${HOST_OS}-${HOST_ARCH}.tar.gz"
COPYFILE_DISABLE=1 tar -czf "$offline_tar" -C "$offline_pkg_dir" .

# 在 PATH 最前面放置毒丸 curl / wget，一旦触发任何网络下载即刻报错退出 99
poison_bin="${TEST_ROOT}/sc5_poison_bin"
mkdir -p "$poison_bin"
for net_cmd in curl wget; do
    cat > "${poison_bin}/${net_cmd}" <<'EOF'
#!/bin/sh
echo "FORBIDDEN_NETWORK_CALL_IN_OFFLINE_MODE" >&2
exit 99
EOF
    chmod 0755 "${poison_bin}/${net_cmd}"
done

sc5_prefix="${TEST_ROOT}/sc5/bin"
PATH="${poison_bin}:${PATH}" WORDYEAH_CN_BASE_URL="http://127.0.0.1:1" WORDYEAH_GLOBAL_BASE_URL="http://127.0.0.1:1" \
    sh "$INSTALL_SH" --from-file "$offline_tar" --prefix "$sc5_prefix"

[ -x "${sc5_prefix}/wordyeah-captcha" ] || fail "场景 5: 离线包安装后二进制不存在"
assert_contains "$("${sc5_prefix}/wordyeah-captcha" -version)" "v0.9.2-offline" "场景 5: 离线安装版本输出不匹配"

# 同步验证单文件二进制 --from-file 离线安装
sc5_single_prefix="${TEST_ROOT}/sc5_single/bin"
PATH="${poison_bin}:${PATH}" \
    sh "$INSTALL_SH" --from-file "${offline_pkg_dir}/wordyeah-captcha" --prefix "$sc5_single_prefix"
[ -x "${sc5_single_prefix}/wordyeah-captcha" ] || fail "场景 5b: 单文件二进制离线安装失败"
pass "场景 5: --from-file 本地 .tar.gz 与单文件二进制离线安装通过且确认零网络请求"

# ---------------------------------------------------------------------------
# 场景 6: 原子升级与回滚 (先装 v1 -> --upgrade 至 v2 留存 .prev -> --rollback 切回 v1)
# ---------------------------------------------------------------------------
upg_root="${TEST_ROOT}/mirror_upg"
seed_release_dir "$upg_root" "wordyeah-captcha" "v1" "wordyeah-captcha"
seed_release_dir "$upg_root" "wordyeah-captcha" "v2" "wordyeah-captcha"
start_mock_server "$upg_root" "200"
UPG_URL="http://127.0.0.1:${STARTED_PORT}/wordyeah"

sc6_prefix="${TEST_ROOT}/sc6/bin"
WORDYEAH_MIRROR_URL="$UPG_URL" sh "$INSTALL_SH" --version v1 --prefix "$sc6_prefix"
assert_contains "$("${sc6_prefix}/wordyeah-captcha" -version)" "wordyeah-captcha v1" "场景 6: 初始安装应为 v1"

WORDYEAH_MIRROR_URL="$UPG_URL" sh "$INSTALL_SH" --upgrade --version v2 --prefix "$sc6_prefix"
assert_contains "$("${sc6_prefix}/wordyeah-captcha" -version)" "wordyeah-captcha v2" "场景 6: --upgrade 后当前应运行 v2"
[ -x "${sc6_prefix}/wordyeah-captcha.prev" ] || fail "场景 6: --upgrade 后必须保留可执行的 .prev 备份"
assert_contains "$("${sc6_prefix}/wordyeah-captcha.prev" -version)" "wordyeah-captcha v1" "场景 6: .prev 备份应为 v1"

sh "$INSTALL_SH" --rollback --prefix "$sc6_prefix"
assert_contains "$("${sc6_prefix}/wordyeah-captcha" -version)" "wordyeah-captcha v1" "场景 6: --rollback 后应原子切回 v1"
[ ! -e "${sc6_prefix}/wordyeah-captcha.prev" ] || fail "场景 6: --rollback 切回后 .prev 应已原子移回主路径"
pass "场景 6: v1 安装 -> v2 原子升级 (.prev 留存) -> 原子回滚 v1 验证通过"

# ---------------------------------------------------------------------------
# 场景 7: --systemd --systemd-dir <tmp> 生成加固单元文件，随后 --uninstall 干净卸载
# ---------------------------------------------------------------------------
sc7_prefix="${TEST_ROOT}/sc7/bin"
sc7_systemd="${TEST_ROOT}/sc7/systemd"
sc7_data="${TEST_ROOT}/sc7/user-data"
mkdir -p "$sc7_data"
printf 'preserve=true\n' > "${sc7_data}/sitekeys.json"

WORDYEAH_MIRROR_URL="$CN_GOOD_URL" \
    sh "$INSTALL_SH" --version v0.9.2 --prefix "$sc7_prefix" --systemd --systemd-dir "$sc7_systemd"

unit_file="${sc7_systemd}/wordyeah-captcha.service"
[ -f "$unit_file" ] || fail "场景 7: 未生成 systemd 单元文件 ${unit_file}"
unit_content="$(cat "$unit_file")"
assert_contains "$unit_content" "ExecStartPre=${sc7_prefix}/wordyeah-captcha -check-config" "场景 7: 单元应含 ExecStartPre -check-config"
assert_contains "$unit_content" "NoNewPrivileges=true" "场景 7: 单元应含 NoNewPrivileges=true"
assert_contains "$unit_content" "ProtectSystem=strict" "场景 7: 单元应含 ProtectSystem=strict"

sh "$INSTALL_SH" --uninstall --prefix "$sc7_prefix" --systemd-dir "$sc7_systemd"
[ ! -e "${sc7_prefix}/wordyeah-captcha" ] || fail "场景 7: --uninstall 后二进制文件应已移除"
[ ! -e "$unit_file" ] || fail "场景 7: --uninstall 后自定义目录下的 systemd 单元应已清理"
[ -f "${sc7_data}/sitekeys.json" ] || fail "场景 7: --uninstall 绝不可误删用户配置与数据文件"
pass "场景 7: --systemd 最小权限单元生成与 --uninstall 安全卸载验证通过"

printf '\nALL 7 E2E SCENARIOS PASSED\n'
