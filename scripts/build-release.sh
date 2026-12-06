#!/usr/bin/env bash
# Build static multi-arch binaries, Linux offline tarballs, and SHA256SUMS.txt.
# Usage: bash scripts/build-release.sh [VERSION] [OUT_DIR]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  cat <<'EOF'
Usage: bash scripts/build-release.sh [VERSION] [OUT_DIR]

Arguments:
  VERSION   Release version string (default: $RELEASE_VERSION or git describe --tags --always --dirty)
  OUT_DIR   Output directory for release files (default: ./dist)

Environment:
  TARGETS   Space-separated GOOS/GOARCH list
            (default: "linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64")
EOF
  exit 0
fi

DEFAULT_VERSION="${RELEASE_VERSION:-}"
if [[ -z "${DEFAULT_VERSION}" ]]; then
  DEFAULT_VERSION="$(git -C "${REPO_ROOT}" describe --tags --always --dirty 2>/dev/null || echo "dev")"
fi

VERSION="${1:-${DEFAULT_VERSION}}"
OUT_DIR_RAW="${2:-./dist}"
DEFAULT_TARGETS="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64"
TARGETS_RAW="${TARGETS:-${DEFAULT_TARGETS}}"
TARGETS_LIST="${TARGETS_RAW//,/ }"

if [[ -z "${VERSION}" ]]; then
  echo "error: VERSION must not be empty" >&2
  exit 1
fi

for req in \
  "${REPO_ROOT}/cmd/wordyeah-captcha/main.go" \
  "${REPO_ROOT}/config.example.yaml" \
  "${REPO_ROOT}/deploy/systemd/wordyeah-captcha.service" \
  "${REPO_ROOT}/deploy/proxy/nginx.conf"; do
  if [[ ! -f "${req}" ]]; then
    echo "error: missing required repository file: ${req}" >&2
    exit 1
  fi
done

mkdir -p "${OUT_DIR_RAW}"
OUT_DIR="$(cd "${OUT_DIR_RAW}" && pwd)"

TMP_ROOT=""
cleanup() {
  if [[ -n "${TMP_ROOT}" && -d "${TMP_ROOT}" ]]; then
    rm -rf "${TMP_ROOT}"
  fi
}
trap cleanup EXIT
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/wy-build-release.XXXXXX")"

sha256_generate() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$@"
  else
    echo "error: neither sha256sum nor shasum found in PATH" >&2
    exit 1
  fi
}

sha256_verify() {
  local sum_file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "${sum_file}"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "${sum_file}"
  else
    echo "error: neither sha256sum nor shasum found in PATH" >&2
    exit 1
  fi
}

detect_host_os() {
  case "$(uname -s)" in
    Linux*)  echo "linux" ;;
    Darwin*) echo "darwin" ;;
    MINGW*|MSYS*|CYGWIN*) echo "windows" ;;
    *)       echo "unknown" ;;
  esac
}

detect_host_arch() {
  case "$(uname -m)" in
    x86_64|amd64)  echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)             echo "unknown" ;;
  esac
}

write_offline_install_guide() {
  local dest="$1"
  local target_os="$2"
  local target_arch="$3"
  cat > "${dest}" <<EOF
WordYeah Captcha 内网离线部署说明
版本: ${VERSION} (${target_os}/${target_arch})

一、离线包目录结构
  wordyeah-captcha                       静态编译可执行文件 (零外部动态库依赖)
  config.example.yaml                    服务端配置示例
  deploy/systemd/wordyeah-captcha.service systemd 守护进程单元文件
  deploy/proxy/nginx.conf                Nginx 同源反向代理配置模板
  OFFLINE-INSTALL.txt                    本离线安装说明

二、安装步骤 (以 root 或 sudo 权限在目标 Linux 主机执行)

1. 校验并解压离线包
   sha256sum -c SHA256SUMS.txt --ignore-missing
   mkdir -p /tmp/wordyeah-offline
   tar -xzf wordyeah-captcha-${VERSION}-${target_os}-${target_arch}.tar.gz -C /tmp/wordyeah-offline
   cd /tmp/wordyeah-offline

2. 创建运行账号与数据目录
   id -u wordyeah >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin wordyeah
   install -d -m 0750 -o root -g wordyeah /etc/wordyeah-captcha
   install -d -m 0750 -o wordyeah -g wordyeah /var/lib/wordyeah-captcha

3. 安装二进制与配置文件
   install -m 0755 wordyeah-captcha /usr/local/bin/wordyeah-captcha
   install -m 0640 -o root -g wordyeah config.example.yaml /etc/wordyeah-captcha/config.yaml

   编辑 /etc/wordyeah-captcha/config.yaml:
   - 将 bind 设为 "127.0.0.1:18765" (与 Nginx 模板上游端口保持一致)
   - 将 hmac_secret 替换为 64 位随机十六进制密钥 (可执行 openssl rand -hex 32 生成)
   - 配置 store_path 为 "/var/lib/wordyeah-captcha/replay.journal" (多节点可改配 redis_addr)
   - 按实际业务域名修改 sitekeys 列表中的 sitekey、secret 与 allowed_origins

   写入 systemd 环境变量文件 /etc/wordyeah-captcha/wordyeah-captcha.env:
   cat > /etc/wordyeah-captcha/wordyeah-captcha.env <<'ENVEOF'
   WORDYEAH_CONFIG_FILE=/etc/wordyeah-captcha/config.yaml
   ENVEOF
   chmod 0600 /etc/wordyeah-captcha/wordyeah-captcha.env

4. 启动 systemd 服务并执行本地自检
   install -m 0644 deploy/systemd/wordyeah-captcha.service /etc/systemd/system/wordyeah-captcha.service
   systemctl daemon-reload
   systemctl enable --now wordyeah-captcha
   systemctl status wordyeah-captcha --no-pager
   /usr/local/bin/wordyeah-captcha -config /etc/wordyeah-captcha/config.yaml -healthcheck

5. 配置 Nginx 同源反向代理
   cp deploy/proxy/nginx.conf /etc/nginx/conf.d/wordyeah-captcha.conf
   按实际域名与证书路径修改 server_name、ssl_certificate、ssl_certificate_key 后执行:
   nginx -t && systemctl reload nginx
   注意: 仅对外暴露 /_challenge/ 公共接口，严禁将 /v1/siteverify 与 /metrics 暴露至公网。
EOF
}

package_linux_offline_tarball() {
  local os="$1"
  local arch="$2"
  local bin_path="$3"
  local tar_name="wordyeah-captcha-${VERSION}-${os}-${arch}.tar.gz"
  local stage_dir="${TMP_ROOT}/stage-${os}-${arch}"

  rm -rf "${stage_dir}"
  mkdir -p "${stage_dir}/deploy/systemd" "${stage_dir}/deploy/proxy"

  cp "${bin_path}" "${stage_dir}/wordyeah-captcha"
  chmod 0755 "${stage_dir}/wordyeah-captcha"

  cp "${REPO_ROOT}/config.example.yaml" "${stage_dir}/config.example.yaml"
  cp "${REPO_ROOT}/deploy/systemd/wordyeah-captcha.service" "${stage_dir}/deploy/systemd/wordyeah-captcha.service"
  cp "${REPO_ROOT}/deploy/proxy/nginx.conf" "${stage_dir}/deploy/proxy/nginx.conf"
  write_offline_install_guide "${stage_dir}/OFFLINE-INSTALL.txt" "${os}" "${arch}"

  chmod 0644 \
    "${stage_dir}/config.example.yaml" \
    "${stage_dir}/deploy/systemd/wordyeah-captcha.service" \
    "${stage_dir}/deploy/proxy/nginx.conf" \
    "${stage_dir}/OFFLINE-INSTALL.txt"

  if command -v xattr >/dev/null 2>&1; then
    xattr -cr "${stage_dir}" 2>/dev/null || true
  fi

  local tar_extra_flags=()
  if tar --version 2>/dev/null | grep -qi "bsdtar"; then
    tar_extra_flags+=(--no-xattrs --uid 0 --gid 0 --uname root --gname root)
  elif tar --version 2>/dev/null | grep -qi "gnu"; then
    tar_extra_flags+=(--owner=0 --group=0 --numeric-owner)
  fi

  rm -f "${OUT_DIR}/${tar_name}"
  COPYFILE_DISABLE=1 tar "${tar_extra_flags[@]}" -C "${stage_dir}" -czf "${OUT_DIR}/${tar_name}" \
    wordyeah-captcha \
    config.example.yaml \
    deploy/systemd/wordyeah-captcha.service \
    deploy/proxy/nginx.conf \
    OFFLINE-INSTALL.txt

  if [[ ! -s "${OUT_DIR}/${tar_name}" ]]; then
    echo "error: offline tarball is empty: ${OUT_DIR}/${tar_name}" >&2
    exit 1
  fi
  echo "[build-release] packaged ${tar_name}"
}

declare -a ARTIFACTS=()
BUILT_COUNT=0

echo "[build-release] version=${VERSION} out_dir=${OUT_DIR}"
echo "[build-release] targets=${TARGETS_LIST}"

for target in ${TARGETS_LIST}; do
  if [[ "${target}" != */* ]]; then
    echo "error: invalid target '${target}' (expected GOOS/GOARCH)" >&2
    exit 1
  fi
  os="${target%/*}"
  arch="${target#*/}"
  ext=""
  if [[ "${os}" == "windows" ]]; then
    ext=".exe"
  fi

  bin_name="wordyeah-captcha-${VERSION}-${os}-${arch}${ext}"
  bin_path="${OUT_DIR}/${bin_name}"
  rm -f "${bin_path}"

  echo "[build-release] building ${os}/${arch} -> ${bin_name}"
  (
    cd "${REPO_ROOT}"
    CGO_ENABLED=0 GOOS="${os}" GOARCH="${arch}" go build \
      -trimpath \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o "${bin_path}" \
      ./cmd/wordyeah-captcha
  )

  if [[ ! -s "${bin_path}" ]]; then
    echo "error: built binary is missing or empty: ${bin_path}" >&2
    exit 1
  fi
  if [[ "${os}" != "windows" ]]; then
    chmod 0755 "${bin_path}"
  fi
  ARTIFACTS+=("${bin_name}")
  BUILT_COUNT=$((BUILT_COUNT + 1))

  if [[ "${os}" == "linux" && ( "${arch}" == "amd64" || "${arch}" == "arm64" ) ]]; then
    package_linux_offline_tarball "${os}" "${arch}" "${bin_path}"
    ARTIFACTS+=("wordyeah-captcha-${VERSION}-${os}-${arch}.tar.gz")
  fi
done

if [[ "${BUILT_COUNT}" -eq 0 ]]; then
  echo "error: TARGETS produced zero builds" >&2
  exit 1
fi

IFS=$'\n' SORTED_ARTIFACTS=($(printf '%s\n' "${ARTIFACTS[@]}" | LC_ALL=C sort -u))
unset IFS

rm -f "${OUT_DIR}/SHA256SUMS.txt"
(
  cd "${OUT_DIR}"
  sha256_generate "${SORTED_ARTIFACTS[@]}" > SHA256SUMS.txt
)

if grep -qE '[[:space:]]\./' "${OUT_DIR}/SHA256SUMS.txt"; then
  echo "error: SHA256SUMS.txt contains './' path prefix" >&2
  exit 1
fi

echo "[build-release] verifying SHA256SUMS.txt (${#SORTED_ARTIFACTS[@]} files)"
(
  cd "${OUT_DIR}"
  sha256_verify SHA256SUMS.txt
)

HOST_OS="$(detect_host_os)"
HOST_ARCH="$(detect_host_arch)"
HOST_EXT=""
if [[ "${HOST_OS}" == "windows" ]]; then
  HOST_EXT=".exe"
fi
HOST_BIN="${OUT_DIR}/wordyeah-captcha-${VERSION}-${HOST_OS}-${HOST_ARCH}${HOST_EXT}"

if [[ -f "${HOST_BIN}" ]]; then
  echo "[build-release] running host smoke test on $(basename "${HOST_BIN}")"
  if [[ ! -s "${HOST_BIN}" ]]; then
    echo "error: host binary is empty: ${HOST_BIN}" >&2
    exit 1
  fi
  if [[ "${HOST_OS}" != "windows" && ! -x "${HOST_BIN}" ]]; then
    echo "error: host binary is not executable: ${HOST_BIN}" >&2
    exit 1
  fi
  HELP_OUT="$("${HOST_BIN}" -h 2>&1 || true)"
  if [[ "${HELP_OUT}" != *"-config"* || "${HELP_OUT}" != *"-healthcheck"* ]]; then
    echo "error: host binary smoke test failed unexpected -h output: ${HELP_OUT}" >&2
    exit 1
  fi
  echo "[build-release] host smoke test PASS (${HOST_OS}/${HOST_ARCH})"
else
  echo "[build-release] host target ${HOST_OS}/${HOST_ARCH} not in TARGETS; skipped host execution check"
fi

echo "[build-release] all artifacts ready in ${OUT_DIR}"
