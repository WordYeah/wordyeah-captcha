#!/bin/sh
# WordYeah 无言验证双源安装、原子升级与回滚脚本
# 兼容标准 POSIX sh (Debian / Ubuntu / Alpine / RHEL / macOS)
# 依赖范围: sh + curl(或 wget) + sha256sum(或 shasum -a 256) + tar

set -eu

COMPONENT="${WORDYEAH_COMPONENT:-captcha}"
VERSION="${WORDYEAH_VERSION:-v0.9.2}"
VERSION_EXPLICIT=0
MIRROR="${WORDYEAH_MIRROR:-auto}"
CN_BASE_URL="${WORDYEAH_CN_BASE_URL:-https://feicode.com/wordyeah}"
GLOBAL_BASE_URL="${WORDYEAH_GLOBAL_BASE_URL:-https://github.com/wordyeah}"
EDGE_BASE_URL="${WORDYEAH_EDGE_BASE_URL:-https://wuyan.org/releases}"
CUSTOM_MIRROR_URL="${WORDYEAH_MIRROR_URL:-}"
FROM_FILE=""
PREFIX="/usr/local/bin"
PREFIX_EXPLICIT=0
ENABLE_SYSTEMD=0
SYSTEMD_DIR="${WORDYEAH_SYSTEMD_DIR:-/etc/systemd/system}"
SYSTEMD_DIR_EXPLICIT=0
ACTION="install"
DRY_RUN=0

TMP_DIR=""
STAGED_CLEANUP=""
HTTP_CLIENT=""
WGET_HAS_TRIES=0

log_info() {
    printf '[INFO] %s\n' "$*"
}

log_warn() {
    printf '[WARN] %s\n' "$*" >&2
}

log_err() {
    printf '[ERROR] %s\n' "$*" >&2
}

die() {
    log_err "$*"
    exit 1
}

cleanup() {
    if [ -n "$STAGED_CLEANUP" ] && [ -e "$STAGED_CLEANUP" ]; then
        rm -f "$STAGED_CLEANUP"
    fi
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}

trap cleanup EXIT INT TERM HUP

usage() {
    cat <<'EOF'
WordYeah 无言验证双源安装与原子升降级工具

用法:
  sh install.sh [选项]

选项:
  --component <captcha|console|all>  安装组件 (默认: captcha)
  --version <vX.Y.Z|latest>          目标版本 (默认: v0.9.2, 支持 WORDYEAH_VERSION)
  --mirror <auto|cn|global>          下载源策略 (默认: auto, 2 秒探测 CN 源自动回退 Global)
  --from-file <path>                 纯离线安装模式 (支持单个二进制或 .tar.gz 压缩包, 零网络请求)
  --prefix <dir>                     安装目录 (默认: /usr/local/bin, 无写权限自动回退 $HOME/.local/bin)
  --systemd                          生成最小权限 systemd 服务单元
  --systemd-dir <dir>                自定义 systemd 单元输出目录 (默认: /etc/systemd/system)
  --upgrade                          校验 SHA256 与 -version 后备份 <bin>.prev 并原子替换
  --rollback                         检查 <bin>.prev 可执行性并原子切回上一版本
  --uninstall                        安全移除二进制与自定义单元 (保留配置与数据目录)
  --dry-run                          仅输出计划执行的源地址、目标路径与步骤, 不写入磁盘
  -h, --help                         显示本帮助信息

环境变量:
  WORDYEAH_VERSION                   默认安装版本 (如 v0.9.2)
  WORDYEAH_CN_BASE_URL               国内镜像基础地址 (默认: https://feicode.com/wordyeah)
  WORDYEAH_GLOBAL_BASE_URL           全球源基础地址 (默认: https://github.com/wordyeah)
  WORDYEAH_MIRROR_URL                私有内网或测试镜像基础地址覆盖
EOF
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --component)
                [ "$#" -ge 2 ] || die "--component 需要指定参数 (captcha|console|all)"
                COMPONENT="$2"
                shift 2
                ;;
            --component=*)
                COMPONENT="${1#*=}"
                shift
                ;;
            --version)
                [ "$#" -ge 2 ] || die "--version 需要指定版本号"
                VERSION="$2"
                VERSION_EXPLICIT=1
                shift 2
                ;;
            --version=*)
                VERSION="${1#*=}"
                VERSION_EXPLICIT=1
                shift
                ;;
            --mirror)
                [ "$#" -ge 2 ] || die "--mirror 需要指定参数 (auto|cn|global)"
                MIRROR="$2"
                shift 2
                ;;
            --mirror=*)
                MIRROR="${1#*=}"
                shift
                ;;
            --from-file)
                [ "$#" -ge 2 ] || die "--from-file 需要指定本地文件路径"
                FROM_FILE="$2"
                shift 2
                ;;
            --from-file=*)
                FROM_FILE="${1#*=}"
                shift
                ;;
            --prefix)
                [ "$#" -ge 2 ] || die "--prefix 需要指定目录路径"
                PREFIX="$2"
                PREFIX_EXPLICIT=1
                shift 2
                ;;
            --prefix=*)
                PREFIX="${1#*=}"
                PREFIX_EXPLICIT=1
                shift
                ;;
            --systemd)
                ENABLE_SYSTEMD=1
                shift
                ;;
            --systemd-dir)
                [ "$#" -ge 2 ] || die "--systemd-dir 需要指定目录路径"
                SYSTEMD_DIR="$2"
                SYSTEMD_DIR_EXPLICIT=1
                shift 2
                ;;
            --systemd-dir=*)
                SYSTEMD_DIR="${1#*=}"
                SYSTEMD_DIR_EXPLICIT=1
                shift
                ;;
            --upgrade)
                [ "$ACTION" = "install" ] || [ "$ACTION" = "upgrade" ] || die "操作选项冲突: 不可同时指定 --${ACTION} 与 --upgrade"
                ACTION="upgrade"
                shift
                ;;
            --rollback)
                [ "$ACTION" = "install" ] || die "操作选项冲突: 不可同时指定 --${ACTION} 与 --rollback"
                ACTION="rollback"
                shift
                ;;
            --uninstall)
                [ "$ACTION" = "install" ] || die "操作选项冲突: 不可同时指定 --${ACTION} 与 --uninstall"
                ACTION="uninstall"
                shift
                ;;
            --dry-run)
                DRY_RUN=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "未知参数: $1 (使用 --help 查看支持选项)"
                ;;
        esac
    done

    case "$COMPONENT" in
        captcha|console|all) ;;
        *) die "不支持的组件: ${COMPONENT} (仅支持 captcha, console, all)" ;;
    esac

    case "$MIRROR" in
        auto|cn|global) ;;
        *) die "不支持的镜像策略: ${MIRROR} (仅支持 auto, cn, global)" ;;
    esac

    [ -n "$VERSION" ] || die "版本号不能为空"
    case "$VERSION" in
        latest|v*) ;;
        [0-9]*.[0-9]*) VERSION="v${VERSION}" ;;
    esac

    CN_BASE_URL="${CN_BASE_URL%/}"
    GLOBAL_BASE_URL="${GLOBAL_BASE_URL%/}"
    CUSTOM_MIRROR_URL="${CUSTOM_MIRROR_URL%/}"
    PREFIX="${PREFIX%/}"
    [ -n "$PREFIX" ] || PREFIX="/"
    SYSTEMD_DIR="${SYSTEMD_DIR%/}"
    [ -n "$SYSTEMD_DIR" ] || SYSTEMD_DIR="/"
}

detect_os_arch() {
    raw_os="$(uname -s 2>/dev/null || printf 'unknown')"
    raw_arch="$(uname -m 2>/dev/null || printf 'unknown')"

    case "$raw_os" in
        Linux|linux) HOST_OS="linux" ;;
        Darwin|darwin) HOST_OS="darwin" ;;
        MINGW*|MSYS*|CYGWIN*) HOST_OS="windows" ;;
        *) die "不支持的操作系统: ${raw_os}" ;;
    esac

    case "$raw_arch" in
        x86_64|amd64) HOST_ARCH="amd64" ;;
        aarch64|arm64) HOST_ARCH="arm64" ;;
        *) die "不支持的 CPU 架构: ${raw_arch}" ;;
    esac

    TARGET_OS="${WORDYEAH_OS:-$HOST_OS}"
    TARGET_ARCH="${WORDYEAH_ARCH:-$HOST_ARCH}"
    BIN_EXT=""
    if [ "$TARGET_OS" = "windows" ]; then
        BIN_EXT=".exe"
    fi
}

component_list() {
    if [ "$COMPONENT" = "all" ]; then
        printf 'captcha console\n'
    else
        printf '%s\n' "$COMPONENT"
    fi
}

set_component_meta() {
    case "$1" in
        captcha)
            COMP_REPO="wordyeah-captcha"
            COMP_BIN="wordyeah-captcha"
            COMP_DESC="WordYeah Captcha Self-Hosted Verification Service"
            ;;
        console)
            COMP_REPO="wordyeah-console"
            COMP_BIN="wordyeah-console"
            COMP_DESC="WordYeah Console Self-Hosted Control Plane"
            ;;
        *)
            die "内部错误: 未知组件 $1"
            ;;
    esac
}

is_dir_writable_or_creatable() {
    check_path="$1"
    cur="$check_path"
    while [ ! -e "$cur" ]; do
        parent="$(dirname "$cur")"
        if [ "$parent" = "$cur" ]; then
            break
        fi
        cur="$parent"
    done
    [ -d "$cur" ] && [ -w "$cur" ]
}

resolve_install_prefix() {
    if is_dir_writable_or_creatable "$PREFIX"; then
        RESOLVED_PREFIX="$PREFIX"
        return 0
    fi

    fallback_home="${HOME:-}"
    [ -n "$fallback_home" ] || die "目录 ${PREFIX} 无写权限且未设置 HOME，无法回退安装目录"
    RESOLVED_PREFIX="${fallback_home%/}/.local/bin"

    if [ "$ACTION" = "uninstall" ] || [ "$ACTION" = "rollback" ]; then
        # 若用户显式传了只读目录，对卸载或回滚保留检查；默认目录无权限则回退至用户目录
        if [ "$PREFIX_EXPLICIT" -eq 1 ] && [ ! -d "$RESOLVED_PREFIX" ]; then
            die "目录 ${PREFIX} 无写权限"
        fi
    fi

    log_warn "当前用户对 ${PREFIX} 无写权限，自动回退目录至 ${RESOLVED_PREFIX}"
    case ":${PATH:-}:" in
        *":${RESOLVED_PREFIX}:"*) ;;
        *)
            log_warn "提示: ${RESOLVED_PREFIX} 当前不在 PATH 中，请执行:"
            log_warn "  export PATH=\"${RESOLVED_PREFIX}:\$PATH\""
            ;;
    esac
}

ensure_temp_dir() {
    if [ -z "$TMP_DIR" ]; then
        tmp_root="${TMPDIR:-/tmp}"
        tmp_root="${tmp_root%/}"
        TMP_DIR="$(mktemp -d "${tmp_root}/wordyeah-install.XXXXXX")"
    fi
}

detect_http_client() {
    if [ -n "$HTTP_CLIENT" ]; then
        return 0
    fi
    if command -v curl >/dev/null 2>&1; then
        HTTP_CLIENT="curl"
        return 0
    fi
    if command -v wget >/dev/null 2>&1; then
        HTTP_CLIENT="wget"
        if wget --help 2>&1 | grep -q -- '--tries'; then
            WGET_HAS_TRIES=1
        fi
        return 0
    fi
    die "未找到 curl 或 wget，无法执行在线下载（内网环境可使用 --from-file 离线安装）"
}

http_fetch() {
    fetch_url="$1"
    fetch_dest="$2"
    connect_to="$3"
    max_to="$4"

    detect_http_client
    rm -f "$fetch_dest"

    if [ "$HTTP_CLIENT" = "curl" ]; then
        http_code="$(curl -sSL --connect-timeout "$connect_to" --max-time "$max_to" -w '%{http_code}' -o "$fetch_dest" "$fetch_url" 2>/dev/null || true)"
        if [ "$http_code" = "200" ] && [ -s "$fetch_dest" ]; then
            return 0
        fi
        rm -f "$fetch_dest"
        LAST_HTTP_CODE="${http_code:-000}"
        return 1
    fi

    if [ "$WGET_HAS_TRIES" -eq 1 ]; then
        if wget -q -T "$connect_to" --tries=1 -O "$fetch_dest" "$fetch_url" >/dev/null 2>&1 && [ -s "$fetch_dest" ]; then
            return 0
        fi
    else
        if wget -q -T "$connect_to" -O "$fetch_dest" "$fetch_url" >/dev/null 2>&1 && [ -s "$fetch_dest" ]; then
            return 0
        fi
    fi
    rm -f "$fetch_dest"
    LAST_HTTP_CODE="err"
    return 1
}

fetch_sums_from_base() {
    base_url="$1"
    repo_name="$2"
    ver_tag="$3"
    sums_out="$4"
    conn_to="$5"
    total_to="$6"

    if [ "$ver_tag" = "latest" ]; then
        cand_dir="${base_url}/${repo_name}/releases/latest/download"
        if http_fetch "${cand_dir}/SHA256SUMS.txt" "$sums_out" "$conn_to" "$total_to"; then
            ACTIVE_RELEASE_DIR="$cand_dir"
            return 0
        fi
        cand_dir="${base_url}/${repo_name}/releases/download/latest"
        if http_fetch "${cand_dir}/SHA256SUMS.txt" "$sums_out" "$conn_to" "$total_to"; then
            ACTIVE_RELEASE_DIR="$cand_dir"
            return 0
        fi
        return 1
    fi

    cand_dir="${base_url}/${repo_name}/releases/download/${ver_tag}"
    if http_fetch "${cand_dir}/SHA256SUMS.txt" "$sums_out" "$conn_to" "$total_to"; then
        ACTIVE_RELEASE_DIR="$cand_dir"
        return 0
    fi
    return 1
}

select_mirror_and_fetch_sums() {
    repo_name="$1"
    ver_tag="$2"
    sums_out="$3"

    if [ -n "$CUSTOM_MIRROR_URL" ]; then
        log_info "使用自定义镜像源: ${CUSTOM_MIRROR_URL}"
        if fetch_sums_from_base "$CUSTOM_MIRROR_URL" "$repo_name" "$ver_tag" "$sums_out" 5 15; then
            return 0
        fi
        die "无法从自定义镜像源获取 SHA256SUMS.txt: ${CUSTOM_MIRROR_URL}/${repo_name}/releases/download/${ver_tag}/SHA256SUMS.txt"
    fi

    if [ "$MIRROR" = "cn" ]; then
        log_info "使用 CN 镜像源: ${CN_BASE_URL}"
        fetch_sums_from_base "$CN_BASE_URL" "$repo_name" "$ver_tag" "$sums_out" 5 15 || \
            die "无法从 CN 源获取 SHA256SUMS.txt (状态: ${LAST_HTTP_CODE:-err})"
        return 0
    fi

    if [ "$MIRROR" = "global" ]; then
        log_info "使用 Global 源: ${GLOBAL_BASE_URL}"
        fetch_sums_from_base "$GLOBAL_BASE_URL" "$repo_name" "$ver_tag" "$sums_out" 5 15 || \
            die "无法从 Global 源获取 SHA256SUMS.txt (状态: ${LAST_HTTP_CODE:-err})"
        return 0
    fi

    # auto 模式: 快速探测 CN 源 SHA256SUMS.txt 是否 HTTP 200 (连接 2s / 含 302 跳转总计 4s)
    log_info "正在探测 CN 源可达性 (连接超时 2 秒): ${CN_BASE_URL}"
    if fetch_sums_from_base "$CN_BASE_URL" "$repo_name" "$ver_tag" "$sums_out" 2 4; then
        log_info "CN 源探测可达 (HTTP 200)，直连 CN 源下载"
        return 0
    fi

    log_warn "CN 源不可达或返回非 200 状态 (${LAST_HTTP_CODE:-timeout})，自动切换至 Global 源: ${GLOBAL_BASE_URL}"
    if fetch_sums_from_base "$GLOBAL_BASE_URL" "$repo_name" "$ver_tag" "$sums_out" 3 8; then
        return 0
    fi

    if [ -n "$EDGE_BASE_URL" ]; then
        EDGE_BASE_URL="${EDGE_BASE_URL%/}"
        log_warn "Global 源返回 (${LAST_HTTP_CODE:-timeout})，自动切换至官方分发源: ${EDGE_BASE_URL}"
        if fetch_sums_from_base "$EDGE_BASE_URL" "$repo_name" "$ver_tag" "$sums_out" 5 20; then
            return 0
        fi
    fi

    die "CN 源、Global 源与官方分发源均无法获取 SHA256SUMS.txt"
}

compute_sha256() {
    target_file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$target_file" | awk '{print tolower($1)}'
        return 0
    fi
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$target_file" | awk '{print tolower($1)}'
        return 0
    fi
    if command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$target_file" | awk '{print tolower($NF)}'
        return 0
    fi
    die "未找到 sha256sum 或 shasum 工具，无法执行 SHA256 校验"
}

lookup_sha256_entry() {
    sums_file="$1"
    asset_candidate="$2"
    awk -v target="$asset_candidate" '
        NF >= 2 {
            h = tolower($1)
            f = $2
            sub(/^\*/, "", f)
            sub(/^\.\//, "", f)
            if (f == target) {
                print h
                exit 0
            }
        }
    ' "$sums_file"
}

resolve_asset_and_hash() {
    sums_file="$1"
    bin_name="$2"
    ver_tag="$3"

    SELECTED_ASSET=""
    EXPECTED_HASH=""

    for cand in \
        "${bin_name}-${ver_tag}-${TARGET_OS}-${TARGET_ARCH}${BIN_EXT}" \
        "${bin_name}-${ver_tag}-${TARGET_OS}-${TARGET_ARCH}.tar.gz" \
        "${bin_name}-${TARGET_OS}-${TARGET_ARCH}${BIN_EXT}" \
        "${bin_name}-${TARGET_OS}-${TARGET_ARCH}.tar.gz"
    do
        found_hash="$(lookup_sha256_entry "$sums_file" "$cand")"
        if [ -n "$found_hash" ]; then
            SELECTED_ASSET="$cand"
            EXPECTED_HASH="$found_hash"
            break
        fi
    done

    if [ -z "$SELECTED_ASSET" ] && [ "$ver_tag" = "latest" ]; then
        latest_line="$(awk -v b="$bin_name" -v os="$TARGET_OS" -v arch="$TARGET_ARCH" -v ext="$BIN_EXT" '
            NF >= 2 {
                h = tolower($1)
                f = $2
                sub(/^\*/, "", f)
                sub(/^\.\//, "", f)
                pat1 = "^" b "-v?[0-9][^ ]*-" os "-" arch ext "$"
                pat2 = "^" b "-v?[0-9][^ ]*-" os "-" arch "\\.tar\\.gz$"
                if (f ~ pat1 || f ~ pat2) {
                    print h " " f
                    exit 0
                }
            }
        ' "$sums_file")"
        if [ -n "$latest_line" ]; then
            EXPECTED_HASH="${latest_line%% *}"
            SELECTED_ASSET="${latest_line#* }"
        fi
    fi

    [ -n "$SELECTED_ASSET" ] || die "SHA256SUMS.txt 中未找到适配 ${TARGET_OS}/${TARGET_ARCH} 的安装包 (${bin_name}-${ver_tag}-${TARGET_OS}-${TARGET_ARCH})"

    if [ "${#EXPECTED_HASH}" -ne 64 ]; then
        die "SHA256SUMS.txt 中 ${SELECTED_ASSET} 的哈希格式非法"
    fi
    case "$EXPECTED_HASH" in
        *[!0-9a-f]*) die "SHA256SUMS.txt 中 ${SELECTED_ASSET} 含非法十六进制字符" ;;
    esac
}

stage_binary_from_artifact() {
    artifact_path="$1"
    bin_name="$2"
    staged_out="$3"

    case "$artifact_path" in
        *.tar.gz|*.tgz)
            command -v tar >/dev/null 2>&1 || die "解压 .tar.gz 需要 tar 工具"
            extract_dir="${TMP_DIR}/extract_${bin_name}"
            rm -rf "$extract_dir"
            mkdir -p "$extract_dir"
            tar -xzf "$artifact_path" -C "$extract_dir"

            found_bin=""
            if [ -f "${extract_dir}/${bin_name}${BIN_EXT}" ]; then
                found_bin="${extract_dir}/${bin_name}${BIN_EXT}"
            elif [ -f "${extract_dir}/bin/${bin_name}${BIN_EXT}" ]; then
                found_bin="${extract_dir}/bin/${bin_name}${BIN_EXT}"
            else
                found_bin="$(find "$extract_dir" -type f \
                    ! -name '._*' \
                    ! -name '*.service' \
                    ! -name '*.yaml' \
                    ! -name '*.yml' \
                    ! -name '*.conf' \
                    ! -name '*.txt' \
                    ! -name '*.md' \
                    ! -name '*.json' \
                    ! -name '*.sha256' \
                    ! -name '*.tar.gz' \
                    \( -name "${bin_name}${BIN_EXT}" -o -name "${bin_name}-*" \) | head -n 1)"
            fi
            [ -n "$found_bin" ] && [ -f "$found_bin" ] || die "离线压缩包内未找到可执行文件 ${bin_name}"
            cp "$found_bin" "$staged_out"
            ;;
        *)
            cp "$artifact_path" "$staged_out"
            ;;
    esac

    chmod 0755 "$staged_out"
    [ -s "$staged_out" ] || die "提取的二进制文件为空: ${bin_name}"

    if [ "$TARGET_OS" = "$HOST_OS" ] && [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then
        if ! ver_output="$("$staged_out" -version 2>&1)"; then
            die "新二进制自检 (-version) 失败，拒绝替换现有文件: ${ver_output}"
        fi
        first_ver_line="$(printf '%s\n' "$ver_output" | head -n 1)"
        log_info "二进制可执行自检通过: ${first_ver_line}"
    fi
}

write_systemd_unit() {
    bin_name="$1"
    bin_desc="$2"
    installed_bin="$3"

    mkdir -p "$SYSTEMD_DIR" || die "无法创建 systemd 目录: ${SYSTEMD_DIR}"
    [ -w "$SYSTEMD_DIR" ] || die "无权写入 systemd 目录: ${SYSTEMD_DIR} (测试请指定 --systemd-dir)"

    unit_path="${SYSTEMD_DIR}/${bin_name}.service"
    unit_tmp="${SYSTEMD_DIR}/.${bin_name}.service.tmp.$$"

    cat > "$unit_tmp" <<EOF
[Unit]
Description=${bin_desc}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=wordyeah
Group=wordyeah
EnvironmentFile=-/etc/${bin_name}/${bin_name}.env
ExecStartPre=${installed_bin} -check-config
ExecStart=${installed_bin}
Restart=on-failure
RestartSec=2s
LimitNOFILE=65536

# Security hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/${bin_name}
CapabilityBoundingSet=
AmbientCapabilities=
LockPersonality=true
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
EOF

    chmod 0644 "$unit_tmp"
    mv -f "$unit_tmp" "$unit_path"
    log_info "已生成最小权限 systemd 单元: ${unit_path}"

    if [ "$SYSTEMD_DIR" = "/etc/systemd/system" ] && [ "$(id -u 2>/dev/null || printf '1')" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        log_info "可通过 systemctl enable --now ${bin_name} 启用服务"
    fi
}

install_or_upgrade_one() {
    comp_key="$1"
    set_component_meta "$comp_key"
    target_bin="${RESOLVED_PREFIX}/${COMP_BIN}${BIN_EXT}"

    # 若仅追加 --systemd 且未显式指定版本/升级/离线源、本地已有可执行二进制，直接生成单元
    if [ "$ENABLE_SYSTEMD" -eq 1 ] && [ "$ACTION" = "install" ] && [ "$VERSION_EXPLICIT" -eq 0 ] && [ -z "$FROM_FILE" ] && [ -z "$CUSTOM_MIRROR_URL" ] && [ -x "$target_bin" ]; then
        log_info "检测到已安装 ${target_bin}，直接生成 systemd 单元"
        write_systemd_unit "$COMP_BIN" "$COMP_DESC" "$target_bin"
        return 0
    fi

    ensure_temp_dir
    staged_bin="${TMP_DIR}/staged_${COMP_BIN}${BIN_EXT}"

    if [ -n "$FROM_FILE" ]; then
        [ -f "$FROM_FILE" ] || die "离线文件不存在: ${FROM_FILE}"
        [ -r "$FROM_FILE" ] || die "离线文件不可读: ${FROM_FILE}"
        if [ "$COMPONENT" = "all" ]; then
            case "$FROM_FILE" in
                *.tar.gz|*.tgz) ;;
                *) die "--component all 配合 --from-file 时必须传入包含多组件的 .tar.gz 离线包" ;;
            esac
        fi
        log_info "离线模式安装 ${COMP_BIN}，来源文件: ${FROM_FILE}"
        stage_binary_from_artifact "$FROM_FILE" "$COMP_BIN" "$staged_bin"
    else
        sums_file="${TMP_DIR}/SHA256SUMS_${COMP_BIN}.txt"
        select_mirror_and_fetch_sums "$COMP_REPO" "$VERSION" "$sums_file"
        resolve_asset_and_hash "$sums_file" "$COMP_BIN" "$VERSION"

        asset_url="${ACTIVE_RELEASE_DIR}/${SELECTED_ASSET}"
        download_path="${TMP_DIR}/${SELECTED_ASSET}"
        log_info "正在下载 ${asset_url}"
        http_fetch "$asset_url" "$download_path" 10 300 || \
            die "下载安装包失败: ${asset_url} (状态: ${LAST_HTTP_CODE:-err})"

        actual_hash="$(compute_sha256 "$download_path")"
        if [ "$actual_hash" != "$EXPECTED_HASH" ]; then
            die "SHA256 完整性校验失败 (${SELECTED_ASSET}): 期望 ${EXPECTED_HASH}，实际 ${actual_hash}，已拦截安装且未修改现有文件"
        fi
        log_info "SHA256 校验通过: ${actual_hash}"
        stage_binary_from_artifact "$download_path" "$COMP_BIN" "$staged_bin"
    fi

    mkdir -p "$RESOLVED_PREFIX" || die "无法创建安装目录: ${RESOLVED_PREFIX}"
    STAGED_CLEANUP="${RESOLVED_PREFIX}/.${COMP_BIN}.tmp.$$"
    cp "$staged_bin" "$STAGED_CLEANUP"
    chmod 0755 "$STAGED_CLEANUP"

    if [ "$ACTION" = "upgrade" ] && [ -f "$target_bin" ]; then
        prev_tmp="${RESOLVED_PREFIX}/.${COMP_BIN}.prev.$$"
        cp -p "$target_bin" "$prev_tmp" 2>/dev/null || cp "$target_bin" "$prev_tmp"
        chmod 0755 "$prev_tmp"
        mv -f "$prev_tmp" "${target_bin}.prev"
        log_info "已备份旧二进制为 ${target_bin}.prev"
    fi

    mv -f "$STAGED_CLEANUP" "$target_bin"
    STAGED_CLEANUP=""
    log_info "已原子安装 ${COMP_BIN} 至 ${target_bin}"

    if [ "$ENABLE_SYSTEMD" -eq 1 ]; then
        write_systemd_unit "$COMP_BIN" "$COMP_DESC" "$target_bin"
    fi
}

rollback_one() {
    comp_key="$1"
    set_component_meta "$comp_key"
    target_bin="${RESOLVED_PREFIX}/${COMP_BIN}${BIN_EXT}"
    prev_bin="${target_bin}.prev"

    [ -f "$prev_bin" ] || die "未找到可回滚备份文件: ${prev_bin}"
    [ -x "$prev_bin" ] || die "备份文件不具备可执行权限，拒绝回滚: ${prev_bin}"

    mv -f "$prev_bin" "$target_bin"
    log_info "已原子回滚 ${COMP_BIN} 至上一版本: ${target_bin}"

    if [ -f "${SYSTEMD_DIR}/${COMP_BIN}.service" ] || [ -f "/etc/systemd/system/${COMP_BIN}.service" ]; then
        log_info "检测到 systemd 服务单元，请执行重启使回滚生效: sudo systemctl restart ${COMP_BIN}"
    fi
}

uninstall_one() {
    comp_key="$1"
    set_component_meta "$comp_key"
    target_bin="${RESOLVED_PREFIX}/${COMP_BIN}${BIN_EXT}"
    prev_bin="${target_bin}.prev"
    unit_path="${SYSTEMD_DIR}/${COMP_BIN}.service"

    if [ -f "$target_bin" ]; then
        rm -f "$target_bin"
        log_info "已移除二进制文件: ${target_bin}"
    else
        log_info "未检测到二进制文件: ${target_bin} (无需移除)"
    fi

    if [ -f "$prev_bin" ]; then
        rm -f "$prev_bin"
        log_info "已清理升级备份文件: ${prev_bin}"
    fi

    if [ -f "$unit_path" ]; then
        if [ -w "$SYSTEMD_DIR" ]; then
            rm -f "$unit_path"
            log_info "已移除 systemd 单元文件: ${unit_path}"
        else
            log_warn "保留只读目录下的 systemd 单元 ${unit_path} (可使用 sudo 手动移除)"
        fi
    fi

    log_info "已保留配置目录 (/etc/${COMP_BIN}) 与数据目录 (/var/lib/${COMP_BIN})，未删除任何用户数据"
}

run_dry_run() {
    log_info "[DRY-RUN] 预演模式开启，不会写入或修改任何磁盘文件"
    log_info "[DRY-RUN] 操作模式: ${ACTION} | 组件: ${COMPONENT} | 版本: ${VERSION} | 平台: ${TARGET_OS}/${TARGET_ARCH}"
    log_info "[DRY-RUN] 目标安装目录: ${RESOLVED_PREFIX}"

    for comp_key in $(component_list); do
        set_component_meta "$comp_key"
        target_bin="${RESOLVED_PREFIX}/${COMP_BIN}${BIN_EXT}"
        asset_preview="${COMP_BIN}-${VERSION}-${TARGET_OS}-${TARGET_ARCH}${BIN_EXT}"

        case "$ACTION" in
            install|upgrade)
                if [ -n "$FROM_FILE" ]; then
                    log_info "[DRY-RUN] 离线安装源: ${FROM_FILE} -> ${target_bin}"
                elif [ -n "$CUSTOM_MIRROR_URL" ]; then
                    log_info "[DRY-RUN] 下载源 (自定义): ${CUSTOM_MIRROR_URL}/${COMP_REPO}/releases/download/${VERSION}/${asset_preview}"
                elif [ "$MIRROR" = "cn" ]; then
                    log_info "[DRY-RUN] 下载源 (CN): ${CN_BASE_URL}/${COMP_REPO}/releases/download/${VERSION}/${asset_preview}"
                elif [ "$MIRROR" = "global" ]; then
                    log_info "[DRY-RUN] 下载源 (Global): ${GLOBAL_BASE_URL}/${COMP_REPO}/releases/download/${VERSION}/${asset_preview}"
                else
                    log_info "[DRY-RUN] 首选源 (CN, 2s 超时探测): ${CN_BASE_URL}/${COMP_REPO}/releases/download/${VERSION}/${asset_preview}"
                    log_info "[DRY-RUN] 备选源 (Global 自动回退): ${GLOBAL_BASE_URL}/${COMP_REPO}/releases/download/${VERSION}/${asset_preview}"
                fi
                log_info "[DRY-RUN] 步骤: 校验 SHA256SUMS.txt -> 试跑 ${COMP_BIN} -version -> 原子写入 ${target_bin}"
                if [ "$ACTION" = "upgrade" ]; then
                    log_info "[DRY-RUN] 升级备份路径: ${target_bin}.prev"
                fi
                if [ "$ENABLE_SYSTEMD" -eq 1 ]; then
                    log_info "[DRY-RUN] 将生成 systemd 单元: ${SYSTEMD_DIR}/${COMP_BIN}.service"
                fi
                ;;
            rollback)
                log_info "[DRY-RUN] 将检查 ${target_bin}.prev 并原子切回 ${target_bin}"
                ;;
            uninstall)
                log_info "[DRY-RUN] 将移除 ${target_bin} (保留 /etc/${COMP_BIN} 与 /var/lib/${COMP_BIN})"
                ;;
        esac
    done
}

main() {
    parse_args "$@"
    detect_os_arch
    resolve_install_prefix

    if [ "$DRY_RUN" -eq 1 ]; then
        run_dry_run
        exit 0
    fi

    for comp_key in $(component_list); do
        case "$ACTION" in
            install|upgrade) install_or_upgrade_one "$comp_key" ;;
            rollback) rollback_one "$comp_key" ;;
            uninstall) uninstall_one "$comp_key" ;;
        esac
    done
}

main "$@"
