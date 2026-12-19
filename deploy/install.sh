#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# rustmail 交互式一键安装脚本
#
# 目标：在一台干净的 Linux（Ubuntu 22.04 / Debian 12 为主，x86_64 / aarch64）上，用交互式问答
#       完成「系统检查 → 域名 → 证书 → 管理员 → 目录 → 二进制 → 配置 →
#       DKIM → systemd/nginx → 启动自检 → DNS 清单」全流程。
#
# 用法：
#   sudo bash deploy/install.sh                    # 全交互
#   curl -fsSL <raw>/deploy/install.sh | sudo bash  # 自举安装（按本机架构自动下载发布包）
#   sudo bash deploy/install.sh --help             # 全部参数
#
# 设计约束（见 docs/deployment/one-click.md）：
#   - set -euo pipefail 下运行；任何失败都打印位置、日志路径与回滚方式；
#   - 每个输入都有默认值，非法输入重新询问（无人值守模式则直接报错退出）；
#   - 系统修改前先展示动作并确认；--dry-run 只打印计划、不落盘；
#   - 幂等：重复执行检测已有安装，走「修复 / 覆盖 / 退出」分支；
#   - 不打印密码到日志；随机密码只在生成时显示一次；
#   - 不修改本机之外的任何东西；测试可用 --prefix 把安装根目录挪到临时目录。
# ---------------------------------------------------------------------------

set -euo pipefail

readonly SCRIPT_VERSION="1.0.0"
readonly REPO_SLUG="awin-g/rustmail"
readonly REPO_URL="https://github.com/${REPO_SLUG}"
readonly DOCS_URL="https://awin-g.github.io/rustmail"
readonly SERVICE_USER="rustmail"
readonly SERVICE_NAME="rustmail"
readonly TOTAL_STEPS=9
readonly DEFAULT_MEMORY_SOFT=100
readonly DEFAULT_MEMORY_HARD=140
readonly MEMORY_HARD_CAP=150

# ---------------------------------------------------------------------------
# 全局状态
# ---------------------------------------------------------------------------

# 颜色（setup_colors 里按 TTY / NO_COLOR 决定是否为空串）
C_RESET=""
C_BOLD=""
C_DIM=""
C_RED=""
C_GREEN=""
C_YELLOW=""
C_CYAN=""
C_MAGENTA=""

# 运行模式
DRY_RUN=0
ASSUME_YES=0
NON_INTERACTIVE=0
NO_COLOR_FLAG=0
SKIP_SYSTEMD=0
UNINSTALL=0
PURGE=0
INTERACTIVE=0
PROMPT_FD=0

# 用户输入 / 推导值
PREFIX=""
PREFIX_MODE=0
DOMAIN=""
SECOND_DOMAIN=""
HOSTNAME_MAIL=""
ENABLE_BYOD=0
TLS_MODE="acme"
ACME_METHOD="dns"
ACME_DNS="dns_cf"
ACME_EMAIL=""
EXISTING_CERT=""
EXISTING_KEY=""
ADMIN_USER="admin"
ADMIN_PASSWORD=""
ADMIN_PASSWORD_GENERATED=0
MEMORY_SOFT="$DEFAULT_MEMORY_SOFT"
MEMORY_HARD="$DEFAULT_MEMORY_HARD"
DKIM_SELECTOR="default"
NGINX_CHOICE="auto"
LOCAL_BINARY=""
RELEASE_VERSION=""
RELEASE_BASE="https://github.com/${REPO_SLUG}/releases"
PUBLIC_IP=""
PUBLIC_IPV6=""
REPAIR_FORCE=0
OVERWRITE_FORCE=0
LOG_FILE_OVERRIDE=""

# 哪些值来自命令行（命令行给过的值不再重复提问）
DOMAIN_SET=0
SECOND_SET=0
HOSTNAME_SET=0
BYOD_SET=0
TLS_SET=0
ACME_METHOD_SET=0
ACME_DNS_SET=0
ACME_EMAIL_SET=0
ADMIN_USER_SET=0
MEMORY_SOFT_SET=0
MEMORY_HARD_SET=0

# 安装模式：install / repair / overwrite
INSTALL_MODE="install"

# 路径（compute_paths 里按 prefix 计算）
OPT_DIR=""
BIN_DIR=""
BIN_PATH=""
ETC_DIR=""
CONFIG_FILE=""
TLS_DIR=""
DKIM_DIR=""
DATA_DIR=""
SPOOL_DIR=""
MAILDIR_BASE=""
LOG_DIR=""
UNIT_FILE=""
NGINX_CONF=""
BACKUP_DIR=""
LOG_FILE=""
ADMIN_PORT="8443"
SERVICE_GROUP="$SERVICE_USER"

# 解析出来的「已有安装」信息
EXISTING_VERSION=""
EX_HOSTNAME=""
EX_DOMAINS=()
EX_CERT=""
EX_KEY=""
EX_BYOD=0
EX_MEMORY_SOFT=""
EX_MEMORY_HARD=""
EX_ADMIN_ACCOUNT=""
EX_MAILAUTH_ENABLED=0
DKIM_DOMAINS=()
DKIM_SELECTORS=()
DKIM_PATHS=()
DKIM_PUBKEYS=()
DOMAINS=()

# 模板 / 临时文件
SCRIPT_DIR=""
TEMPLATE_FILE=""
RELEASE_DIR=""
TMP_WORK_DIR=""
TMP_FILES=()

# 日志与回滚
LOG_READY=0
ROLLBACK_DONE=0
PASSWORD_PRINTED=0
RB_KIND=()
RB_ARG=()
RB_ARG2=()

# 当前步骤标题，失败提示用
CURRENT_STEP=""

# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------

setup_colors() {
    if [[ "$NO_COLOR_FLAG" -eq 0 && -t 1 && -z "${NO_COLOR:-}" ]]; then
        C_RESET=$'\033[0m'
        C_BOLD=$'\033[1m'
        C_DIM=$'\033[2m'
        C_RED=$'\033[31m'
        C_GREEN=$'\033[32m'
        C_YELLOW=$'\033[33m'
        C_CYAN=$'\033[36m'
        C_MAGENTA=$'\033[35m'
    fi
}

say() {
    printf '%s\n' "$*"
}

info() {
    printf '%s\n' "${C_CYAN}ℹ${C_RESET} $*"
}

ok() {
    printf '%s\n' "${C_GREEN}✔${C_RESET} $*"
}

warn() {
    printf '%s\n' "${C_YELLOW}⚠${C_RESET} $*" >&2
}

err() {
    printf '%s\n' "${C_RED}✖${C_RESET} $*" >&2
}

hint() {
    printf '    %s\n' "$*"
}

hr() {
    printf '%s\n' "${C_DIM}────────────────────────────────────────────────────────────────────────${C_RESET}"
}

title() {
    printf '\n%s\n' "${C_BOLD}${C_MAGENTA}▌ $*${C_RESET}"
}

step_header() {
    local n=$1
    local text=$2
    CURRENT_STEP="$text"
    printf '\n'
    hr
    printf '%s\n' "${C_BOLD}${C_CYAN}Step ${n}/${TOTAL_STEPS} · ${text}${C_RESET}"
    hr
    log "== Step ${n}/${TOTAL_STEPS}: ${text} =="
}

step_done() {
    ok "Step ${CURRENT_STEP} 完成"
}

# 每个步骤固定的五段说明：做什么 / 为什么 / 影响 / 默认值 / 回退
step_explain() {
    info "这一步做什么：${1}"
    info "为什么需要它：${2}"
    info "会影响什么：${3}"
    info "默认值：${4}"
    info "如何回退：${5}"
}

# ---------------------------------------------------------------------------
# 日志
# ---------------------------------------------------------------------------

log() {
    if [[ "$LOG_READY" -eq 1 ]]; then
        printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >>"$LOG_FILE" 2>/dev/null || true
    fi
}

redact_args() {
    local -a out=()
    local a skip=0
    for a in "$@"; do
        if [[ "$skip" -eq 1 ]]; then
            out+=("***")
            skip=0
            continue
        fi
        case "$a" in
            --admin-password)
                out+=("$a")
                skip=1
                ;;
            *) out+=("$a") ;;
        esac
    done
    printf '%s ' "${out[@]}"
}

log_init() {
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log "dry-run：不创建日志文件（目标路径 ${LOG_FILE}）"
        return 0
    fi
    local dir
    dir=$(dirname -- "$LOG_FILE")
    if ! mkdir -p -- "$dir" 2>/dev/null; then
        LOG_FILE="${TMPDIR:-/tmp}/rustmail-install.log"
        warn "无法创建日志目录 ${dir}，日志改写到 ${LOG_FILE}"
    fi
    if ! { : >>"$LOG_FILE"; } 2>/dev/null; then
        LOG_FILE="${TMPDIR:-/tmp}/rustmail-install.log"
        warn "无法写入 ${LOG_FILE}，日志改写到 ${LOG_FILE}"
    fi
    if { : >>"$LOG_FILE"; } 2>/dev/null; then
        LOG_READY=1
        chmod 0600 -- "$LOG_FILE" 2>/dev/null || true
        log "===== rustmail 安装脚本 v${SCRIPT_VERSION} 开始 ====="
        log "参数：$(redact_args "$@")"
    else
        LOG_READY=0
        warn "安装日志不可写，本次只在终端输出"
    fi
}

# 执行命令（输出进日志，失败时把输出打到终端）；dry-run 只打印
run_cmd() {
    log "RUN: $*"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] $*"
        return 0
    fi
    local out
    if ! out=$("$@" 2>&1); then
        err "命令执行失败：$*"
        printf '%s\n' "$out" >&2
        if [[ "$LOG_READY" -eq 1 ]]; then
            printf '%s\n' "$out" >>"$LOG_FILE" 2>/dev/null || true
        fi
        return 1
    fi
    if [[ "$LOG_READY" -eq 1 && -n "$out" ]]; then
        printf '%s\n' "$out" >>"$LOG_FILE" 2>/dev/null || true
    fi
    return 0
}

# 执行命令并实时显示输出（用于 acme.sh / systemctl status 这类长命令）
run_stream() {
    log "RUN(stream): $*"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] $*"
        return 0
    fi
    local rc=0
    if [[ "$LOG_READY" -eq 1 ]]; then
        "$@" 2>&1 | tee -a "$LOG_FILE" >&2 || rc=$?
    else
        "$@" >&2 || rc=$?
    fi
    return "$rc"
}

# ---------------------------------------------------------------------------
# 输入
# ---------------------------------------------------------------------------

setup_prompt_fd() {
    PROMPT_FD=0
    INTERACTIVE=0
    if [[ -t 0 ]]; then
        INTERACTIVE=1
        PROMPT_FD=0
    elif { exec 3</dev/tty; } 2>/dev/null; then
        # curl | bash 时 stdin 是脚本本身，交互必须改从 /dev/tty 读
        INTERACTIVE=1
        PROMPT_FD=3
    fi
}

read_line() {
    local __var=$1
    # shellcheck disable=SC2229  # 这里确实要按「变量名」读取（间接赋值）
    IFS= read -r -u "$PROMPT_FD" "$__var"
}

read_secret() {
    local __var=$1
    local value=""
    if ! IFS= read -rs -u "$PROMPT_FD" value; then
        printf '\n' >&2
        return 1
    fi
    printf '\n' >&2
    printf -v "$__var" '%s' "$value"
    return 0
}

trim() {
    local s=$1
    s=${s#"${s%%[![:space:]]*}"}
    s=${s%"${s##*[![:space:]]}"}
    printf '%s' "$s"
}

# 询问一个值：变量名 / 提示 / 默认值 / 校验函数（可空）
ask_input() {
    local __var=$1
    local prompt=$2
    local def=${3-}
    local validator=${4-}
    local input=""
    while :; do
        if [[ "$INTERACTIVE" -eq 1 ]]; then
            if [[ -n "$def" ]]; then
                printf '  %s %s[默认: %s]%s ' "$prompt" "$C_DIM" "$def" "$C_RESET"
            else
                printf '  %s ' "$prompt"
            fi
            if ! read_line input; then
                err "读取输入失败，安装中止"
                exit 2
            fi
            input=$(trim "$input")
            input=${input:-$def}
        else
            input=$def
        fi
        if [[ -z "$input" ]]; then
            if [[ "$INTERACTIVE" -eq 0 ]]; then
                err "无人值守模式缺少必填参数：${prompt}"
                err "请用对应命令行参数提供（见 --help），或改用交互模式运行"
                exit 2
            fi
            warn "不能为空，请重新输入"
            continue
        fi
        if [[ -n "$validator" ]] && ! "$validator" "$input"; then
            if [[ "$INTERACTIVE" -eq 0 ]]; then
                err "参数不合法：${prompt}=${input}"
                exit 2
            fi
            continue
        fi
        printf -v "$__var" '%s' "$input"
        log "输入 ${prompt} = ${input}"
        return 0
    done
}

# 询问是/否：提示 / 默认值（y|n）
confirm_yn() {
    local prompt=$1
    local def=${2:-y}
    local answer=""
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] 跳过确认：${prompt}"
        return 0
    fi
    if [[ "$ASSUME_YES" -eq 1 ]]; then
        info "已确认（--yes）：${prompt}"
        return 0
    fi
    if [[ "$INTERACTIVE" -eq 0 ]]; then
        err "无人值守模式需要 --yes 才能执行系统修改：${prompt}"
        exit 2
    fi
    while :; do
        if [[ "$def" == "y" ]]; then
            printf '  %s [Y/n]: ' "$prompt"
        else
            printf '  %s [y/N]: ' "$prompt"
        fi
        if ! read_line answer; then
            err "读取输入失败，安装中止"
            exit 2
        fi
        answer=${answer:-$def}
        case "${answer,,}" in
            y | yes | 是) return 0 ;;
            n | no | 否) return 1 ;;
            *) warn "请输入 y 或 n" ;;
        esac
    done
}

# 菜单选择：变量名 / 提示 / 默认序号 / "值|说明" ...
ask_menu() {
    local __var=$1
    local prompt=$2
    local def=$3
    shift 3
    local -a opts=("$@")
    local i __menu_choice
    if [[ "$INTERACTIVE" -eq 0 ]]; then
        printf -v "$__var" '%s' "${opts[def - 1]%%|*}"
        return 0
    fi
    printf '  %s\n' "$prompt"
    for i in "${!opts[@]}"; do
        printf '    %s) %s\n' "$((i + 1))" "${opts[i]#*|}"
    done
    while :; do
        printf '  选择 [默认 %s]: ' "$def"
        if ! read_line __menu_choice; then
            err "读取输入失败，安装中止"
            exit 2
        fi
        __menu_choice=${__menu_choice:-$def}
        if [[ "$__menu_choice" =~ ^[0-9]+$ ]] && (($__menu_choice >= 1 && $__menu_choice <= ${#opts[@]})); then
            printf -v "$__var" '%s' "${opts[__menu_choice - 1]%%|*}"
            return 0
        fi
        warn "请输入 1-${#opts[@]} 之间的数字"
    done
}

# ---------------------------------------------------------------------------
# 校验
# ---------------------------------------------------------------------------

valid_domain() {
    local d=$1
    if [[ ${#d} -gt 253 ]]; then
        warn "域名过长（最多 253 字符）"
        return 1
    fi
    if [[ ! "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]; then
        warn "域名格式不正确：${d}（示例 example.com，不能带协议/路径/空格）"
        return 1
    fi
    return 0
}

valid_username() {
    local u=$1
    if [[ ${#u} -gt 64 ]]; then
        warn "用户名最多 64 字节"
        return 1
    fi
    if [[ "$u" =~ ^[a-z0-9][a-z0-9._-]*$ ]] && [[ "$u" != *".."* ]]; then
        return 0
    fi
    warn "用户名只允许小写字母、数字与 . _ -，且不能以 . 开头、不能含 .."
    return 1
}

valid_password() {
    local LC_ALL=C
    local len=${#1}
    if ((len < 8 || len > 128)); then
        warn "密码长度必须是 8..=128 字节（当前 ${len}）"
        return 1
    fi
    return 0
}

valid_email() {
    local e=$1
    if [[ "$e" =~ ^[^@[:space:]]+@[A-Za-z0-9.-]+$ ]]; then
        return 0
    fi
    warn "邮箱格式不正确：${e}"
    return 1
}

valid_ipv4() {
    local ip=$1
    local part
    if [[ ! "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        warn "IPv4 格式不正确：${ip}"
        return 1
    fi
    local IFS='.'
    for part in $ip; do
        if ((10#$part > 255)); then
            warn "IPv4 段超出 0-255：${ip}"
            return 1
        fi
    done
    return 0
}

valid_ipv6() {
    local ip=$1
    if [[ "$ip" =~ ^[0-9A-Fa-f:]+$ ]] && [[ "$ip" == *:* ]]; then
        return 0
    fi
    warn "IPv6 格式不正确：${ip}"
    return 1
}

valid_memory_soft() {
    if [[ ! "$1" =~ ^[0-9]+$ ]] || ((10#$1 < 16)); then
        warn "内存软上限必须是 >=16 的整数（MiB）"
        return 1
    fi
    return 0
}

valid_memory_hard() {
    local v=$1
    if [[ ! "$v" =~ ^[0-9]+$ ]] || ((10#$v < 32)); then
        warn "内存硬上限必须是 >=32 的整数（MiB）"
        return 1
    fi
    if ((10#$v > MEMORY_HARD_CAP)); then
        warn "内存硬上限不能超过 ${MEMORY_HARD_CAP}MiB（配置校验硬红线）"
        return 1
    fi
    if ((10#$v <= 10#$MEMORY_SOFT)); then
        warn "内存硬上限必须大于软上限（${MEMORY_SOFT}MiB）"
        return 1
    fi
    return 0
}

valid_selector() {
    local s=$1
    if [[ "$s" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
        return 0
    fi
    warn "DKIM selector 只允许字母、数字与 . _ -"
    return 1
}

valid_prefix() {
    local p=$1
    if [[ "$p" != /* ]]; then
        warn "--prefix 必须是绝对路径（如 /tmp/opencode/install-test）"
        return 1
    fi
    if [[ "$p" == "/" ]]; then
        warn "--prefix 不能是 /（想装到系统默认位置就不要传 --prefix）"
        return 1
    fi
    if [[ "$p" == *$'\n'* ]]; then
        warn "--prefix 不能包含换行"
        return 1
    fi
    return 0
}

valid_release_version() {
    local v=$1
    if [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        return 0
    fi
    warn "版本号形如 0.2.0（不带 v 前缀）"
    return 1
}

# ---------------------------------------------------------------------------
# 路径与系统探测
# ---------------------------------------------------------------------------

compute_paths() {
    local root=$PREFIX
    if [[ -n "$root" ]]; then
        PREFIX_MODE=1
    fi
    OPT_DIR="${root}/opt/rustmail"
    BIN_DIR="${OPT_DIR}/bin"
    BIN_PATH="${BIN_DIR}/rustmail"
    ETC_DIR="${root}/etc/rustmail"
    CONFIG_FILE="${ETC_DIR}/config.toml"
    TLS_DIR="${ETC_DIR}/tls"
    DKIM_DIR="${ETC_DIR}/dkim"
    DATA_DIR="${root}/var/lib/rustmail"
    SPOOL_DIR="${root}/var/spool/rustmail"
    MAILDIR_BASE="${root}/var/mail"
    LOG_DIR="${root}/var/log/rustmail"
    UNIT_FILE="${root}/etc/systemd/system/${SERVICE_NAME}.service"
    NGINX_CONF="${root}/etc/nginx/conf.d/rustmail.conf"
    if [[ -n "$LOG_FILE_OVERRIDE" ]]; then
        LOG_FILE="$LOG_FILE_OVERRIDE"
    else
        LOG_FILE="${root}/var/log/rustmail-install.log"
    fi
    BACKUP_DIR="${ETC_DIR}/backup-$(date '+%Y%m%d-%H%M%S')"
}

service_user_exists() {
    getent passwd "$SERVICE_USER" >/dev/null 2>&1
}

detect_arch() {
    uname -m
}

# 把 uname -m 映射为发布包里的架构名（x86_64 / aarch64）；不支持的架构返回非 0。
# 发布包命名：rustmail-<版本>-<arch>-linux-gnu.tar.gz，x86_64 保持 0.1.2 起的旧命名。
release_arch() {
    case "$(detect_arch)" in
        x86_64 | amd64) printf 'x86_64' ;;
        aarch64 | arm64) printf 'aarch64' ;;
        *) return 1 ;;
    esac
}

detect_os() {
    if [[ -r /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        printf '%s %s' "${ID:-unknown}" "${VERSION_ID:-}"
    else
        printf 'unknown'
    fi
}

total_mem_mib() {
    awk '/^MemTotal:/ {printf "%d", $2 / 1024}' /proc/meminfo 2>/dev/null || printf '0'
}

free_disk_mib() {
    local path=$1
    local probe=$path
    while [[ ! -e "$probe" && "$probe" != "/" ]]; do
        probe=$(dirname -- "$probe")
    done
    df -Pk -- "$probe" 2>/dev/null | awk 'NR==2 {printf "%d", $4 / 1024}' || printf '0'
}

port_in_use() {
    local port=$1
    if command -v ss >/dev/null 2>&1; then
        ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${port}$"
        return $?
    fi
    if command -v netstat >/dev/null 2>&1; then
        netstat -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${port}$"
        return $?
    fi
    if (exec 3<>"/dev/tcp/127.0.0.1/${port}") >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

port_owner_cmd() {
    printf 'ss -ltnp "sport = :%s"   # 或 lsof -i :%s' "$1" "$1"
}

systemd_available() {
    command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]
}

command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# 以服务账号身份执行命令：优先 sudo，其次 runuser（最小化镜像里常常没有 sudo）
as_service_user() {
    if command_exists sudo; then
        sudo -u "$SERVICE_USER" "$@"
    elif command_exists runuser; then
        runuser -u "$SERVICE_USER" -- "$@"
    else
        su -s /bin/sh "$SERVICE_USER" -c "$(printf '%q ' "$@")"
    fi
}

# ---------------------------------------------------------------------------
# 失败处理与回滚
# ---------------------------------------------------------------------------

print_failure_hints() {
    err "排查建议："
    hint "1) 完整日志：${LOG_FILE}"
    hint "2) 失败步骤：${CURRENT_STEP:-初始化}"
    if [[ "$SKIP_SYSTEMD" -eq 0 && "$PREFIX_MODE" -eq 0 ]]; then
        hint "3) 服务日志：journalctl -u ${SERVICE_NAME} -n 80 --no-pager"
    fi
    hint "4) 回滚/卸载：sudo bash install.sh --uninstall（默认保留配置与数据）"
    hint "5) 文档：${DOCS_URL}/deployment/troubleshooting/"
}

# 回滚：只撤销「本次安装」的改动，邮件数据/配置默认保留
do_rollback() {
    if [[ "$ROLLBACK_DONE" -eq 1 ]]; then
        return 0
    fi
    ROLLBACK_DONE=1
    trap - ERR
    printf '\n'
    warn "开始回滚本次安装的系统改动（邮件数据与配置会保留，方便排查）……"
    local i kind a b
    for ((i = ${#RB_KIND[@]} - 1; i >= 0; i--)); do
        kind=${RB_KIND[i]}
        a=${RB_ARG[i]:-}
        b=${RB_ARG2[i]:-}
        case "$kind" in
            service)
                if [[ "$DRY_RUN" -eq 0 && "$PREFIX_MODE" -eq 0 && "$SKIP_SYSTEMD" -eq 0 ]]; then
                    systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
                    ok "已停止并禁用 ${SERVICE_NAME}.service"
                fi
                ;;
            restore)
                if [[ -e "$b" ]]; then
                    cp -a -- "$b" "$a" && ok "已恢复 ${a}"
                else
                    warn "备份缺失，无法恢复 ${a}（备份路径 ${b}）"
                fi
                ;;
            newfile)
                if [[ -e "$a" ]]; then
                    rm -f -- "$a" && ok "已删除新文件 ${a}"
                fi
                ;;
            newdir)
                if rmdir -- "$a" 2>/dev/null; then
                    ok "已删除新目录 ${a}"
                else
                    hint "保留非空目录 ${a}（里面有数据，未删除）"
                fi
                ;;
            user)
                if [[ "$DRY_RUN" -eq 0 && "$PREFIX_MODE" -eq 0 && "$EUID" -eq 0 ]]; then
                    if userdel "$a" >/dev/null 2>&1; then
                        ok "已删除系统用户 ${a}"
                    else
                        warn "系统用户 ${a} 未删除（可能有进程占用）"
                    fi
                fi
                ;;
            *) ;;
        esac
    done
    RB_KIND=()
    RB_ARG=()
    RB_ARG2=()
    if [[ "$DRY_RUN" -eq 0 && "$PREFIX_MODE" -eq 0 && "$SKIP_SYSTEMD" -eq 0 ]]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    warn "回滚完成。保留：${CONFIG_FILE}、${DATA_DIR}、${LOG_FILE}（确认无用后可手动删除）"
    log "回滚完成"
}

die() {
    local msg=$1
    local code=${2:-1}
    err "${msg}"
    err "位置：${CURRENT_STEP:-初始化}；日志：${LOG_FILE}"
    if [[ ${#RB_KIND[@]} -gt 0 && "$ROLLBACK_DONE" -eq 0 ]]; then
        do_rollback
    fi
    print_failure_hints
    exit "$code"
}

_err_trap() {
    local status=$?
    trap - ERR
    die "脚本执行失败（退出码 ${status}）：${BASH_COMMAND}"
}

cleanup_tmp() {
    local f
    if [[ ${#TMP_FILES[@]} -gt 0 ]]; then
        for f in "${TMP_FILES[@]}"; do
            [[ -n "$f" && -e "$f" ]] && rm -f -- "$f"
        done
        TMP_FILES=()
    fi
    if [[ -n "${TMP_WORK_DIR:-}" && -d "${TMP_WORK_DIR:-}" ]]; then
        # 只删除本脚本用 mktemp 创建的目录，避免误删
        if [[ "${TMP_WORK_DIR##*/}" == rustmail-install.* ]]; then
            rm -rf -- "$TMP_WORK_DIR"
        fi
        TMP_WORK_DIR=""
    fi
}

# ---------------------------------------------------------------------------
# 目录 / 文件 / 回滚登记
# ---------------------------------------------------------------------------

track_new_dir() {
    RB_KIND+=("newdir")
    RB_ARG+=("$1")
    RB_ARG2+=("")
}

track_new_file() {
    RB_KIND+=("newfile")
    RB_ARG+=("$1")
    RB_ARG2+=("")
}

track_service() {
    local i
    for i in "${!RB_KIND[@]}"; do
        if [[ "${RB_KIND[i]}" == "service" ]]; then
            return 0
        fi
    done
    RB_KIND+=("service")
    RB_ARG+=("$SERVICE_NAME")
    RB_ARG2+=("")
}

backup_file() {
    local f=$1
    [[ -e "$f" ]] || return 0
    local dest i name
    for i in "${!RB_KIND[@]}"; do
        if [[ "${RB_KIND[i]}" == "restore" && "${RB_ARG[i]}" == "$f" ]]; then
            return 0
        fi
    done
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] 备份 ${f} → ${BACKUP_DIR}/…"
        return 0
    fi
    name=$(basename -- "$f")
    dest="${BACKUP_DIR}/${name}"
    i=1
    while [[ -e "$dest" ]]; do
        dest="${BACKUP_DIR}/${name}.${i}"
        i=$((i + 1))
    done
    if ! mkdir -p -- "$BACKUP_DIR"; then
        die "无法创建备份目录：${BACKUP_DIR}"
    fi
    if ! cp -a -- "$f" "$dest"; then
        die "备份失败：${f} → ${dest}"
    fi
    RB_KIND+=("restore")
    RB_ARG+=("$f")
    RB_ARG2+=("$dest")
    log "备份 ${f} → ${dest}"
}

ensure_dir_owned() {
    local dir=$1
    local mode=$2
    local owner=$3
    local group=$4
    if [[ -d "$dir" ]]; then
        if [[ "$DRY_RUN" -eq 0 && "$EUID" -eq 0 && "$PREFIX_MODE" -eq 0 ]]; then
            chown "${owner}:${group}" -- "$dir" 2>/dev/null || true
            chmod "$mode" -- "$dir" 2>/dev/null || true
        fi
        return 0
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
        if [[ "$PREFIX_MODE" -eq 1 ]]; then
            hint "[dry-run] mkdir -p ${dir}（${mode}）"
        else
            hint "[dry-run] install -d -o ${owner} -g ${group} -m ${mode} ${dir}"
        fi
        return 0
    fi
    track_new_dir "$dir"
    if [[ "$EUID" -eq 0 && "$PREFIX_MODE" -eq 0 ]]; then
        if ! install -d -o "$owner" -g "$group" -m "$mode" -- "$dir"; then
            die "创建目录失败：${dir}"
        fi
    else
        if ! mkdir -p -- "$dir"; then
            die "创建目录失败：${dir}"
        fi
        chmod "$mode" -- "$dir" 2>/dev/null || true
    fi
    log "创建目录 ${dir}（${owner}:${group} ${mode}）"
}

# 用 stdin 内容原子写入文件
write_file_from_stdin() {
    local dest=$1
    local mode=$2
    local owner=${3:-root}
    local group=${4:-root}
    local track=${5:-1}
    local dir tmp
    dir=$(dirname -- "$dest")
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] 将写入 ${dest}（${mode} ${owner}:${group}）"
        cat >/dev/null
        return 0
    fi
    ensure_dir_owned "$dir" 0755 "$owner" "$group"
    if ! tmp=$(mktemp "${dir}/.rustmail-install.XXXXXX"); then
        die "创建临时文件失败：${dir}"
    fi
    TMP_FILES+=("$tmp")
    if ! cat >"$tmp"; then
        rm -f -- "$tmp"
        die "写入临时文件失败：${tmp}"
    fi
    chmod "$mode" -- "$tmp"
    if [[ "$EUID" -eq 0 && "$PREFIX_MODE" -eq 0 ]]; then
        chown "${owner}:${group}" -- "$tmp" 2>/dev/null || true
    fi
    if [[ -e "$dest" ]]; then
        backup_file "$dest"
    elif [[ "$track" -eq 1 ]]; then
        track_new_file "$dest"
    fi
    if ! mv -f -- "$tmp" "$dest"; then
        rm -f -- "$tmp"
        die "替换文件失败：${dest}"
    fi
    log "写入 ${dest}"
}

# 内容相同则不动，不同则备份后替换
write_file_if_changed() {
    local dest=$1
    local mode=$2
    local owner=${3:-root}
    local group=${4:-root}
    local tmp rc=0
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] 将写入/更新 ${dest}"
        cat >/dev/null
        return 0
    fi
    tmp=$(mktemp)
    cat >"$tmp"
    if [[ -f "$dest" ]] && cmp -s -- "$tmp" "$dest"; then
        rm -f -- "$tmp"
        info "内容无变化，保持 ${dest}"
        return 0
    fi
    write_file_from_stdin "$dest" "$mode" "$owner" "$group" <"$tmp" || rc=$?
    rm -f -- "$tmp"
    return "$rc"
}

install_binary() {
    local src=$1
    local mode=0755
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] install -m ${mode} ${src} ${BIN_PATH}"
        return 0
    fi
    ensure_dir_owned "$BIN_DIR" 0755 root root
    if [[ -e "$BIN_PATH" ]]; then
        backup_file "$BIN_PATH"
    else
        track_new_file "$BIN_PATH"
    fi
    if [[ "$EUID" -eq 0 && "$PREFIX_MODE" -eq 0 ]]; then
        if ! install -m "$mode" -o root -g root -- "$src" "$BIN_PATH"; then
            die "安装二进制失败：${src} → ${BIN_PATH}"
        fi
    else
        if ! install -m "$mode" -- "$src" "$BIN_PATH"; then
            die "安装二进制失败：${src} → ${BIN_PATH}"
        fi
    fi
    log "安装二进制 ${BIN_PATH}"
}

# ---------------------------------------------------------------------------
# 模板定位与渲染
# ---------------------------------------------------------------------------

ensure_work_dir() {
    [[ -n "$TMP_WORK_DIR" && -d "$TMP_WORK_DIR" ]] && return 0
    TMP_WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/rustmail-install.XXXXXXXX")
    log "临时目录 ${TMP_WORK_DIR}"
}


# ---------------------------------------------------------------------------
# 内置兜底模板
#
# 从发布包 / 仓库里找不到 deploy/ 模板时（例如 `curl | bash` 但没网、或只给了
# `--binary` 的离线安装），用这里的内置副本兜底，保证安装流程不会中断。
# 内容与仓库 deploy/ 下的模板保持一致；发布包存在时永远优先用发布包里的。
# ---------------------------------------------------------------------------
embedded_template() {
    local name=$1
    case "$name" in
        config.example.toml)
            cat <<'RUSTMAIL_EOF'
# rustmail 配置示例（部署到 /etc/rustmail/config.toml，权限 0600）
# 字段语义见 docs/architecture/overview.md §5

[server]
hostname = "mail.example.com"
# 多域名：同一账号，任意域名解析过来都一样用（D18/D19）
domains = ["example.com", "mail.example.com"]
data_dir = "/var/lib/rustmail"
maildir_base = "/var/mail"
spool_dir = "/var/spool/rustmail"

[listen]
smtp = "0.0.0.0:25"
submission = "0.0.0.0:587"
submissions = "0.0.0.0:465"
imaps = "0.0.0.0:993"
pop3s = "0.0.0.0:995"
# 管理 API 只允许回环（由 nginx 反代，ADR-0001）
admin = "127.0.0.1:8443"

[tls]
cert = "/etc/rustmail/tls/fullchain.pem"
key = "/etc/rustmail/tls/privkey.pem"

[limits]
max_message_size = 52428800      # 50 MiB
max_recipients = 100
max_connections = 2048
idle_timeout_secs = 1800
read_timeout_secs = 300
per_connection_memory_kib = 256
# 外置字面量（APPEND 大邮件）全局磁盘预算（MiB，1..=65536）
spill_budget_mib = 512
# spill 目录；不配则用 <data_dir>/spill
# spill_dir = "/var/lib/rustmail/spill"

[memory]
soft_limit_mib = 100
hard_limit_mib = 140

[storage]
index_flush_interval_ms = 1000
uidvalidity_keep_days = 30
quota_default_mib = 1024
# 落盘策略：always（每封两次 fsync，默认）或 batched（并发 APPEND 组提交，一次 fsync 覆盖一批；
# ack 仍等到持久化完成）。机械盘上 batched 可显著提升 APPEND 吞吐。
fsync_policy = "always"
fsync_max_batch = 128
fsync_max_delay_ms = 5

[queue]
retry_intervals_secs = [30, 1800, 3600]
max_queue_items = 100000
max_bounce_depth = 1
# 临时失败持续多久后发延迟警告（Action: delayed，秒；0 = 关闭）
delayed_notify_after_secs = 1800
# 每封原邮件最多发几次延迟警告（0 = 关闭）
delayed_notify_max_per_message = 1

[auth]
argon2_memory_kib = 19456
argon2_iterations = 2
argon2_parallelism = 1
legacy_bcrypt = true

# 改密后的旧密码（docs/architecture/security.md §2.1）：
# 新密码立即生效；旧密码不能登录，但被替换的哈希会进 password_history，客户端仍用
# 旧密码重试时**不计失败、不锁号**，日志走 "…认证使用旧密码"（fail2ban 不匹配），
# 不会再出现"改密 → 客户端重试 → 账号锁 15 分钟 + IP 被封"。0 = 关闭历史（回旧行为）。
password_history_len = 10
# 账号级兜底锁定：10 分钟窗口内失败多少次上锁 / 锁多久（秒）。1..=1000 / 1..=2592000。
max_failed_attempts = 20
lockout_secs = 900

# 附加登录名（docs/architecture/security.md §2.2）：一个账号可以有多个登录名，都认证到
# 主名（users.username，不可改不可删）、都投递到主名 INBOX；新增名可增可删，全局唯一。
# 这里是**总数**上限（含主名，1..=10），默认 2 = 主名 + 1 个新增名。
# 管理：rustmail user login-name <list|add|remove> <主名> [新名]
max_login_names = 2

[notify]
# 入站拒收通知（docs/architecture/notifications.md）：被拒邮件在收件人 INBOX 里留一封
# postmaster@<hostname> 的纯文本通知（绕过过滤器、后台投递、不改变 SMTP 应答）。
# 出站失败由 DSN 覆盖，本段不重复。
enabled = true
# 每个收件人每小时最多几封通知；0 = 不限（上限 1000）
max_per_hour = 10
# 同一 (对端 IP, 信封发件人, 原因类别) 的去重窗口（秒）；0 = 不去重（上限 86400）
cooldown_secs = 60
# 收件箱不存在/无法确定收件人时，是否通知兜底账号（见下面的 admin_account）
notify_admin = false
# 4xx 临时拒绝是否也通知（默认关闭，避免与 DSN Action: delayed 重复）
notify_temp_failures = false
# 兜底收件账号（local-part，投到 <admin_account>@<hostname>）；默认 postmaster。
# 生产若没有 postmaster 账号，改成已有管理员账号（如 "admin"）；账号不存在时静默 + 记指标。
admin_account = "postmaster"

[mailauth]
# 入站 SPF/DKIM/DMARC 校验 + 出站 DKIM 签名（关闭时不读密钥、不查 DNS）
# 注意：启用前必须先生成 DKIM 密钥（deploy/README.md §B），否则启动校验会报"私钥文件不存在"。
# 模板默认关闭，保证配置开箱即可 `--check-config` 通过。
enabled = false
spf_enforce = true          # SPF fail 时回 550 5.7.23；false 只记录
dmarc_enforce = false       # MVP 只记录 DMARC 结果
dkim_verify = true
# 超过 25MiB 的邮件跳过验签/签名（验签需整封入内存，防止并发大邮件顶破内存红线）
max_verify_bytes = 26214400
# SPF/DKIM/DMARC 单次 DNS 查询超时（毫秒，200..=10000）；慢 DNS 下限制单封等待
dns_timeout_ms = 2000

# 生产启用示例（先生成密钥）：
# [[mailauth.dkim_keys]]
# domain = "example.com"
# selector = "default"
# private_key_path = "/etc/rustmail/dkim/example.com.default.pem"

# 自带域名（BYOD，docs/architecture/byod.md）
# 用户自助提交自有域名 → TXT 验证 → 管理员审批 → active 后才收信/发信。
# 关闭时 /api/me/domains* 与 /api/admin/domains* 一律 501，SMTP 行为与接入前一致。
[byod]
enabled = false
max_domains_per_user = 1        # 1..=10（含未生效记录）
verify_txt_prefix = "_rustmail-verify"   # TXT 记录名 <prefix>.<domain>
RUSTMAIL_EOF
            ;;
        rustmail.service)
            cat <<'RUSTMAIL_EOF'
[Unit]
Description=rustmail — Rust 邮件服务器（SMTP/IMAP/POP3 + 管理 API）
Documentation=https://awin-g.github.io/rustmail/
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=rustmail
Group=rustmail
# 低端口（25/587/465/993/995）不需要 root：仅授予绑定特权端口的能力
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

ExecStart=/opt/rustmail/bin/rustmail --config /etc/rustmail/config.toml
# glibc 每线程 arena 会保留已释放的 8-19MiB argon2 工作集；限制 arena 数把 RSS 压回去
Environment=MALLOC_ARENA_MAX=2
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
TimeoutStopSec=30

# ---- 安全硬化（docs/architecture/security.md §1）----
# 文件系统/设备：/tmp 与 /dev 私有；根文件系统只读，仅运行必需目录可写。
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/mail /var/spool/rustmail /var/lib/rustmail /etc/rustmail
# 日志目录由 systemd 创建（不存在时 ReadWritePaths 会导致 226/NAMESPACE）
LogsDirectory=rustmail
# 内核接口：/proc/sys、/sys 等只读；禁止加载模块；cgroup 只读；禁止写系统时钟/主机名；
# 内核日志环（/dev/kmsg、/proc/kmsg）不可读写并去掉 CAP_SYSLOG——服务只写 journal，不读内核日志。
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelLogs=yes
# 调度与 IPC：拒绝 SCHED_FIFO/RR/DEADLINE 实时策略（tokio 只用普通调度）；
# 服务停止时清理该用户的 SysV/POSIX IPC 对象（rustmail 是专用用户，不与其它单元共享）。
# 服务不使用 SysV sem/shm/msg；SQLite 用 fcntl 文件锁 + WAL，tokio 用 futex/epoll，均不依赖 SysV IPC。
RestrictRealtime=yes
RemoveIPC=yes
# /proc 可见性：invisible 隐藏其它用户的进程，本服务自己的 /proc/self 仍可读；
# ProcSubset=pid 只保留进程相关条目（/proc/<pid>、/proc/self、/proc/thread-self、/proc/self/status 等），
# /proc/meminfo、/proc/cpuinfo、/proc/sys 等非进程条目隐藏。
# 核对：应用只用过 /proc/self/status 的 VmRSS（crates/rustmail-admin/src/stats.rs）；内存上限走应用软/硬限制 + cgroup，
# 不依赖 /proc/meminfo。aws-lc 在 x86_64 用 cpuid、aarch64 用 getauxval（/proc/self/auxv 仅旧 libc 的进程条目回退），不受影响。
ProtectProc=invisible
ProcSubset=pid
# 刻意不启用 PrivateUsers=yes：服务在宿主机网络命名空间绑定 25/587/465/993/995 等特权端口，
# 低端口绑定检查的是“网络命名空间所属 user namespace”的 CAP_NET_BIND_SERVICE。开启 PrivateUsers 后进程进入子 user namespace，
# 即使 AmbientCapabilities 让 CapEff 里仍有 CAP_NET_BIND_SERVICE，也拿不到初始 user namespace 的能力，bind(<1024) 会 EACCES。
# 本机 systemd 262 实测：User=nobody + PrivateUsers=yes + AmbientCapabilities=CAP_NET_BIND_SERVICE + CapabilityBoundingSet=CAP_NET_BIND_SERVICE 时
# CapEff=0x400（bit10=CAP_NET_BIND_SERVICE）仍 bind 127.0.0.1:1023 失败；去掉 PrivateUsers 后同一配置绑定成功。
# 要配合低端口只能同时 PrivateNetwork=yes 并自建端口转发（会改变入站模型），或调低 ip_unprivileged_port_start（削弱系统基线），故不采用。
# 残余风险：服务与其它用户共享 user namespace（systemd-analyze security 的 PrivateUsers 项 0.2）；若未来改成高端口或加端口转发可再评估。
# 网络/身份/系统调用：只允许 IPv4/IPv6/本机 UNIX socket（DNS 的 UDP/TCP 与出站 SMTP 都在 AF_INET/AF_INET6）；
# 禁止创建任何 namespace、禁止写 SUID/SGID、禁止改 personality、禁止 W+X 映射。
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
# seccomp 白名单只放行 @system-service；额外拒绝 @privileged（chown/setuid/capset/setgroups/...）与
# @resources（setrlimit/sched_setaffinity/sched_setscheduler/nice/ioprio_set/...）。
# 服务不 chown、不切身份、不 spawn 子进程、不用 setrlimit（内存上限由应用层软/硬限制 + MemoryMax 实现）。
# 本机用同等配置临时单元实测：线程、低端口绑定+回环、UDP/DNS、SQLite WAL+flock、/tmp 写入均通过；AF_PACKET/AF_NETLINK 被拒。
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
# systemd.exec(5) 推荐的基础模板：被 seccomp 拦下的调用返回 EPERM 而非 SIGSYS 立即杀进程，
# 避免库的探测性调用意外崩服务；真正的危险调用仍然失败。若希望 fail-closed 可删除本行。
SystemCallErrorNumber=EPERM
SystemCallArchitectures=native
UMask=0077
LimitNOFILE=65536

# ---- 资源上限（内存红线兜底）----
# 这里给 200MB 的 cgroup 上限作为最后防线（OOM 前先由应用层软限制降载）
MemoryMax=200M
TasksMax=4096

# ---- 可观测 ----
StandardOutput=journal
StandardError=journal
SyslogIdentifier=rustmail

[Install]
WantedBy=multi-user.target
RUSTMAIL_EOF
            ;;
        nginx-web.conf)
            cat <<'RUSTMAIL_EOF'
# nginx 只保留 web（ADR-0001）：80/443 上的现有 vhost + 管理面板反代 + MTA-STS 静态
#
# 邮件端口 25/587/465/993/995 由 rustmail 直接监听，nginx 不再包含 stream 邮件代理段
# （旧 `nginx-stream.conf` 中的 smtp_inbound/smtp_submission/imap/pop3 upstream 全部移除）。

# ---- 管理面板：https://mail.example.com/ → rustmail admin API ----
server {
    listen 443 ssl;
    http2 on;
    server_name mail.example.com;

    ssl_certificate     /etc/nginx/cert/mail.example.com.pem;
    ssl_certificate_key /etc/nginx/cert/mail.example.com.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;

    # 管理面板与 API（rustmail 只绑 127.0.0.1:8443，明文，回环可信）
    location / {
        proxy_pass http://127.0.0.1:8443;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        # 🔴 必须覆盖（不要用 $proxy_add_x_forwarded_for 追加）：应用在对端为回环时
        # 信任 XFF 的**首项**（rustmail-web/src/reqctx.rs），追加会让外部请求自带的
        # `X-Forwarded-For: <任意 IP>` 成为首项 → 绕过 /api/login 的 (用户名, IP)
        # 锁定并伪造审计 IP（审计 D-1）。由 deploy/check-web-config.sh 断言防回归。
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
        client_max_body_size 2m;   # 管理 API 不接受大文件
    }

    # Prometheus 指标只允许白名单（本机 scrap；如需外网再加鉴权）
    location = /metrics {
        allow 127.0.0.1;
        allow ::1;
        deny all;
        proxy_pass http://127.0.0.1:8443;
    }

    # MTA-STS 策略（由 rustmail 生成到 /var/lib/rustmail/mta-sts/）
    location = /.well-known/mta-sts.txt {
        alias /var/lib/rustmail/mta-sts/mta-sts.txt;
        default_type text/plain;
        add_header Cache-Control "max-age=60";
    }
}

# ---- mta-sts.<domain> 的独立 vhost（策略必须经 HTTPS 获取，RFC 8461 §3.3）----
server {
    listen 443 ssl;
    http2 on;
    server_name mta-sts.mail.example.com mta-sts.example.com;

    ssl_certificate     /etc/nginx/cert/mail.example.com.pem;   # 需证书含 mta-sts.* SAN
    ssl_certificate_key /etc/nginx/cert/mail.example.com.key;

    location = /.well-known/mta-sts.txt {
        alias /var/lib/rustmail/mta-sts/mta-sts.txt;
        default_type text/plain;
        add_header Cache-Control "max-age=60";
    }
    location / { return 404; }
}
RUSTMAIL_EOF
            ;;
        *)
            return 1
            ;;
    esac
}

# 查找模板：仓库 deploy/ → 发布包 deploy/ → 下载的 raw 文件
resolve_template() {
    local name=$1
    local cand
    TEMPLATE_FILE=""
    for cand in \
        "${SCRIPT_DIR}/deploy/${name}" \
        "${SCRIPT_DIR}/${name}" \
        "${SCRIPT_DIR}/../deploy/${name}" \
        "${RELEASE_DIR}/deploy/${name}"; do
        if [[ -n "$cand" && -f "$cand" ]]; then
            TEMPLATE_FILE=$cand
            return 0
        fi
    done
    if [[ -n "$RELEASE_VERSION" ]]; then
        ensure_work_dir
        mkdir -p -- "${TMP_WORK_DIR}/deploy"
        local url="https://raw.githubusercontent.com/${REPO_SLUG}/v${RELEASE_VERSION}/deploy/${name}"
        if curl -fsSL --connect-timeout 10 --retry 2 --max-time 60 \
            -o "${TMP_WORK_DIR}/deploy/${name}" "$url" 2>/dev/null; then
            TEMPLATE_FILE="${TMP_WORK_DIR}/deploy/${name}"
            return 0
        fi
        warn "无法下载模板 ${name}（${url}）"
    fi
    # 兜底：用脚本内置模板，保证 --binary / 离线 / dry-run 场景也能走完
    if embedded_template "$name" >/dev/null 2>&1; then
        ensure_work_dir
        mkdir -p -- "${TMP_WORK_DIR}/deploy"
        embedded_template "$name" >"${TMP_WORK_DIR}/deploy/${name}"
        TEMPLATE_FILE="${TMP_WORK_DIR}/deploy/${name}"
        info "未找到 deploy/${name}，改用脚本内置模板（与发布包模板一致）"
        return 0
    fi
    return 1
}

join_domains_toml() {
    local out=""
    local d
    for d in "${DOMAINS[@]}"; do
        out+="\"${d}\", "
    done
    out=${out%, }
    printf '[%s]' "$out"
}

rewrite_kv() {
    local line=$1
    local key=$2
    local value=$3
    if [[ "$line" =~ ^([[:space:]]*)${key}[[:space:]]*= ]]; then
        printf '%s%s = %s' "${BASH_REMATCH[1]}" "$key" "$value"
    else
        printf '%s' "$line"
    fi
}

emit_dkim_blocks() {
    local i
    printf '\n'
    for i in "${!DKIM_DOMAINS[@]}"; do
        printf '[[mailauth.dkim_keys]]\n'
        printf 'domain = "%s"\n' "${DKIM_DOMAINS[i]}"
        printf 'selector = "%s"\n' "${DKIM_SELECTORS[i]}"
        printf 'private_key_path = "%s"\n' "${DKIM_PATHS[i]}"
    done
}

render_config() {
    local template=$1
    local section=""
    local line
    local domains_value
    local dkim_emitted=0
    domains_value=$(join_domains_toml)
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" =~ ^\[([A-Za-z0-9_.]+)\] ]]; then
            section="${BASH_REMATCH[1]}"
            if [[ "$section" == "byod" && "$dkim_emitted" -eq 0 ]]; then
                emit_dkim_blocks
                dkim_emitted=1
            fi
        fi
        case "$section" in
            server)
                line=$(rewrite_kv "$line" hostname "\"${HOSTNAME_MAIL}\"")
                line=$(rewrite_kv "$line" "domains" "$domains_value")
                line=$(rewrite_kv "$line" "data_dir" "\"${DATA_DIR}\"")
                line=$(rewrite_kv "$line" "maildir_base" "\"${MAILDIR_BASE}\"")
                line=$(rewrite_kv "$line" "spool_dir" "\"${SPOOL_DIR}\"")
                ;;
            tls)
                line=$(rewrite_kv "$line" "cert" "\"${TLS_CERT}\"")
                line=$(rewrite_kv "$line" "key" "\"${TLS_KEY}\"")
                ;;
            memory)
                line=$(rewrite_kv "$line" "soft_limit_mib" "${MEMORY_SOFT}")
                line=$(rewrite_kv "$line" "hard_limit_mib" "${MEMORY_HARD}")
                ;;
            mailauth)
                line=$(rewrite_kv "$line" "enabled" "true")
                ;;
            notify)
                line=$(rewrite_kv "$line" "admin_account" "\"${ADMIN_USER}\"")
                ;;
            byod)
                if [[ "$ENABLE_BYOD" -eq 1 ]]; then
                    line=$(rewrite_kv "$line" "enabled" "true")
                else
                    line=$(rewrite_kv "$line" "enabled" "false")
                fi
                ;;
            *) ;;
        esac
        printf '%s\n' "$line"
    done <"$template"
    if [[ "$dkim_emitted" -eq 0 ]]; then
        emit_dkim_blocks
    fi
}

render_systemd_unit() {
    local template=$1
    local line
    local old_opt="/opt/rustmail"
    local old_etc="/etc/rustmail"
    local old_data="/var/lib/rustmail"
    local old_spool="/var/spool/rustmail"
    local old_mail="/var/mail"
    while IFS= read -r line || [[ -n "$line" ]]; do
        line=${line//"$old_data"/"$DATA_DIR"}
        line=${line//"$old_spool"/"$SPOOL_DIR"}
        line=${line//"$old_etc"/"$ETC_DIR"}
        line=${line//"$old_opt"/"$OPT_DIR"}
        line=${line//"$old_mail"/"$MAILDIR_BASE"}
        printf '%s\n' "$line"
    done <"$template"
}

render_nginx_conf() {
    local template=$1
    local line
    local old_host="mail.example.com"
    local old_domain="example.com"
    local old_cert="/etc/nginx/cert/mail.example.com.pem"
    local old_key="/etc/nginx/cert/mail.example.com.key"
    local old_data="/var/lib/rustmail"
    while IFS= read -r line || [[ -n "$line" ]]; do
        line=${line//"$old_cert"/"$TLS_CERT"}
        line=${line//"$old_key"/"$TLS_KEY"}
        line=${line//"$old_host"/"$HOSTNAME_MAIL"}
        line=${line//"$old_domain"/"$DOMAIN"}
        line=${line//"$old_data"/"$DATA_DIR"}
        printf '%s\n' "$line"
    done <"$template"
}

# ---------------------------------------------------------------------------
# 已有安装检测与解析
# ---------------------------------------------------------------------------

toml_str_value() {
    local key=$1
    local file=$2
    sed -n "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$file" | head -n 1
}

toml_bool_value() {
    local key=$1
    local file=$2
    sed -n "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*\(true\|false\).*/\1/p" "$file" | head -n 1
}

parse_domains_array() {
    local file=$1
    sed -n 's/^[[:space:]]*domains[[:space:]]*=[[:space:]]*\[\(.*\)\].*/\1/p' "$file" |
        head -n 1 |
        grep -o '"[^"]*"' | tr -d '"'
}

parse_dkim_keys() {
    local file=$1
    awk '
        function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
        function strip(s) { gsub(/"/, "", s); return trim(s) }
        /^[[:space:]]*\[\[mailauth\.dkim_keys\]\]/ {
            if (d != "") print d "\t" s "\t" p
            d = ""; s = ""; p = ""; inside = 1; next
        }
        /^[[:space:]]*\[/ {
            if (inside && d != "") print d "\t" s "\t" p
            d = ""; s = ""; p = ""; inside = 0
        }
        inside && /^[[:space:]]*domain[[:space:]]*=/ {
            d = strip(substr($0, index($0, "=") + 1))
        }
        inside && /^[[:space:]]*selector[[:space:]]*=/ {
            s = strip(substr($0, index($0, "=") + 1))
        }
        inside && /^[[:space:]]*private_key_path[[:space:]]*=/ {
            p = strip(substr($0, index($0, "=") + 1))
        }
        END { if (inside && d != "") print d "\t" s "\t" p }
    ' "$file"
}

load_existing_config() {
    [[ -f "$CONFIG_FILE" ]] || return 1
    EX_HOSTNAME=$(toml_str_value hostname "$CONFIG_FILE")
    mapfile -t EX_DOMAINS < <(parse_domains_array "$CONFIG_FILE")
    EX_CERT=$(toml_str_value cert "$CONFIG_FILE")
    EX_KEY=$(toml_str_value key "$CONFIG_FILE")
    EX_MEMORY_SOFT=$(sed -n 's/^[[:space:]]*soft_limit_mib[[:space:]]*=[[:space:]]*\([0-9]*\).*/\1/p' "$CONFIG_FILE" | head -n 1)
    EX_MEMORY_HARD=$(sed -n 's/^[[:space:]]*hard_limit_mib[[:space:]]*=[[:space:]]*\([0-9]*\).*/\1/p' "$CONFIG_FILE" | head -n 1)
    EX_ADMIN_ACCOUNT=$(toml_str_value admin_account "$CONFIG_FILE")
    # enabled 出现在多个段，单独取 [byod] 段的 enabled
    EX_BYOD=0
    if awk '/^\[byod\]/{f=1; next} /^\[/{f=0} f && /^[[:space:]]*enabled[[:space:]]*=[[:space:]]*true/{found=1} END{exit !found}' "$CONFIG_FILE"; then
        EX_BYOD=1
    fi
    EX_MAILAUTH_ENABLED=0
    if awk '/^\[mailauth\]/{f=1; next} /^\[/{f=0} f && /^[[:space:]]*enabled[[:space:]]*=[[:space:]]*true/{found=1} END{exit !found}' "$CONFIG_FILE"; then
        EX_MAILAUTH_ENABLED=1
    fi
    local admin_addr
    admin_addr=$(toml_str_value admin "$CONFIG_FILE")
    if [[ "$admin_addr" == *:* ]]; then
        ADMIN_PORT=${admin_addr##*:}
        [[ "$ADMIN_PORT" =~ ^[0-9]+$ ]] || ADMIN_PORT="8443"
    fi
    EXISTING_VERSION=""
    if [[ -x "$BIN_PATH" ]]; then
        EXISTING_VERSION=$("$BIN_PATH" --version 2>/dev/null | awk '{print $2}' | head -n 1 || true)
    fi
    log "解析已有配置：hostname=${EX_HOSTNAME} domains=${EX_DOMAINS[*]:-} cert=${EX_CERT}"
    return 0
}

# 从已有配置恢复运行参数（修复模式），让第二步及以后不再重复提问
apply_existing_config() {
    local d
    HOSTNAME_MAIL="$EX_HOSTNAME"
    DOMAIN=""
    SECOND_DOMAIN=""
    DOMAINS=()
    for d in "${EX_DOMAINS[@]}"; do
        DOMAINS+=("$d")
        if [[ "$d" != "$HOSTNAME_MAIL" ]]; then
            if [[ -z "$DOMAIN" ]]; then
                DOMAIN=$d
            elif [[ -z "$SECOND_DOMAIN" ]]; then
                SECOND_DOMAIN=$d
            fi
        fi
    done
    # 若 domains 里只有主机名（少见），用主机名推一个主域兜底展示
    if [[ -z "$DOMAIN" && ${#DOMAINS[@]} -gt 0 ]]; then
        DOMAIN=${DOMAINS[0]}
    fi
    [[ -n "$EX_CERT" ]] && TLS_CERT="$EX_CERT"
    [[ -n "$EX_KEY" ]] && TLS_KEY="$EX_KEY"
    ENABLE_BYOD=$EX_BYOD
    [[ -n "$EX_MEMORY_SOFT" ]] && MEMORY_SOFT="$EX_MEMORY_SOFT"
    [[ -n "$EX_MEMORY_HARD" ]] && MEMORY_HARD="$EX_MEMORY_HARD"
    [[ -n "$EX_ADMIN_ACCOUNT" ]] && ADMIN_USER="$EX_ADMIN_ACCOUNT"
    if [[ -n "$EX_CERT" && "$EX_CERT" == *"/tls/"* ]]; then
        TLS_MODE="existing"
    fi
}

detect_existing_install() {
    local found=()
    if [[ -x "$BIN_PATH" ]]; then
        found+=("二进制 ${BIN_PATH}")
    fi
    if [[ -f "$CONFIG_FILE" ]]; then
        found+=("配置 ${CONFIG_FILE}")
    fi
    if [[ -f "$UNIT_FILE" ]]; then
        found+=("systemd 单元 ${UNIT_FILE}")
    fi
    if service_user_exists; then
        found+=("系统用户 ${SERVICE_USER}")
    fi
    if [[ -d "$DATA_DIR" && -n "$(ls -A "$DATA_DIR" 2>/dev/null)" ]]; then
        found+=("数据目录 ${DATA_DIR}（非空）")
    fi
    if [[ ${#found[@]} -eq 0 ]]; then
        INSTALL_MODE="install"
        return 0
    fi
    warn "检测到这台机器上已有 rustmail 安装痕迹："
    local f
    for f in "${found[@]}"; do
        hint "- ${f}"
    done
    # 解析已有配置，供后续步骤作为默认值（也用于修复模式复用）
    load_existing_config || true
    if [[ "$OVERWRITE_FORCE" -eq 1 ]]; then
        INSTALL_MODE="overwrite"
        ok "按 --overwrite 覆盖安装（配置会先备份）"
        return 0
    fi
    if [[ "$REPAIR_FORCE" -eq 1 ]]; then
        INSTALL_MODE="repair"
        ok "按 --repair 修复安装（保留配置与数据）"
        return 0
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
        INSTALL_MODE="repair"
        info "[dry-run] 已有安装：默认按「修复」模式预览"
        return 0
    fi
    if [[ "$INTERACTIVE" -eq 0 ]]; then
        INSTALL_MODE="repair"
        ok "无人值守模式默认按「修复」继续（保留配置与数据；要覆盖请加 --overwrite）"
        return 0
    fi
    say "  请选择处理方式："
    say "    1) 修复：保留现有配置/数据/密钥，只补齐缺失的组件（推荐）"
    say "    2) 覆盖：备份现有配置后按本次输入重写（数据与邮件保留）"
    say "    3) 退出：不做任何修改"
    local choice=""
    while :; do
        printf '  选择 [默认 1]: '
        if ! read_line choice; then
            err "读取输入失败，安装中止"
            exit 2
        fi
        choice=${choice:-1}
        case "$choice" in
            1) INSTALL_MODE="repair"; break ;;
            2) INSTALL_MODE="overwrite"; break ;;
            3)
                info "已退出，未做任何修改"
                exit 0
                ;;
            *) warn "请输入 1、2 或 3" ;;
        esac
    done
    if [[ "$INSTALL_MODE" == "overwrite" ]]; then
        warn "覆盖模式会先把 ${ETC_DIR} 备份到 ${ETC_DIR}/backup-<时间戳>/"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Step 1：环境检查
# ---------------------------------------------------------------------------

check_ports_list() {
    local ports=(25 465 587 993 995 80 443)
    local busy=() p
    for p in "${ports[@]}"; do
        if port_in_use "$p"; then
            busy+=("$p")
        fi
    done
    if [[ ${#busy[@]} -eq 0 ]]; then
        ok "邮件端口 25/465/587/993/995 与 Web 端口 80/443 均空闲"
        return 0
    fi
    warn "以下端口已被占用：${busy[*]}"
    for p in "${busy[@]}"; do
        hint "端口 ${p}：$(port_owner_cmd "$p")"
    done
    local p
    for p in "${busy[@]}"; do
        case "$p" in
            25)
                warn "25 被占用：若已有其它 MTA（Postfix/Exim 等）在跑，先停掉它，否则 rustmail 抢不到入站端口"
                hint "查占用：sudo ss -ltnp 'sport = :25'   # 停用：sudo systemctl disable --now postfix"
                ;;
            80 | 443)
                warn "80/443 被占用：nginx 反代/证书 HTTP-01 可能失败；acme.sh 走 DNS-01 则不受影响"
                hint "查占用：sudo ss -ltnp 'sport = :$p'"
                ;;
            *)
                hint "端口 ${p} 是 rustmail 要用的邮件端口，安装前请先释放"
                ;;
        esac
    done
    return 0
}

check_outbound_25() {
    if ! command_exists timeout; then
        return 0
    fi
    if timeout 5 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25' 2>/dev/null; then
        ok "出站 25 端口连通（可正常向外部 MTA 投递）"
        return 0
    fi
    warn "出站 25 端口连接测试失败：可能是云厂商封禁、防火墙拦截或本机网络限制"
    hint "多数云厂商（阿里云/腾讯云/AWS/GCP/Oracle 等）默认封 25，需要提交工单解封"
    hint "验证：timeout 5 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25' && echo ok"
    return 0
}

step1_environment() {
    step_header 1 "环境检查"
    step_explain \
        "检查 root 权限、systemd、发行版、架构、磁盘内存、端口占用、出站 25 与已有安装。" \
        "后面每一步都假设这些前提成立，先查出来可以避免装到一半才失败。" \
        "只读检查；不会修改任何配置，只有检测到已有安装时会让你选择后续模式。" \
        "端口冲突只警告不中止；非 root 或非 systemd 会直接退出。" \
        "本步骤无修改，无需回退。"

    # root
    if [[ "$EUID" -eq 0 ]]; then
        ok "以 root 运行"
    elif [[ "$PREFIX_MODE" -eq 1 ]]; then
        warn "当前不是 root：--prefix 测试模式会跳过系统用户与 systemd 操作"
    elif [[ "$DRY_RUN" -eq 1 ]]; then
        warn "当前不是 root：--dry-run 只读预演，允许非 root 运行"
    else
        die "请用 root 运行：sudo bash deploy/install.sh（或 curl ... | sudo bash）" 2
    fi

    # 操作系统
    local os
    os=$(detect_os)
    ok "操作系统：${os}"
    case "${os%% *}" in
        ubuntu | debian) ;;
        *)
            warn "非 Ubuntu/Debian 发行版：脚本按 systemd 通用流程执行，个别步骤（apt/ufw）需手工处理"
            ;;
    esac

    # 依赖命令：缺了会在后面某一步以很晦涩的方式失败，先查出来
    local missing=() cmd
    for cmd in curl tar openssl sed awk grep find; do
        command_exists "$cmd" || missing+=("$cmd")
    done
    if ((${#missing[@]})); then
        warn "缺少依赖命令：${missing[*]}"
        if [[ "$DRY_RUN" -eq 1 ]]; then
            info "[dry-run] 实际安装会先尝试用包管理器安装上述命令"
        elif command_exists apt-get; then
            if confirm_yn "现在用 apt-get 安装这些依赖？" y; then
                run_cmd apt-get update -qq || warn "apt-get update 失败，继续尝试安装"
                run_cmd apt-get install -y "${missing[@]}" || die "安装依赖失败：${missing[*]}" 2
                ok "依赖已安装：${missing[*]}"
            else
                die "缺少依赖命令，无法继续：${missing[*]}" 2
            fi
        else
            die "缺少依赖命令且没有 apt-get：${missing[*]}" 2
        fi
    else
        ok "依赖命令齐全（curl / tar / openssl 等）"
    fi

    # systemd
    if systemd_available; then
        ok "systemd 可用"
    elif [[ "$PREFIX_MODE" -eq 1 || "$SKIP_SYSTEMD" -eq 1 ]]; then
        warn "systemd 不可用；测试模式继续（会跳过 systemctl）"
    else
        die "未检测到可用的 systemd（/run/systemd/system 不存在）。rustmail 的部署单元依赖 systemd，请换用 systemd 发行版或在容器里用 --prefix 做测试。" 2
    fi

    # 架构
    local arch
    arch=$(detect_arch)
    case "$arch" in
        x86_64 | amd64 | aarch64 | arm64)
            ok "架构：${arch}（官方发布包支持 x86_64 / aarch64）"
            ;;
        *)
            warn "未验证的架构：${arch}；官方发布包只提供 x86_64 与 aarch64"
            if [[ -n "$LOCAL_BINARY" ]]; then
                info "你传了 --binary，将使用本地 ${arch} 二进制"
            else
                info "其他架构需要自行编译后用 --binary 指定产物（交叉构建见 docs/deployment/build.md）"
            fi
            ;;
    esac

    # 磁盘 / 内存
    local mem_mib disk_mib
    mem_mib=$(total_mem_mib)
    disk_mib=$(free_disk_mib "$OPT_DIR")
    if ((mem_mib > 0 && mem_mib < 512)); then
        warn "内存只有 ${mem_mib} MiB：1C1G 起步更稳，512M 以下可能 OOM"
    else
        ok "内存：${mem_mib} MiB"
    fi
    if ((disk_mib < 1024)); then
        warn "安装目录所在分区剩余 ${disk_mib} MiB，低于 1 GiB：日志、邮件与队列可能很快占满"
    else
        ok "磁盘可用：${disk_mib} MiB（安装目录所在分区）"
    fi

    # 时间同步（TLS/DKIM 都依赖时钟）
    if command_exists timedatectl; then
        local ntp
        ntp=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)
        if [[ "$ntp" == "yes" ]]; then
            ok "系统时钟已同步（NTP）"
        else
            warn "系统时钟未确认同步：证书校验与 DKIM 签名都依赖准确时间"
            hint "修复：sudo timedatectl set-ntp true && timedatectl status"
        fi
    fi

    # 端口
    check_ports_list

    # 出站 25（dry-run 跳过网络探测，避免离线环境卡住）
    if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] 跳过出站 25 连通性探测"
    elif [[ "$PREFIX_MODE" -eq 1 || "$SKIP_SYSTEMD" -eq 1 ]]; then
        info "测试模式：跳过出站 25 探测"
    else
        check_outbound_25
    fi

    # 已有安装
    detect_existing_install
    step_done
}

# ---------------------------------------------------------------------------
# Step 2：域名与主机名
# ---------------------------------------------------------------------------

step2_domain() {
    step_header 2 "域名与主机名"
    step_explain \
        "确定邮件主域名、邮件主机名（MX 指向的名字），以及是否启用 BYOD/第二个域。" \
        "hostname 与 domains 会写进配置、证书、systemd 与 DNS 清单，是所有后续步骤的输入。" \
        "决定证书要覆盖哪些名字、MX 与 SPF/DKIM/DMARC 记录怎么配；填错会导致收不到信或证书不匹配。" \
        "主域名无默认值；主机名默认 mail.<主域>；BYOD 默认关闭；第二个域默认不启用。" \
        "域名只影响配置生成，未启动前可以重新运行脚本选择「覆盖」修改。"

    if [[ "$INSTALL_MODE" == "repair" && -n "$EX_HOSTNAME" ]]; then
        apply_existing_config
        ok "修复模式：复用现有配置的域名参数"
        info "hostname=${HOSTNAME_MAIL}；domains=(${DOMAINS[*]:-})"
        if [[ -z "$ADMIN_USER" ]]; then
            ADMIN_USER="admin"
        fi
        step_done
        return 0
    fi

    # 覆盖模式/重跑时用已有配置预填（只作默认值）
    local def_domain=${DOMAIN:-}
    if [[ -z "$def_domain" ]]; then
        local exd
        for exd in "${EX_DOMAINS[@]}"; do
            if [[ -n "$exd" && "$exd" != "$EX_HOSTNAME" ]]; then
                def_domain=$exd
                break
            fi
        done
    fi
    if [[ -z "$def_domain" && "$DRY_RUN" -eq 1 && "$INTERACTIVE" -eq 0 ]]; then
        def_domain="example.com"
        warn "未提供 --domain：dry-run 用示例值 example.com 生成计划"
    fi
    if [[ "$DOMAIN_SET" -eq 0 ]]; then
        ask_input DOMAIN "主邮件域（如 example.com）" "$def_domain" valid_domain
    else
        ok "主域（命令行）：${DOMAIN}"
    fi
    DOMAIN=${DOMAIN,,}
    DOMAIN=${DOMAIN%.}

    local def_host=${HOSTNAME_MAIL:-}
    if [[ -z "$def_host" && -n "$EX_HOSTNAME" ]]; then
        def_host=$EX_HOSTNAME
    fi
    if [[ -z "$def_host" ]]; then
        def_host="mail.${DOMAIN}"
    fi
    if [[ "$HOSTNAME_SET" -eq 0 ]]; then
        ask_input HOSTNAME_MAIL "邮件主机名/MX 目标（默认 mail.<主域>）" "$def_host" valid_domain
    else
        ok "主机名（命令行）：${HOSTNAME_MAIL}"
    fi
    HOSTNAME_MAIL=${HOSTNAME_MAIL,,}
    HOSTNAME_MAIL=${HOSTNAME_MAIL%.}

    # BYOD
    if [[ "$BYOD_SET" -eq 0 ]]; then
        ENABLE_BYOD=0
    fi
    if [[ "$INTERACTIVE" -eq 1 && "$BYOD_SET" -eq 0 ]]; then
        say "  是否启用 BYOD（用户自带域名，用户自助提交、管理员审批）？"
        if confirm_yn "启用 BYOD" n; then
            ENABLE_BYOD=1
        fi
    elif [[ "$BYOD_SET" -eq 1 ]]; then
        info "BYOD：$([[ "$ENABLE_BYOD" -eq 1 ]] && printf '启用（命令行）' || printf '关闭（命令行）')"
    fi

    # 第二个域
    if [[ "$SECOND_SET" -eq 0 ]]; then
        SECOND_DOMAIN=""
    fi
    if [[ "$INTERACTIVE" -eq 1 && "$SECOND_SET" -eq 0 ]]; then
        say "  是否再加一个收件域（双域部署，同一账号两个域都能收）？"
        if confirm_yn "启用第二个域" n; then
            ask_input SECOND_DOMAIN "第二个邮件域（如 example.net）" "" valid_domain
            SECOND_DOMAIN=${SECOND_DOMAIN,,}
            SECOND_DOMAIN=${SECOND_DOMAIN%.}
        fi
    elif [[ -n "$SECOND_DOMAIN" ]]; then
        SECOND_DOMAIN=${SECOND_DOMAIN,,}
        SECOND_DOMAIN=${SECOND_DOMAIN%.}
        valid_domain "$SECOND_DOMAIN" || die "第二个域不合法：${SECOND_DOMAIN}" 2
        ok "第二个域（命令行）：${SECOND_DOMAIN}"
    fi

    DOMAINS=("$DOMAIN")
    local d
    if [[ -n "$SECOND_DOMAIN" && "$SECOND_DOMAIN" != "$DOMAIN" ]]; then
        DOMAINS+=("$SECOND_DOMAIN")
    fi
    if [[ ! " ${DOMAINS[*]} " == *" $HOSTNAME_MAIL "* ]]; then
        DOMAINS+=("$HOSTNAME_MAIL")
    fi

    ok "主域：${DOMAIN}"
    ok "主机名：${HOSTNAME_MAIL}"
    ok "收件域（server.domains）：${DOMAINS[*]}"
    if [[ "$ENABLE_BYOD" -eq 1 ]]; then
        ok "BYOD：启用（用户需通过 TXT 验证并由管理员审批）"
    else
        info "BYOD：关闭（[byod] enabled = false）"
    fi
    step_done
}

# ---------------------------------------------------------------------------
# Step 3：TLS
# ---------------------------------------------------------------------------

prompt_acme_provider() {
    ask_menu ACME_DNS "选择 DNS 服务商（用于 DNS-01 自动签发与续期）：" 1 \
        "dns_cf|Cloudflare（需要环境变量 CF_Token）" \
        "dns_dp|DNSPod / 腾讯云（需要 DP_Id、DP_Key）" \
        "dns_ali|阿里云（需要 Ali_Key、Ali_Secret）" \
        "other|其它（自己按 acme.sh 文档 export 对应变量）"
    if [[ "$ACME_DNS" == "other" ]]; then
        ask_input ACME_DNS "acme.sh 的 dnsapi 名称（如 dns_gd）" "dns_cf" valid_selector
    fi
}

acme_env_vars_for() {
    case "$1" in
        dns_cf) printf 'CF_Token' ;;
        dns_dp) printf 'DP_Id DP_Key' ;;
        dns_ali) printf 'Ali_Key Ali_Secret' ;;
        *) printf '' ;;
    esac
}

ensure_acme_dns_env() {
    local provider=$1
    local vars var value
    vars=$(acme_env_vars_for "$provider")
    [[ -z "$vars" ]] && return 0
    for var in $vars; do
        if [[ -n "${!var:-}" ]]; then
            ok "已检测到环境变量 ${var}"
            continue
        fi
        if [[ "$INTERACTIVE" -eq 1 ]]; then
            warn "缺少 DNS API 变量 ${var}（不会写入日志）"
            printf '  请输入 %s（不回显，直接回车放弃 DNS-01）：' "$var"
            if ! read_secret value || [[ -z "$value" ]]; then
                return 1
            fi
            export "$var=$value"
            ok "已临时设置 ${var}（只对本次安装生效；续期需要你把它写进 acme.sh 的 account.conf）"
        else
            err "无人值守模式缺少环境变量 ${var}（DNS-01 需要 ${provider} 的 API 凭据）"
            return 1
        fi
    done
    return 0
}

step3_tls() {
    step_header 3 "TLS 证书方式"
    step_explain \
        "选择证书来源：acme.sh 自动签发（推荐）、使用已有证书、或生成自签证书（仅测试）。" \
        "SMTP/IMAP/POP3 的 TLS 全部在 rustmail 进程内终结，没有可用证书服务起不来。" \
        "acme.sh 会写续期 cron 并改写证书文件；已有证书路径要求服务用户可读；自签证书客户端会告警。" \
        "默认 acme.sh + DNS-01（Cloudflare DNS API，selector 等其余默认）。" \
        "证书文件在 ${TLS_DIR}，装错可直接重跑脚本或手工替换后 systemctl reload rustmail。"

    if [[ "$INSTALL_MODE" == "repair" && -n "${TLS_CERT:-}" && -f "${TLS_CERT:-}" ]]; then
        TLS_MODE="existing"
        ok "修复模式：沿用现有配置的证书路径 ${TLS_CERT} / ${TLS_KEY}"
        step_done
        return 0
    fi

    if [[ -z "${TLS_CERT:-}" ]]; then
        TLS_CERT="${TLS_DIR}/fullchain.pem"
    fi
    if [[ -z "${TLS_KEY:-}" ]]; then
        TLS_KEY="${TLS_DIR}/privkey.pem"
    fi

    local choice
    if [[ "$TLS_SET" -eq 0 ]]; then
        ask_menu choice "选择 TLS 证书方式：" 1 \
            "acme|acme.sh 自动签发（推荐，自动续期）" \
            "existing|使用已有证书（已有 fullchain.pem / privkey.pem）" \
            "selfsigned|生成自签证书（仅测试，客户端会提示不安全）"
    else
        choice=$TLS_MODE
        info "TLS 方式（命令行）：${TLS_MODE}"
    fi
    case "$choice" in
        acme)
            TLS_MODE="acme"
            if [[ "$ACME_DNS_SET" -eq 0 ]]; then
                prompt_acme_provider
            else
                info "DNS 服务商（命令行）：${ACME_DNS}"
            fi
            if [[ "$ACME_EMAIL_SET" -eq 0 && -z "$ACME_EMAIL" ]]; then
                ask_input ACME_EMAIL "ACME 账户邮箱（用于证书到期提醒）" "admin@${DOMAIN}" valid_email
            fi
            if [[ "$ACME_METHOD_SET" -eq 0 ]]; then
                ask_menu ACME_METHOD "ACME 验证方式（DNS-01 不需要开放 80 端口，推荐）：" 1 \
                    "dns|DNS-01（通过 DNS API 自动加 TXT 记录）" \
                    "http|HTTP-01（需要 80 端口可访问，会临时占用）"
            else
                info "ACME 验证方式（命令行）：${ACME_METHOD}"
            fi
            if [[ "$ACME_METHOD" == "dns" ]]; then
                if [[ "$DRY_RUN" -eq 1 ]]; then
                    info "[dry-run] 跳过 DNS 凭据环境变量检查"
                else
                    ensure_acme_dns_env "$ACME_DNS" || warn "DNS 凭据未就绪：安装到签发步骤会再要求一次"
                fi
            else
                if port_in_use 80; then
                    warn "80 端口已被占用：HTTP-01 会失败，建议改 DNS-01 或先停掉占用 80 的服务"
                fi
            fi
            if [[ "$PREFIX_MODE" -eq 1 && "$DRY_RUN" -eq 0 ]]; then
                die "测试前缀模式不支持 acme.sh 自动签发；请改用 --tls selfsigned 或 --tls existing" 2
            fi
            ;;
        existing)
            TLS_MODE="existing"
            if [[ -z "$EXISTING_CERT" ]]; then
                ask_input EXISTING_CERT "证书 fullchain 文件路径" "${TLS_CERT}" check_readable_path
            fi
            if [[ -z "$EXISTING_KEY" ]]; then
                ask_input EXISTING_KEY "证书私钥文件路径" "${TLS_KEY}" check_readable_path
            fi
            check_readable_path "$EXISTING_CERT" || die "证书不可读：${EXISTING_CERT}" 2
            check_readable_path "$EXISTING_KEY" || die "私钥不可读：${EXISTING_KEY}" 2
            TLS_CERT="$EXISTING_CERT"
            TLS_KEY="$EXISTING_KEY"
            ;;
        selfsigned)
            TLS_MODE="selfsigned"
            warn "自签证书只用于测试：邮件客户端与外部 MTA 会认为证书不可信，正式环境请改用 acme.sh 或正式证书"
            ;;
        *) ;;
    esac
    ok "TLS 方式：${TLS_MODE}"
    step_done
}

check_readable_path() {
    if [[ ! -f "$1" ]]; then
        warn "文件不存在：$1"
        return 1
    fi
    if [[ ! -r "$1" ]]; then
        warn "文件不可读：$1"
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Step 4：管理员账号
# ---------------------------------------------------------------------------

gen_password() {
    openssl rand -hex 12 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'
}

step4_admin() {
    step_header 4 "管理员账号"
    step_explain \
        "创建面板/管理 API 的管理员账号（普通邮箱账号可稍后在面板里加）。" \
        "没有管理员就无法登录 Web 面板，也无法在面板里管理用户、域名、队列和审计。" \
        "会向 ${DATA_DIR}/rustmail.db 写入一个 Argon2 哈希账号；密码不会落盘明文。" \
        "用户名默认 admin；密码要输入两次（8..=128 字节），也可以直接回车生成随机 24 位。" \
        "账号删除：sudo -u rustmail ${BIN_PATH} user delete admin --config ${CONFIG_FILE}。"

    if [[ "$INSTALL_MODE" == "repair" && -n "$ADMIN_USER" ]]; then
        ok "修复模式：沿用管理员账号 ${ADMIN_USER}（不会重置密码）"
        step_done
        return 0
    fi

    if [[ "$ADMIN_USER_SET" -eq 0 ]]; then
        ask_input ADMIN_USER "管理员用户名（小写字母/数字/._-）" "$ADMIN_USER" valid_username
    else
        ok "管理员用户名（命令行）：${ADMIN_USER}"
    fi
    ADMIN_USER=${ADMIN_USER,,}

    if [[ -n "$ADMIN_PASSWORD" ]]; then
        valid_password "$ADMIN_PASSWORD" || die "通过 --admin-password 提供的密码不合法（8..=128 字节）" 2
        ok "使用命令行提供的密码（不会写入日志）"
        step_done
        return 0
    fi

    if [[ "$INTERACTIVE" -eq 0 ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
            ADMIN_PASSWORD="<dry-run 不生成密码>"
            info "[dry-run] 实际安装会生成随机密码，并在创建管理员时显示一次"
        else
            ADMIN_PASSWORD=$(gen_password)
            ADMIN_PASSWORD_GENERATED=1
            ok "无人值守模式：已生成随机密码（创建管理员时只显示一次）"
        fi
        step_done
        return 0
    fi

    if [[ "$ADMIN_PASSWORD_GENERATED" -eq 1 && -z "$ADMIN_PASSWORD" ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
            ADMIN_PASSWORD="<dry-run 不生成密码>"
            info "[dry-run] 按 --generate-password 会生成随机密码"
        else
            ADMIN_PASSWORD=$(gen_password)
            ok "按 --generate-password 生成随机密码（创建管理员时只显示一次）"
        fi
        step_done
        return 0
    fi

    if [[ "$DRY_RUN" -eq 1 ]]; then
        ADMIN_PASSWORD="<dry-run 不生成密码>"
        info "[dry-run] 实际安装会要求输入密码或生成随机密码"
        step_done
        return 0
    fi

    local p1="" p2=""
    while :; do
        say "  请输入 ${ADMIN_USER} 的密码（不回显；直接回车 = 随机生成 24 位）"
        printf '  密码（8..=128 字节）: '
        if ! read_secret p1; then
            die "读取密码失败" 2
        fi
        if [[ -z "$p1" ]]; then
            ADMIN_PASSWORD=$(gen_password)
            ADMIN_PASSWORD_GENERATED=1
            say ""
            ok "已生成随机密码：创建管理员账号时会显示一次，请提前准备保存"
            step_done
            return 0
        fi
        if ! valid_password "$p1"; then
            continue
        fi
        printf '  再输入一次确认: '
        if ! read_secret p2; then
            die "读取密码失败" 2
        fi
        if [[ "$p1" != "$p2" ]]; then
            warn "两次输入不一致，请重试"
            continue
        fi
        ADMIN_PASSWORD=$p1
        ok "密码已记录（仅保存在内存中）"
        break
    done
    step_done
}

# ---------------------------------------------------------------------------
# Step 5：安装位置
# ---------------------------------------------------------------------------

print_install_paths() {
    say "  路径规划："
    printf '    %-12s %s\n' "二进制" "${BIN_PATH}"
    printf '    %-12s %s\n' "配置" "${CONFIG_FILE}"
    printf '    %-12s %s\n' "数据" "${DATA_DIR}"
    printf '    %-12s %s\n' "队列" "${SPOOL_DIR}"
    printf '    %-12s %s\n' "Maildir" "${MAILDIR_BASE}"
    printf '    %-12s %s\n' "证书" "${TLS_DIR}"
    printf '    %-12s %s\n' "DKIM" "${DKIM_DIR}"
    printf '    %-12s %s\n' "systemd" "${UNIT_FILE}"
    printf '    %-12s %s\n' "安装日志" "${LOG_FILE}"
}

step5_paths() {
    step_header 5 "安装位置与内存预算"
    step_explain \
        "创建 rustmail 系统用户（nologin）与安装/配置/数据目录，并确定进程内存软硬上限。" \
        "服务以非 root 用户运行，目录属主与权限必须正确，否则 systemd 沙箱会报 226/NAMESPACE。" \
        "会在 ${OPT_DIR}、${ETC_DIR}、${DATA_DIR}、${SPOOL_DIR}、${MAILDIR_BASE} 创建目录；重复执行会修正权限。" \
        "路径固定（可用 --prefix 整体加前缀）；内存软上限默认 ${DEFAULT_MEMORY_SOFT}MiB、硬上限 ${DEFAULT_MEMORY_HARD}MiB（上限 ${MEMORY_HARD_CAP}）。" \
        "回退：sudo bash install.sh --uninstall（默认保留配置与数据）。"

    if [[ "$PREFIX_MODE" -eq 1 ]]; then
        warn "测试模式：所有路径自动加上前缀 ${PREFIX}；不创建系统用户、不修改系统 systemd/nginx"
    fi

    if [[ "$MEMORY_SOFT_SET" -eq 0 ]]; then
        ask_input MEMORY_SOFT "内存软上限（MiB，触发内部降载）" "$MEMORY_SOFT" valid_memory_soft
    fi
    if [[ "$MEMORY_HARD_SET" -eq 0 ]]; then
        ask_input MEMORY_HARD "内存硬上限（MiB，超过就拒绝/断开）" "$MEMORY_HARD" valid_memory_hard
    fi
    if [[ "$MEMORY_SOFT_SET" -eq 1 || "$MEMORY_HARD_SET" -eq 1 ]]; then
        # 命令行给的值也要走一遍交叉校验
        valid_memory_soft "$MEMORY_SOFT" || die "内存软上限不合法：${MEMORY_SOFT}" 2
        valid_memory_hard "$MEMORY_HARD" || die "内存硬上限不合法：${MEMORY_HARD}" 2
    fi

    print_install_paths

    local confirm_text="将按上面的路径创建目录并继续安装"
    if [[ "$PREFIX_MODE" -eq 1 ]]; then
        confirm_text="将在测试前缀 ${PREFIX} 下创建目录并继续安装"
    fi
    if ! confirm_yn "$confirm_text" y; then
        info "已取消，未做任何修改"
        exit 0
    fi

    # ---- 系统用户 ----
    if [[ "$PREFIX_MODE" -eq 1 ]]; then
        info "测试模式：跳过创建系统用户 ${SERVICE_USER}"
        SERVICE_GROUP=$(id -gn 2>/dev/null || printf '%s' "$SERVICE_USER")
    elif service_user_exists; then
        SERVICE_GROUP=$(id -gn "$SERVICE_USER" 2>/dev/null || printf '%s' "$SERVICE_USER")
        ok "系统用户 ${SERVICE_USER} 已存在（属组 ${SERVICE_GROUP}）"
        local shell
        shell=$(getent passwd "$SERVICE_USER" | cut -d: -f7)
        if [[ "$shell" != "/usr/sbin/nologin" && "$shell" != "/sbin/nologin" && "$shell" != "/bin/false" ]]; then
            warn "用户 ${SERVICE_USER} 的登录 shell 是 ${shell}（建议改为 /usr/sbin/nologin）"
        fi
    else
        if ! run_cmd useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"; then
            die "创建系统用户失败（日志：${LOG_FILE}）"
        fi
        RB_KIND+=("user")
        RB_ARG+=("$SERVICE_USER")
        RB_ARG2+=("")
        SERVICE_GROUP=$(id -gn "$SERVICE_USER" 2>/dev/null || printf '%s' "$SERVICE_USER")
        ok "已创建系统用户 ${SERVICE_USER}:${SERVICE_GROUP}（nologin）"
    fi

    # ---- 目录 ----
    ensure_dir_owned "$OPT_DIR" 0755 root root
    ensure_dir_owned "$BIN_DIR" 0755 root root
    ensure_dir_owned "$ETC_DIR" 0700 "$SERVICE_USER" "$SERVICE_GROUP"
    ensure_dir_owned "$TLS_DIR" 0700 "$SERVICE_USER" "$SERVICE_GROUP"
    ensure_dir_owned "$DKIM_DIR" 0700 "$SERVICE_USER" "$SERVICE_GROUP"
    ensure_dir_owned "$DATA_DIR" 0700 "$SERVICE_USER" "$SERVICE_GROUP"
    ensure_dir_owned "$SPOOL_DIR" 0700 "$SERVICE_USER" "$SERVICE_GROUP"
    ensure_dir_owned "$MAILDIR_BASE" 0755 "$SERVICE_USER" "$SERVICE_GROUP"
    if [[ "$PREFIX_MODE" -eq 1 ]]; then
        ensure_dir_owned "$LOG_DIR" 0755 "$SERVICE_USER" "$SERVICE_GROUP"
    fi
    ok "目录与权限已就绪"
    step_done
}

# ---------------------------------------------------------------------------
# Step 6：下载/安装二进制
# ---------------------------------------------------------------------------

resolve_latest_version() {
    local url
    url=$(curl -sSIL --connect-timeout 10 --max-time 25 -o /dev/null -w '%{url_effective}' \
        "${RELEASE_BASE}/latest" 2>/dev/null || true)
    if [[ "$url" == */tag/v* ]]; then
        printf '%s' "${url##*/tag/v}"
        return 0
    fi
    return 1
}

verify_sha256() {
    local file=$1
    local sums=$2
    local tarball=$3
    local expected actual
    expected=$(awk -v f="$tarball" '$2 == f || $2 == "*" f {print $1; exit}' "$sums" 2>/dev/null || true)
    if [[ -z "$expected" ]]; then
        warn "SHA256SUMS 中没有 ${tarball} 的条目"
        return 1
    fi
    actual=$(sha256sum -- "$file" | awk '{print $1}')
    if [[ "$actual" != "$expected" ]]; then
        err "SHA256 校验失败：${tarball}"
        err "  期望：${expected}"
        err "  实际：${actual}"
        return 1
    fi
    ok "SHA256 校验通过（${actual:0:16}…）"
    return 0
}

step6_download() {
    step_header 6 "下载并安装二进制"
    step_explain \
        "从 GitHub Release 下载官方二进制（含内嵌前端；按本机架构自动选择 x86_64 或 aarch64 发布包），校验 SHA256 后安装到 ${BIN_PATH}；也可以指定本地文件。" \
        "服务器上不需要 Rust 工具链；发布包同时提供 deploy 模板（配置/单元/nginx），后面两步会用到。" \
        "会写入 ${BIN_PATH}（已存在则先备份）；--dry-run 只打印下载地址。" \
        "默认下载最新发布版；可用 --release 指定版本、--binary 用本地文件、--release-base 换镜像源。" \
        "回退：脚本会在覆盖前备份旧二进制；也可重新运行选择修复/覆盖。"

    # 本地二进制
    if [[ -n "$LOCAL_BINARY" ]]; then
        [[ -f "$LOCAL_BINARY" ]] || die "本地二进制不存在：${LOCAL_BINARY}" 2
        local ver="unknown"
        ver=$("$LOCAL_BINARY" --version 2>/dev/null | awk '{print $2}' | head -n 1 || true)
        [[ -z "$ver" ]] && ver="unknown"
        ok "使用本地二进制：${LOCAL_BINARY}（版本 ${ver}）"
        if [[ "$DRY_RUN" -eq 1 ]]; then
            hint "[dry-run] 将安装 $(realpath "$LOCAL_BINARY" 2>/dev/null || printf '%s' "$LOCAL_BINARY") → ${BIN_PATH}"
        else
            if ! confirm_yn "将把本地二进制安装到 ${BIN_PATH}（旧的先备份）" y; then
                info "已取消，未做任何修改"
                exit 0
            fi
            install_binary "$LOCAL_BINARY"
            ok "已安装二进制到 ${BIN_PATH}"
            EXISTING_VERSION=$ver
        fi
        step_done
        return 0
    fi

    # 修复模式且已有二进制：默认沿用，除非显式指定版本
    if [[ "$INSTALL_MODE" == "repair" && -x "$BIN_PATH" && -z "$RELEASE_VERSION" ]]; then
        ok "修复模式：沿用已有二进制（版本 ${EXISTING_VERSION:-unknown}）"
        info "要升级请加 --release <版本> 重新运行，或按 docs/deployment/upgrade.md 操作"
        step_done
        return 0
    fi

    local arch rel_arch
    arch=$(detect_arch)
    if ! rel_arch=$(release_arch); then
        die "当前架构 ${arch} 没有官方发布包（官方仅提供 x86_64 与 aarch64）；请先 cargo build --release -p rustmail（或交叉编译），再用 --binary 指定产物" 2
    fi
    info "架构：${arch} → 发布包 ${rel_arch}-linux-gnu"

    local version=$RELEASE_VERSION
    if [[ -z "$version" ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
            version="<最新版本>"
        else
            info "查询最新发布版本……"
            if ! version=$(resolve_latest_version); then
                die "无法从 ${RELEASE_BASE}/latest 解析最新版本；请用 --release <版本> 指定（如 --release 0.2.0）"
            fi
        fi
    fi
    local tarball="rustmail-${version}-${rel_arch}-linux-gnu.tar.gz"
    local base_url="${RELEASE_BASE}/download/v${version}"
    ok "发布版本：${version}（${rel_arch}-linux-gnu）"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] 下载 ${base_url}/${tarball}"
        hint "[dry-run] 下载 ${base_url}/SHA256SUMS 并校验"
        hint "[dry-run] 解压后安装到 ${BIN_PATH}"
        step_done
        return 0
    fi

    if ! confirm_yn "将从 ${base_url} 下载 ${tarball} 并安装到 ${BIN_PATH}" y; then
        info "已取消，未做任何修改"
        exit 0
    fi

    ensure_work_dir
    local dl_dir="${TMP_WORK_DIR}/download"
    mkdir -p -- "$dl_dir"
    info "下载 ${tarball}（约 8 MiB）……"
    if ! curl -fSL --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 600 \
        -o "${dl_dir}/${tarball}" "${base_url}/${tarball}"; then
        die "下载失败：${base_url}/${tarball}
  检查网络/代理，或换镜像：--release-base <url>；也可以本地下载后用 --binary 指定"
    fi
    if ! curl -fSL --connect-timeout 15 --retry 3 --max-time 120 \
        -o "${dl_dir}/SHA256SUMS" "${base_url}/SHA256SUMS"; then
        die "下载 SHA256SUMS 失败：${base_url}/SHA256SUMS"
    fi
    if ! verify_sha256 "${dl_dir}/${tarball}" "${dl_dir}/SHA256SUMS" "$tarball"; then
        die "发布包校验失败，已中止（不要使用这个下载文件）"
    fi

    info "解压发布包……"
    mkdir -p -- "${TMP_WORK_DIR}/extract"
    if ! tar -xzf "${dl_dir}/${tarball}" -C "${TMP_WORK_DIR}/extract"; then
        die "解压失败：${tarball}"
    fi
    RELEASE_DIR="${TMP_WORK_DIR}/extract/rustmail-${version}-${rel_arch}-linux-gnu"
    if [[ ! -f "${RELEASE_DIR}/bin/rustmail" ]]; then
        die "发布包结构异常：找不到 ${RELEASE_DIR}/bin/rustmail"
    fi
    local bin="${RELEASE_DIR}/bin/rustmail"
    local got_ver
    got_ver=$("$bin" --version 2>/dev/null | awk '{print $2}' | head -n 1 || true)
    if [[ "$got_ver" != "$version" ]]; then
        die "发布包版本不匹配：期望 ${version}，实际 ${got_ver:-无法执行}"
    fi
    ok "二进制自检通过：rustmail ${got_ver}"

    install_binary "$bin"
    EXISTING_VERSION=$got_ver
    RELEASE_VERSION=$version
    ok "已安装 ${BIN_PATH}（rustmail ${got_ver}）"
    step_done
}

# ---------------------------------------------------------------------------
# Step 7：生成配置
# ---------------------------------------------------------------------------

step7_config() {
    step_header 7 "生成配置"
    step_explain \
        "以 deploy/config.example.toml 为模板，把主机名、域、证书、数据路径、内存、mailauth、BYOD 等逐项写成 ${CONFIG_FILE}。" \
        "没有配置服务起不来；配置里的 hostname/domains 必须与 DNS 清单一致。" \
        "会写 ${CONFIG_FILE}（0640 root:${SERVICE_USER}）；已存在时修复模式不覆盖、覆盖模式先备份。" \
        "默认保留模板里的监听端口、limits、storage 等其余字段。" \
        "修改失败：用 /etc/rustmail/backup-<时间戳>/ 里的备份恢复，或重新运行选择覆盖。"

    if [[ "$INSTALL_MODE" == "repair" && -f "$CONFIG_FILE" ]]; then
        ok "修复模式：沿用已有配置 ${CONFIG_FILE}（不覆盖）"
        info "要改域名/证书/内存请重跑并选择「覆盖」，或手工编辑后 systemctl restart rustmail"
        # 展示关键项
        say "  当前配置关键项："
        printf '    %-16s %s\n' "hostname" "$(toml_str_value hostname "$CONFIG_FILE")"
        printf '    %-16s %s\n' "tls.cert" "$(toml_str_value cert "$CONFIG_FILE")"
        step_done
        return 0
    fi

    if [[ -f "$CONFIG_FILE" && "$INSTALL_MODE" == "overwrite" ]]; then
        if [[ "$DRY_RUN" -eq 0 ]]; then
            ensure_dir_owned "$BACKUP_DIR" 0700 "$SERVICE_USER" "$SERVICE_GROUP"
            backup_file "$CONFIG_FILE"
            ok "已备份旧配置到 ${BACKUP_DIR}"
        fi
    fi

    if ! resolve_template "config.example.toml"; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
            warn "[dry-run] 当前环境读不到配置模板（不在仓库目录且未下载发布包），跳过配置内容预览"
            info "[dry-run] 实际安装时会从发布包 deploy/config.example.toml 读取模板"
            step_done
            return 0
        fi
        die "找不到配置模板 deploy/config.example.toml。
  脚本需要从仓库目录、发布包或 raw.githubusercontent.com 读取模板；请检查网络或改用 --binary 并在仓库目录内运行。"
    fi
    ok "使用模板：${TEMPLATE_FILE}"
    # 配置里要写 DKIM 私钥路径，先生成条目（文件在 Step 8 生成）
    plan_dkim_entries

    say "  将写入的关键项："
    printf '    %-16s %s\n' "hostname" "$HOSTNAME_MAIL"
    printf '    %-16s %s\n' "domains" "${DOMAINS[*]}"
    printf '    %-16s %s\n' "data_dir" "$DATA_DIR"
    printf '    %-16s %s\n' "tls.cert / key" "${TLS_CERT} / ${TLS_KEY}"
    printf '    %-16s %s\n' "memory" "soft=${MEMORY_SOFT}MiB hard=${MEMORY_HARD}MiB"
    printf '    %-16s %s\n' "mailauth" "enabled=true（DKIM 在 Step 8 生成）"
    printf '    %-16s %s\n' "byod" "$([[ "$ENABLE_BYOD" -eq 1 ]] && printf enabled || printf disabled)"
    printf '    %-16s %s\n' "notify.admin" "$ADMIN_USER"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        say ""
        info "[dry-run] 将写入 ${CONFIG_FILE}（0640），内容预览："
        render_config "$TEMPLATE_FILE" | sed 's/^/    /'
        step_done
        return 0
    fi

    if ! confirm_yn "将写入配置 ${CONFIG_FILE}" y; then
        info "已取消，未做任何修改"
        exit 0
    fi

    local tmp_conf
    tmp_conf=$(mktemp)
    TMP_FILES+=("$tmp_conf")
    if ! render_config "$TEMPLATE_FILE" >"$tmp_conf"; then
        rm -f -- "$tmp_conf"
        die "渲染配置失败：${TEMPLATE_FILE}"
    fi
    # track=0：安装失败回滚时保留配置，便于排查
    if ! write_file_from_stdin "$CONFIG_FILE" 0640 root "$SERVICE_GROUP" 0 <"$tmp_conf"; then
        rm -f -- "$tmp_conf"
        die "写入配置失败：${CONFIG_FILE}"
    fi
    rm -f -- "$tmp_conf"
    ok "配置已写入 ${CONFIG_FILE}（0640 ${SERVICE_USER}:${SERVICE_GROUP}）"

    info "若需要手工修改：sudoedit ${CONFIG_FILE}"
    step_done
}

# ---------------------------------------------------------------------------
# Step 8：DKIM
# ---------------------------------------------------------------------------

dkim_pubkey_of() {
    local key=$1
    local der
    der=$(mktemp)
    if ! openssl pkey -in "$key" -pubout -outform DER -out "$der" 2>/dev/null; then
        rm -f -- "$der"
        return 1
    fi
    if command_exists base64; then
        base64 -w0 <"$der" 2>/dev/null || base64 <"$der" | tr -d '\n'
    else
        od -An -tx1 <"$der" | tr -d ' \n'
    fi
    rm -f -- "$der"
    return 0
}

# 规划 DKIM 条目（只决定 domain/selector/路径，不生成文件）。
# Step 7 渲染配置时就要用到路径，所以它在生成配置前被调用一次。
plan_dkim_entries() {
    local d selector path
    DKIM_DOMAINS=()
    DKIM_SELECTORS=()
    DKIM_PATHS=()
    DKIM_PUBKEYS=()

    # 修复模式：沿用配置里登记的密钥（即使文件缺失也保留路径，Step 8 补生成）
    if [[ "$INSTALL_MODE" == "repair" && "$EX_MAILAUTH_ENABLED" -eq 1 ]]; then
        while IFS=$'\t' read -r d selector path; do
            [[ -z "$d" ]] && continue
            DKIM_DOMAINS+=("$d")
            DKIM_SELECTORS+=("$selector")
            DKIM_PATHS+=("$path")
            DKIM_PUBKEYS+=("")
        done < <(parse_dkim_keys "$CONFIG_FILE")
        return 0
    fi

    if [[ "$INSTALL_MODE" == "repair" ]]; then
        return 0
    fi

    for d in "${DOMAINS[@]}"; do
        selector="$DKIM_SELECTOR"
        path="${DKIM_DIR}/${d}.${selector}.pem"
        DKIM_DOMAINS+=("$d")
        DKIM_SELECTORS+=("$selector")
        DKIM_PATHS+=("$path")
        DKIM_PUBKEYS+=("")
    done
}

ensure_dkim_keys() {
    local i path
    if [[ ${#DKIM_DOMAINS[@]} -eq 0 && ${#DOMAINS[@]} -gt 0 ]]; then
        plan_dkim_entries
    fi
    for i in "${!DKIM_DOMAINS[@]}"; do
        path=${DKIM_PATHS[i]}
        if [[ -f "$path" ]]; then
            DKIM_PUBKEYS[i]=$(dkim_pubkey_of "$path")
            ok "复用已有 DKIM 密钥：${path}"
            continue
        fi
        if [[ "$DRY_RUN" -eq 1 ]]; then
            hint "[dry-run] openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out ${path}"
            DKIM_PUBKEYS[i]="<安装时生成>"
            continue
        fi
        info "为 ${DKIM_DOMAINS[i]} 生成 RSA-2048 DKIM 私钥……"
        local tmp
        tmp=$(mktemp "${DKIM_DIR}/.dkim.XXXXXX")
        if ! openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp" 2>/dev/null; then
            rm -f -- "$tmp"
            die "生成 DKIM 私钥失败：${DKIM_DOMAINS[i]}"
        fi
        chmod 0600 -- "$tmp"
        if [[ "$EUID" -eq 0 && "$PREFIX_MODE" -eq 0 ]]; then
            chown "${SERVICE_USER}:${SERVICE_GROUP}" -- "$tmp" 2>/dev/null || true
        fi
        mv -f -- "$tmp" "$path"
        ok "已生成 ${path}（0600）"
        DKIM_PUBKEYS[i]=$(dkim_pubkey_of "$path")
    done
}

step8_dkim() {
    step_header 8 "生成 DKIM 密钥"
    step_explain \
        "为每个收件域生成一把 RSA-2048 DKIM 私钥，并计算出要填到 DNS 的公钥。" \
        "出站邮件用 DKIM 签名，收件方才能验证邮件确实来自你的域，这是不进垃圾箱的关键。" \
        "会在 ${DKIM_DIR} 写私钥（0600 ${SERVICE_USER}）；已有密钥默认复用，不会覆盖。" \
        "selector 默认 default；每域一把密钥，公钥会打印在最后的 DNS 清单里。" \
        "删除密钥会导致已发布 DKIM 记录失效；重命名 selector 后新旧记录可并存过渡。"

    if [[ "$INSTALL_MODE" == "repair" && "$EX_MAILAUTH_ENABLED" -eq 0 ]]; then
        warn "现有配置里 [mailauth] enabled = false：本次不生成 DKIM（避免生成无人引用的密钥）"
        info "要启用 DKIM/SPF/DMARC 校验与签名，请重跑脚本并选择「覆盖」，或在配置里手工启用后重启"
        step_done
        return 0
    fi

    if ! confirm_yn "将生成/复用 DKIM 密钥并写入 ${DKIM_DIR}" y; then
        info "已取消，未做任何修改"
        exit 0
    fi
    ensure_dkim_keys

    local i
    say ""
    ok "DKIM 密钥就绪（selector=${DKIM_SELECTOR}）："
    for i in "${!DKIM_DOMAINS[@]}"; do
        printf '    %-36s %s\n' "${DKIM_DOMAINS[i]}" "${DKIM_PATHS[i]}"
        if [[ "${DKIM_PUBKEYS[i]}" != "<安装时生成>" ]]; then
            printf '      p=%s…\n' "${DKIM_PUBKEYS[i]:0:32}"
        fi
    done
    step_done
}

# ---------------------------------------------------------------------------
# Step 9：TLS 材料 / systemd / 启动 / nginx
# ---------------------------------------------------------------------------

generate_selfsigned_cert() {
    local san="DNS:${HOSTNAME_MAIL}"
    local d
    for d in "${DOMAINS[@]}"; do
        if [[ "$d" != "$HOSTNAME_MAIL" ]]; then
            san="${san},DNS:${d}"
        fi
        san="${san},DNS:mta-sts.${d}"
    done
    san="${san},DNS:mta-sts.${HOSTNAME_MAIL}"
    info "生成自签证书（SAN: ${san}）……"
    local key_tmp cert_tmp
    key_tmp=$(mktemp "${TLS_DIR}/.key.XXXXXX")
    cert_tmp=$(mktemp "${TLS_DIR}/.crt.XXXXXX")
    if ! openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -subj "/CN=${HOSTNAME_MAIL}" -addext "subjectAltName=${san}" \
        -keyout "$key_tmp" -out "$cert_tmp" 2>/dev/null; then
        rm -f -- "$key_tmp" "$cert_tmp"
        die "自签证书生成失败"
    fi
    chmod 0600 -- "$key_tmp"
    chmod 0644 -- "$cert_tmp"
    if [[ "$EUID" -eq 0 && "$PREFIX_MODE" -eq 0 ]]; then
        chown "${SERVICE_USER}:${SERVICE_GROUP}" -- "$key_tmp" "$cert_tmp" 2>/dev/null || true
    fi
    mv -f -- "$key_tmp" "$TLS_KEY"
    mv -f -- "$cert_tmp" "$TLS_CERT"
    ok "自签证书已写入 ${TLS_CERT} / ${TLS_KEY}"
}

acme_names() {
    local -a names=("$HOSTNAME_MAIL")
    local d n
    for d in "${DOMAINS[@]}"; do
        n=0
        for name in "${names[@]}"; do
            [[ "$name" == "$d" ]] && n=1
        done
        [[ "$n" -eq 0 ]] && names+=("$d")
    done
    for d in "${DOMAINS[@]}"; do
        names+=("mta-sts.${d}")
    done
    names+=("mta-sts.${HOSTNAME_MAIL}")
    printf '%s\n' "${names[@]}" | awk '!seen[$0]++'
}

install_acme_cert() {
    local acme_home="${HOME}/.acme.sh"
    local -a env_prefix=()
    if [[ "$EUID" -eq 0 ]]; then
        # sudo 下 HOME 可能仍是调用者家目录；acme.sh 的 cron/续期要落在 root 可写位置
        acme_home="/root/.acme.sh"
        env_prefix=(env HOME=/root)
    fi
    local acme_bin="${acme_home}/acme.sh"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] 安装 acme.sh 到 ${acme_home}"
        hint "[dry-run] acme.sh --issue --dns ${ACME_DNS} -d ${HOSTNAME_MAIL} …… --keylength 2048"
        hint "[dry-run] acme.sh --install-cert … → ${TLS_CERT} / ${TLS_KEY}"
        return 0
    fi

    if [[ ! -x "$acme_bin" ]]; then
        info "安装 acme.sh（官方脚本）……"
        ensure_work_dir
        local installer="${TMP_WORK_DIR}/acme-install.sh"
        if ! curl -fsSL --connect-timeout 15 --retry 2 --max-time 120 \
            -o "$installer" https://get.acme.sh; then
            die "下载 acme.sh 安装脚本失败；可手工安装后重跑，或改用 --tls existing 提供已有证书"
        fi
        if ! run_stream "${env_prefix[@]}" bash "$installer" "email=${ACME_EMAIL}"; then
            die "acme.sh 安装失败"
        fi
        if [[ ! -x "$acme_bin" ]]; then
            die "acme.sh 安装后找不到 ${acme_bin}"
        fi
    else
        ok "acme.sh 已存在：${acme_bin}"
    fi

    local -a names=()
    mapfile -t names < <(acme_names)
    local -a dargs=()
    local n
    for n in "${names[@]}"; do
        dargs+=("-d" "$n")
    done

    local method_args=()
    if [[ "$ACME_METHOD" == "dns" ]]; then
        if ! ensure_acme_dns_env "$ACME_DNS"; then
            die "DNS-01 缺少 API 凭据；请 export 对应变量后重跑（如 CF_Token），或改用 --acme-method http"
        fi
        method_args=(--dns "$ACME_DNS")
    else
        method_args=(--standalone --httpport 80)
        if port_in_use 80; then
            die "HTTP-01 需要 80 端口空闲，但 80 已被占用；请改用 --acme-method dns 或先停掉占用 80 的服务"
        fi
    fi

    info "签发证书（名字：${names[*]}）……"
    if ! run_stream "${env_prefix[@]}" "$acme_bin" --issue "${method_args[@]}" "${dargs[@]}" --keylength 2048; then
        die "acme.sh 签发失败。常见原因：DNS API 凭据错误、域名未解析到本机、80 端口不通、Let's Encrypt 频率限制。日志：${LOG_FILE}"
    fi

    local reload_cmd
    reload_cmd="chown ${SERVICE_USER}:${SERVICE_GROUP} ${TLS_DIR}/*.pem 2>/dev/null || true; chmod 0600 ${TLS_KEY} 2>/dev/null || true; chmod 0644 ${TLS_CERT} 2>/dev/null || true; systemctl reload ${SERVICE_NAME} 2>/dev/null || true; systemctl reload nginx 2>/dev/null || true"
    if ! run_stream "${env_prefix[@]}" "$acme_bin" --install-cert -d "$HOSTNAME_MAIL" \
        --key-file "$TLS_KEY" --fullchain-file "$TLS_CERT" --reloadcmd "$reload_cmd"; then
        die "acme.sh 安装证书失败"
    fi
    if [[ ! -f "$TLS_CERT" || ! -f "$TLS_KEY" ]]; then
        die "证书文件不存在：${TLS_CERT} / ${TLS_KEY}"
    fi
    ok "证书已安装：${TLS_CERT}"
}

ensure_tls_material() {
    title "9.1 TLS 证书"
    case "$TLS_MODE" in
        acme)
            install_acme_cert
            ;;
        selfsigned)
            if [[ -f "$TLS_CERT" && -f "$TLS_KEY" && "$INSTALL_MODE" == "repair" ]]; then
                ok "沿用已有自签证书：${TLS_CERT}"
            else
                if [[ "$DRY_RUN" -eq 1 ]]; then
                    hint "[dry-run] openssl req -x509 … -keyout ${TLS_KEY} -out ${TLS_CERT}"
                else
                    generate_selfsigned_cert
                fi
            fi
            ;;
        existing)
            if [[ ! -f "$TLS_CERT" || ! -f "$TLS_KEY" ]]; then
                die "已有证书路径不存在：cert=${TLS_CERT} key=${TLS_KEY}"
            fi
            ok "使用已有证书：${TLS_CERT}"
            if [[ "$EUID" -eq 0 && "$PREFIX_MODE" -eq 0 && "$DRY_RUN" -eq 0 ]] && command_exists sudo; then
                if ! as_service_user test -r "$TLS_CERT" || ! as_service_user test -r "$TLS_KEY"; then
                    warn "服务用户 ${SERVICE_USER} 读不到证书/私钥，启动会失败"
                    hint "修复：sudo chgrp ${SERVICE_GROUP} ${TLS_CERT} ${TLS_KEY} && sudo chmod 0640 ${TLS_KEY}"
                fi
            fi
            ;;
        *) die "未知 TLS 模式：${TLS_MODE}" 2 ;;
    esac

    # 证书与主机名匹配检查（只警告，不阻断）
    if [[ "$DRY_RUN" -eq 0 && -f "$TLS_CERT" ]] && command_exists openssl; then
        local san
        san=$(openssl x509 -in "$TLS_CERT" -noout -text 2>/dev/null |
            grep -A1 'Subject Alternative Name' | tail -n 1 || true)
        if [[ -n "$san" && "$san" != *"${HOSTNAME_MAIL}"* ]]; then
            warn "证书 SAN 里没有 ${HOSTNAME_MAIL}：邮件客户端会报证书不匹配"
            hint "当前 SAN：${san}"
        fi
        local days
        if openssl x509 -in "$TLS_CERT" -noout -checkend 1209600 >/dev/null 2>&1; then
            ok "证书有效期 > 14 天"
        else
            days=$(openssl x509 -in "$TLS_CERT" -noout -enddate 2>/dev/null || true)
            warn "证书将在 14 天内到期：${days}"
        fi
    fi
}

install_systemd_unit() {
    title "9.2 systemd 单元"
    if ! resolve_template "rustmail.service"; then
        die "找不到 systemd 模板 deploy/rustmail.service"
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] 渲染 ${TEMPLATE_FILE} → ${UNIT_FILE}"
    else
        local tmp_unit
        tmp_unit=$(mktemp)
        TMP_FILES+=("$tmp_unit")
        if ! render_systemd_unit "$TEMPLATE_FILE" >"$tmp_unit"; then
            rm -f -- "$tmp_unit"
            die "渲染 systemd 单元失败"
        fi
        write_file_if_changed "$UNIT_FILE" 0644 root root <"$tmp_unit"
        rm -f -- "$tmp_unit"
        if [[ ! -f "$UNIT_FILE" ]]; then
            die "systemd 单元写入失败：${UNIT_FILE}"
        fi
        ok "systemd 单元：${UNIT_FILE}"
    fi

    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] systemctl daemon-reload"
    elif [[ "$PREFIX_MODE" -eq 1 || "$SKIP_SYSTEMD" -eq 1 ]]; then
        info "测试模式：跳过 systemctl daemon-reload"
    else
        if ! run_cmd systemctl daemon-reload; then
            die "systemctl daemon-reload 失败"
        fi
        if command_exists systemd-analyze; then
            if ! systemd-analyze verify "$UNIT_FILE" >/dev/null 2>&1; then
                warn "systemd-analyze verify 报告问题（常见是 ReadWritePaths 目录不存在）"
                hint "排查：systemd-analyze verify ${UNIT_FILE}"
            fi
        fi
        ok "systemd 已重新加载单元"
    fi
}

check_rustmail_config() {
    title "9.3 配置自检"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] ${BIN_PATH} --config ${CONFIG_FILE} --check-config --check-paths"
        return 0
    fi
    if [[ ! -x "$BIN_PATH" ]]; then
        die "二进制不存在或不可执行：${BIN_PATH}"
    fi
    local out rc=0
    if [[ "$EUID" -eq 0 && "$PREFIX_MODE" -eq 0 ]]; then
        if command_exists sudo; then
            out=$(as_service_user "$BIN_PATH" --config "$CONFIG_FILE" --check-config --check-paths 2>&1) || rc=$?
        else
            out=$(runuser -u "$SERVICE_USER" -- "$BIN_PATH" --config "$CONFIG_FILE" --check-config --check-paths 2>&1) || rc=$?
        fi
    else
        out=$("$BIN_PATH" --config "$CONFIG_FILE" --check-config --check-paths 2>&1) || rc=$?
    fi
    if [[ "$LOG_READY" -eq 1 && -n "$out" ]]; then
        printf '%s\n' "$out" >>"$LOG_FILE" 2>/dev/null || true
    fi
    if [[ "$rc" -ne 0 ]]; then
        printf '%s\n' "$out" >&2
        die "配置自检失败（${BIN_PATH} --check-config --check-paths）
  常见原因：证书/私钥路径不存在或不可读、DKIM 私钥缺失、内存上限越界、hostname/domains 非法。
  回滚：sudo bash install.sh --uninstall，或从 ${BACKUP_DIR} 恢复配置。"
    fi
    ok "配置自检通过：$(printf '%s' "$out" | tail -n 1)"
}

wait_health() {
    local i status
    for i in $(seq 1 30); do
        status=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 \
            "http://127.0.0.1:${ADMIN_PORT}/api/health" 2>/dev/null || true)
        if [[ "$status" == "200" ]]; then
            ok "健康检查通过：GET /api/health = 200"
            return 0
        fi
        sleep 1
    done
    return 1
}

show_service_logs() {
    if command_exists journalctl; then
        warn "最近的 rustmail 服务日志："
        journalctl -u "$SERVICE_NAME" -n 40 --no-pager 2>/dev/null || true
    else
        warn "journalctl 不可用；请查看 ${LOG_FILE}"
    fi
}

verify_listening_ports() {
    local p missing=()
    for p in 25 587 465 993 995; do
        if port_in_use "$p"; then
            ok "端口 ${p} 已监听"
        else
            missing+=("$p")
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        warn "以下邮件端口没有监听：${missing[*]}"
        hint "查端口：sudo ss -ltnp | grep -E ':(25|587|465|993|995)'"
        hint "看日志：sudo journalctl -u ${SERVICE_NAME} -n 80 --no-pager"
        return 1
    fi
    if port_in_use 8443; then
        if command_exists ss && ss -ltn 2>/dev/null | grep -q "127.0.0.1:${ADMIN_PORT}"; then
            ok "管理 API 只在 127.0.0.1:${ADMIN_PORT} 监听"
        else
            warn "8443 有监听，但未确认是否只在回环地址"
        fi
    else
        warn "管理 API 8443 未监听"
    fi
    return 0
}

start_service() {
    title "9.4 启动服务"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] systemctl enable --now ${SERVICE_NAME}"
        return 0
    fi
    if [[ "$PREFIX_MODE" -eq 1 || "$SKIP_SYSTEMD" -eq 1 ]]; then
        info "测试模式：跳过 systemctl enable --now（未启动系统服务）"
        return 0
    fi
    track_service
    if ! run_cmd systemctl enable --now "$SERVICE_NAME"; then
        show_service_logs
        die "systemctl enable --now ${SERVICE_NAME} 失败"
    fi
    if ! systemctl is-active --quiet "$SERVICE_NAME"; then
        show_service_logs
        die "${SERVICE_NAME} 未能保持运行状态"
    fi
    ok "${SERVICE_NAME}.service 已启动并设为开机自启"

    if ! wait_health; then
        show_service_logs
        die "服务启动后 30 秒内 /api/health 没有返回 200（配置/证书/端口问题）"
    fi
    verify_listening_ports || warn "端口自检有告警，请按上面提示排查"
}

ensure_admin_user() {
    title "9.5 管理员账号"
    local out
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] 创建管理员 ${ADMIN_USER}（如不存在）"
        return 0
    fi
    if [[ ! -x "$BIN_PATH" ]]; then
        warn "二进制不存在，跳过管理员创建"
        return 0
    fi
    local has_user=0
    if [[ "$EUID" -eq 0 && "$PREFIX_MODE" -eq 0 ]] && command_exists sudo; then
        out=$(as_service_user "$BIN_PATH" user list --config "$CONFIG_FILE" 2>&1) || true
    else
        out=$("$BIN_PATH" user list --config "$CONFIG_FILE" 2>&1) || true
    fi
    if printf '%s\n' "$out" | awk -F'\t' '{print $1}' | grep -qx "$ADMIN_USER"; then
        has_user=1
    fi
    if [[ "$has_user" -eq 1 ]]; then
        ok "管理员账号 ${ADMIN_USER} 已存在（不会重置密码）"
        return 0
    fi
    if [[ -z "$ADMIN_PASSWORD" ]]; then
        warn "管理员账号 ${ADMIN_USER} 不存在，且本次没有可用的密码（修复模式不重置密码）"
        hint "手工创建：sudo -u ${SERVICE_USER} ${BIN_PATH} user add ${ADMIN_USER} --admin --config ${CONFIG_FILE}"
        return 0
    fi

    local rc=0
    if [[ "$EUID" -eq 0 && "$PREFIX_MODE" -eq 0 ]]; then
        printf '%s\n' "$ADMIN_PASSWORD" | as_service_user "$BIN_PATH" \
            user add "$ADMIN_USER" --admin --config "$CONFIG_FILE" >/dev/null 2>>"${LOG_FILE:-/dev/null}" || rc=$?
    else
        printf '%s\n' "$ADMIN_PASSWORD" | "$BIN_PATH" \
            user add "$ADMIN_USER" --admin --config "$CONFIG_FILE" >/dev/null 2>>"${LOG_FILE:-/dev/null}" || rc=$?
    fi
    if [[ "$rc" -ne 0 ]]; then
        die "创建管理员账号失败（密码错误/数据目录权限/已有同名账号）"
    fi
    ok "管理员账号已创建：${ADMIN_USER}"
    if [[ "$ADMIN_PASSWORD_GENERATED" -eq 1 && "$PASSWORD_PRINTED" -eq 0 ]]; then
        PASSWORD_PRINTED=1
        say ""
        printf '  %s\n' "${C_BOLD}管理员密码：${ADMIN_PASSWORD}${C_RESET}"
        warn "这是唯一一次显示，请立即保存（不会写入日志）"
        say ""
    fi
}

nginx_install_pkg() {
    if command_exists apt-get; then
        run_stream apt-get update -y || true
        run_stream env DEBIAN_FRONTEND=noninteractive apt-get install -y nginx
    elif command_exists dnf; then
        run_stream dnf install -y nginx
    elif command_exists yum; then
        run_stream yum install -y nginx
    else
        return 1
    fi
}

panel_http_check() {
    local status
    status=$(curl -k -sS -o /dev/null -w '%{http_code}' --max-time 5 \
        --resolve "${HOSTNAME_MAIL}:443:127.0.0.1" "https://${HOSTNAME_MAIL}/" 2>/dev/null || true)
    case "$status" in
        200 | 301 | 302 | 401 | 403)
            ok "面板 HTTPS 自检通过：https://${HOSTNAME_MAIL}/ → HTTP ${status}"
            ;;
        *)
            warn "面板 HTTPS 自检未通过（HTTP ${status:-无响应}）"
            hint "可能原因：nginx 未启动、证书路径/域名不匹配、防火墙拦截；用 curl -k https://${HOSTNAME_MAIL}/ 复查"
            ;;
    esac
}

# nginx ≥ 1.25.1 才支持独立的 `http2 on;` 指令；老版本（如 Ubuntu 22.04 的 1.18）
# 必须退回 `listen 443 ssl http2;`，否则 nginx -t 直接失败。
nginx_http2_compat() {
    local conf=$1
    local ver
    ver=$(nginx -v 2>&1 | sed -n 's#.*nginx/\([0-9][0-9.]*\).*#\1#p' | head -n 1)
    [[ -z "$ver" ]] && return 0
    if printf '%s\n%s\n' "1.25.1" "$ver" | sort -V -C 2>/dev/null; then
        return 0
    fi
    info "nginx ${ver} 不支持 \`http2 on;\` 指令，自动改写为 \`listen 443 ssl http2;\`"
    sed -i -e '/^[[:space:]]*http2 on;[[:space:]]*$/d' \
        -e 's/listen 443 ssl;/listen 443 ssl http2;/g' "$conf"
}

setup_nginx() {
    title "9.6 nginx 面板反向代理（可选）"
    local install_nginx=0
    if [[ "$NGINX_CHOICE" == "no" ]]; then
        info "按 --no-nginx 跳过面板反代（面板仍可通过 ssh 隧道访问 127.0.0.1:${ADMIN_PORT}）"
        return 0
    fi
    if [[ "$PREFIX_MODE" -eq 1 || "$SKIP_SYSTEMD" -eq 1 ]]; then
        if ! resolve_template "nginx-web.conf"; then
            warn "找不到 nginx 模板 deploy/nginx-web.conf，跳过面板反代"
            return 0
        fi
        if [[ "$DRY_RUN" -eq 1 ]]; then
            hint "[dry-run] 渲染 ${TEMPLATE_FILE} → ${NGINX_CONF}"
            return 0
        fi
        local tmp_nginx
        tmp_nginx=$(mktemp)
        TMP_FILES+=("$tmp_nginx")
        if ! render_nginx_conf "$TEMPLATE_FILE" >"$tmp_nginx"; then
            rm -f -- "$tmp_nginx"
            warn "渲染 nginx 模板失败，跳过面板反代"
            return 0
        fi
        write_file_if_changed "$NGINX_CONF" 0644 root root <"$tmp_nginx"
        rm -f -- "$tmp_nginx"
        info "测试模式：nginx 配置已写入 ${NGINX_CONF}，跳过安装与 reload"
        return 0
    fi
    if ! command_exists nginx; then
        if [[ "$NGINX_CHOICE" == "yes" ]]; then
            install_nginx=1
        elif [[ "$INTERACTIVE" -eq 1 ]]; then
            if confirm_yn "没有检测到 nginx，是否现在安装（用于面板 HTTPS 与 MTA-STS 发布）" y; then
                install_nginx=1
            fi
        else
            info "未安装 nginx：无人值守模式跳过（要装请加 --nginx，或装好后重跑）"
            return 0
        fi
        if [[ "$install_nginx" -eq 0 ]]; then
            info "已跳过 nginx；面板可先通过 http://127.0.0.1:${ADMIN_PORT}/ 访问（需 ssh 隧道）"
            hint "装好 nginx 后重跑脚本，或按 docs/deployment/reverse-proxy.md 手工配置"
            return 0
        fi
        if ! nginx_install_pkg; then
            warn "nginx 安装失败（或当前发行版无包管理器），跳过面板反代"
            return 0
        fi
        ok "nginx 已安装"
    fi

    if ! resolve_template "nginx-web.conf"; then
        warn "找不到 nginx 模板 deploy/nginx-web.conf，跳过面板反代"
        return 0
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
        hint "[dry-run] 渲染 ${TEMPLATE_FILE} → ${NGINX_CONF}"
        hint "[dry-run] nginx -t && systemctl reload nginx"
        return 0
    fi

    local tmp_nginx
    tmp_nginx=$(mktemp)
    TMP_FILES+=("$tmp_nginx")
    if ! render_nginx_conf "$TEMPLATE_FILE" >"$tmp_nginx"; then
        rm -f -- "$tmp_nginx"
        warn "渲染 nginx 模板失败，跳过面板反代"
        return 0
    fi
    write_file_if_changed "$NGINX_CONF" 0644 root root <"$tmp_nginx"
    rm -f -- "$tmp_nginx"
    nginx_http2_compat "$NGINX_CONF"
    if [[ "$PREFIX_MODE" -eq 1 || "$SKIP_SYSTEMD" -eq 1 ]]; then
        info "测试模式：nginx 配置已写入 ${NGINX_CONF}，跳过 nginx -t / reload"
        return 0
    fi
    if ! nginx -t >/dev/null 2>&1; then
        warn "nginx -t 未通过，已撤销本次 nginx 配置（邮件服务不受影响）"
        rm -f -- "$NGINX_CONF"
        if [[ -n "$BACKUP_DIR" ]]; then
            local backup_conf
            backup_conf="${BACKUP_DIR}/$(basename -- "$NGINX_CONF")"
            if [[ -f "$backup_conf" ]]; then
                cp -a -- "$backup_conf" "$NGINX_CONF"
                ok "已恢复旧 nginx 配置：${NGINX_CONF}"
            fi
        fi
        hint "排查：nginx -t"
        return 0
    fi
    if ! run_cmd systemctl reload nginx; then
        if ! run_cmd nginx -s reload; then
            warn "nginx reload 失败；配置已写入 ${NGINX_CONF}，可稍后手工 reload"
            return 0
        fi
    fi
    ok "nginx 已加载面板反代：https://${HOSTNAME_MAIL}/"
    panel_http_check
}

print_firewall_commands() {
    title "9.7 防火墙放行（按需执行）"
    info "下面两类防火墙都要放行（云厂商安全组 + 主机防火墙），命令只打印、不自动修改："
    say "  # ufw（Ubuntu/Debian）"
    say "  sudo ufw allow 25/tcp && sudo ufw allow 465/tcp && sudo ufw allow 587/tcp"
    say "  sudo ufw allow 993/tcp && sudo ufw allow 995/tcp && sudo ufw allow 80/tcp && sudo ufw allow 443/tcp"
    say "  # firewalld（RHEL/CentOS/Fedora/Rocky）"
    say "  sudo firewall-cmd --permanent --add-service=smtp --add-service=smtps \\"
    say "    --add-service=submission --add-service=imaps --add-service=pop3s \\"
    say "    --add-service=http --add-service=https && sudo firewall-cmd --reload"
    hint "云厂商控制台的安全组也要放行这些端口；ufw/firewalld 放行不代表安全组放行"
    hint "防爆破（fail2ban）见 docs/deployment/firewall.md"
}

verify_after_start() {
    title "9.8 启动后自检"
    local me_status
    me_status=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 \
        "http://127.0.0.1:${ADMIN_PORT}/api/me" 2>/dev/null || true)
    case "$me_status" in
        401) ok "GET /api/me = 401（未登录返回 401，符合预期）" ;;
        200) ok "GET /api/me = 200（已有会话 cookie？本机检查不带头也应 401）" ;;
        *)
            warn "GET /api/me 返回 ${me_status:-无响应}（预期 401）"
            ;;
    esac
    if port_in_use 25; then
        ok "SMTP 25 已在监听（可从外部投递）"
    fi
    if command_exists ss; then
        info "当前 rustmail 端口："
        ss -ltn 2>/dev/null | awk 'NR==1 || $4 ~ /:(25|465|587|993|995|8443)$/' | sed 's/^/    /' || true
    fi
}

step9_service() {
    step_header 9 "启动服务与收尾"
    step_explain \
        "准备证书、安装 systemd 单元、先跑 --check-config 自检，再启动服务并创建管理员；可选安装 nginx 反代。" \
        "这是真正改动系统的一步：写单元、enable/start 服务、可能装 nginx。" \
        "失败会停止/禁用服务并恢复本次改动的文件；邮件数据与配置保留便于排查。" \
        "证书会用 Step 3 选的方式；nginx 默认「已安装才配」，未安装时询问。" \
        "回退：sudo systemctl disable --now rustmail；或 sudo bash install.sh --uninstall。"

    local proceed=1
    if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] 以下只打印将执行的动作，不实际启动服务"
    elif [[ "$PREFIX_MODE" -eq 1 || "$SKIP_SYSTEMD" -eq 1 ]]; then
        warn "测试模式：将写入单元/配置但不会 systemctl start；管理员账号仍会在前缀目录内创建"
    else
        if ! confirm_yn "即将安装并启动 ${SERVICE_NAME}.service（会自动 enable 开机自启），继续" y; then
            proceed=0
        fi
        if [[ "$proceed" -eq 0 ]]; then
            info "已取消启动步骤；已安装的文件保留，可稍后 sudo systemctl enable --now ${SERVICE_NAME}"
            step_done
            return 0
        fi
    fi

    ensure_tls_material
    install_systemd_unit
    check_rustmail_config
    start_service
    ensure_admin_user
    if [[ "$DRY_RUN" -eq 0 && "$PREFIX_MODE" -eq 0 && "$SKIP_SYSTEMD" -eq 0 ]]; then
        verify_after_start
    fi
    setup_nginx
    print_firewall_commands
    step_done
}

# ---------------------------------------------------------------------------
# DNS 清单与最终摘要
# ---------------------------------------------------------------------------

dns_value_or_placeholder() {
    local v=$1
    if [[ -z "$v" ]]; then
        printf '<你的服务器公网 IPv4>'
    else
        printf '%s' "$v"
    fi
}

print_dns_section() {
    local ip4 ip6
    ip4=$(dns_value_or_placeholder "$PUBLIC_IP")
    ip6="$PUBLIC_IPV6"

    title "DNS 配置清单（照抄到域名服务商）"
    info "下面每条记录都在你的域名 DNS 控制台添加。示例域名：${DOMAIN}；主机名：${HOSTNAME_MAIL}"
    say ""
    printf '  %-6s %-44s %s\n' "类型" "主机名" "值"
    printf '  %s\n' "────────────────────────────────────────────────────────────────────────────────────────"
    printf '  %-6s %-44s %s\n' "A" "$HOSTNAME_MAIL" "$ip4"
    if [[ -n "$ip6" ]]; then
        printf '  %-6s %-44s %s\n' "AAAA" "$HOSTNAME_MAIL" "$ip6"
    fi
    # 只给「用户可见的收件域」列 MX/SPF/DMARC：mail.<域> 只是 MX 目标，
    # 给它配 MX/SPF 既无意义也会让用户困惑。
    local -a user_domains=()
    local d
    for d in "${DOMAINS[@]}"; do
        [[ "$d" == "$HOSTNAME_MAIL" ]] && continue
        user_domains+=("$d")
    done
    if (( ${#user_domains[@]} == 0 )); then
        user_domains=("${DOMAINS[0]}")
    fi

    for d in "${user_domains[@]}"; do
        printf '  %-6s %-44s %s\n' "MX" "$d" "10 ${HOSTNAME_MAIL}."
        printf '  %-6s %-44s %s\n' "TXT" "$d" "\"v=spf1 mx -all\""
    done
    local i
    for i in "${!DKIM_DOMAINS[@]}"; do
        [[ "${DKIM_DOMAINS[i]}" == "$HOSTNAME_MAIL" ]] && continue
        printf '  %-6s %-44s %s\n' "TXT" "${DKIM_SELECTORS[i]}._domainkey.${DKIM_DOMAINS[i]}" \
            "\"v=DKIM1; k=rsa; p=${DKIM_PUBKEYS[i]}\""
    done
    for d in "${user_domains[@]}"; do
        printf '  %-6s %-44s %s\n' "TXT" "_dmarc.${d}" "\"v=DMARC1; p=none; rua=mailto:postmaster@${d}\""
    done
    say ""
    info "可选：启用 MTA-STS / TLS-RPT（当前脚本不自动开启 [mta_sts] 段，配置结构保持模板原样）"
    for d in "${user_domains[@]}"; do
        printf '  %-6s %-44s %s\n' "TXT" "_mta-sts.${d}" "\"v=STSv1; id=<32 位十六进制>\""
        printf '  %-6s %-44s %s\n' "A" "mta-sts.${d}" "$ip4"
        printf '  %-6s %-44s %s\n' "TXT" "_smtp._tls.${d}" "\"v=TLSRPTv1; rua=mailto:tlsrpt@${d}\""
    done
    say ""

    info "每条记录的用途："
    hint "A    ${HOSTNAME_MAIL} → 服务器公网 IPv4：MX 目标、客户端连接地址、面板地址都指向它"
    hint "AAAA ${HOSTNAME_MAIL} → 服务器 IPv6（没有 IPv6 就删掉这条）"
    hint "MX   <域> → 10 ${HOSTNAME_MAIL}.：声明入站邮件投递到这台服务器（末尾的点是 FQDN）"
    hint "TXT  SPF：声明本域发信主机就是 MX 指向的服务器，减少被判垃圾"
    hint "TXT  DKIM：发布出站签名公钥，对端收到邮件后验证签名"
    hint "TXT  DMARC：告诉对端「DMARC 校验失败时怎么处理 + 报告发到哪」，p=none 先观察"
    hint "可选 MTA-STS / TLS-RPT：需要先启用 [mta_sts] 并在 nginx 发布策略文件，否则先别加"

    say ""
    warn "PTR（反向解析）必须去 VPS 商家控制台设置：${ip4} → ${HOSTNAME_MAIL}"
    hint "验证：dig -x ${ip4} +short   # 期望输出 ${HOSTNAME_MAIL}."
    warn "云厂商可能默认封 25 端口：需要提交工单解封出站 25，否则外发全部失败"
    hint "验证：timeout 5 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25' && echo ok"

    say ""
    info "DNS 生效后用 dig 验证："
    say "  dig +short A ${HOSTNAME_MAIL}"
    say "  dig +short MX ${DOMAIN}"
    say "  dig +short TXT ${DOMAIN}"
    say "  dig +short TXT ${DKIM_SELECTORS[0]:-default}._domainkey.${DKIM_DOMAINS[0]:-$DOMAIN}"
    say "  dig +short TXT _dmarc.${DOMAIN}"
    say "  # 外部验证：把邮件发到 check-auth@verifier.port25.com，看 spf/dkim/dmarc 是否 pass"

    say ""
    info "全部就绪后配置客户端（Thunderbird / 手机）见：${DOCS_URL}/tutorials/client-setup/"
    hint "收信：IMAPS ${HOSTNAME_MAIL}:993（SSL/TLS）"
    hint "发信：SMTP ${HOSTNAME_MAIL}:465（SSL/TLS）或 587（STARTTLS）"
}

print_summary() {
    title "安装摘要"
    local panel
    if [[ -f "$NGINX_CONF" && "$PREFIX_MODE" -eq 0 ]]; then
        panel="https://${HOSTNAME_MAIL}/"
    elif [[ "$PREFIX_MODE" -eq 0 ]]; then
        panel="http://127.0.0.1:${ADMIN_PORT}/（需 ssh 隧道：ssh -L ${ADMIN_PORT}:127.0.0.1:${ADMIN_PORT} <user>@<server>）"
    else
        panel="http://127.0.0.1:${ADMIN_PORT}/"
    fi
    printf '  %-14s %s\n' "项目主页" "${REPO_URL}"
    printf '  %-14s %s\n' "二进制" "${BIN_PATH}"
    printf '  %-14s %s\n' "配置" "${CONFIG_FILE}"
    printf '  %-14s %s\n' "数据目录" "${DATA_DIR}"
    printf '  %-14s %s\n' "DKIM" "${DKIM_DIR}"
    printf '  %-14s %s\n' "systemd" "${UNIT_FILE}"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '  %-14s %s\n' "管理员" "${ADMIN_USER}（dry-run：未实际创建）"
    elif [[ "$ADMIN_PASSWORD_GENERATED" -eq 1 && "$PASSWORD_PRINTED" -eq 1 ]]; then
        printf '  %-14s %s\n' "管理员" "${ADMIN_USER}（随机密码：已在上方显示一次）"
    elif [[ "$ADMIN_PASSWORD_GENERATED" -eq 1 ]]; then
        printf '  %-14s %s\n' "管理员" "${ADMIN_USER}（随机密码：本次未显示，账号可能未创建）"
    else
        printf '  %-14s %s\n' "管理员" "${ADMIN_USER}（密码：你设置的那个，脚本不显示）"
    fi
    printf '  %-14s %s\n' "管理面板" "${panel}"
    if [[ "$PREFIX_MODE" -eq 1 || "$SKIP_SYSTEMD" -eq 1 ]]; then
        printf '  %-14s %s\n' "服务状态" "测试模式：未启动系统服务（unit 已写入 ${UNIT_FILE}）"
    elif [[ "$DRY_RUN" -eq 1 ]]; then
        printf '  %-14s %s\n' "服务状态" "dry-run：未启动"
    else
        printf '  %-14s %s\n' "服务状态" "$(systemctl is-active "$SERVICE_NAME" 2>/dev/null || true)"
    fi
    printf '  %-14s %s\n' "安装日志" "${LOG_FILE}"
    printf '  %-14s %s\n' "服务日志" "journalctl -u ${SERVICE_NAME} -f"
    say ""
    info "日常命令："
    hint "查看状态：systemctl status ${SERVICE_NAME} --no-pager"
    hint "改配置后：sudo systemctl restart ${SERVICE_NAME}（改证书：systemctl reload ${SERVICE_NAME}）"
    hint "校验配置：sudo -u ${SERVICE_USER} ${BIN_PATH} --config ${CONFIG_FILE} --check-config --check-paths"
    hint "添加账号：sudo -u ${SERVICE_USER} ${BIN_PATH} user add alice --config ${CONFIG_FILE}"
    say ""
    info "备份与升级："
    hint "备份：配置 ${ETC_DIR} + 数据 ${DATA_DIR} + Maildir ${MAILDIR_BASE}（见 docs/deployment/backup-restore.md）"
    hint "升级：sudo bash install.sh --release <新版本>（见 docs/deployment/upgrade.md）"
    say ""
    info "卸载："
    hint "sudo bash install.sh --uninstall          # 停服务、删单元与二进制，保留配置与数据"
    hint "sudo bash install.sh --uninstall --purge  # 连配置与数据一起删除（会二次确认）"
    if [[ "$ADMIN_PASSWORD_GENERATED" -eq 1 && "$PASSWORD_PRINTED" -eq 1 ]]; then
        say ""
        warn "管理员随机密码只在上方显示过一次；如果没保存，请用 user passwd 重置："
        hint "sudo -u ${SERVICE_USER} ${BIN_PATH} user passwd ${ADMIN_USER} --config ${CONFIG_FILE}"
    elif [[ "$ADMIN_PASSWORD_GENERATED" -eq 1 ]]; then
        say ""
        warn "管理员随机密码没有显示过（账号未创建），可用 user passwd 重置/设置："
        hint "sudo -u ${SERVICE_USER} ${BIN_PATH} user passwd ${ADMIN_USER} --config ${CONFIG_FILE}"
    fi
}

print_next_steps() {
    title "下一步（按顺序做）"
    hint "1) 到域名服务商处照抄上面的 DNS 记录（A / MX / SPF / DKIM / DMARC）"
    hint "2) 到 VPS 控制台设置 PTR：${PUBLIC_IP:-<公网 IP>} → ${HOSTNAME_MAIL}"
    hint "3) 云厂商若封了 25 端口，提交工单解封出站 25"
    hint "4) 放行防火墙/安全组端口（见 9.7 的命令）"
    hint "5) DNS 生效后 dig 验证，然后用管理员账号登录面板"
    hint "6) 面板里建第一个邮箱账号，再按客户端配置连 Thunderbird / 手机"
    hint "7) 观察 24 小时：journalctl -u ${SERVICE_NAME}、面板队列与审计"
    say ""
    info "完整文档：${DOCS_URL}/deployment/one-click/"
}

# ---------------------------------------------------------------------------
# 卸载
# ---------------------------------------------------------------------------

run_uninstall() {
    title "卸载 rustmail"
    title "即将移除："
    local found_any=0
    if [[ -f "$UNIT_FILE" ]]; then
        found_any=1
        hint "systemd 单元 ${UNIT_FILE}"
    fi
    if [[ -e "$BIN_PATH" ]]; then
        found_any=1
        hint "二进制 ${BIN_PATH}"
    fi
    if [[ -f "$CONFIG_FILE" ]]; then
        found_any=1
        hint "配置 ${CONFIG_FILE}（默认保留，--purge 才删除）"
    fi
    if [[ -d "$DATA_DIR" ]]; then
        found_any=1
        hint "数据目录 ${DATA_DIR}（默认保留，--purge 才删除）"
    fi
    if [[ -f "$NGINX_CONF" ]]; then
        found_any=1
        hint "nginx 配置 ${NGINX_CONF}"
    fi
    if [[ "$found_any" -eq 0 ]]; then
        info "未检测到 rustmail 安装，无需卸载"
        exit 0
    fi

    if [[ "$DRY_RUN" -eq 1 ]]; then
        if [[ "$PURGE" -eq 1 ]]; then
            hint "[dry-run] 停止并禁用 ${SERVICE_NAME}，删除单元/二进制，以及配置与数据"
        else
            hint "[dry-run] 停止并禁用 ${SERVICE_NAME}，删除单元/二进制（保留配置与数据）"
        fi
        return 0
    fi
    if [[ "$PREFIX_MODE" -eq 0 && "$EUID" -ne 0 ]]; then
        die "卸载需要 root：sudo bash install.sh --uninstall" 2
    fi
    if ! confirm_yn "确认卸载（配置与数据默认保留）" n; then
        info "已取消，未做任何修改"
        exit 0
    fi

    if [[ "$PREFIX_MODE" -eq 0 && "$SKIP_SYSTEMD" -eq 0 ]] && command_exists systemctl; then
        systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
        ok "已停止并禁用 ${SERVICE_NAME}.service"
    fi
    if [[ -f "$UNIT_FILE" ]]; then
        rm -f -- "$UNIT_FILE"
        ok "已删除 systemd 单元"
        if [[ "$PREFIX_MODE" -eq 0 && "$SKIP_SYSTEMD" -eq 0 ]]; then
            systemctl daemon-reload >/dev/null 2>&1 || true
        fi
    fi
    if [[ -f "$NGINX_CONF" ]]; then
        rm -f -- "$NGINX_CONF"
        ok "已删除 nginx 配置"
        if [[ "$PREFIX_MODE" -eq 0 && "$SKIP_SYSTEMD" -eq 0 ]] && command_exists nginx; then
            nginx -t >/dev/null 2>&1 && systemctl reload nginx >/dev/null 2>&1 || true
        fi
    fi
    if [[ -d "$OPT_DIR" ]]; then
        rm -rf -- "$OPT_DIR"
        ok "已删除 ${OPT_DIR}"
    fi

    if [[ "$PURGE" -eq 1 ]]; then
        warn "purge 将永久删除配置、DKIM 私钥、用户库与出站队列，不可恢复"
        if ! confirm_yn "二次确认：连配置与数据一起删除" n; then
            info "已取消 purge；配置与数据保留"
            exit 0
        fi
        [[ -d "$ETC_DIR" ]] && { rm -rf -- "$ETC_DIR"; ok "已删除 ${ETC_DIR}"; }
        [[ -d "$DATA_DIR" ]] && { rm -rf -- "$DATA_DIR"; ok "已删除 ${DATA_DIR}"; }
        [[ -d "$SPOOL_DIR" ]] && { rm -rf -- "$SPOOL_DIR"; ok "已删除 ${SPOOL_DIR}"; }
        if [[ "$PREFIX_MODE" -eq 0 && "$EUID" -eq 0 ]] && service_user_exists; then
            if confirm_yn "删除系统用户 ${SERVICE_USER}" n; then
                userdel "$SERVICE_USER" >/dev/null 2>&1 && ok "已删除系统用户" || warn "系统用户未删除"
            fi
        fi
        warn "Maildir ${MAILDIR_BASE} 未自动删除（可能有其它 MTA 共用），确认后手工处理："
        hint "sudo rm -rf ${MAILDIR_BASE}/*"
    else
        ok "配置与数据已保留：${ETC_DIR}、${DATA_DIR}、${MAILDIR_BASE}"
        hint "要彻底清理由可重跑：sudo bash install.sh --uninstall --purge"
    fi
    say ""
    ok "卸载完成"
    hint "日志：${LOG_FILE}（未删除，可手工清理）"
}

# ---------------------------------------------------------------------------
# 帮助与参数解析
# ---------------------------------------------------------------------------

usage() {
    cat <<EOF
rustmail 一键安装脚本 v${SCRIPT_VERSION}

用法:
  sudo bash deploy/install.sh                        # 交互式安装（推荐）
  curl -fsSL https://raw.githubusercontent.com/${REPO_SLUG}/main/deploy/install.sh | sudo bash
  sudo bash deploy/install.sh --help                 # 显示本帮助

交互流程（9 步）:
  Step 1/9 环境检查       root、systemd、架构、磁盘内存、端口占用、出站 25、已有安装
  Step 2/9 域名与主机名   主域、mail.<域> 主机名、BYOD、可选第二个域
  Step 3/9 TLS 证书       acme.sh（DNS-01/HTTP-01）、已有证书、自签
  Step 4/9 管理员账号     用户名、密码（两次输入或随机生成）
  Step 5/9 安装位置       目录、系统用户、内存软硬上限
  Step 6/9 下载二进制     按架构从 GitHub Release 选包 + SHA256 校验，或 --binary 本地文件
  Step 7/9 生成配置       基于 deploy/config.example.toml 逐项写入
  Step 8/9 DKIM 密钥      每域 RSA-2048，打印 selector 与 DNS 公钥
  Step 9/9 启动与收尾     systemd、--check-config、启动自检、nginx（可选）、DNS 清单

支持架构:
  x86_64（amd64）与 aarch64（arm64）：Step 6 按 uname -m 自动下载对应架构的发布包
  （rustmail-<版本>-x86_64-linux-gnu.tar.gz / rustmail-<版本>-aarch64-linux-gnu.tar.gz）
  其他架构没有官方发布包：请自行编译（或交叉编译）后用 --binary 指定产物

主要参数:
  --domain <域>            主邮件域（如 example.com）
  --second-domain <域>     第二个邮件域（可选，双域部署）
  --mail-hostname <主机名> 邮件主机名/MX 目标（默认 mail.<域>）
  --byod / --no-byod       是否启用 BYOD（默认关）
  --tls <acme|existing|selfsigned>   TLS 方式（默认 acme）
  --tls-cert <路径>        已有证书 fullchain 路径（--tls existing 时）
  --tls-key <路径>         已有证书私钥路径
  --acme-method <dns|http> ACME 验证方式（默认 dns）
  --acme-dns <dnsapi>      acme.sh dnsapi 名（默认 dns_cf；如 dns_dp / dns_ali）
  --acme-email <邮箱>      ACME 账户邮箱（默认 admin@<域>）
  --admin-user <名>        管理员用户名（默认 admin）
  --admin-password <密码>  管理员密码（会留在 shell 历史，不推荐）
  --generate-password      随机生成 24 位密码，只显示一次
  --memory-soft <MiB>      内存软上限（默认 ${DEFAULT_MEMORY_SOFT}）
  --memory-hard <MiB>      内存硬上限（默认 ${DEFAULT_MEMORY_HARD}，上限 ${MEMORY_HARD_CAP}）
  --dkim-selector <名>     DKIM selector（默认 default）
  --nginx / --no-nginx     强制安装/跳过 nginx 面板反代
  --public-ip <IPv4>       公网 IPv4（默认自动探测；DNS 清单用）
  --ipv6 <IPv6>            公网 IPv6（可选；DNS 清单用）
  --binary <文件>          使用本地二进制（任意架构，需与当前机器匹配），不下载发布包
  --release <版本>         指定发布版本（如 0.2.0；默认最新；按当前架构自动选包）
  --release-base <URL>     发布包下载前缀（镜像或自建 Gitea；需同时托管两种架构的包与 SHA256SUMS）
  --prefix <目录>           安装根目录前缀（测试用；不改系统服务，不需要 root）
  --skip-systemd           跳过 systemctl（测试用）
  --dry-run                只打印计划，不写文件、不改系统
  --yes                    所有确认自动同意
  --non-interactive        无人值守：取值来自参数/默认值，非法直接退出
  --no-color               关闭彩色输出
  --repair                 已有安装时直接选「修复」
  --overwrite              已有安装时直接选「覆盖」（备份后重写配置）
  --uninstall              卸载（默认保留配置与数据）
  --purge                  配合 --uninstall：连配置与数据一起删除
  --log-file <路径>        安装日志路径（默认 /var/log/rustmail-install.log）
  -h, --help               显示帮助
  -V, --version            显示脚本版本

无人值守示例:
  sudo bash install.sh --non-interactive --yes \\
    --domain example.com --tls acme --acme-method dns --acme-dns dns_cf \\
    --admin-user admin --generate-password

测试示例（临时前缀，不碰系统服务）:
  bash install.sh --prefix /tmp/opencode/install-test --yes --non-interactive \\
    --binary target/prod-glibc231/release/rustmail --tls selfsigned \\
    --domain example.com --admin-user admin --generate-password

环境变量:
  CF_Token / DP_Id / DP_Key / Ali_Key / Ali_Secret   acme.sh DNS-01 凭据
  RUSTMAIL_RELEASE_BASE                             覆盖发布包下载前缀
  NO_COLOR                                          非空则关闭颜色
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h | --help)
                usage
                exit 0
                ;;
            -V | --version)
                printf 'rustmail install.sh %s\n' "$SCRIPT_VERSION"
                exit 0
                ;;
            --domain)
                DOMAIN=${2:?--domain 需要一个值}
                DOMAIN_SET=1
                shift 2
                ;;
            --second-domain)
                SECOND_DOMAIN=${2:?--second-domain 需要一个值}
                SECOND_SET=1
                shift 2
                ;;
            --mail-hostname)
                HOSTNAME_MAIL=${2:?--mail-hostname 需要一个值}
                HOSTNAME_SET=1
                shift 2
                ;;
            --byod)
                ENABLE_BYOD=1
                BYOD_SET=1
                shift
                ;;
            --no-byod)
                ENABLE_BYOD=0
                BYOD_SET=1
                shift
                ;;
            --tls)
                TLS_MODE=${2:?--tls 需要一个值}
                TLS_SET=1
                shift 2
                ;;
            --tls-cert)
                EXISTING_CERT=${2:?--tls-cert 需要一个值}
                shift 2
                ;;
            --tls-key)
                EXISTING_KEY=${2:?--tls-key 需要一个值}
                shift 2
                ;;
            --acme-method)
                ACME_METHOD=${2:?--acme-method 需要一个值}
                ACME_METHOD_SET=1
                shift 2
                ;;
            --acme-dns)
                ACME_DNS=${2:?--acme-dns 需要一个值}
                ACME_DNS_SET=1
                shift 2
                ;;
            --acme-email)
                ACME_EMAIL=${2:?--acme-email 需要一个值}
                ACME_EMAIL_SET=1
                shift 2
                ;;
            --admin-user)
                ADMIN_USER=${2:?--admin-user 需要一个值}
                ADMIN_USER_SET=1
                shift 2
                ;;
            --admin-password)
                ADMIN_PASSWORD=${2:?--admin-password 需要一个值}
                ADMIN_PASSWORD_GENERATED=0
                shift 2
                ;;
            --generate-password)
                ADMIN_PASSWORD=""
                ADMIN_PASSWORD_GENERATED=2 # 标记需要生成，在 Step 4 处理
                shift
                ;;
            --memory-soft)
                MEMORY_SOFT=${2:?--memory-soft 需要一个值}
                MEMORY_SOFT_SET=1
                shift 2
                ;;
            --memory-hard)
                MEMORY_HARD=${2:?--memory-hard 需要一个值}
                MEMORY_HARD_SET=1
                shift 2
                ;;
            --dkim-selector)
                DKIM_SELECTOR=${2:?--dkim-selector 需要一个值}
                shift 2
                ;;
            --nginx)
                NGINX_CHOICE="yes"
                shift
                ;;
            --no-nginx)
                NGINX_CHOICE="no"
                shift
                ;;
            --public-ip)
                PUBLIC_IP=${2:?--public-ip 需要一个值}
                shift 2
                ;;
            --ipv6)
                PUBLIC_IPV6=${2:?--ipv6 需要一个值}
                shift 2
                ;;
            --binary)
                LOCAL_BINARY=${2:?--binary 需要一个值}
                shift 2
                ;;
            --release)
                RELEASE_VERSION=${2:?--release 需要一个值}
                shift 2
                ;;
            --release-base)
                RELEASE_BASE=${2:?--release-base 需要一个值}
                shift 2
                ;;
            --prefix)
                PREFIX=${2:?--prefix 需要一个值}
                shift 2
                ;;
            --skip-systemd)
                SKIP_SYSTEMD=1
                shift
                ;;
            --dry-run)
                DRY_RUN=1
                shift
                ;;
            --yes | -y)
                ASSUME_YES=1
                shift
                ;;
            --non-interactive)
                NON_INTERACTIVE=1
                shift
                ;;
            --no-color)
                NO_COLOR_FLAG=1
                shift
                ;;
            --repair)
                REPAIR_FORCE=1
                shift
                ;;
            --overwrite)
                OVERWRITE_FORCE=1
                shift
                ;;
            --uninstall)
                UNINSTALL=1
                shift
                ;;
            --purge)
                PURGE=1
                shift
                ;;
            --log-file)
                LOG_FILE_OVERRIDE=${2:?--log-file 需要一个值}
                shift 2
                ;;
            *)
                err "未知参数：$1"
                hint "用 --help 查看全部参数"
                exit 2
                ;;
        esac
    done

    if [[ -n "${RUSTMAIL_RELEASE_BASE:-}" ]]; then
        RELEASE_BASE=$RUSTMAIL_RELEASE_BASE
    fi
    # 允许传仓库地址（自动补 /releases）或完整的 releases 前缀
    RELEASE_BASE=${RELEASE_BASE%/}
    case "$RELEASE_BASE" in
        */releases) ;;
        */releases/*)
            warn "--release-base 应指向仓库地址或 …/releases（收到 ${RELEASE_BASE}）"
            ;;
        *) RELEASE_BASE="${RELEASE_BASE}/releases" ;;
    esac
    if [[ "$NON_INTERACTIVE" -eq 1 ]]; then
        INTERACTIVE=0
    fi
    if [[ "$PURGE" -eq 1 && "$UNINSTALL" -eq 0 ]]; then
        err "--purge 只能和 --uninstall 一起用"
        exit 2
    fi
    if [[ -n "$PREFIX" ]]; then
        valid_prefix "$PREFIX" || exit 2
        PREFIX=${PREFIX%/}
    fi
    if [[ -n "$RELEASE_VERSION" ]]; then
        valid_release_version "$RELEASE_VERSION" || exit 2
    fi
    if [[ -n "$DOMAIN" ]]; then
        valid_domain "$DOMAIN" || exit 2
        DOMAIN=${DOMAIN,,}
        DOMAIN=${DOMAIN%.}
    fi
    if [[ -n "$SECOND_DOMAIN" ]]; then
        valid_domain "$SECOND_DOMAIN" || exit 2
    fi
    if [[ -n "$HOSTNAME_MAIL" ]]; then
        valid_domain "$HOSTNAME_MAIL" || exit 2
        HOSTNAME_MAIL=${HOSTNAME_MAIL,,}
        HOSTNAME_MAIL=${HOSTNAME_MAIL%.}
    fi
    if [[ -n "$ADMIN_PASSWORD" ]]; then
        valid_password "$ADMIN_PASSWORD" || exit 2
    fi
    if [[ "$ADMIN_PASSWORD_GENERATED" -eq 2 ]]; then
        ADMIN_PASSWORD_GENERATED=1
        ADMIN_PASSWORD=""
    fi
    if [[ -n "$ADMIN_PASSWORD" ]]; then
        ADMIN_PASSWORD_GENERATED=0
    fi
    if [[ -n "$PUBLIC_IP" ]]; then
        valid_ipv4 "$PUBLIC_IP" || exit 2
    fi
    if [[ -n "$PUBLIC_IPV6" ]]; then
        valid_ipv6 "$PUBLIC_IPV6" || exit 2
    fi
    case "$TLS_MODE" in
        acme | existing | selfsigned) ;;
        *)
            err "--tls 只支持 acme / existing / selfsigned（收到 ${TLS_MODE}）"
            exit 2
            ;;
    esac
    case "$ACME_METHOD" in
        dns | http) ;;
        *)
            err "--acme-method 只支持 dns / http（收到 ${ACME_METHOD}）"
            exit 2
            ;;
    esac
    if [[ "$TLS_MODE" == "existing" ]]; then
        if [[ -z "$EXISTING_CERT" || -z "$EXISTING_KEY" ]]; then
            err "--tls existing 需要同时提供 --tls-cert 与 --tls-key"
            exit 2
        fi
    fi
    if [[ -n "$ADMIN_USER" ]]; then
        valid_username "$ADMIN_USER" || exit 2
        ADMIN_USER=${ADMIN_USER,,}
    fi
    if command_exists openssl; then
        valid_selector "$DKIM_SELECTOR" || exit 2
    fi
}

detect_public_ips() {
    [[ -n "$PUBLIC_IP" ]] && return 0
    if [[ "$DRY_RUN" -eq 1 || "$PREFIX_MODE" -eq 1 ]]; then
        return 0
    fi
    local ip url
    for url in https://api.ipify.org https://ifconfig.me/ip https://ipv4.icanhazip.com; do
        ip=$(curl -4 -fsS --connect-timeout 5 --max-time 8 "$url" 2>/dev/null || true)
        ip=$(trim "$ip")
        if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            PUBLIC_IP=$ip
            ok "公网 IPv4：${PUBLIC_IP}"
            break
        fi
    done
    if [[ -z "$PUBLIC_IP" ]]; then
        warn "自动探测公网 IPv4 失败：DNS 清单里用占位符，请手工替换为真实 IP"
    fi
    if [[ -z "$PUBLIC_IPV6" ]]; then
        ip=$(curl -6 -fsS --connect-timeout 4 --max-time 6 https://api64.ipify.org 2>/dev/null || true)
        ip=$(trim "$ip")
        if [[ "$ip" == *:* ]]; then
            PUBLIC_IPV6=$ip
            ok "公网 IPv6：${PUBLIC_IPV6}"
        fi
    fi
    return 0
}

# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

banner() {
    printf '%s\n' "${C_BOLD}${C_MAGENTA}"
    cat <<'EOF'
  ┌──────────────────────────────────────────────────────────────────┐
  │            rustmail 一键安装（交互式 / 支持无人值守）            │
  │   SMTP · IMAP · POP3 · 内嵌 Web 面板 · DKIM/SPF/DMARC              │
  └──────────────────────────────────────────────────────────────────┘
EOF
    printf '%s' "$C_RESET"
    info "脚本版本 ${SCRIPT_VERSION}；$([[ "$DRY_RUN" -eq 1 ]] && printf 'DRY-RUN 模式（只打印计划）' || printf '将修改本机系统，请确认后继续')"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        warn "dry-run：不会写文件、不会启动服务、不会下载发布包"
    fi
    if [[ "$PREFIX_MODE" -eq 1 ]]; then
        warn "测试前缀模式：根目录 ${PREFIX}，不创建系统用户、不碰 systemd"
    fi
    if [[ "$INTERACTIVE" -eq 0 ]]; then
        local yes_note=""
        if [[ "$ASSUME_YES" -eq 1 ]]; then
            yes_note="（--yes：所有确认自动同意）"
        fi
        info "非交互模式：取值来自命令行参数/默认值${yes_note}"
    fi
}

resolve_script_dir() {
    local source=${BASH_SOURCE[0]:-}
    SCRIPT_DIR=""
    if [[ -n "$source" && -f "$source" ]]; then
        SCRIPT_DIR=$(cd -- "$(dirname -- "$source")" && pwd)
    fi
}

main() {
    setup_prompt_fd
    parse_args "$@"
    if [[ "$DRY_RUN" -eq 0 && "$UNINSTALL" -eq 0 && -z "$PREFIX" && "$EUID" -ne 0 ]]; then
        err "安装需要 root：sudo bash install.sh"
        hint "只想在本机试跑？用 --prefix /tmp/opencode/install-test"
        exit 2
    fi
    resolve_script_dir
    compute_paths
    setup_colors
    log_init "$@"
    trap '_err_trap' ERR
    trap 'cleanup_tmp' EXIT
    trap 'cleanup_tmp; exit 130' INT
    trap 'cleanup_tmp; exit 143' TERM
    banner

    if [[ "$UNINSTALL" -eq 1 ]]; then
        run_uninstall
        exit 0
    fi

    step1_environment
    step2_domain
    step3_tls
    step4_admin
    step5_paths
    step6_download
    step7_config
    step8_dkim
    step9_service

    detect_public_ips
    print_dns_section
    print_summary
    print_next_steps

    trap - ERR
    if [[ "$DRY_RUN" -eq 1 ]]; then
        say ""
        ok "dry-run 结束：以上是完整安装计划，未对系统做任何修改"
    else
        say ""
        ok "安装完成。请按上面的「下一步」完成 DNS 与 PTR，再测试收发信。"
    fi
}

main "$@"
