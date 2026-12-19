#!/usr/bin/env bash
# rustmail 邮件端口巡检：监听 + TLS 握手 + 证书剩余天数
#
# 默认探测 25/465/587/993/995：
#   25/587  —— 明文 TCP 后 STARTTLS（SMTP）
#   465/993/995 —— 隐式 TLS
# 每个端口检查：TCP 能否连上 → TLS 握手是否成功 → 服务端出示的叶子证书是否
# 在 --warn-days 天内到期（默认 14 天）。
#
# 适合 cron / 外部监控（如 Uptime Kuma、Zabbix 的 UserParameter）：
#   /usr/local/sbin/check-mail-ports.sh --quiet
#   # 退出码：0 全部正常；1 有端口失败或证书告警；2 用法错误
#
# 注意：blackbox_exporter 的 tcp 探针不支持 STARTTLS，因此 25/587 的 STARTTLS
# 由本脚本（或外部监控的 STARTTLS 检查）覆盖；465/993/995/443 可交给 blackbox。

set -Eeuo pipefail

PROG="${0##*/}"
HOST="127.0.0.1"
SERNAME=""
WARN_DAYS=14
TIMEOUT=5
QUIET=0
USE_COLOR=1
ROOT="/"
PORTS_SPEC="25:smtp,465:tls,587:smtp,993:tls,995:tls"

if [ -n "${NO_COLOR:-}" ] || [ ! -t 1 ] || [ "${TERM:-dumb}" = "dumb" ]; then
    USE_COLOR=0
fi
if [ "$USE_COLOR" -eq 1 ]; then
    C_RED=$'\033[31m'; C_YELLOW=$'\033[33m'; C_GREEN=$'\033[32m'; C_BLUE=$'\033[36m'; C_RESET=$'\033[0m'
else
    C_RED=""; C_YELLOW=""; C_GREEN=""; C_BLUE=""; C_RESET=""
fi

say() { [ "$QUIET" -eq 1 ] || printf '%s\n' "$*"; }
ok_line() { [ "$QUIET" -eq 1 ] || printf '%s[OK]%s   %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn_line() { printf '%s[WARN]%s %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
fail_line() { printf '%s[FAIL]%s %s\n' "$C_RED" "$C_RESET" "$*"; }
die() { printf '%s用法错误：%s%s\n' "$C_RED" "$*" "$C_RESET" >&2; exit 2; }

usage() {
    cat <<'EOF'
用法：check-mail-ports.sh [选项]

选项：
  --host HOST         目标主机（默认 127.0.0.1）
  --servername NAME   TLS SNI/证书主机名（默认读取 <root>/etc/rustmail/config.toml 的
                      [server] hostname；读不到则用 --host）
  --root PREFIX       读取配置的根前缀（默认 /；测试用）
  --warn-days N       证书剩余天数告警阈值（默认 14；0 = 只在已过期时告警）
  --timeout N         单端口 TCP/TLS 超时秒数（默认 5）
  --ports LIST        覆盖探测列表，逗号分隔，每项 port[:smtp|:tls]；
                      缺省模式时 25/587 按 smtp(STARTTLS)、其余按 tls(隐式 TLS)。
                      默认：25:smtp,465:tls,587:smtp,993:tls,995:tls
  --quiet, -q         安静模式：只输出 WARN/FAIL；全部正常时无输出（适合 cron）
  --no-color          禁用颜色（非 TTY 或 NO_COLOR 环境变量也会关闭）
  -h, --help          显示本帮助

示例：
  /usr/local/sbin/check-mail-ports.sh
  /usr/local/sbin/check-mail-ports.sh --servername mail.example.com --warn-days 21
  /usr/local/sbin/check-mail-ports.sh --quiet --timeout 8

说明：
  * 本脚本只做 TLS 握手与证书到期检查，不校验证书链是否被系统信任（证书链/续期告警
    交给 blackbox_exporter 的 probe_ssl_earliest_cert_expiry 与 probe_success）。
  * 退出码：0 全部正常；1 有端口失败或证书低于阈值；2 用法错误。
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --host) [ $# -ge 2 ] || die "--host 需要参数"; HOST="$2"; shift 2 ;;
        --host=*) HOST="${1#*=}"; shift ;;
        --servername) [ $# -ge 2 ] || die "--servername 需要参数"; SERNAME="$2"; shift 2 ;;
        --servername=*) SERNAME="${1#*=}"; shift ;;
        --root) [ $# -ge 2 ] || die "--root 需要参数"; ROOT="$2"; shift 2 ;;
        --root=*) ROOT="${1#*=}"; shift ;;
        --warn-days) [ $# -ge 2 ] || die "--warn-days 需要参数"; WARN_DAYS="$2"; shift 2 ;;
        --warn-days=*) WARN_DAYS="${1#*=}"; shift ;;
        --timeout) [ $# -ge 2 ] || die "--timeout 需要参数"; TIMEOUT="$2"; shift 2 ;;
        --timeout=*) TIMEOUT="${1#*=}"; shift ;;
        --ports) [ $# -ge 2 ] || die "--ports 需要参数"; PORTS_SPEC="$2"; shift 2 ;;
        --ports=*) PORTS_SPEC="${1#*=}"; shift ;;
        --quiet|-q) QUIET=1; shift ;;
        --no-color) USE_COLOR=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "未知选项：$1" ;;
    esac
done

# 重新判定颜色（--no-color / 环境变量）
if [ "$USE_COLOR" -eq 1 ] && [ -z "${NO_COLOR:-}" ] && [ -t 1 ] && [ "${TERM:-dumb}" != "dumb" ]; then
    C_RED=$'\033[31m'; C_YELLOW=$'\033[33m'; C_GREEN=$'\033[32m'; C_BLUE=$'\033[36m'; C_RESET=$'\033[0m'
else
    C_RED=""; C_YELLOW=""; C_GREEN=""; C_BLUE=""; C_RESET=""
fi

case "$WARN_DAYS" in ''|*[!0-9]*) die "--warn-days 必须是非负整数：$WARN_DAYS" ;; esac
case "$TIMEOUT" in ''|*[!0-9]*) die "--timeout 必须是正整数：$TIMEOUT" ;; esac
[ "$TIMEOUT" -ge 1 ] || die "--timeout 必须 ≥ 1"
case "$HOST" in *[!A-Za-z0-9._:\[\]-]*) die "非法 --host：$HOST" ;; esac
command -v openssl >/dev/null 2>&1 || die "找不到 openssl，无法做 TLS 握手与证书检查"
command -v timeout >/dev/null 2>&1 || die "找不到 timeout（coreutils），无法限制探测耗时"

trim_root() { ROOT="${ROOT%/}"; [ -n "$ROOT" ] || ROOT="/"; }
trim_root

read_config_hostname() {
    local cfg="$1"
    [ -r "$cfg" ] || return 0
    sed -n '/^\[server\]/,/^\[/{
        s/^[[:space:]]*hostname[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p
        s/^[[:space:]]*hostname[[:space:]]*=[[:space:]]*\([^"#[:space:]]*\).*/\1/p
    }' "$cfg" 2>/dev/null | sed -n '1p'
}

if [ -z "$SERNAME" ]; then
    if [ "$ROOT" = "/" ]; then
        cfg="/etc/rustmail/config.toml"
    else
        cfg="$ROOT/etc/rustmail/config.toml"
    fi
    SERNAME="$(read_config_hostname "$cfg" || true)"
    if [ -z "$SERNAME" ]; then
        SERNAME="$HOST"
        say "提示：未能从 $cfg 读取 [server] hostname，SNI 使用 $SERNAME（可用 --servername 指定）"
    fi
fi

# 解析端口列表
ports=()
modes=()
IFS=',' read -r -a items <<< "$PORTS_SPEC"
for item in "${items[@]}"; do
    item="${item//[[:space:]]/}"
    [ -n "$item" ] || continue
    port="${item%%:*}"
    mode=""
    if [ "$port" != "$item" ]; then
        mode="${item#*:}"
    fi
    case "$port" in ''|*[!0-9]*) die "非法端口：$item" ;; esac
    [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "端口越界：$port"
    if [ -z "$mode" ]; then
        case "$port" in
            25|587) mode="smtp" ;;
            *) mode="tls" ;;
        esac
    fi
    case "$mode" in
        smtp|tls) ;;
        *) die "端口模式只支持 smtp(STARTTLS) 或 tls(隐式 TLS)：$item" ;;
    esac
    ports+=("$port")
    modes+=("$mode")
done
[ "${#ports[@]}" -gt 0 ] || die "端口列表为空"

say "探测目标：$HOST（SNI/证书主机名：$SERNAME），超时 ${TIMEOUT}s，证书阈值 ${WARN_DAYS} 天"

tcp_probe() {
    local host="$1" port="$2"
    # host 已限定为 [A-Za-z0-9._:-] 且 port 为纯数字，可直接展开（避免依赖 bash -c 的位置参数）。
    timeout "$TIMEOUT" bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null
}

tls_probe() {
    local host="$1" port="$2" mode="$3"
    local pem
    if [ "$mode" = "smtp" ]; then
        pem="$(timeout "$TIMEOUT" openssl s_client -connect "$host:$port" -servername "$SERNAME" \
            -starttls smtp -showcerts </dev/null 2>/dev/null)" || return 1
    else
        pem="$(timeout "$TIMEOUT" openssl s_client -connect "$host:$port" -servername "$SERNAME" \
            -showcerts </dev/null 2>/dev/null)" || return 1
    fi
    case "$pem" in
        *"BEGIN CERTIFICATE"*) ;;
        *) return 1 ;;
    esac
    CERT_PEM="$pem"
    return 0
}

ok_count=0
warn_count=0
fail_count=0
now="$(date +%s)"

for i in "${!ports[@]}"; do
    port="${ports[$i]}"
    mode="${modes[$i]}"
    label="$(printf '%-5s/%-5s (%s)' "$port" "$mode" "implicit")"
    if [ "$mode" = "smtp" ]; then
        label="$(printf '%-5s/%-5s (STARTTLS)' "$port" "$mode")"
    fi

    if ! tcp_probe "$HOST" "$port"; then
        fail_line "$label TCP 连接失败（端口未监听/被防火墙拒绝/目标不可达）"
        fail_count=$((fail_count + 1))
        continue
    fi

    CERT_PEM=""
    if ! tls_probe "$HOST" "$port" "$mode"; then
        fail_line "$label TCP 已连通，但 TLS 握手失败（证书/协议/SNI/服务端配置）"
        fail_count=$((fail_count + 1))
        continue
    fi

    end_date="$(printf '%s\n' "$CERT_PEM" | openssl x509 -noout -enddate 2>/dev/null | sed -n 's/^notAfter=//p' | sed -n '1p')"
    if [ -z "$end_date" ]; then
        fail_line "$label TLS 握手成功，但无法解析服务端证书到期时间"
        fail_count=$((fail_count + 1))
        continue
    fi
    end_ts="$(date -d "$end_date" +%s 2>/dev/null || true)"
    if [ -z "$end_ts" ]; then
        fail_line "$label TLS 握手成功，但无法解析证书到期时间：$end_date"
        fail_count=$((fail_count + 1))
        continue
    fi

    if [ "$end_ts" -le "$now" ]; then
        expired_days=$(( (now - end_ts) / 86400 ))
        fail_line "$label TLS 握手成功，但证书已过期 ${expired_days} 天（到期：$end_date）"
        fail_count=$((fail_count + 1))
    elif [ "$end_ts" -le $((now + WARN_DAYS * 86400)) ]; then
        days_left=$(( (end_ts - now) / 86400 ))
        warn_line "$label TLS 握手成功；证书剩余 ${days_left} 天（≤${WARN_DAYS} 天阈值，到期：$end_date）"
        warn_count=$((warn_count + 1))
    else
        days_left=$(( (end_ts - now) / 86400 ))
        ok_line "$label 监听正常，TLS 握手成功；证书剩余 ${days_left} 天（到期：$end_date）"
        ok_count=$((ok_count + 1))
    fi
done

if [ "$QUIET" -eq 0 ] || [ "$fail_count" -gt 0 ] || [ "$warn_count" -gt 0 ]; then
    printf '汇总：共 %d 个端口，OK %d，WARN %d，FAIL %d\n' "${#ports[@]}" "$ok_count" "$warn_count" "$fail_count"
fi

if [ "$fail_count" -gt 0 ] || [ "$warn_count" -gt 0 ]; then
    exit 1
fi
exit 0
