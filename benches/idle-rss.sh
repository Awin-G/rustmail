#!/usr/bin/env bash
# S0 空载内存基线采集（docs/architecture/memory-budget.md §4）
#
# 用法：
#   ./benches/idle-rss.sh [二进制路径] [配置路径] [稳定等待秒数]
# 默认：
#   ./benches/idle-rss.sh target/release/rustmail deploy/config.example.toml 5
#
# 判定：空载 RSS ≤ 50MB 为通过（用户核定硬指标），退出码 1 表示失败。

set -euo pipefail

BIN="${1:-target/release/rustmail}"
CONF="${2:-}"        # 为空则自动从 deploy/config.example.toml 生成临时配置（非 root 端口 + /tmp 目录）
SETTLE="${3:-5}"
BUDGET_KB=51200

TMPDIR_CONF=""
if [[ -z "$CONF" ]]; then
  TMPDIR_CONF=$(mktemp -d /tmp/rustmail-idle-conf-XXXX)
  mkdir -p "$TMPDIR_CONF"/{data,mail,spool,tls}
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$TMPDIR_CONF/tls/key.pem" -out "$TMPDIR_CONF/tls/cert.pem" -days 3 -nodes \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" 2>/dev/null
  sed -e "s#/var/lib/rustmail#$TMPDIR_CONF/data#" \
      -e "s#/var/spool/rustmail#$TMPDIR_CONF/spool#" \
      -e "s#/var/mail#$TMPDIR_CONF/mail#" \
      -e "s#/etc/rustmail/tls/fullchain.pem#$TMPDIR_CONF/tls/cert.pem#" \
      -e "s#/etc/rustmail/tls/privkey.pem#$TMPDIR_CONF/tls/key.pem#" \
      -e "s#/etc/rustmail/tls/cert.pem#$TMPDIR_CONF/tls/cert.pem#" \
      -e "s#/etc/rustmail/tls/key.pem#$TMPDIR_CONF/tls/key.pem#" \
      -e "s#0.0.0.0:25#127.0.0.1:10025#" \
      -e "s#0.0.0.0:587#127.0.0.1:10587#" \
      -e "s#0.0.0.0:465#127.0.0.1:10465#" \
      -e "s#0.0.0.0:993#127.0.0.1:10993#" \
      -e "s#0.0.0.0:995#127.0.0.1:10995#" \
      -e "s#127.0.0.1:8443#127.0.0.1:18443#" \
      deploy/config.example.toml > "$TMPDIR_CONF/config.toml"
  CONF="$TMPDIR_CONF/config.toml"
  # 临时配置在脚本退出时统一清理
fi

if [[ ! -x "$BIN" ]]; then
  echo "找不到可执行文件：$BIN（先 cargo build --release）" >&2
  exit 2
fi
if [[ ! -f "$CONF" ]]; then
  echo "找不到配置：$CONF" >&2
  exit 2
fi

log=$(mktemp /tmp/rustmail-idle-XXXX.log)
"$BIN" --config "$CONF" >"$log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; rm -f "$log"; [[ -n "$TMPDIR_CONF" ]] && rm -rf "$TMPDIR_CONF"' EXIT

for _ in $(seq 1 50); do
  [[ -e "/proc/$pid/status" ]] && break
  sleep 0.1
done
sleep "$SETTLE"

if [[ ! -e "/proc/$pid/status" ]]; then
  echo "进程已退出，启动日志：" >&2
  cat "$log" >&2
  exit 3
fi

rss_kb=$(awk '/^VmRSS:/{print $2}' "/proc/$pid/status")
threads=$(find "/proc/$pid/task" -maxdepth 1 -mindepth 1 | wc -l)
rss_mb=$((rss_kb / 1024))

printf 'S0 空载: RSS=%s KB (%s MB), threads=%s, budget=50 MB\n' "$rss_kb" "$rss_mb" "$threads"

if (( rss_kb > BUDGET_KB )); then
  echo "FAIL: 空载 RSS 超出空载基线（参考 docs/architecture/memory-budget.md）" >&2
  exit 1
fi
echo "PASS"
