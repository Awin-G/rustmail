#!/usr/bin/env bash
# W10 队列积压测试：
#   向无法投递的域（.invalid）提交 N 封，验证：
#     1. 出站 worker 不会把消息弄丢（全部进 deferred/failed）；
#     2. 进程 RSS 有界、不崩；
#     3. 队列计数可从 spool 读出（供面板/指标）。
#
# 用法：./benches/queue_backlog_test.sh [封数]

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/target/release/rustmail"
WORK=/tmp/rustmail-queue
COUNT="${1:-500}"
PASSWORD='<SET-ME>'
RCPT='user@nomx.invalid'   # .invalid 是保留域名，必然解析失败

cleanup() {
  [[ -n "${PID:-}" ]] && kill -9 "$PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

rm -rf "$WORK"; mkdir -p "$WORK"/{data,mail,spool,tls}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "$WORK/tls/key.pem" -out "$WORK/tls/cert.pem" -days 7 -nodes \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" 2>/dev/null
python3 - "$ROOT" "$WORK" <<'PY'
import pathlib, sys
root, work = sys.argv[1], sys.argv[2]
src = pathlib.Path(f"{root}/tests/e2e/config.example.toml").read_text()
idx = src.find("[mailauth]")
base = (src[:idx] if idx >= 0 else src).replace("/tmp/rustmail-e2e", work)
base = base.replace("retry_intervals_secs = [300, 900, 2700, 7200, 86400]",
                    "retry_intervals_secs = [2, 4, 8, 16, 32]")
pathlib.Path(f"{work}/config.toml").write_text(base)
PY
"$BIN" user add admin --password "$PASSWORD" --config "$WORK/config.toml" >/dev/null
RUSTMAIL_LOG=info "$BIN" --config "$WORK/config.toml" >> "$WORK/server.log" 2>&1 &
PID=$!
sleep 3
rss() { awk '/VmRSS/{printf "%.1f", $2/1024}' "/proc/$PID/status"; }
echo "=== 基线 RSS: $(rss) MB ==="
echo "=== 提交 $COUNT 封到 $RCPT（587 提交，短退避便于观察重试）==="
python3 "$ROOT/benches/smtp_inject.py" --port 10587 --starttls --user admin \
  --password "$PASSWORD" --mailfrom admin@example.com --conns 1 --per-conn "$COUNT" \
  --size 1024 --rcpt "$RCPT" 2>&1 | tail -4
sleep 12
echo "=== spool 状态 ==="
for d in queue active deferred failed; do
  n=$(find "$WORK/spool/$d" -maxdepth 1 -name '*.eml' 2>/dev/null | wc -l)
  m=$(find "$WORK/spool/$d" -maxdepth 1 -name '*.meta.json' 2>/dev/null | wc -l)
  printf '  %-9s eml=%-5s meta=%-5s\n' "$d" "$n" "$m"
done
echo "=== RSS: $(rss) MB ==="
echo "=== worker 日志 ==="
grep -o '"message":"[^"]*"' "$WORK/server.log" | sort | uniq -c | tail -6
TOTAL=0
for d in queue active deferred failed; do
  n=$(find "$WORK/spool/$d" -maxdepth 1 -name '*.eml' 2>/dev/null | wc -l)
  TOTAL=$((TOTAL + n))
done
echo "消息总数: $TOTAL（提交 $COUNT）"
(( TOTAL >= COUNT )) && echo "PASS 无消息丢失" || { echo "FAIL 有消息丢失（$TOTAL < $COUNT）"; exit 1; }
