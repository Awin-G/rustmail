#!/usr/bin/env bash
# 一键跑完本地基准（W1–W7 + S0/S1），输出到 stdout（可 tee 存档）。
#
# 用法：./benches/run_all.sh [输出目录]
# 前置：已 cargo build --release；本机无需 root（全部用 >1024 端口）。

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/benches/results/$(date +%Y%m%d-%H%M%S)}"
BIN="$ROOT/target/release/rustmail"
WORK=/tmp/rustmail-bench
PORT_SMTP=10025
PORT_SUB=10587
PORT_IMAP=10993
PORTS="$PORT_SMTP $PORT_SUB $PORT_IMAP 10465 10995 18443"
PASSWORD='<SET-ME>'

mkdir -p "$OUT"
if [[ ! -x "$BIN" ]]; then
  echo "缺少 $BIN：先 cargo build --release -p rustmail" >&2
  exit 2
fi

cleanup() {
  [[ -n "${PID:-}" ]] && kill -TERM "$PID" 2>/dev/null || true
  sleep 1
  rm -rf "$WORK"
}
trap cleanup EXIT

rm -rf "$WORK"
mkdir -p "$WORK"/{data,mail,spool,tls}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "$WORK/tls/key.pem" -out "$WORK/tls/cert.pem" -days 7 -nodes \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" 2>/dev/null
sed "s#/tmp/rustmail-e2e#$WORK#g" "$ROOT/tests/e2e/config.example.toml" > "$WORK/config.toml"

"$BIN" user add admin --password "$PASSWORD" --config "$WORK/config.toml" >/dev/null
"$BIN" --config "$WORK/config.toml" > "$WORK/server.log" 2>&1 &
PID=$!
sleep 4

pid_of() {
  ss -ltnp 2>/dev/null | grep ":$1 " | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1
}
rss_mb() {
  local p; p=$(pid_of "$1")
  [[ -z "$p" ]] && { echo "?"; return; }
  awk '/VmRSS/{printf "%.1f", $2/1024}' "/proc/$p/status"
}

echo "===== rustmail 本地基准 $(date -Is) =====" | tee "$OUT/summary.txt"
echo "二进制: $($BIN --version)" | tee -a "$OUT/summary.txt"
echo "内核: $(uname -r)  CPU: $(nproc) 核" | tee -a "$OUT/summary.txt"
echo | tee -a "$OUT/summary.txt"

sleep 2
echo "S0 空载 RSS: $(rss_mb $PORT_IMAP) MB" | tee -a "$OUT/summary.txt"

echo "--- S1 1000 空闲 IMAPS 连接 ---" | tee -a "$OUT/summary.txt"
bash -c "ulimit -n 16384; python3 '$ROOT/tests/e2e/idle_conns.py' 1000 $PORT_IMAP" 2>&1 | tee -a "$OUT/summary.txt"

echo "--- W1 单连接投递 1KB × 1000 ---" | tee -a "$OUT/summary.txt"
python3 "$ROOT/benches/smtp_inject.py" --port "$PORT_SMTP" --conns 1 --per-conn 1000 --size 1024 \
  --rcpt admin@example.com 2>&1 | tee -a "$OUT/summary.txt"
echo "W1 后 RSS: $(rss_mb $PORT_IMAP) MB" | tee -a "$OUT/summary.txt"

echo "--- W2 20 连接 × 100 封 1KB ---" | tee -a "$OUT/summary.txt"
python3 "$ROOT/benches/smtp_inject.py" --port "$PORT_SMTP" --conns 20 --per-conn 100 --size 1024 \
  --rcpt admin@example.com 2>&1 | tee -a "$OUT/summary.txt"

echo "--- W2b 10 连接 × 50 封 100KB ---" | tee -a "$OUT/summary.txt"
python3 "$ROOT/benches/smtp_inject.py" --port "$PORT_SMTP" --conns 10 --per-conn 50 --size 102400 \
  --rcpt admin@example.com 2>&1 | tee -a "$OUT/summary.txt"
echo "W2b 后 RSS: $(rss_mb $PORT_IMAP) MB" | tee -a "$OUT/summary.txt"

echo "--- W6 IMAP 读路径 20 连接 × 10 轮 ---" | tee -a "$OUT/summary.txt"
python3 "$ROOT/benches/imap_bench.py" --port "$PORT_IMAP" --conns 20 --rounds 10 \
  --password "$PASSWORD" 2>&1 | tee -a "$OUT/summary.txt"

echo "--- W7 IMAP 写路径 10 连接 × 5 轮（每轮 APPEND 20 封）---" | tee -a "$OUT/summary.txt"
python3 "$ROOT/benches/imap_bench.py" --port "$PORT_IMAP" --conns 10 --rounds 5 --append 20 \
  --password "$PASSWORD" 2>&1 | tee -a "$OUT/summary.txt"
echo "W7 后 RSS: $(rss_mb $PORT_IMAP) MB" | tee -a "$OUT/summary.txt"

echo "--- 优雅退出 ---" | tee -a "$OUT/summary.txt"
t0=$(date +%s%N)
kill -TERM "$PID" 2>/dev/null || true
for _ in $(seq 1 60); do [[ -d /proc/$PID ]] || break; sleep 0.25; done
t1=$(date +%s%N)
echo "SIGTERM → 退出耗时 $(( (t1 - t0) / 1000000 )) ms" | tee -a "$OUT/summary.txt"
wait "$PID" 2>/dev/null || true
echo | tee -a "$OUT/summary.txt"
echo "结果目录: $OUT" | tee -a "$OUT/summary.txt"
