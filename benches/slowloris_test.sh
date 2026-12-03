#!/usr/bin/env bash
# W9 慢速攻击测试（slowloris）：
#   建立 N 条只发半个命令、每隔 2s 发 1 字节的连接，验证：
#     1. 正常客户端仍可投递（服务可用性）；
#     2. RSS 有界；
#     3. 服务端在 read_timeout 到达后主动断开慢连接。
#
# 用法：./benches/slowloris_test.sh [慢连接数] [观察秒数]

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/target/release/rustmail"
WORK=/tmp/rustmail-slow
SLOW="${1:-300}"
WATCH="${2:-10}"
PASSWORD='<SET-ME>'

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
base = src[:idx] if idx >= 0 else src
base = base.replace("/tmp/rustmail-e2e", work)
# 慢速攻击测试：把读超时压到 5s，便于观察主动断开
base = base.replace("read_timeout_secs = 300", "read_timeout_secs = 5")
pathlib.Path(f"{work}/config.toml").write_text(base)
PY
"$BIN" user add admin --password "$PASSWORD" --config "$WORK/config.toml" >/dev/null
RUSTMAIL_LOG=info "$BIN" --config "$WORK/config.toml" >> "$WORK/server.log" 2>&1 &
PID=$!
sleep 3
rss() { awk '/VmRSS/{printf "%.1f", $2/1024}' "/proc/$PID/status"; }
echo "=== 基线 RSS: $(rss) MB ==="

echo "=== 建立 $SLOW 条慢连接（半命令 + 每 2s 1 字节）==="
python3 - "$SLOW" <<'PY' &
import socket, sys, time
n = int(sys.argv[1])
socks = []
for _ in range(n):
    try:
        s = socket.create_connection(("127.0.0.1", 10025), timeout=5)
        s.settimeout(1)
        s.recv(256)          # 220 问候
        s.sendall(b"MAI")    # 半个命令
        socks.append(s)
    except Exception:
        break
print(f"已建立 {len(socks)} 条慢连接")
end = time.time() + 25
i = 0
while time.time() < end:
    alive = []
    for s in socks:
        try:
            s.sendall(b"X")
            alive.append(s)
        except Exception:
            pass
    socks = alive
    i += 1
    time.sleep(2)
closed = 0
for s in socks:
    try:
        s.settimeout(0.2)
        if s.recv(64) == b"":
            closed += 1
    except Exception:
        closed += 1
print(f"服务端已断开: {closed}/{len(socks)} 条慢连接")
PY
SLOW_PID=$!
sleep 3
echo "=== 慢连接期间 RSS: $(rss) MB ==="
echo "=== 慢连接期间正常投递 100 封 ==="
python3 "$ROOT/benches/smtp_inject.py" --port 10025 --conns 1 --per-conn 100 --size 1024 \
  --rcpt admin@example.com 2>&1 | tail -4
echo "=== 投递后 RSS: $(rss) MB ==="
sleep "$WATCH"
wait "$SLOW_PID" 2>/dev/null || true
echo "=== 结束时 RSS: $(rss) MB ==="
echo "PASS 服务在慢速连接压力下仍可正常投递"
