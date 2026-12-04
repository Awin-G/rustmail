#!/usr/bin/env bash
# W8 崩溃注入测试：投递过程中 kill -9，验证"已应答 250 的邮件不丢"
#
# 判定：
#   1. 崩溃后磁盘上的已投递邮件数 ≥ 客户端收到 250 的封数（不丢已确认邮件）
#   2. 重启后 IMAP 可见邮件数 == 磁盘邮件数（索引自愈）
#   3. tmp/ 无残留半截文件（重启后清理）
#
# 用法：
#   ./benches/crash_test.sh                          # 默认 FsyncPolicy::Always（M0 行为）
#   ./benches/crash_test.sh --fsync-policy batched   # 组提交策略：ack 仍必须零丢失
#
# 策略注入通道：`RUSTMAIL_FSYNC_POLICY` / `RUSTMAIL_FSYNC_MAX_BATCH` /
# `RUSTMAIL_FSYNC_MAX_DELAY_MS`（见 `crates/rustmail-store/src/fsync.rs`）。
# 建议把 `RUSTMAIL_CRASH_WORK` 指向真实块设备目录（默认 /tmp 可能是 tmpfs，fsync 退化为空操作）：
#   RUSTMAIL_CRASH_WORK=$PWD/target/crash-work ./benches/crash_test.sh --fsync-policy batched

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/target/release/rustmail"
PASSWORD='<SET-ME>'
SMTP_PORT=10025
IMAP_PORT=10993
N=5000

POLICY=always
while (( $# > 0 )); do
  case "$1" in
    --fsync-policy)
      POLICY="${2:-}"
      shift 2
      ;;
    --fsync-policy=*)
      POLICY="${1#*=}"
      shift
      ;;
    *)
      echo "未知参数: $1" >&2
      echo "用法: $0 [--fsync-policy always|batched]" >&2
      exit 2
      ;;
  esac
done
if [[ "$POLICY" != "always" && "$POLICY" != "batched" ]]; then
  echo "非法 --fsync-policy: $POLICY（只支持 always|batched）" >&2
  exit 2
fi
FSYNC_MAX_BATCH="${FSYNC_MAX_BATCH:-128}"
FSYNC_MAX_DELAY_MS="${FSYNC_MAX_DELAY_MS:-5}"
WORK="${RUSTMAIL_CRASH_WORK:-/tmp/rustmail-crash-$POLICY}"

cleanup() {
  [[ -n "${PID:-}" ]] && kill -9 "$PID" 2>/dev/null || true
  sleep 0.5
  rm -rf "$WORK"
}
trap cleanup EXIT

# 端口占用检查：残留的旧服务会让注入打到错误的实例上，导致测量完全失真
for p in 10025 10993 18443; do
  if ss -ltn 2>/dev/null | grep -q ":$p "; then
    echo "端口 $p 已被占用（可能有残留 rustmail 进程），先清理：pgrep -x rustmail" >&2
    exit 2
  fi
done

rm -rf "$WORK"
mkdir -p "$WORK"/{data,mail,spool,tls}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "$WORK/tls/key.pem" -out "$WORK/tls/cert.pem" -days 7 -nodes \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" 2>/dev/null
python3 - "$ROOT" "$WORK" <<'PY'
import pathlib, sys
root, work = sys.argv[1], sys.argv[2]
src = pathlib.Path(f"{root}/tests/e2e/config.example.toml").read_text()
idx = src.find("[mailauth]")
base = src[:idx] if idx >= 0 else src
pathlib.Path(f"{work}/config.toml").write_text(base.replace("/tmp/rustmail-e2e", work))
PY

"$BIN" user add admin --password "$PASSWORD" --config "$WORK/config.toml" >/dev/null
start_server() {
  RUSTMAIL_FSYNC_POLICY="$POLICY" \
  RUSTMAIL_FSYNC_MAX_BATCH="$FSYNC_MAX_BATCH" \
  RUSTMAIL_FSYNC_MAX_DELAY_MS="$FSYNC_MAX_DELAY_MS" \
  RUSTMAIL_LOG=info "$BIN" --config "$WORK/config.toml" >> "$WORK/server.log" 2>&1 &
  PID=$!
  for _ in $(seq 1 40); do
    ss -ltn 2>/dev/null | grep -q ":$SMTP_PORT " && return 0
    sleep 0.1
  done
  echo "服务器未在 4s 内监听 $SMTP_PORT" >&2
  exit 2
}

start_server
echo "=== fsync 策略: $POLICY（max_batch=$FSYNC_MAX_BATCH, max_delay=${FSYNC_MAX_DELAY_MS}ms） ==="
echo "=== 崩溃前：开始注入 $N 封（每封记录客户端收到的 250）==="
python3 - "$SMTP_PORT" "$N" "$WORK/acked.txt" <<'PY' &
import socket, sys
port, n, out = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
acked = 0
try:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    def read_reply(expect):
        buf = b""
        while True:
            while b"\r\n" not in buf:
                c = s.recv(4096)
                if not c: raise ConnectionError("closed")
                buf += c
            line, _, rest = buf.partition(b"\r\n")
            if not line.startswith(expect): raise RuntimeError(line)
            buf = rest
            if len(line) > 3 and line[3:4] == b"-": continue
            return
    read_reply(b"220")
    s.sendall(b"EHLO crash.test\r\n"); read_reply(b"250")
    for i in range(n):
        s.sendall(b"MAIL FROM:<crash@example.com>\r\n"); read_reply(b"250")
        s.sendall(b"RCPT TO:<admin@example.com>\r\n"); read_reply(b"250")
        s.sendall(b"DATA\r\n"); read_reply(b"354")
        s.sendall(f"Subject: crash {i}\r\n\r\nbody {i}\r\n.\r\n".encode())
        read_reply(b"250")
        acked += 1
        with open(out, "w") as f:
            f.write(str(acked))
except Exception as e:
    pass
finally:
    with open(out, "w") as f:
        f.write(str(acked))
PY
INJECT_PID=$!
sleep 0.30
echo "=== kill -9 服务器（PID=$PID）==="
kill -9 "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
wait "$INJECT_PID" 2>/dev/null || true

if grep -q "覆盖 fsync 策略" "$WORK/server.log" 2>/dev/null; then
  echo "策略注入已生效: $(grep "覆盖 fsync 策略" "$WORK/server.log" | tail -1 | sed 's/^.*覆盖 fsync 策略//')"
else
  echo "WARN 未在日志中看到策略注入记录（检查 RUSTMAIL_LOG 与启动参数）" >&2
fi
ACKED=$(cat "$WORK/acked.txt" 2>/dev/null || echo 0)
DISK=$(find "$WORK/mail" -path '*/cur/*' -o -path '*/new/*' -type f 2>/dev/null | wc -l)
echo "客户端收到 250: $ACKED 封；磁盘上: $DISK 封"

echo "=== 重启并等待索引自愈 ==="
PID=""
start_server
sleep 3
TMPLEFT=$(find "$WORK/mail"/*/Maildir/tmp -type f 2>/dev/null | wc -l)
IMAP_COUNT=$(python3 - "$IMAP_PORT" "$PASSWORD" <<'PY'
import imaplib, ssl, sys
ctx = ssl._create_unverified_context()
m = imaplib.IMAP4_SSL("127.0.0.1", int(sys.argv[1]), ssl_context=ctx)
m.login("admin", sys.argv[2])
_, d = m.select("INBOX")
print(int(d[0]))
m.logout()
PY
)
echo "重启后 IMAP 可见: $IMAP_COUNT 封；tmp 残留: $TMPLEFT 个"

FAIL=0
if (( DISK >= ACKED )); then echo "PASS 已确认邮件零丢失（磁盘 $DISK ≥ ack $ACKED，策略 $POLICY）"; else echo "FAIL 丢信：磁盘 $DISK < ack $ACKED（策略 $POLICY）"; FAIL=1; fi
if (( IMAP_COUNT == DISK )); then echo "PASS 索引自愈（IMAP $IMAP_COUNT == 磁盘 $DISK）"; else echo "FAIL 索引不一致：IMAP $IMAP_COUNT != 磁盘 $DISK"; FAIL=1; fi
if (( TMPLEFT == 0 )); then echo "PASS tmp 无残留"; else echo "WARN tmp 残留 $TMPLEFT 个（启动 reaper 清理）"; fi
exit $FAIL
