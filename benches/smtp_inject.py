#!/usr/bin/env python3
"""SMTP 注入压测（对 simplemail 与 rustmail 使用同一脚本，保证可比）。

用法：
  # 单连接顺序注入
  python3 benches/smtp_inject.py --host 127.0.0.1 --port 10025 \
      --conns 1 --per-conn 10000 --size 1024 --rcpt admin@example.com

  # 50 连接并发，每连接 200 封，1KB
  python3 benches/smtp_inject.py --conns 50 --per-conn 200 --size 1024

  # 587 提交（STARTTLS + AUTH）
  python3 benches/smtp_inject.py --port 10587 --starttls --user admin --password '...' \
      --conns 20 --per-conn 100 --size 1024

输出：总封数/耗时/msg-per-s/延迟 p50/p99/发送字节数。
"""

from __future__ import annotations

import argparse
import socket
import ssl
import statistics
import sys
import threading
import time


def build_message(size: int, seq: int) -> bytes:
    head = (
        f"From: bench@example.com\r\n"
        f"To: bench@example.com\r\n"
        f"Subject: bench {seq}\r\n"
        f"Message-ID: <bench-{time.time_ns()}-{seq}@example.com>\r\n"
        f"Date: Tue, 01 Dec 2026 00:00:00 +0000\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"\r\n"
    ).encode()
    body_len = max(size - len(head) - 2, 1)
    # 正文按 76 字节折行（RFC 5322 建议 + RFC 5321 §4.5.3.1.6 单行 ≤1000）
    line = b"x" * 74 + b"\r\n"
    body = (line * (body_len // len(line) + 1))[:body_len]
    return head + body + b"\r\n"


class Conn(threading.Thread):
    def __init__(self, args, latencies, errors, idx: int):
        super().__init__(daemon=True)
        self.args = args
        self.latencies = latencies
        self.errors = errors
        self.idx = idx

    def read_reply(self, sock, expect_prefix: bytes) -> bytes:
        """读取一条完整应答（多行应答读到 `<code><space>` 终止行为止）。"""
        buf = b""
        while True:
            while b"\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("连接被对端关闭")
                buf += chunk
            line, _, rest = buf.partition(b"\r\n")
            if not line.startswith(expect_prefix):
                raise RuntimeError(f"期望 {expect_prefix!r}，实际 {line!r}")
            buf = rest
            # 多行：code-xxx 继续读；code 空格 即终止
            if len(line) >= 4 and line[3:4] == b"-":
                continue
            return buf

    def run(self) -> None:
        a = self.args
        try:
            sock = socket.create_connection((a.host, a.port), timeout=a.timeout)
            # 关 Nagle，避免小包等 delayed ACK（与 IMAP 基准同样的坑）
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            self.read_reply(sock, b"220")
            sock.sendall(b"EHLO bench.local\r\n")
            self.read_reply(sock, b"250")
            if a.starttls:
                sock.sendall(b"STARTTLS\r\n")
                self.read_reply(sock, b"220")
                sock = ssl._create_unverified_context().wrap_socket(
                    sock, server_hostname=a.host
                )
                sock.sendall(b"EHLO bench.local\r\n")
                self.read_reply(sock, b"250")
            if a.user:
                sock.sendall(b"AUTH PLAIN " + _sasl_plain(a.user, a.password) + b"\r\n")
                self.read_reply(sock, b"235")
            for seq in range(a.per_conn):
                msg = build_message(a.size, seq)
                t0 = time.perf_counter()
                sock.sendall(b"MAIL FROM:<" + a.mailfrom.encode() + b">\r\n")
                self.read_reply(sock, b"250")
                sock.sendall(b"RCPT TO:<" + a.rcpt.encode() + b">\r\n")
                self.read_reply(sock, b"250")
                sock.sendall(b"DATA\r\n")
                self.read_reply(sock, b"354")
                sock.sendall(msg + b".\r\n")
                self.read_reply(sock, b"250")
                self.latencies.append((time.perf_counter() - t0) * 1000.0)
            sock.sendall(b"QUIT\r\n")
            sock.close()
        except Exception as e:  # noqa: BLE001
            self.errors.append(f"conn{self.idx}: {e!r}")


def _sasl_plain(user: str, password: str) -> bytes:
    import base64

    return base64.b64encode(f"\x00{user}\x00{password}".encode())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=10025)
    ap.add_argument("--conns", type=int, default=1)
    ap.add_argument("--per-conn", type=int, default=100)
    ap.add_argument("--size", type=int, default=1024)
    ap.add_argument("--rcpt", default="admin@example.com")
    ap.add_argument("--mailfrom", default="bench@example.com")
    ap.add_argument("--starttls", action="store_true")
    ap.add_argument("--user", default="")
    ap.add_argument("--password", default="")
    ap.add_argument("--timeout", type=float, default=60.0)
    args = ap.parse_args()

    latencies: list[float] = []
    errors: list[str] = []
    t0 = time.perf_counter()
    threads = [Conn(args, latencies, errors, i) for i in range(args.conns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.perf_counter() - t0

    total = len(latencies)
    if total == 0:
        print("没有成功的邮件；错误：", errors[:3], file=sys.stderr)
        return 1
    lat = sorted(latencies)
    p50 = statistics.median(lat)
    p99 = lat[min(int(len(lat) * 0.99), len(lat) - 1)]
    print(f"连接数: {args.conns}  每连接: {args.per_conn}  正文: {args.size}B")
    print(f"成功: {total} 封  错误: {len(errors)}")
    print(f"耗时: {elapsed:.2f}s  吞吐: {total / elapsed:.1f} msg/s")
    print(f"延迟: p50={p50:.2f}ms  p99={p99:.2f}ms  max={lat[-1]:.2f}ms")
    if errors:
        print("错误样例:", errors[:3])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
