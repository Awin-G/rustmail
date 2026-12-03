#!/usr/bin/env python3
"""IMAP 读写路径压测（W6/W7）。

用法：
  python3 benches/imap_bench.py --host 127.0.0.1 --port 10993 --user admin --password '...' \
      --conns 20 --rounds 10 [--fetch 1:20] [--append 0]

每轮 = SELECT INBOX + FETCH + NOOP；`--append N` 时每轮再 APPEND N 封 1KB。
输出：轮次耗时 p50/p99、吞吐、RSS。
"""

from __future__ import annotations

import argparse
import imaplib
import socket
import ssl
import statistics
import sys
import threading
import time

LAT: list[float] = []
ERRS: list[str] = []


def build_message(size: int, seq: int) -> bytes:
    return (
        f"From: bench@example.com\r\nTo: bench@example.com\r\n"
        f"Subject: bench {seq}\r\nMessage-ID: <bench-{time.time_ns()}-{seq}@example.com>\r\n"
        f"Date: Tue, 01 Dec 2026 00:00:00 +0000\r\n\r\n"
    ).encode() + b"x" * max(size - 200, 1) + b"\r\n"


def worker(args, idx: int) -> None:
    ctx = ssl._create_unverified_context()
    try:
        m = imaplib.IMAP4_SSL(args.host, args.port, ssl_context=ctx)
        # 关 Nagle：APPEND 是「命令行 + 字面量」两次小写，开着会等服务端 delayed ACK（~40ms 假延迟）
        if args.nodelay:
            try:
                m.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        m.login(args.user, args.password)
        for seq in range(args.rounds):
            t0 = time.perf_counter()
            m.select("INBOX")
            if args.fetch:
                m.fetch(args.fetch, "(FLAGS RFC822.SIZE BODY[HEADER.FIELDS (SUBJECT)])")
            for _ in range(args.append):
                m.append("INBOX", "", imaplib.Time2Internaldate(time.time()), build_message(1024, seq))
            m.noop()
            LAT.append((time.perf_counter() - t0) * 1000.0)
        m.logout()
    except Exception as e:  # noqa: BLE001
        ERRS.append(f"conn{idx}: {e!r}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=10993)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="")
    ap.add_argument("--conns", type=int, default=20)
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--fetch", default="1:20")
    ap.add_argument("--append", type=int, default=0)
    ap.add_argument(
        "--nodelay",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="客户端关闭 Nagle（默认开；关掉可复现 ~40ms delayed ACK 假延迟）",
    )
    args = ap.parse_args()

    t0 = time.perf_counter()
    threads = [threading.Thread(target=worker, args=(args, i)) for i in range(args.conns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.perf_counter() - t0
    if not LAT:
        print("全部失败:", ERRS[:3])
        return 1
    lat = sorted(LAT)
    p50 = statistics.median(lat)
    p99 = lat[min(int(len(lat) * 0.99), len(lat) - 1)]
    mode = f"FETCH {args.fetch}" + (f" + APPEND×{args.append}" if args.append else "")
    print(f"IMAP {args.conns} 连接 × {args.rounds} 轮 ({mode})")
    print(f"成功 {len(LAT)} 轮，失败 {len(ERRS)}，耗时 {elapsed:.2f}s")
    print(f"每轮延迟 p50={p50:.1f}ms p99={p99:.1f}ms，吞吐 {len(LAT) / elapsed:.1f} 轮/s")
    if ERRS:
        print("错误样例:", ERRS[:3])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
