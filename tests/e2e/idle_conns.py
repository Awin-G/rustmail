#!/usr/bin/env python3
"""建立 N 个 IMAP 空闲连接并测量服务器 RSS（S1/S5 验收用）。"""
import socket
import ssl
import subprocess
import sys
import time


def server_pid(port: int) -> str:
    out = subprocess.run(
        ["ss", "-ltnp"], capture_output=True, text=True
    ).stdout
    for line in out.splitlines():
        if f":{port}" in line:
            if "pid=" in line:
                return line.split("pid=")[1].split(",")[0]
    return ""


def rss_mb(pid: str) -> float:
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS"):
                return int(line.split()[1]) / 1024
    return -1.0


def main() -> int:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 10993
    pid = server_pid(port)
    if not pid:
        print(f"找不到监听 {port} 的进程")
        return 2
    base = rss_mb(pid)
    ctx = ssl._create_unverified_context()
    conns = []
    for _ in range(n):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            t = ctx.wrap_socket(s, server_hostname="localhost")
            t.recv(256)
            t.sendall(b"a1 NOOP\r\n")
            t.recv(256)
            conns.append(t)
        except Exception as e:  # noqa: BLE001
            print(f"连接在第 {len(conns) + 1} 个失败: {e!r}")
            break
    time.sleep(2)
    after = rss_mb(pid)
    print(f"空闲连接数: {len(conns)}")
    print(f"RSS: 基线 {base:.1f} MB → {after:.1f} MB（增量 {after - base:.1f} MB，"
          f"每连接 {(after - base) * 1024 / max(len(conns), 1):.1f} KiB）")
    for t in conns:
        t.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
