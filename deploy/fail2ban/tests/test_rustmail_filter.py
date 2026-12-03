#!/usr/bin/env python3
"""rustmail fail2ban filter 回归测试（本机没有 fail2ban 时的替代验证）。

背景
----
生产（Ubuntu 20.04）用 `fail2ban-regex /etc/fail2ban/filter.d/rustmail.conf <lines>`
验证 filter；本机（Arch dev）没有安装 fail2ban，也不应该为了验证给开发机装系统包，
所以这里用 Python 复刻 fail2ban 的匹配语义：

- 读取 `deploy/fail2ban/filter.d/rustmail.conf` 的 `failregex`；
- 每一行 failregex 单独编译（fail2ban 对多行 failregex 是逐行尝试，不是用 `|` 拼接，
  否则多条都含 `<HOST>` 会重名捕获组编译失败——这也是生产两条规则能工作的原因）；
- 把 `<HOST>` 展开成 IPv4/IPv6 正则（与 fail2ban 的 `<HOST>` 语义等价：只匹配 IP 字面量，
  不含端口；端口由 filter 里紧随其后的 `(?::\\d+)?` 处理）；
- 对样本行断言“命中/不命中”以及捕获到的 IP。

局限：fail2ban 内部的 `<HOST>` 正则/`str2regex` 细节比这里复杂（DNS 反查、`datepattern`、
`prefregex` 等），本脚本只保证“我们这两条 failregex 的 IP/端口/字段顺序语义”正确。
真正上线前仍应在生产跑一次 `fail2ban-regex`（见 deploy/fail2ban/README.md）。

用法：
    python3 deploy/fail2ban/tests/test_rustmail_filter.py
    python3 deploy/fail2ban/tests/test_rustmail_filter.py --real-line /tmp/one-line.jsonl

退出码：0 = 全部通过，1 = 有断言失败。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

FILTER = Path(__file__).resolve().parents[1] / "filter.d" / "rustmail.conf"

# 贴近 fail2ban <HOST>：只匹配 IP 字面量（IPv6 允许压缩形式），不匹配端口。
IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
IPV6 = r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
HOST = rf"(?P<host>{IPV4}|{IPV6})"


def load_failregex(path: Path) -> list[str]:
    """读取 [Definition] 里的 failregex。

    fail2ban 的 FilterReader 会把 failregex 的值按 `\\n` 拆成多条独立的
    `addFailRegex`（见 fail2ban 0.11.1 `client/filterreader.py`），每条单独编译、
    逐条尝试——不是用 `|` 拼成一条。所以这里同样把每个非空行当成一条 failregex，
    缩进续行只是 INI 的排版。
    """
    text = path.read_text(encoding="utf-8")
    patterns: list[str] = []
    in_definition = False
    in_failregex = False
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_definition = stripped == "[Definition]"
            in_failregex = False
            continue
        if not in_definition or not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("failregex"):
            in_failregex = True
            value = stripped.partition("=")[2].strip()
            if value:
                patterns.append(value)
        elif in_failregex and raw_line[:1] in (" ", "\t"):
            patterns.append(stripped)
        else:
            # 其他键（journalmatch/ignoreregex/...）结束 failregex 块。
            in_failregex = False
    return patterns


def build_regexes(patterns: list[str]) -> list[re.Pattern[str]]:
    compiled = []
    for pattern in patterns:
        assert "<HOST>" in pattern, f"failregex 缺少 <HOST>: {pattern!r}"
        # fail2ban 的 <HOST> 是带命名捕获组的；同一行只允许出现一次。
        assert pattern.count("<HOST>") == 1, f"单行 failregex 有多个 <HOST>: {pattern!r}"
        compiled.append(re.compile(pattern.replace("<HOST>", HOST)))
    return compiled


def line_json(fields: dict[str, object], target: str) -> str:
    """按 tracing-subscriber 的 JSON 形态拼一行（紧凑、UTF-8 原文、message 在前）。"""
    return json.dumps(
        {
            "timestamp": "2026-12-02T10:26:06.123456Z",
            "level": "WARN",
            "fields": fields,
            "target": target,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )


def line_json_fields_first(fields: dict[str, object], target: str) -> str:
    """同一条日志，但把 peer/peer_ip 换到最前（覆盖 fail2ban 的第二种顺序分支）。"""
    first_key = next((key for key in ("peer", "peer_ip") if key in fields), None)
    ordered = {}
    if first_key is not None:
        ordered[first_key] = fields[first_key]
    for key, value in fields.items():
        if key != first_key:
            ordered[key] = value
    return line_json(ordered, target)


def cases() -> list[tuple[str, str, bool, str | None]]:
    """(名字, 日志行, 是否应命中, 期望捕获的 IP)。"""
    imap_fail_msg_first = line_json(
        {"message": "IMAP 认证失败", "peer": "203.0.113.7", "failures": 2},
        "rustmail_imap::session::auth",
    )
    imap_fail_peer_first = line_json_fields_first(
        {"message": "IMAP 认证失败", "peer": "203.0.113.7", "failures": 2},
        "rustmail_imap::session::auth",
    )
    pop3_fail_with_port_msg_first = line_json(
        {"message": "POP3 认证失败", "peer": "198.51.100.9:44321", "failures": 1},
        "rustmail_pop3::session",
    )
    pop3_fail_with_port_peer_first = line_json_fields_first(
        {"message": "POP3 认证失败", "peer": "198.51.100.9:44321", "failures": 1},
        "rustmail_pop3::session",
    )
    smtp_fail_msg_first = line_json(
        {
            "message": "SMTP 认证失败",
            "peer": "203.0.113.7",
            "session": "s-000123-000001",
            "user": "admin",
            "error": "凭据无效",
            "attempts": 1,
        },
        "rustmail_smtp::delivery::handler",
    )
    smtp_fail_peer_first = line_json_fields_first(
        {
            "message": "SMTP 认证失败",
            "peer": "203.0.113.7",
            "session": "s-000123-000001",
            "user": "admin",
            "error": "凭据无效",
            "attempts": 1,
        },
        "rustmail_smtp::delivery::handler",
    )
    smtp_fail_ipv6 = line_json(
        {
            "message": "SMTP 认证失败",
            "peer": "2001:db8::7",
            "session": "s-000123-000002",
            "user": "admin",
            "attempts": 1,
        },
        "rustmail_smtp::delivery::handler",
    )
    web_fail_msg_first = line_json(
        {
            "message": "管理面板登录失败",
            "event": "auth_failure",
            "user": "admin",
            "peer_ip": "203.0.113.9",
            "target": "web",
        },
        "rustmail_web::api::auth",
    )
    web_fail_peer_first = line_json_fields_first(
        {
            "message": "管理面板登录失败",
            "event": "auth_failure",
            "user": "admin",
            "peer_ip": "203.0.113.9",
            "target": "web",
        },
        "rustmail_web::api::auth",
    )
    smtp_success = line_json(
        {"message": "SMTP 认证成功", "peer": "203.0.113.7", "session": "s-000123-000003", "user": "admin"},
        "rustmail_smtp::delivery::handler",
    )
    imap_success = line_json(
        {"message": "IMAP 认证成功", "peer": "203.0.113.7:12345", "user": "admin"},
        "rustmail_imap::session::auth",
    )
    delivery = line_json(
        {
            "message": "邮件接收完成",
            "peer": "203.0.113.7:25",
            "from": "a@example.org",
            "to": "admin@example.com",
        },
        "rustmail_smtp::delivery::handler",
    )
    # 修复前的 SMTP 失败行：没有 peer 字段。修复后不应再出现；这里作为负向断言，
    # 证明 filter 确实依赖 peer，而不是误匹配任何 "SMTP 认证失败"。
    smtp_fail_legacy_no_peer = line_json(
        {
            "message": "SMTP 认证失败",
            "user": "admin",
            "error": "凭据无效",
            "attempts": 1,
        },
        "rustmail_smtp::delivery::handler",
    )
    authzid_mismatch = line_json(
        {
            "message": "AUTH ID 与授权身份不一致",
            "peer": "203.0.113.7",
            "session": "s-000123-000004",
            "user": "admin",
            "authzid": "other@example.org",
            "attempts": 1,
        },
        "rustmail_smtp::delivery::handler",
    )
    rate_limited = line_json(
        {
            "message": "同一连接认证失败次数超限，按临时故障拒绝",
            "peer": "203.0.113.7",
            "session": "s-000123-000001",
            "attempts": 3,
        },
        "rustmail_smtp::delivery::handler",
    )
    return [
        ("IMAP 失败（message 在前）", imap_fail_msg_first, True, "203.0.113.7"),
        ("IMAP 失败（peer 在前）", imap_fail_peer_first, True, "203.0.113.7"),
        ("POP3 失败 + 端口（message 在前）", pop3_fail_with_port_msg_first, True, "198.51.100.9"),
        ("POP3 失败 + 端口（peer 在前）", pop3_fail_with_port_peer_first, True, "198.51.100.9"),
        ("SMTP 失败（message 在前，新格式）", smtp_fail_msg_first, True, "203.0.113.7"),
        ("SMTP 失败（peer 在前，新格式）", smtp_fail_peer_first, True, "203.0.113.7"),
        ("SMTP 失败（IPv6，无端口）", smtp_fail_ipv6, True, "2001:db8::7"),
        ("管理面板登录失败（message 在前）", web_fail_msg_first, True, "203.0.113.9"),
        ("管理面板登录失败（peer_ip 在前）", web_fail_peer_first, True, "203.0.113.9"),
        ("SMTP 认证成功（不能封）", smtp_success, False, None),
        ("IMAP 认证成功（不能封）", imap_success, False, None),
        ("投递日志（不能封）", delivery, False, None),
        ("修复前的 SMTP 失败行（无 peer，不能封）", smtp_fail_legacy_no_peer, False, None),
        ("AUTH ID 不一致（不能封）", authzid_mismatch, False, None),
        ("认证失败次数超限（不能重复计一次）", rate_limited, False, None),
    ]


def check_filter_file() -> list[str]:
    errors: list[str] = []
    text = FILTER.read_text(encoding="utf-8")
    if "[Definition]" not in text:
        errors.append("filter 缺少 [Definition] 段")
    if "journalmatch = _SYSTEMD_UNIT=rustmail.service" not in text:
        errors.append("filter 缺少生产 journalmatch")
    if "SMTP 认证失败" not in text:
        errors.append("filter 缺少 SMTP 认证失败分支（安全审计 #1 的修复点）")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--real-line",
        type=Path,
        help="额外验证一行真实 Rust 测试捕获的 JSON（每行一条，必须命中并带 peer IP）",
    )
    args = parser.parse_args()

    errors = check_filter_file()
    patterns = load_failregex(FILTER)
    if len(patterns) < 2:
        errors.append(f"预期 ≥2 条 failregex（两种字段顺序），实际 {len(patterns)}: {patterns!r}")
    regexes = build_regexes(patterns)

    total = 0
    failed = 0
    for name, line, should_match, expected_host in cases():
        total += 1
        matched = None
        host = None
        for regex in regexes:
            match = regex.search(line)
            if match:
                matched = regex.pattern
                host = match.group("host")
                break
        ok = (matched is not None) == should_match
        if should_match and ok:
            ok = host == expected_host
        if not ok:
            failed += 1
            print(f"FAIL {name}")
            print(f"     line    = {line}")
            print(f"     matched = {matched is not None}, host = {host!r}")
            print(f"     expect  = match={should_match}, host={expected_host!r}")
        else:
            print(f"ok   {name}")

    if args.real_line:
        real = [line.strip() for line in args.real_line.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not real:
            errors.append(f"--real-line 文件为空: {args.real_line}")
        for index, line in enumerate(real, 1):
            total += 1
            if line.startswith("RUSTMAIL_SMTP_AUTH_LINE="):
                line = line.split("=", 1)[1]
            matched = next((regex.search(line) for regex in regexes if regex.search(line)), None)
            if matched is None:
                failed += 1
                print(f"FAIL 真实 Rust 日志行 #{index} 未被 filter 命中")
                print(f"     line = {line}")
            else:
                print(f"ok   真实 Rust 日志行 #{index} 命中，host={matched.group('host')!r}")

    print()
    if errors:
        failed += len(errors)
        for error in errors:
            print(f"FAIL {error}")
    print(f"{total - failed}/{total} 通过" + ("" if failed == 0 else f"，{failed} 失败"))
    print("注意：本机没有 fail2ban，以上为等价正则模拟；上线前仍需在生产跑 fail2ban-regex。")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
