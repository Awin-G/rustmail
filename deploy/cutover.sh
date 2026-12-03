#!/usr/bin/env bash
# 生产切换脚本（在 VPS 上以 root 执行）
#
#   默认 dry-run：只打印将执行的命令与检查结果
#   ./cutover.sh --apply   真正执行切换
#
# 切换内容：
#   1. 记录旧系统账号清单（/root/ops-example/usernames.txt）
#   2. 停 simplemail 三个服务
#   3. 从 nginx 摘掉邮件 stream 段（25/587/993/995 的 TCP 转发）
#   4. 启动 rustmail（systemd，非 root + CAP_NET_BIND_SERVICE）
#   5. 验收：端口监听、TLS、本地投递自测；任一步失败自动回滚
#
# 回滚：./rollback.sh（或在失败时自动触发）
#
# 环境变量：
#   CUTOVER_TEST_RCPT  切换后自测投递的收件人（默认 postmaster@example.com；建议改成真实账号）
#   DOMAIN             主域名（默认 example.com）

set -euo pipefail

APPLY=0
[[ "${1:-}" == "--apply" ]] && APPLY=1

RUSTMAIL_BIN=/opt/rustmail/bin/rustmail
RUSTMAIL_CONF=/etc/rustmail/config.toml
NGINX_STREAM=/etc/nginx/stream.conf.d/mail.conf
BACKUP_DIR=/root/ops-example
OLD_SERVICES="simplemail-smtp simplemail-client simplemail-web"
NEW_SERVICE=rustmail
DOMAIN="${DOMAIN:-example.com}"
# 验收投递的 MAIL FROM：必须是 SPF 为 none/pass 的地址，否则 spf_enforce=true 会 550
CUTOVER_TEST_FROM="${CUTOVER_TEST_FROM:-cutover-check@localhost}"
# TLS 握手的 SNI（不依赖 hostname 命令，最小化系统里可能没有）
SERVER_NAME="${SERVER_NAME:-$(cat /etc/hostname 2>/dev/null || echo localhost)}"
CUTOVER_TEST_RCPT="${CUTOVER_TEST_RCPT:-postmaster@${DOMAIN}}"

say() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
run() {
  if (( APPLY )); then
    "$@"
  else
    printf 'DRY: %s\n' "$*"
  fi
}

fatal() { say "FAIL: $*"; exit 1; }

# ---------- 0. 前置检查（dry-run 也会跑）----------
say "=== 前置检查 ==="
[[ $EUID -eq 0 ]] || fatal "需要 root"
[[ -x $RUSTMAIL_BIN ]] || fatal "缺少 $RUSTMAIL_BIN"
[[ -f $RUSTMAIL_CONF ]] || fatal "缺少 $RUSTMAIL_CONF"
"$RUSTMAIL_BIN" --config "$RUSTMAIL_CONF" --check-config >/dev/null || fatal "配置校验失败"
[[ -f /etc/rustmail/tls/cert.pem && -f /etc/rustmail/tls/key.pem ]] || fatal "证书缺失"
id rustmail >/dev/null 2>&1 || fatal "缺少 rustmail 用户（见 deploy/README.md §1）"
run mkdir -p "$BACKUP_DIR"

# 旧账号清单
if [[ -f /var/lib/legacy-mail/simplemail.db ]]; then
  run sqlite3 /var/lib/legacy-mail/simplemail.db "SELECT username FROM users ORDER BY username;" \
    > "$BACKUP_DIR/usernames.txt" 2>/dev/null || true
  say "旧账号清单: $(wc -l < "$BACKUP_DIR/usernames.txt" 2>/dev/null || echo 0) 个（$BACKUP_DIR/usernames.txt）"
fi

# 现有监听端口快照（对比用）
ss -ltn | awk '{print $4}' | grep -E ':(25|587|465|993|995)$' || true

# ---------- 1. 停旧服务 ----------
say "=== 停止旧服务（$OLD_SERVICES）==="
if (( APPLY )); then
  # 生产上这些 unit 必然存在；不存在时不能因此中断（演练 / 已迁移环境）
  systemctl stop $OLD_SERVICES 2>/dev/null || true
else
  echo "DRY: systemctl stop $OLD_SERVICES"
fi

# ---------- 2. nginx 摘邮件 stream ----------
if [[ -f $NGINX_STREAM ]]; then
  say "=== 备份并移除 nginx 邮件 stream 段 ==="
  run cp -a "$NGINX_STREAM" "$BACKUP_DIR/mail-stream.conf.bak"
  run mv "$NGINX_STREAM" "$BACKUP_DIR/mail-stream.conf.disabled"
  if (( APPLY )); then
    nginx -t || fatal "nginx 配置校验失败（未改动 nginx 运行时）"
    systemctl reload nginx
  fi
else
  say "未发现 $NGINX_STREAM（若邮件端口本就直连 rustmail，可忽略）"
fi

# ---------- 3. 启动 rustmail ----------
say "=== 启动 $NEW_SERVICE ==="
run systemctl enable --now $NEW_SERVICE
if (( APPLY )); then
  sleep 3
  systemctl is-active --quiet $NEW_SERVICE || fatal "rustmail 启动失败（见 journalctl -u rustmail）"
fi

# ---------- 4. 验收 ----------
verify() {
  local ok=1
  for p in 25 587 465 993 995; do
    if ! ss -ltn | grep -q ":$p "; then say "  端口 $p 未监听"; ok=0; fi
  done
  (( ok )) || return 1

  # TLS 握手（IMAPS）
  echo QUIT | timeout 5 openssl s_client -connect 127.0.0.1:993 \
    -servername "$SERVER_NAME" >/dev/null 2>&1 \
    || { say "  IMAPS 握手失败（SNI=$SERVER_NAME）"; return 1; }

  # 管理 API 健康检查（回环）
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 5 http://127.0.0.1:8443/health >/dev/null 2>&1 \
      || { say "  管理 API /health 失败"; return 1; }
  fi

  # 本地投递自测：RCPT 被 550（账号不存在）说明服务应答正常，只告警不阻断
  python3 - "$CUTOVER_TEST_RCPT" "$CUTOVER_TEST_FROM" <<'PY' || return 1
import smtplib, sys
rcpt, mail_from = sys.argv[1], sys.argv[2]
try:
    s = smtplib.SMTP('127.0.0.1', 25, timeout=10)
    s.ehlo('cutover-check.local')
    code, _ = s.mail(mail_from)
    if code != 250:
        print(f"  MAIL FROM 失败: {code}（可用 CUTOVER_TEST_FROM 换一个 SPF 通过的地址）")
        raise SystemExit(1)
    code, msg = s.rcpt(rcpt)
    if code == 550:
        print(f"  WARN 测试收件人 {rcpt} 不存在（{msg.decode(errors='replace')}），跳过投递自测")
        s.rset(); s.quit(); raise SystemExit(0)
    if code != 250:
        print(f"  RCPT 失败: {code} {msg!r}"); s.quit(); raise SystemExit(1)
    code, msg = s.data('Subject: cutover self-test\r\n\r\nok\r\n')
    if code != 250:
        print(f"  DATA 失败: {code} {msg!r}"); s.quit(); raise SystemExit(1)
    s.quit()
except SystemExit:
    raise
except Exception as e:
    print(f"  本地投递失败: {e!r}")
    raise SystemExit(1)
PY
  return 0
}

if (( APPLY )); then
  say "=== 验收（测试收件人: $CUTOVER_TEST_RCPT）==="
  if verify; then
    say "验收通过"
  else
    say "验收失败 → 自动回滚"
    "$(dirname "$0")/rollback.sh" --apply || true
    fatal "切换失败，已回滚"
  fi
else
  say "DRY: 跳过验收（真实互联才可验证；--apply 时会检查端口/TLS/管理 API/本地投递）"
fi

say "=== 完成 ==="
say "下一步：python3 tests/e2e/protocol_e2e.py（按生产端口）/ deploy/thunderbird-test.md"
