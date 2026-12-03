#!/usr/bin/env bash
# 回滚：把邮件服务退回 Python simplemail + nginx stream
#
#   ./rollback.sh            dry-run
#   ./rollback.sh --apply    执行回滚
#
# 数据说明：rustmail 写入 /var/mail 的是 Maildir 兼容格式（标准 :2, flags），
# 旧系统可直接读；旧系统启动后会重建自己的 UID 索引（首封新邮件到达时）。

set -euo pipefail

APPLY=0
[[ "${1:-}" == "--apply" ]] && APPLY=1
BACKUP_DIR=/root/ops-example
NGINX_STREAM=/etc/nginx/stream.conf.d/mail.conf
OLD_SERVICES="simplemail-smtp simplemail-client simplemail-web"

say() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
run() { if (( APPLY )); then "$@"; else printf 'DRY: %s\n' "$*"; fi; }

say "=== 停止 rustmail ==="
if (( APPLY )); then
  systemctl disable --now rustmail 2>/dev/null || true
else
  echo "DRY: systemctl disable --now rustmail"
fi

if [[ -f $BACKUP_DIR/mail-stream.conf.disabled ]]; then
  say "=== 恢复 nginx 邮件 stream 段（从 disabled）==="
  run cp -a "$BACKUP_DIR/mail-stream.conf.disabled" "$NGINX_STREAM"
  if (( APPLY )); then
    nginx -t && systemctl reload nginx
  fi
elif [[ -f $BACKUP_DIR/mail-stream.conf.bak ]]; then
  say "=== 恢复 nginx 邮件 stream 段（从 bak）==="
  run cp -a "$BACKUP_DIR/mail-stream.conf.bak" "$NGINX_STREAM"
  if (( APPLY )); then
    nginx -t && systemctl reload nginx
  fi
else
  say "WARN: 找不到 nginx stream 备份，跳过（请手工确认 $NGINX_STREAM）"
fi

say "=== 启动旧服务 ==="
if (( APPLY )); then
  # 演练环境可能没有旧 unit：容忍失败，最后统一检查
  systemctl enable --now $OLD_SERVICES 2>/dev/null || true
  sleep 3
  if systemctl is-active --quiet simplemail-smtp 2>/dev/null; then
    say "simplemail-smtp 已恢复"
  else
    say "WARN: simplemail-smtp 未起来（若本机本就没有旧服务可忽略）"
  fi
else
  echo "DRY: systemctl enable --now $OLD_SERVICES"
fi

say "=== 回滚完成（数据：Maildir 兼容，无需迁移）==="
