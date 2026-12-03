#!/usr/bin/env bash
# 一键上线（在 VPS 上以 root 执行）
#
#   ./go-live.sh preflight      # 只检查，不改任何东西
#   ./go-live.sh install        # 装用户/目录/二进制/配置/证书/DKIM 密钥
#   ./go-live.sh accounts       # 从旧库导入账号 + 创建面板管理员
#   ./go-live.sh switch         # 调 cutover.sh --apply 完成切换
#   ./go-live.sh verify         # 生产端口 E2E
#   ./go-live.sh all --apply    # 依次执行 install/accounts/switch/verify
#
# 默认 dry-run（只打印动作）；真正执行需要 --apply（`preflight`/`verify` 除外）。
# 环境变量：
#   ADMIN_PASSWORD   面板管理员 admin 的初始密码（accounts 阶段必需，交互输入亦可）
#   TEST_RCPT        切换后自测收件人（默认 alice@example.com）
#   BIN              要安装的二进制（默认仓库 target/release/rustmail）
#   CERT_SRC/KEY_SRC 现有证书（默认 /etc/nginx/cert/mail.example.com.{pem,key}）

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${BIN:-$ROOT/target/release/rustmail}"
CONF_SRC="$ROOT/deploy/production/config.toml"
CONF_DST=/etc/rustmail/config.toml
CERT_SRC="${CERT_SRC:-/etc/nginx/cert/mail.example.com.pem}"
KEY_SRC="${KEY_SRC:-/etc/nginx/cert/mail.example.com.key}"
OLD_DB="${OLD_DB:-/var/lib/legacy-mail/simplemail.db}"
TEST_RCPT="${TEST_RCPT:-alice@example.com}"
DOMAIN="${DOMAIN:-example.com}"
APPLY=0
for arg in "$@"; do [[ "$arg" == "--apply" ]] && APPLY=1; done
ACTION="${1:-preflight}"

say() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
run() { if (( APPLY )); then "$@"; else printf 'DRY: %s\n' "$*"; fi; }
need_apply() { (( APPLY )) || say "(dry-run：加 --apply 才真正执行)"; }

preflight() {
  say "=== 前置检查 ==="
  local ok=1
  [[ $EUID -eq 0 ]] || { say "FAIL 需要 root"; ok=0; }
  [[ -x $BIN ]] || { say "FAIL 缺少二进制 $BIN（先 cargo build --release）"; ok=0; }
  [[ -f $CONF_SRC ]] || { say "FAIL 缺少配置模板 $CONF_SRC"; ok=0; }
  [[ -f $CERT_SRC && -f $KEY_SRC ]] || { say "FAIL 缺少现有证书 $CERT_SRC / $KEY_SRC"; ok=0; }
  if [[ -f $OLD_DB ]]; then
    local n
    n=$(sqlite3 "$OLD_DB" "SELECT count(*) FROM users;" 2>/dev/null || echo 0)
    say "旧账号库: $OLD_DB（$n 个账号）"
  else
    say "WARN 未发现旧账号库 $OLD_DB（将跳过账号导入）"
  fi
  say "磁盘: $(df -h / | awk 'NR==2{print $4" 可用"}')"
  say "内存: $(free -m | awk 'NR==2{print $2" MB"}')"
  # 端口现状（预期被 nginx/simplemail 占用）
  ss -ltn | awk '{print $4}' | grep -E ':(25|587|465|993|995)$' | sort -u | tr '\n' ' ' || true; echo
  (( ok )) || { say "FAIL 前置检查未通过"; exit 1; }
  say "前置检查通过"
}

install_all() {
  say "=== 安装用户与目录 ==="
  if ! id rustmail >/dev/null 2>&1; then
    run useradd --system --user-group --no-create-home --shell /usr/sbin/nologin rustmail
  fi
  run install -d -o rustmail -g rustmail -m 0700 /var/lib/rustmail /var/spool/rustmail
  run install -d -o rustmail -g rustmail -m 0755 /var/mail
  run install -d -o root -g rustmail -m 0750 /etc/rustmail /etc/rustmail/tls /etc/rustmail/dkim

  say "=== 安装二进制 ==="
  run install -d -m 0755 /opt/rustmail/bin
  run install -m 0755 "$BIN" /opt/rustmail/bin/rustmail

  say "=== 安装配置 ==="
  run install -m 0640 -o root -g rustmail "$CONF_SRC" "$CONF_DST"

  say "=== 复用现有证书 ==="
  run install -m 0640 -o root -g rustmail "$CERT_SRC" /etc/rustmail/tls/cert.pem
  run install -m 0640 -o root -g rustmail "$KEY_SRC" /etc/rustmail/tls/key.pem

  say "=== 生成 DKIM 密钥（两域共用）==="
  if [[ ! -f /etc/rustmail/dkim/example.com.default.pem ]]; then
    if (( APPLY )); then
      openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
        -out /etc/rustmail/dkim/example.com.default.pem
      # 服务以 rustmail 运行；私钥必须 0600（二进制会拒绝更宽松的权限）
      chown rustmail:rustmail /etc/rustmail/dkim/example.com.default.pem
      chmod 0600 /etc/rustmail/dkim/example.com.default.pem
    else
      echo "DRY: openssl genpkey ... /etc/rustmail/dkim/example.com.default.pem"
    fi
  fi

  # 已有密钥时也校正权限（幂等）
  if (( APPLY )) && [[ -f /etc/rustmail/dkim/example.com.default.pem ]]; then
    chown rustmail:rustmail /etc/rustmail/dkim/example.com.default.pem
    chmod 0600 /etc/rustmail/dkim/example.com.default.pem
  fi

  say "=== systemd 单元 ==="
  run install -m 0644 "$ROOT/deploy/rustmail.service" /etc/systemd/system/rustmail.service
  if (( APPLY )); then systemctl daemon-reload; fi

  say "=== 配置校验 ==="
  if (( APPLY )); then
    /opt/rustmail/bin/rustmail --config "$CONF_DST" --check-config >/dev/null \
      || { say "FAIL 配置校验失败"; exit 1; }
    say "配置校验通过"
  else
    echo "DRY: rustmail --check-config"
  fi
}

accounts() {
  say "=== 导入旧账号（保留密码）==="
  if [[ -f $OLD_DB ]]; then
    run /opt/rustmail/bin/rustmail user import "$OLD_DB" --config "$CONF_DST"
  else
    say "跳过（无旧库）"
  fi
  say "=== 创建面板管理员 ==="
  if (( APPLY )) && sqlite3 /var/lib/rustmail/rustmail.db \
      "SELECT 1 FROM users WHERE username='admin';" 2>/dev/null | grep -q 1; then
    say "admin 已存在，跳过"
    return 0
  fi
  local pw="${ADMIN_PASSWORD:-}"
  if [[ -z $pw ]]; then
    if (( APPLY )); then
      read -r -s -p "请输入 admin 初始密码: " pw; echo
    else
      pw="<interactive>"
    fi
  fi
  run /opt/rustmail/bin/rustmail user add admin --password "$pw" --admin --config "$CONF_DST"

  # 账号操作以 root 执行会生成 root 属主的 SQLite 文件，服务（rustmail）无法写 → 必须改回
  run chown -R rustmail:rustmail /var/lib/rustmail /var/spool/rustmail /var/mail
}

switch_all() {
  say "=== 切换（cutover.sh --apply）==="
  if (( APPLY )); then
    CUTOVER_TEST_RCPT="$TEST_RCPT" "$ROOT/deploy/cutover.sh" --apply
  else
    CUTOVER_TEST_RCPT="$TEST_RCPT" "$ROOT/deploy/cutover.sh"
  fi
}

verify_all() {
  say "=== 生产端口 E2E ==="
  local e2e="$ROOT/tests/e2e/protocol_e2e.py"
  local pw="${ADMIN_PASSWORD:-}"
  if [[ -z $pw ]]; then
    if (( APPLY )); then
      read -r -s -p "请输入 admin 密码用于 E2E 认证: " pw; echo
    else
      pw="<interactive>"
    fi
  fi
  if (( APPLY )); then
    E2E_SMTP_PORT=25 E2E_SUBMISSION_PORT=587 E2E_SUBMISSIONS_PORT=465 \
    E2E_IMAPS_PORT=993 E2E_POP3S_PORT=995 \
    E2E_AUTH_USER=admin E2E_AUTH_PASS="$pw" E2E_ADMIN_ADDR="admin@${DOMAIN}" \
    E2E_INBOUND_FROM="cutover-check@localhost" \
      python3 "$e2e"
  else
    echo "DRY: E2E_SMTP_PORT=25 ... python3 $e2e（需先切换）"
  fi
}

case "$ACTION" in
  preflight) preflight ;;
  install)   need_apply; preflight; install_all ;;
  accounts)  need_apply; accounts ;;
  switch)    need_apply; switch_all ;;
  verify)    verify_all ;;
  all)       need_apply; preflight; install_all; accounts; switch_all; verify_all ;;
  *) echo "用法: $0 {preflight|install|accounts|switch|verify|all} [--apply]" >&2; exit 2 ;;
esac
