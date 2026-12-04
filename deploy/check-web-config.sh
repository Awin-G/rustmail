#!/usr/bin/env bash
# 部署模板回归断言（安全审计 D-1）。
#
# 背景：应用（rustmail-web/src/reqctx.rs）在对端是回环地址时信任
# `X-Forwarded-For` 的**首项**。nginx 若用 `$proxy_add_x_forwarded_for` 追加入站
# XFF，外部请求自带的 `X-Forwarded-For: <任意 IP>` 会成为首项 → 绕过
# `/api/login` 的 (用户名, IP) 锁定、伪造审计 IP。生产 nginx 已改为覆盖
# `$remote_addr`，仓库模板必须保持同样的覆盖语义，否则重新部署即回归。
#
# 用法：deploy/check-web-config.sh [模板路径]
#   - 无参数：检查仓库内 deploy/nginx-web.conf
#   - 退出码 0 = 通过；1 = 模板回归；2 = 文件/参数错误
#
# 该脚本不依赖 nginx 二进制，可在 CI/发布前置步骤直接跑。

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
template="${1:-${script_dir}/nginx-web.conf}"

if [[ ! -f "$template" ]]; then
    echo "check-web-config: 模板不存在: $template" >&2
    exit 2
fi

failures=0

fail() {
    echo "check-web-config: FAIL: $*" >&2
    failures=$((failures + 1))
}

pass() {
    echo "check-web-config: OK: $*"
}

# 只看生效行（去掉整行注释与行尾注释；`#` 在 nginx 里只在行首/空白后开始注释，
# 这里模板的注释都是独立整行，简单处理即可）。
active_lines() {
    sed -e 's/[[:space:]]*#.*$//' "$template" | sed -e '/^[[:space:]]*$/d'
}

# 1) 必须存在覆盖式 XFF 指令。
if active_lines | grep -Eq '^[[:space:]]*proxy_set_header[[:space:]]+X-Forwarded-For[[:space:]]+\$remote_addr[[:space:]]*;'; then
    pass "X-Forwarded-For 覆盖为 \$remote_addr"
else
    fail "缺少 'proxy_set_header X-Forwarded-For \$remote_addr;'（应用只信 XFF 首项，必须覆盖）"
fi

# 2) 任何生效行都不得再出现追加式 XFF（审计 D-1 的回归点）。
if active_lines | grep -Fq '$proxy_add_x_forwarded_for'; then
    fail "生效配置仍使用 \$proxy_add_x_forwarded_for（会追加外部 XFF → 可伪造首项）"
else
    pass "未使用 \$proxy_add_x_forwarded_for"
fi

# 3) X-Real-IP 也必须是覆盖式，避免同类问题。
if active_lines | grep -Eq '^[[:space:]]*proxy_set_header[[:space:]]+X-Real-IP[[:space:]]+\$remote_addr[[:space:]]*;'; then
    pass "X-Real-IP 覆盖为 \$remote_addr"
else
    fail "缺少 'proxy_set_header X-Real-IP \$remote_addr;'"
fi

# 4) 管理面板仍应反代到回环地址（与 reqctx 的回环信任前提一致）。
if active_lines | grep -Eq '^[[:space:]]*proxy_pass[[:space:]]+http://127\.0\.0\.1:8443[[:space:]]*;'; then
    pass "管理面板反代到 127.0.0.1:8443"
else
    fail "管理面板 proxy_pass 不是 http://127.0.0.1:8443;"
fi

if [[ "$failures" -ne 0 ]]; then
    echo "check-web-config: $failures 项断言失败（审计 D-1 回归）" >&2
    exit 1
fi

echo "check-web-config: 全部断言通过（$template）"
