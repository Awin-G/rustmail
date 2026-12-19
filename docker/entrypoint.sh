#!/bin/sh
# rustmail 容器入口脚本（POSIX sh；镜像内以非 root 用户 rustmail 运行）
#
# 用法：
#   serve（默认）              首次运行按环境变量自动初始化（仅当配置缺失且设置了 RUSTMAIL_DOMAIN），
#                              然后 exec rustmail
#   init                       生成/补齐配置、TLS 证书、每域 DKIM 密钥、管理员账号，打印 DNS 清单后退出；
#                              可重复执行（幂等）：已有配置/密钥/账号不会被覆盖
#   rustmail <args...>        直接执行 rustmail 二进制（如 user add / user list / user passwd / --check-config）
#   user|alias <args...>      同上，可省略 `rustmail` 前缀（等价于 rustmail user ...）
#   -h|--help                 显示本帮助
#   sh|bash|其它可执行文件     直接 exec（调试用）
#
# 安全约定：
#   - 管理员密码只经 stdin 传给 `rustmail user add`，不出现在命令行参数（ps 不可见）、不写入日志；
#   - 随机密码在显式 `init` 时只向终端打印一次；自动初始化（服务启动）时只写入 0600 文件
#     /var/lib/rustmail/initial-admin-password，日志里只有文件路径；
#   - RUSTMAIL_ADMIN_PASSWORD / RUSTMAIL_ADMIN_PASSWORD_FILE / /run/secrets/rustmail_admin_password
#     任一提供时使用提供值（不打印），否则随机生成。
#
# 本脚本只用 POSIX sh + 镜像内工具（openssl、coreutils、sed/awk/grep、rustmail）；详见
# docs/deployment/docker.md。
set -eu

LC_ALL=C
export LC_ALL

RUSTMAIL_BIN="/usr/local/bin/rustmail"
CONFIG_DIR="/etc/rustmail"
CONFIG_FILE="$CONFIG_DIR/config.toml"
TLS_DIR="$CONFIG_DIR/tls"
DKIM_DIR="$CONFIG_DIR/dkim"
DATA_DIR="/var/lib/rustmail"
SPOOL_DIR="/var/spool/rustmail"
MAILDIR_BASE="/var/mail"
TEMPLATE="/usr/local/share/rustmail/config.toml.tmpl"
CERT_SRC_DIR="${RUSTMAIL_CERTS_DIR:-/run/rustmail-certs}"
SECRET_FILE="/run/secrets/rustmail_admin_password"

log()  { printf '[rustmail] %s\n' "$*"; }
warn() { printf '[rustmail] 警告: %s\n' "$*" >&2; }
die()  { printf '[rustmail] 错误: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
rustmail 容器入口

用法:
  docker compose up -d                      启动（配置缺失且设置了 RUSTMAIL_DOMAIN 时自动初始化）
  docker compose run --rm rustmail init     首次初始化（推荐；打印一次管理员密码与 DNS 清单）
  docker compose run --rm rustmail init     已初始化后再次运行：幂等补齐证书/DKIM/管理员，不覆盖已有内容
  docker compose run --rm rustmail user add <名> --admin [--password <密码>]
  docker compose run --rm rustmail user list
  docker compose run --rm rustmail rustmail --check-config --check-paths
  docker compose exec rustmail rustmail user passwd <名>    （exec 不经过入口脚本，需写完整二进制名）
  docker compose exec rustmail sh                           （调试 shell）

首次初始化环境变量（可写在 .env，或用 docker compose run -e 传入）:
  RUSTMAIL_DOMAIN          必填，主邮件域，如 example.com
  RUSTMAIL_HOSTNAME        邮件主机名/MX 目标，默认 mail.<RUSTMAIL_DOMAIN>
  RUSTMAIL_EXTRA_DOMAINS   可选，逗号分隔的额外收件域
  RUSTMAIL_TLS             selfsigned（默认，仅测试）| existing（从 docker/certs/ 导入）
  RUSTMAIL_TLS_CERT        existing 模式：容器内证书路径（默认 /run/rustmail-certs/fullchain.pem）
  RUSTMAIL_TLS_KEY         existing 模式：容器内私钥路径（默认 /run/rustmail-certs/privkey.pem）
  RUSTMAIL_ADMIN_USER      管理员用户名，默认 admin
  RUSTMAIL_ADMIN_PASSWORD  管理员密码（8..=128 字节）；未提供时随机生成
  RUSTMAIL_ADMIN_PASSWORD_FILE  从文件读管理员密码（优先级低于 RUSTMAIL_ADMIN_PASSWORD）
  RUSTMAIL_DKIM_SELECTOR   DKIM selector，默认 default
  RUSTMAIL_PUBLIC_IP       DNS 清单里 A 记录显示的 IPv4（默认占位符）
  RUSTMAIL_LOG             rustmail 日志级别，默认 info

示例:
  cp docker/env.example .env && ${EDITOR:-vi} .env
  docker compose run --rm rustmail init
  docker compose up -d
EOF
}

# ---------------------------------------------------------------------------
# 参数校验辅助
# ---------------------------------------------------------------------------

# 规范化（小写）并校验域名；成功时把结果打印到 stdout，失败返回 1。
normalize_domain() {
    _nd="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
    printf '%s' "$_nd" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' || return 1
    printf '%s' "$_nd"
}

validate_username() {
    _u="$1"
    [ -n "$_u" ] || return 1
    _len="$(printf '%s' "$_u" | wc -c | tr -d ' ')"
    [ "$_len" -le 64 ] || return 1
    case "$_u" in
        .* | *..* | *[!a-z0-9._-]*) return 1 ;;
    esac
    return 0
}

validate_selector() {
    case "$1" in
        '' | *[!A-Za-z0-9._-]*) return 1 ;;
    esac
    return 0
}

# 追加去重到全局 DOMAINS（空格分隔）
add_domain() {
    case " $DOMAINS " in
        *" $1 "*) ;;
        *) DOMAINS="${DOMAINS:+$DOMAINS }$1" ;;
    esac
}

# 追加去重到全局 SAN（逗号分隔的 DNS:<name>）
san_add() {
    case ",$SAN," in
        *",DNS:$1,"*) ;;
        *) SAN="${SAN:+$SAN,}DNS:$1" ;;
    esac
}

# ---------------------------------------------------------------------------
# 目录与配置解析
# ---------------------------------------------------------------------------

ensure_layout() {
    for _d in "$CONFIG_DIR" "$TLS_DIR" "$DKIM_DIR" "$DATA_DIR" "$SPOOL_DIR" "$MAILDIR_BASE"; do
        if [ ! -d "$_d" ]; then
            mkdir -p "$_d" 2>/dev/null || die "无法创建目录 $_d（卷权限/属主不匹配？）"
        fi
    done
    for _d in "$CONFIG_DIR" "$TLS_DIR" "$DKIM_DIR" "$DATA_DIR" "$SPOOL_DIR" "$MAILDIR_BASE"; do
        if [ ! -w "$_d" ]; then
            die "目录不可写: $_d（当前 uid=$(id -u)；命名卷首次使用会继承镜像属主 999:999，bind mount 需手工 chown 999:999）"
        fi
    done
}

# 从 config.toml 读取 `key = "value"` 的第一个匹配（仅用于 init 幂等时的信息回读）
config_string() {
    sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$CONFIG_FILE" | head -n 1
}

config_domains() {
    sed -n 's/^[[:space:]]*domains[[:space:]]*=[[:space:]]*\[\(.*\)\].*/\1/p' "$CONFIG_FILE" \
        | head -n 1 \
        | tr ',' '\n' \
        | sed 's/"//g; s/^[[:space:]]*//; s/[[:space:]]*$//' \
        | grep -v '^$' || true
}

# 读取 [mailauth] enabled 的值；未配置时打印 false（与程序默认值一致）
config_mailauth_enabled() {
    awk '
        /^[[:space:]]*\[mailauth\][[:space:]]*$/ { inb = 1; next }
        /^[[:space:]]*\[/ { inb = 0; next }
        inb && /^[[:space:]]*enabled[[:space:]]*=[[:space:]]*true([[:space:]]|$)/ { print "true"; exit }
        inb && /^[[:space:]]*enabled[[:space:]]*=[[:space:]]*false([[:space:]]|$)/ { print "false"; exit }
    ' "$CONFIG_FILE"
}

check_config() {
    RUSTMAIL_LOG=warn "$RUSTMAIL_BIN" --config "$CONFIG_FILE" --check-config --check-paths >/dev/null \
        || die "配置校验失败: $CONFIG_FILE（详见上方错误）"
    log "配置校验通过: $CONFIG_FILE"
}

# ---------------------------------------------------------------------------
# TLS（自签 / 导入已有）
# ---------------------------------------------------------------------------

build_san() {
    SAN=""
    san_add "$HOSTNAME_MAIL"
    for _d in $DOMAINS; do
        san_add "$_d"
        san_add "mta-sts.$_d"
    done
    san_add "mta-sts.$HOSTNAME_MAIL"
}

generate_selfsigned() {
    build_san
    log "生成自签证书（CN=$HOSTNAME_MAIL，SAN=$SAN，仅测试用）..."
    _key="$TLS_DIR/.privkey.tmp.$$"
    _crt="$TLS_DIR/.fullchain.tmp.$$"
    _days="${RUSTMAIL_TLS_DAYS:-365}"
    case "$_days" in
        '' | *[!0-9]*) die "RUSTMAIL_TLS_DAYS 必须是正整数: $_days" ;;
    esac
    if ! ( umask 077; openssl req -x509 -newkey rsa:2048 -nodes -days "$_days" \
            -subj "/CN=$HOSTNAME_MAIL" -addext "subjectAltName=$SAN" \
            -keyout "$_key" -out "$_crt" ) >/dev/null 2>&1; then
        rm -f "$_key" "$_crt"
        die "自签证书生成失败（检查 openssl 与 /etc/rustmail/tls 写权限）"
    fi
    chmod 0600 "$_key"
    chmod 0644 "$_crt"
    mv -f "$_key" "$TLS_DIR/privkey.pem"
    mv -f "$_crt" "$TLS_DIR/fullchain.pem"
    log "自签证书已写入 $TLS_DIR/{fullchain.pem,privkey.pem}（有效期 ${_days} 天）"
}

install_existing_tls() {
    _cert_src="${RUSTMAIL_TLS_CERT:-$CERT_SRC_DIR/fullchain.pem}"
    _key_src="${RUSTMAIL_TLS_KEY:-$CERT_SRC_DIR/privkey.pem}"
    _cert_dst="$TLS_DIR/fullchain.pem"
    _key_dst="$TLS_DIR/privkey.pem"
    if [ -f "$_cert_src" ] && [ -f "$_key_src" ]; then
        log "导入已有证书: 证书=$_cert_src 私钥=$_key_src"
        cp -f "$_cert_src" "$TLS_DIR/.fullchain.tmp.$$" || die "复制证书失败: $_cert_src"
        cp -f "$_key_src" "$TLS_DIR/.privkey.tmp.$$" || die "复制私钥失败: $_key_src"
        chmod 0644 "$TLS_DIR/.fullchain.tmp.$$"
        chmod 0600 "$TLS_DIR/.privkey.tmp.$$"
        mv -f "$TLS_DIR/.fullchain.tmp.$$" "$_cert_dst"
        mv -f "$TLS_DIR/.privkey.tmp.$$" "$_key_dst"
    elif [ -f "$_cert_dst" ] && [ -f "$_key_dst" ]; then
        log "使用 $TLS_DIR 中已有的证书（$CERT_SRC_DIR 下未找到新证书）"
    else
        die "RUSTMAIL_TLS=existing，但找不到证书/私钥。请把 fullchain.pem 与 privkey.pem 放到宿主机 ./docker/certs/（容器内 $CERT_SRC_DIR），或用 RUSTMAIL_TLS_CERT / RUSTMAIL_TLS_KEY 指定容器内路径"
    fi

    openssl x509 -in "$_cert_dst" -noout >/dev/null 2>&1 || die "证书不是有效的 X.509 PEM: $_cert_dst"
    openssl pkey -in "$_key_dst" -noout >/dev/null 2>&1 || die "私钥不是有效的 PEM: $_key_dst"

    _cert_pub="$(openssl x509 -in "$_cert_dst" -noout -pubkey 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1 || true)"
    _key_pub="$(openssl pkey -in "$_key_dst" -pubout -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1 || true)"
    if [ -z "$_cert_pub" ] || [ "$_cert_pub" != "$_key_pub" ]; then
        die "证书与私钥不匹配（公钥指纹不一致）: $_cert_dst / $_key_dst"
    fi
    if ! openssl x509 -in "$_cert_dst" -noout -checkend 0 >/dev/null 2>&1; then
        warn "证书已过期: $_cert_dst（客户端会拒绝；请更新后重跑 init）"
    fi
    if ! openssl x509 -in "$_cert_dst" -noout -ext subjectAltName 2>/dev/null | grep -q "DNS:$HOSTNAME_MAIL"; then
        warn "证书 SAN 未直接包含 $HOSTNAME_MAIL（通配符证书可忽略；否则客户端会报证书不匹配）"
    fi
    log "证书有效期至: $(openssl x509 -in "$_cert_dst" -noout -enddate 2>/dev/null | cut -d= -f2-)"
}

ensure_tls() {
    _mode="${RUSTMAIL_TLS:-selfsigned}"
    case "$_mode" in
        selfsigned | "")
            if [ -f "$TLS_DIR/fullchain.pem" ] && [ -f "$TLS_DIR/privkey.pem" ]; then
                log "复用已有 TLS 证书: $TLS_DIR/{fullchain.pem,privkey.pem}"
            else
                generate_selfsigned
            fi
            ;;
        existing)
            install_existing_tls
            ;;
        *)
            die "RUSTMAIL_TLS 只支持 selfsigned 或 existing（收到: $_mode）"
            ;;
    esac
}

# ---------------------------------------------------------------------------
# DKIM 密钥
# ---------------------------------------------------------------------------

ensure_dkim_keys() {
    validate_selector "$DKIM_SELECTOR" || die "RUSTMAIL_DKIM_SELECTOR 只允许字母、数字与 . _ -: $DKIM_SELECTOR"
    for _d in $DOMAINS; do
        _p="$DKIM_DIR/$_d.$DKIM_SELECTOR.pem"
        if [ -f "$_p" ]; then
            log "复用已有 DKIM 密钥: $_p"
            continue
        fi
        log "生成 DKIM 密钥（RSA-2048）: $_p"
        _tmp="$DKIM_DIR/.dkim.tmp.$$"
        if ! ( umask 077; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$_tmp" ) >/dev/null 2>&1; then
            rm -f "$_tmp"
            die "生成 DKIM 密钥失败: $_d"
        fi
        chmod 0600 "$_tmp"
        mv -f "$_tmp" "$_p"
    done
}

# ---------------------------------------------------------------------------
# 配置渲染（仅在配置不存在时；已存在的配置永不覆盖）
# ---------------------------------------------------------------------------

render_config() {
    _domains_toml=""
    for _d in $DOMAINS; do
        if [ -z "$_domains_toml" ]; then
            _domains_toml="\"$_d\""
        else
            _domains_toml="$_domains_toml, \"$_d\""
        fi
    done

    _dkim_blocks=""
    if [ "$MAILAUTH_ENABLED" = "true" ]; then
        for _d in $DOMAINS; do
            _dkim_blocks="${_dkim_blocks}[[mailauth.dkim_keys]]
domain = \"$_d\"
selector = \"$DKIM_SELECTOR\"
private_key_path = \"$DKIM_DIR/$_d.$DKIM_SELECTOR.pem\"

"
        done
    fi
    # 模板中 @@DKIM_KEYS@@ 独占一行；未启用 mailauth 时替换为空行 + 注释
    if [ -z "$_dkim_blocks" ]; then
        _dkim_blocks="# （未启用 [mailauth]，未生成 DKIM 密钥）"
    fi

    [ -f "$TEMPLATE" ] || die "找不到配置模板: $TEMPLATE"

    _tmp="$CONFIG_DIR/.config.toml.tmp.$$"
    if ! RUSTMAIL_TPL_HOSTNAME="$HOSTNAME_MAIL" \
        RUSTMAIL_TPL_DOMAINS="$_domains_toml" \
        RUSTMAIL_TPL_DKIM="$_dkim_blocks" \
        RUSTMAIL_TPL_ADMIN="$ADMIN_USER" \
        awk '
            {
                line = $0
                gsub(/@@HOSTNAME@@/, ENVIRON["RUSTMAIL_TPL_HOSTNAME"], line)
                gsub(/@@DOMAINS@@/, ENVIRON["RUSTMAIL_TPL_DOMAINS"], line)
                gsub(/@@ADMIN_ACCOUNT@@/, ENVIRON["RUSTMAIL_TPL_ADMIN"], line)
                gsub(/@@DKIM_KEYS@@/, ENVIRON["RUSTMAIL_TPL_DKIM"], line)
                print line
            }
        ' "$TEMPLATE" >"$_tmp"; then
        rm -f "$_tmp"
        die "渲染配置失败: $TEMPLATE"
    fi
    chmod 0600 "$_tmp"
    mv -f "$_tmp" "$CONFIG_FILE"
    log "配置已生成: $CONFIG_FILE（0600）"
}

# ---------------------------------------------------------------------------
# 管理员账号
# ---------------------------------------------------------------------------

user_exists() {
    RUSTMAIL_LOG=warn "$RUSTMAIL_BIN" user list --config "$CONFIG_FILE" 2>/dev/null \
        | awk -F '\t' -v u="$1" '$1 == u { found = 1 } END { exit(found ? 0 : 1) }'
}

any_users() {
    [ -n "$(RUSTMAIL_LOG=warn "$RUSTMAIL_BIN" user list --config "$CONFIG_FILE" 2>/dev/null)" ]
}

# 账号创建：密码只经 stdin 传入 `rustmail user add`；不写命令行、不写日志。
ensure_admin() {
    _auto="$1"
    _source=""
    if [ -n "${RUSTMAIL_ADMIN_PASSWORD:-}" ]; then
        _source="env"
    elif [ -n "${RUSTMAIL_ADMIN_PASSWORD_FILE:-}" ]; then
        _source="file"
    elif [ -r "$SECRET_FILE" ]; then
        _source="secret"
    fi

    if user_exists "$ADMIN_USER"; then
        log "管理员账号已存在，跳过创建: $ADMIN_USER"
        log "改密请执行: docker compose exec rustmail rustmail user passwd $ADMIN_USER（按提示输入新密码）"
        return 0
    fi

    if [ -z "$_source" ] && [ "$_auto" != "1" ] && [ "$CONFIG_EXISTED" = "1" ] && any_users; then
        log "现有配置中已有账号，且未提供 RUSTMAIL_ADMIN_PASSWORD*，不自动创建管理员 $ADMIN_USER"
        log "如需新建管理员: docker compose run --rm -e RUSTMAIL_ADMIN_PASSWORD=... rustmail init"
        log "或交互式: docker compose run --rm rustmail user add $ADMIN_USER --admin"
        return 0
    fi

    _pw=""
    _random=0
    case "$_source" in
        env)
            _pw="$RUSTMAIL_ADMIN_PASSWORD"
            ;;
        file)
            [ -r "$RUSTMAIL_ADMIN_PASSWORD_FILE" ] || die "无法读取 RUSTMAIL_ADMIN_PASSWORD_FILE: $RUSTMAIL_ADMIN_PASSWORD_FILE"
            _pw="$(cat "$RUSTMAIL_ADMIN_PASSWORD_FILE")"
            ;;
        secret)
            _pw="$(cat "$SECRET_FILE")"
            ;;
        *)
            _pw="$(openssl rand -hex 12)"
            _random=1
            ;;
    esac
    [ -n "$_pw" ] || die "管理员密码为空（检查 RUSTMAIL_ADMIN_PASSWORD / 密码文件）"
    _pwlen="$(printf '%s' "$_pw" | wc -c | tr -d ' ')"
    if [ "$_pwlen" -lt 8 ] || [ "$_pwlen" -gt 128 ]; then
        die "管理员密码长度必须为 8..=128 字节（当前 ${_pwlen} 字节；密码来自环境变量/文件，未打印）"
    fi

    if ! printf '%s\n' "$_pw" | RUSTMAIL_LOG=warn "$RUSTMAIL_BIN" user add "$ADMIN_USER" --admin --config "$CONFIG_FILE" >/dev/null; then
        die "创建管理员账号失败: $ADMIN_USER（详见上方错误）"
    fi

    if [ "$_random" = "0" ]; then
        log "已创建管理员账号 $ADMIN_USER（密码来自 $_source，未打印）"
        return 0
    fi

    if [ "$_auto" = "1" ]; then
        # 服务启动日志会被 docker logs 持久保存：随机密码不打印到日志，只写 0600 文件
        _pwfile="$DATA_DIR/initial-admin-password"
        ( umask 077; printf '%s\n' "$_pw" >"$_pwfile" )
        chmod 0600 "$_pwfile"
        log "已创建管理员账号 $ADMIN_USER；随机密码未打印到日志，已写入容器内 $_pwfile（0600）"
        log "查看: docker compose exec rustmail cat $_pwfile"
        log "查看后请删除: docker compose exec rustmail rm -f $_pwfile"
    else
        # 显式 init：只向当前终端打印一次，不落盘、不写日志
        printf '\n'
        printf '============================================================\n'
        printf ' 管理员账号: %s\n' "$ADMIN_USER"
        printf ' 初始密码（只显示这一次，请立即保存）: %s\n' "$_pw"
        printf '============================================================\n\n'
    fi
}

# ---------------------------------------------------------------------------
# DNS 清单
# ---------------------------------------------------------------------------

print_dns_checklist() {
    _auto="$1"
    _ip4="${RUSTMAIL_PUBLIC_IP:-<服务器公网 IPv4>}"
    _first=""
    for _d in $USER_DOMAINS; do
        _first="$_d"
        break
    done
    [ -n "$_first" ] || _first="$HOSTNAME_MAIL"

    printf '\n'
    printf '================================================================================\n'
    printf ' DNS 配置清单（照抄到域名服务商；主域 %s，主机名 %s）\n' "$_first" "$HOSTNAME_MAIL"
    printf '================================================================================\n'
    printf '  %-6s %-44s %s\n' "类型" "主机名" "值"
    printf '  %-6s %-44s %s\n' "A" "$HOSTNAME_MAIL" "$_ip4"
    for _d in $USER_DOMAINS; do
        printf '  %-6s %-44s %s\n' "MX" "$_d" "10 $HOSTNAME_MAIL."
        printf '  %-6s %-44s %s\n' "TXT" "$_d" "\"v=spf1 mx -all\""
    done
    if [ "$MAILAUTH_ENABLED" = "true" ]; then
        for _d in $USER_DOMAINS; do
            _key="$DKIM_DIR/$_d.$DKIM_SELECTOR.pem"
            if [ -f "$_key" ]; then
                _pub="$(openssl pkey -in "$_key" -pubout -outform DER 2>/dev/null | openssl base64 -A 2>/dev/null || true)"
                if [ -n "$_pub" ]; then
                    printf '  %-6s %-44s %s\n' "TXT" "$DKIM_SELECTOR._domainkey.$_d" "\"v=DKIM1; k=rsa; p=$_pub\""
                else
                    warn "无法从 $_key 计算 DKIM 公钥，跳过该条 DNS 记录"
                fi
            else
                warn "DKIM 私钥不存在，跳过 DNS 记录: $_key"
            fi
        done
    fi
    for _d in $USER_DOMAINS; do
        printf '  %-6s %-44s %s\n' "TXT" "_dmarc.$_d" "\"v=DMARC1; p=none; rua=mailto:postmaster@$_d\""
    done
    printf '\n'

    log "记录的用途与验证："
    printf '  A    %s -> %s：MX 目标、客户端连接地址、面板地址\n' "$HOSTNAME_MAIL" "$_ip4"
    printf '  MX   <域> -> 10 %s.：声明入站邮件投递到这台服务器（末尾的点是 FQDN）\n' "$HOSTNAME_MAIL"
    printf '  TXT  SPF：声明本域发信主机就是 MX 指向的服务器\n'
    if [ "$MAILAUTH_ENABLED" = "true" ]; then
        printf '  TXT  DKIM：发布出站签名公钥（selector=%s）；私钥在容器 /etc/rustmail/dkim/ 卷内\n' "$DKIM_SELECTOR"
    else
        printf '  （[mailauth] enabled = false：未启用 DKIM 签名/校验，因此没有 DKIM 记录）\n'
    fi
    printf '  TXT  DMARC：先 p=none 观察，再按需收紧\n'
    printf '  PTR（反向解析）必须到 VPS/云厂商控制台设置：%s -> %s\n' "$_ip4" "$HOSTNAME_MAIL"
    printf '  云厂商可能默认封 25 出站：需提交工单解封，否则外发全部失败\n'
    printf '  （可选）MTA-STS / TLS-RPT：需先启用 [mta_sts] 并配置 _mta-sts / mta-sts.<域> 记录，默认未开启\n'
    printf '\n'

    log "DNS 生效后可用 dig 验证："
    printf '  dig +short A %s\n' "$HOSTNAME_MAIL"
    printf '  dig +short MX %s\n' "$_first"
    printf '  dig +short TXT %s\n' "$_first"
    if [ "$MAILAUTH_ENABLED" = "true" ]; then
        printf '  dig +short TXT %s._domainkey.%s\n' "$DKIM_SELECTOR" "$_first"
    fi
    printf '  dig +short TXT _dmarc.%s\n' "$_first"
    printf '\n'

    if [ "${RUSTMAIL_TLS:-selfsigned}" = "existing" ]; then
        _tls_note="已导入的证书（客户端需信任该证书）"
    else
        _tls_note="自签证书（仅测试；浏览器/客户端会提示不受信任，生产请换可信证书）"
    fi
    log "面板与客户端入口（TLS：$_tls_note）："
    printf '  面板     https://%s/    （443，由 compose 的 panel/nginx 反代到容器内 127.0.0.1:8443）\n' "$HOSTNAME_MAIL"
    printf '  收信     IMAPS %s:993 / POP3S %s:995\n' "$HOSTNAME_MAIL" "$HOSTNAME_MAIL"
    printf '  发信     SMTPS %s:465 或 SMTP %s:587（STARTTLS）\n' "$HOSTNAME_MAIL" "$HOSTNAME_MAIL"
    printf '\n'

    if [ "$_auto" = "1" ]; then
        log "初始化完成，继续启动服务..."
    else
        log "下一步：docker compose up -d（然后 docker compose ps 确认 rustmail 与 panel 均为 healthy）"
        log "首次登录面板后请修改管理员密码：docker compose exec rustmail rustmail user passwd $ADMIN_USER"
    fi
}

# ---------------------------------------------------------------------------
# init / serve
# ---------------------------------------------------------------------------

do_init() {
    _auto="${RUSTMAIL_INIT_AUTO:-0}"
    ensure_layout

    CONFIG_EXISTED=0
    if [ -f "$CONFIG_FILE" ]; then
        CONFIG_EXISTED=1
        log "发现已有配置，保留不覆盖: $CONFIG_FILE（要重新生成请先清空 rustmail-config 卷）"
        HOSTNAME_MAIL="$(config_string hostname)"
        [ -n "$HOSTNAME_MAIL" ] || die "无法从 $CONFIG_FILE 解析 hostname（配置是否被手工改坏？）"
        DOMAINS="$(config_domains | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
        [ -n "$DOMAINS" ] || die "无法从 $CONFIG_FILE 解析 domains"
        MAILAUTH_ENABLED="$(config_mailauth_enabled)"
        [ -n "$MAILAUTH_ENABLED" ] || MAILAUTH_ENABLED=false
        log "配置回读: hostname=$HOSTNAME_MAIL domains=[$DOMAINS] mailauth=$MAILAUTH_ENABLED"
    else
        _raw_domain="${RUSTMAIL_DOMAIN:-}"
        [ -n "$_raw_domain" ] || die "未设置 RUSTMAIL_DOMAIN，且 $CONFIG_FILE 不存在。请在 .env 中设置 RUSTMAIL_DOMAIN=example.com 后重试（详见 docs/deployment/docker.md）"
        DOMAIN="$(normalize_domain "$_raw_domain")" || die "RUSTMAIL_DOMAIN 不是合法域名: $_raw_domain（示例 example.com，不能带协议/路径/空格）"
        if [ -n "${RUSTMAIL_HOSTNAME:-}" ]; then
            HOSTNAME_MAIL="$(normalize_domain "$RUSTMAIL_HOSTNAME")" || die "RUSTMAIL_HOSTNAME 不是合法域名: $RUSTMAIL_HOSTNAME"
        else
            HOSTNAME_MAIL="mail.$DOMAIN"
        fi
        DOMAINS=""
        add_domain "$DOMAIN"
        add_domain "$HOSTNAME_MAIL"
        if [ -n "${RUSTMAIL_EXTRA_DOMAINS:-}" ]; then
            _extras="$(printf '%s' "$RUSTMAIL_EXTRA_DOMAINS" | tr ',' ' ')"
            for _d in $_extras; do
                [ -n "$_d" ] || continue
                _nd="$(normalize_domain "$_d")" || die "RUSTMAIL_EXTRA_DOMAINS 含非法域名: $_d"
                add_domain "$_nd"
            done
        fi
        MAILAUTH_ENABLED=true
        log "域名规划: hostname=$HOSTNAME_MAIL domains=[$DOMAINS]"
    fi

    ADMIN_USER="${RUSTMAIL_ADMIN_USER:-admin}"
    validate_username "$ADMIN_USER" || die "RUSTMAIL_ADMIN_USER 不合法: $ADMIN_USER（小写字母/数字/._-，不以 . 开头，不含 ..，≤64 字节）"
    DKIM_SELECTOR="${RUSTMAIL_DKIM_SELECTOR:-default}"

    # 用户可见的收件域：去掉仅作 MX 目标的 hostname；若只填了 hostname 则退回全部域
    USER_DOMAINS=""
    for _d in $DOMAINS; do
        if [ "$_d" = "$HOSTNAME_MAIL" ]; then
            continue
        fi
        USER_DOMAINS="${USER_DOMAINS:+$USER_DOMAINS }$_d"
    done
    if [ -z "$USER_DOMAINS" ]; then
        USER_DOMAINS="$DOMAINS"
    fi

    ensure_tls

    if [ "$MAILAUTH_ENABLED" = "true" ]; then
        ensure_dkim_keys
    else
        log "[mailauth] enabled = false：跳过 DKIM 密钥生成与 DNS DKIM 记录"
    fi

    if [ "$CONFIG_EXISTED" = "0" ]; then
        render_config
    fi

    check_config
    ensure_admin "$_auto"
    print_dns_checklist "$_auto"
}

cmd_serve() {
    if [ ! -f "$CONFIG_FILE" ]; then
        if [ -n "${RUSTMAIL_DOMAIN:-}" ]; then
            log "未发现配置且已设置 RUSTMAIL_DOMAIN=$RUSTMAIL_DOMAIN：自动执行首次初始化..."
            RUSTMAIL_INIT_AUTO=1
            do_init
            unset RUSTMAIL_INIT_AUTO || true
        else
            die "未发现配置 $CONFIG_FILE，且未设置 RUSTMAIL_DOMAIN。
首次运行二选一：
  1) 推荐：在 .env 设置 RUSTMAIL_DOMAIN 后执行 docker compose run --rm rustmail init（打印一次管理员密码与 DNS 清单）
  2) 快速：在 .env 设置 RUSTMAIL_DOMAIN=example.com 后直接 docker compose up -d（自动初始化，随机管理员密码写入数据卷 0600 文件）
详见 docs/deployment/docker.md"
        fi
    fi
    log "启动 rustmail（配置: $CONFIG_FILE）"
    exec "$RUSTMAIL_BIN" --config "$CONFIG_FILE"
}

# 直接执行 rustmail 二进制；未显式给 --config 时补上容器配置路径
exec_with_config() {
    for _a in "$@"; do
        case "$_a" in
            --config | -c) exec "$RUSTMAIL_BIN" "$@" ;;
        esac
    done
    case "${1:-}" in
        -V | --version | -h | --help) exec "$RUSTMAIL_BIN" "$@" ;;
    esac
    exec "$RUSTMAIL_BIN" "$@" --config "$CONFIG_FILE"
}

case "${1:-serve}" in
    serve)
        shift || true
        [ "$#" -eq 0 ] || die "serve 不接受额外参数: $*（要运行子命令请用 init/user/rustmail）"
        cmd_serve
        ;;
    init)
        shift || true
        [ "$#" -eq 0 ] || die "init 不接受额外参数: $*（通过环境变量配置，见 --help）"
        do_init
        ;;
    help | -h | --help)
        usage
        ;;
    rustmail)
        shift
        exec_with_config "$@"
        ;;
    user | alias)
        exec_with_config "$@"
        ;;
    -*)
        exec_with_config "$@"
        ;;
    sh | bash)
        exec "$@"
        ;;
    *)
        if command -v "$1" >/dev/null 2>&1; then
            exec "$@"
        fi
        printf '[rustmail] 错误: 未知命令: %s\n\n' "$1" >&2
        usage >&2
        exit 2
        ;;
esac
