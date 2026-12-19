#!/usr/bin/env bash
# rustmail 备份 / 校验 / 恢复脚本
#
# 备份内容：
#   /etc/rustmail           配置、DKIM 私钥、TLS 证书
#   /var/lib/rustmail       rustmail.db（账号库）、admin.db（含 BYOD 私钥）等；
#                           SQLite 库用在线 `.backup`（无 sqlite3 时退回 cp 并警告）
#   /var/mail               Maildir 与每用户索引（索引库同样尽最大努力在线备份）
#   /var/spool/rustmail     可选（--include-spool；默认不备出站队列）
#
# 输出：<target>/rustmail-YYYYmmdd-HHMMSS.tar.gz 与同名 .sha256
#       target 目录 0700，归档/校验文件 0600。每次备份后自动 tar -tzf + sha256 校验。
#
# 本脚本只读业务目录、只写 target；不自动 stop/start 服务，恢复前请先停 rustmail。
# 文档：docs/deployment/backup-restore.md
#
# 常用：
#   sudo /usr/local/sbin/rustmail-backup.sh                 # 备份 + 校验 + 轮转
#   sudo /usr/local/sbin/rustmail-backup.sh --dry-run       # 演练，不落盘
#   sudo /usr/local/sbin/rustmail-backup.sh --verify        # 校验最新归档
#   sudo /usr/local/sbin/rustmail-backup.sh --verify <归档> # 校验指定归档
#   sudo /usr/local/sbin/rustmail-backup.sh --restore <归档>
#
# 退出码：0 成功；1 运行失败；2 用法错误。

set -Eeuo pipefail

PROG="${0##*/}"
ROOT="/"
TARGET=""
KEEP=7
INCLUDE_SPOOL=0
DRY_RUN=0
QUIET=0
USE_COLOR=1
FORCE=0
NO_CHECKSUM=0
MODE="backup"
ARCHIVE=""
OWNER="${RUSTMAIL_OWNER:-rustmail:rustmail}"

SQLITE_BIN="${RUSTMAIL_SQLITE3:-sqlite3}"
SQLITE_AVAILABLE=0
SQLITE_VERSION="none"
SQLITE_METHOD="none"

SPOOL_INCLUDED=0
ARCHIVE_NAME=""
STAGE_DIR=""
CAN_CHOWN=0

CLEANUP_PATHS=()
NEW_INSTALLED=()
OLD_MOVED=()

# ---------------------------------------------------------------------------
# 输出与颜色（非 TTY / NO_COLOR / --no-color 时关闭颜色）
# ---------------------------------------------------------------------------

setup_colors() {
    if [ "$USE_COLOR" -eq 1 ] && [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != "dumb" ]; then
        C_RED=$'\033[31m'
        C_GREEN=$'\033[32m'
        C_YELLOW=$'\033[33m'
        C_BLUE=$'\033[36m'
        C_BOLD=$'\033[1m'
        C_RESET=$'\033[0m'
    else
        C_RED=""
        C_GREEN=""
        C_YELLOW=""
        C_BLUE=""
        C_BOLD=""
        C_RESET=""
    fi
}

section() { [ "$QUIET" -eq 1 ] || printf '\n%s== %s ==%s\n' "$C_BOLD" "$*" "$C_RESET"; }
say() { [ "$QUIET" -eq 1 ] || printf '%s\n' "$*"; }
info() { [ "$QUIET" -eq 1 ] || printf '%s%s%s\n' "$C_BLUE" "$*" "$C_RESET"; }
ok() { [ "$QUIET" -eq 1 ] || printf '%s✓%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%s警告：%s%s\n' "$C_YELLOW" "$*" "$C_RESET" >&2; }
err() { printf '%s错误：%s%s\n' "$C_RED" "$*" "$C_RESET" >&2; }
die() { err "$*"; exit 1; }

cleanup_on_exit() {
    local rc=$?
    trap - EXIT
    local p
    for p in "${CLEANUP_PATHS[@]}"; do
        [ -n "$p" ] && rm -rf -- "$p" 2>/dev/null || true
    done
    exit "$rc"
}
trap cleanup_on_exit EXIT

register_cleanup() {
    CLEANUP_PATHS+=("$1")
}

# ---------------------------------------------------------------------------
# 用法
# ---------------------------------------------------------------------------

usage() {
    cat <<'EOF'
用法：
  backup.sh [选项]                          创建备份（默认动作）
  backup.sh --verify [归档]                 校验归档（省略归档则校验目标目录最新一份）
  backup.sh --restore <归档> [选项]         从归档恢复（恢复前请先停 rustmail）

选项：
  --target DIR        备份输出目录（默认 <root>/var/backups/rustmail；目录会被设为 0700）
  --keep N            仅保留最近 N 份归档（默认 7，最小 1；旧归档及其 .sha256 一并清理）
  --include-spool     同时备份 /var/spool/rustmail（出站队列；默认不备）
  --root PREFIX       系统根前缀，默认 /；测试时指向假根目录（如 /tmp/ops-test/root）
  --dry-run           只打印计划，不写任何文件（与 --verify/--restore 可组合）
  --quiet, -q         静默模式：只输出警告与错误（适合 cron）
  --no-color          禁用颜色（非 TTY、NO_COLOR 环境变量也会自动禁用）
  --no-checksum       校验/恢复时跳过 .sha256 比对（仅在丢失旁路校验文件时救急）
  --force             恢复时即使检测到 rustmail 服务在运行也继续（不推荐）
  --owner USER:GROUP  恢复时文件属主（默认 rustmail:rustmail；测试可用当前用户）
  -h, --help          显示本帮助

示例：
  sudo /usr/local/sbin/rustmail-backup.sh
  sudo /usr/local/sbin/rustmail-backup.sh --include-spool --keep 14
  sudo /usr/local/sbin/rustmail-backup.sh --verify
  sudo /usr/local/sbin/rustmail-backup.sh --restore /var/backups/rustmail/rustmail-20261219-033000.tar.gz
  sudo /usr/local/sbin/rustmail-backup.sh --root /tmp/ops-test/root --dry-run

说明：
  * 备份始终生成 .sha256 并在落盘后校验 tar -tzf + sha256；--no-checksum 只对 --verify/--restore 生效。
  * 恢复不会自动 stop/start 服务；请先 systemctl stop rustmail，恢复完成后按提示启动。
  * 恢复会先校验归档，再把现有目录重命名为 <路径>.pre-restore-<时间戳>，失败自动回滚。
  * 归档只含普通文件与目录（符号链接在备份时解引用），拒绝绝对路径、.. 与特殊文件。
EOF
}

usage_error() {
    err "$*"
    usage >&2
    exit 2
}

# ---------------------------------------------------------------------------
# 参数解析
# ---------------------------------------------------------------------------

setup_colors

POSITIONAL=()
while [ $# -gt 0 ]; do
    case "$1" in
        --target)
            [ $# -ge 2 ] || usage_error "--target 需要参数"
            TARGET="$2"
            shift 2
            ;;
        --target=*)
            TARGET="${1#*=}"
            shift
            ;;
        --keep)
            [ $# -ge 2 ] || usage_error "--keep 需要参数"
            KEEP="$2"
            shift 2
            ;;
        --keep=*)
            KEEP="${1#*=}"
            shift
            ;;
        --include-spool|--spool)
            INCLUDE_SPOOL=1
            shift
            ;;
        --root)
            [ $# -ge 2 ] || usage_error "--root 需要参数"
            ROOT="$2"
            shift 2
            ;;
        --root=*)
            ROOT="${1#*=}"
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --quiet|-q)
            QUIET=1
            shift
            ;;
        --no-color)
            USE_COLOR=0
            shift
            ;;
        --no-checksum)
            NO_CHECKSUM=1
            shift
            ;;
        --force)
            FORCE=1
            shift
            ;;
        --owner)
            [ $# -ge 2 ] || usage_error "--owner 需要参数"
            OWNER="$2"
            shift 2
            ;;
        --owner=*)
            OWNER="${1#*=}"
            shift
            ;;
        --verify)
            MODE="verify"
            shift
            ;;
        --restore)
            MODE="restore"
            [ $# -ge 2 ] || usage_error "--restore 需要归档路径"
            ARCHIVE="$2"
            shift 2
            ;;
        --restore=*)
            MODE="restore"
            ARCHIVE="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            while [ $# -gt 0 ]; do
                POSITIONAL+=("$1")
                shift
            done
            ;;
        -*)
            usage_error "未知选项：$1"
            ;;
        *)
            POSITIONAL+=("$1")
            shift
            ;;
    esac
done

if [ "${#POSITIONAL[@]}" -gt 0 ]; then
    if [ "$MODE" = "backup" ] && [ -z "$ARCHIVE" ]; then
        usage_error "多余的参数：${POSITIONAL[0]}（备份模式不接受位置参数）"
    elif [ -n "$ARCHIVE" ]; then
        usage_error "多余的参数：${POSITIONAL[0]}"
    else
        ARCHIVE="${POSITIONAL[0]}"
        if [ "${#POSITIONAL[@]}" -gt 1 ]; then
            usage_error "多余的参数：${POSITIONAL[1]}"
        fi
    fi
fi

case "$KEEP" in
    ''|*[!0-9]*) usage_error "--keep 必须是正整数：$KEEP" ;;
esac
if [ "$KEEP" -lt 1 ]; then
    usage_error "--keep 必须 ≥ 1（不允许把归档全部删光）"
fi

if [ "$MODE" = "backup" ] && [ "$NO_CHECKSUM" -eq 1 ]; then
    warn "备份模式始终生成并校验 sha256；--no-checksum 已忽略"
    NO_CHECKSUM=0
fi

if [ "$MODE" = "restore" ] && [ -z "$ARCHIVE" ]; then
    usage_error "--restore 需要归档路径"
fi

if [ "$MODE" = "restore" ]; then
    case "$OWNER" in
        *:*) ;;
        *) OWNER="${OWNER}:${OWNER}" ;;
    esac
fi

setup_colors

# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

rpath() {
    local rel="${1#/}"
    if [ "$ROOT" = "/" ]; then
        printf '/%s\n' "$rel"
    else
        printf '%s/%s\n' "$ROOT" "$rel"
    fi
}

trim_root() {
    ROOT="${ROOT%/}"
    [ -n "$ROOT" ] || ROOT="/"
}

normalize_root_existing() {
    trim_root
    [ -d "$ROOT" ] || die "系统根前缀不存在或不是目录：$ROOT"
    ROOT="$(cd -- "$ROOT" && pwd -P)"
    SRC_ETC="$(rpath etc/rustmail)"
    SRC_LIB="$(rpath var/lib/rustmail)"
    SRC_MAIL="$(rpath var/mail)"
    SRC_SPOOL="$(rpath var/spool/rustmail)"
    if [ -z "$TARGET" ]; then
        TARGET="$(rpath var/backups/rustmail)"
    fi
}

detect_sqlite() {
    if command -v "$SQLITE_BIN" >/dev/null 2>&1; then
        SQLITE_AVAILABLE=1
        SQLITE_VERSION="$("$SQLITE_BIN" --version 2>/dev/null | head -n 1 || true)"
        [ -n "$SQLITE_VERSION" ] || SQLITE_VERSION="unknown"
    else
        SQLITE_AVAILABLE=0
        SQLITE_VERSION="none"
    fi
}

# 列出需要在线备份的 SQLite 库（相对 root 的路径）。
#   - /var/lib/rustmail/*.db（rustmail.db、admin.db 等）
#   - /var/mail/<user>/.rustmail/index.db（每用户索引，可重建但尽量给一致快照）
list_dbs() {
    if [ -d "$SRC_LIB" ]; then
        find "$SRC_LIB" -maxdepth 1 -type f -name '*.db' -printf 'var/lib/rustmail/%f\n' 2>/dev/null | sort
    fi
    if [ -d "$SRC_MAIL" ]; then
        find "$SRC_MAIL" -mindepth 3 -maxdepth 3 -type f -path '*/.rustmail/index.db' -printf 'var/mail/%P\n' 2>/dev/null | sort
    fi
}

# 归档校验：tar 列表 / 条目类型 / 结构 / sha256。
# 只读；失败时 die。
verify_archive() {
    local archive="$1"
    [ -f "$archive" ] || die "归档不存在：$archive"

    local report
    if ! report="$(
        LC_ALL=C tar -tzf "$archive" 2>/dev/null | awk '
            BEGIN { bad = 0; n = 0; manifest = 0; etc = 0; lib = 0; mail = 0; spool = 0 }
            {
                name = $0
                n++
                if (name ~ /^\//) {
                    printf "绝对路径条目：%s\n", name > "/dev/stderr"
                    bad = 1
                    next
                }
                if (name ~ /(^|\/)\.\.(\/|$)/) {
                    printf "路径穿越条目：%s\n", name > "/dev/stderr"
                    bad = 1
                    next
                }
                ok = 0
                if (name == "MANIFEST.txt") {
                    manifest = 1
                    ok = 1
                } else if (name == "etc/rustmail" || index(name, "etc/rustmail/") == 1) {
                    etc = 1
                    ok = 1
                } else if (name == "var/lib/rustmail" || index(name, "var/lib/rustmail/") == 1) {
                    lib = 1
                    ok = 1
                } else if (name == "var/mail" || index(name, "var/mail/") == 1) {
                    mail = 1
                    ok = 1
                } else if (name == "var/spool/rustmail" || index(name, "var/spool/rustmail/") == 1) {
                    spool = 1
                    ok = 1
                }
                if (!ok) {
                    printf "非预期条目：%s\n", name > "/dev/stderr"
                    bad = 1
                }
            }
            END {
                if (!manifest) { print "缺少 MANIFEST.txt" > "/dev/stderr"; bad = 1 }
                if (!etc) { print "缺少 etc/rustmail" > "/dev/stderr"; bad = 1 }
                if (!lib) { print "缺少 var/lib/rustmail" > "/dev/stderr"; bad = 1 }
                if (!mail) { print "缺少 var/mail" > "/dev/stderr"; bad = 1 }
                printf "entries=%d etc=%d lib=%d mail=%d spool=%d manifest=%d bad=%d\n", n, etc, lib, mail, spool, manifest, bad
                exit bad
            }'
    )"; then
        die "归档结构校验失败（归档损坏，或含非预期路径/缺少必需目录）：$archive"
    fi

    # 归档只能含普通文件与目录，避免符号链接/硬链接/设备文件在恢复时越界。
    if ! LC_ALL=C tar -tvzf "$archive" 2>/dev/null | awk '
        substr($0, 1, 1) != "-" && substr($0, 1, 1) != "d" {
            printf "归档含非普通文件/目录条目：%s\n", $0 > "/dev/stderr"
            bad = 1
        }
        END { exit bad }'; then
        die "归档条目类型校验失败（仅支持普通文件与目录；符号链接应在备份时被解引用）"
    fi

    local entries
    entries="$(printf '%s\n' "$report" | sed -n 's/^entries=\([0-9][0-9]*\).*/\1/p')"
    [ -n "$entries" ] || entries=0

    if [ "$NO_CHECKSUM" -eq 1 ]; then
        warn "已跳过 sha256 比对（--no-checksum）；归档完整性仅由 tar -tzf 保证"
    else
        local sidecar="${archive}.sha256"
        [ -f "$sidecar" ] || die "缺少校验文件：$sidecar（如确认归档可信，可加 --no-checksum 跳过）"
        local expected actual
        expected="$(awk 'NF { print $1; exit }' "$sidecar" 2>/dev/null || true)"
        actual="$(sha256sum -- "$archive" | awk '{ print $1 }')"
        if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
            die "sha256 校验失败：$archive（期望 ${expected:-<空>}，实际 $actual）"
        fi
        say "  sha256：$actual（与 $(basename -- "$sidecar") 一致）"
    fi

    say "  归档条目：$entries 个；含 etc/rustmail、var/lib/rustmail、var/mail$(
        printf '%s' "$report" | grep -q 'spool=1' && printf '、var/spool/rustmail'
    )"
    return 0
}

# 从归档中安全解出到空目录 STAGE。
extract_archive() {
    local archive="$1" stage="$2"
    mkdir -p -- "$stage"
    # --no-same-owner/--no-same-permissions：不让归档里的属主/权限影响宿主机；
    # 恢复前由 fix_permissions 按部署规范重设。
    LC_ALL=C tar -xzf "$archive" -C "$stage" --no-same-owner --no-same-permissions \
        || die "解包失败：$archive"
    [ -d "$stage/etc/rustmail" ] || die "归档缺少 etc/rustmail 目录"
    [ -d "$stage/var/lib/rustmail" ] || die "归档缺少 var/lib/rustmail 目录"
    [ -d "$stage/var/mail" ] || die "归档缺少 var/mail 目录"
}

# ---------------------------------------------------------------------------
# 权限修复（恢复用；在 stage 上执行，随后整体移入目标位置）
# ---------------------------------------------------------------------------

fix_permissions() {
    local base="$1"
    local etc="$base/etc/rustmail"
    local lib="$base/var/lib/rustmail"
    local mail="$base/var/mail"
    local spool="$base/var/spool/rustmail"

    if [ "$CAN_CHOWN" -eq 1 ]; then
        chown -R -- "$OWNER" "$etc" "$lib" "$mail" || die "无法设置属主 $OWNER（chown 失败）"
        if [ -d "$spool" ]; then
            chown -R -- "$OWNER" "$spool" || die "无法设置属主 $OWNER（chown 失败：$spool）"
        fi
    else
        warn "跳过 chown（保留当前属主；仅修复权限位）"
    fi

    # /etc/rustmail：目录 0700、默认文件 0600；config 0640 root:rustmail；证书 0644；DKIM 0600
    chmod 0700 -- "$etc"
    find "$etc" -type d -exec chmod 0700 {} +
    find "$etc" -type f -exec chmod 0600 {} +
    if [ -f "$etc/config.toml" ]; then
        chmod 0640 -- "$etc/config.toml"
        if [ "$CAN_CHOWN" -eq 1 ] && [ "$(id -u)" -eq 0 ]; then
            chown "root:${OWNER_GROUP}" -- "$etc/config.toml" || die "无法设置 config.toml 属主 root:${OWNER_GROUP}"
        fi
    fi
    if [ -d "$etc/dkim" ]; then
        find "$etc/dkim" -type d -exec chmod 0700 {} +
        find "$etc/dkim" -type f -exec chmod 0600 {} +
    fi
    if [ -d "$etc/tls" ]; then
        find "$etc/tls" -type d -exec chmod 0700 {} +
        local f
        while IFS= read -r -d '' f; do
            case "$(basename -- "$f")" in
                privkey*|*.key) chmod 0600 -- "$f" ;;
                *.pem|*.crt|*.cer|*.chain) chmod 0644 -- "$f" ;;
                *) chmod 0600 -- "$f" ;;
            esac
        done < <(find "$etc/tls" -type f -print0)
    fi

    # /var/lib/rustmail：目录 0700、文件 0600；mta-sts 需被 nginx 读取：目录 0755、文件 0644
    chmod 0700 -- "$lib"
    find "$lib" -type d -exec chmod 0700 {} +
    find "$lib" -type f -exec chmod 0600 {} +
    if [ -d "$lib/mta-sts" ]; then
        chmod 0755 -- "$lib/mta-sts"
        find "$lib/mta-sts" -type f -exec chmod 0644 {} +
    fi

    # /var/mail：根 0755、用户目录与 Maildir/索引目录 0700、文件 0600
    find "$mail" -type d -exec chmod 0700 {} +
    find "$mail" -type f -exec chmod 0600 {} +
    chmod 0755 -- "$mail"

    # /var/spool/rustmail（归档含队列时才存在）：目录 0700、文件 0600
    if [ -d "$spool" ]; then
        chmod 0700 -- "$spool"
        find "$spool" -type d -exec chmod 0700 {} +
        find "$spool" -type f -exec chmod 0600 {} +
    fi
}

# ---------------------------------------------------------------------------
# 备份
# ---------------------------------------------------------------------------

write_manifest() {
    local db_count="$1"
    local includes="etc/rustmail,var/lib/rustmail,var/mail"
    if [ "$SPOOL_INCLUDED" -eq 1 ]; then
        includes="${includes},var/spool/rustmail"
    fi
    local method="raw-copy"
    [ "$SQLITE_AVAILABLE" -eq 1 ] && method="sqlite3 .backup（在线备份）"
    {
        printf 'rustmail backup manifest\n'
        printf 'format_version=1\n'
        printf 'created_at=%s\n' "$(date '+%Y-%m-%d %H:%M:%S %z')"
        printf 'created_at_utc=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        printf 'hostname=%s\n' "$(hostname 2>/dev/null || printf 'unknown')"
        printf 'root=%s\n' "$ROOT"
        printf 'archive=%s\n' "$ARCHIVE_NAME"
        printf 'includes=%s\n' "$includes"
        printf 'spool_included=%s\n' "$([ "$SPOOL_INCLUDED" -eq 1 ] && printf yes || printf no)"
        printf 'sqlite_method=%s\n' "$method"
        printf 'sqlite3_version=%s\n' "$SQLITE_VERSION"
        printf 'sqlite_dbs=%s\n' "$db_count"
        printf 'keep=%s\n' "$KEEP"
        printf 'note=var/lib/rustmail/admin.db 含 BYOD 用户域 DKIM 私钥；归档与 .sha256 文件须与主库同等保密\n'
    } > "$STAGE_DIR/MANIFEST.txt"
    chmod 0600 -- "$STAGE_DIR/MANIFEST.txt"
}

# 处理一个 SQLite 库：在线 .backup + integrity_check，或回退 raw copy。
backup_one_db() {
    local rel="$1"
    local src dest dest_dir base
    src="$(rpath "$rel")"
    dest="$STAGE_DIR/$rel"
    dest_dir="$(dirname -- "$dest")"
    base="$(basename -- "$rel")"
    mkdir -p -- "$dest_dir"

    if [ ! -e "$src" ]; then
        warn "数据库在备份过程中消失，跳过：$rel"
        return 1
    fi

    if [ "$SQLITE_AVAILABLE" -eq 1 ]; then
        case "$base" in
            *"'"*) die "数据库文件名含单引号，无法安全用于 sqlite3 .backup：$rel" ;;
        esac
        if ! ( cd -- "$dest_dir" && "$SQLITE_BIN" "$src" ".timeout 5000" ".backup '$base'" ) >/dev/null 2>&1; then
            die "SQLite 在线备份失败：$rel（可尝试停服务后重试，或检查 sqlite3 可用性与库文件权限）"
        fi
        local check
        check="$( "$SQLITE_BIN" "$dest" 'PRAGMA integrity_check;' 2>/dev/null | head -n 1 || true )"
        if [ "$check" != "ok" ]; then
            die "SQLite 备份完整性检查失败：$rel（PRAGMA integrity_check 返回：${check:-<空>}）"
        fi
        rm -f -- "${dest}-wal" "${dest}-shm" "${dest}-journal"
    else
        {
            cp -a -- "$src" "$dest" || die "复制数据库失败：$rel"
            local suffix
            for suffix in -wal -shm -journal; do
                if [ -e "${src}${suffix}" ]; then
                    cp -a -- "${src}${suffix}" "${dest}${suffix}" || die "复制数据库旁路文件失败：${rel}${suffix}"
                fi
            done
        }
    fi
    return 0
}

rotate_archives() {
    local keep="$1"
    local -a archives=()
    mapfile -t archives < <(
        find "$TARGET" -maxdepth 1 -type f -name 'rustmail-*.tar.gz' -printf '%f\n' 2>/dev/null \
            | grep -E '^rustmail-[0-9]{8}-[0-9]{6}\.tar\.gz$' \
            | sort -r
    )
    local total="${#archives[@]}"
    if [ "$total" -le "$keep" ]; then
        info "保留策略：当前 $total 份，未超过 --keep $keep，无需清理"
        return 0
    fi
    local i name removed=0
    for ((i = keep; i < total; i++)); do
        name="${archives[$i]}"
        rm -f -- "$TARGET/$name" "$TARGET/$name.sha256" || die "清理旧备份失败：$name"
        say "  已清理旧备份：$name"
        removed=$((removed + 1))
    done
    info "保留策略：保留最近 $keep 份，清理 $removed 份旧归档"
}

do_backup() {
    normalize_root_existing
    detect_sqlite

    [ -d "$SRC_ETC" ] || die "缺少必需目录：$SRC_ETC（可用 --root 指定系统根前缀）"
    [ -d "$SRC_LIB" ] || die "缺少必需目录：$SRC_LIB（可用 --root 指定系统根前缀）"
    [ -d "$SRC_MAIL" ] || die "缺少必需目录：$SRC_MAIL（可用 --root 指定系统根前缀）"

    if [ "$INCLUDE_SPOOL" -eq 1 ]; then
        if [ -d "$SRC_SPOOL" ]; then
            SPOOL_INCLUDED=1
        else
            warn "--include-spool 已指定，但 $SRC_SPOOL 不存在；本次不备份队列"
            SPOOL_INCLUDED=0
        fi
    fi

    local -a manual_dbs=()
    while IFS= read -r rel; do
        [ -n "$rel" ] && manual_dbs+=("$rel")
    done < <(list_dbs)

    if [ "$SQLITE_AVAILABLE" -eq 1 ]; then
        SQLITE_METHOD="sqlite3 .backup（在线备份）"
    else
        SQLITE_METHOD="cp 直接复制（无 sqlite3，热备可能不一致）"
        warn "未找到 sqlite3（可设置 RUSTMAIL_SQLITE3 或安装 sqlite3）：数据库将用 cp 直接复制，WAL 可能不一致；建议安装 sqlite3 或停服务后再备份"
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        section "备份演练（--dry-run，不写任何文件）"
        say "系统根前缀：$ROOT"
        say "备份目录：$TARGET（将创建并设为 0700）"
        say "归档文件：$TARGET/rustmail-<YYYYmmdd-HHMMSS>.tar.gz（0600）+ 同名 .sha256（0600）"
        say "包含内容：etc/rustmail、var/lib/rustmail、var/mail$([ "$SPOOL_INCLUDED" -eq 1 ] && printf '、var/spool/rustmail')"
        say "SQLite 方式：$SQLITE_METHOD"
        if [ "${#manual_dbs[@]}" -gt 0 ]; then
            say "将备份的数据库（${#manual_dbs[@]} 个）："
            local rel
            for rel in "${manual_dbs[@]}"; do
                say "  - $rel"
            done
        else
            say "将备份的数据库：未发现 *.db（将只打包目录中的非数据库文件）"
        fi
        say "保留策略：最近 $KEEP 份；旧归档及其 .sha256 一并清理"
        say "校验方式：备份完成后自动执行 tar -tzf + sha256；随后轮转"
        say "提示：不会 stop/start rustmail 服务；热备依赖 SQLite 在线备份。"
        ok "演练完成，未写入任何文件"
        return 0
    fi

    section "开始备份 rustmail"
    umask 077
    mkdir -p -- "$TARGET" || die "无法创建备份目录：$TARGET"
    chmod 0700 -- "$TARGET" || die "无法设置备份目录权限 0700：$TARGET"

    if command -v flock >/dev/null 2>&1; then
        exec 9>"$TARGET/.backup.lock" || die "无法创建锁文件：$TARGET/.backup.lock"
        if ! flock -n 9; then
            die "已有备份进程在运行（锁：$TARGET/.backup.lock）"
        fi
    fi

    local stamp base i
    stamp="$(date '+%Y%m%d-%H%M%S')"
    base="rustmail-${stamp}.tar.gz"
    for i in 1 2 3 4 5; do
        if [ ! -e "$TARGET/$base" ]; then
            break
        fi
        sleep 1
        stamp="$(date '+%Y%m%d-%H%M%S')"
        base="rustmail-${stamp}.tar.gz"
    done
    if [ -e "$TARGET/$base" ]; then
        die "同一秒内已存在同名归档，请稍后重试：$TARGET/$base"
    fi
    ARCHIVE_NAME="$base"
    local archive="$TARGET/$base"
    local sidecar="$TARGET/$base.sha256"
    local partial_archive="$TARGET/.${base}.partial"
    local partial_sidecar="$TARGET/.${base}.sha256.partial"

    STAGE_DIR="$(mktemp -d "$TARGET/.stage.XXXXXX")" || die "无法创建临时暂存目录"
    chmod 0700 -- "$STAGE_DIR"
    register_cleanup "$STAGE_DIR"
    register_cleanup "$partial_archive"
    register_cleanup "$partial_sidecar"

    info "暂存并快照目录（Maildir 的 tmp/ 与 SQLite 库文件由专门路径处理）..."
    local -a tar_sources=(etc/rustmail var/lib/rustmail var/mail)
    [ "$SPOOL_INCLUDED" -eq 1 ] && tar_sources+=(var/spool/rustmail)
    local -a tar_excludes=(
        --exclude='var/mail/*/Maildir/tmp'
        --exclude='var/mail/*/Maildir/.*/tmp'
        --exclude='var/lib/rustmail/*.db'
        --exclude='var/lib/rustmail/*.db-wal'
        --exclude='var/lib/rustmail/*.db-shm'
        --exclude='var/lib/rustmail/*.db-journal'
        --exclude='var/mail/*/.rustmail/index.db'
        --exclude='var/mail/*/.rustmail/index.db-wal'
        --exclude='var/mail/*/.rustmail/index.db-shm'
        --exclude='var/mail/*/.rustmail/index.db-journal'
    )
    if ! tar -C "$ROOT" -cf - --dereference --hard-dereference \
        "${tar_excludes[@]}" -- "${tar_sources[@]}" 2>/dev/null | tar -C "$STAGE_DIR" -xf -; then
        die "复制/暂存数据失败（可能文件在备份过程中被删除或权限不足）；请重试或停服务后备份"
    fi

    local db_count=0 rel
    if [ "${#manual_dbs[@]}" -gt 0 ]; then
        if [ "$SQLITE_AVAILABLE" -eq 1 ]; then
            info "SQLite 在线备份：${#manual_dbs[@]} 个数据库"
        else
            info "复制数据库（无 sqlite3，回退 cp）：${#manual_dbs[@]} 个"
        fi
        for rel in "${manual_dbs[@]}"; do
            if backup_one_db "$rel"; then
                db_count=$((db_count + 1))
            fi
        done
    else
        warn "未发现任何 SQLite 数据库（rustmail.db / admin.db / 用户索引）"
    fi

    write_manifest "$db_count"

    info "打包归档..."
    local -a pack_paths=(MANIFEST.txt etc/rustmail var/lib/rustmail var/mail)
    [ "$SPOOL_INCLUDED" -eq 1 ] && pack_paths+=(var/spool/rustmail)
    if ! tar -C "$STAGE_DIR" --hard-dereference -czf "$partial_archive" -- "${pack_paths[@]}"; then
        die "创建归档失败：$partial_archive"
    fi
    chmod 0600 -- "$partial_archive" || die "无法设置归档权限 0600"
    mv -f -- "$partial_archive" "$archive" || die "无法落盘归档：$archive"

    info "生成 sha256 校验文件..."
    ( cd -- "$TARGET" && sha256sum -- "$base" ) > "$partial_sidecar" || die "生成 sha256 失败"
    chmod 0600 -- "$partial_sidecar" || die "无法设置校验文件权限 0600"
    mv -f -- "$partial_sidecar" "$sidecar" || die "无法落盘校验文件：$sidecar"

    info "校验归档完整性与 sha256..."
    verify_archive "$archive"

    rotate_archives "$KEEP"

    rm -rf -- "$STAGE_DIR" 2>/dev/null || true
    STAGE_DIR=""

    local size sha
    size="$(du -h -- "$archive" | awk '{ print $1 }')"
    sha="$(awk 'NF { print $1; exit }' "$sidecar")"
    section "备份完成"
    ok "归档：$archive"
    say "  大小：$size"
    say "  sha256：$sha"
    say "  内容：etc/rustmail、var/lib/rustmail（$db_count 个 SQLite 库，$SQLITE_METHOD）、var/mail$([ "$SPOOL_INCLUDED" -eq 1 ] && printf '、var/spool/rustmail')"
    say "  权限：目录 0700、归档与 .sha256 为 0600"
    say "  恢复：sudo $0 --restore $archive"
    say "  提示：归档仍在同一台机器上；请按文档同步到异机/对象存储并加密。"
}

# ---------------------------------------------------------------------------
# 校验
# ---------------------------------------------------------------------------

latest_archive() {
    local dir="$1"
    [ -d "$dir" ] || return 0
    find "$dir" -maxdepth 1 -type f -name 'rustmail-*.tar.gz' -printf '%f\n' 2>/dev/null \
        | grep -E '^rustmail-[0-9]{8}-[0-9]{6}\.tar\.gz$' \
        | sort -r | sed -n '1p'
}

do_verify() {
    trim_root
    if [ -z "$ARCHIVE" ]; then
        normalize_root_existing
        local latest
        latest="$(latest_archive "$TARGET")"
        [ -n "$latest" ] || die "在 $TARGET 中没有找到 rustmail-*.tar.gz 归档"
        ARCHIVE="$TARGET/$latest"
    fi
    [ -f "$ARCHIVE" ] || die "归档不存在：$ARCHIVE"
    section "校验归档"
    say "归档：$ARCHIVE"
    verify_archive "$ARCHIVE"
    ok "校验通过：$ARCHIVE"
}

# ---------------------------------------------------------------------------
# 恢复
# ---------------------------------------------------------------------------

owner_exists() {
    id -u "$OWNER_USER" >/dev/null 2>&1 || return 1
    if command -v getent >/dev/null 2>&1; then
        getent group "$OWNER_GROUP" >/dev/null 2>&1 || return 1
    fi
    return 0
}

move_existing() {
    local dst="$1" tag="$2"
    if [ ! -e "$dst" ] && [ ! -L "$dst" ]; then
        return 0
    fi
    local old="${dst}.pre-restore-${tag}"
    if [ -e "$old" ] || [ -L "$old" ]; then
        old="${old}.$$"
    fi
    mv -- "$dst" "$old" || return 1
    OLD_MOVED+=("${old}|${dst}")
    return 0
}

install_tree() {
    local src="$1" dst="$2"
    if mv -- "$src" "$dst" 2>/dev/null; then
        NEW_INSTALLED+=("$dst")
        return 0
    fi
    # mv 失败（常见于 /var/mail 单独挂载的跨文件系统）时退回复制。
    # 若 mv 留下半成品则先清掉；绝不删除挂载点。
    if [ -e "$dst" ] || [ -L "$dst" ]; then
        if command -v mountpoint >/dev/null 2>&1 && mountpoint -q "$dst" 2>/dev/null; then
            return 1
        fi
        rm -rf -- "$dst" 2>/dev/null || true
    fi
    if ! cp -a -- "$src" "$dst"; then
        rm -rf -- "$dst" 2>/dev/null || true
        return 1
    fi
    rm -rf -- "$src" 2>/dev/null || true
    NEW_INSTALLED+=("$dst")
    return 0
}

rollback_restore() {
    local i item old dst
    for ((i = ${#NEW_INSTALLED[@]} - 1; i >= 0; i--)); do
        rm -rf -- "${NEW_INSTALLED[$i]}" 2>/dev/null || true
    done
    for ((i = ${#OLD_MOVED[@]} - 1; i >= 0; i--)); do
        item="${OLD_MOVED[$i]}"
        old="${item%%|*}"
        dst="${item#*|}"
        if [ -e "$old" ] || [ -L "$old" ]; then
            mv -- "$old" "$dst" 2>/dev/null || warn "回滚失败：请手工把 $old 移回 $dst"
        fi
    done
    NEW_INSTALLED=()
    OLD_MOVED=()
    warn "已尝试回滚到恢复前状态；请核对目标目录与 *.pre-restore-* 残留。"
}

restore_fail() {
    err "$*"
    rollback_restore
    exit 1
}

do_restore() {
    [ -n "$ARCHIVE" ] || usage_error "--restore 需要归档路径"
    [ -f "$ARCHIVE" ] || die "归档不存在：$ARCHIVE"

    trim_root
    local service_was_active=0
    if [ "$ROOT" = "/" ]; then
        if [ "$(id -u)" -ne 0 ] && [ "$DRY_RUN" -eq 0 ]; then
            die "恢复到系统根 / 需要 root 权限，请使用 sudo 运行（或加 --dry-run 只演练）"
        fi
        if command -v systemctl >/dev/null 2>&1; then
            if systemctl is-active --quiet rustmail 2>/dev/null; then
                service_was_active=1
                if [ "$DRY_RUN" -eq 1 ]; then
                    warn "检测到 rustmail 服务正在运行；实际恢复前必须先 sudo systemctl stop rustmail"
                elif [ "$FORCE" -eq 1 ]; then
                    warn "检测到 rustmail 服务仍在运行，但已指定 --force；继续恢复（不推荐，可能写到一半的数据）"
                else
                    die "检测到 rustmail 服务正在运行；请先执行 sudo systemctl stop rustmail 再恢复（或加 --force 强制继续）"
                fi
            fi
        else
            warn "未找到 systemctl，无法自动确认 rustmail 是否已停止；请自行确认"
        fi
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        info "【dry-run】将执行以下恢复操作（不写入任何文件）："
        say "  归档：$ARCHIVE"
        say "  校验：tar -tzf 结构校验 + 条目类型 + sha256（若缺失 .sha256 会报错）"
        say "  目标系统根：$ROOT"
        say "  将恢复：etc/rustmail、var/lib/rustmail、var/mail（归档含队列时含 var/spool/rustmail）"
        say "  现有目录：先重命名为 <路径>.pre-restore-<YYYYmmdd-HHMMSS> 保留"
        say "  权限修复：属主 $OWNER；/etc/rustmail 0700、config 0640、DKIM/TLS 私钥 0600、证书 0644、/var/mail 0755"
        say "  服务：脚本不自动启停；请手工 systemctl stop/start rustmail"
        say "  （实际恢复需要 root；若服务在运行会拒绝执行）"
    fi

    # 先校验，再动目标；校验失败不会碰任何现有数据。
    section "校验归档"
    say "归档：$ARCHIVE"
    verify_archive "$ARCHIVE"

    if [ "$DRY_RUN" -eq 1 ]; then
        ok "恢复演练完成，未写入任何文件"
        return 0
    fi

    # 属主可用性检查（/ 下默认 rustmail 必须存在；测试根允许降级）。
    OWNER_USER="${OWNER%%:*}"
    OWNER_GROUP="${OWNER#*:}"
    CAN_CHOWN=0
    if [ "$(id -u)" -eq 0 ]; then
        if owner_exists; then
            CAN_CHOWN=1
        elif [ "$ROOT" = "/" ]; then
            die "系统用户/组 $OWNER 不存在；请先创建 rustmail 用户，或用 --owner 指定现有属主"
        else
            warn "系统没有 $OWNER 用户/组；将跳过 chown（仅修 chmod；测试可用 --owner $(id -un):$(id -gn)）"
        fi
    else
        if owner_exists && [ "$OWNER_USER" = "$(id -un)" ] && [ "$OWNER_GROUP" = "$(id -gn)" ]; then
            CAN_CHOWN=1
        else
            warn "非 root 运行且属主 $OWNER 不可用；跳过 chown（仅修 chmod）"
        fi
    fi

    if [ ! -d "$ROOT" ]; then
        mkdir -p -- "$ROOT" || die "无法创建目标根目录：$ROOT"
    fi
    ROOT="$(cd -- "$ROOT" && pwd -P)"
    SRC_ETC="$(rpath etc/rustmail)"
    SRC_LIB="$(rpath var/lib/rustmail)"
    SRC_MAIL="$(rpath var/mail)"
    SRC_SPOOL="$(rpath var/spool/rustmail)"

    section "解包到临时目录并校验结构"
    STAGE_DIR="$(mktemp -d "$ROOT/.rustmail-restore.XXXXXX")" || die "无法在 $ROOT 创建临时目录（需要可写）"
    chmod 0700 -- "$STAGE_DIR"
    register_cleanup "$STAGE_DIR"
    extract_archive "$ARCHIVE" "$STAGE_DIR"
    ok "解包完成：$STAGE_DIR"

    section "修复权限（在暂存目录执行）"
    fix_permissions "$STAGE_DIR"
    ok "权限已按部署规范设置"

    local stamp tag
    stamp="$(date '+%Y%m%d-%H%M%S')"
    tag="$stamp"

    section "替换目录（旧目录改名保留，失败自动回滚）"
    local -a rels=(etc/rustmail var/lib/rustmail var/mail)
    local restored_spool=0
    if [ -d "$STAGE_DIR/var/spool/rustmail" ]; then
        rels+=(var/spool/rustmail)
        restored_spool=1
    fi

    local rel src dst
    for rel in "${rels[@]}"; do
        src="$STAGE_DIR/$rel"
        dst="$(rpath "$rel")"
        mkdir -p -- "$(dirname -- "$dst")" || restore_fail "无法创建父目录：$(dirname -- "$dst")"
        if ! move_existing "$dst" "$tag"; then
            restore_fail "无法保留现有目录 $dst（可能为挂载点或权限不足）；未继续恢复"
        fi
        if ! install_tree "$src" "$dst"; then
            restore_fail "无法安装恢复目录到 $dst"
        fi
        if [ -e "$dst.pre-restore-$tag" ]; then
            say "  已恢复：$dst（原目录 → $dst.pre-restore-$tag）"
        else
            say "  已恢复：$dst（原目录不存在，新建）"
        fi
    done

    ok "恢复完成：$ROOT"
    say "  已恢复：etc/rustmail、var/lib/rustmail、var/mail$([ "$restored_spool" -eq 1 ] && printf '、var/spool/rustmail')"
    local leftover
    for leftover in "${OLD_MOVED[@]}"; do
        say "  旧数据保留：${leftover%%|*}（确认恢复无误后可删除）"
    done
    say "  属主：$OWNER（$( [ "$CAN_CHOWN" -eq 1 ] && printf '已设置' || printf '已跳过 chown' )）；权限位已按部署规范修复"

    section "后续步骤"
    if [ "$ROOT" = "/" ]; then
        say "  1) 校验配置：sudo -u rustmail /opt/rustmail/bin/rustmail --config /etc/rustmail/config.toml --check-config --check-paths"
        say "  2) 启动服务：sudo systemctl start rustmail"
        say "  3) 查看状态：sudo systemctl status rustmail --no-pager；journalctl -u rustmail -b -p err"
        say "  4) 补默认邮箱（如需要）：sudo -u rustmail /opt/rustmail/bin/rustmail user repair-mailboxes --config /etc/rustmail/config.toml"
        say "  5) 验收：ss -ltnp | grep -E ':(25|465|587|993|995)\\b'；抽查 IMAP 邮件与队列"
        if [ "$service_was_active" -eq 1 ]; then
            say "  注意：恢复前检测到服务在运行（--force）；请尽快重启服务以加载恢复后的数据。"
        fi
    else
        say "  当前为 --root 测试模式（$ROOT）：未操作 systemd，请核对目录内容与权限位。"
    fi
    say "  演练建议：恢复后按 docs/deployment/backup-restore.md 核验账号、邮件数、队列与收发。"
}

# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------

case "$MODE" in
    backup) do_backup ;;
    verify) do_verify ;;
    restore) do_restore ;;
    *) die "未知模式：$MODE" ;;
esac
