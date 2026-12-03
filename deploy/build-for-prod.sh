#!/usr/bin/env bash
# 为生产构建 glibc 兼容的 rustmail 二进制。
#
# 为什么需要这个脚本：
#   开发机（Arch）glibc 2.44，直接 `cargo build --release` 的产物要求 GLIBC_2.38，
#   而生产是 Ubuntu 20.04（glibc 2.31），启动会报
#   "version `GLIBC_2.38' not found"。
#   本脚本用 zig cc 以 x86_64-linux-gnu.2.31 为目标编译并链接，产物最高只需 GLIBC_2.30。
#
# 用法：
#   ./deploy/build-for-prod.sh
#   CARGO_TARGET_DIR=/tmp/x ./deploy/build-for-prod.sh
#
# 依赖：zig（Arch: pacman -S zig）、rustc/cargo 1.100（= Cargo.toml rust-version）、objdump
# 产物：target/prod-glibc231/release/rustmail（打印 sha256）
#
# 说明：
#   - C 依赖（sqlite3 / mimalloc / aws-lc）全部经 zig cc 编译，因此需要 CC/AR 等环境变量；
#   - AWS_LC_SYS_CMAKE_BUILDER=0 让 aws-lc-sys 走 cc builder，避免 cmake 交叉工具链配置；
#   - cc-rs 会传 --target=<Rust triple>，zig 不认识，包装器里剔除后统一用 glibc 2.31 目标。

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GLIBC_VERSION=2.31                 # 生产 Ubuntu 20.04 = glibc 2.31
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target/prod-glibc231}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/zigcc.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

say() { printf '[build-for-prod] %s\n' "$*"; }
die() { printf '[build-for-prod] ERROR: %s\n' "$*" >&2; exit 1; }

command -v zig >/dev/null 2>&1 || die "缺少 zig（Arch: pacman -S zig）"
command -v rustc >/dev/null 2>&1 || die "缺少 rustc"
command -v objdump >/dev/null 2>&1 || die "缺少 objdump（binutils）"

say "zig: $(zig version | head -1)   rustc: $(rustc --version | awk '{print $2}')"
say "目标 glibc: x86_64-linux-gnu.${GLIBC_VERSION}   产物目录: $TARGET_DIR"

# ---- zig cc/c++/ar/ranlib 包装器 ----
cat > "$WORK/zigcc" <<EOF
#!/bin/bash
# 剔除 cc-rs 传入的 Rust triple（zig 只认 x86_64-linux-gnu 这类 triple）
args=()
skip=0
for a in "\$@"; do
  if (( skip )); then skip=0; continue; fi
  case "\$a" in
    --target=*|-target=*) continue ;;
    -target|--target) skip=1; continue ;;
  esac
  args+=("\$a")
done
exec zig cc -target x86_64-linux-gnu.${GLIBC_VERSION} "\${args[@]}"
EOF
sed 's/zig cc/zig c++/' "$WORK/zigcc" > "$WORK/zigcxx"
printf '#!/bin/sh\nexec zig ar "$@"\n'     > "$WORK/zigar"
printf '#!/bin/sh\nexec zig ranlib "$@"\n' > "$WORK/zigranlib"
chmod +x "$WORK"/zigcc "$WORK"/zigcxx "$WORK"/zigar "$WORK"/zigranlib

# ---- 构建 ----
export RUSTFLAGS="-C linker=$WORK/zigcc"
export CC="$WORK/zigcc"     CXX="$WORK/zigcxx"     AR="$WORK/zigar"     RANLIB="$WORK/zigranlib"
export CC_x86_64_unknown_linux_gnu="$WORK/zigcc"
export CXX_x86_64_unknown_linux_gnu="$WORK/zigcxx"
export AR_x86_64_unknown_linux_gnu="$WORK/zigar"
export RANLIB_x86_64_unknown_linux_gnu="$WORK/zigranlib"
export AWS_LC_SYS_CMAKE_BUILDER=0
export CARGO_TARGET_DIR="$TARGET_DIR"

cd "$ROOT"
say "cargo build --release -p rustmail --locked ..."
cargo build --release -p rustmail --locked "$@"

BIN="$TARGET_DIR/release/rustmail"
[[ -x "$BIN" ]] || die "构建成功但找不到 $BIN"

# ---- 校验：最高 GLIBC 符号需求必须 ≤ 2.31 ----
MAX_GLIBC="$(objdump -T "$BIN" | grep -oP 'GLIBC_\K[0-9]+\.[0-9]+' | sort -Vu | tail -1)"
G_MAJOR="${GLIBC_VERSION%%.*}"; G_MINOR="${GLIBC_VERSION#*.}"
BAD="$(objdump -T "$BIN" | grep -oP 'GLIBC_\K[0-9]+\.[0-9]+' | sort -Vu \
        | awk -F. -v ma="$G_MAJOR" -v mi="$G_MINOR" '$1 > ma || ($1 == ma && $2 > mi)')"

say "最高 GLIBC 符号需求: ${MAX_GLIBC:-<none>}"
if [[ -n "$BAD" ]]; then
  die "产物要求了高于 ${GLIBC_VERSION} 的 glibc 符号: $(echo "$BAD" | tr '\n' ' ')（检查 RUSTFLAGS 是否生效）"
fi

sha256sum "$BIN"
say "完成。部署前可在生产上试跑: scp $BIN root@<host>:/tmp/ && /tmp/rustmail --version"
say "安装: install -m 0755 $BIN /opt/rustmail/bin/rustmail"
