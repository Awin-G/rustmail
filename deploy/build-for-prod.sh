#!/usr/bin/env bash
# 为生产构建 glibc 兼容的 rustmail 二进制（x86_64 或 aarch64）。
#
# 为什么需要这个脚本：
#   开发机（Arch）glibc 2.44，直接 `cargo build --release` 的产物要求 GLIBC_2.38，
#   而生产是 Ubuntu 20.04（glibc 2.31），启动会报
#   "version `GLIBC_2.38' not found"。
#   本脚本用 zig cc 以 <arch>-linux-gnu.2.31 为目标编译并链接，产物最高只需 GLIBC_2.30。
#
# 用法：
#   ./deploy/build-for-prod.sh                         # 默认 x86_64
#   ./deploy/build-for-prod.sh --arch aarch64          # arm64（可在 x86_64 主机上交叉编译）
#   ARCH=aarch64 ./deploy/build-for-prod.sh            # 等价的环境变量写法
#   CARGO_TARGET_DIR=$HOME/.cache/x ./deploy/build-for-prod.sh
#   ./deploy/build-for-prod.sh --arch aarch64 --offline   # 其余参数透传给 cargo build
#
# 依赖：
#   - zig（Arch: pacman -S zig）、rustc/cargo（版本见 Cargo.toml 的 rust-version）、
#     readelf（binutils，校验 ELF 架构与 GLIBC 符号上限，不依赖宿主架构）；
#   - 交叉编译 aarch64 还需 aarch64 标准库：rustup target add aarch64-unknown-linux-gnu
#
# 产物（打印 sha256）：
#   - x86_64：target/prod-glibc231/release/rustmail（与旧版一致）
#   - aarch64：target/prod-glibc231-aarch64/release/rustmail
#     若显式设置 CARGO_TARGET_DIR，则 aarch64 产物在
#     <CARGO_TARGET_DIR>/aarch64/release/rustmail，避免覆盖同目录下的 x86_64 产物。
#
# 说明：
#   - C 依赖（sqlite3 / mimalloc / aws-lc / ring）全部经 zig cc 编译，因此需要 CC/AR 等环境变量；
#   - AWS_LC_SYS_CMAKE_BUILDER=0 让 aws-lc-sys 走 cc builder，避免 cmake 交叉工具链配置；
#   - cc-rs 会传 --target=<Rust triple>，zig 不认识，包装器里剔除后统一用 glibc 2.31 目标；
#   - rustc 对 aarch64-unknown-linux-gnu 默认追加 -Wl,--fix-cortex-a53-843419，
#     zig cc 驱动不接受该链接参数，包装器会剔除它（影响与替代方案见 docs/deployment/build.md）；
#   - 交叉编译只设置目标三元组对应的 CC_<triple>/CXX_<triple>/AR_<triple>/RANLIB_<triple>，
#     宿主构建脚本仍使用宿主编译器。

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GLIBC_VERSION=2.31                 # 生产 Ubuntu 20.04 = glibc 2.31

say() { printf '[build-for-prod] %s\n' "$*"; }
die() { printf '[build-for-prod] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
用法: deploy/build-for-prod.sh [--arch x86_64|aarch64] [cargo build 附加参数...]

  --arch <架构>   目标架构：x86_64（默认）或 aarch64（arm64）；也可用环境变量 ARCH
  -h, --help      显示本帮助

示例:
  ./deploy/build-for-prod.sh
  ./deploy/build-for-prod.sh --arch aarch64
  ARCH=aarch64 CARGO_TARGET_DIR=$HOME/.cache/cargo-target-rustmail ./deploy/build-for-prod.sh

产物:
  x86_64   target/prod-glibc231/release/rustmail
  aarch64  target/prod-glibc231-aarch64/release/rustmail
  （显式设置 CARGO_TARGET_DIR 时，aarch64 产物在 <CARGO_TARGET_DIR>/aarch64/release/rustmail）
EOF
}

# ---- 参数解析：--arch 由脚本消费，其余原样透传给 cargo build ----
ARCH_INPUT="${ARCH:-x86_64}"
CARGO_ARGS=()
while (($# > 0)); do
  case "$1" in
    --arch)
      [[ $# -ge 2 ]] || die "--arch 需要一个值（x86_64 或 aarch64）"
      ARCH_INPUT=$2
      shift 2
      ;;
    --arch=*)
      ARCH_INPUT=${1#*=}
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      CARGO_ARGS+=("$1")
      shift
      ;;
  esac
done

case "$ARCH_INPUT" in
  x86_64 | amd64)
    ARCH="x86_64"
    RUST_TRIPLE="x86_64-unknown-linux-gnu"
    ZIG_TRIPLE="x86_64-linux-gnu.${GLIBC_VERSION}"
    ;;
  aarch64 | arm64)
    ARCH="aarch64"
    RUST_TRIPLE="aarch64-unknown-linux-gnu"
    ZIG_TRIPLE="aarch64-linux-gnu.${GLIBC_VERSION}"
    ;;
  *)
    die "不支持的架构：${ARCH_INPUT}（可选：x86_64、aarch64）"
    ;;
esac

# ---- 产物目录：保留 x86_64 旧路径；aarch64 默认单独目录，显式 CARGO_TARGET_DIR 时放其下 aarch64/ ----
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  if [[ "$ARCH" == "x86_64" ]]; then
    TARGET_DIR="$CARGO_TARGET_DIR"
  else
    TARGET_DIR="${CARGO_TARGET_DIR%/}/aarch64"
  fi
else
  if [[ "$ARCH" == "x86_64" ]]; then
    TARGET_DIR="$ROOT/target/prod-glibc231"
  else
    TARGET_DIR="$ROOT/target/prod-glibc231-aarch64"
  fi
fi
WORK="$(mktemp -d "${TMPDIR:-/tmp}/zigcc.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# ---- 前置检查 ----
command -v zig >/dev/null 2>&1 || die "缺少 zig（Arch: pacman -S zig）"
command -v rustc >/dev/null 2>&1 || die "缺少 rustc"
command -v cargo >/dev/null 2>&1 || die "缺少 cargo"
command -v readelf >/dev/null 2>&1 || die "缺少 readelf（binutils）"

if [[ "$ARCH" == "aarch64" ]]; then
  TARGET_LIBDIR="$(rustc --print target-libdir --target "$RUST_TRIPLE" 2>/dev/null || true)"
  if [[ -z "$TARGET_LIBDIR" || ! -d "$TARGET_LIBDIR" ]] || ! compgen -G "${TARGET_LIBDIR}/libstd-*.rlib" >/dev/null; then
    die "缺少 ${RUST_TRIPLE} 标准库：先执行 rustup target add ${RUST_TRIPLE}"
  fi
fi

say "zig: $(zig version | head -1)   rustc: $(rustc --version | awk '{print $2}')"
say "架构: ${ARCH}   目标 glibc: ${ZIG_TRIPLE}"
say "产物目录: $TARGET_DIR"
if [[ "$ARCH" == "aarch64" && -n "${CARGO_TARGET_DIR:-}" ]]; then
  say "提示：显式 CARGO_TARGET_DIR 下 aarch64 产物与 x86_64 隔离在 aarch64/ 子目录"
fi

# ---- zig cc/c++/ar/ranlib 包装器 ----
cat > "$WORK/zigcc" <<EOF
#!/bin/bash
# 剔除 cc-rs 传入的 Rust triple（zig 只认 ${ARCH}-linux-gnu 这类 triple）；
# 剔除 rustc 为 aarch64-unknown-linux-gnu 默认追加的 --fix-cortex-a53-843419
# （zig cc 驱动不支持该链接参数；含义见 docs/deployment/build.md）。
args=()
skip=0
for a in "\$@"; do
  if (( skip )); then skip=0; continue; fi
  case "\$a" in
    --target=*|-target=*) continue ;;
    -target|--target) skip=1; continue ;;
    -Wl,--fix-cortex-a53-843419|-Wl,--no-fix-cortex-a53-843419) continue ;;
  esac
  args+=("\$a")
done
exec zig cc -target ${ZIG_TRIPLE} "\${args[@]}"
EOF
sed 's/zig cc/zig c++/' "$WORK/zigcc" > "$WORK/zigcxx"
printf '#!/bin/sh\nexec zig ar "$@"\n'     > "$WORK/zigar"
printf '#!/bin/sh\nexec zig ranlib "$@"\n' > "$WORK/zigranlib"
chmod +x "$WORK"/zigcc "$WORK"/zigcxx "$WORK"/zigar "$WORK"/zigranlib

# ---- 构建环境 ----
export AWS_LC_SYS_CMAKE_BUILDER=0
export CARGO_TARGET_DIR="$TARGET_DIR"
if [[ "$ARCH" == "x86_64" ]]; then
  # 宿主 == 目标：保持旧行为（RUSTFLAGS 指定链接器 + 通用/目标专属 C 工具链变量）
  export RUSTFLAGS="-C linker=$WORK/zigcc"
  export CC="$WORK/zigcc"     CXX="$WORK/zigcxx"     AR="$WORK/zigar"     RANLIB="$WORK/zigranlib"
  export CC_x86_64_unknown_linux_gnu="$WORK/zigcc"
  export CXX_x86_64_unknown_linux_gnu="$WORK/zigcxx"
  export AR_x86_64_unknown_linux_gnu="$WORK/zigar"
  export RANLIB_x86_64_unknown_linux_gnu="$WORK/zigranlib"
else
  # 交叉编译：Rust 链接器与 C 依赖都按目标三元组指定，宿主构建脚本继续用宿主编译器
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$WORK/zigcc"
  export CC_aarch64_unknown_linux_gnu="$WORK/zigcc"
  export CXX_aarch64_unknown_linux_gnu="$WORK/zigcxx"
  export AR_aarch64_unknown_linux_gnu="$WORK/zigar"
  export RANLIB_aarch64_unknown_linux_gnu="$WORK/zigranlib"
fi

# ---- 构建 ----
cd "$ROOT"
BUILD_CMD=(cargo build --release -p rustmail --locked)
if [[ "$ARCH" != "x86_64" ]]; then
  BUILD_CMD+=(--target "$RUST_TRIPLE")
fi
say "命令: ${BUILD_CMD[*]} ${CARGO_ARGS[*]:-}"
"${BUILD_CMD[@]}" "${CARGO_ARGS[@]}"

if [[ "$ARCH" == "x86_64" ]]; then
  BIN="$TARGET_DIR/release/rustmail"
else
  # cargo 交叉构建输出在 <target-dir>/<triple>/release/ 下；复制到统一的 release/ 路径
  ACTUAL_BIN="$TARGET_DIR/${RUST_TRIPLE}/release/rustmail"
  [[ -x "$ACTUAL_BIN" ]] || die "构建成功但找不到 $ACTUAL_BIN"
  BIN="$TARGET_DIR/release/rustmail"
  mkdir -p "$TARGET_DIR/release"
  install -m 0755 -- "$ACTUAL_BIN" "$BIN"
  say "原始 cargo 产物: $ACTUAL_BIN"
fi
[[ -x "$BIN" ]] || die "构建成功但找不到 $BIN"
say "产物: $BIN"

# ---- 校验 1：ELF 架构必须与目标一致 ----
ELF_MACHINE="$(LC_ALL=C readelf -h "$BIN" | awk -F: '/Machine:/ {gsub(/^[ \t]+|[ \t]+$/, "", $2); print $2; exit}')"
case "${ARCH}:${ELF_MACHINE}" in
  "x86_64:Advanced Micro Devices X86-64") ;;
  "aarch64:AArch64") ;;
  *) die "产物架构不符合预期：期望 ${ARCH}，readelf 显示 ${ELF_MACHINE:-未知}（检查 CC/RUSTFLAGS 是否生效）" ;;
esac
say "ELF 架构校验通过: ${ELF_MACHINE}"

# ---- 校验 2：最高 GLIBC 符号需求必须 ≤ 2.31 ----
# readelf 直接解析 ELF，不依赖宿主架构；.gnu.version_r 列出全部 GLIBC 版本需求，
# 与 objdump -T 取符号版本上限等价（x86_64 上两者实测一致）。
glibc_versions() {
  LC_ALL=C readelf -V "$BIN" 2>/dev/null | grep -oP 'GLIBC_\K[0-9]+\.[0-9]+' || true
}
MAX_GLIBC="$(glibc_versions | sort -Vu | tail -1)"
G_MAJOR="${GLIBC_VERSION%%.*}"; G_MINOR="${GLIBC_VERSION#*.}"
BAD="$(glibc_versions | sort -Vu \
        | awk -F. -v ma="$G_MAJOR" -v mi="$G_MINOR" '$1 > ma || ($1 == ma && $2 > mi)')"

say "最高 GLIBC 符号需求: ${MAX_GLIBC:-<none>}"
if [[ -n "$BAD" ]]; then
  die "产物要求了高于 ${GLIBC_VERSION} 的 glibc 符号: $(echo "$BAD" | tr '\n' ' ')（检查链接目标是否为 ${ZIG_TRIPLE}）"
fi

sha256sum "$BIN"
if [[ "$ARCH" == "aarch64" ]]; then
  say "本机无 arm64 硬件时可用 qemu 验证: qemu-aarch64 -L /usr/aarch64-linux-gnu $BIN --version"
  say "部署前可在 arm64 生产机上试跑: scp $BIN root@<host>:/tmp/ && /tmp/rustmail --version"
else
  say "完成。部署前可在生产上试跑: scp $BIN root@<host>:/tmp/ && /tmp/rustmail --version"
fi
say "安装: install -m 0755 $BIN /opt/rustmail/bin/rustmail"
