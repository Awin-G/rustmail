# 构建

本页说明三种构建产物：本地开发构建、用于部署的 glibc 兼容生产构建（`x86_64` 与 `aarch64`）、以及内嵌进二进制的前端构建，并给出合并前的测试门槛与二进制自检方法。部署机不参与编译。

## 1. 构建产物一览

| 产物 | 命令 | 路径 | 能否直接部署 |
|---|---|---|---|
| 本地 release | `cargo build --release -p rustmail` | `target/release/rustmail` | 仅当目标机 glibc ≥ 构建机时 |
| 生产 release（x86_64） | `./deploy/build-for-prod.sh` | `target/prod-glibc231/release/rustmail` | 是（glibc 2.31 及以上） |
| 生产 release（aarch64） | `./deploy/build-for-prod.sh --arch aarch64` | `target/prod-glibc231-aarch64/release/rustmail` | 是（arm64，glibc 2.31 及以上） |
| 前端静态包 | `cd web && npm ci && npm run build` | `web/dist/` | 不需要单独部署，编译期内嵌进二进制 |

两个生产产物分别对应 GitHub Release 的 `rustmail-<版本>-x86_64-linux-gnu.tar.gz` 与
`rustmail-<版本>-aarch64-linux-gnu.tar.gz`；[一键安装脚本](one-click.md) 会按 `uname -m`
自动选择对应架构的包。`x86_64` 产物路径与命名从 0.1.2 起保持不变。

## 2. 工具链要求

- `rustc` / `cargo`：版本需满足 `Cargo.toml` 的 `rust-version = 1.100`，`edition 2024`；
- 生产构建额外需要 `zig`（交叉 C 编译器/链接器）与 `readelf`（binutils，校验 ELF 架构与 GLIBC 符号上限；`readelf` 直接解析 ELF，不依赖宿主架构）；
- 交叉编译 `aarch64` 额外需要目标标准库：`rustup target add aarch64-unknown-linux-gnu`；
- 前端构建需要 Node.js：Vite 8 要求 `^20.19.0 || >=22.12.0`；
- C 依赖（`rusqlite` bundled SQLite、`mimalloc`、`aws-lc-sys`、`ring`）需要系统 C 编译器与 `cmake`（生产构建走 zig cc，不依赖宿主 C 编译器）。

版本自检：

```bash
rustc --version
zig version
readelf --version | head -1
node --version
# 仅交叉编译 aarch64 时需要：确认目标标准库可用（输出目录存在且有 libstd-*.rlib）
rustup target add aarch64-unknown-linux-gnu   # 未安装时
rustc --print target-libdir --target aarch64-unknown-linux-gnu
ls "$(rustc --print target-libdir --target aarch64-unknown-linux-gnu)"/libstd-*.rlib
```

## 3. 本地开发构建

用于本机开发、测试与压测：

```bash
# 在仓库根目录
cargo build --release -p rustmail

# 产物
ls -lh target/release/rustmail
./target/release/rustmail --version
```

**何时不能用它部署**：它按构建机的 glibc 链接。构建机较新（例如 glibc 2.44）时，产物可能要求 `GLIBC_2.38`，在 glibc 2.31 的目标机上会直接报：

```text
/lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.38' not found
```

检查产物的最高符号需求（两种架构通用）：

```bash
LC_ALL=C readelf -V target/release/rustmail \
  | grep -oP 'GLIBC_\K[0-9]+\.[0-9]+' | sort -Vu | tail -1
# 等价写法（objdump 需支持目标架构；x86_64 宿主机上的 objdump 通常只支持本机架构）：
# objdump -T target/release/rustmail | grep -oP 'GLIBC_\K[0-9]+\.[0-9]+' | sort -Vu | tail -1
```

结果 ≤ 目标机 glibc 版本才可用；否则按 §4 做生产构建。本地构建仍适合跑测试与压测，只是不保证可移植。

## 4. 生产构建（glibc 2.31 兼容，x86_64 / aarch64）

### 4.1 一条命令

```bash
# x86_64（默认；与旧版行为、路径一致）
./deploy/build-for-prod.sh

# aarch64 / arm64（可在 x86_64 主机上交叉编译，不需要 arm 构建机）
./deploy/build-for-prod.sh --arch aarch64
# 等价写法：ARCH=aarch64 ./deploy/build-for-prod.sh
```

前置条件：已安装 `zig`、`rustc`/`cargo`、`readelf`；交叉编译 aarch64 前执行
`rustup target add aarch64-unknown-linux-gnu`。脚本会在构建前检查 aarch64 标准库是否存在，
缺失时给出该命令提示。

脚本行为（`deploy/build-for-prod.sh`）：

1. 解析 `--arch x86_64|aarch64`（或环境变量 `ARCH`；`amd64`/`arm64` 作为别名），默认 `x86_64`；其余参数原样透传给 `cargo build`（例如 `--offline`）；
2. 检查 `zig`、`rustc`、`cargo`、`readelf`；aarch64 额外检查目标标准库；
3. 在临时目录生成 `zig cc` / `zig c++` / `zig ar` / `zig ranlib` 包装器，剔除 cc-rs 传入的 Rust triple 与 zig cc 驱动不接受的 aarch64 链接参数，统一指向 `x86_64-linux-gnu.2.31` 或 `aarch64-linux-gnu.2.31`；
4. 设置构建环境：
   - x86_64（宿主 == 目标，保留旧行为）：`RUSTFLAGS="-C linker=<zigcc>"`，通用与 `x86_64_unknown_linux_gnu` 专属的 `CC/CXX/AR/RANLIB`；
   - aarch64（交叉编译）：`CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=<zigcc>` 与 `aarch64_unknown_linux_gnu` 专属的 `CC/CXX/AR/RANLIB`；宿主构建脚本继续用宿主编译器；
   - 两者都设置 `AWS_LC_SYS_CMAKE_BUILDER=0`（让 `aws-lc-sys` 走 cc builder，避开 CMake 交叉工具链）；
5. 设置 `CARGO_TARGET_DIR` 并执行 `cargo build --release -p rustmail --locked`（aarch64 追加 `--target aarch64-unknown-linux-gnu`）；
6. 用 `readelf -h` 校验 ELF 架构与目标一致（`AArch64` / `Advanced Micro Devices X86-64`），用 `readelf -V` 提取最高 `GLIBC_*` 版本需求，高于 2.31 直接报错退出；
7. 打印 `sha256sum`、产物路径与验证/安装提示。

产物目录：

| 架构 | 默认产物 | 显式 `CARGO_TARGET_DIR=/path` 时 |
|---|---|---|
| x86_64 | `target/prod-glibc231/release/rustmail` | `/path/release/rustmail`（与旧版一致） |
| aarch64 | `target/prod-glibc231-aarch64/release/rustmail` | `/path/aarch64/release/rustmail` |

- aarch64 交叉构建时 cargo 的原始输出在 `<target-dir>/aarch64-unknown-linux-gnu/release/rustmail`，脚本会复制到上表的统一 `release/rustmail` 路径，并把原始路径打印出来；
- 显式 `CARGO_TARGET_DIR` 下 aarch64 使用 `aarch64/` 子目录，避免覆盖同一目录下的 x86_64 产物。

自定义产物目录（例如把编译缓存放到大盘）：

```bash
CARGO_TARGET_DIR=$HOME/.cache/cargo-target-rustmail ./deploy/build-for-prod.sh
# aarch64 产物：$HOME/.cache/cargo-target-rustmail/aarch64/release/rustmail
CARGO_TARGET_DIR=$HOME/.cache/cargo-target-rustmail ./deploy/build-for-prod.sh --arch aarch64
```

### 4.2 校验产物（两架构通用）

```bash
# 按架构选一个：
BIN=target/prod-glibc231/release/rustmail             # x86_64
BIN=target/prod-glibc231-aarch64/release/rustmail     # aarch64

file "$BIN"
# x86_64: ELF 64-bit LSB pie executable, x86-64, ...
# aarch64: ELF 64-bit LSB pie executable, ARM aarch64, ...

LC_ALL=C readelf -h "$BIN" | grep Machine
# x86_64: Machine: Advanced Micro Devices X86-64
# aarch64: Machine: AArch64

LC_ALL=C readelf -V "$BIN" | grep -oP 'GLIBC_\K[0-9]+\.[0-9]+' | sort -Vu | tail -1
# 期望 ≤ 2.31（实测两架构均为 2.30）

sha256sum "$BIN"
git rev-parse HEAD
```

装了交叉 binutils 时可再用 `aarch64-linux-gnu-objdump -T "$BIN"` 交叉核对最高 GLIBC 版本
（与 `readelf -V` 结果一致）；不是必须，CI 只用 `readelf`。

把 `HEAD`、sha256 与产物大小记进发布记录；安装到服务器后再比对一次 sha256，确认传输无误。

### 4.3 本机运行验证 aarch64（qemu）

没有 arm64 硬件时，可用 qemu 用户态模拟运行产物（需要 aarch64 的 glibc sysroot，
Arch 上是 `aarch64-linux-gnu-glibc` 包，提供 `/usr/aarch64-linux-gnu/lib/ld-linux-aarch64.so.1`）：

```bash
BIN=target/prod-glibc231-aarch64/release/rustmail

# 版本
qemu-aarch64 -L /usr/aarch64-linux-gnu "$BIN" --version
# 期望：rustmail 0.2.0

# 只校验配置结构与数值边界（不启动服务、不检查文件是否存在）
qemu-aarch64 -L /usr/aarch64-linux-gnu "$BIN" \
  --check-config --config deploy/config.example.toml
# 期望：配置有效: hostname=mail.example.com ... 内存上限=140MiB
```

本机实测（2026-12-19，zig 0.17.1 / rustc 1.100.0）：aarch64 产物 `file` 为
`ELF 64-bit LSB pie executable, ARM aarch64`，`readelf -h` 为 `AArch64`，最高 `GLIBC_2.30`，
qemu 下 `--version`、`--check-config` 均退出码 0；另用临时配置跑 `user add` / `user list`
（覆盖 SQLite 与 Argon2 路径）也成功，说明核心运行路径可在 emulation 下工作。

qemu 只验证二进制可加载、可启动到参数解析与配置校验；systemd、端口绑定、出站投递等完整
流程仍应在真实 arm64 主机（或 arm64 容器/虚拟机）上验证：

```bash
# 在 arm64 目标机上
scp "$BIN" root@<arm64-host>:/tmp/rustmail
ssh root@<arm64-host> 'chmod +x /tmp/rustmail && /tmp/rustmail --version'
ssh root@<arm64-host> '/tmp/rustmail --config /etc/rustmail/config.toml --check-config --check-paths'
```

### 4.4 已知限制

- **Cortex-A53 erratum 843419 的链接器修复未启用**：`rustc` 对 `aarch64-unknown-linux-gnu` 默认追加
  `-Wl,--fix-cortex-a53-843419`，而 zig 0.17.1 的 `zig cc` 驱动不接受该链接参数
  （报 `unsupported linker arg`；`zig ld.lld` 本身支持，但 `zig cc` 不透传）。脚本在包装器里剔除该参数。
  受影响的仅是 Cortex-A53 核心（如树莓派 3 等早期 ARMv8 设备）上的一个极罕见链接器 veneer
  序列；Graviton / Neoverse / Ampere 等常见 arm64 服务器与树莓派 4（Cortex-A72）不受影响。
  若必须部署在受影响的 A53 硬件上，可改用 GNU ld + Ubuntu 20.04 arm64 sysroot 链接，或在 arm64
  主机上用系统 gcc 原生构建（此时 glibc 下限由构建机决定，需另行确认）。
- **glibc 目标为 2.31**：`aarch64-linux-gnu.2.31` 面向 Ubuntu 20.04 arm64（glibc 2.31）及以上；
  更老的系统（如 Debian 10 / glibc 2.28）不保证可运行。实测产物最高只要求 `GLIBC_2.30`。
- **交叉构建的验证边界**：本地只在 x86_64 主机上交叉编译 + qemu 用户态验证；GitHub Actions 的
  `ubuntu-latest` 也是 x86_64，aarch64 不做原生运行测试。真实 tag 构建由 release workflow 产出，
  首次发布后应在 arm64 机器上做一次完整安装/收发验证。
- **`readelf -V` 检查的是动态版本需求**：本项目的产物动态链接 glibc，因此能列出全部 `GLIBC_*` 需求；
  若未来改为静态链接，该检查会发现不到版本需求，需要另加断言。
- **rustup 镜像缺 aarch64 标准库**：`rustup target add aarch64-unknown-linux-gnu` 依赖镜像已同步对应
  日期与组件的 `rust-std`。本机 2026-12-19 遇到清华镜像该文件 404，此时仅设置
  `RUSTUP_DIST_SERVER=https://static.rust-lang.org` 未生效（已安装 toolchain 的
  `multirust-channel-manifest.toml` 里记录了镜像 URL）；可行做法是从官方下载
  `https://static.rust-lang.org/dist/<日期>/rust-std-<版本>-aarch64-unknown-linux-gnu.tar.xz`，
  解压后执行其中的 `install.sh --prefix=<当前 toolchain 目录>`（本机即用此法）。
  CI 中由 `dtolnay/rust-toolchain` 的 `targets` 从官方源安装，不受该镜像影响。

### 4.5 记录与安装

| 项 | x86_64 示例 | aarch64 示例 |
|---|---|---|
| 构建 commit | `<git rev-parse HEAD>` | `<git rev-parse HEAD>` |
| 产物路径 | `target/prod-glibc231/release/rustmail` | `target/prod-glibc231-aarch64/release/rustmail` |
| 产物大小 | 约 19 MiB | 约 16 MiB |
| sha256 | `<sha256sum 输出>` | `<sha256sum 输出>` |
| 最高 GLIBC 符号 | `GLIBC_2.30` | `GLIBC_2.30` |
| 发布包名 | `rustmail-<版本>-x86_64-linux-gnu.tar.gz` | `rustmail-<版本>-aarch64-linux-gnu.tar.gz` |

```bash
# 在服务器上（二进制由构建机 scp 到 /tmp 后比较）
sha256sum /tmp/rustmail
sha256sum /opt/rustmail/bin/rustmail
install -m 0755 /tmp/rustmail /opt/rustmail/bin/rustmail
```

安装步骤与 systemd 单元见 [install.md](install.md)；一键脚本见 [one-click.md](one-click.md)。
发布流程见 [RELEASING.md](../../RELEASING.md)（tag 推送后由 `.github/workflows/release.yml` 的
`x86_64` + `aarch64` 矩阵分别构建、打包，再由汇总 job 合并 `SHA256SUMS` 发布）。

## 5. 前端构建

管理面板前端（Svelte 5 + Vite 8）的产物在**编译期**通过 `include_dir!` 嵌进二进制，运行时不需要 Node、不需要静态文件目录、也不访问外部 CDN。仓库内使用的是 `package-lock.json`，因此用 npm：

```bash
cd web
npm ci            # 首次或依赖变化时
npm run build     # 产出 web/dist/
npm test          # 前端纯逻辑单测（node --test）
npm run size      # 体积统计与预算校验（gzip -9 合计 < 300 KiB）
```

顺序很重要：**先构建前端，再构建 Rust 二进制**，否则二进制里嵌的是上一次的 `dist/`。

- `web/dist` 缺失时不会让 `cargo build` 失败：`crates/rustmail-web/build.rs` 会内嵌一个无脚本的占位页并在编译时打印 warning。只跑 Rust 测试的 CI 可以不装 Node。
- `build.rs` 对 `web/dist` 逐文件声明了 `rerun-if-changed`，前端重建后再执行 `cargo build` 会重新嵌入。
- 实测体积（2026-12-03）：`dist/` 原始约 172 KiB，gzip -9 约 56.3 KiB，远低于 300 KiB 预算。

使用 pnpm 的团队可用等价命令 `pnpm install && pnpm build`，产物同样是 `web/dist/`；是否提交锁文件以仓库约定为准（当前仓库为 npm 锁文件）。

## 6. 测试门槛

合并或发布前必须全绿：

```bash
# Rust 侧
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 前端侧
cd web && npm test
```

可选但推荐的部署前验证：

```bash
# 空载 RSS（本机或测试机，需能启动服务）
bash benches/idle-rss.sh

# 崩溃安全（会 kill -9 进程，只在测试机执行）
bash benches/crash_test.sh
```

`docs/operations/verification.md` 记录了完整验收快照（fmt/clippy/test、协议 E2E、内存与崩溃注入），可作为发布前对照。

## 7. 二进制自检

```bash
# 版本
./target/prod-glibc231/release/rustmail --version

# 只校验配置结构与数值边界（不启动服务、不检查文件是否存在）
./target/prod-glibc231/release/rustmail \
  --config /etc/rustmail/config.toml --check-config

# 追加校验证书与私钥文件是否存在（两个参数一起用）
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml --check-config --check-paths
```

aarch64 产物在 x86_64 开发机上用 qemu 自检（见 §4.3）；在 arm64 服务器上把上面的
`rustmail` 换成 `/opt/rustmail/bin/rustmail` 即可。

注意：`--check-paths` **单独使用不会退出**——它校验完路径后会继续启动服务；只做检查时必须与 `--check-config` 同时给出。配置字段与校验规则见 [configuration.md](configuration.md)。

## 相关阅读

- [部署总览](index.md)
- [系统要求](requirements.md)
- [安装与首次启动](install.md)
- [配置参考](configuration.md)
- [升级](upgrade.md)
- [验证快照](../operations/verification.md)
- [前端说明](../../web/README.md)
