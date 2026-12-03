# 构建

本页说明三种构建产物：本地开发构建、用于部署的 glibc 兼容生产构建、以及内嵌进二进制的前端构建，并给出合并前的测试门槛与二进制自检方法。部署机不参与编译。

## 1. 构建产物一览

| 产物 | 命令 | 路径 | 能否直接部署 |
|---|---|---|---|
| 本地 release | `cargo build --release -p rustmail` | `target/release/rustmail` | 仅当目标机 glibc ≥ 构建机时 |
| 生产 release | `./deploy/build-for-prod.sh` | `target/prod-glibc231/release/rustmail` | 是（glibc 2.31 及以上） |
| 前端静态包 | `cd web && npm ci && npm run build` | `web/dist/` | 不需要单独部署，编译期内嵌进二进制 |

## 2. 工具链要求

- `rustc` / `cargo`：版本需满足 `Cargo.toml` 的 `rust-version = 1.100`，`edition 2024`；
- 生产构建额外需要 `zig`（交叉 C 编译器/链接器）与 `objdump`（binutils，符号校验）；
- 前端构建需要 Node.js：Vite 8 要求 `^20.19.0 || >=22.12.0`；
- C 依赖（`rusqlite` bundled SQLite、`mimalloc`、`aws-lc-sys`）需要系统 C 编译器与 `cmake`。

版本自检：

```bash
rustc --version
zig version
objdump --version | head -1
node --version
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

检查产物的最高符号需求：

```bash
objdump -T target/release/rustmail \
  | grep -oP 'GLIBC_\K[0-9]+\.[0-9]+' | sort -Vu | tail -1
```

结果 ≤ 目标机 glibc 版本才可用；否则按 §4 做生产构建。本地构建仍适合跑测试与压测，只是不保证可移植。

## 4. 生产构建（glibc 2.31 兼容）

### 4.1 一条命令

```bash
# 在仓库根目录；需要已安装 zig、rustc、objdump
./deploy/build-for-prod.sh
```

脚本行为（`deploy/build-for-prod.sh`）：

1. 检查 `zig`、`rustc`、`objdump` 是否存在，缺失立即失败；
2. 在临时目录生成 `zig cc` / `zig c++` / `zig ar` / `zig ranlib` 包装器，剔除 cc-rs 传入的 Rust triple，统一指向 `x86_64-linux-gnu.2.31`；
3. 导出 `RUSTFLAGS="-C linker=<zigcc>"`、`CC/CXX/AR/RANLIB` 与 `AWS_LC_SYS_CMAKE_BUILDER=0`（让 `aws-lc-sys` 走 cc builder，避开 CMake 交叉工具链）；
4. 把 `CARGO_TARGET_DIR` 设为 `target/prod-glibc231`，执行 `cargo build --release -p rustmail --locked`；
5. 用 `objdump -T` 提取最高 `GLIBC_*` 符号需求，若高于 2.31 直接报错退出；
6. 打印 `sha256sum`，并提示安装命令。

自定义产物目录（例如把编译缓存放到大盘）：

```bash
CARGO_TARGET_DIR=$HOME/.cache/cargo-target-rustmail ./deploy/build-for-prod.sh
```

脚本会把额外参数透传给 `cargo build`（例如 `--offline`）。

### 4.2 校验产物

```bash
BIN=target/prod-glibc231/release/rustmail
objdump -T "$BIN" | grep -oP 'GLIBC_\K[0-9]+\.[0-9]+' | sort -Vu | tail -1
# 期望 ≤ 2.31（实测通常为 2.30）
sha256sum "$BIN"
git rev-parse HEAD
```

把 `HEAD`、sha256 与产物大小记进发布记录；安装到服务器后再比对一次 sha256，确认传输无误。

### 4.3 记录与安装

| 项 | 值（示例格式） |
|---|---|
| 构建 commit | `<git rev-parse HEAD>` |
| 产物路径 | `target/prod-glibc231/release/rustmail` |
| 产物大小 | 约 19 MiB |
| sha256 | `<sha256sum 输出>` |
| 最高 GLIBC 符号 | `GLIBC_2.30` |

```bash
# 在服务器上（二进制由构建机 scp 到 /tmp 后比较）
sha256sum /tmp/rustmail
sha256sum /opt/rustmail/bin/rustmail
install -m 0755 /tmp/rustmail /opt/rustmail/bin/rustmail
```

安装步骤与 systemd 单元见 [install.md](install.md)。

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

注意：`--check-paths` **单独使用不会退出**——它校验完路径后会继续启动服务；只做检查时必须与 `--check-config` 同时给出。配置字段与校验规则见 [configuration.md](configuration.md)。

## 相关阅读

- [部署总览](index.md)
- [系统要求](requirements.md)
- [安装与首次启动](install.md)
- [配置参考](configuration.md)
- [升级](upgrade.md)
- [验证快照](../operations/verification.md)
- [前端说明](../../web/README.md)
