# 系统要求

本页列出运行 rustmail 所需的最低系统条件、构建机依赖、磁盘估算与上线前必须满足的对外前提。所有数值都来自仓库内的配置默认值、systemd 单元与实测记录，不是经验估计。

## 1. 运行环境要求

| 项目 | 要求 | 说明 |
|---|---|---|
| CPU 架构 | `x86_64`（amd64）或 `aarch64`（arm64） | 官方发布包同时提供两种架构：`rustmail-<版本>-x86_64-linux-gnu.tar.gz` 与 `rustmail-<版本>-aarch64-linux-gnu.tar.gz`；其它架构未验证，需自行编译后用 `--binary` 安装 |
| glibc | ≥ 2.31 | 生产构建按 `x86_64-linux-gnu.2.31` / `aarch64-linux-gnu.2.31` 交叉链接（实测最高只要求 `GLIBC_2.30`）；Ubuntu 20.04、Debian 11 及以上满足；Ubuntu 22.04 arm64（glibc 2.35）可直接运行 aarch64 包 |
| init | systemd | 单元使用 `AmbientCapabilities`、`ProtectSystem=strict`、`LogsDirectory` 等指令；Ubuntu 20.04 自带 systemd 245 |
| 内核 | Linux（支持 `AF_INET`/`AF_INET6`/`AF_UNIX` 与 `@system-service` 系统调用集） | 单元用 `SystemCallFilter=@system-service` 收窄调用面 |
| 文件系统 | ext4 / XFS / btrfs 等支持 `fsync`、rename 与目录项持久化的本地盘 | 投递路径"先落盘再应答"，依赖真实 fsync |
| 时钟 | 启用 NTP（chrony 或 systemd-timesyncd） | TLS 证书有效期与 DKIM 签名时间都依赖正确时钟 |
| DNS | 可用的系统解析器 | 出站投递、SPF/DKIM/DMARC、MTA-STS 策略获取都走系统 DNS |

服务器上**不需要** Rust 工具链、C 编译器、Node.js 或数据库服务；这些只在构建机上出现。

## 2. 规格档位

| 档位 | vCPU | 内存 | 磁盘 | 适用场景 |
|---|---|---|---|---|
| 最小 | 1 | 512 MiB | 10 GiB | 1 个账号、收发量很低 |
| 推荐 | 1–2 | 1 GiB | 40 GiB | 10 个账号左右、带 nginx 与防爆破 |
| 更大规模 | 2+ | 按连接数增加 | 按配额线性增加 | 按[内存预算 §5](../architecture/memory-budget.md) 的公式（基线 + 连接数 × 28 KiB + 活跃余量）重算 |

依据（见 `docs/operations/benchmarks.md` 与 `docs/architecture/memory-budget.md`）：

- 空载 RSS 实测 **27 MiB** 左右；每多一条空闲 IMAPS 连接约 **+28 KiB**——250 / 500 / 1000 /
  2000 条连接实测 34.3 / 42.6 / 55.1 / 82.2 MiB，**随连接数近似线性**；
- 活跃请求会把 RSS 短时抬高：并发认证（Argon2 单次工作集约 19 MiB）与并发 FETCH 是主要来源，
  实测峰值 98.7 MiB（持续不到 1 s）；大邮件流式处理，**内存与邮件大小无关**；
- 应用层保护：`memory.soft_limit_mib = 100`（超过后拒绝新连接）、`hard_limit_mib = 140`
  （超过后断开最久空闲连接）；`hard_limit_mib` 的配置校验边界是实现侧的固定常量（数值见
  [configuration.md](configuration.md) §6），内存实际随连接数与负载增长，不受它"截断"；
- systemd 单元再给 `MemoryMax=200M` 作为 cgroup 兜底；
- 运行时固定 2 个 tokio worker 线程、最多 8 个 blocking 线程（`crates/rustmail/src/main.rs`），1 vCPU 不会被线程数拖垮；
- Argon2 单次认证工作集约 19 MiB，认证并发被限流（协议侧 2 槽 + 面板 2 槽），
  最坏 4 个并发 ≈76 MiB，叠加基线后实测峰值 98.7 MiB（20 连接同时认证，持续不到 1 s）。

因此 512 MiB 是"cgroup 200M + 操作系统与 nginx 余量"的下限；如果还要在同一台机器上跑数据库、容器或构建任务，请直接上 1 GiB 以上。

## 3. 构建机依赖

生产二进制推荐在构建机上交叉编译，不要在服务器上编译（服务器通常没有工具链，且系统 glibc 版本与构建机不一致）。
`x86_64` 与 `aarch64` 都在同一台 x86_64 构建机上用 zig 交叉编译，不需要 arm 构建机；
交叉编译 aarch64 只比 x86_64 多一个 `rustup target add aarch64-unknown-linux-gnu`。

| 依赖 | 用途 | Ubuntu/Debian | Arch |
|---|---|---|---|
| `rustc` / `cargo` | 编译，版本需满足 `Cargo.toml` 的 `rust-version = 1.100` 与 `edition 2024` | rustup 或发行版包 | rustup |
| C 编译器 | 编译 `rusqlite`（bundled SQLite）、`mimalloc`、`aws-lc-sys` | `build-essential` | `base-devel` |
| `cmake` | `aws-lc-sys` 默认走 CMake 构建 | `cmake` | `cmake` |
| `pkg-config` | 部分 C 依赖的探测 | `pkg-config` | `pkgconf` |
| `zig` | `deploy/build-for-prod.sh` 的交叉 C 编译器/链接器（两架构均用） | 需单独获取（官方压缩包或发行版仓库） | `pacman -S zig` |
| `readelf` | 校验产物 ELF 架构与最高 GLIBC 符号版本（`binutils` 提供；直接解析 ELF，不依赖宿主架构） | `binutils` | `binutils` |
| `aarch64` 标准库 | 仅交叉构建 arm64 时需要：`rustup target add aarch64-unknown-linux-gnu` | rustup | rustup |
| `qemu-aarch64`（可选） | 在 x86_64 开发机上试跑 aarch64 产物（需 aarch64 glibc sysroot，如 Arch 的 `aarch64-linux-gnu-glibc`） | `qemu-user` + 交叉 glibc | `pacman -S qemu-user aarch64-linux-gnu-glibc` |
| Node.js | 仅构建前端时需要，Vite 8 要求 `^20.19.0 \|\| >=22.12.0` | NodeSource 或 nvm | `pacman -S nodejs npm` |

一键安装（Ubuntu 20.04/22.04）：

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config cmake binutils curl
# rustup（若尚未安装）
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
# zig 不在官方源：从 ziglang.org 下载对应版本解压后加入 PATH，或使用发行版仓库
```

Arch：

```bash
sudo pacman -S --needed base-devel cmake pkgconf binutils zig nodejs npm rustup
rustup default stable   # 版本需 ≥ Cargo.toml 的 rust-version
```

## 4. 磁盘空间估算

基础占用（一次性）：

| 项 | 估算 | 依据 |
|---|---|---|
| 操作系统 + nginx | 约 1 GiB | Ubuntu 最小安装 + nginx |
| rustmail 二进制 | 约 20 MiB | 生产构建实测：x86_64 `19 MiB`（`target/prod-glibc231/release/rustmail`）、aarch64 `16 MiB`（`target/prod-glibc231-aarch64/release/rustmail`） |
| 配置、证书、DKIM 私钥 | < 1 MiB | 文本文件 |
| journald 日志 | 建议上限 50 MiB | 由 `/etc/systemd/journald.conf` 的 `SystemMaxUse` 控制 |

账号数据（随用户增长）：

| 项 | 公式/比例 | 说明 |
|---|---|---|
| 邮件正文 | 每账号 ≤ `storage.quota_default_mib`（默认 1024 MiB） | `user add --quota-mib` 可逐账号覆盖 |
| 每用户索引 | 邮箱体积的 1–2% | 每用户一个 SQLite（`/var/mail/<user>/.rustmail/index.db`） |
| 用户库 | 每账号几 KiB | `/var/lib/rustmail/rustmail.db` |
| 出站队列 | 按积压峰值预留 1 GiB | 单封上限 50 MiB，队列条数上限 100000（`queue.max_queue_items`） |
| MTA-STS 策略 | < 1 MiB | `/var/lib/rustmail/mta-sts/mta-sts.txt` |

估算公式：

```text
磁盘 ≈ 1 GiB（系统） + 20 MiB（程序） + Σ 各账号配额 × 1.02
      + 队列预留 + 日志上限 + 20% 余量
```

- 1 个账号（配额 1 GiB）：约 3 GiB → 10 GiB 磁盘足够；
- 10 个账号（各 1 GiB）：约 13 GiB → 建议 40 GiB；
- 注意 inode：Maildir 每封邮件一个文件，小文件多时先看 `df -i`。

## 5. 对外前提

上线前逐项确认，缺任何一项都会导致"服务能启动但收不到信"：

| 前提 | 要求 | 检查方法 |
|---|---|---|
| 公网 IP | 固定 IPv4（建议同时有 IPv6） | 云控制台确认；`ip -4 addr` |
| DNS 控制权 | 能添加 MX、A、TXT 记录 | 在域名商控制台确认 |
| 25 端口 | 入站可达，出站可连对端 25 | 云厂商安全组/解封申请；`nc -vz <对端 MX> 25` |
| 587/465/993/995 | 入站可达 | 安全组放行后从外网 `nc -vz <server-ip> 587` |
| 80/443 | 入站可达（证书签发、面板、MTA-STS） | `curl -I https://mail.example.com/` |
| 出站 443 | 可访问对端 MTA-STS 策略地址 | `curl -I https://mta-sts.example.com/.well-known/mta-sts.txt` |
| PTR/rDNS | 建议把 `<server-ip>` 反解为 `mail.example.com` | `dig -x <server-ip>`；向云厂商提交反解 |
| 证书 | 公信 CA 签发，SAN 覆盖 `hostname`、各 `domains`、`mta-sts.<domain>` | `openssl x509 -noout -text` 查看 SAN |
| 时间同步 | `timedatectl` 显示已同步 | `timedatectl status` |

> 占位符约定：`<server-ip>`、`<your-domain>`、`mail.example.com`、`example.com` 均为占位符，部署时替换为实际值。

云厂商常见坑：部分厂商默认封禁出站 25 端口（新账号尤甚），需要在控制台提交解封申请；只放行入站 25 而忽略出站 25 会导致本域能收信、不能向外域投递。

## 6. 依赖安装后的自检

```bash
# 构建机
rustc --version            # 需 ≥ Cargo.toml 的 rust-version（1.100）
zig version                # 生产构建必需
readelf --version | head -1   # 生产构建必需（GLIBC 符号与 ELF 架构校验）
rustc --print target-libdir --target aarch64-unknown-linux-gnu   # 仅交叉构建 arm64 时需要；目录内应有 libstd-*.rlib
node --version             # 仅前端构建需要
cmake --version | head -1

# 服务器
systemctl --version | head -1
ldd --version | head -1    # glibc ≥ 2.31
file /opt/rustmail/bin/rustmail   # 确认与目标机架构一致：x86-64 / ARM aarch64
timedatectl status | grep -i synchronized
```

## 相关阅读

- [部署总览](index.md)
- [本地与生产构建](build.md)
- [安装与首次启动](install.md)
- [证书与 TLS](tls.md)
- [DNS 记录](dns.md)
- [内存预算](../architecture/memory-budget.md)
- [基准数据](../operations/benchmarks.md)
