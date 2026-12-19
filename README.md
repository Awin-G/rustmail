**中文** | [English](README.en.md)

<p align="center">
  <img src="docs/assets/logo.svg" alt="rustmail" width="112" height="112">
</p>

<h1 align="center">rustmail</h1>

<p align="center">
  <b>单进程、内存可控的 Rust 邮件服务器</b><br>
  SMTP / IMAP / POP3 + 自带 Web 管理面板，为小型自托管邮件域而做。
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="Rust 1.100+" src="https://img.shields.io/badge/rust-1.100%2B-orange.svg">
  <img alt="Tests" src="https://img.shields.io/badge/tests-2%2C030%20passing-brightgreen.svg">
  <img alt="Platform" src="https://img.shields.io/badge/platform-linux%20x86__64%20%7C%20aarch64-lightgrey.svg">
</p>

---

**一个进程同时提供 SMTP（入站/提交/出站投递）、IMAP4rev1、POP3、邮件认证、规则过滤器、
Prometheus 指标和 REST 管理 API**，前端构建产物直接嵌进二进制里——部署时不需要 Node、
不需要数据库服务、不需要反向代理参与邮件端口。

适合 1–10 个账号的自建邮件域：一台 1C1G 的 VPS 就够，空载内存约 27 MiB。
和别的邮件服务器怎么选、什么时候**别**选 rustmail，见[对比页](docs/getting-started/comparison.md)；
已知未修复项与后续计划见[安全审计报告](docs/operations/security-audit.md)与[路线图](ROADMAP.md)。

## 为什么是它

| 关注点 | rustmail 的做法 |
|---|---|
| **内存可控** | 实测空载 RSS **27 MiB** 左右，每空闲连接约 **28 KiB**、2000 条空闲连接约 82 MiB；内存随连接数近似线性，随活跃请求短时上升（大邮件流式处理、不整封入内存）；每连接有独立内存预算，超限断连而不是把进程拖死 |
| **协议完整性** | IMAP 4rev1 + 14 个可实现扩展（CONDSTORE/QRESYNC/SORT/THREAD/QUOTA/IDLE…）、ESMTP 全套扩展、POP3 全套，协议级字节断言测试 |
| **崩溃安全** | 投递落盘后才会 ack；`kill -9`、断电、OOM 后信箱与队列不损坏，索引自愈；实测 ack 数 = 磁盘数 = 重启后可读消息数 |
| **出站正确性** | 队列重试、DSN 退信（空发件人 + 双退信抑制 + 回环检测）、延迟警告、MX/TLS 校验 |
| **认证可信** | 入站 SPF/DKIM/DMARC 校验 + `Authentication-Results`，出站 DKIM 签名，MTA-STS 发布与强制 |
| **部署简单** | 非 root 运行，只要 `CAP_NET_BIND_SERVICE`；systemd 单元带完整沙箱；二进制静态链接到 glibc 2.31 兼容 |
| **可观测** | JSON 结构化日志、Prometheus 指标、带来源 IP 的审计日志 |

自带的 Web 面板同时服务两类角色：**管理员**（用户/域名/别名/队列/审计/统计/全局规则）和
**普通账号**（我的邮箱：改密、配额、客户端配置、DNS 指引、过滤器、垃圾邮件模板）。

### 内存随负载怎么变

空载 27 MiB 上下；每多一条空闲 IMAP 连接约 **+28 KiB**（2000 条约 82 MiB，近似线性）；
活跃请求会短时抬高 RSS——并发认证（Argon2 单次工作集 ~19 MiB）与并发 FETCH 是主要来源，
请求结束即回落。大邮件走流式处理，**内存与邮件大小无关**。实测数据、容量规划公式与
采集命令见[内存预算](docs/architecture/memory-budget.md)。

![内存随空闲连接与活跃负载的变化](docs/assets/memory-load.png)

## 架构

```mermaid
flowchart LR
    subgraph NET["互联网"]
        MTA["其他 MTA"]
        MAIL["邮件客户端"]
        WEB["浏览器"]
    end
    subgraph HOST["单机部署"]
        RM["rustmail<br/>单进程 · 非 root<br/>SMTP · IMAP · POP3 · 出站队列 · 管理 API"]
        STORE[("Maildir 布局<br/>+ SQLite 索引")]
        SPOOL[("出站队列<br/>spool")]
        NGINX["nginx<br/>80 / 443"]
    end
    MTA -->|25 入站| RM
    MAIL -->|587 · 465 · 993 · 995| RM
    WEB -->|443| NGINX
    NGINX -->|反代 127.0.0.1:8443| RM
    RM --- STORE
    RM --- SPOOL
```

> 邮件端口的 TLS 全部在进程内终结（[ADR-0001](docs/architecture/adr/0001-tls-termination-in-process.md)）；
> nginx 只负责 80/443 的 web、证书签发与 MTA-STS 静态发布。

| crate | 职责 |
|---|---|
| `rustmail` | 二进制入口：配置加载、TLS、监听器、信号与优雅退出、CLI |
| `rustmail-core` | 配置模型、错误类型、地址/域名规范化、日志、指标 |
| `rustmail-smtp` | SMTP 状态机、ESMTP 扩展、DKIM/SPF/DMARC 接入、出站队列、退信 |
| `rustmail-imap` | IMAP arena 零拷贝解析器、命令执行、IDLE 通知、跨会话同步 |
| `rustmail-pop3` | POP3 状态机与 IMAP 互操作锁 |
| `rustmail-store` | Maildir 读写、SQLite 索引、UID/UIDVALIDITY、配额、过滤器执行 |
| `rustmail-mailauth` | SPF / DKIM / DMARC / MTA-STS 策略（RFC 7208 / 6376 / 7489 / 8461） |
| `rustmail-filters` | 规则引擎：7 种字段 × 6 种操作符 × 8 种动作 |
| `rustmail-auth` | 账号库、Argon2 口令、密码历史、多登录名、会话与锁定 |
| `rustmail-admin` | 管理侧存储：用户/路由/队列/审计/统计/过滤器 |
| `rustmail-web` | axum 管理 API + 内嵌前端产物 |

依赖方向单向：`smtp / imap / pop3 / web → store → core`；协议 crate 之间互不依赖。

## 快速开始

```bash
# 0) 一键安装（Ubuntu/Debian，推荐）：curl -fsSL ... | sudo bash
curl -fsSL https://raw.githubusercontent.com/awin-g/rustmail/main/deploy/install.sh | sudo bash

# 0b) 或者用 Docker（Docker Engine 24+ / Compose v2；首次 init 生成配置与管理员，见下文「Docker 部署」）
RUSTMAIL_DOMAIN=example.com docker compose run --rm rustmail init && docker compose up -d --wait

# 1) 构建（不装 Node 也能编译；此时面板内嵌占位页，详见「构建与测试」）
cargo build --release -p rustmail

# 2) 校验配置（不启动服务）
./target/release/rustmail --check-config --config deploy/config.example.toml

# 3) 安装：用户 / 目录 / 配置 / systemd 单元 —— 见 docs/deployment/install.md
sudo ./target/release/rustmail user add admin --admin --config /etc/rustmail/config.toml

# 4) 起服务并验证 5 个邮件端口
sudo systemctl enable --now rustmail && ss -ltnp | grep rustmail
```

面板默认只监听 `127.0.0.1:8443`，由 nginx 反代到 `https://<your-domain>/`。
完整步骤（证书、DNS、防火墙、fail2ban）从 [部署总览](docs/deployment/index.md) 开始。

### Docker 部署（可选，官方镜像）

```bash
cp docker/env.example .env              # 至少设置 RUSTMAIL_DOMAIN=example.com
docker compose run --rm rustmail init   # 首次初始化：打印一次管理员密码 + DNS 清单
docker compose up -d --wait
```

官方镜像 `ghcr.io/awin-g/rustmail`（`linux/amd64` + `linux/arm64`；版本 tag 与 `latest`）。
compose 发布邮件端口 25/465/587/993/995 与面板 443（内置 nginx 反代到容器内回环 8443，管理 API 不直接暴露），
配置/证书/DKIM/数据/队列/Maildir 持久化在命名卷。默认自签证书仅测试；生产用 `RUSTMAIL_TLS=existing`
把可信证书放 `docker/certs/`。完整说明（环境变量、备份恢复、TLS、升级、限制）见
[`docs/deployment/docker.md`](docs/deployment/docker.md)。

### 界面

| 管理员概览 | 我的邮箱（账号自助） |
|---|---|
| ![管理员概览](docs/assets/screenshots/panel-admin-dashboard.png) | ![我的邮箱](docs/assets/screenshots/panel-user-mailbox.png) |

## 文档

| 目录 | 内容 |
|---|---|
| [`docs/getting-started/`](docs/getting-started/index.md) | 概念、5 分钟试跑、邮件客户端配置、[和其他邮件服务器对比](docs/getting-started/comparison.md) |
| [`docs/deployment/`](docs/deployment/index.md) | 系统要求、构建、安装、**逐项配置参考**、TLS、nginx、DNS、防火墙、[Docker](docs/deployment/docker.md)、[备份与恢复](docs/deployment/backup-restore.md)（含 `deploy/backup.sh` 与 systemd timer）、升级回滚、故障排查 |
| [`docs/api/`](docs/api/index.md) | 管理 API：认证与 CSRF、错误码、全部端点、数据模型、客户端连接参数 |
| [`docs/architecture/`](docs/architecture/index.md) | 进程模型、存储、队列、内存预算、安全设计、MTA-STS、ADR |
| [`docs/protocols/`](docs/protocols/index.md) | SMTP/IMAP/POP3 的 MUST 清单、验收测试点、与 RFC 条文的对应关系 |
| [`docs/operations/`](docs/operations/index.md) | [监控与告警](docs/operations/observability.md)（告警规则与仪表盘见 [deploy/monitoring/](deploy/monitoring/README.md)）、基准数据、[安全审计（当前状态）](docs/operations/security-audit.md)、验收标准 |
| [`ROADMAP.md`](ROADMAP.md) | 0.2.0 / 0.3.0 / 0.4.0 / 1.0 的方向、状态，以及明确不做的事 |
| [`README.en.md`](README.en.md) | English README（英文文档站与界面在 0.3.0 计划中） |

文档站（MkDocs Material）可在本地预览：`make docs-install && make docs-serve`。

## 构建与测试

```bash
cargo fmt --all --check                                # 格式
cargo clippy --workspace --all-targets -- -D warnings   # 静态检查（零警告门槛）
cargo test --workspace                                 # 2,030 个测试（含 doctest）
cargo doc --workspace --no-deps                        # API 文档（rustdoc 警告视为错误）
```

或一条命令跑完合并前门禁：`make check`。

管理面板是独立的 Svelte + Vite 工程，构建产物由 `crates/rustmail-web/build.rs` 在编译期
复制进二进制（`include_dir!`），**Rust 构建不依赖 Node**：

```bash
cd web && npm ci && npm run build   # 产出 web/dist，下次 cargo build 自动内嵌
cd web && npm test                  # 前端单元测试（node:test）
cd web && npm run size              # 体积预算检查（gzip 后 < 300 KiB）
```

- **Toolchain**：`edition 2024`、`rust-version = 1.100`。
- **生产构建**：`./deploy/build-for-prod.sh` —— 用 `zig cc` 以 `x86_64-linux-gnu.2.31` 为目标编译，
  产物在 `target/prod-glibc231/release/rustmail`；`--arch aarch64` 可交叉编译 arm64
  （`target/prod-glibc231-aarch64/release/rustmail`），脚本会校验 GLIBC 符号上限。
- **基准与崩溃注入**：`benches/run_all.sh`、`benches/crash_test.sh`、`benches/idle-rss.sh`。

## 设计红线

这些是写进代码与 CI 的硬约束，不是宣传语：

| # | 约束 |
|---|---|
| C1 | 内存：空载 ≈27 MiB、每空闲连接 ≈28 KiB、活跃峰值短时上升；超限由 `[memory]` soft/hard limit 保护（数据见 [内存预算](docs/architecture/memory-budget.md)） |
| C2 | 多域名同时可用（收发 / 认证 / DKIM / Web） |
| C3 | 邮件端口 TLS 在进程内终结；nginx 不参与邮件链路 |
| C4 | 服务非 root 运行，只监听配置声明的端口；管理 API 强制回环 |
| C5 | 单机、1–10 用户；不依赖第三方反垃圾/杀毒服务 |
| C6 | 崩溃 / 断电 / OOM 后信箱与队列不损坏（kill -9 注入测试） |

## 贡献与安全

- 贡献流程、提交规范、测试门槛见 [CONTRIBUTING.md](CONTRIBUTING.md)，行为准则见
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)，提问与支持范围见 [SUPPORT.md](SUPPORT.md)。
- 漏洞报告方式与支持版本见 [SECURITY.md](SECURITY.md)：首选 **GitHub Security Advisories（私密漏洞报告）**，
  **不要**通过公开 issue 报告安全问题。
- 当前已知问题、仍未修复项与 0.2.0 计划见[安全审计报告](docs/operations/security-audit.md)；
  版本方向与明确不做的事见 [ROADMAP.md](ROADMAP.md)。
- 发布流程（版本号、标签、产物校验）见 [RELEASING.md](RELEASING.md)。

## License

[MIT](LICENSE) © 2026 rustmail contributors
