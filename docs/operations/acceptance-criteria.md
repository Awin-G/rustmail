# 验收标准与质量证据

本文把项目的**设计红线**、**功能覆盖**与**可复现证据**放在一处。发版前按最后一节跑一遍即可。

> 状态约定：✅ 已验收 ／ 🟡 部分（原因已注明）。

## 1. 设计红线（写进代码的硬约束）

| # | 约束 | 验收方式 | 实测 |
|---|---|---|---|
| C1 | 内存：空载 ≈27 MB + 每空闲连接 ≈28 KiB + 活跃峰值短时上升；超限由 `[memory]` soft/hard limit 保护（[内存预算](../architecture/memory-budget.md)） | `bash benches/idle-rss.sh` 空载采样 + `tests/e2e/idle_conns.py` 连接扫档 + 压测峰值 `VmRSS` | ✅ 空载 27.1 MiB、2000 空闲 82.2 MiB、活跃峰值 98.7 MiB |
| C2 | 多域名同时可用（收发 / 认证 / DKIM / Web） | 每个域各跑一遍端到端脚本 | ✅ 双域 E2E |
| C3 | 邮件端口 TLS 在进程内终结；nginx 不做邮件代理 | 端口矩阵 + 抓包核对 | ✅ 25/465/587/993/995 直连 |
| C4 | 非 root 运行，仅监听声明的端口；管理 API 强制回环 | `systemd-analyze security` + `ss -ltnp` + `CapEff` | ✅ `User=rustmail`，`CapEff=0x400`（仅 `CAP_NET_BIND_SERVICE`） |
| C5 | 单机、1–10 用户；不依赖第三方反垃圾/杀毒 | 部署清单 | ✅ |
| C6 | 崩溃 / 断电 / OOM 后信箱与队列不损坏 | `kill -9` 注入测试 | ✅ ack 数 = 磁盘数 = 重启后可读消息数 |

## 2. 文档与协议矩阵

| 项 | 证据 |
|---|---|
| SMTP 核心 / 扩展矩阵 | [`docs/protocols/smtp-core.md`](../protocols/smtp-core.md)、[`smtp-extensions.md`](../protocols/smtp-extensions.md) |
| IMAP 核心 / 扩展矩阵 | [`imap-core.md`](../protocols/imap-core.md)、[`imap-extensions.md`](../protocols/imap-extensions.md) |
| POP3 矩阵 | [`pop3.md`](../protocols/pop3.md) |
| 邮件安全矩阵（SPF/DKIM/DMARC/MTA-STS/TLS-RPT） | [`mail-security.md`](../protocols/mail-security.md)（DANE 明确不做，附理由与将来接口） |
| 架构与 ADR | [`docs/architecture/`](../architecture/index.md)、[ADR-0001](../architecture/adr/0001-tls-termination-in-process.md) |
| REST API 契约 | [`docs/architecture/web-api.md`](../architecture/web-api.md)、[`docs/api/`](../api/index.md) |

## 3. 功能覆盖

| 能力 | 证据 |
|---|---|
| SMTP 25 入站 / 587 提交 / 465 隐式 TLS | `tests/e2e/protocol_e2e.py` 7/7 |
| IMAP 4rev1 + 扩展 | `cargo test -p rustmail-imap`；mbsync 双向 flags 实测 |
| POP3（995 隐式 TLS、STLS） | 92 个测试 + E2E |
| 出站队列 / 重试 / 退信 / delayed 警告 | 314 个 smtp 测试（含假 MX 端到端） |
| 别名与 catch-all 路由 | RCPT 阶段解析 + CLI 实测 |
| 过滤器（8 动作 × 7 字段，面板全暴露） | 113 个引擎测试 + 12 个 HTTP 矩阵测试 + 投递接线实测 |
| 邮件认证（SPF/DKIM/DMARC/MTA-STS 双向） | 202 + 53 + 314 个测试；`Authentication-Results` 实测 |
| Web 管理面板 | Svelte 内嵌（gzip 约 46 KiB）+ REST API + 真实后端 |
| 客户端可用性 | mbsync（IMAP 全流程）、msmtp（587 STARTTLS+AUTH、25 入站）自动验证通过；Thunderbird 人工验收清单见 `deploy/thunderbird-test.md` 🟡 |
| BYOD（用户自带域名） | 设计见 [ADR-0002](../architecture/adr/0002-byod-domains.md)，功能开发中 🟡 |

## 4. 质量证据

| 项 | 证据 |
|---|---|
| 静态检查 | `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings` 全绿 |
| 单元/集成测试 | `cargo test --workspace`：1,963 个测试通过 |
| 协议 E2E | 5 个邮件端口 + 面板 API，7/7 PASS |
| 崩溃注入 | W8：`kill -9` 零丢信（4/4） |
| 慢速攻击 | W9：300 条慢连接不影响正常投递 |
| 队列积压 | W10：500 封积压零丢失 |
| 空闲连接内存 | 1000 空闲 IMAPS +约 15 KiB/连接 |
| 压测与同机对照 | [基准报告 §4](benchmarks.md) |
| 安全审计 | [安全审计报告](security-audit.md) |

## 5. 性能（同机对照，详见基准报告）

| 场景 | 基线实现（baseline） | rustmail |
|---|---|---|
| 空载内存 | 113.4 MB（三进程合计） | 25.9 MB |
| 587 提交（单连接） | 156.5 msg/s | 589.5 msg/s |
| 587 提交（20 并发） | 279.7 msg/s，16/20 认证失败 | 2,919 msg/s，0 失败 |
| 25 入站（单连接） | 0.2 msg/s | 1,148 msg/s |
| 1000 空闲 IMAPS | 未能测试 | 53.8 MB（约 28.5 KiB/连接） |

小规格 VPS（1 vCPU / 981 MB）实测：空载约 47–60 MB、500 空闲 IMAPS 每连接 +5.8 KiB、
25 入站单连接 92 msg/s（10 并发 × 50 连接 228 msg/s）、压测峰值 `VmHWM` 87.4 MB < 软限 100 MB。

## 6. 一键回归（发版前跑）

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                 # 期望 1,963 全绿
bash benches/idle-rss.sh               # 空载 RSS ≤ 50MB
bash benches/crash_test.sh             # kill -9 零丢信（可选 --fsync-policy batched）
bash benches/run_all.sh                # W1–W7 基准
python3 tests/e2e/protocol_e2e.py      # 协议 E2E 7/7
```

## 相关阅读

- [基准报告](benchmarks.md)
- [安全审计报告](security-audit.md)
- [最终验证快照](verification.md)
- [内存预算](../architecture/memory-budget.md)
