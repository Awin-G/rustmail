# rustmail 团队协作规则

本文件对**所有**在本仓库工作的 agent（含 lead 与子 agent）生效。优先级低于用户直接指令，高于默认习惯。

## 1. 语言与文档

- 汇报、提问、评审意见一律中文。
- 技术文档写中文，**协议术语、RFC 原文引用、代码标识符保持英文**。
- 引用协议必须写成 `RFC 5321 §4.5.3.1.6` 这种可定位格式，禁止只写"按规范"。

## 2. 写入范围（避免互相覆盖）

每个任务在共享任务板上声明 `write_scopes`，只改自己范围内文件：

| 范围 | 归属 |
|---|---|
| `docs/protocols/smtp*`, `docs/protocols/security*` | 协议组 A |
| `docs/protocols/imap*`, `docs/protocols/pop3*` | 协议组 B |
| `docs/legacy/` | 审计组 |
| `docs/architecture/` | 架构（lead 统筹） |
| `src/` | 按 crate/模块划分，任务描述里写明 |
| `web/` | 前端组 |
| `deploy/`, `benches/` | 运维/压测组 |

**跨范围修改前先发消息给 owner**；同一文件禁止两个 agent 并行改。

## 3. Rust 规范

- edition 2024，MSRV = 本机 stable（1.100）。
- 禁止 `unsafe`，除非有 `// SAFETY:` 注释论证并有对应测试；默认用安全封装。
- 错误：库内部 `thiserror`，边界（main/任务入口）`anyhow`；协议错误必须是**有类型的**（能映射到 SMTP/IMAP 应答码），不允许字符串拼接错误。
- 异步：tokio 多线程运行时；**禁止在 `async` 上下文里做阻塞 IO**（文件、DNS、SQLite 一律 `spawn_blocking` 或有界专用线程池）。
- 每个连接有**内存预算**：单连接缓冲上限写进配置，超限断开（防慢速攻击）。
- 所有外部输入（命令行、邮件头、协议行、配置）不可信：长度上限、字符集校验、路径穿越防护。
- 时间一律 UTC 存储，线路上用 RFC 5322 格式。

## 4. 内存预算纪律

- 内存纪律：空载基线约 27 MiB、每空闲连接约 28 KiB；实测与容量规划见 `docs/architecture/memory-budget.md`。
  运行时用 `[memory] soft_limit_mib`（默认 100）/ `hard_limit_mib`（默认 140）做保护，不是交付门槛。
- 禁止无界 channel / 无界缓存 / 无上限并发；所有队列有容量与背压。
- 大邮件（上限 50MB）必须流式处理，**不得整封读入内存**；MIME 解析用零拷贝切片。
- 每个里程碑结束跑一次内存基线（空载 + 2000 空闲连接 + 100 活跃 + 50 封 10MB 附件），数值写进 `docs/architecture/memory-budget.md`。

## 5. 测试门槛（合并前必须）

1. `cargo fmt --check`、`cargo clippy -- -D warnings`、`cargo test` 全绿。
2. 协议改动必须附带**协议级测试**（裸 TCP 发包断言应答字节），不能只测内部函数。
3. 涉及存储/队列的改动必须过崩溃安全测试（kill -9 注入）。
4. 修复 bug 必须先写复现测试（red → green）。

## 6. 提交与协作

- 提交信息：`feat(smtp): ...` / `fix(imap): ...` / `docs(protocol): ...`，正文说明影响面。
- 不提交密钥、证书、用户数据、压测原始大文件。
- 汇报格式：先结论、再证据（命令/输出）、最后风险。
- 不确定就明说，禁止猜测性描述当结论。
