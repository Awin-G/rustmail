# rustmail 文档

rustmail 是一个单进程、内存可控的 Rust 邮件服务器：SMTP / IMAP / POP3 + 内置管理面板与 REST API。
文档按"使用者 → 运维 → 开发者"的路径组织。

## 我这个角色该读哪几页

| 我想…… | 从这里开始 |
|---|---|
| 先看看它是干什么的、有什么特性 | [项目 README](../README.md) |
| 5 分钟在本机跑起来 | [快速开始](getting-started/quickstart.md) |
| 配 Thunderbird / Outlook / Apple Mail | [客户端配置](getting-started/clients.md) |
| 装到一台 VPS 上对外提供服务 | [部署总览](deployment/index.md) |
| 逐项查配置字段 | [配置参考](deployment/configuration.md) |
| 接管理 API（写脚本 / 做集成） | [API 总览](api/index.md) |
| 理解内部设计（存储/队列/内存/安全） | [架构总览](architecture/index.md) |
| 核对协议合规性 | [协议合规矩阵](protocols/index.md) |
| 看性能数据、安全审计、验收标准 | [运维与质量](operations/index.md) |

## 目录

| 目录 | 内容 |
|---|---|
| [`getting-started/`](getting-started/index.md) | 概念、本地试跑、邮件客户端配置 |
| [`deployment/`](deployment/index.md) | 系统要求、构建、安装、配置参考、TLS、反向代理、DNS、防火墙、备份恢复、升级回滚、故障排查、BYOD |
| [`api/`](api/index.md) | REST API 契约：认证与 CSRF、错误码、分页、全部端点、数据模型、客户端连接参数 |
| [`architecture/`](architecture/index.md) | 进程模型、存储、队列、内存预算、安全设计、MTA-STS、通知、全局规则、ADR |
| [`protocols/`](protocols/index.md) | SMTP / IMAP / POP3 / 邮件安全协议的 MUST 清单与验收测试点 |
| [`operations/`](operations/index.md) | 监控指标、基准报告、安全审计、验收清单、验证快照 |

## 约定

- 技术文档为中文；协议术语、RFC 引用、代码标识符保持英文。
- RFC 引用一律可定位：`RFC 5321 §4.5.3.1.6`。
- 配置字段以 `crates/rustmail-core/src/config.rs` 为准；HTTP 契约以 `docs/architecture/web-api.md` 与
  `crates/rustmail-web/` 为准。文档与代码冲突时以代码为准，并回头修文档。
- 示例中的域名、IP、密码均为占位符（`mail.example.com`、`<password>`），**不要**直接用于生产。
