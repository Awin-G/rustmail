# 运维与质量

这一栏回答三个问题：**跑起来之后看什么指标**、**性能到底是什么水平**、**安全与验收怎么证明**。

| 页面 | 内容 |
|---|---|
| [监控与可观测性](observability.md) | Prometheus 指标清单与含义、`/metrics` 访问方式、结构化日志字段、审计日志、告警规则与 Grafana 仪表盘（`deploy/monitoring/`） |
| [基准报告](benchmarks.md) | 同机对照的吞吐/延迟/内存数据、场景定义、复现命令、结论与适用边界 |
| [安全审计报告](security-audit.md) | 当前状态（v0.1.2，已修复 / 仍未修复 / 0.2.0 计划）、审计方法、正面结论，以及 2026-12-02 原始审计历史快照 |
| [验收清单](acceptance-criteria.md) | 对照设计红线逐项取证（内存、双域名、TLS、非 root、崩溃安全） |
| [最终验证快照](verification.md) | 一次全量验证的原始命令与输出（fmt/clippy/test/E2E/压测/崩溃注入） |

## 三个数字先摆在这里

| 指标 | 实测 |
|---|---|
| 空载 RSS | 约 27 MB；每空闲连接约 +28 KiB（见[内存预算](../architecture/memory-budget.md)） |
| 1000 空闲 IMAPS 连接 | 每连接约 15 KiB |
| 测试规模 | 2,030 个测试 + 7 项协议 E2E |

## 日常运维看哪里

| 症状 | 先看 |
|---|---|
| 内存上涨 | `/metrics` 的 `rustmail_memory_rss_bytes` / `rustmail_memory_accounted_bytes`，再看 `docs/architecture/memory-budget.md` |
| 邮件没投出去 | `/metrics` 的 `rustmail_queue_depth` / `rustmail_queue_deferred`，`journalctl -u rustmail`，`/api/queue` |
| 认证失败暴涨 | 日志 `event=auth_failure`，fail2ban 状态（见[防火墙](../deployment/firewall.md)） |
| 5xx / 面板异常 | `journalctl -u rustmail` + 错误响应的 `request_id` 反查 |

## 相关阅读

- [部署与运维](../deployment/index.md)
- [故障排查](../deployment/troubleshooting.md)
- [管理 API](../api/index.md)
- [路线图（GitHub）](https://github.com/awin-g/rustmail/blob/main/ROADMAP.md) — 0.2.0 安全收口与备份/监控计划
- [和其他邮件服务器对比](../getting-started/comparison.md)
