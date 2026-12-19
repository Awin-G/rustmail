# 架构

rustmail 的设计目标只有一个：**在公网暴露的单进程里，把邮件协议做对，同时把内存与故障面
压到可预测的范围**。下面几页是这一目标的具体展开。

| 页面 | 内容 |
|---|---|
| [架构总览](overview.md) | 部署拓扑、进程内模型（监听器/连接任务/阻塞池/队列 worker/定时任务）、crate 依赖方向、请求生命周期、配置总览、可观测性与优雅退出 |
| [存储设计](storage.md) | Maildir 兼容布局、SQLite 索引、UID/UIDVALIDITY、flags 与墓碑、fsync 策略、崩溃恢复、配额 |
| [出站队列与投递](queue.md) | 队列状态机、重试与退避、并发投递令牌、DSN 退信与回环检测、TLS 策略 |
| [内存预算](memory-budget.md) | 空载基线 + 每连接成本 + 负载峰值、容量规划公式、空闲/活跃实测曲线与采集方式 |
| [安全设计](security.md) | 最小权限、管理面隔离、会话与 CSRF、口令存储、输入校验、审计 |
| [MTA-STS](mta-sts.md) | 策略生成与发布、policy id、出站 TXT/HTTPS 拉取与强制（RFC 8461） |
| [入站拒收通知](notifications.md) | 收件人可见的拒收证据、限流与去重、防环 |
| [全局过滤器规则](global-filters.md) | 管理员作用域规则的数据模型、执行顺序与缓存失效 |
| [管理 API 契约](web-api.md) | `/api/*` 的三方契约（二进制层 / web 层 / 前端）、错误码、安全响应头 |
| [自带域名（BYOD）](byod.md) | 用户自有域名的状态机、验证、DKIM 与审批流程（默认关闭，`[byod] enabled = true` 启用） |

## 关键设计取舍

| 取舍 | 选择 | 理由 |
|---|---|---|
| 进程模型 | **单进程**承载全部协议 + 管理 API | 一台 1C1G 机器上少一层进程边界就少一层故障与内存开销；崩溃恢复只需保证一个进程的状态机 |
| TLS 位置 | **进程内终结**（[ADR-0001](adr/0001-tls-termination-in-process.md)） | 邮件端口不经 nginx，证书热加载与端口矩阵由服务自己掌握 |
| 存储 | **Maildir 布局 + 自有索引** | 磁盘上人可读、第三方工具（mbsync/notmuch/rsync）可用；索引可重建，不成为单点 |
| 落盘 | 落盘后才 ack，`always`/`batched` 可切 | 崩溃安全优先，吞吐量用组提交换，不让用户选"可能丢信" |
| 并发 | 有界 channel + 有界 JoinSet + 每连接内存预算 | 无界并发在公网服务里等价于自我 DoS |
| 扩展点 | trait 注入（`rustmail-web` 不依赖协议实现） | 管理面可以脱离邮件栈单测与演示 |

## 决策记录（ADR）

| 编号 | 主题 | 状态 |
|---|---|---|
| [ADR-0001](adr/0001-tls-termination-in-process.md) | 邮件端口脱离 nginx，TLS 由进程内 rustls 终结 | 已采纳 |
| [ADR-0002](adr/0002-byod-domains.md) | 用户自带域名（BYOD）的边界与决策 | 已被 [BYOD 设计](byod.md) 取代 |

> 文档中出现的 `D#` / `O#` 是早期架构决策与待决问题的编号，正文已就地写清结论；
> 编号本身仅为追溯用。

## 相关阅读

- [协议合规矩阵](../protocols/index.md)
- [部署总览](../deployment/index.md)
- [管理 API](../api/index.md)
- [安全审计报告](../operations/security-audit.md) — 当前状态、修复记录与遗留风险
- [和其他邮件服务器对比](../getting-started/comparison.md)
- [路线图（GitHub）](https://github.com/awin-g/rustmail/blob/main/ROADMAP.md)
