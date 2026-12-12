# 教程

这里不是参考手册，而是**跟着敲就能做完**的操作路径。每篇开头写明「适合谁 / 需要多久 / 前置条件」，
结尾给出「下一步」；需要查字段、查端点、查协议条文时，回到对应的参考页。

## 选一篇开始

| 教程 | 适合谁 | 时长 | 前置条件 |
|---|---|---|---|
| [从空 VPS 上线到能收发信](vps-deploy.md) | 第一次自建邮件服务器的人 | 30–45 分钟（+ DNS 生效时间） | 一台 Ubuntu 22.04 VPS、一个域名、公网 IPv4、25 端口可用 |
| [客户端配置：Thunderbird / Outlook / Apple Mail / 手机](client-setup.md) | 服务已经起来了，只差把邮件客户端连上 | 5–15 分钟 | 一个可用的账号与口令、`mail.<域名>` 的证书已生效 |
| [接入自己的域名（BYOD）](byod.md) | 想把个人域名的邮箱搬到本站的用户与管理员 | 15–20 分钟（+ DNS TTL） | 本站已能正常收发；`[byod] enabled = true`；域名 DNS 控制权 |
| [用 REST API 做自动化](api-automation.md) | 要批量建账号、加别名、导过滤器、看队列的运维 | 15 分钟 | 管理员账号；服务器本机或已配好 nginx 反代 |
| [从 v0.1.0 升级到 v0.1.1（含回滚）](upgrade.md) | 已经在跑旧版本、要升级的运维 | 10 分钟 | 现有 v0.1.0 实例、可停机几秒、已完成一次备份 |

## 推荐顺序

```text
空机器 ──▶ VPS 上线 ──▶ 客户端配置 ──▶ (可选) 接入自有域名 ──▶ (可选) API 自动化
                                   └──▶ 日常运维：升级与回滚
```

- 只是想先看看：先读[快速开始](../getting-started/quickstart.md)，在本机 10 分钟跑一个测试实例，
  不碰 DNS、不用真域名。
- 已经上线、只想让客户端连上：直接跳 [客户端配置](client-setup.md)。
- 上线过程中报错：查[故障排查](../deployment/troubleshooting.md)，再回到对应教程。

## 读完这些还该看什么

| 需求 | 页面 |
|---|---|
| 逐项配置字段与默认值 | [配置参考](../deployment/configuration.md) |
| DNS 记录模板与常见错误 | [DNS 记录](../deployment/dns.md) |
| 证书签发、续期与热加载 | [TLS 证书与续期](../deployment/tls.md) |
| 备份、恢复与演练 | [备份与恢复](../deployment/backup-restore.md) |
| 监控指标与告警 | [监控与可观测性](../operations/observability.md) |
| 全部 API 端点契约 | [管理 API 总览](../api/index.md) |
