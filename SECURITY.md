# 安全策略

rustmail 是一个会直接暴露在公网、并且持有全部邮件与口令哈希的服务。安全问题的报告与处理
按本文执行。

## 支持版本

| 版本 | 状态 |
|---|---|
| `0.1.x` | 接受安全更新 |
| `0.2.x` | 当前版本，接受安全更新 |
| `main` 分支 | 接受安全更新（滚动） |

`0.1.0` 之前的开发快照不提供安全修复，请升级到已发布的版本。修复会尽量回移到受支持的
`0.1.x`；新功能与较大范围的加固只进入下一个次版本。

## 如何报告漏洞

**不要**通过公开 issue、讨论区或 PR 报告安全问题。

1. **首选：GitHub Security Advisories（私密漏洞报告）**。本仓库已启用 GitHub 的
   [private vulnerability reporting](https://github.com/awin-g/rustmail/security/advisories/new)：
   在仓库的 **Security → Report a vulnerability** 提交，报告只对维护者可见，并可在同一
   私密线程里协调修复与披露。
2. **次选：通过 GitHub 联系维护者**。如果不方便使用 Security Advisories，可以经 GitHub
   账号（仓库主页/维护者个人主页所列方式）联系，**只说明「需要私密安全渠道」，不要在
   公开信息里贴漏洞细节或 PoC**；维护者会回到私密渠道继续。

报告前可以先看[安全审计报告](docs/operations/security-audit.md)的「仍未修复」清单；已知项
仍欢迎补充新的影响面或复现方式，但无需重复提交同一个问题。

报告请包含：

1. 受影响的版本 / commit；
2. 复现步骤或 PoC（可直接贴命令与协议字节）；
3. 影响评估（能否远程触发、是否需要认证、影响机密性/完整性/可用性哪一面）；
4. 若有修复建议，附 patch 或思路。

## 响应流程

| 阶段 | 目标时限 |
|---|---|
| 确认收到 | 3 个工作日 |
| 初步定级（CVSS + 影响面） | 7 个工作日 |
| 修复与私密协调 | 视复杂度，高危优先发布 patch |
| 公开披露 | 修复版本发布后，经报告者同意公布致谢 |

在修复可用前，请勿公开细节或 PoC。修复版本会写进 [CHANGELOG.md](CHANGELOG.md)；需要时
会通过 GitHub Security Advisory 发布通告。

## 安全设计要点

细节见 [`docs/architecture/security.md`](docs/architecture/security.md)，这里只列与外部评估相关的结论：

- **最小权限运行**：systemd 下以专用 `rustmail` 用户运行，只需 `CAP_NET_BIND_SERVICE` 绑定低位端口；
  `NoNewPrivileges`、`ProtectSystem=strict`、`ProtectHome`、`PrivateTmp`、系统调用过滤与 cgroup 内存上限
  由单元文件统一施加。
- **管理面不出网**：管理 API 强制绑定回环地址（配置校验阶段拒绝非回环 `listen.admin`），
  对外只经 nginx 反代；`GET /metrics` 同样仅回环可访问。
- **会话与 CSRF**：Cookie 会话（`HttpOnly` + `SameSite=Strict` + 生产 `Secure`），滑动过期；
  所有状态变更请求要求 `X-CSRF-Token` 常量时间比较 + `Origin`/`Sec-Fetch-Site` 同源校验。
- **口令**：argon2id（参数见 `[auth] argon2_*`），每口令独立盐；密码历史识别"旧密码重试"
  但不计失败、不锁号；账号级锁定阈值与窗口可配。
- **认证成本**：协议侧与面板侧各有并发闸门（各 2 槽，等待超时返回 `454` / `NO [UNAVAILABLE]` /
  `503`），面板登录与自助改密另有 per-IP 令牌桶；密码历史只比对最近 2 条，单次失败最多 3 次
  argon2id。
- **响应头**：CSP（无 `unsafe-inline` 脚本）、`X-Frame-Options: DENY`、`nosniff`、`Referrer-Policy`、
  生产启用 HSTS；前端不引任何外部 CDN/字体/图表库。
- **输入校验**：协议行、邮件头、配置、路径统一做长度上限与字符集校验；邮件路径规范化并防穿越；
  IMAP 未认证字面量上限 8 KiB，认证后按每连接内存预算执行。
- **邮件安全**：入站 SPF/DKIM/DMARC 校验并写 `Authentication-Results`，出站 DKIM 签名，
  MTA-STS 发布与出站强制（RFC 8461）；出站 TLS 必须校验证书链与主机名。
- **抗滥用**：连接数、单连接内存、超时、队列长度、单封大小、收件人数全部有硬上限；
  认证失败可按 `fail2ban` 规则封禁来源 IP。
- **审计**：登录、改密、配额、域名、别名、队列人工操作全部写审计日志（含操作者与来源 IP）。

## 运维方需要做的事

以下不在本项目控制范围内，但直接影响安全：

1. 为 `config.toml` 设 `0640 root:rustmail`，DKIM 私钥 `0600`；优先用 `private_key_path` 引用独立密钥
   文件并按域拆分，而不是把私钥内联进配置；
2. 面板只经 HTTPS 反代暴露，配置里保持 `cookie_secure = true`；nginx worker 尽量不以 root 运行；
3. 证书与 DKIM 密钥轮换后 `systemctl reload rustmail`（SIGHUP 重新加载，不需重启）；
4. 定期核对 `[limits]` / `[memory]` 与磁盘剩余空间，避免队列堆积；为队列与 spool 预留足够
   磁盘余量（磁盘上限计划在 0.2.0 提供，以 Release 为准）；
5. 保持 fail2ban 规则与日志轮转生效（见 [`docs/deployment/firewall.md`](docs/deployment/firewall.md)）；
6. **做备份并演练恢复**：邮件、账号库、队列与 DKIM 私钥都需要备份；步骤与脚本见
   [`docs/deployment/backup-restore.md`](docs/deployment/backup-restore.md)；
7. **接入监控告警**：证书到期、队列积压、投递失败率、RSS、磁盘与 `/metrics` 采集停滞，
   指标与告警规则见 [`docs/operations/observability.md`](docs/operations/observability.md)；
8. **尽早启用 DMARC 强制**：不要把 `dmarc_enforce` 永久留在只记录模式，策略收紧顺序见
   [安全审计报告](docs/operations/security-audit.md) H-6；
9. **保持操作系统与依赖有补丁通道**：不要运行已 EOL 的发行版；升级前先备份并预留停机窗口。

## 相关阅读

- [安全设计](docs/architecture/security.md)
- [安全审计报告（当前状态 v0.1.2）](docs/operations/security-audit.md)
- [备份与恢复](docs/deployment/backup-restore.md)
- [监控与可观测性](docs/operations/observability.md)
- [路线图](ROADMAP.md)
- [部署与运维](docs/deployment/index.md)
