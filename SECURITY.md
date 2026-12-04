# 安全策略

rustmail 是一个会直接暴露在公网、并且持有全部邮件与口令哈希的服务。安全问题的报告与处理
按本文执行。

## 支持版本

| 版本 | 状态 |
|---|---|
| `0.1.x` | 接受安全更新 |
| `main` 分支 | 接受安全更新（滚动） |

`0.1.0` 之前的开发快照不提供安全修复，请升级到已发布的 tag。

## 如何报告漏洞

**不要**通过公开 issue、讨论区或 PR 报告安全问题。

- 优先使用仓库托管平台的**私有安全报告**（Security Advisory / 私密 issue）功能；
- 若不可用，发邮件到维护者邮箱（见仓库主页），标题以 `[SECURITY]` 开头。

> **占位说明（发布前替换）**：下面的地址是占位值，首次公开发布前必须换成真实的
> 安全联系邮箱；换成邮件列表或 `security.txt` 亦可。
>
> ```
> security@example.com
> ```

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

在修复可用前，请勿公开细节或 PoC。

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
- **响应头**：CSP（无 `unsafe-inline` 脚本）、`X-Frame-Options: DENY`、`nosniff`、`Referrer-Policy`、
  生产启用 HSTS；前端不引任何外部 CDN/字体/图表库。
- **输入校验**：协议行、邮件头、配置、路径统一做长度上限与字符集校验；邮件路径规范化并防穿越。
- **邮件安全**：入站 SPF/DKIM/DMARC 校验并写 `Authentication-Results`，出站 DKIM 签名，
  MTA-STS 发布与出站强制（RFC 8461）；出站 TLS 必须校验证书链与主机名。
- **抗滥用**：连接数、单连接内存、超时、队列长度、单封大小、收件人数全部有硬上限；
  认证失败可按 `fail2ban` 规则封禁来源 IP。
- **审计**：登录、改密、配额、域名、别名、队列人工操作全部写审计日志（含操作者与来源 IP）。

## 运维方需要做的事

以下不在本项目控制范围内，但直接影响安全：

1. 为 `config.toml` 设 `0640 root:rustmail`，DKIM 私钥 `0600`；
2. 面板只经 HTTPS 反代暴露，配置里保持 `cookie_secure = true`；
3. 证书与 DKIM 密钥轮换后 `systemctl reload rustmail`（SIGHUP 重新加载，不需重启）；
4. 定期核对 `[limits]` / `[memory]` 与磁盘剩余空间，避免队列堆积；
5. 保持 fail2ban 规则与日志轮转生效（见 [`docs/deployment/firewall.md`](docs/deployment/firewall.md)）。

## 相关阅读

- [安全设计](docs/architecture/security.md)
- [安全审计报告](docs/operations/security-audit.md)
- [部署与运维](docs/deployment/index.md)
