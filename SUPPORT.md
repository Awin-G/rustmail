# 获取帮助

先看文档，大多数问题在那里有答案：

| 我想…… | 文档 |
|---|---|
| 5 分钟在本机跑起来 | [`docs/getting-started/quickstart.md`](docs/getting-started/quickstart.md) |
| 部署到 VPS（证书 / DNS / 防火墙 / systemd） | [`docs/deployment/index.md`](docs/deployment/index.md) |
| 查配置字段 | [`docs/deployment/configuration.md`](docs/deployment/configuration.md) |
| 配置 Thunderbird / Outlook / Apple Mail | [`docs/getting-started/clients.md`](docs/getting-started/clients.md) |
| 接管理 API | [`docs/api/index.md`](docs/api/index.md) |
| 排查故障 | [`docs/deployment/troubleshooting.md`](docs/deployment/troubleshooting.md) |
| 核对协议合规性 | [`docs/protocols/index.md`](docs/protocols/index.md) |

## 提问与报告问题

- 使用 [issue 模板](.github/ISSUE_TEMPLATE/) 提交 bug 或功能请求；
- 提问前先搜索已有 issue，避免重复；
- 贴日志时**先脱敏**：删除口令、DKIM 私钥、真实邮箱地址、公网 IP 与证书内容；
- 提供 `rustmail --version`、操作系统、部署方式（systemd / 源码 / 其他）与复现步骤。

## 安全漏洞

**不要**通过公开 issue 报告安全问题。流程见 [`SECURITY.md`](SECURITY.md)，
优先使用仓库托管平台的私有安全报告功能。

## 支持范围

只有最新发布版本与 `main` 分支接受缺陷与安全修复；旧版本请先升级。
项目由维护者在业余时间维护，不承诺商业 SLA。
