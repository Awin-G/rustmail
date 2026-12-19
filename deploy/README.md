# deploy —— 部署资源目录

本目录放**部署时用到的静态资源与辅助脚本**。完整的部署步骤、配置参考与运维手册在
[`docs/deployment/`](../docs/deployment/index.md)，本文件只说明目录里每个文件是干什么的。

## 文件说明

| 文件 | 用途 | 用在文档 |
|---|---|---|
| `build-for-prod.sh` | 生产构建：用 `zig cc` 以 `<arch>-linux-gnu.2.31` 为目标交叉编译（`--arch x86_64\|aarch64`），产出可在老发行版（glibc ≥ 2.31）直接运行的二进制，并校验 ELF 架构与 GLIBC 符号上限（`readelf`） | [`docs/deployment/build.md`](../docs/deployment/build.md) |
| `rustmail.service` | systemd 单元：非 root 运行、`CAP_NET_BIND_SERVICE`、沙箱与 cgroup 内存上限 | [`docs/deployment/install.md`](../docs/deployment/install.md) |
| `config.example.toml` | 带注释的配置样例（字段语义见 `/etc/rustmail/config.toml`） | [`docs/deployment/configuration.md`](../docs/deployment/configuration.md) |
| `production/config.toml` | 一份多域名生产形态的配置参考（域名/路径需按实际改） | 同上 |
| `nginx-web.conf` | nginx vhost：管理面板反代、`/metrics` 白名单、MTA-STS 静态发布 | [`docs/deployment/reverse-proxy.md`](../docs/deployment/reverse-proxy.md) |
| `fail2ban/` | 防爆破配置：`filter.d/rustmail.conf`（认证失败日志匹配）与 `jail.d/rustmail.local`（jail 参数） | [`docs/deployment/firewall.md`](../docs/deployment/firewall.md) |
| `thunderbird-test.md` | 邮件客户端人工验收清单（Thunderbird 收发/移动/搜索/附件） | [`docs/getting-started/clients.md`](../docs/getting-started/clients.md) |
| `backup.sh` | 备份/校验/恢复/轮转脚本：SQLite 在线 `.backup`、`--verify`、`--restore`（失败回滚）、`--keep`、`--include-spool`、`--root` | [`docs/deployment/backup-restore.md`](../docs/deployment/backup-restore.md) |
| `rustmail-backup.service` / `rustmail-backup.timer` | systemd 每日 03:30 自动备份（`Persistent=true`、随机延迟） | [`docs/deployment/backup-restore.md`](../docs/deployment/backup-restore.md) |
| `check-mail-ports.sh` | 邮件端口巡检：25/465/587/993/995 监听 + TLS 握手 + 证书剩余天数，支持 `--quiet`/cron | [`docs/operations/observability.md`](../docs/operations/observability.md) |
| `monitoring/` | Prometheus 告警规则（26 条）、Grafana 仪表盘（21 面板）与部署说明 | [`docs/operations/observability.md`](../docs/operations/observability.md) · [`monitoring/README.md`](monitoring/README.md) |

`*.sh` 里还有若干**一次性上线/回滚辅助脚本**，属于历史运维留存，不建议在新环境直接执行；
新环境请按 [`docs/deployment/`](../docs/deployment/index.md) 的步骤操作。

## 相关阅读

- [部署总览](../docs/deployment/index.md)
- [系统要求](../docs/deployment/requirements.md)
- [配置参考](../docs/deployment/configuration.md)
- [故障排查](../docs/deployment/troubleshooting.md)
