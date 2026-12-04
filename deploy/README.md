# deploy —— 部署资源目录

本目录放**部署时用到的静态资源与辅助脚本**。完整的部署步骤、配置参考与运维手册在
[`docs/deployment/`](../docs/deployment/index.md)，本文件只说明目录里每个文件是干什么的。

## 文件说明

| 文件 | 用途 | 用在文档 |
|---|---|---|
| `build-for-prod.sh` | 生产构建：用 `zig cc` 以 `x86_64-linux-gnu.2.31` 为目标编译，产出可在老发行版（glibc ≥ 2.31）直接运行的二进制，并用 `objdump -T` 校验 GLIBC 符号上限 | [`docs/deployment/build.md`](../docs/deployment/build.md) |
| `rustmail.service` | systemd 单元：非 root 运行、`CAP_NET_BIND_SERVICE`、沙箱与 cgroup 内存上限 | [`docs/deployment/install.md`](../docs/deployment/install.md) |
| `config.example.toml` | 带注释的配置样例（字段语义见 `/etc/rustmail/config.toml`） | [`docs/deployment/configuration.md`](../docs/deployment/configuration.md) |
| `production/config.toml` | 一份多域名生产形态的配置参考（域名/路径需按实际改） | 同上 |
| `nginx-web.conf` | nginx vhost：管理面板反代、`/metrics` 白名单、MTA-STS 静态发布 | [`docs/deployment/reverse-proxy.md`](../docs/deployment/reverse-proxy.md) |
| `fail2ban/` | 防爆破配置：`filter.d/rustmail.conf`（认证失败日志匹配）与 `jail.d/rustmail.local`（jail 参数） | [`docs/deployment/firewall.md`](../docs/deployment/firewall.md) |
| `thunderbird-test.md` | 邮件客户端人工验收清单（Thunderbird 收发/移动/搜索/附件） | [`docs/getting-started/clients.md`](../docs/getting-started/clients.md) |

`*.sh` 里还有若干**一次性上线/回滚辅助脚本**，属于历史运维留存，不建议在新环境直接执行；
新环境请按 [`docs/deployment/`](../docs/deployment/index.md) 的步骤操作。

## 相关阅读

- [部署总览](../docs/deployment/index.md)
- [系统要求](../docs/deployment/requirements.md)
- [配置参考](../docs/deployment/configuration.md)
- [故障排查](../docs/deployment/troubleshooting.md)
