# 部署总览

本页给出 rustmail 从一台空服务器到可以收发邮件的整体路径：部署形态、端口、安装路径和最短上线步骤。每一步都指向具体分页，细节以对应分页为准。

## 1. 单进程拓扑

```text
                         ┌──────────────── <server-ip> ────────────────┐
 互联网 ──25/587/465/993/995──▶ rustmail（单进程，User=rustmail）        │
                         │        ├─ SMTP/IMAP/POP3 监听器 ×5           │
                         │        ├─ 出站队列 worker / 定时任务         │
                         │        └─ 管理 API 127.0.0.1:8443           │
 互联网 ──80/443──▶ nginx（仅 Web）──▶ 127.0.0.1:8443（面板反代）        │
                         │                                             │
                         │  /var/mail（Maildir）                       │
                         │  /var/spool/rustmail（出站队列）             │
                         │  /var/lib/rustmail（SQLite 索引、MTA-STS）    │
                         └─────────────────────────────────────────────┘
```

- **rustmail 单进程**承载全部邮件协议、出站队列、定时任务与管理 API，没有独立数据库服务；状态落在 Maildir、SQLite 与 spool 目录。
- **邮件端口的 TLS 在进程内终结**（ADR-0001）：25/587 明文起步后 STARTTLS 升级，465/993/995 隐式 TLS；nginx 不再代理任何邮件协议。
- **管理 API 强制回环**：`[listen] admin` 不是回环地址时配置校验直接失败，面板只能经 nginx 反代访问。

## 2. 端口矩阵

| 端口 | 协议 | 加密方式 | 用途 | 是否对外 |
|---|---|---|---|---|
| 25 | SMTP | 明文 + STARTTLS | 入站邮件（MX） | 是 |
| 587 | SMTP | 明文 + STARTTLS（强制 TLS） | 客户端提交 | 是 |
| 465 | SMTPS | 隐式 TLS | 客户端提交 | 是 |
| 993 | IMAPS | 隐式 TLS | IMAP 收信 | 是 |
| 995 | POP3S | 隐式 TLS | POP3 收信 | 是 |
| 8443 | HTTP（管理 API/面板） | 明文，仅回环 | 管理 API、`/metrics` | 否，仅 nginx 反代 |
| 80/443 | HTTP/HTTPS | nginx 终结 | Web、证书签发、面板入口 | 由 nginx 承担 |

五个邮件端口的默认监听地址见 `deploy/config.example.toml`（`0.0.0.0` + 上述端口），管理 API 为 `127.0.0.1:8443`。`[listen]` 段六个字段都是必填项，没有默认值。

## 3. 安装路径

| 路径 | 内容 | 权限/属主 |
|---|---|---|
| `/opt/rustmail/bin/rustmail` | 二进制（含内嵌前端） | `0755 root:root` |
| `/etc/rustmail/config.toml` | 配置 | `0640 root:rustmail` |
| `/etc/rustmail/tls/fullchain.pem` `privkey.pem` | 邮件证书与私钥 | 私钥 `0600` |
| `/etc/rustmail/dkim/<domain>.<selector>.pem` | DKIM 私钥 | `0600` |
| `/var/lib/rustmail` | SQLite 用户库/管理库、`mta-sts/mta-sts.txt` | `0700 rustmail:rustmail` |
| `/var/spool/rustmail` | 出站队列（deferred/active/failed） | `0700 rustmail:rustmail` |
| `/var/mail/<user>/` | Maildir（INBOX 与子邮箱） | 由服务创建 |
| `/etc/systemd/system/rustmail.service` | systemd 单元（源文件 `deploy/rustmail.service`） | `0644 root:root` |
| `/var/log/rustmail` | 服务日志/审计目录（`LogsDirectory=` 自动创建） | `0755 rustmail:rustmail` |

配置、证书与目录权限的完整说明见 [install.md](install.md) 与 [tls.md](tls.md)。

## 4. 部署方式取舍

### 单机单域（推荐起步）

一台服务器、一个邮件域，`[server] hostname` 指向 `mail.example.com`，`domains = ["example.com", "mail.example.com"]`。运维面最小：一个 systemd 单元、一份证书、一套 DNS 记录。

### 一键安装脚本（推荐 VPS 生产）

`deploy/install.sh` 把上面的 10 步做成 9 步交互向导（域名 → TLS → 管理员 → 二进制 → 配置 → DKIM → systemd/nginx + 自检），支持 `--dry-run`、`--repair`、`--uninstall`、`--prefix` 与按架构自动选包，结束时打印 DNS 清单。见 [一键安装（推荐）](one-click.md)。

### Docker / docker compose

想先评估、或在已有 Docker 的宿主机上跑，用官方镜像 `ghcr.io/awin-g/rustmail` + 仓库自带的 `docker-compose.yml`（内置 nginx 面板 sidecar、命名卷持久化、`init` 首次初始化），见 [Docker 部署](docker.md)。注意：容器部署同样需要自己完成 DNS、证书与 25 端口出站，且不内置 ACME。

### 单机多域

在 `[server] domains` 里列出多个域，同一账号在任意域下都可寻址；证书需要覆盖全部 `hostname` 与 `domains`（含 `mta-sts.<domain>`）。多域不增加进程，只增加证书 SAN 与 DNS 记录维护量。

### 构建与运行分离

服务器上不装编译器：在构建机用 `deploy/build-for-prod.sh` 交叉构建 glibc 2.31 兼容的二进制，再 `install` 到服务器。这样运行环境只需要二进制、配置、证书和 systemd，详见 [build.md](build.md)。

### Web 反向代理（可选）

只有需要浏览器访问管理面板或发布 MTA-STS 策略时才安装 nginx；纯邮件收发不依赖它。vhost 与 MTA-STS 静态文件的配置见 [reverse-proxy.md](reverse-proxy.md)。

### BYOD（用户自带域名）

`[byod]` 默认 `enabled = false`（关闭时相关端点返回 `501`）；打开方式、审批流程与备份要求见 [byod.md](byod.md)。

## 5. 10 步最短上线路径

| # | 做什么 | 入口 |
|---|---|---|
| 1 | 准备服务器规格、依赖与公网前提 | [requirements.md](requirements.md) |
| 2 | 规划域名并配置 MX/A/TXT 记录 | [dns.md](dns.md) |
| 3 | 在构建机产出 glibc 兼容二进制并记录 sha256 | [build.md](build.md) |
| 4 | 创建 `rustmail` 系统用户与目录 | [install.md](install.md) |
| 5 | 安装二进制、配置与 systemd 单元 | [install.md](install.md) |
| 6 | 签发并安装证书，`--check-paths` 通过 | [tls.md](tls.md) |
| 7 | 首次启动，确认 5 个邮件端口与回环 8443 | [install.md](install.md) |
| 8 | 配置 nginx 面板反代与 MTA-STS 静态发布 | [reverse-proxy.md](reverse-proxy.md) |
| 9 | 放行端口并启用防爆破 | [firewall.md](firewall.md) |
| 10 | 创建管理员与首批账号，接入客户端 | [install.md](install.md) · [客户端接入](../getting-started/clients.md) |

上线后还需要：备份任务（[backup-restore.md](backup-restore.md)）、版本升级流程（[upgrade.md](upgrade.md)）、以及排错入口（[troubleshooting.md](troubleshooting.md)）。

## 6. 上线完成的判定标准

- `ss -ltnp` 能看到 25/587/465/993/995 五个端口，且 `8443` 只监听 `127.0.0.1`；
- `rustmail --config /etc/rustmail/config.toml --check-config --check-paths` 退出码为 0；
- 浏览器能打开 `https://mail.example.com/` 并用管理员账号登录；
- 外部邮箱向 `<user>@example.com` 发信能投递到 INBOX，本地账号向外域发信能在对端收到；
- `journalctl -u rustmail` 无持续报错，队列深度可经面板或 `/metrics` 观察。

更完整的验收清单与命令见 `docs/operations/verification.md`。

## 相关阅读

- [系统要求](requirements.md)
- [本地与生产构建](build.md)
- [安装与首次启动](install.md)
- [配置参考](configuration.md)
- [证书与 TLS](tls.md)
- [反向代理](reverse-proxy.md)
- [DNS 记录](dns.md)
- [防火墙与防爆破](firewall.md)
- [一键安装（推荐）](one-click.md)
- [Docker 部署](docker.md)
- [备份与恢复](backup-restore.md)
- [升级](upgrade.md)
- [可观测性与告警](../operations/observability.md)
- [排错](troubleshooting.md)
- [架构总览](../architecture/overview.md)
