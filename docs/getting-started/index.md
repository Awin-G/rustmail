# 开始使用

面向第一次接触 rustmail 的人。读完这几页就能在本地跑起来、并让邮件客户端连上。

| 页面 | 内容 |
|---|---|
| [快速开始](quickstart.md) | 10 分钟内在本机起一个测试实例（自带自签证书、高位端口），验证 SMTP/IMAP 与面板 |
| [客户端配置](clients.md) | Thunderbird / Outlook / Apple Mail / 移动端 的服务器地址、端口、加密方式与常见坑 |
| [和其他邮件服务器对比](comparison.md) | 和 Postfix + Dovecot、Mailcow、Docker Mailserver、Maddy 的取舍，以及什么时候**别**选 rustmail |

装到真实域名、对外提供服务请直接看[部署总览](../deployment/index.md)。

## 先理解三件事

### 1. 它是一个进程，不是一组服务

SMTP、IMAP、POP3、出站队列、定时任务和管理 API 全在**一个二进制**里，进程内只有一个 tokio 运行时
和少量后台任务。存储是文件系统（Maildir 布局）+ 嵌入式 SQLite，**不需要**外部数据库。

这带来两个直接后果：

- 部署简单：装一个二进制 + 一个配置 + 一个 systemd 单元；nginx 只用于 80/443 的 Web 面板。
- 内存可预期：空载约 30 MB，配置里有软/硬两档上限（`[memory]`），超限先拒绝新连接再断开最旧空闲连接。

### 2. 端口各管什么

| 端口 | 协议 | 用途 | 认证 |
|---|---|---|---|
| 25 | SMTP | 接收其它 MTA 投来的邮件 | 无（靠 SPF/DKIM/DMARC + DNSBL 判定） |
| 587 | SMTP + STARTTLS | 客户端提交发信 | `AUTH PLAIN`/`LOGIN` |
| 465 | SMTPS（隐式 TLS） | 客户端提交发信（老客户端常用） | 同上 |
| 993 | IMAPS（隐式 TLS） | 客户端收信 | `LOGIN`/`AUTHENTICATE` |
| 995 | POP3S（隐式 TLS） | 老客户端收信 | `USER`/`PASS` |
| 8443 | HTTP | 管理 API + 面板（**只绑回环**） | Cookie 会话 + CSRF |

**不提供** 143 / 110 的明文端口，也不提供 587 上的明文认证。

### 3. 域名、账号、邮箱三者的关系

- `server.hostname` 是这台机器的对外主机名（EHLO/Received 用），`server.domains` 是**本地投递域**列表；
  同一账号在这些域下都可以寻址（`alice@example.com` 与 `alice@mail.example.com` 进同一个收件箱）。
- 一个账号有**一个主登录名**（不可改不可删）和若干附加登录名（`[auth].max_login_names`，默认 2），
  都认证到同一账号、共用一个收件箱。
- 每封邮件落在 `/var/mail/<账号>/` 下的 Maildir 目录，索引在 `/var/lib/rustmail/`。

## 相关阅读

- [快速开始](quickstart.md)
- [客户端配置](clients.md)
- [和其他邮件服务器对比](comparison.md)
- [部署总览](../deployment/index.md)
- [配置参考](../deployment/configuration.md)
- [路线图（GitHub）](https://github.com/awin-g/rustmail/blob/main/ROADMAP.md)
