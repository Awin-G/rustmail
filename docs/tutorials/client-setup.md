# 教程：客户端配置（Thunderbird / Outlook / Apple Mail / 手机）

!!! abstract "适合谁 / 需要多久 / 前置条件"
    - **适合谁**：服务器已经能收发，只差把桌面或手机客户端连上的人。
    - **需要多久**：5–15 分钟（客户端首同步 1–3 分钟）。
    - **前置条件**：一个已存在的账号与口令；`mail.<你的域名>` 的证书已生效；
      手机上装了任一支持 IMAP 的邮件应用。
    - **做完的判定**：能收到别人发来的信、能发出去、重启客户端后状态（已读/文件夹）还在。

## 1. 先拿到参数

面板里「我的邮箱」页面有一块 **邮件客户端配置**，按当前账号直接给出主机、端口与加密方式，
每行右侧有复制按钮（右上角还能「复制为 Thunderbird 配置文本」）：

![我的邮箱：邮件客户端配置](../assets/screenshots/panel-user-domain-active.png)

没有面板？用 API 取同一份数据（登录会话即可，不需要管理员）：

```bash
BASE=https://mail.example.com
curl -sS -c cookies.txt -X POST "$BASE/api/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"<password>"}' > /dev/null
curl -sS -b cookies.txt "$BASE/api/me/client-config" | jq .
```

返回的 `imap` / `smtp` / `smtp_ssl` 就是下面表格里的值。字段语义见
[邮件客户端配置与 DNS 指引](../api/mailbox-client.md)。

## 2. 通用参数表

| 用途 | 主机 | 端口 | 加密方式（客户端里叫什么） | 认证 |
|---|---|---|---|---|
| 收信（IMAP，推荐） | `mail.example.com` | 993 | 隐式 TLS（Thunderbird 叫 **SSL/TLS**，Apple 叫 **SSL**） | 用户名 + 口令（`LOGIN` / `AUTH=PLAIN`） |
| 发信（提交，推荐） | `mail.example.com` | 587 | STARTTLS（先明文连接再升级 TLS） | `AUTH PLAIN` / `AUTH LOGIN` |
| 发信（提交，备选） | `mail.example.com` | 465 | 隐式 TLS（客户端里常标 **SSL**） | 同上 |
| 收信（POP3，仅下载模式） | `mail.example.com` | 995 | 隐式 TLS | `USER` / `PASS` |

!! warning "三个常见误解"
    - **主机名填 `mail.example.com`**（证书一定覆盖它）；裸域是否可用取决于你的证书 SAN，
      发布/续期时容易漏掉裸域，所以客户端统一用主机名最稳。
    - **没有 143 / 110 明文端口**，也没有 587 明文认证；客户端自动探测可能试到 143 而失败，
      所以请手工填参数，别依赖「自动配置」。
    - **用户名不需要带 `@域名`**，填主登录名或附加登录名即可；有些客户端会自动补成
      `用户名@域名`，认证层同样能解析。

## 3. Thunderbird

1. 菜单 **账户设置 → 账户操作 → 添加邮件账户**；
2. 填姓名、邮箱地址（`alice@example.com`）、口令，点「继续」——自动探测大概率失败，
   点 **手动配置**；
3. 传入服务器：

   | 字段 | 值 |
   |---|---|
   | 协议 | IMAP |
   | 服务器 | `mail.example.com` |
   | 端口 | `993` |
   | 连接安全性 | `SSL/TLS` |
   | 认证方式 | `Normal password`（普通密码） |
   | 用户名 | `alice` |

4. 传出服务器：

   | 字段 | 值 |
   |---|---|
   | 服务器 | `mail.example.com` |
   | 端口 | `587` |
   | 连接安全性 | `STARTTLS` |
   | 认证方式 | `Normal password` |
   | 用户名 | `alice` |

5. 点「重新测试」→「完成」。若 587 在你的网络被封，把端口换成 `465`、连接安全性换成 `SSL/TLS`；
6. 首次会提示证书——证书链正确时不该有警告；出现警告说明证书没部署好，
   先修证书，**不要**养成勾「永久接受」的习惯。

验证清单（更完整的人工验收项见[第三方客户端兼容性验证](../getting-started/clients.md) §3）：

- [ ] 收件箱能收到外部来信，主题/发件人/正文显示正常
- [ ] 发一封到外部信箱，对端 `Authentication-Results` 里 `spf=pass dkim=pass dmarc=pass`
- [ ] 新建/重命名/删除子文件夹（`CREATE` / `RENAME` / `DELETE`）
- [ ] 拖到 Trash、清空 Trash（`COPY` / `MOVE` / `EXPUNGE`）
- [ ] 标记已读、写一封草稿进 Drafts（`STORE` / `APPEND`）
- [ ] 发一封带 1 MB 附件的邮件，再下载回来
- [ ] 退出重开客户端，无需重配、状态保持

## 4. Outlook

Windows 上有两个不同的 Outlook，入口不一样：

**新版 Outlook（Windows 11 自带）**：设置 → 账户 → 添加账户 → 输入邮箱地址 →
若无法自动发现，选「高级设置 / IMAP」，按参数表填 `mail.example.com`、993（SSL/TLS）、587（STARTTLS）。

**经典 Outlook（Microsoft 365 桌面版）**：文件 → 添加账户 → 手动配置或其他服务器类型 →
**POP 或 IMAP** → 填账号信息：

| 字段 | 值 |
|---|---|
| 账户类型 | IMAP |
| 接收邮件服务器 | `mail.example.com` |
| 发送邮件服务器 | `mail.example.com` |
| 用户名 | `alice`（或 `alice@example.com`） |
| 密码 | 账号口令 |
| 接收加密 | SSL/TLS，端口 993 |
| 发送加密 | STARTTLS，端口 587 |

经典 Outlook 的「更多设置 → 发出服务器」里勾上「我的发出服务器要求身份验证」，并使用与接收服务器相同的凭据。

## 5. Apple Mail（macOS）

1. 系统设置 → **互联网账户** → 添加账户 → **其他邮件账户**；
2. 填姓名、邮箱地址、口令；自动配置失败时手动填：
   - 收件服务器：`mail.example.com`，类型 **IMAP**，端口 993，勾 **使用 TLS/SSL**；
   - 发件服务器：`mail.example.com`，端口 587，勾 **使用 TLS/SSL**（Apple 对 587 也走 STARTTLS），
     认证选「密码」；
3. 保存后在「邮件 → 设置 → 账户」里确认「账户信息」下的服务器与端口没被自动改掉。

## 6. 手机端

**iPhone / iPad**：设置 → 邮件 → 账户 → 添加账户 → **其他** → 添加邮件账户 →
填名称/邮箱/口令 → 选 **IMAP**：

| 字段 | 收件 | 发件 |
|---|---|---|
| 主机名 | `mail.example.com` | `mail.example.com` |
| 端口 | 993 | 587（或 465） |
| 加密 | SSL | SSL / STARTTLS |

**Android**：

- 推荐 **Thunderbird（原 K-9 Mail）**：添加账户 → 手动设置 → IMAP，参数同上；
- Gmail 应用也可以：添加其他账号 → 其他（IMAP）→ 手工填写服务器与端口；
- 部分系统自带邮件应用只提供「先填邮箱密码再自动发现」，发现失败时选「手动设置」。

**移动端注意**：手机网络切换（Wi-Fi ↔ 4G）会重连，IMAP `IDLE` 会重新建立；
这就是「每空闲连接 ≈28 KiB」的典型来源，几十条连接对 1 GiB 内存的机器完全不构成压力
（实测数据见[内存预算](../architecture/memory-budget.md)）。

## 7. 排错

| 现象 | 原因 | 处理 |
|---|---|---|
| 提示证书不受信任 / 主机名不匹配 | 用了裸域连接，或证书 SAN 没覆盖 `mail.<域>` | 客户端主机名改成 `mail.example.com`；证书按 [TLS](../deployment/tls.md) §1 覆盖全部名字 |
| 登录失败（`535` / `LOGINDISABLED`） | 客户端走了明文端口或未加密连接 | 用 993（隐式 TLS）/ 587（STARTTLS），不要用 143 / 110 |
| 能收不能发，报 `550 5.7.1` | 发件地址不是本账号的域名（例如客户端自带 `admin@本机名`） | 把发件地址改成 `alice@example.com`；Roundcube 类客户端注意 `mail_domain` 配置 |
| 收不到自己的信、`Relay access denied` | 收件域不在 `[server] domains` 里 | 补 `domains` 或改用别名；见[故障排查](../deployment/troubleshooting.md) §7 |
| 看不到「已发送 / 垃圾箱」 | 客户端没建特殊文件夹，或服务端还没补建默认邮箱 | `rustmail user repair-mailboxes --user alice`，再让客户端重新订阅 |
| 改了密码后客户端一直重试 | 旧密码已失效 | 更新客户端口令；旧密码重试不会锁号，但也不会成功 |
| 每次启动都重新同步全量 | 客户端用了 POP3 或本地缓存被清 | 改用 IMAP，并保留客户端本地缓存目录 |

> 认证失败次数会在服务端累计（`[auth] max_failed_attempts`，默认 20 次 / 15 分钟），
> 公网上还可能先被 fail2ban 封 IP。反复失败时先看
> `sudo journalctl -u rustmail -n 50 --no-pager`，别继续硬试。

## 下一步

| 我想…… | 去看 |
|---|---|
| 让用户接入自己的域名并发信 | [教程：接入自有域名](byod.md) |
| 用脚本批量建账号、加别名 | [教程：API 自动化](api-automation.md) |
| 在客户端里配过滤器/垃圾邮件规则 | 面板「我的过滤器」，接口见[过滤器 API](../api/filters.md) |
| 看懂服务端日志里的投递与认证记录 | [故障排查](../deployment/troubleshooting.md) |
