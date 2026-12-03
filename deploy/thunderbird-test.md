# Thunderbird 手动验收（5 分钟）

> 自动化验证受阻于无头环境的凭据存储（libsecret 缺失），故 Thunderbird 的最终兼容性验收
> 需要在桌面会话中人工执行。以下步骤与检查点来自 `docs/getting-started/clients.md` §2。

## 前置

- 服务器已按 `deploy/README.md` 启动，`admin` 账号已创建（`rustmail user add admin`）。
- 本机 `/etc/hosts` 或 DNS 能让 `mail.example.com` 指向邮件服务器（生产环境用真实 DNS）。

## 步骤

1. **新建账号**
   - 姓名/邮箱：`admin` / `admin@example.com`
   - 收件协议：IMAP，服务器 `mail.example.com`，端口 `993`，连接安全 `SSL/TLS`，认证 `普通密码`
   - 发件协议：SMTP，服务器 `mail.example.com`，端口 `465`（SSL/TLS）或 `587`（STARTTLS），认证 `普通密码`
   - 用户名均为 `admin`，密码为创建账号时设置的密码。
   - 首次连接若提示证书不受信任：确认证书 CN/SAN 含 `mail.example.com`（生产用 TrustAsia/LE 证书，
     浏览器与 TB 都应直接信任）。

2. **收件**：从外部邮箱发到 `admin@example.com`，TB 点"获取消息"，确认出现在收件箱、
   主题/发件人/正文/时间正确、无乱码（UTF-8 中文主题也要试）。

3. **发件**：从 TB 发到外部邮箱，去 Gmail/QQ 查原始头，确认
   `Authentication-Results` 中 `spf=pass`、`dkim=pass`、`dmarc=pass`。

4. **文件夹**：新建 `Work`、改名 `Work2`、删除；确认无报错且刷新后状态一致。

5. **移动/删除**：拖邮件到 Trash → 清空 Trash，确认服务端 IMAP `EXPUNGE` 生效（可在另一客户端验证）。

6. **搜索**：TB 快速搜索与"搜索邮件"（按主题/发件人/正文）各查一次，确认能命中中文与英文。

7. **附件**：发一封 1MB 附件邮件到自己，再下载回来比对大小与哈希。

8. **标签/草稿**：标星、标已读；写一封草稿存到 Drafts，重开确认存在。

9. **双域名**：把发件身份改成 `admin@mail.example.com` 再发一封，确认外发 SPF/DKIM
   对 `mail.example.com` 同样 pass；再用 `admin@example.com` 登录 IMAP（同账号两个域都能登录）。

10. **重启**：关闭 TB 再打开，无需重配、邮件与标记保持。

## 记录

| # | 检查项 | 结果 | 备注 |
|---|---|---|---|
| 1 | 账号新建/登录 | | |
| 2 | 收件 | | |
| 3 | 发件 + 认证通过 | | |
| 4 | 文件夹增删改 | | |
| 5 | 移动/删除 | | |
| 6 | 搜索 | | |
| 7 | 附件 | | |
| 8 | 标记/草稿 | | |
| 9 | 双域名 | | |
| 10 | 重启保持 | | |

有任一项失败：把 TB 的"工具 → 开发者工具 → 错误控制台"日志与服务端 `journalctl -u rustmail`
对应时间段日志一起贴给开发侧，便于定位在协议层还是客户端配置层。
