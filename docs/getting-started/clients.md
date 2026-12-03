# 第三方客户端兼容性验证

目标（D21）：MVP 必须保证**一个开源客户端 100% 可用**，并尽可能用多个真实客户端交叉验证。
本文件记录已完成的自动化验证与仍需人工执行的部分。

## 1. 已完成：独立开源客户端（自动化）

环境：开发机，rustmail release，测试 CA 证书（SAN: `localhost`, `127.0.0.1`），账号 `admin@example.com`。

### isync/mbsync 1.5.1（IMAP 同步客户端）

```bash
# /tmp/mbsyncrc（节选）
IMAPAccount rustmail
Host localhost            # 证书 CN=localhost；用 127.0.0.1 会因证书主机名不匹配被拒
Port 10993
User admin
Pass ******
TLSType IMAPS
CertificateFile /tmp/tbtest/ca/ca.crt
IMAPStore rustmail-remote
Account rustmail
MaildirStore rustmail-local
Path /tmp/mbsync/
Inbox /tmp/mbsync/INBOX
Channel rustmail
Far :rustmail-remote:
Near :rustmail-local:
Patterns *
Create Both
Expunge Both
SyncState *

mbsync -c /tmp/mbsyncrc rustmail
```

结果：

| 检查项 | 结果 |
|---|---|
| TLS + LOGIN | ✅ |
| `LIST`/`SELECT`/`UID FETCH`、UIDVALIDITY | ✅ 3 封同步到本地 Maildir |
| 本地标记已读 → 同步回服务端（`STORE +FLAGS \Seen`） | ✅ 服务端 `FETCH FLAGS` 返回 `\Seen` |
| 空邮箱/新建文件夹（Trash） | ✅ |

> mbsync 是广泛使用的开源 IMAP 客户端（isync 项目），其同步逻辑覆盖 UID 稳定性、
> UIDVALIDITY、flags 双向同步，是比自研测试脚本更强的独立验证。

### msmtp 1.8.x（SMTP 提交客户端）

- **587 STARTTLS + AUTH PLAIN**：`msmtp -C /tmp/msmtprc -t < msg.eml` → 成功，邮件落盘并可经 IMAP 读回。
- **25 明文入站**：`msmtp -C /tmp/msmtprc25 -t` → 成功，`Received` 头正确。
- 证书校验：msmtp 使用 `tls_trust_file` 指向测试 CA，验证通过（拒绝不信任证书的行为未测）。

## 2. Roundcube Webmail 1.7.7（真实 Webmail，CDP 自动化）

环境：本机 rustmail 测试实例（`/tmp/rcsrv`；IMAP 10993 / 提交 10587，双域名
`example.com`、`mail.example.com`），Roundcube 1.7.7（Arch pacman 包，elastic 皮肤），
PHP 内置服务器 `php -S 127.0.0.1:8000 -t /usr/share/webapps/roundcubemail/public_html`，
headless Chrome（CDP `127.0.0.1:9223`）。测试账号 `admin`，密码见部署记录。

配置要点（`/etc/webapps/roundcubemail/config/config.inc.php`，仅测试机）：

- `imap_host = 'ssl://127.0.0.1:10993'`、`smtp_host = 'tls://127.0.0.1:10587'`（提交走 587 STARTTLS）；
- 自签证书：`imap_conn_options` / `smtp_conn_options` 关闭 `verify_peer` / `verify_peer_name`；
- `mail_domain = 'example.com'`：决定首个 identity 的邮箱域名（见已知限制 2）；
- 会话库 SQLite `/tmp/rc/data/sqlite.db`，日志 `/tmp/rc/logs`。

验收项（2026-12-02 实测；全部用 CDP 驱动真实浏览器点击完成，非协议层模拟）：

| # | 验收项 | 结果 | 证据 |
|---|---|---|---|
| 1 | 登录（IMAP LOGIN） | ✅ | 登录后落在 `?_task=mail&_mbox=INBOX`；`/tmp/rcsrv/log` 出现 `"IMAP 认证成功"`（user=admin，06:17:04Z 起） |
| 2 | 收件箱列出 4 封种子邮件主题 | ✅ | 列表共 5 行 = 4 封种子 + 1 封环境搭建期冒烟测试残留；4 个种子主题 `Welcome to rustmail`（2 封）、`Webmail test message`、`Third message` 全部可见；见 `webmail-01-inbox.png` |
| 3 | 打开邮件：正文、发件人、时间 | ✅ | 主题 `Third message`，发件人 `friend@example.com`，时间 `2026-12-02 14:07`，正文 `message body 3`；见 `webmail-02-message-view.png` |
| 4 | 标记未读 / 已读 | ✅ | 未读数 4 → 5 → 4，行 class 相应加/去 `unread`；见 `webmail-03-mark-unread.png` |
| 5 | 删除一封，列表数量变化 | ✅ | 选中删除后 `#messagelist` 行数 5 → 4，该 UID 行消失（邮件移入 Trash）；见 `webmail-04-delete-mail.png` |
| 6 | 新建文件夹并出现在列表 | ✅ | 设置 → 文件夹 → 建立 `Webmail-Test`，提示「成功创建文件夹」；`LIST`/`LSUB` 均返回 `Webmail-Test`，邮件页侧栏可见；见 `webmail-05-folder-created.png` |
| 7 | 写信发送到 `admin@mail.example.com`（双域名） | ✅ | 发送后自动回到收件箱，新邮件 `Webmail acceptance test (attachment)` 出现在 INBOX，同时进 Sent；见 `webmail-07-sent-folder.png`、`webmail-09-inbox-after-send.png` |
| 8 | 带附件发送（5.6 KB `.txt`） | ✅（显示有缺陷，见已知限制 3） | 上传后附件列表显示 `attach-webmail-test.txt (6 KB)`；落盘 MIME 为 `multipart/mixed`，附件 part 带 `Content-Disposition: attachment; filename=...`；见 `webmail-06-compose-attachment.png`、`webmail-08-attachment-view.png` |
| 9 | 服务端日志：IMAP 认证 + SMTP 认证 + 投递完成 | ✅ | 见下方日志摘录 |

日志摘录（`/tmp/rcsrv/log`，UTC）：

```json
{"timestamp":"2026-12-02T06:17:04.065325Z","level":"INFO","fields":{"message":"IMAP 认证成功","peer":"127.0.0.1","user":"admin"},"target":"rustmail_imap::session::auth"}
{"timestamp":"2026-12-02T06:24:13.930139Z","level":"INFO","fields":{"message":"SMTP 认证成功","event":"auth_success","user":"admin"},"target":"rustmail_smtp::delivery::handler"}
{"timestamp":"2026-12-02T06:24:13.972875Z","level":"INFO","fields":{"message":"邮件接收完成","event":"delivery","from":"admin@example.com","to":"admin@mail.example.com","with":"ESMTPSA","proto":"ESMTP","id":"20261202T062413Z-1717542-000006","bytes":8918,"local":1,"external":0,"peer":"Some(127.0.0.1:41238)","role":"Submission"},"target":"rustmail_smtp::delivery::handler"}
```

本次验收运行期间（14:17 之后）`/tmp/rc/logs/errors.log` 无新增 PHP / SMTP 错误。

截图（`docs/assets/screenshots/`，1440×1000）：

| 文件 | 内容 |
|---|---|
| `webmail-01-inbox.png` | 登录后的收件箱（4 封种子 + 1 封搭建期冒烟残留） |
| `webmail-02-message-view.png` | 打开邮件：发件人/时间/正文 |
| `webmail-03-mark-unread.png` | 标记为未读后列表状态 |
| `webmail-04-delete-mail.png` | 删除一封后的列表（数量减少） |
| `webmail-05-folder-created.png` | 新建 `Webmail-Test` 成功 |
| `webmail-06-compose-attachment.png` | 撰写页：收件人/主题/正文/附件（6 KB） |
| `webmail-07-sent-folder.png` | Sent 中的已发送副本（含附件邮件） |
| `webmail-08-attachment-view.png` | 已发送邮件查看：附件列表（正文重复内联，即已知限制 3） |
| `webmail-09-inbox-after-send.png` | 服务端投递回 INBOX 的新邮件 |

**已知限制与注意点**：

1. **自签证书**：测试实例用自签证书，Roundcube 侧必须关闭 `verify_peer` / `verify_peer_name`；
   生产部署换成受信任证书后应保持默认校验（本次未验证生产证书链）。
2. **首个 identity 的域名坑**：无 `@` 的用户名登录时，Roundcube 首个 identity 邮箱 =
   `<用户名>@<mail_domain>`。若 `mail_domain` 缺失或误设为连接主机（例如 `127.0.0.1`），
   identity 会变成 `admin@127.0.0.1`，提交时被 rustmail 以「非本账号发件人」拒绝（550）。
   处置：确认 `mail_domain='example.com'`，删除会话库并重导 schema 后重新登录即可。
   本次环境搭建阶段实测到的报错：`SMTP Error: Failed to set sender 'admin@127.0.0.1':
   5.7.1 Relay access denied (Code: 550)`（服务端日志同时记录「提交端口拒绝非本账号发件人」）。
3. **BODYSTRUCTURE 单 part 扩展字段顺序曾不符合 RFC（0.1.0 已修复，以下为当时的实测记录）**：rustmail 对单个 part 输出
   `... size [lines] disposition language location NIL(md5)`，而 `RFC 3501 §7.4.2` 规定
   `body-ext-1part = body-fld-md5 [SP body-fld-dsp [SP body-fld-lang [SP body-fld-loc ...]]]`，
   md5 必须在最前。实测 `FETCH (BODYSTRUCTURE)` 返回：
   `("TEXT" "PLAIN" ("name" "attach-webmail-test.txt") NIL NIL "BASE64" 7882 102 ("attachment" ("filename" "attach-webmail-test.txt" "size" "5760")) NIL NIL NIL)`，
   disposition 落在 `body-fld-md5` 位。Roundcube 的解析器按 RFC 取 text part 的第 9 个扩展字段
   （`rcube_imap.php:2174-2183`，`$di = 8` 后对 text part `++`）作为 disposition，读到的是 `NIL`，
   于是把该 part 当作正文 part 渲染，导致 **`text/*` 附件在正文里被重复内联显示一次**（附件列表
   仍正常，因为文件名来自 `Content-Type` 的 `name` 参数）。
   `application/octet-stream` 等二进制附件靠 `filename` 归类，显示正常（对照实验：`APPEND`
   一封带 `blob.bin` 附件的邮件，正文只有 1 个 part，附件列表正常）。
   影响面：所有依赖 `BODYSTRUCTURE` disposition 判断「附件 vs 正文」的客户端（Roundcube 上已实测；
   Thunderbird 等未实测，预计同样受影响）。
   修复点：`crates/rustmail-imap/src/mime/bodystructure.rs` 的 `render_bodystructure()`
   （把 `NIL // body-fld-md5` 移到 `render_disposition` 之前）。本次验收只记录，不改代码。
4. 附件大小上限未专门压测：本次用 5.6 KB 文件，未触及 PHP `upload_max_filesize` / Roundcube
   `max_message_size` 边界。

## 3. Thunderbird（人工验证，5 分钟）

自动化受阻原因：无头环境下 Thunderbird 依赖 libsecret/keyring 存密码，且需要窗口管理器配合，
`Xvfb` 中无法完成凭据输入（我们已确认 TLS 握手、CAPABILITY 交换在 TB 侧发起并被服务端正确处理，
但 TB 在凭据阶段挂起）。因此 Thunderbird 的最终验证放在有桌面会话的环境执行（见
`deploy/thunderbird-test.md`）。

**手动测试清单（Thunderbird 160+）**：

1. 新建账号：IMAP `imaps://mail.example.com:993`（SSL/TLS），SMTP `smtp://mail.example.com:465`（SSL/TLS）
   或 587（STARTTLS），用户名 `admin`，密码为创建账号时设置的密码；
2. 收件：外部发一封到 `admin@example.com`，TB 能收到并正确显示主题/发件人/正文；
3. 发件：从 TB 发到外部地址，检查 Gmail/QQ 侧 `Authentication-Results` 中 `spf=pass dkim=pass dmarc=pass`；
4. 文件夹：新建/重命名/删除子文件夹（验证 CREATE/RENAME/DELETE）；
5. 移动与删除：拖拽邮件到 Trash、清空 Trash（验证 COPY/MOVE/EXPUNGE）；
6. 搜索：TB 的快速搜索与"搜索邮件"（验证 SEARCH 键）；
7. 附件：发一封带 1MB 附件的邮件，再从 TB 下载回来（验证 FETCH BODY 分片）；
8. 标记与草稿：标已读/星标，写一封草稿保存到 Drafts（验证 STORE/APPEND）；
9. 双域名：把账号邮箱改为 `admin@example.com` 与 `admin@mail.example.com` 各登录一次（D19）；
10. 退出后重启 TB，确认无需重配、邮件状态保持。

## 4. 已自动化的协议级验证（补充）

| 脚本 | 覆盖 |
|---|---|
| `tests/e2e/protocol_e2e.py` | 25/587/465/993/995 端到端、RCPT 拒绝、未认证 530、未知用户 550 |
| `tests/e2e/idle_conns.py` | 空闲连接内存 |
| `benches/run_all.sh` | 吞吐/延迟/内存基线 |

## 自动化验证的边界（2026-12-02 实测记录）

| 客户端 | 自动化结果 | 说明 |
|---|---|---|
| isync/mbsync 1.5.1 | ✅ 全流程 | TLS+LOGIN+LIST+SELECT+UID FETCH+UIDVALIDITY；本地标已读 → `STORE` 回写；新建文件夹 |
| msmtp | ✅ | 587 STARTTLS+AUTH 提交、25 明文入站，均落盘可读回 |
| **Roundcube Webmail 1.7.7** | ✅ 全流程（CDP 驱动真实浏览器） | 登录、收件、读信、标已读/未读、删除、建文件夹、带附件发送、双域名投递；发现 BODYSTRUCTURE 扩展字段顺序缺陷（文本附件被重复内联） |
| **Thunderbird 161** | ⚠️ 无法无人值守 | 见下 |

**Thunderbird 无人值守的尝试与结论**：用 TB 自带的 Marionette（`--marionette` +
`MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1`，协议 3 的数组帧格式）可以建立会话并执行 chrome JS，但：

- TB 161 的 `LoginManager.addLogin` 已移除（仅 `addLoginAsync`），`nsILoginInfo` 需从
  `resource://gre/modules/LoginInfo.sys.mjs` 取 `nsLoginInfo`；
- 通过 prefs 预置账号时，`incomingServer.hostName` 在无头 profile 里读出来是 `undefined`；
- 通过 API 创建账号时，`account.incomingServer = server` 在 Marionette 沙箱中报
  `NS_ERROR_XPC_CANT_MODIFY_PROP_ON_WN`（即使 `sandbox: "system"`）。

结论：**Thunderbird 需要人工点一遍**（清单见 `deploy/thunderbird-test.md`，约 5 分钟）；
协议层兼容性已由 mbsync + msmtp + 自有 E2E 覆盖，真实 Webmail 路径已由 Roundcube 1.7.7
自动化覆盖（见 §2）。
