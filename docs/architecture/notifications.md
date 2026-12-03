# 入站拒收通知（收件人可见的拒收证据）

- 状态：已实现（2026-12-02）
- 关联：`docs/architecture/queue.md` §4（出站 DSN）、`docs/protocols/smtp-core.md` §4.2（应答码总表）、
  `docs/protocols/mail-security.md` §0.3（SPF/DMARC 判定点）
- 代码：`crates/rustmail-smtp/src/delivery/notify/`（决策 + 渲染 + 时区）、
  `crates/rustmail-smtp/src/delivery/handler.rs`（触发点）、`crates/rustmail-smtp/src/session.rs`
  （`data_rejected` 回调）

## 1. 为什么要有它

生产事故复盘：QQ 的 `MAIL FROM: <x@y>`（冒号后带空格）被本机 `501` 拒收。**收件人唯一的信息来源
是发件方 QQ 自己发的退信**——本域收件箱里没有任何痕迹，不知道"有人给我发过信、被我们拒了、为什么"。

出站失败已经有 DSN（`queue.md` §4），覆盖的是"我们把信发出去但失败，告诉发件人"。
**入站被拒是相反方向**：对端把信递给我们、我们在做成 250 之前拒了它。这时对端会自己退信，
但本域收件人什么都看不到。本模块补的就是这一段：

| 方向 | 谁失败 | 谁该知道 | 机制 |
|---|---|---|---|
| 出站（我们发出去） | 本机 | 发件人 | DSN / delayed（`queue.md` §4、§4.1） |
| **入站（对端发进来）** | **对端** | **本域收件人** | **本模块**（`postmaster@` 通知进 INBOX） |

两者**绝不交叉**：出站失败不写入收件人 INBOX，入站拒绝不产生 DSN。

## 2. 触发矩阵

只做**入站**（`PortRole::Mta` 的事务；提交端口 587/465 的本地投递失败也算入站方向）。
"通知对象"里的"管理员兜底"= `<notify.admin_account>@<hostname>`（配置项，默认 `postmaster`），
仅当 `notify.notify_admin = true` 才启用。生产没有 `postmaster` 账号时可以指向已有账号（如 `admin`）。

| 阶段 | 触发点 | 线上应答 | 原因类别（`reason`） | 通知对象 | 4xx 需开关 |
|---|---|---|---|---|---|
| `MAIL` | SPF `fail` 且 `spf_enforce`（RFC 7208 §2.5） | `550 5.7.23` | `spf_rejected` | 管理员兜底¹ | 否 |
| `MAIL` | SPF `temperror` 且 `spf_enforce` | `451 4.7.24` | `spf_temporary` | 管理员兜底¹ | 是 |
| `RCPT` | 本地用户不存在 | `550 5.1.1` | `unknown_recipient` | 管理员兜底² | 否 |
| `RCPT` | 收件人配额不足 | `452 4.2.2` | `over_quota` | 该收件人 | 是 |
| `RCPT` | 无中继权限（外部域 + 未认证） | `550 5.7.1` | `relay_denied` | 管理员兜底² | 否 |
| `DATA` | 超过 `limits.max_message_size`（会话层计数或 `data_chunk` 二次防御） | `552 5.3.4` | `message_too_big` | 已接受的本地收件人 | 否 |
| `DATA` | DATA 单行超过 1000 octets（内容语法不合法） | `500 5.5.2` | `line_too_long` | 已接受的本地收件人 | 否 |
| `DATA` | DMARC `p=reject` 且 `dmarc_enforce` | `550 5.7.1` | `dmarc_rejected` | 已接受的本地收件人 | 否 |
| `DELIVERY` | 本地 Maildir/SQLite 写入失败（配额、`InvalidUser`、IO） | `452 4.2.2` / `451 4.3.0` / `550 5.1.1` | `over_quota` / `internal_failure` / `unknown_recipient` | 该收件人 | 是 |

¹ `MAIL` 阶段还没有任何 `RCPT`，协议上无法知道收件人；只能走管理员兜底。
² 收件人本身不可用（不存在/非本域），没有可写的收件箱；只能走管理员兜底。

**刻意不通知**的情况：

| 情况 | 原因 |
|---|---|
| 命令语法错误（`500`/`501`，如 `MAIL FROM` 行本身解析失败） | 发生在协议层、**没有信封上下文**（连 `MAIL FROM` 是什么都还没确定），且与本次事故的修复（宽容解析）重复；由对端退信 + 日志覆盖（见 §9） |
| 认证失败、`503` 状态机、`421` 关停、`554` 无有效收件人 | 不是"邮件内容/投递"层面的拒绝，通知无信息量 |
| 出站队列失败、DSN 生成失败 | 属于出站方向，由 `queue.md` §4 的 DSN 覆盖 |
| 4xx 临时拒绝且 `notify_temp_failures = false`（默认） | 与 DSN `Action: delayed` 语义重叠，默认避免"两边都在响" |

## 3. 通知邮件

### 3.1 信封与头

| 项 | 取值 |
|---|---|
| 投递方式 | **直接** `store.append_from_reader(INBOX, ...)`（本域本地投递），**绕过投递期过滤器**：不读规则、不执行 move/copy/discard/forward，避免用户规则或管理员全局规则（`scope='global'`，见 `global-filters.md`）把通知搬走或再触发动作 |
| 信封发件人 / `Return-Path` / `From` | `postmaster@<server.hostname>` |
| `To` | 触发事务里的收件地址（管理员兜底时是 `<notify.admin_account>@<hostname>`） |
| `Subject` | `[rustmail] 投递被拒：<原因摘要>`；中文部分按 RFC 2047 `=?UTF-8?B?...?=` 编码并折行 |
| `Message-ID` | `<YYYYMMDDTHHMMSSZ-pid-seq@hostname>`（进程内单调递增，跨重启由 pid+时间区分） |
| 标记头 | `Auto-Submitted: auto-generated`（RFC 3834 §5）、`X-Rustmail-Notification: inbound-reject` |
| `Received` | `by <hostname> with ESMTP id <notify-id> for <收件人>; <RFC 5322 日期>`（本机生成，用于排障） |
| `MIME` | `text/plain; charset="UTF-8"` + `Content-Transfer-Encoding: 8bit`（正文为 UTF-8 中文） |
| 行尾 | 严格 CRLF（RFC 5321 §2.3.8） |

`Auto-Submitted` 与本系统的标记头同时承担**防环**职责（§5）。

### 3.2 正文

固定字段（顺序稳定，便于用户/脚本解析）：

```
这是一封由 rustmail 自动生成的通知：一封发往你邮箱的入站邮件被拒收，
因此它不会出现在你的收件箱里。本通知只描述协议事实，不含堆栈或服务器路径。

（管理员兜底时多一行：本通知投递给管理员：拒收发生在确定收件人之前，或收件人邮箱不可用。）

时间：<本地时间 +HH:MM>（UTC <YYYY-MM-DDTHH:MM:SSZ>）
阶段：<MAIL/RCPT/DATA/DELIVERY 及中文含义>
原因：<原因摘要>
SMTP 应答：<3 位码> <增强码>
对端 IP：<TCP 对端地址；未知时 unknown>
对端 HELO：<EHLO/HELO 名；未知时 unknown>
MAIL FROM：<信封发件人；空路径为 <>>
RCPT TO：<本事务已接受的收件人，逗号分隔；无则写明原因>
消息 ID：<事务 ID / 会话 ID>

查看详细日志：
  journalctl -u rustmail --since '<UTC 时间>' | grep '<会话/消息 ID>'
或在管理面板「审计日志」按时间筛选：https://<hostname>/ （登录后）

-- 
rustmail 自动通知（inbound-reject）
```

硬性约束：

- **不含堆栈、不含服务器内部路径**（`/var/spool`、`/etc/rustmail`、`crates/...` 等一律不出现；
  由单元测试 `rendered_notification_excludes_stack_and_internal_paths` 守着）；
- 所有外部输入（HELO 名、地址）先经 `received::sanitize`：去控制字符、截断 255 字节，
  因此不可能通过通知注入头部/伪造正文；
- 本地时间取 `/etc/localtime` 的 TZif（RFC 8536）当前偏移；读不到就只写 UTC 并明说
  "服务器本地时区不可用"，**绝不编造时区**；
- `journalctl --since` 用 UTC ISO 8601（与正文里的 UTC 时间一致），`grep` 用事务/会话 ID：
  `MAIL`/`RCPT` 阶段还没有 `Received:` 的 id，通知层现场生成一个并写进
  `event = inbound_reject_notify` 日志行，因此 grep 恒定有命中。

### 3.3 完整样例（单元测试用固定时钟渲染，UTC 2026-12-02T00:30:00Z + 时区 +08:00）

```
Return-Path: <postmaster@mail.example.test>
Received: by mail.example.test with ESMTP id 20261202T003000Z-000999-000001 for <alice@example.com>; Wed, 02 Dec 2026 00:30:00 +0000
Date: Wed, 02 Dec 2026 00:30:00 +0000
From: postmaster@mail.example.test
To: <alice@example.com>
Subject: [rustmail] =?UTF-8?B?5oqV6YCS6KKr5ouS77ya6YKu5Lu26LaF6L+H5pys56uZ5YWB6K6455qE5Y2V?=
 =?UTF-8?B?5bCB5aSn5bCP5LiK6ZmQ?=
Message-ID: <20261202T003000Z-000999-000001@mail.example.test>
Auto-Submitted: auto-generated
X-Rustmail-Notification: inbound-reject
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"
Content-Transfer-Encoding: 8bit

这是一封由 rustmail 自动生成的通知：一封发往你邮箱的入站邮件被拒收，
因此它不会出现在你的收件箱里。本通知只描述协议事实，不含堆栈或服务器路径。

时间：2026-12-02 08:30:00 +08:00（UTC 2026-12-02T00:30:00Z）
阶段：DATA（正文接收与内容检查）
原因：邮件超过本站允许的单封大小上限
SMTP 应答：552 5.3.4
对端 IP：192.0.2.10
对端 HELO：mx.example.org
MAIL FROM：<sender@example.org>
RCPT TO：<alice@example.com>
消息 ID：20261202T003000Z-000123-000004

查看详细日志：
  journalctl -u rustmail --since '2026-12-02T00:30:00Z' | grep '20261202T003000Z-000123-000004'
或在管理面板「审计日志」按时间筛选：https://mail.example.test/ （登录后）

-- 
rustmail 自动通知（inbound-reject）
```

## 4. 限流与去重

通知由**攻击者可触发的事件**生成（对端可以反复发被拒邮件），因此必须有界：

| 机制 | 配置键 | 默认 | 行为 |
|---|---|---|---|
| 总开关 | `notify.enabled` | `true` | `false` 时不建任何状态（零成本） |
| 每收件人每小时上限 | `notify.max_per_hour` | `10` | `0` = 不限；超限**静默丢弃**并计 `notify_suppressed_total{reason="rate_limit"}` |
| 冷却窗口 | `notify.cooldown_secs` | `60` | 同一 `(对端 IP, 信封发件人, 原因类别)` 窗口内只发一封；`0` = 不去重；命中计 `{reason="cooldown"}` |
| 管理员兜底 | `notify.notify_admin` | `false` | 没有可用收件人时是否投给兜底账号；关闭时计 `{reason="no_recipient"}` |
| 兜底账号 | `notify.admin_account` | `"postmaster"` | 兜底收件账号（local-part，投到 `<admin_account>@<hostname>`）；账号不存在时静默丢弃 + 计 `notify_total{result="failed"}`，**不会凭空创建 Maildir** |
| 4xx 通知 | `notify.notify_temp_failures` | `false` | 关闭时 4xx 拒绝不通知，计 `{reason="temp_failure"}` |

实现细节（`delivery/notify/state.rs`）：

- 限流键 = **收件账号名**（不是地址：同一账号多域别名共用一份配额）；管理员兜底用 `notify.admin_account` 的账号名，
  因此兜底通知也占该账号自己的小时配额（不能绕开上限）；
- 窗口是**固定 1 小时**（`started + count`），窗口过期后重新计数；
- 去重表键 = `(peer.ip, 规范化 MAIL FROM, reason 类别)`：同一发件人换原因（如先后触发 SPF 与超限）会各发一封；
- 两张表都有硬上限（限流 8192 项、去重 4096 项）：超限先清过期项，仍超限则**整表清空**——
  宁可短时间多通知几封，也不让内存随垃圾流量无界增长（CONTRIBUTING.md §2）；
- 决策（判断 + 扣配额）是**同步纯内存**操作，微秒级；渲染与写盘在 `spawn_blocking` 里。

### 4.1 指标（`/metrics`）

```
# HELP notify_total 入站拒收通知的投递结果
# TYPE notify_total counter
notify_total{result="sent"} 12
notify_total{result="failed"} 0
# HELP notify_suppressed_total 入站拒收通知被抑制的计数（按原因）
# TYPE notify_suppressed_total counter
notify_suppressed_total{reason="temp_failure"} 0
notify_suppressed_total{reason="loop"} 0
notify_suppressed_total{reason="no_recipient"} 3
notify_suppressed_total{reason="cooldown"} 5
notify_suppressed_total{reason="rate_limit"} 1
```

由二进制层在 `rustmail/src/app.rs` 的 `extra_metrics` 里拼进 `/metrics`（与出站、MTA-STS 指标同一出口）。

### 4.2 结构化日志

| 事件 | 级别 | 字段 | 说明 |
|---|---|---|---|
| `inbound_reject_notify` | INFO | `id`、`stage`、`reason`、`peer`、`from`、`admin`、`recipients` | 已排队（正文里的 grep ID 出现在这里） |
| `inbound_reject_notify_delivered` | INFO | `id`、`notify_id`、`user`、`uid`、`reason` | 已写入收件箱 |
| `inbound_reject_notify_failed` | WARN | `id`、`notify_id`、`user`、`error` | 投递失败（**不再发通知**） |
| `inbound_reject_notify_suppressed` | DEBUG | `id`、`stage`、`reason`、`suppressed` | 被限流/去重/防环/开关抑制 |
| `notify_admin_missing` | WARN | `id`、`account` | `notify_admin = true` 但本地没有配置的兜底账号 |

## 5. 防环

| 防线 | 判定 | 依据 |
|---|---|---|
| 空反向路径 | `MAIL FROM:<>` → 一律不发 | RFC 5321 §4.5.5（不得对空反向路径回信） |
| 头标记 | 被拒邮件的头块里有 `Auto-Submitted`（值非 `no`）、`X-Rustmail-Notification`、`X-Rustmail-DSN`、`X-Rustmail-Bounce`、或 `Content-Type: multipart/report` → 不发 | RFC 3834 §5、RFC 3462（机器可读报告不再回复） |
| 通知自身 | 通知邮件带 `Auto-Submitted: auto-generated` + `X-Rustmail-Notification: inbound-reject`：它若再被拒，命中上一条 | 本系统标记 |
| 投递失败 | 通知自己写盘失败 → 只记 `notify_total{result="failed"}` + WARN 日志，**绝不生成第二封通知** | 本模块不回调自身 |

头标记只在**头块**内判定：`DATA` 阶段由 `HeaderProbe` 流式缓存正文前 **8 KiB**（含跨块拼接头），
遇空行即封口；8 KiB 足够容纳畸形长头，缓存上限保证内存有界。正文里出现的 `Auto-Submitted:`
字样不参与判定（单元测试 `header_probe_ignores_body_only_markers`）。

命中防环时计 `notify_suppressed_total{reason="loop"}`。

## 6. 不阻塞 SMTP 应答

硬要求：**通知生成可能失败、可能很慢，但客户端看到的应答码、应答文本、时延都不能变。**

```
session.read_data_body()
  └─ 失败分支：queue_reply(err.reply())        # 应答先入队
       └─ handler.data_rejected(ctx, env, err) # 回调（默认空实现）
            └─ DeliveryService::notify_rejection(...)
                 ├─ 同步：plan()（内存决策，微秒级）+ INFO 日志
                 └─ 异步：spawn_blocking { 渲染 → store.append_from_reader(INBOX) }
```

- 回调点是**协议层**（`session.rs`）：`DATA` 正文阶段的超限/超长由会话层判定，
  业务层看不到，因此新增 `SmtpHandler::data_rejected` 默认方法（不实现 = 零成本，既有注入点不受影响）；
- `DeliveryHandler` 在 `data_abort()` 时留一份事务事实快照（id、信封、已接受的本地收件人、
  头块探针结论），`data_rejected` 直接用它，**不再查库/读盘**；
- 投递阶段（`deliver_to_targets` 的 append 失败、`data_end` 的 DMARC/spool 失败）在
  `DeliveryService` 内部就地触发通知，同样只做内存决策；
- 协议级测试 `smtp_reply_bytes_are_identical_with_and_without_notification` 对同一拒绝场景
  分别关闭/开启通知，断言客户端收到的**原始应答字节完全一致**。

## 7. 日志与审计指引

用户在通知里看到的两个入口：

1. **journalctl**（结构化日志带 `id`/`stage`/`reason`/`peer`/`from`）：
   ```bash
   journalctl -u rustmail --since '2026-12-02T00:30:00Z' | grep '20261202T003000Z-000123-000004'
   ```
   事务 ID 与 `Received:` 头的 `id` 相同，所以同一封邮件的接收/投递/拒收日志都能串起来。
2. **管理面板「审计日志」**（`https://<hostname>/`，登录后按时间筛选）：面板展示的是
   `rustmail-admin` 的 append-only JSONL 审计（`/var/log/rustmail/audit.jsonl`）。

> 注意：本模块**不写审计文件**（`rustmail-admin` 不在本次改动范围）。审计条目的产生仍由
> 现有路径负责；通知里的面板入口是"按时间筛选"的通用入口，用于交叉核对拒收发生的时间点。

## 8. 配置

```toml
[notify]
# 总开关；false 时完全不生成通知（默认 true）
enabled = true
# 每个收件人每小时最多几封通知；0 = 不限（默认 10，上限 1000）
max_per_hour = 10
# 同一 (对端 IP, 信封发件人, 原因类别) 的去重窗口（秒）；0 = 不去重（默认 60，上限 86400）
cooldown_secs = 60
# 收件箱不存在/无法确定收件人时，是否通知兜底账号（默认 false）
notify_admin = false
# 兜底收件账号（local-part，投到 <admin_account>@<hostname>；默认 "postmaster"）
# 生产若没有 postmaster 账号，改成已有管理员账号（如 "admin"）
admin_account = "postmaster"
# 4xx 临时拒绝是否也通知（默认 false，避免与 DSN Action: delayed 重复）
notify_temp_failures = false
```

校验（`rustmail-core::Config::validate`，"加载即校验"）：

| 键 | 约束 | 失败 |
|---|---|---|
| `max_per_hour` | `0..=1000`，负值在 TOML 反序列化阶段就失败 | 启动期 `ConfigError::Invalid` |
| `cooldown_secs` | `0..=86400` | 同上 |
| `admin_account` | 非空、≤64 字节、只允许字母/数字/`.`/`_`/`-`（加载时统一小写） | 同上 |
| 未知键 | `deny_unknown_fields` | 同上 |

部署文件：`deploy/production/config.toml` 与 `deploy/config.example.toml` 已带 `[notify]` 段；
缺省（不写该段）等价于上表默认值，因此旧配置无需改动即可获得通知能力。

生产当前取值：`enabled = false`（先关闭，确认通知内容/量级无误报后再打开）、
`admin_account = "admin"`（生产没有 `postmaster` 账号，管理员兜底直接投到已有的 admin 收件箱）。

## 9. 已知边界与权衡

| 边界 | 影响 | 为什么这样取舍 |
|---|---|---|
| 命令语法错误（`500`/`501`）不通知 | 本次事故的原始形态（`MAIL FROM` 带空格）落在这一类 | 协议层解析失败时既没有可信的 `MAIL FROM` 也没有收件人，通知无法定址；该形态已由宽容解析修复，且 5xx 命令错误对端必然退信 |
| `MAIL` 阶段拒绝只能通知管理员 | 需要 `notify_admin = true` 且本地存在 `admin_account` 指向的账号 | SMTP 协议在 `RCPT` 之前不知道收件人；不猜、不扫库。生产用 `admin_account = "admin"` 复用已有账号，或 `enabled = false` |
| 多收件人事务里部分本地投递失败 | 只通知**失败的那个**收件人（`deliver_to_targets` 逐收件人采集） | 已落盘的收件人收到的通知会是假警报；宁可少发 |
| 通知占收件人配额 | 配额满/接近满时通知可能投不进去（`notify_total{result="failed"}`） | 用现有 `store` 写入路径，不绕过配额；配额满本身也会在 RCPT 阶段回 `452`（若开关打开会通知） |
| 时区只解析 `/etc/localtime` | `TZ` 环境变量、`/etc/timezone` 不生效；v2+ TZif 的 POSIX 尾串不解析（DST 规则已用完的地域可能差一小时） | 不引入 `chrono`/`tz-rs`；读不到就退回 UTC 并明说 |
| 每个进程独立限流/去重 | 多进程部署（不支持）或重启后计数清零 | 单进程模型（`docs/architecture/overview.md`）；重启清零只会多通知，不会漏 |
| 通知不写审计文件 | 面板「审计日志」里没有通知条目 | 保持 `rustmail-admin` 不变；通知有独立指标与结构化日志 |

## 10. 测试覆盖

| 测试 | 类型 | 覆盖点 |
|---|---|---|
| （协议级测试分两个文件：`tests/notify_inbound.rs` 覆盖触发矩阵/限流/防环/应答不变；`tests/notify_admin_account.rs` 覆盖兜底账号可配置） | — | — |
| `data_too_big_notifies_recipient_with_full_facts` | 协议级 | DATA 超限 → 1 封；主题/阶段/原因/应答码/对端/信封/日志指引齐全；CRLF；无堆栈 |
| `data_line_too_long_notifies_recipient` | 协议级 | 单行超长（内容语法）→ `500 5.5.2` 通知 |
| `rcpt_quota_rejection_notifies_recipient_when_temp_failures_enabled` | 协议级 | 4xx + 开关打开 → 通知该收件人 |
| `rcpt_quota_rejection_is_suppressed_by_default` | 协议级 | 4xx 默认不通知（`temp_failure` 指标） |
| `unknown_recipient_is_not_notified_without_admin_fallback` | 协议级 | 无收件人 + `notify_admin=false` → 抑制 |
| `unknown_recipient_notifies_admin_when_enabled` | 协议级 | 管理员兜底 + 正文说明行 |
| `spf_rejection_notifies_admin_when_enabled` | 协议级 | SPF `550 5.7.23` → 管理员通知（对端 IP/HELO 落正文） |
| `spf_rejection_without_postmaster_records_failure_without_cascade` | 协议级 | 缺默认 `postmaster` → 只记 failed，不级联 |
| `admin_account_routes_fallback_to_configured_mailbox` | 协议级 | `admin_account = "admin"` → 兜底投到 admin 收件箱（`To:` 正确、不建 postmaster 目录） |
| `missing_configured_admin_account_is_silent` | 协议级 | 配置的兜底账号不存在 → 静默 + `failed` 指标，不建 Maildir |
| `null_sender_rejection_is_suppressed_as_loop` | 协议级 | 空反向路径防环 |
| `auto_submitted_original_is_suppressed_as_loop` | 协议级 | `Auto-Submitted` 防环 |
| `cooldown_deduplicates_repeated_rejections` | 协议级 | 冷却窗口去重 + 指标 |
| `per_recipient_hourly_limit_caps_notifications` | 协议级 | 每小时上限 + `notify_suppressed_total{reason="rate_limit"}` |
| `notifications_disabled_generates_nothing` | 协议级 | `enabled = false` 零生成、零指标 |
| `smtp_reply_bytes_are_identical_with_and_without_notification` | 协议级 | **应答逐字节不变** |
| `notification_delivery_failure_does_not_cascade` | 协议级 | 通知投递失败 → 无二次通知、无 panic、应答不变 |
| `delivery_stage_failure_notifies_recipient` | 协议级 | 投递阶段（RCPT 已接受）失败 → 阶段 DELIVERY |
| `notifications_bypass_user_filters` | 协议级 | 用户规则（Subject contains rustmail → Move Junk）不能搬走通知 |
| `bdat_too_big_notifies_recipient` | 协议级 | BDAT 路径同样触发 |
| `notify::tests::*`（15+） | 单元 | 原因映射/临时性判定、限流窗口、冷却去重、管理员兜底、渲染字段、注入防护 |
| `notify::tz::tests`（6） | 单元 | TZif v1/v2 解析、截断/垃圾输入、偏移上下限 |
| `config::tests::notify_*`（5） | 单元 | 默认值、文档示例、负数/越界、未知键 |
