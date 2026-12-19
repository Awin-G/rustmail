# IMAP4rev1 核心协议合规矩阵（RFC 3501）

> 归属：POP3 实现 ｜ 日期：2026-12-01 ｜ 状态：已实现（0.1.0）（**后续编码的唯一依据**）
> 服务端形态：993 由 nginx 终结 TLS 转发明文；143/10993 明文 + 可选 STARTTLS（见 `docs/internal/decisions.md` D11、`docs/internal/open-questions.md` O2）
> 配套：`docs/protocols/imap-extensions.md`（扩展矩阵）、`docs/protocols/pop3.md`
> 原文存档：`docs/protocols/rfc/3501.txt`、`docs/protocols/rfc/2088.txt`、`docs/protocols/rfc/2177.txt`、`docs/protocols/rfc/4315.txt`、`docs/protocols/rfc/7162.txt`、`docs/protocols/rfc/1939.txt`

---

## 0. 本文约定

| 记号 | 含义 |
|---|---|
| MUST / MUST NOT | RFC 3501 §1.2 定义的规范性要求（大写英文原词） |
| SHOULD / MUST NOT | 同上；偏离必须在代码里留注释说明理由 |
| `RFC 3501 §6.4.5` | 可定位引用；只写"按规范"一律视为缺陷 |
| **验收** | 默认为**裸 TCP 字节断言**（对应 CONTRIBUTING.md §4 的协议级测试要求），imaptest 作为补充 |
| 🔴 | MVP 必须做对，做错会导致客户端不可用或数据损坏 |
| 🟡 | MVP 要做，但可先简化，后续补齐 |
| ⚪ | 明确不做或推迟（写明理由） |

术语在正文中保持英文：`tag`、`untagged response`、`continuation request`、`literal`、`sequence set`、`UID`、`mailbox`、`selected state`、`FETCH item`、`response code`。

**核心原则**：IMAP 是**双向异步**协议。客户端可以在任何时刻收到服务器主动推送的 untagged 应答，服务器也可以在命令执行中途推送。所有解析与状态机设计都必须围绕这一点，不能写成"请求-应答"式同步逻辑。

---

## 1. 范围与实现口径

### 1.1 MVP 覆盖

- RFC 3501 全部命令、全部应答、全部 `FETCH` 数据项、全部 `SEARCH` 键。**不允许"只实现客户端用到的子集"**（`docs/internal/decisions.md` D4）。
- 传输层为 CRLF 分隔的文本行 + 二进制 `literal`。
- 邮箱命名使用 modified UTF-7（`RFC 3501 §5.1.3`），层次分隔符 `/`（Maildir 目录天然对应）。
- 存储：Maildir 兼容布局 + SQLite 索引（UID / flags / MIME summary），见 `docs/internal/open-questions.md` O8。

### 1.2 明确不在本文范围

- 扩展命令与扩展应答（`IDLE`/`UIDPLUS`/`CONDSTORE` 等）→ `docs/protocols/imap-extensions.md`。
- IMAP4rev2（`RFC 9051`）的差异条款 → 只在扩展文档里作为"未来兼容"备注；MVP 只声明 `IMAP4rev1`。
- TLS 握手本身（rustls）→ `docs/architecture/security.md` §3 与 [ADR-0001](../architecture/adr/0001-tls-termination-in-process.md)。

### 1.3 三个全局红线

1. 🔴 **任何 `FETCH`/`SEARCH`/`COPY`/`APPEND` 路径都不得整封读入内存**（邮件上限 50MB，CONTRIBUTING.md §2）。内存占用必须与邮件体积无关，只与并发连接数有关。
2. 🔴 **不得在 async 上下文做阻塞 IO**（CONTRIBUTING.md §2）：Maildir 文件读写、SQLite 一律 `spawn_blocking` 或有界专用线程池；索引写入走单写者 actor。
3. 🔴 **服务器主动推送的 untagged 应答与命令应答必须严格有序**，且 `EXPUNGE` 推送规则由 `RFC 3501 §5.5` 与 `§7.4.1` 强约束（详见 §12）；写错会导致客户端 seqno 错乱、删错邮件。

---

## 2. 链路层（RFC 3501 §2.1）

| 项 | 要求 | RFC | 实现要点 |
|---|---|---|---|
| 行结束符 | 客户端命令行以 `CRLF` 结束；服务器应答行以 `CRLF` 结束 | §2.1 | 只认 `\r\n`；收到裸 `\n` 或裸 `\r` 一律视为协议错误 |
| 字符集 | 协议文本为 7-bit US-ASCII；`literal` 内可含任意 8-bit | §2.1、§4.3.1 | **内部一律用 `&[u8]`，禁止 `String`**；`literal` 可含 `NUL` |
| 行长度 | RFC 3501 不设硬上限；有效的推荐值是**客户端 ≤ 8192 octets、服务器至少接受 8192** | §2.2、`RFC 2683 §3.2.1.5`、`RFC 7162 §4`（把 2683 的 1000/8000 建议更新为 8192） | 取 8 KiB 命令头上限；超限回 tagged `BAD command line too long`，若整行无字面量头（`{`）则丢弃到 CRLF 后**连接可继续**，否则 `BYE` 断开（**不要**静默截断）。⚠️ 声明 `CONDSTORE`/`QRESYNC` 后客户端会发很长的 UID set，8 KiB 必须真正够用（`RFC 7162 §4` 正是为此放宽的） |
| 初始问候 | 三种：`* OK [CAPABILITY ...]`、`* PREAUTH`、`* BYE`（拒绝） | §7.1、§7.1.4、§7.1.5 | 未认证连接必须在 greeting 里带 `[CAPABILITY ...]`，避免客户端多一个往返 |
| 空行 | 客户端不得发送空行；服务器收到空行应回 `* BAD` | §2.2.1 | 不要当成 `NOOP` |
| CRLF 注入 | `literal` 之外的字段不得含 `CR`/`LF` | §4.3 | 解析器层强制，防止应答注入 |

**⚠️ 常见缺口**：CRLF 未规范化（存盘用 LF，回显用 CRLF，导致 `RFC822.SIZE` 与 `literal {n}` 不一致）。本实现**存储即 CRLF**（见 §15.1），`RFC822.SIZE` 直接取文件字节数。

**验收**
- T-LINK-1：发 `a1 NOOP\n`（LF only）→ 必须 `<tag> BAD` 或直接断开，不得当成功处理。
- T-LINK-2：发 8193 字节命令头 → `a1 BAD` + 关闭连接，进程 RSS 无跳变。
- T-LINK-3：greeting 必须在一行内包含 `OK` 且（未认证时）包含 `[CAPABILITY `，`\r\n` 结尾。

---

## 3. 状态机（RFC 3501 §3）

### 3.1 四状态

| 状态 | 进入方式 | 允许的命令 | RFC |
|---|---|---|---|
| **Not Authenticated** | 连接建立（`OK` greeting，无 pre-auth） | `CAPABILITY`、`NOOP`、`LOGOUT`、`STARTTLS`、`AUTHENTICATE`、`LOGIN` | §3.1 |
| **Authenticated** | `LOGIN`/`AUTHENTICATE` 成功、`PREAUTH` greeting、`CLOSE` 成功、`SELECT`/`EXAMINE` 失败 | 上述全部 + `SELECT`/`EXAMINE`/`CREATE`/`DELETE`/`RENAME`/`SUBSCRIBE`/`UNSUBSCRIBE`/`LIST`/`LSUB`/`STATUS`/`APPEND` | §3.2 |
| **Selected** | `SELECT`/`EXAMINE` 成功 | Authenticated 全部 + `CHECK`/`CLOSE`/`EXPUNGE`/`SEARCH`/`FETCH`/`STORE`/`COPY`/`UID` | §3.3 |
| **Logout** | `LOGOUT`、服务器单方面 `BYE`、协议错误、认证失败超限 | 无（连接即将关闭） | §3.4 |

```
              connection established
                        │
                        ▼
                 server greeting
           ┌────────────┼─────────────┐
           │OK          │PREAUTH      │BYE
           ▼            │             │
   Not Authenticated    │             │
           │ LOGIN/AUTHENTICATE 成功   │
           ▼            ▼             │
        Authenticated ◄─┘             │
           │ SELECT/EXAMINE 成功       │
           ▼                          │
         Selected ──┐                 │
           │ CLOSE  │SELECT/EXAMINE   │
           └────────┴─────────────────┤
                                      ▼
                                   Logout  → 关闭连接
```

### 3.2 状态相关硬性规则

| # | 规则 | RFC | 实现要点 |
|---|---|---|---|
| S1 | 命令在错误状态下必须回 `BAD` 或 `NO` | §3 | 🔴 用**类型化状态守卫**（见 §14.4），不要在每个 handler 里 if-else；错状态统一回 `BAD`（"command not valid in this state"） |
| S2 | `SELECT`/`EXAMINE` 成功会把前一个 mailbox 隐式关闭，**不 expunge** | §6.4.2 | 切换邮箱前 reset 会话级状态：seqno 映射、`pending_expunge`、缓存 summary |
| S3 | `SELECT`/`EXAMINE` **失败**后仍停留在 Authenticated 状态 | §3.2、§6.3.1 | 失败时必须先回滚到"无选中邮箱"，不能留在半选中状态 |
| S4 | `EXAMINE` 与 `SELECT` 唯一区别是 `READ-ONLY`；`EXAMINE` 下 `EXPUNGE`/`CLOSE` 不删除任何邮件 | §6.3.2、§6.4.2、§6.4.3 | `read_only: bool` 存在 mailbox session 里，所有写命令统一走 `check_writable()` |
| S5 | 认证失败不得泄露"用户存在/密码错误"差异；`LOGIN` 失败回 `NO` 而非 `BAD` | §6.2.3、§11.2 | 🔴 错误码统一 `NO [AUTHENTICATIONFAILED]`（应答码见扩展文档），并做恒定时延 + 失败计数 |
| S6 | `LOGOUT` 必须依次发送 `* BYE`、`tag OK`，然后关闭 | §3.4、§6.1.3 | 关闭前 flush 写缓冲；不得省略 `BYE` |
| S7 | 服务器不得无 `BYE` 单方面断开 | §3.4 | 关连接前统一走 `send_bye(reason)` 封装（超时、OOM、策略断开都要） |
| S8 | 无命令执行中时允许发 untagged 应答（`EXPUNGE` 除外） | §5.3 | 需做流控：要么确认不超发送窗口，要么非阻塞写；本实现用**有界写队列 + 背压**（见 §13） |
| S9 | 空闲自动登出计时器 **≥ 30 分钟** | §5.4 | 实现 30 分钟；任何命令重置；`IDLE` 单独规则见扩展文档 |
| S10 | 客户端可流水线发命令（不等应答） | §5.5 | 需要命令队列 + 歧义串行化（见 §12.3） |

---

## 4. 语法要素与解析歧义（RFC 3501 §4、§9）

### 4.1 `tag`

- 语法：`tag = 1*<any ASTRING-CHAR except "+">`（§9）。实际约束：非空、无空格/括号/{}/引号、**不得以 `+` 开头**（`+` 保留给 continuation）。
- 服务器**必须原样回显** tag（含大小写），不得规范化。
- 客户端 tag 长度建议上限 64 字节（超限回 `BAD`，但不关闭连接）。
- 🔴 未带 tag 的行（如 `* NOOP`）→ `* BAD`；以 `+` 开头的行在非 literal 期望状态下 → `* BAD`。

### 4.2 字符串三态：`atom` / `quoted` / `literal` / `NIL`

| 形式 | 语法 | 关键陷阱 |
|---|---|---|
| `atom` | `1*ATOM-CHAR`，ATOM-CHAR 排除 `(` `)` `{` SP CTL `%` `*` `"` `\` `]` | 🔴 `NIL` 是 atom 的**保留值**：裸 `NIL` 表示 nil，而 `"NIL"` 是长度 3 的字符串；`LIST "" NIL` 与 `LIST "" "NIL"` 不是一回事 |
| `quoted` | `DQUOTE *QUOTED-CHAR DQUOTE`，可用 `\"` `\\` 转义 | 不得含 CR/LF；不应含 8-bit（`RFC 3501 §4.3` 规定只 7-bit） |
| `literal` | `{n}CRLF` + 恰好 n octets | 必须发 `+ ` continuation（除非已协商 `LITERAL+`，见 `docs/protocols/rfc/2088.txt`）；`n` 可含前导 0；出现位置是"字符串可出现的位置" |
| `literal8` | `~{n}CRLF`（`RFC 3516` BINARY / `RFC 6855`） | MVP 不声明 BINARY，解析到 `~{` 必须回 `BAD`，不能当 atom |
| `astring` | `atom / string` | 邮箱名、flag、`HEADER` 字段名都走 astring 解析 |

**字面量必须原子化处理**：
1. 读到行尾 `{n}` → 先做数值上限比较（`n > 50MB + overhead` 直接 `BAD` + 断开，见 §13）；**在比较之前不得分配内存**（防 `{99999999999}` DoS）。
2. 同步 `literal`：发 `+ `（可带文本，如 `+ Ready for literal data`）→ 收 n 字节 → 回到行解析。
3. 非同步 `literal`（`{n+}`）：只在已 `CAPABILITY` 声明 `LITERAL+` 时才允许客户端使用；服务器**不发** continuation。
4. 一条命令可含**多个** literal（`MULTIAPPEND`、`SEARCH CHARSET UTF-8 TEXT {n}{m}`）：解析器必须是可重入状态机，不能"一行一命令"。

### 4.3 `sequence set`

- 语法：`seq-number / seq-range`，逗号分隔；`*` = "该 mailbox 中最大 seqno（或最大 UID）"。
- 🔴 **范围与端点顺序无关**：`4:2` 等价 `2:4`；`RFC 3501 §6.4.8` 明确 `559:*` 在 559 大于最大 UID 时**仍包含最后一封**（因为 `*` 是最大 UID，范围按端点排序）。这条极易写错，是本矩阵的强制测试点。
- 归一化：`Vec<(u32,u32)>`（闭区间，已排序、已合并），条目上限 1024（超限 `BAD`）。
- `*` 在空 mailbox 上无意义：`FETCH 1:*` 空邮箱必须返回 `OK` 且零条 untagged FETCH，不得报错。
- 32-bit 边界：`4294967295` 是合法 UID/seqno 字面值，必须用 `u32` 全程（禁止 `u32` 加法溢出 → 用 `checked_*` 或 `u64` 中间量）。

### 4.4 括号列表与嵌套

- `parenthesized list`：`(item item)`；**空列表 `()` 合法**（如 `SEARCH ()`、`FETCH 1 ()`）。
- 嵌套深度上限：`FETCH` 的 `BODY[HEADER.FIELDS (...)]`、`SEARCH` 的 `OR`/`NOT`/group、`STORE` flag-list。
  - 建议：括号深度 ≤ 8，`SEARCH` 递归 ≤ 16；超限 `BAD`（防栈耗尽 / CPU DoS）。
- 递归下降解析器必须写成**迭代 + 显式栈**，或者带深度计数并保证深度上限远小于栈上限。

### 4.5 解析器必须处理的歧义清单（逐条对应实现与测试）

| # | 歧义 | 典型输入 | 正确处理 | 错误处理后果 |
|---|---|---|---|---|
| A1 | `NIL` vs `"NIL"` | `A1 LIST "" *` 返回的 delimiter | 分别解析成 nil 与字符串 | 客户端解析崩溃 / 误判无层次 |
| A2 | atom 内嵌 `[`/`]` | `BODY[HEADER.FIELDS (DATE FROM)]`、`BODY[]<0.1024>` | `BODY`/`BODY.PEEK`/`RFC822` 后必须是专门的 section 解析器，`[` `]` 在 atom 中非法但 section 内合法 | `BODY[]` 被当 atom 截断，命令参数错位 |
| A3 | section 内的 `<partial>` | `BODY[]<2048.4096>` | 单独解析 `origin.octets`；响应必须回显 `<origin>`（**不是 `<origin.octets>`**） | 客户端重组邮件失败（🔴 常见 bug） |
| A4 | `BODY[]` 隐式置 `\Seen`，`BODY.PEEK[]` 不置 | `A1 FETCH 1 BODY[]` | 置位后**必须**在 FETCH 响应里带上 `FLAGS`（若变化） | 客户端 flag 状态不一致 |
| A5 | `STORE` 的 flag 可带可不带括号 | `STORE 1 +FLAGS \Deleted` 与 `STORE 1 +FLAGS (\Deleted)` | 两种都接受（§9 允许 `flag *(SP flag)`） | 合法客户端命令被 `BAD` |
| A6 | `.SILENT` 后缀 | `+FLAGS.SILENT` | 后缀识别在 atom 解析里，大小写不敏感 | 多回 FETCH / 少回 FETCH |
| A7 | 命令名大小写 | `a1 fEtCh 1 flags` | 命令名、flag 名、`FETCH` 项名、`SEARCH` 键 **case-insensitive**（ASCII fold，勿分配） | 客户端大写字命令全部失败 |
| A8 | 邮箱名大小写与字节保真 | `"INBOX"` 特例 | `INBOX` **必须大小写不敏感**（§5.1），其他邮箱名按实现定义（本实现保持大小写敏感） | 客户端 `INBOX` 打不开 |
| A9 | modified UTF-7 | `&AOk-t&AOk-`（测试） | 内部 UTF-8，线上编码；`&` 与 `&-` 转义必须正确 | 中文邮箱名乱码/打不开 |
| A10 | `literal` 与行尾共享一行 | `A1 LOGIN {5}\r\nadmin {6}\r\npasswd` | literal 后继续解析**同一命令行**（literal 不结束命令） | 第二个 literal 被当新命令 |
| A11 | 数字前导零 / 负号 | `{007}`、`-1` | `{007}` 合法（=7）；`-1` 非法 | 合法命令被拒 / 非法命令被执行 |
| A12 | 引号内转义 | `"a\"b"`、`"a\\b"` | 支持 `\"` 与 `\\` | 命令提前截断 |
| A13 | `SEARCH` 的 `CHARSET` 位置 | `A1 SEARCH CHARSET UTF-8 FROM {4}` | `CHARSET` 只能是**第一个**关键字，其后才是键序列 | 解析错位 |
| A14 | `STATUS` 项可空 / 多项 | `STATUS INBOX ()`、`STATUS INBOX (MESSAGES UIDNEXT)` | 空列表合法，回 `* STATUS INBOX ()` | 客户端解析失败 |
| A15 | 未知命令 / `X` 命令 | `A1 XFOO` | 未知命令回 `BAD`；扩展未声明时同 | 返回 `NO` 会让客户端误判 |
| A16 | `UID` 的子命令 | `A1 UID FETCH 1:* FLAGS` | `UID` 只后接 `COPY`/`FETCH`/`SEARCH`/`STORE`（+`UID EXPUNGE` 见 UIDPLUS） | `UID IDLE` 被误接受 |
| A17 | 空行 / 只有 CRLF | `\r\n` | `* BAD` | 连接挂死 |

---

## 5. 命令 — 状态 — 应答总表

> 列说明：`UID 形式` = 是否可用 `UID <cmd>`；`untagged` = 该命令**可能**产生的 untagged 应答（`* n EXISTS` 类含在其中）；`副作用` = 对持久状态的影响。

| 命令 | 合法状态 | UID 形式 | 可能产生的 untagged 应答 | 关键副作用 | RFC § |
|---|---|---|---|---|---|
| `CAPABILITY` | Any | — | `CAPABILITY` | 无 | §6.1.1 |
| `NOOP` | Any | — | `EXISTS`/`RECENT`/`FETCH`/`EXPUNGE`（新邮件、外部 flag 变化、待发 EXPUNGE） | 无（但**是**合法的新邮件轮询点，§5.2/§6.1.2） | §6.1.2 |
| `LOGOUT` | Any | — | `BYE` | 隐式关闭 mailbox（不 expunge）；提交索引与 Maildir `\Seen` 等脏页 | §6.1.3 |
| `STARTTLS` | Not Auth | — | 无（`OK` 后立即进 TLS 握手） | 丢弃所有已协商状态（含 `CAPABILITY` 缓存、`LITERAL+` 等） | §6.2.1 |
| `AUTHENTICATE` | Not Auth | — | 无 | 认证成功 → Authenticated；重置失败计数 | §6.2.2 |
| `LOGIN` | Not Auth | — | 无 | 同上；明文密码仅允许在 TLS 上（否则 `LOGINDISABLED`） | §6.2.3 |
| `SELECT` | Auth | — | `FLAGS`、`EXISTS`、`RECENT`、`OK [UNSEEN]`、`OK [PERMANENTFLAGS]`、`OK [UIDNEXT]`、`OK [UIDVALIDITY]`（后 5 个 REQUIRED） | 进入 Selected；设置 seqno↔UID 映射；可能置 `\Recent` | §6.3.1 |
| `EXAMINE` | Auth | — | 同 `SELECT` + `OK [READ-ONLY]` | 同 `SELECT`，但 `read_only=true` | §6.3.2 |
| `CREATE` | Auth | — | 无（可产生 `LIST` 若隐含父级，实现相关） | 创建 Maildir `cur/new/tmp` | §6.3.3 |
| `DELETE` | Auth | — | 无 | 删除目录；**不得**删除含子邮箱的父级（除非实现支持）→ `NO` | §6.3.4 |
| `RENAME` | Auth | — | 无 | 重命名；`INBOX` 特例见 §6.3.5 | §6.3.5 |
| `SUBSCRIBE` | Auth | — | 无 | 写订阅列表（独立于文件系统） | §6.3.6 |
| `UNSUBSCRIBE` | Auth | — | 无 | 同上 | §6.3.7 |
| `LIST` | Auth | — | `LIST` | 无 | §6.3.8 |
| `LSUB` | Auth | — | `LSUB` | 无 | §6.3.9 |
| `STATUS` | Auth | — | `STATUS` | 无（**允许**对已选中邮箱查询，包括当前邮箱） | §6.3.10 |
| `APPEND` | Auth | — | `EXISTS`（目标邮箱正被本会话选中时 SHOULD） | 新建邮件、分配 UID、可能置 `\Recent`；越权/不存在 → `NO [TRYCREATE]` | §6.3.11 |
| `CHECK` | Selected | — | 无 | 检查点（本实现为索引 flush） | §6.4.1 |
| `CLOSE` | Selected | — | **无**（不发 EXPUNGE） | 永久删除 `\Deleted` 邮件并回 Authenticated | §6.4.2 |
| `EXPUNGE` | Selected | — | `EXPUNGE`（每条被删邮件一条） | 永久删除 `\Deleted` 邮件；seqno 重排 | §6.4.3 |
| `SEARCH` | Selected | ✅ | `SEARCH` | 无（只读） | §6.4.4 |
| `FETCH` | Selected | ✅ | `FETCH` | `BODY[]`/`RFC822`/`RFC822.TEXT` 隐式置 `\Seen`；`BODY.PEEK` 不置 | §6.4.5 |
| `STORE` | Selected | ✅ | `FETCH`（`.SILENT` 时不发，除非外部变化） | 修改 flags（不含 `\Recent`）；Maildir 文件名 flags 同步 | §6.4.6 |
| `COPY` | Selected | ✅ | 无 | 在目标邮箱新建消息（新 UID）；目标不存在 → `NO [TRYCREATE]` | §6.4.7 |
| `UID` | Selected | 自身 | 同被包裹命令 + `UID` 数据项隐含 | 同被包裹命令 | §6.4.8 |

**命令分组速查（写代码时的守卫表）**

```text
Any            : CAPABILITY NOOP LOGOUT
NotAuth        : STARTTLS AUTHENTICATE LOGIN
Auth           : SELECT EXAMINE CREATE DELETE RENAME SUBSCRIBE UNSUBSCRIBE
                 LIST LSUB STATUS APPEND
Selected       : CHECK CLOSE EXPUNGE SEARCH FETCH STORE COPY UID
```

---

## 6. 序列号 vs UID（RFC 3501 §2.3.1）

| 维度 | message sequence number | UID |
|---|---|---|
| 定义 | 1..N，N = `EXISTS` 计数 | 非零无符号 32-bit，在 mailbox 内**严格递增**、不复用 |
| 有效期 | 会话内，随 `EXPUNGE` 重排 | 跨会话稳定，只要 `UIDVALIDITY` 不变 |
| 客户端用法 | 只能用于"当前正在处理的这批" | 持久化到本地数据库的唯一锚点 |
| `*` 的语义 | 最大 seqno | 最大 UID |
| 响应规范 | untagged `FETCH` 里的数字**永远是 seqno**，即使来自 `UID FETCH` | `UID FETCH` 必须**隐式**包含 `UID` 数据项 |
| 变更时机 | `EXPUNGE` 后重排；新邮件追加 | 永不变（同 `UIDVALIDITY`） |

### 6.1 UID 分配与 `UIDVALIDITY`

| 规则 | RFC | 实现要点 |
|---|---|---|
| `SELECT` 必须返回 `UIDNEXT`、`UIDVALIDITY` | §6.3.1 | 全部来自索引；不得临时扫描目录计算 |
| `UIDVALIDITY` 变化 = 客户端必须丢弃本地缓存 | §2.3.1.1 | 🔴 静默重建索引（Maildir 被外部工具重排）时必须**递增** `UIDVALIDITY`，否则客户端永久错乱 |
| mailbox 重建（`DELETE`+`CREATE`）必须换新 `UIDVALIDITY` | §6.3.4 | 用创建时间戳作 seed，禁止固定为 1 |
| UID 用尽（`2^32-1`）→ 必须递增 `UIDVALIDITY` | §2.3.1.1 | 边界测试项，实际不可达但代码要有 `checked_add` |
| `COPY`/`APPEND` 分配**新** UID，`RENAME` 保留原 UID | §6.4.7、§6.3.5 | 重命名只改目录，不动 uid 表 |
| `UID SEARCH` 结果必须是 UID | §6.4.4、§6.4.8 | 用同一个 SEARCH 引擎，输出层换映射 |
| 越界/不存在 UID 不得报错 | §6.4.8 | `UID FETCH 999999 FLAGS` → `OK` + 零结果 |

### 6.2 seqno 映射的工程做法

- 每个 mailbox session 持有 `seq: Vec<u32>`（seqno-1 → uid），`SELECT` 时一次 SQL 读全量（50k 邮件 = 200KB，可接受；>200k 时用分块 lazy 或 Fenwick 树，见 §15.6）。
- `EXPUNGE` 时用 `Vec::remove` 或批量 `retain`，并对客户端**逐条**发送 `* n EXPUNGE`，n 是删除时刻的 seqno（**从后往前删时编号天然正确；从前往后删必须实时递减**）。
- 其他会话的 `EXPUNGE` 以 `pending_expunge: VecDeque<uid>` 排队，在安全点（§12.2）转换为 `* n EXPUNGE` 推送。

**验收**
- T-UID-1：`UID FETCH 1:* FLAGS` 的每条响应都含 `UID n`，且 n 严格递增。
- T-UID-2：`FETCH 1:* FLAGS` 响应里**没有** `UID` 项（除非显式请求），数字为 seqno。
- T-UID-3：`UID SEARCH ALL` 返回 UID 而非 seqno。
- T-UID-4：`EXPUNGE` 后 `UID FETCH 1:* FLAGS` 的 UID 集合不变（只剩未删的）。

---

## 7. 命令逐条矩阵

> 每节结构固定：**用途 → MUST/SHOULD（§）→ Rust 实现要点 → 验收测试点**。
> 简单命令压缩为 3 行式，复杂命令（`SELECT`/`APPEND`/`FETCH`/`SEARCH`/`STORE`/`COPY`/`LIST`）展开。

### 7.1 `CAPABILITY`（§6.1.1）

- **用途**：声明支持的扩展；客户端必须能在任何状态查询。
- **MUST**：任何状态可用；应答 `* CAPABILITY ...` 必须含 `IMAP4rev1`；`AUTHENTICATE` 成功、`STARTTLS` 成功后 `CAPABILITY` **可能变化**，客户端须重查（§6.1.1）。
- **Rust 要点**：能力串由**会话状态**生成函数产出（TLS 与否 / 已认证与否 / 已 `ENABLE` 的扩展），不要用全局静态常量；写死一台会话的缓存会导致 `LOGINDISABLED` 逻辑错误。
- **验收**：`a1 CAPABILITY` → `* CAPABILITY IMAP4rev1 ...` + `a1 OK`；未 TLS 时含 `LOGINDISABLED`；TLS 后不含。

### 7.2 `NOOP`（§6.1.2）

- **用途**：保活 + 新邮件/外部 flag 变化的推送点。
- **MUST**：任何状态可用；不得改变任何状态。
- **Rust 要点**：这是唯一的"轮询"入口，必须在这里 flush `pending_expunge`、`pending_exists`、外部 flag 变化（§5.2 允许服务器在任何命令期间推送 `EXISTS`/`RECENT`）。**不要**把它实现成纯空函数，否则非 `IDLE` 客户端永远看不到新邮件。
- **验收**：外部向 Maildir 投放一封 → `a1 NOOP` 必须回 `* 1 EXISTS` + `* 1 RECENT` 然后 `a1 OK`。

### 7.3 `LOGOUT`（§6.1.3）

- **MUST**：先 `* BYE`，后 `tag OK`，再关闭（§3.4）。隐式关闭 mailbox 但**不 expunge**（§6.4.2）。
- **Rust 要点**：关闭序列 = flush 索引脏页 → 释放 mailbox 锁 → 发 `BYE` → 发 `OK` → `shutdown()`。异常路径统一走同一个 `close(reason)`。
- **验收**：`a1 LOGOUT` 的字节序必须是 `* BYE ...\r\n` 然后 `a1 OK ...\r\n`；`\Deleted` 邮件未被删除。

### 7.4 `STARTTLS`（§6.2.1）

- **MUST**：仅 Not Authenticated；已认证后调用 → `BAD`；成功后**必须**丢弃所有协商状态（`RFC 3501 §6.2.1`：客户端必须重新 `CAPABILITY`）。
- **Rust 要点**：本实现只在 143/10993 启用（993 由 nginx 终结）。实现方式：回 `tag OK` → `flush` → 把 `TcpStream` 移交 `tokio-rustls` 的 `Acceptor` → 重置 session（含解析器缓冲，⚠️ 不得把明文缓冲带入 TLS）。
- **隐式 TLS 端口（993）**（安全审计 M-1）：会话建连即 `tls_active=true`（`serve_secure_connection`），greeting/`CAPABILITY` **不宣告** `STARTTLS`，客户端发 `STARTTLS` 回 tagged `BAD`（不会启动二层 TLS）；能力串仍含 `AUTH=PLAIN`、不含 `LOGINDISABLED`，`LOGIN`/`AUTHENTICATE` 不被 `allow_plaintext_login=false` 拒绝。明文监听器（若部署 143/10993）仍按本节行为通告并升级，升级后同样不再宣告 `STARTTLS`。
- **验收**：TLS 后 `CAPABILITY` 不含 `LOGINDISABLED`；TLS 前 `LOGIN` 被拒（若配置 `LOGINDISABLED`）。

### 7.5 `AUTHENTICATE`（§6.2.2）

- **用途**：SASL 机制认证（MVP：`PLAIN`，可选 `SCRAM-SHA-256`）。
- **MUST**（`§6.2.2` 的 `Result:` 三分法，别记混）：机制不支持或凭据被拒 → **`NO`**；命令未知 / 参数非法 / 认证交换被取消 → **`BAD`**。（注：`RFC 9051` 把"机制不支持"改成了 `BAD`，本项目以 3501 为准，`NO`。）
- **Rust 要点**：SASL 挑战-应答循环是**另一种 continuation**（`+ base64`），状态机必须能区分"literal continuation"与"auth continuation"；`*`（客户端取消，§6.2.2）必须支持；连续失败计数 → `BYE` 断开。
- **验收**：`a1 AUTHENTICATE PLAIN` → `+ ` → base64(`\0user\0pass`) → `a1 OK`；错误的 base64 → `BAD` 且不进 Authenticated；客户端发 `*` → `BAD` 并留在 Not Auth。

### 7.6 `LOGIN`（§6.2.3）

- **MUST**：参数为 astring（可含 `literal`，即中文/含空格密码）；失败回 `NO`；成功后必须重置授权状态。
- **Rust 要点**：**恒定时间语义**——"用户不存在"与"密码错误"必须走同一条代价路径（用户不存在时也跑一次哑哈希）并返回同一个 `NO` 文本，避免枚举账号与时延侧信道；密码 `astring` 用 `&[u8]`，不做 UTF-8 校验（客户端可能发非 UTF-8 字节）。
- **验收**：`LOGIN` 带 `literal` 的用户名/密码成功；密码含 `"` 与空格的成功；错误密码 → `NO` 且**不得**回显密码。

### 7.7 `SELECT` / `EXAMINE`（§6.3.1、§6.3.2）🔴

- **用途**：打开 mailbox，返回初始状态。
- **MUST**：
  - 成功后**必须**发送 `FLAGS`、`EXISTS`、`RECENT`、`OK [UNSEEN]`、`OK [PERMANENTFLAGS]`、`OK [UIDNEXT]`、`OK [UIDVALIDITY]`（§6.3.1 "REQUIRED OK untagged responses"）。
  - 失败（不存在/无权限）→ `NO`，且会话回到 **Authenticated**（不能停留在旧 Selected）。
  - `EXAMINE` 额外 `OK [READ-ONLY]`；`SELECT` 可写时 `OK [READ-WRITE]`。
  - `PERMANENTFLAGS` 必须列出可永久设置的 flag，支持自定义 keyword 时加 `\*`；`\Recent` **不得**出现在 `PERMANENTFLAGS`（§2.3.2）。
  - `UNSEEN` 是"第一个未读邮件的 seqno"，全部已读时回 `0`。
- **Rust 要点**：
  - 一次索引事务取齐：`count`、`recent_count`、`first_unseen_seq`、`uidnext`、`uidvalidity`、`perm_flags`。
  - 推送顺序建议固定为 `FLAGS` → `EXISTS` → `RECENT` → `OK [UNSEEN]` → `OK [PERMANENTFLAGS]` → `OK [UIDNEXT]` → `OK [UIDVALIDITY]` → `tag OK [READ-WRITE]`；这样排查日志稳定。
  - `\Recent`（`new/` 目录）分配必须在 mailbox 锁内完成，否则两个会话会同时认为自己是 owner（§2.3.2 规定只有一个会话能收到 `\Recent`）。
  - 失败回滚要幂等：先确认路径合法（防穿越）→ 加锁 → 建 session → 出错则释放并清空 session。
- **验收**：
  - T-SEL-1：`SELECT INBOX` 必须出现 7 类 untagged（顺序断言）。
  - T-SEL-2：`SELECT nonexist` → `NO`，随后 `SELECT INBOX` 仍成功，且中间不允许残留 `* n EXISTS`。
  - T-SEL-3：`EXAMINE INBOX` 后 `STORE 1 +FLAGS (\Deleted)` → `NO`（read-only），且 `EXPUNGE` → `NO`。
  - T-SEL-4：两个会话同时 `SELECT`：`\Recent` 只出现在先到的那个会话。

### 7.8 `CREATE` / `DELETE` / `RENAME`（§6.3.3–§6.3.5）

- **MUST**：
  - `CREATE` 已存在 → `NO`；名字非法（空、含 `CR/LF`、超长）→ `BAD`/`NO`；层次分隔符 `/` 结尾表示"建父级"（§6.3.3 语义）。
  - `DELETE` 不存在的 mailbox → `NO`；`DELETE` 有子邮箱的父级 → `NO`（本实现不支持子级自动提升，明确 `NO` 并给可读文本）。
  - `RENAME` 的 `INBOX` 特例：`RENAME INBOX x` **必须**是"把 INBOX 里的邮件搬到 x，INBOX 保持存在"（§6.3.5 明确规定）；本实现选 `/` 分隔符时，`RENAME` 到已存在目标 → `NO`（不复用/合并）。
- **Rust 要点**：
  - 路径安全：邮箱名 → 文件路径的转换必须**拒绝** `.`、`..`、`/` 内嵌（`/` 是分隔符，需拆分层级）、NUL；用 `Path::new(&name).components()` 校验每段是单一路径组件（`Component::Normal`）。
  - `DELETE` 两步：先 rename 到 `tmp/trash-<uuid>`（原子），再异步 `rm -rf`；防止删除中途崩溃留下"半删"目录（`docs/internal/decisions.md` C7 崩溃安全）。
  - `RENAME` 同理：先 rename 目录，再单事务改名索引表；顺序反过来会丢 UID。
  - 订阅列表放独立表（`subscriptions`），`RENAME`/`DELETE` 时必须同步更新。
- **验收**：T-MBX-1 `CREATE a/b` 后 `LIST "" a/*` 能看到；T-MBX-2 `DELETE a`（有子 `a/b`）→ `NO`；T-MBX-3 `RENAME INBOX foo` 后 INBOX 仍可 `SELECT` 且邮件减少；T-MBX-4 `CREATE ../../etc` → `NO`/`BAD` 且文件系统无变化。

### 7.9 `SUBSCRIBE` / `UNSUBSCRIBE`（§6.3.6、§6.3.7）

- **MUST**：订阅一个**不存在**的 mailbox 也必须成功（§6.3.6 明确允许，用于预订阅）。`LSUB` 只返回订阅项。
- **Rust 要点**：订阅与存在性解耦；`LSUB` 对不存在的订阅项仍要返回（带 `\Noselect` 可选）。`LSUB "" "*"` 的 `*` 匹配规则同 `LIST`。
- **验收**：`SUBSCRIBE nope` → `OK`；`LSUB "" *` 含 `nope`；`LIST "" *` 不含。

### 7.10 `LIST` / `LSUB`（§6.3.8、§6.3.9）🔴

- **用途**：枚举 mailbox；客户端的 mailbox 树完全依赖它。
- **MUST**：
  - 参数 `reference-name` + `mailbox-pattern`（含 `*` 与 `%` 通配，`%` 只匹配一层）。
  - 每个结果行 `* LIST (<attrs>) "<delimiter>" "<name>"`；`delimiter` 可为 `NIL`（扁平命名空间）—— 本实现为 `"/"`。
  - `\Noselect` 表示目录存在但不可选中（纯父级）；`\HasChildren`/`\HasNoChildren` 在 `CHILDREN` 扩展下才有（§6.3.8 基础版不含）。
  - `LIST "" ""` 必须返回 `* LIST (\Noselect) "/" ""`（用于探测分隔符，客户端必查！）。
  - 通配匹配对 `%` 只匹配单层；对 `*` 匹配任意深度（含零层）。
  - 未认证 → `BAD`。
- **Rust 要点**：
  - mailbox 名**必须**按 modified UTF-7 在线上编码、内部 UTF-8 存储；`LIST` 回显时重新编码。⚠️ 若磁盘上存在无法解码的旧名，必须**原样回传**（保留原始字节）而不是报错。
  - 匹配算法：把 pattern 按 `/` 切段，与 mailbox 名切段做逐段通配（`%` 段只能匹配一个名字段，`*` 段吞掉剩余任意段）。避免正则（编译开销 + 回溯风险）。
  - 不要为每次 `LIST` 递归扫盘：索引里维护 `mailboxes` 表（name, delimiter, parent, selectable, subscribed），`LIST` 单条 SQL 完成；Maildir 目录在启动/`NOOP` 时增量同步。
  - `LIST` 结果可能上万行 → 走**流式写出**（分批 flush，每 64 行让出一次），不要在内存里拼完整字符串。
- **验收**：
  - T-LIST-1：`LIST "" ""` → `* LIST (\Noselect) "/" ""`（客户端探测分隔符的必备路径）。
  - T-LIST-2：`LIST "" "%"` 只返回顶层；`LIST "" "*"` 返回全部递归。
  - T-LIST-3：中文 mailbox 名（modified UTF-7）往返正确：`CREATE "测试"` → `LIST "" *` 回显同名。
  - T-LIST-4：`LIST "" "*"` 在 10k mailbox 下不 OOM、首字节延迟 < 100ms（流式）。

### 7.11 `STATUS`（§6.3.10）

- **用途**：不开 mailbox 就能查计数。
- **MUST**：项 `MESSAGES`/`RECENT`/`UIDNEXT`/`UIDVALIDITY`/`UNSEEN`；允许对当前选中 mailbox 查询；不存在的 mailbox → `NO`；**不得**改变 `\Recent`（查询 `RECENT` 时不能消耗它）。
- **Rust 要点**：全部走索引聚合查询，禁止扫盘；`RECENT` 的语义是"仍带 `\Recent` 且未被任何会话认领的邮件数"（§2.3.2 的会话独占语义，需与 `\Recent` 分配逻辑一致）。
- **验收**：`STATUS INBOX (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN)` 一行 `* STATUS`；对空 inbox 五项全为 0/1 合理值；空项 `STATUS INBOX ()` 回 `* STATUS INBOX ()`。

### 7.12 `APPEND`（§6.3.11）🔴

- **用途**：投递邮件（Drafts/Sent，或客户端本地导入）。
- **MUST**：
  - 语法：`APPEND mailbox [(flag-list)] [date-time] literal`。
  - 目标不存在/无权限 → `NO [TRYCREATE]`（§6.3.11 明确要求这个应答码）。
  - `literal` 结束后才允许 `OK`；若目标 mailbox 正被本会话选中，`SHOULD` 发送 `* n EXISTS`。
  - `date-time` 为 `INTERNALDATE` 格式（`"01-Feb-1994 12:34:56 -0800"`）；不合法 → `BAD`。
  - 不允许客户端设置 `\Recent`（§6.3.11 明确 `\Recent` 不能被 `APPEND` 设置）。
  - 大小超限 → `NO`（带 `[TOOBIG]`，见扩展文档 `APPENDLIMIT`）。
- **Rust 要点**：
  - 🔴 **字面量必须直接流式落盘**：`literal` 头解析出 `n` → 校验 `n ≤ MAX_MESSAGE_SIZE` → 在目标 Maildir `tmp/` 建文件（`O_CREAT|O_EXCL`）→ 边读边写（8–64 KiB 块）→ `fsync` → `rename` 到 `new/`（原子投递）→ 单事务写索引。
  - 内存占用恒定为块大小，不得缓冲整封。
  - 崩溃安全：中途断开 → `tmp/` 里的残文件由 reaper 定期清理（按 mtime）；`new/` 只出现完整文件。
  - 标志与 `INTERNALDATE` 写进索引；Maildir 文件名 flags 在 `rename` 时一并生成（`${name}:2,FS`）。
  - `APPEND` 也会推送 `EXISTS` 给**其他**会话（§5.2 允许；非强制，但本实现要做，配合 `IDLE`）。
- **验收**：
  - T-APP-1：`APPEND INBOX {310}\r\n<310 字节>` → `+` / `OK`；随后 `SELECT` 里 `EXISTS` +1，`RFC822.SIZE` = 310。
  - T-APP-2：`APPEND nonexist {5}` → `NO [TRYCREATE]`（且必须先把 5 字节 literal 收干净，否则流错位）。
  - T-APP-3：`APPEND INBOX {50MB}` 全程 RSS 增量 < 2MB（内存测试）。
  - T-APP-4：`APPEND INBOX (\Recent) {n}` → `NO`/`BAD`。
  - T-APP-5：中途断开（发送一半 literal 后 close）→ `new/` 无残文件，`SELECT` 计数不变。

### 7.13 `CHECK`（§6.4.1）

- **MUST**：Selected 状态可用；`OK`；不保证 `EXISTS`。等价 `NOOP` 是本实现的合法选择。
- **Rust 要点**：实现为"索引 flush + 与磁盘对账"的检查点入口（Maildir 可能被外部改动）。
- **验收**：`a1 CHECK` → `a1 OK`；期间不得出现 `EXPUNGE`。

### 7.14 `CLOSE`（§6.4.2）🔴

- **MUST**：永久删除 `\Deleted` 邮件；**不得**发送任何 `EXPUNGE` 应答；回 Authenticated；read-only 时**不删除**且不报错。
- **Rust 要点**：与 `EXPUNGE` 共用删除核心，但走"静默"分支（不产出 untagged）。返回 Authenticated 之前必须清空 session 的 seqno 映射与 `pending_*` 队列。
- **验收**：`STORE 1 +FLAGS (\Deleted)` → `CLOSE` → 客户端只收到 `a1 OK`；重新 `SELECT` 后 `EXISTS` 减 1；`EXAMINE` 下同样操作邮件不消失。

### 7.15 `EXPUNGE`（§6.4.3）🔴

- **MUST**：在 `OK` 之前，为每条被删邮件发送一条 `* <seqno> EXPUNGE`；delete 后 seqno 重排。
- **Rust 要点**：
  - 删除顺序**从后往前**（大 seqno 先删），这样每条 `EXPUNGE` 的 seqno 就是删除时刻的真实编号，客户端递减逻辑天然正确。
  - `FETCH`/`STORE`/`SEARCH` 执行期间**禁止**推送 `EXPUNGE`（§5.5、§7.4.1）→ 语义见 §12.2。
  - OS 层删除 = 索引删除 + 文件 unlink；先索引后文件（崩在中间由对账修复），或先 rename 到 trash 再删（推荐，满足 C7）。
- **验收**：见 §12.2 的跨会话用例；单会话：5 封邮件删第 2、4 封 → 必须收到 `* 2 EXPUNGE`、`* 3 EXPUNGE`（第二次是重排后的编号）。

### 7.16 `SEARCH`（§6.4.4）🔴

- **用途**：按条件筛 UID/seqno 集合。
- **MUST**：
  - `SEARCH [CHARSET <name>] <key>*`；`CHARSET` 必须是首个关键字；不支持的 charset → `NO [BADCHARSET (...)]`（§6.4.4）。
  - 不支持 `CHARSET`（即只有 `US-ASCII`）时：**必须**支持 `US-ASCII`；`CHARSET US-ASCII` 显式声明也要接受。
  - 多个键之间为 **AND**；`OR`、`NOT`、括号分组必须支持。
  - 结果 `* SEARCH n n n`，无结果时是 `* SEARCH`（**空列表也要发**）。
  - `UID SEARCH` 返回 UID。
  - 结果不得重复、必须升序（实用性要求，客户端依赖）。
- **Rust 要点**：
  - AST：`enum SearchKey { All, Flag(Flag,bool), Header(&[u8],&[u8]), Text(&[u8]), Or(Box,Box), Not(Box), SeqSet(...), Uid(...), Date(DateCmp,..), Size(Cmp,u64), ModSeq(..) }`，键与参数**借用**命令缓冲（零拷贝）。
  - 两阶段求值：**元数据键**（flag/uid/seqno/size/internaldate）在索引上算，产出候选集合；**内容键**（`BODY`/`TEXT`/`HEADER`/`FROM`/`TO`/`CC`/`BCC`/`SUBJECT`/`SENT*`）必须读文件 → 只对候选集合流式扫描，命中即早退。
  - 实现顺序：先用索引把 `candidate` 缩到最小，再 IO；不要"先全量读再过滤"。
  - 大小写敏感性：文本搜索 **不区分大小写**（ASCII），`HEADER` 字段名不区分大小写，值不区分大小写；RFC 3501 §6.4.4 只规定"substring, case-insensitive"（对 ASCII）。
  - `CHARSET UTF-8`：MVP 声明 `UTF-8`（客户端普遍需要）；实现为把搜索串当作 UTF-8 解码，在解码后的 body 上做匹配（避免 UTF-8 子串被字节边界切断）；非 UTF-8 body 按字节匹配兜底。
  - 🔴 DoS 护栏：单次 `SEARCH` 的"扫描字节预算"上限（如 256 MiB）+ 总时长上限（如 10s），超限回 `OK` 但只返回已有结果（或 `NO [LIMIT]`，本实现选 `NO` 并在日志记录）；`HEADER` 字段名长度、搜索串长度都有上限。
- **验收**：
  - T-SEARCH-1：`SEARCH ALL`、`SEARCH UNSEEN`、`SEARCH FLAGGED`、`SEARCH FROM "x"`、`SEARCH HEADER Subject {3}` 各自结果正确。
  - T-SEARCH-2：`SEARCH OR (SEEN) (DELETED)`、`SEARCH NOT SEEN`、`SEARCH (UNSEEN UNDELETED)` 与预期集合一致。
  - T-SEARCH-3：`SEARCH CHARSET UTF-8 TEXT "测试"` 命中含该中文的邮件；`SEARCH CHARSET KOI8-R TEXT "x"` → `NO [BADCHARSET (US-ASCII UTF-8)]`。
  - T-SEARCH-4：无结果 → `* SEARCH\r\n`（空行体）。
  - T-SEARCH-5：10k 邮件 `SEARCH ALL` < 100ms（纯索引）；`SEARCH TEXT` 不被无限拖住（预算生效）。

### 7.17 `FETCH`（§6.4.5）🔴 —— 详见 §8

- **MUST**：见 §8 的数据项全集、部分取语义、`\Seen` 隐式设置、`BODY[]` 与 `BODY.PEEK` 区别、`FETCH` 响应永远是 seqno。
- **Rust 要点**：见 §15（流式、部分取、避免全量读盘）。
- **验收**：见 §16。

### 7.18 `STORE`（§6.4.6）🔴

- **MUST**：
  - 项：`FLAGS` / `+FLAGS` / `-FLAGS`，各有 `.SILENT` 变体。
  - `.___` 不得修改 `\Recent`（§6.4.6："other than `\Recent`"）；尝试设置 `\Recent` → 忽略（不报错）。
  - 默认返回每条邮件更新后的 `* n FETCH (FLAGS (...))`；`.SILENT` 时抑制（但外部变化仍 `SHOULD` 发送）。
  - 未知 flag（非 `\` 开头的自定义 keyword）：允许（若 `PERMANENTFLAGS` 含 `\*`）；`\` 开头但未定义的 flag（如 `\Foo`）→ 忽略该 flag 不报错（RFC 3501 §2.3.2 允许）。
- **Rust 要点**：
  - flag 用 `bitflags` 表示系统 flag（`\Seen \Answered \Flagged \Deleted \Draft`）+ `SmallVec<[Box<[u8]>; 2]>` 存 keyword；**不要**每次 `Vec<String>`。
  - Maildir 同步：系统 flag 映射到文件名 `:2,` 后的字母（`S R F T D`），keyword 无 Maildir 表示 → 必须存索引（Maildir 无标准 keyword 位置；`dovecot-keywords` 风格可选，本实现存索引并在对账时以索引为准）。
  - 🔴 与外部修改的对账：Maildir flags 可能被其他程序改（mutt/POP3 客户端）→ `SELECT`/`NOOP`/`CHECK` 时比较 mtime+文件名，变化则更新索引并 `SHOULD` 推送 `FETCH FLAGS`。
  - 批量 `STORE` 走单事务，避免每条一次 fsync（性能：50k 封一次性 `+FLAGS (\Seen)`）。
- **验收**：
  - T-STORE-1：`STORE 1 +FLAGS (\Deleted)` → `* 1 FETCH (FLAGS (\Deleted))`；再 `STORE 1 -FLAGS (\Deleted)` → 空列表 `FLAGS ()`。
  - T-STORE-2：`STORE 1 +FLAGS.SILENT (\Seen)` → 无 untagged FETCH。
  - T-STORE-3：`STORE 1 FLAGS (\Recent)` → `\Recent` 不被改变。
  - T-STORE-4：`STORE 1 +FLAGS (mylabel)` 后 `FETCH 1 FLAGS` 含 `mylabel`，`SELECT` 的 `PERMANENTFLAGS` 含 `\*`。
  - T-STORE-5：外部 `mv` 改 Maildir 文件名（`S` 变化）后 `NOOP` 收到 flag 更新。

### 7.19 `COPY`（§6.4.7）

- **MUST**：目标不存在 → `NO [TRYCREATE]`；复制后在目标 mailbox 分配**新 UID**；同一 mailbox 内复制合法（产生新 UID）；被复制邮件的 flags 保留，**`\Recent` 不保留**；源 `\Deleted` 邮件可以被复制。
- **Rust 要点**：
  - 文件级复制：`copy_file_range(2)`（同文件系统零拷贝）或 btrfs reflink（`FICLONE`，可用则用；**注意**：不用 `unsafe` 就要靠 `nix`/`rustix` 的封装）。
  - 索引批量插入单事务；UID 分配用 `MAX(uid)+1` 的原子序列（SQLite `AUTOINCREMENT` 或 `mailbox.uidnext` 行 `UPDATE ... RETURNING`）。
  - 半途失败：本实现采取"全有或全无"（先全部复制到目标 `tmp/`，再统一 `rename`），失败清理 `tmp/`；部分成功会让客户端 UID 状态难以恢复（`UIDPLUS` 的 `COPYUID` 只回报完整集合）。
- **验收**：T-COPY-1 复制 3 封到目标 → 目标 `EXISTS` +3 且 UID 单调；T-COPY-2 目标不存在 → `NO [TRYCREATE]`；T-COPY-3 源含 `\Deleted` 也可复制；T-COPY-4 崩溃注入（`tmp/` 有残文件）后 `SELECT` 目标 mailbox 计数正确。

### 7.20 `UID`（§6.4.8）

- **MUST**：只允许 `COPY`/`FETCH`/`SEARCH`/`STORE`（+ `UID EXPUNGE` 见 UIDPLUS）；`FETCH` 响应**必须**含 `UID` 项；`*` 的语义为最大 UID；范围端点顺序无关（§6.4.8 明确 `559:*` 包含最后一封）。
- **Rust 要点**：不要为 `UID` 单独写一套 handler。做法：解析出 `Command{ uid_mode: bool, .. }`，把 sequence set 解析结果按 `uid_mode` 解释（`*` → `uid_max` vs `seq_max`），执行完在响应生成处按需注入 `UID` 项。**单点开关，避免两套代码分叉**。
- **验收**：T-UIDCMD-1 `UID FETCH 1:* FLAGS` 每条含 `UID`；T-UIDCMD-2 `UID FETCH 559:*`（559 > 最大 UID）必须包含最后一封（**§6.4.8 强制行为**，极易漏）；T-UIDCMD-3 `UID STORE 1:* +FLAGS.SILENT (\Seen)`；T-UIDCMD-4 `UID COPY`、`UID SEARCH` 正常。

---

## 8. `FETCH` 数据项全集（RFC 3501 §6.4.5）

### 8.1 数据项表

| 数据项 | 类型 | 静态/动态 | 数据来源 | 需要读文件？ | 备注 |
|---|---|---|---|---|---|
| `ALL` | 宏 | — | = `(FLAGS INTERNALDATE RFC822.SIZE ENVELOPE)` | 索引 | 宏必须**单独**使用（§6.4.5） |
| `FAST` | 宏 | — | = `(FLAGS INTERNALDATE RFC822.SIZE)` | 索引 | |
| `FULL` | 宏 | — | = `(FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODY)` | 索引 | 注意是 `BODY`（非 extensible） |
| `BODY` | 结构 | 静态 | MIME 解析结果（非扩展形式） | ❌ 索引缓存 | 与 `BODYSTRUCTURE` 的区别：`BODY` **不含**扩展字段（`disposition`、`language`、`location`）（§6.4.5、`RFC 3501 §7.4.2`） |
| `BODYSTRUCTURE` | 结构 | 静态 | MIME 解析结果（扩展形式） | ❌ 索引缓存 | 客户端缓存 MIME 树的主入口 |
| `BODY[<section>]<<partial>>` | 文本 | 静态 | 文件切片 | ✅ 部分读 | 🔴 隐式置 `\Seen` |
| `BODY.PEEK[<section>]<<partial>>` | 文本 | 静态 | 文件切片 | ✅ 部分读 | 不置 `\Seen`；响应名仍是 `BODY[...]` |
| `ENVELOPE` | 结构 | 静态 | 头部解析结果 | ❌ 索引缓存 | 字段：date/subject/from/sender/reply-to/to/cc/bcc/in-reply-to/message-id（`RFC 3501 §7.4.2`） |
| `FLAGS` | 列表 | **动态** | 索引 | ❌ | 可被 `STORE` 或外部事件改变 |
| `INTERNALDATE` | date-time | 静态 | 索引 | ❌ | 投递时间，`"dd-Mon-yyyy HH:mm:ss +zzzz"` |
| `RFC822` | 文本 | 静态 | = `BODY[]` | ✅ | 响应名不同（`RFC822`） |
| `RFC822.HEADER` | 文本 | 静态 | = `BODY.PEEK[HEADER]` | ✅ | **不**置 `\Seen` |
| `RFC822.SIZE` | 数字 | 静态 | 索引 | ❌ | = 文件字节数（CRLF 存储，见 §15.1） |
| `RFC822.TEXT` | 文本 | 静态 | = `BODY[TEXT]` | ✅ | **置** `\Seen` |
| `UID` | 数字 | 静态 | 索引 | ❌ | `UID` 命令下必须隐式包含 |

### 8.2 section 语法与响应回显

| section | 含义 | 响应名（必须回显） |
|---|---|---|
| `BODY[]` | 整封（含 header） | `BODY[]` 或带 `<origin>` |
| `BODY[HEADER]` | RFC 2822 头 + 空行 | `BODY[HEADER]` |
| `BODY[TEXT]` | 正文（不含头） | `BODY[TEXT]` |
| `BODY[HEADER.FIELDS (FROM TO)]` | 选中的头字段（含结尾空行） | 回显**客户端原文**字段列表 |
| `BODY[HEADER.FIELDS.NOT (FROM)]` | 排除指定字段 | 同上 |
| `BODY[1]`、`BODY[2.1]` | MIME part | 回显 part 编号 |
| `BODY[3.HEADER]` | `message/rfc822` 内的头 | 回显 |
| `BODY[1.MIME]` | part 的 MIME 头（**必须**有数字前缀） | 回显 |
| `BODY[]<0.1024>` | 部分取，从 0 开始 1024 字节 | 🔴 回显 `BODY[]<0>`（**只回 origin，不回 octets**） |
| `BODY[]<99999.10>` | 起点越界 | 回 `BODY[]<99999>` + 空 literal `{0}` |

**关键规则**（§6.4.5）：
- 起点为 0 的部分取**即使被截断**也要回带 `<0>`：1500 字节邮件 `BODY[]<0.2048>` → `BODY[]<0> {1500}`。
- `HEADER.FIELDS` 的子串计算是**先 subset 后切片**。
- header 类 fetch **必须包含** header 与 body 之间的空行（除无 body 且无空行的畸形邮件）。
- 字段匹配**大小写不敏感**，其余精确匹配。

### 8.3 多消息 FETCH 的响应形状

```text
C: a1 FETCH 2:4 (UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (DATE FROM)])
S: * 2 FETCH (UID 100 FLAGS (\Seen) RFC822.SIZE 1234 BODY[HEADER.FIELDS (DATE FROM)] {56}
S: <56 octets>
S: )
S: * 3 FETCH (...)
S: a1 OK FETCH completed
```

- 每个邮件一条 untagged `FETCH`；`literal` 可出现在项列表中（客户端解析器要求支持）。
- 🔴 literal 之后**紧跟** `)` 然后 CRLF，不能额外插入空格。
- 请求顺序不影响响应项顺序，但本实现**按请求顺序**输出（客户端更稳，也便于字节断言测试）。

### 8.4 MUST/SHOULD（§6.4.5）

- 宏必须单独使用；混用 → `BAD`。
- `BODY[]` 隐式置 `\Seen`，若导致 flags 变化，`SHOULD` 在响应里带 `FLAGS`。
- 静态项（`ENVELOPE`/`BODYSTRUCTURE`/`RFC822.SIZE`）对同一邮件**MUST NOT** 变化。
- 无法取到（如 `BODY[5]` 但邮件只有一个 part）→ `NO`（不是空 literal，也不是 `BAD`）。

### 8.5 验收测试点（FETCH）

| ID | 场景 | 断言 |
|---|---|---|
| T-F-1 | `FETCH 1 (FLAGS UID RFC822.SIZE INTERNALDATE)` | 4 项齐全，`INTERNALDATE` 格式 `"dd-Mon-yyyy hh:mm:ss +zzzz"` |
| T-F-2 | `FETCH 1 BODY.PEEK[]` | 响应名 `BODY[]`，literal 长度 = 文件大小，`\Seen` **未**变 |
| T-F-3 | `FETCH 1 BODY[]` | 同上，但 `FLAGS` 变为含 `\Seen` |
| T-F-4 | `FETCH 1 RFC822.HEADER` | 响应名 `RFC822.HEADER`，不含 body，`\Seen` 未变 |
| T-F-5 | `FETCH 1 (BODY[1] BODY[1.MIME] BODY[2.1])` | 各 part 内容与 MIME 边界一致 |
| T-F-6 | `FETCH 1 BODY[]<0.10>` | 响应 `BODY[]<0> {10}`；邮件被截断时同理 |
| T-F-7 | `FETCH 1 BODY[]<100000.10>` | 响应 `BODY[]<100000> {0}` |
| T-F-8 | `FETCH 1 (ENVELOPE BODYSTRUCTURE)` | envelope 全部 10 字段；bodystructure 括号配平（用解析器自校验） |
| T-F-9 | `FETCH 1 BODY[HEADER.FIELDS (From subject)]` | 大小写不敏感命中，且含结尾空行 |
| T-F-10 | `UID FETCH 1:* (FLAGS)` | 每条含 `UID`，seqno 递增 |
| T-F-11 | `FETCH 1:* BODY.PEEK[]`（50 封 × 10MB） | 全程 RSS 增量 < 10MB；客户端断开后无泄漏 |
| T-F-12 | `FETCH 1 BODY[9]`（不存在的 part） | `NO`，不是 `BAD` |
| T-F-13 | 空 mailbox `FETCH 1:* FLAGS` | `OK`，零条 untagged |
| T-F-14 | `FETCH 1 FAST` / `FULL` / `ALL` | 宏展开的项集合正确 |
| T-F-15 | `FETCH 1 (BODY[HEADER.FIELDS NIL])` | `BAD`（字段列表必须是 string-list） |

---

## 9. `SEARCH` 键全集与 `CHARSET`（RFC 3501 §6.4.4）

### 9.1 键表（按实现成本分级）

| 键 | 参数 | 匹配对象 | 数据来源 | 成本 | MUST |
|---|---|---|---|---|---|
| `ALL` | — | 全部 | 索引 | O(n) | ✅ |
| `ANSWERED` / `UNANSWERED` | — | flag | 索引 | O(n) | ✅ |
| `DELETED` / `UNDELETED` | — | flag | 索引 | O(n) | ✅ |
| `DRAFT` / `UNDRAFT` | — | flag | 索引 | O(n) | ✅ |
| `FLAGGED` / `UNFLAGGED` | — | flag | 索引 | O(n) | ✅ |
| `SEEN` / `UNSEEN` | — | flag | 索引 | O(n) | ✅ |
| `NEW` | — | `\Recent && !\Seen` | 索引 | O(n) | ✅ |
| `OLD` | — | `!\Recent` | 索引 | O(n) | ✅ |
| `RECENT` | — | `\Recent` | 索引 | O(n) | ✅ |
| `KEYWORD <flag>` / `UNKEYWORD <flag>` | flag | 自定义 keyword | 索引 | O(n) | ✅ |
| `FROM` `TO` `CC` `BCC` `SUBJECT` | string | envelope 字段子串 | 索引（ENVELOPE 缓存） | O(n)，无 IO | ✅ |
| `BEFORE` / `ON` / `SINCE` | date | INTERNALDATE | 索引 | O(n) | ✅ |
| `SENTBEFORE` / `SENTON` / `SENTSINCE` | date | `Date:` 头 | 索引（缓存 date） | O(n) | ✅ |
| `LARGER` / `SMALLER` | n | RFC822.SIZE | 索引 | O(n) | ✅ |
| `HEADER <field> <str>` | name+string | 任意头字段 | **读文件**（除缓存过的常见字段） | O(n) + IO | ✅ |
| `BODY <str>` | string | 正文 | **读文件** | O(n) + IO | ✅ |
| `TEXT <str>` | string | 头 + 正文 | **读文件** | O(n) + IO | ✅ |
| `UID <set>` | sequence set | UID | 索引 | O(k) | ✅ |
| `NOT <key>` | key | 取反 | — | 组合 | ✅ |
| `OR <key> <key>` | 2 keys | 并集 | — | 组合 | ✅ |
| `(<key> ...)` | group | AND | — | 组合 | ✅ |

### 9.2 `CHARSET` 规则

| 情况 | 服务器行为 | RFC |
|---|---|---|
| 无 `CHARSET` | 按 `US-ASCII` 解释 | §6.4.4 |
| `CHARSET US-ASCII` | 必须接受 | §6.4.4 |
| `CHARSET UTF-8` | 本实现必须支持（客户端中文搜索刚需） | 实现选择 |
| 其他 charset | `NO [BADCHARSET (US-ASCII UTF-8)]` | §6.4.4 |
| `CHARSET` 不在首位 | `BAD`（语法错误） | §9 |
| 搜索串含 8-bit 且无 `CHARSET` | 实现可 `BAD` 或按 UTF-8 尝试；本实现选 `NO [BADCHARSET ...]` | 实现选择 |

**判定要点**（§6.4.4 的规范性文字）：
- 匹配是"substring"且**不区分大小写**；`RFC 3501` 的案例是 ASCII 语义，非 ASCII 依赖 charset 解码。
- `HEADER <field> ""`（空串）匹配"**存在该头字段**"的所有邮件 —— 特殊规则，常见于客户端探测。
- 日期类键比较时忽略时间与时区（`§6.4.4`：`disregarding time and timezone`）→ 内部统一按 UTC 日期比较。
- `ON` 是"同一日"；`BEFORE`/`SINCE` 严格不等/包含。

### 9.3 验收测试点

- T-S-1：`SEARCH HEADER X-Foo ""` 命中所有含该头的邮件，不含无该头的。
- T-S-2：`SEARCH SINCE 1-Feb-1994` 边界（邮件 INTERNALDATE 恰为该日 00:00 与 23:59 都命中）。
- T-S-3：`SEARCH LARGER 1024 SMALLER 4096` 交集正确。
- T-S-4：`SEARCH CHARSET UTF-8 BODY "关键词"` 与 `SEARCH CHARSET UTF-8 SUBJECT "关键词"`。
- T-S-5：`SEARCH` 结果升序且无重复（含 `OR` 重叠场景）。
- T-S-6：`SEARCH` 后 state 不变（不置 `\Seen`，不消耗 `\Recent`）。
- T-S-7：预算护栏：构造 10 万封小邮件 + `SEARCH TEXT "不存在的串"` → 在预算内返回 `NO [LIMIT]` 或按时返回，进程不掉线、内存不涨。

---

## 10. 标志（Flags）与 `\Recent` 语义（RFC 3501 §2.3.2）

### 10.1 系统 flag

| flag | 含义 | 客户端可设 | 可永久 | Maildir 字母 |
|---|---|---|---|---|
| `\Seen` | 已读 | ✅ | ✅ | `S` |
| `\Answered` | 已回复 | ✅ | ✅ | `R` |
| `\Flagged` | 星标 | ✅ | ✅ | `F` |
| `\Deleted` | 待删除 | ✅ | ✅ | `T` |
| `\Draft` | 草稿 | ✅ | ✅ | `D` |
| `\Recent` | 本次会话新到 | ❌ | ❌（不得进 `PERMANENTFLAGS`） | 无（`new/` 目录表示） |

### 10.2 `\Recent` 的会话独占语义（§2.3.2）

- 定义：邮件**到达**后，第一个 `SELECT` 它的会话得到 `\Recent`；之后的会话不再看到。
- 工程实现（Maildir）：邮件在 `new/` → 被某会话 `SELECT` 时原子 `rename` 到 `cur/`（`link`+`unlink` 或 `rename` 二者皆可，`rename` 更简单），成功的会话记录 `recent_owner`。
- 🔴 必须与 `STATUS ... RECENT`、`SEARCH RECENT/NEW/OLD`、`EXAMINE` 的行为一致：
  - `EXAMINE` **也**分配 `\Recent`（`§6.3.2`：`EXAMINE` 与 `SELECT` 行为相同，只读除外）→ 常见实现误以为 read-only 不消耗。
  - `FETCH`/`STORE` 会让 `\Seen` 变化，不影响 `\Recent`。
  - `\Recent` 在会话内保持不变（即使邮件被 `EXPUNGE` 后重排）。
- 崩溃一致性：`new/` → `cur/` 的 rename 是原子的；若索引更新失败，下次对账以目录位置为准。

### 10.3 验收

- T-FLAG-1：`SELECT` 后 `FETCH 1 FLAGS` 含 `\Recent`；第二个并发会话 `SELECT` 后不含。
- T-FLAG-2：`EXAMINE` 先执行时 `\Recent` 归它（随后 `SELECT` 不再有）。
- T-FLAG-3：`STORE +FLAGS (\Recent)` 不改变 `\Recent`，且 `PERMANENTFLAGS` 不含 `\Recent`。
- T-FLAG-4：`SEARCH NEW` 与 `SELECT` 的 `RECENT` 计数一致。

---

## 11. 副作用总表

| 命令 | 持久状态变化 | untagged 推送 | 会话状态变化 |
|---|---|---|---|
| `SELECT`/`EXAMINE` | `\Recent` 认领（`new/`→`cur/`）；若已宣告 `CONDSTORE`/`QRESYNC`，切换邮箱时先发 `OK [CLOSED]` 作为边界（`RFC 7162 §3.2.11`） | FLAGS/EXISTS/RECENT/OK[UNSEEN]/OK[PERMANENTFLAGS]/OK[UIDNEXT]/OK[UIDVALIDITY] | Auth → Selected；前一个邮箱隐式关闭（**不 expunge**） |
| `EXPUNGE` | 删除 `\Deleted` 文件与索引行；seqno 重排 | 每条 `* n EXPUNGE` | 留 Selected |
| `CLOSE` | 同上（read-only 时无） | **无** | Selected → Auth |
| `LOGOUT` | 同 `CLOSE` 的无删除版本（不 expunge） | `* BYE` | → Logout |
| `STORE` | flags（索引 + Maildir 文件名） | `* n FETCH (FLAGS ...)` | 留 Selected |
| `APPEND` | 新邮件 + 新 UID | 若目标被本会话选中：`* n EXISTS`；其他会话可选推送 | 不变 |
| `COPY` | 目标 mailbox 新邮件 + 新 UID | 无（UIDPLUS 下有 `COPYUID` 应答码） | 不变 |
| `FETCH BODY[]` 等 | 可能置 `\Seen` | `FLAGS`（若变化，SHOULD） | 不变 |
| `DELETE`/`RENAME` | mailbox 目录与索引表 | 无 | 若删除/改名的是当前选中邮箱 → 后续命令 `NO`，实现可发 `* BYE`（本实现：保持选中不可用状态，回 `NO` 并提示重新 `SELECT`） |

---

## 12. 并发与会话锁语义 🔴

### 12.1 三层并发

| 层 | 竞争对象 | 机制 | 说明 |
|---|---|---|---|
| 连接层 | 读/写缓冲、TLS 状态 | 单任务独占 `Session` | 无锁；`tokio::io::split` 后读写两个任务需注意共享状态（推荐单任务 `select!` 而非 split） |
| mailbox 层 | 索引行、`uidnext`、`\Recent` 认领、EXPUNGE 排队 | **每 mailbox 一个 actor**（有界 mpsc，单写者） | 所有修改串行化；读者（`FETCH`）可并发但要处理"读到的 seqno 已失效" |
| 存储层 | 文件与目录 | 索引单事务 + 文件系统原子 rename | 禁止跨事务的多步可见性（先文件后索引，或反过来并用对账兜底） |

**推荐结构**：`MailboxRegistry: DashMap<(user, mailbox), MailboxHandle>`；`MailboxHandle` 持 `mpsc::Sender<MailboxOp>` + 有界通知广播。会话不直接碰文件，只发 `MailboxOp::{Select, FetchMeta, StoreFlags, Expunge, CopyOut, Append, Snapshot}`。这样：
- 单写者，无需复杂锁序；
- 天然支持"其他会话有变化 → 广播给 watcher"；
- 阻塞 IO 在 actor 内部 `spawn_blocking`，async 上下文干净（CONTRIBUTING.md §2）。

### 12.2 `EXPUNGE` 推送规则（§5.5、§7.4.1）🔴

- 服务器**不得**在 `FETCH`、`STORE`、`SEARCH` 执行期间发送 `EXPUNGE`（§5.5 原文："servers are prohibited from sending EXPUNGE responses while any of those commands are in progress"）。
- 其他会话的删除事件不逐条落状态，而是记 `pending_expunge`（UID 集合，墓碑被 GC 时的兜底）；
  **在安全点统一转换**成 `* n EXPUNGE`（QRESYNC 会话为 `* VANISHED`）：
  1. **需要一致视图的命令执行前**：`FETCH`/`STORE`/`SEARCH`/`SORT`/`THREAD`/`COPY`/`MOVE`/
     `EXPUNGE`/`UID EXPUNGE`/`CLOSE`（先 `EXPUNGE`/`VANISHED` → `EXISTS` → `RECENT`，再回命令数据）；
  2. `NOOP`/`CHECK`：无条件做一次 O(1) 水位探测（覆盖 SMTP/外部投递等不经过事件总线的变化）；
  3. `IDLE` 唤醒：5ms 合并窗口后一次增量同步推送；
  4. 执行 APPEND 的会话：APPEND 与增量追赶在**同一个阻塞任务**内完成，立即回准确的 `* n EXISTS`（§6.3.11 SHOULD）。
- 其余命令（`STATUS`/`LIST`/`CAPABILITY` 等）只折叠事件、不访问索引；事件**不丢**，在下一个安全点合并送达
  （§5.2 不要求服务器在任意时刻推送 untagged 应答）。
- 增量重同步以 `(uidvalidity, 已观察 uidnext, highest_modseq)` 为水位：新 UID 走 `messages_in_range`，
  expunge 走 `vanished_since`；只有事件通道 `Lagged`、`RENAME`、`UIDVALIDITY` 变化或 1 小时安全阀才退回全量。
- 转换时 seqno 必须按**当前**映射重新计算；一条 `EXPUNGE` 发出后立刻更新 `seq` 向量，保证后续 `FETCH`/`STORE` 的 seqno 与客户端认知一致。
- 客户端对 unknown UID 的 `FETCH` 不应报错（§6.4.8）。

### 12.3 命令流水线（§5.5）

- 客户端可连续发多条命令；服务器**必须**按顺序执行，或在检测到歧义时串行化。
- 实现：读循环 → 解析 → 入 `VecDeque<Command>`（上限 16 条，超限停止读，自然背压）→ 执行器按序取命令。
- 串行化判断（保守策略即可满足 §5.5）：本实现**全部串行执行**（单任务顺序处理命令），只允许在命令边界刷新 untagged 队列。理由：1–10 用户场景无吞吐需求，串行最不容易出错（`docs/internal/decisions.md` D2 健壮性优先）。
- 🔴 但 `IDLE` 期间要能同时接收 `DONE`（见扩展文档）。
- `literal` continuation 必须在后续命令开始前完成（§5.5："any command continuation request responses and command continuations MUST be negotiated before any subsequent command is initiated"）→ 解析器天然保证。

### 12.4 会话锁与超时

| 场景 | 行为 |
|---|---|
| 两个会话 `SELECT` 同一 mailbox | 都允许（IMAP 无排他锁）；flag/EXPUNGE 通过 actor 广播同步 |
| 会话 A `EXPUNGE` 邮件 X，会话 B 正在 `FETCH` X | B 的 FETCH 结果：本实现允许返回（文件句柄已打开时读取成功），随后 B 收到 `* n EXPUNGE`（在安全点） |
| 会话 B `FETCH` 一个刚被删除的 UID | `UID FETCH` 回 `OK` 零结果；seqno `FETCH` 会因重排而自然不复存在 |
| 空闲 30 分钟 | `* BYE [ALERT] autologout` + `shutdown`（§5.4） |
| 写阻塞（客户端不读） | 写队列上限（如 256 KiB）→ 超限断开（防慢速读攻击，CONTRIBUTING.md §2） |
| mailbox 被外部删除 | 后续命令 `NO`；推送 `* BYE` 可选 |

### 12.5 验收

- T-CON-1：A `SELECT`，B `EXPUNGE` → A 在 `NOOP` 收到 `* n EXPUNGE`，且 A 之后 `FETCH 1 FLAGS` 的 seqno 与推送后一致。
- T-CON-2：A 执行 `FETCH 1:* BODY[]`（大邮件）期间，B 删除一封 → A 在 FETCH 过程中**不得**收到 `EXPUNGE`；FETCH 完成后才收到。
- T-CON-3：A、B 同时 `STORE 1 +FLAGS (\Seen)` → 最终 flags 一次到位，无 UID 错乱。
- T-CON-4：客户端一次写 5 条命令（`NOOP`×5） → 5 条 tagged OK，顺序与 tag 对应。

---

## 13. 资源上限与内存预算（RFC 3501 无规定，本项目强制）

| 项 | 上限 | 超限行为 | 理由 |
|---|---|---|---|
| 命令头长度 | 8 KiB | `tag BAD`（可安全重同步则不断连，含字面量头或裸 LF/CR 则 `BYE`） | `RFC 2683 §3.2.1.5`（原 8000）经 `RFC 7162 §4` 更新为 8192；`CONDSTORE`/`QRESYNC` 的长 UID set 会顶到这个上限 |
| 未认证阶段单 / 总字面量 | 8 KiB | `NO [TOOBIG]` + `BYE`（在 continuation 之前拒绝；预分配按 4 KiB 起步，不按声明长度分配） | 审计 B-1：未认证命令只有 `LOGIN` 会带字面量，8 KiB 足够 |
| 单 `literal` 大小 | 50 MiB + 4 KiB | `tag NO [TOOBIG]` + 断开（先不读该 literal） | 邮件上限 50MB |
| 认证后内联单字面量 | **64 KiB** | 非 `APPEND`：`NO [TOOBIG]` + 断开；`APPEND`：转磁盘 spill（见 §13.2） | 由 `[limits].per_connection_memory_kib = 256` 推导 |
| 认证后单命令内联字面量累计 | **128 KiB** | 同上（超出转 spill，`APPEND` 之外一律 `NO [TOOBIG]` + 断开） | 同上 |
| 单条命令字面量个数 | 64 | `BAD` | `MULTIAPPEND` 场景 |
| 全服务器 spill 磁盘预算 | 512 MiB | `NO [TOOBIG]`（租约记账，文件删除后归还） | 防慢速连接长期占盘 |
| 每来源 IP 并发连接 | `[limits] max_connections_per_ip`（默认 64，每监听器独立计数） | 明文监听器先写 `* BYE Too many connections from this IP` 再关闭；隐式 TLS 993 在握手前直接关闭 TCP；连接结束/握手失败/panic 立即释放计数 | 防单 IP 占满全局 `max_connections`（安全审计 M-2） |
| `sequence set` 条目数 | 1024 | `BAD` | 防 CPU/内存放大 |
| `LIST` 通配 pattern 长度 | 1 KiB | `BAD` | |
| `SEARCH` 键数量 | 512 | `BAD` | |
| 括号嵌套深度 | 8（`SEARCH` 递归 16） | `BAD` | 防栈耗尽 |
| 单连接读缓冲 | 4 KiB（空闲）→ 64 KiB（解析中） | 自适应，见下 | 2000 连接 × 64 KiB = 128 MiB 会超出内存预算 |
| 单连接写队列 | 64 KiB（批量时 256 KiB） | 断开 | 慢速读攻击 |
| 单次 `SEARCH` 扫描字节 | 256 MiB / 10 秒 | `NO [LIMIT]` | 防 CPU 饿死 |
| 每 mailbox 监听的会话 | 无硬上限，但每会话待发队列 ≤ 4 KiB | 丢弃并标记需重同步 | |

**自适应读缓冲（重要架构点）**：认证后 / 空闲时把读缓冲 `shrink_to(4 KiB)`；一旦进入命令解析（或 `IDLE` 转出）再 `reserve` 到峰值。这样 2000 个空闲连接的常驻内存 ≈ 2000 × (4 KiB + session 结构 ~2 KiB) ≈ 12 MiB，远低于内存预算。

### 13.2 字面量落盘（spill）：只在认证后、只给 `APPEND`

超过内联阈值的字面量必须外置，外置路径有五个硬约束（`session/spill.rs`、`parser/framing.rs`）：

1. **认证门槛**：只有认证后的会话才注册 `SpillSink`；未认证连接声明大字面量在**读任何字节、建任何文件之前**就 `NO [TOOBIG]` + 断开；
2. **命令白名单**：`SpillSink::check` 只放行 `APPEND`。其它命令声明 > 64 KiB 字面量 → `NO [TOOBIG]` + 断开（不存在"先落盘再说"的中间态）；
3. **长度预检**：`APPEND` 的声明长度先与 `append_limit`（= `[limits].max_message_size`，默认 50 MiB）比较，超限在 **continuation 之前**拒绝，不创建文件；
4. **全服务器磁盘预算 512 MiB**：每个外置字面量按声明长度预留预算（租约），sink 析构时归还，避免慢速连接长期占住配额；预算耗尽 → `NO [TOOBIG]`；
5. **临时文件 `0600` + 懒创建**：没收到字节就不落盘；清理仍由会话的 `cleanup_spill`/`Drop` 负责，崩溃安全语义不变。

内联上限的推导（`limits.rs::for_connection`）：先留出读缓冲 64 KiB 与命令行 8 KiB，余额
`clamp(8 KiB, 128 KiB)` 作为**累计**上限，累计的一半（`clamp(4 KiB, 64 KiB)`）作为**单字面量**上限。
默认 `per_connection_memory_kib = 256` 时正好是 128 KiB / 64 KiB；配置更小时上限随之收缩，
配置更大也不会超过这两个绝对上限。

---

## 14. 解析器架构（Rust 设计要点）

### 14.1 总体结构：分层 + 可重入状态机

```
┌─────────────────────────────────────────────────────────┐
│ Session（单任务）                                        │
│  ├─ transport: buffered read (BytesMut) / write (vectored)│
│  ├─ parser: CommandParser（可重入状态机）                 │
│  └─ executor: 串行执行命令，产出 ResponseFrame            │
├─────────────────────────────────────────────────────────┤
│ Framing Layer（字节 → 行 / literal 片段）                 │
│  状态：Idle → InLine → AwaitingLiteral{n,sync} → InLiteral│
├─────────────────────────────────────────────────────────┤
│ AST Layer（无需分配，Token 索引到 arena）                 │
│  Token{seg:u16, off:u32, len:u32}                        │
├─────────────────────────────────────────────────────────┤
│ Semantic Layer（Command 枚举，含已验证的语义参数）         │
└─────────────────────────────────────────────────────────┘
```

### 14.2 零拷贝与 arena（关键决策）

- 读缓冲用 `bytes::BytesMut`，切片用 `Bytes`（引用计数，`split_off`/`freeze` 后可直接交给后续任务，**不复制**）。
- 命令 AST 不持有 `&'a [u8]`（生命周期会逼迫"读完才解析"或"命令缓冲必须活到执行完"）。改为 **arena + 偏移**：

  ```rust
  // 设计草案（非实现）：所有字符串都是 (segment, offset, len)
  struct StrRef { seg: u16, off: u32, len: u32 }
  enum Segment { Inline(Bytes), Spilled { file: Arc<File>, off: u64, len: u64 } }
  struct CommandArena { segs: Vec<Segment>, /* Token 表 */ }
  ```

- 效果：小命令（99.9%）只有 1 个 inline segment，解析期零分配（除 arena 向量本身，容量按会话复用）；大 `APPEND` 走 `Spilled`，解析器只持有 `(path, len)`。
- 读取 `StrRef` 时提供 `fn resolve(&self, s: StrRef) -> StrRefView<'_>`，`StrRefView` 要么是 `&[u8]`，要么是流式 reader —— 上层对两者统一处理（`SearchKey` 的匹配函数接受 `impl AsRef<[u8]>`）。
- 🔴 **禁止**在解析阶段 `to_vec()`/`String::from_utf8`。解析只做**校验 + 定位**，语义层按需解码（邮箱名要 modified UTF-7 解码时才分配一次）。

### 14.3 Framing 状态机（含 `{n+}` / `{n}` / `~{n}`）

1. **InLine**：在缓冲里找 `CRLF`。若行尾是 `{digits}` / `{digits+}` → 进入字面量。
   - 校验：`n ≤ MAX`（先比较再分配）；`+` 只在 `LITERAL+` 已声明时接受；`~` 前缀（`literal8`）未声明 `BINARY` → `BAD`。
2. **同步 literal**：写 `+ Ready for literal data\r\n`（一次性 flush）→ 进 **InLiteral**。
3. **非同步 literal**：不写 continuation，直接进 **InLiteral**（剩余字节可能已在缓冲里，先消耗）。
4. **InLiteral**：`min(剩余n, 缓冲可用)` 写入 sink：
   - `Inline`：追加到命令 arena 的 segment（未认证 cap 8 KiB；认证后单字面量 cap 64 KiB、单命令累计 cap 128 KiB，超出走 `External`）；
   - `Spilled`：`write_all` 到 `Maildir/tmp/<uuid>`（`APPEND` 专用），**边读边写**。
5. 回到 **InLine**，继续同一命令的后续 token（一条命令可含多个 literal）。
6. 遇到 `n=0`：合法（空 literal），sink 完成。

**边界用例**：literal 最后一个字节与下一个 token 同一 read 到达；literal 后紧跟 `\r\n` 结束命令；字面量里含 `\r\n` 和 `{`（不得被误判）。

### 14.4 语义层：状态守卫用类型而非 if

```rust
// 设计草案（非实现）
enum State { NotAuth, Auth, Selected(SelectedSession), Logout }
fn dispatch(state: &mut State, cmd: Command) -> Result<(), ImapError> {
    match (state, &cmd) {
        (_, Command::Capability) | (_, Command::Noop) | (_, Command::Logout) => …,
        (State::NotAuth, Command::Login{..} | Command::Authenticate{..}) => …,
        (State::Auth | State::Selected(_), Command::Select{..}) => …,
        (State::Auth, Command::Fetch{..}) => Err(ImapError::bad("FETCH not valid in authenticated state")),
        (State::Selected(s), Command::Fetch{..}) => …,
        …
    }
}
```

- 错误类型必须**有类型**（CONTRIBUTING.md §2）：`ImapError::{Bad(Reason), No(Reason, Option<RespCode>), Bye(Reason)}`，禁止拼字符串当协议错误。`Reason` 用 `enum`，每个变体映射固定文本 + 可选 `response code`。
- 解析错误（语法）→ `BAD`；语义错误（不存在/只读/超限）→ `NO`；致命（超限、协议失步、OOM）→ `BAD`/`BYE` + 断开。
- 🔴 解析错误后**推荐直接断开**（`BAD` 然后 close），因为"丢弃到下一个命令边界"在含 literal 时不可判定，容易流错位（安全优先）。

### 14.5 响应写出

- 用 `write_vectored` 组装 `[前缀, 文件块, 后缀]`；注意部分写要循环（`write_all_vectored` 语义自己实现，`std` 的 `IoSlice` 版本需要循环处理返回的剩余）。
- 大 `literal` 输出：`{n}\r\n` + 文件块（64 KiB，`spawn_blocking` 读）+ `\r\n`；每块之间 `flush` 并让出（`tokio::task::yield_now`），避免饿死读侧导致客户端 DONE/pipelining 卡死。
- 禁止在内存里拼整个 `* 1 FETCH (...)` 列表（50 封 × 10MB 会直接爆内存）。

### 14.6 解析器测试与模糊测试

- 单元测试：每个歧义项（§4.5 表）至少 1 个用例，输入是**原始字节**。
- 属性测试：`proptest` 生成随机 token 序列，断言"解析成功 ⇒ 重新序列化后能再解析出同一 AST"。
- 模糊测试：`cargo-fuzz` 对 `parse_command` 做 24h 回归（CI 里跑 60s 版本）。目标：无 panic、无 OOM、无无限循环。
- 差分测试：对 imaptest 的完整命令流做录制回放。

---

## 15. 性能陷阱（Maildir 视角）

### 15.1 存储格式决策：存 CRLF

- Maildir 里**原样存 CRLF**（投递时就是 CRLF，`fsync` 前不做转换）。
- 收益：`RFC822.SIZE` = 文件字节数（零成本）；`literal {n}` 直接用文件大小；`BODY[]<off.len>` 用 `seek` 精确切片；无"边读边转换"的 CPU 与内存。
- 代价：非 Maildir 原生（原生用 LF），外部工具（mutt/procmail）可正常处理 CRLF，可接受。
- 🔴 若未来引入 LF 存储，必须在索引里额外维护 `size_crlf`，否则 `RFC822.SIZE` 与 `literal` 不一致，客户端解析直接崩。

### 15.2 `FETCH 1:* BODY[]` 的全量扫描问题

- 现象：50k 封 × 平均 20KB = 1GB 读取；若实现"先读所有邮件到一个 Vec 再输出"→ 直接 OOM。
- 正确做法：
  1. 逐邮件处理（streaming pipeline），同一时刻只打开 1 个文件；
  2. 文件读取用固定 64 KiB 块，`spawn_blocking` + 有界通道（深度 2）做预读，但**不跨越**邮件边界；
  3. 客户端断开/超时立刻取消（`CancellationToken`），关闭文件句柄；
  4. 每封邮件之间 `yield`，让 `DONE`/pipelining 命令有机会被处理。
- 验收：T-F-11（RSS 增量 < 10MB）。

### 15.3 `FETCH 1:* (ENVELOPE BODYSTRUCTURE)` 不应产生任何文件 IO

- 投递时（`APPEND`/SMTP 落盘）解析一次头部，把 `ENVELOPE` 与 MIME 树写进索引（`summary` 列，`bincode`/自定义紧凑格式）。
- 为什么必须在投递时做：`SELECT` 后客户端第一个命令几乎总是 `FETCH 1:* (FLAGS UID RFC822.SIZE ENVELOPE BODYSTRUCTURE)`，若此时惰性解析 50k 文件 = 秒级卡顿 + 随机 IO。
- 代价：索引体积（envelope ≈ 300–600 字节/邮件，50k 邮件 ≈ 30MB）。控制在 `docs/internal/decisions.md` D3 内存预算之外（磁盘），SQLite 页缓存需限制（`PRAGMA cache_size`）。
- 索引缺失时（外部投递绕过本服务）：`SELECT` 后的**后台补解析**任务渐进填充；`FETCH` 遇到缺失项则降级为现场解析（单封），并记录指标。

### 15.4 `SEARCH TEXT` 的 IO 放大

- 全量文本搜索必然读所有邮件；用"元数据先筛后扫"把候选缩到最小；实现"扫描预算"（§13）并在超限时返回确定结果（`NO [LIMIT]`）。
- 后续（非 MVP）：可选倒排索引（`FTS5`）或"最近 N 天"缓存；在 `docs/architecture/adr/` 记录决策前不做。

### 15.5 `STORE` 批量 flag 的写放大

- Maildir 的 flag 存在**文件名**里 → 每次 flag 变化 = `rename`。50k 封批量 `+FLAGS (\Seen)` = 50k 次 rename（每个 ~50μs，总 2.5s）。
- 优化：单事务批量更新索引 + 文件 rename 分片并行（`spawn_blocking` 池，限并发 4），失败项记录待对账；客户端侧只等 `OK`（可先回 OK 再异步完成 rename，但必须保证"索引已提交"，因为索引是真相源）。
- 🔴 顺序：**索引先提交**（一次事务）→ 再 rename 文件；崩溃后对账依据索引修正文件名。

### 15.6 seqno 映射的规模化

- `Vec<u32>`：50k 封 = 200KB/会话（可接受）；200k 封 = 800KB/会话。
- 若单 mailbox 邮件数上限设得高（>100k），改用 Fenwick/BIT 树维护"存活 seqno → uid"，`EXPUNGE` 更新 O(log n)，查询 O(log n)；本实现先 `Vec`，把上限写进配置（`max_messages_per_mailbox = 500_000`），并留 `trait SeqMap` 便于替换。

### 15.7 `LIST` 与目录遍历

- 启动时把 Maildir 树扫进 `mailboxes` 表；运行期增量监听（inotify 可选）或按 `NOOP` 节流对账。
- 🔴 不要在 `LIST` 里递归 `readdir`（结合 `LIST "" "*"` 会被客户端高频调用）。

### 15.8 其他陷阱

| 陷阱 | 后果 | 对策 |
|---|---|---|
| 用 `String` 处理 literal | 含非法 UTF-8 的邮件直接 500/panic | 全链路 `&[u8]` |
| `format!` 拼响应行 | 每命令多次分配，GC 压力 | 固定 `Vec<u8>` 写缓冲 + `write!` 到 `Vec<u8>`（不分配） |
| SQLite 无 WAL / 每次 `fsync` | `STORE` 50k 慢到不可用 | `journal_mode=WAL`、`synchronous=NORMAL`、批量事务 |
| 在 async 里 `std::fs` | 阻塞 runtime 线程 | `spawn_blocking` 专用池（限并发） |
| 忘记 `SELECT` 时 `shrink` 写缓冲 | 长连接内存缓慢上涨 | 每命令后 `buf.clear()` + 定期 `shrink_to_fit` |
| 未做 `source` 的 `\Seen` 时间戳 | 邮件排序/`INTERNALDATE` 错 | `INTERNALDATE` 取文件 mtime 或投递时间，明确一条规则并写进架构文档 |

---

## 16. 验收测试清单

### 16.1 裸 TCP 断言（`tests/protocol/imap_*.rs`，字节级）

| 组 | 覆盖 | 关键断言 |
|---|---|---|
| `imap_basic` | greeting / `CAPABILITY` / `NOOP` / `LOGOUT` / 非法命令 | 每个字节序列逐字比对（含 `\r\n`） |
| `imap_auth` | `LOGIN` / `AUTHENTICATE PLAIN` / literal 凭据 / 失败 | `NO` 而非 `BAD`；无密码回显；`*` 取消 |
| `imap_parser` | 歧义表 §4.5 全部 17 项 | 每项一个用例 |
| `imap_select` | 7 类必发 untagged、`EXAMINE` 只读、失败回滚 | 顺序断言 |
| `imap_mailbox` | `CREATE`/`DELETE`/`RENAME`/`SUBSCRIBE`/`LIST`/`LSUB`/`STATUS` | 含路径穿越负例 |
| `imap_fetch` | T-F-1..T-F-15 | 含 50MB 流式内存断言 |
| `imap_store` | T-STORE-1..5 | flags 往返 + 外部改动对账 |
| `imap_search` | T-S-1..7、`CHARSET`、`BADCHARSET` | |
| `imap_uid` | T-UID-1..4、T-UIDCMD-1..4 | `559:*` 边界 |
| `imap_expunge` | `EXPUNGE`/`CLOSE` 差异、seqno 重排、`\Deleted` | |
| `imap_concurrency` | T-CON-1..4、`\Recent` 独占 | 双连接 |
| `imap_append` | T-APP-1..5、崩溃残留 | 含 kill -9 注入 |

### 16.2 imaptest（开源一致性工具）

```bash
# 基础合规（100 客户端 × 60s）
imaptest host=127.0.0.1 port=143 user=testuser pass=testpass mbox=INBOX clients=10 secs=60
# 带调试日志定位失败命令
imaptest ... -debug 2>/dev/null | tee /tmp/imaptest.log
```

- 目标：`imaptest` 的 `0 failures`（`docs/internal/decisions.md` D4/D15 的验收条件）。
- 注意：imaptest 会测大量**边界组合**，是发现解析器歧义最快的手段；其默认行为包含 `APPEND`/`COPY`/`EXPUNGE`/`SEARCH`/pipelining，正好覆盖本矩阵重点。

### 16.3 客户端验收（O1 = Thunderbird）

- 新建账号 → 收件箱列表 → 读信（`BODY[]`/`BODYSTRUCTURE`）→ 标记已读/星标 → 拖拽移动（`COPY`+`EXPUNGE` 或 `MOVE`）→ 草稿保存（`APPEND`）→ 发送后追加到 Sent → 搜索 → 退出重进（UID 持久化）。
- 全程服务器日志无 `BAD`，无客户端重连循环。

---

## 17. 附录：本组归档的 RFC 原文

| 文件 | 内容 | 用途 |
|---|---|---|
| `docs/protocols/rfc/3501.txt` | IMAP4rev1 | 本文唯一依据（完整） |
| `docs/protocols/rfc/2088.txt` | LITERAL+ | `{n+}` 语法（§3） |
| `docs/protocols/rfc/2177.txt` | IDLE | `DONE`/continuation 语义（§3） |
| `docs/protocols/rfc/4315.txt` | UIDPLUS | `APPENDUID`/`COPYUID`/`UID EXPUNGE` |
| `docs/protocols/rfc/7162.txt` | CONDSTORE + QRESYNC | `RFC 4551`/`5162` 的合并更新版（**实现时以 7162 为准**） |
| `docs/protocols/rfc/1939.txt` | POP3 | 见 `docs/protocols/pop3.md` |

> 存档说明：抓取自 `https://www.rfc-editor.org/rfc/rfcNNNN.txt`；`2088`/`2177`/`4315` 三份在网络受限情况下只取到部分页，关键规范性章节（`§3` 规格、`APPENDUID`/`COPYUID` 定义）均已包含。其余未归档的扩展 RFC 在 `docs/protocols/imap-extensions.md` 中逐条给出编号与章节，不重复存档。

---

## 18. 实现顺序建议

> 原则：每一步都能用 imaptest / 裸 TCP 立即验证；**先打通"能读写邮件"的闭环，再补扩展**；存储层字段（`modseq` 等）在第一次建表时就预留，避免后期迁移。

| 阶段 | 内容 | 理由 |
|---|---|---|
| **P1 骨架** | 传输层 + framing 状态机 + 命令分发 + `CAPABILITY`/`NOOP`/`LOGOUT` + 类型化 `ImapError` + 状态守卫 | 没有它其它一切无法测；`BAD`/`NO` 语义先定死 |
| **P2 解析器** | token/AST/arena、literal（同步 + `LITERAL+`）、sequence set、§4.5 歧义表全覆盖、fuzz | 解析器是全部命令的地基，返工成本最高；先做 fuzz 再写业务 |
| **P3 存储最小集** | Maildir 读写 + SQLite schema（`messages(uid, flags, size, internaldate, summary)`、`mailboxes(uidvalidity, uidnext)`）+ 单写者 actor | `SELECT`/`STATUS`/`LIST` 全部依赖它；schema 一次到位（预留 `modseq`/`uidvalidity`/`highestmodseq`） |
| **P4 mailbox 管理** | `LIST`/`LSUB`/`STATUS`/`CREATE`/`DELETE`/`RENAME`/`SUBSCRIBE` + 路径安全 | 客户端登录后的第一屏；也是 Thunderbird 建树的前提 |
| **P5 SELECT/EXAMINE** | 7 类必发 untagged、`\Recent` 认领、`read_only`、seqno 映射 | 进入 Selected 状态的门槛 |
| **P6 FETCH 索引项** | `FLAGS`/`UID`/`RFC822.SIZE`/`INTERNALDATE`（纯索引，无 IO） | 一通百通；此时 imaptest 已能跑起来 |
| **P7 流式 BODY** | `BODY[]`/`BODY.PEEK[]`/partial、`RFC822.*`、`\Seen` 隐式置位 | 真正能读信；内存预算在这里被验证 |
| **P8 ENVELOPE/BODYSTRUCTURE** | 投递时解析 + 索引缓存 + 响应生成 | 客户端列表视图刚需；必须在 P7 之后（复用 MIME 解析） |
| **P9 STORE** | flag 修改、`.SILENT`、Maildir 文件名同步、外部对账、批量事务 | 读之后才有写；写错会丢 flag |
| **P10 SEARCH** | 元数据键（索引）→ 文本键（流式 + 预算）→ `CHARSET` | 依赖 P3 索引与 P7 读路径 |
| **P11 EXPUNGE/CLOSE/COPY** | 删除与复制的原子化、跨会话推送、seqno 重排 | 破坏性操作，放最后做，配合崩溃注入测试 |
| **P12 扩展** | `LITERAL+` → `IDLE` → `UIDPLUS` → `NAMESPACE`/`SPECIAL-USE` → `MOVE` → `ENABLE`/`CONDSTORE`/`QRESYNC` | 见 `docs/protocols/imap-extensions.md` 的顺序表 |

**不要提前做的事**

- ❌ 先做 `IDLE`/`CONDSTORE`：它们改的是"命令边界行为"，核心不稳时接入会放大 bug。
- ❌ 先做全文搜索索引：`SEARCH` 的元数据键已能满足客户端 90% 需求，索引是性能优化而非合规项。
- ❌ 先做 `MOVE`：客户端在没有 `MOVE` 时会退化为 `COPY`+`STORE \Deleted`+`EXPUNGE`，这条路必须先绝对可靠。

### 13.1 分帧错误的处置（2026-12-02 修订）

分帧层错误（命令行超 8 KiB、裸 LF/CR、字面量协商错误、读缓冲超限）的统一处置：

| 情况 | 应答 | 连接 |
|---|---|---|
| 超长行且整行无 `{` | tagged `BAD command line too long` | 丢弃到 CRLF 后继续（上限 1 MiB） |
| 超长行且出现过 `{`（后可能跟字面量） | tagged `BAD` + `BYE command line too long` | 断开 |
| 裸 LF / 裸 CR | tagged `BAD line ending must be CRLF` + `BYE` | 断开 |
| 单字面量超限 | `NO [TOOBIG]` | 继续 |

- tag 能合法解析时回显客户端的 tag（`RFC 3501 §4.1`），否则回 untagged `* BAD`；
- 分帧错误现在会打 `WARN`（含 peer/session/tag/错误），便于 `journalctl -u rustmail | grep 'IMAP 命令行分帧失败'` 定位；
- 字节上限常量：命令行 8 KiB、序列集条目 1024、读缓冲 64 KiB、超长行丢弃 1 MiB；
  字面量相关上限见 §13.2（未认证 8 KiB、认证后内联 64 KiB / 累计 128 KiB、spill 磁盘 512 MiB）。
