# IMAP 扩展合规矩阵

> 归属：POP3 实现 ｜ 日期：2026-12-01 ｜ 状态：已实现（0.1.0）
> 上游：`docs/protocols/imap-core.md`（RFC 3501 核心，本文所有"核心模块"均指该文的解析器 / 会话状态机 / 存储层）
> 目标：把"要实现哪些扩展"变成"要动哪些模块、要加哪些存储字段"的可施工结论（`docs/internal/decisions.md` D4：能实现的都实现；D15：MVP 一次做全）

---

## 0. 判定口径与模块命名

### 0.1 列的语义

| 列 | 含义 |
|---|---|
| **MVP** | `P0` = MVP 必须（缺了客户端不可用或核心体验受损）；`P1` = MVP 内建议（工作量小、客户端常用或顺手）；`P2` = 后续版本；`✗` = 明确不做（写理由） |
| **难度** | 1–5：1 = 一天内；3 = 一周量级；5 = 需要改动存储模型或引入新子系统 |
| **客户端依赖** | `高` = 主流客户端探测并使用（不用体验明显变差）；`中` = 部分客户端；`低` = 基本没人主动探测，但 imaptest 会测 |
| **需改模块** | 指向 §0.2 的模块清单，这是本文的核心产出 |
| **关键坑** | 只要一条：最容易做错、且错了客户端立刻炸的那个点 |

> 客户端依赖度以 Thunderbird（`docs/internal/open-questions.md` O1 的推荐默认）为主、K-9/neomutt 为辅；**具体版本行为需实测**，不做"某版本一定如何"的断言。

### 0.2 建议模块清单（命名可调整，语义不变）

| 模块 | 职责 | 相关扩展 |
|---|---|---|
| `imap::transport` | 行读写、TLS 升降、压缩层 | STARTTLS、COMPRESS |
| `imap::parser` | 命令解析、literal（含 `{n+}`/`~{n}`） | LITERAL+、SASL-IR、MULTIAPPEND、CATENATE、UTF8=ACCEPT |
| `imap::session` | 四状态机、能力协商、`ENABLE`/`IDLE` 状态 | ENABLE、IDLE、UNSELECT、NAMESPACE |
| `imap::cmd::*` | 各命令实现（每命令一模块） | 全部 |
| `imap::resp` | 应答/应答码生成（`OK [CODE ...]`） | UIDPLUS、CONDSTORE、QRESYNC、ESEARCH |
| `store::index` | SQLite：uid、flags、**modseq**、summary、mailboxes | CONDSTORE、QRESYNC、SORT、THREAD、QUOTA |
| `store::maildir` | 文件布局、原子投递、flag 文件名同步 | MOVE、UIDPLUS、LITERAL+ |
| `store::mailbox_actor` | 单写者、跨会话通知 | IDLE、QRESYNC、CONDSTORE |
| `auth::sasl` | SASL 机制（PLAIN/SCRAM） | AUTHENTICATE、SASL-IR |
| `search` | SORT/THREAD 键计算、文本匹配、可选倒排索引 | SORT、THREAD、ESEARCH |
| `quota` | 用量计数与限额 | QUOTA、APPENDLIMIT |
| `acl` | 邮箱权限位 | ACL |
| `metadata` | mailbox/用户级 key-value | METADATA、LIST-EXTENDED |

### 0.3 通用实现纪律（对所有扩展生效）

1. 🔴 **能力串必须由会话状态生成**（TLS 与否 / 已认证 / `ENABLE` 了哪些），不得用全局静态常量：`STARTTLS` 之后 `CAPABILITY` 能变（`RFC 2595 §3.1`），`ENABLE` 之后部分扩展才可用（`RFC 5161 §3`）。
2. 🔴 **未声明的扩展一律 `BAD`**，不得"宽容解析"。宽容量会让 imaptest 报不合规，也会掩盖客户端 bug。
3. 🔴 每个扩展都必须同步改**三处**：`CAPABILITY` 输出、命令分发表、协议级测试。漏一处在 imaptest 里必现。
4. 扩展的**存储字段一次建表到位**（`modseq`、`special_use`、`quota`、`acl`），避免首个版本之后再迁移（`docs/internal/decisions.md` D15：一次做全）。

---

## 1. 扩展总表（30 项）

| # | 扩展 | RFC | 能力标志 / 命令 | MVP | 难度 | 客户端依赖 | 需改模块 | 关键坑 |
|---|---|---|---|---|---|---|---|---|
| 1 | STARTTLS | `RFC 2595 §3.1`、`RFC 3501 §6.2.1` | `STARTTLS` | **P0** | 2 | 高 | `imap::transport`、`imap::session` | TLS 升级后**必须**丢弃全部协商状态（含读缓冲） |
| 2 | LOGINDISABLED | `RFC 2595 §3.2` | `LOGINDISABLED` | **P0** | 1 | 高 | `imap::session` | 明文连接上 `LOGIN` 必须回 `NO`，且能力串与 TLS 后**不同** |
| 3 | AUTHENTICATE (SASL) | `RFC 3501 §6.2.2`、`RFC 4616`（PLAIN）、`RFC 7677`（SCRAM-SHA-256） | `AUTHENTICATE`、`AUTH=PLAIN`、`AUTH=SCRAM-SHA-256` | **P0** | 3 | 高 | `auth::sasl`、`imap::parser` | continuation 复用 `+`，必须与 literal continuation 区分；支持 `*` 取消 |
| 4 | SASL-IR | `RFC 4959` | `SASL-IR` | **P1** | 1 | 中 | `imap::parser`、`auth::sasl` | 初始应答可含 `=`（空）与 base64；不在能力串里时客户端应退回两步 |
| 5 | LITERAL+ | `RFC 2088 §3` | `LITERAL+` | **P0** | 2 | 高 | `imap::parser` | `{n+}` 不等待 `+`；非法位数/超限必须**先拒后读** |
| 6 | IDLE | `RFC 2177 §3` | `IDLE` | **P0** | 3 | 高 | `imap::session`、`store::mailbox_actor` | `DONE` 不能当命令解析；IDLE 中拒绝其它命令；29 分钟重发 |
| 7 | NAMESPACE | `RFC 2342 §2` | `NAMESPACE` | **P0** | 1 | 高 | `imap::cmd::namespace` | 三个域（personal/other/shared）都要给，不能用 `NIL NIL NIL` 糊弄 |
| 8 | CHILDREN | `RFC 3348` | `CHILDREN`（`\HasChildren`/`\HasNoChildren`） | **P0** | 1 | 高 | `store::index`（`child_count`）、`imap::cmd::list` | 属性必须与实际子邮箱一致，不能全 `\HasNoChildren` |
| 9 | UNSELECT | `RFC 3691 §2` | `UNSELECT` | **P0** | 1 | 高 | `imap::session` | 只回 Auth **不**删除 `\Deleted`（与 `CLOSE` 的唯一差别） |
| 10 | UIDPLUS | `RFC 4315 §2.1/§3` | `UIDPLUS`、`APPENDUID`/`COPYUID`、`UID EXPUNGE` | **P0** | 3 | 高 | `imap::resp`、`imap::cmd::append/copy/expunge` | 单封 `APPENDUID` **禁止**用 `123:123` 区间形式 |
| 11 | ENABLE | `RFC 5161 §3` | `ENABLE` | **P0** | 1 | 高 | `imap::session` | 只能在 Auth/Selected；`* ENABLED` 必须只列真正生效的扩展 |
| 12 | CONDSTORE | `RFC 7162 §3`（原 `RFC 4551`） | `CONDSTORE`、`MODSEQ`、`HIGHESTMODSEQ`、`UNCHANGEDSINCE`、`MODIFIED`、`NOMODSEQ` | **P0** | 4 | 高 | `store::index`（modseq）、`store::mailbox_actor`、`imap::cmd::store/fetch/select/status` | modseq 必须与 flag 变更**同事务**递增；`UNCHANGEDSINCE` 失败要回滚并出 `MODIFIED` |
| 13 | QRESYNC | `RFC 7162 §3.2`（原 `RFC 5162`） | `QRESYNC`、`VANISHED`、`VANISHED (EARLIER)`、`[CLOSED]` | **P0** | 5 | 中 | `store::index`（墓碑表）、`imap::cmd::select/fetch/expunge`、`imap::resp` | 需要**过期邮件墓碑日志**，否则 `VANISHED (EARLIER)` 无法回答 |
| 14 | COMPRESS | `RFC 4978 §3` | `COMPRESS=DEFLATE`、`COMPRESS DEFLATE` | **P0** | 2 | 中 | `imap::transport` | 压缩层必须在 TLS **之上**（先 TLS 后 COMPRESS）；重复 COMPRESS 要 `NO` |
| 15 | SORT | `RFC 5256 §2` | `SORT`、`SORT=DISPLAY`（可选） | **P0** | 4 | 中 | `search`、`store::index`（排序列）、`imap::cmd::sort` | 排序键需 charset 参数 + base-subject 归一化；不能排序时不能全内存装 |
| 16 | THREAD | `RFC 5256 §3` | `THREAD=REFERENCES`、`THREAD=ORDEREDSUBJECT` | **P0** | 4 | 中 | `search`、`store::index`（message-id/references） | 引用缺失/环路必须容错成"独立线程"，不能死循环 |
| 17 | QUOTA | `RFC 9208`（原 `RFC 2087`） | `QUOTA=RES-STORAGE`、`GETQUOTA`/`GETQUOTAROOT`/`SETQUOTA` | **P0** | 3 | 中 | `quota`、`imap::cmd::append/copy` | 用量计数必须与投递/删除**同事务**；`OVERQUOTA` 要在写盘前拒 |
| 18 | ID | `RFC 2971 §3` | `ID` | **P0** | 1 | 高 | `imap::cmd::id` | 不要泄露版本/内网信息；`NIL` 与 `()` 都要接受 |
| 19 | SPECIAL-USE | `RFC 6154` | `SPECIAL-USE`、`CREATE-SPECIAL-USE`、`\Sent \Drafts \Junk \Trash \Archive \Flagged \All` | **P0** | 2 | 高 | `store::index`（`special_use`）、`imap::cmd::list/create` | 同一 attribute 只能有一个邮箱；`LIST` 必须带出属性 |
| 20 | MOVE | `RFC 6851 §3` | `MOVE` | **P0** | 3 | 高 | `imap::cmd::move`（复用 COPY+EXPUNGE）、`imap::resp` | 原子性：要么全成功要么全失败；成功必须发 `* n EXPUNGE` 与 `COPYUID` |
| 21 | MULTIAPPEND | `RFC 3502` | `MULTIAPPEND` | **P1** | 3 | 中 | `imap::parser`（多 literal）、`imap::cmd::append` | 全有或全无；`APPENDUID` 必须回 UID **集合** |
| 22 | ESEARCH | `RFC 4731` | `ESEARCH`、`SEARCH RETURN (...)` | **P1** | 3 | 中 | `imap::cmd::search`、`imap::resp` | `(TAG "...")` 必带；`COUNT/ALL/MIN/MAX/SAVE` 语义与隐式 `SEARCH` 结果合并规则 |
| 23 | LIST-EXTENDED | `RFC 5258` | `LIST-EXTENDED`、`LIST (...)` 选择/返回选项 | **P1** | 4 | 中 | `imap::cmd::list`、`store::index` | `SUBSCRIBED`/`RECURSIVEMATCH` 过滤与通配交互复杂；`LIST "" ""` 兼容性不能破 |
| 24 | LIST-STATUS | `RFC 5819` | `LIST-STATUS` | **P1** | 2 | 中 | `imap::cmd::list/status` | 返回的 `STATUS` 必须与独立 `STATUS` 一致；大量邮箱时批量查询防 N+1 |
| 25 | APPENDLIMIT | `RFC 7889` | `APPENDLIMIT=<n>`、`STATUS APPENDLIMIT` | **P1** | 1 | 低 | `imap::session`（能力串）、`imap::cmd::append/status` | 值必须与实际拒绝阈值一致，不然客户端提前/延迟失败 |
| 26 | STATUS=SIZE | `RFC 8438` | `STATUS=SIZE` | **P1** | 1 | 低 | `imap::cmd::status`、`store::index` | `SIZE` 与 `RFC822.SIZE` 求和口径要写清楚（字节，含 CRLF） |
| 27 | METADATA | `RFC 5464` | `METADATA`、`GETMETADATA`/`SETMETADATA` | **P2** | 3 | 低 | `metadata`、`imap::cmd::metadata` | `/shared` 与 `/private` 权限分离；条目名长度上限 |
| 28 | ACL | `RFC 4314` | `ACL`、`SETACL`/`GETACL`/`MYRIGHTS` | **P2** | 5 | 低 | `acl`、**全部** `imap::cmd::*`（权限检查） | 每个命令都要查权限位，改动面覆盖全协议；单用户场景收益低 |
| 29 | UTF8=ACCEPT | `RFC 6855` | `UTF8=ACCEPT`（须 `ENABLE`） | **P2** | 4 | 低 | `imap::parser`（`literal8`）、`imap::session`（双命名模式） | modified UTF-7 与 UTF-8 双模式并存，索引里名字编码要统一 |
| 30 | CATENATE | `RFC 4469` | `CATENATE` | **✗** | 5 | 低 | `imap::cmd::append` | 依赖 `URLAUTH`（`RFC 4467`），等于引入一套 URL 授权子系统；MVP 明确不做 |
| — | SORT=DISPLAY | `RFC 5957` | `SORT=DISPLAY` | **P2** | 2 | 低 | `search` | 需 IMAP4 `SORT` 的显示排序键（`DISPLAY`），对中文排序影响大 |

**P0 之外的说明**：
- `THREAD` 只做 `REFERENCES` + `ORDEREDSUBJECT` 两个算法即可，不额外声明 `THREAD=REFERENCES` 之外的变体。
- `QUOTA` 以 `RFC 9208` 为准（它废弃了 `RFC 2087` 的资源命名），`GETQUOTAROOT`/`GETQUOTA` 语义不变。
- `CONDSTORE`/`QRESYNC` 一律以 `RFC 7162` 为实现依据（`RFC 4551`/`5162` 已被废弃，且 7162 多了 `MODIFIED`/`CLOSED` 等必需项）。

---

## 2. 分组详解

### 2.1 传输与认证类

#### 2.1.1 STARTTLS（`RFC 2595 §3.1`、`RFC 3501 §6.2.1`）— P0

- **用途**：在 143 明文端口上升级为 TLS（993 由 nginx 终结，见 `docs/internal/decisions.md` D11 / `O2`）。
- **规范要点**：仅 Not Authenticated 可用，其它状态 → `BAD`；`OK` 之后进 TLS 握手；握手成功后**客户端必须重新 `CAPABILITY`**，服务器**必须**丢弃所有先前协商状态（含 `LITERAL+`/`IDLE` 等能力缓存与解析缓冲）。
- **需改模块**：`imap::transport`（`TcpStream` → `TlsStream` 的替换）、`imap::session`（`capabilities` 重新计算、缓冲清空）。
- **存储层需求**：无。
- **坑**：🔴 明文缓冲里可能残留客户端字节，升级后必须丢弃，否则会把明文灌进 TLS 解码器（实测表现为握手失败或数据错乱）。
- **验收**：`a1 STARTTLS` → `a1 OK` → TLS 握手 → `a2 CAPABILITY` 不含 `LOGINDISABLED` 且含 `AUTH=PLAIN`；`STARTTLS` 在 Selected 状态 → `BAD`。

#### 2.1.2 LOGINDISABLED（`RFC 2595 §3.2`）— P0

- **用途**：明文连接上禁止 `LOGIN`，强制客户端升级 TLS 或走 `AUTHENTICATE`。
- **规范要点**：仅在未加密连接上出现在 `CAPABILITY`；此时 `LOGIN` 必须返回 `NO`（文本建议含 "use TLS"）。
- **需改模块**：`imap::session`（能力串 + `LOGIN` 守卫）。
- **坑**：能力串写死为"未加密也允许 LOGIN"是最常见的合规失分点；同时 993（nginx 终结）后端明文连接**不应**再报 `LOGINDISABLED`（信任边界要配置化：`trusted_plaintext = true`）。
- **验收**：明文 `CAPABILITY` 含 `LOGINDISABLED`，`LOGIN` → `NO`；`imaps` 后端（信任明文）行为相反。

#### 2.1.3 AUTHENTICATE / SASL（`RFC 3501 §6.2.2`、`RFC 4616`、`RFC 7677`）— P0

- **用途**：`PLAIN`（必做）+ `SCRAM-SHA-256`（P1 建议，避免明文口令落 TLS 日志/代理）。
- **规范要点**：机制列表用 `AUTH=<MECH>` 逐项宣告；`AUTHENTICATE <mech> [initial-response]`；服务器 `+ base64` 挑战；客户端发 `*` 取消。结果码按 `RFC 3501 §6.2.2`：机制不支持 / 凭据被拒 → `NO`；命令未知 / 参数非法 / 交换被取消 → `BAD`。
- **需改模块**：`auth::sasl`（机制注册 + 状态机）、`imap::parser`（`+` continuation 复用与 `initial-response`）。
- **存储层需求**：口令校验 API（argon2id）；`SCRAM-SHA-256` 需要存储 `salt`/`iteration`/`StoredKey`/`ServerKey`（或从 argon2id 派生，需架构决策）。
- **坑**：`AUTHENTICATE` 的 continuation 与 `literal` 的 continuation 共用 `+`，但**后续输入是 base64 而不是字面量**；如果用同一状态机会把 base64 当命令解析。必须区分 `Expect::AuthData` 与 `Expect::Literal{..}`。
- **验收**：`AUTHENTICATE PLAIN` 两步与一步（SASL-IR）都成功；`AUTHENTICATE FOO`（未宣告机制）→ `NO`；`*` 取消 → `BAD`；取消后仍可 `LOGIN`。

#### 2.1.4 SASL-IR（`RFC 4959`）— P1

- **用途**：把 SASL 初始应答直接附在 `AUTHENTICATE` 行尾，省一个往返（客户端普遍支持）。
- **需改模块**：`imap::parser`（可选参数）、`auth::sasl`（直接喂初始应答）。
- **坑**：能力串在 `CAPABILITY` 里要随 TLS 状态变化；`=` 表示空初始应答。
- **验收**：`a1 AUTHENTICATE PLAIN AGZvbwBiYXI=` 一次成功，无 `+` 挑战。

#### 2.1.5 COMPRESS（`RFC 4978 §3`）— P0

- **用途**：`COMPRESS DEFLATE` 压缩链路，弱网/移动端收益明显（K-9 会用）。
- **规范要点**：命令 `COMPRESS DEFLATE`；成功后双方按 DEFLATE（raw stream）收发；重复 `COMPRESS` → `NO`；握手后能力串可变。
- **需改模块**：`imap::transport`（在 TLS 之上加 `async-compression`/`flate2` 编解码层）。
- **坑**：🔴 压缩层顺序不能错（明文 → TLS → DEFLATE）；`flush` 语义要透传给底层，否则小应答会卡在压缩缓冲里（表现为客户端"卡住"）。另：必须在 `OK` 之前清空写缓冲，避免 `OK` 被压缩而客户端仍按明文读。
- **验收**：`COMPRESS DEFLATE` 后用 deflate 流发 `NOOP` 能收到压缩后的 `OK`；明文 `NOOP` 失败。

### 2.2 语法与解析类

#### 2.2.1 LITERAL+（`RFC 2088 §3`）— P0

- **用途**：`{n+}` 非同步字面量，省掉每个字面量一个往返（客户端上传大邮件时最明显）。
- **规范要点**：仅在宣告 `LITERAL+` 后客户端可用；服务器收到 `{n+}` **不得**发 `+`；`{n}` 与 `{n+}` 可混用。
- **需改模块**：`imap::parser`（framing 状态机 `AwaitingLiteral{sync: bool}`）。
- **坑**：🔴 未宣告 `LITERAL+` 却容忍 `{n+}` 会让 imaptest 判不合规；反之宣告了却仍发 `+` 会让客户端多等一个 continuation → 死锁。
- **验收**：宣告 `LITERAL+` 后 `APPEND INBOX {5+}\r\nhello\r\n` 无 `+` 直接 `OK`；未宣告时同命令 → `BAD`。

#### 2.2.2 MULTIAPPEND（`RFC 3502`）— P1

- **用途**：一条 `APPEND` 上传多封（客户端发件箱批量同步）。
- **规范要点**：全有或全无（任一封失败则整体 `NO`，已写盘的要清理）；与 `UIDPLUS` 同用时 `APPENDUID` 返回 UID **集合**；与 `CATENATE` 同用需明确优先级（本实现不做 CATENATE）。
- **需改模块**：`imap::parser`（连续多个 literal）、`imap::cmd::append`（批量事务 + 回滚）。
- **存储层需求**：`append_batch` 事务：N 个文件 + N 条索引行 + 一个 `uidnext` 区间保留。
- **坑**：失败回滚要能把已 rename 到 `new/` 的文件撤回（或先全部落 `tmp/`，最后统一 rename）。
- **验收**：`APPEND INBOX {5}\r\nAAAAA {6}\r\nBBBBBB` → `OK [APPENDUID 1 12:13]`；第二封字面量发送中途断开 → `EXISTS` 不增加。

#### 2.2.3 CATENATE（`RFC 4469`）— ✗ 不做

- **理由**：`CATENATE` 的价值是"拼接已存邮件"，依赖 `URLAUTH`（`RFC 4467`）的 URL 授权模型，等于新增一个子系统；单用户场景几乎无客户端依赖。MVP 明确不做，若将来做，前提是先做 `URLAUTH`。
- **遗留**：在 `docs/internal/open-questions.md` 或 ADR 里记录该判断。

#### 2.2.4 UTF8=ACCEPT（`RFC 6855`）— P2

- **用途**：`ENABLE UTF8=ACCEPT` 后 mailbox 名与 `APPEND` 用 UTF-8 而非 modified UTF-7。
- **需改模块**：`imap::parser`（`literal8` `~{n}`）、`imap::session`（命名编码模式开关）、`store::index`（名字编码统一策略）。
- **存储层需求**：索引里 mailbox 名统一存 UTF-8，另存原始字节以便无损回显（见 `imap-core.md` §7.10）。
- **坑**：`ENABLE UTF8=ACCEPT` 与 `UTF8=ONLY` 是两件事；后者不允许回退到 modified UTF-7，MVP 不宣告 `UTF8=ONLY`。
- **验收**：`ENABLE UTF8=ACCEPT` 后 `CREATE "测试邮件"` 直接成功（不要求 `&...-`）；未 `ENABLE` 时同命令需 modified UTF-7，否则名字含非法字符 → `NO`。

### 2.3 邮箱与命名空间类

#### 2.3.1 NAMESPACE（`RFC 2342 §2`）— P0

- **用途**：告诉客户端层次分隔符与命名空间前缀（Thunderbird 建树的输入之一）。
- **规范要点**：`* NAMESPACE (("" "/")) NIL NIL` 是单用户单域的标准形态；三个域都可为 `NIL`，但 personal 建议给值。
- **需改模块**：`imap::cmd::namespace`（纯静态 + 配置）。
- **坑**：分隔符必须与 `LIST` 返回的一致，且与 `CREATE` 接受的分隔符一致（三处统一取配置常量）。
- **验收**：`a1 NAMESPACE` → `* NAMESPACE (("" "/")) NIL NIL`。

#### 2.3.2 CHILDREN（`RFC 3348`）— P0

- **用途**：`LIST` 返回 `\HasChildren`/`\HasNoChildren`，客户端可直接显示折叠箭头（省 `LIST` 递归）。
- **需改模块**：`store::index`（`mailboxes.child_count` 维护）、`imap::cmd::list`。
- **存储层需求**：`child_count` 由 `CREATE`/`DELETE`/`RENAME` 同事务维护，或查询期一次性聚合（前者更稳）。
- **坑**：属性与真实子邮箱不一致时客户端树的展开图标会错乱；`DELETE` 后必须递减父级计数。
- **验收**：`CREATE a/b` 后 `LIST "" "*"` 里 `a` 带 `\HasChildren`、`b` 带 `\HasNoChildren`；删 `b` 后 `a` 变 `\HasNoChildren`。

#### 2.3.3 SPECIAL-USE（`RFC 6154`）— P0

- **用途**：标记 `\Sent`/`\Drafts`/`\Junk`/`\Trash`/`\Archive`/`\Flagged`/`\All`，客户端自动把"已发送/垃圾箱"映射到正确文件夹（免用户手工配置）。
- **规范要点**：`LIST` 结果带属性；`CREATE ... USE (\Sent)` 支持（`CREATE-SPECIAL-USE`）；同一属性至多一个邮箱（服务器 `MUST` 保证）；`\All` 表示"包含全部邮件的虚拟视图"（本实现映射到 INBOX，需在文档说明）。
- **需改模块**：`store::index`（`special_use` 列 + 唯一约束）、`imap::cmd::list`、`imap::cmd::create`（解析 `USE`）。
- **坑**：属性与真实用途不一致比不宣告更糟（客户端会把草稿存到收件箱）；`\All` 语义若不实现就别宣告。
- **验收**：`CREATE "Sent" USE (\Sent)` → `LIST "" "*"` 中 `Sent` 带 `\Sent`；再 `CREATE "S2" USE (\Sent)` → `NO`。

#### 2.3.4 UNSELECT（`RFC 3691 §2`）— P0

- **用途**：放弃当前选中邮箱但**不**删除 `\Deleted` 邮件（客户端切换文件夹前的安全操作）。
- **需改模块**：`imap::session`（重置为 Auth，清理 seqno 映射，不发 `EXPUNGE`）。
- **坑**：与 `CLOSE` 混淆会导致误删（这是**数据丢失级**的 bug）。
- **验收**：`STORE 1 +FLAGS (\Deleted)` → `UNSELECT` → 重新 `SELECT`，邮件仍在且仍带 `\Deleted`。

#### 2.3.5 LIST-EXTENDED（`RFC 5258`）— P1

- **用途**：`LIST (SUBSCRIBED) "" "*" RETURN (CHILDREN STATUS (MESSAGES))` 一次拿全树信息，客户端减少往返。
- **需改模块**：`imap::cmd::list`（选择选项/返回选项解析与组合）、`store::index`（批量查询）。
- **坑**：🔴 `LIST "" ""` 的经典返回（`* LIST (\Noselect) "/" ""`）在扩展语法下也不能变；`RECURSIVEMATCH` 与 `%` 组合的语义最容易写错。
- **验收**：`LIST (SUBSCRIBED) "" "*"` 只返回已订阅；`RETURN (CHILDREN)` 的属性与 §2.3.2 一致。

#### 2.3.6 LIST-STATUS（`RFC 5819`）— P1

- **用途**：`LIST` 时顺带返回每个邮箱的 `STATUS`（客户端列表直接显示未读数）。
- **需改模块**：`imap::cmd::list` + `imap::cmd::status`（复用查询）。
- **坑**：N 个邮箱 N 次查询 → N+1 问题；必须单条 SQL 聚合。返回项集合必须与 `STATUS` 命令完全一致。
- **验收**：`LIST "" "*" RETURN (STATUS (MESSAGES UNSEEN))` 每行后跟一行 `* STATUS`。

### 2.4 同步与并发类（架构影响最大）

#### 2.4.1 CONDSTORE（`RFC 7162 §3`）— P0，难度 4

- **用途**：给每封邮件一个 `mod-sequence`，客户端可"只拉变化"（`CHANGEDSINCE`），并做并发安全的 flag 修改（`UNCHANGEDSINCE`）。
- **规范要点**：
  - `FETCH ... (FLAGS) (CHANGEDSINCE n)` 只返回 modseq > n 的邮件；`FETCH` 可请求 `MODSEQ` 数据项。
  - `STORE ... (UNCHANGEDSINCE n)` 条件修改：任一邮件 modseq > n 则**整条**命令失败对应邮件，回 `OK [MODIFIED <uid set>]`（`RFC 7162 §3.1.3`）。
  - `SELECT`/`EXAMINE` 返回 `OK [HIGHESTMODSEQ n]`，不支持时 `OK [NOMODSEQ]`（后者的 mailbox **必须**忽略 `CHANGEDSINCE`）（`RFC 7162 §3.1.2`）。
  - `STATUS ... (HIGHESTMODSEQ)`（`§3.1.7`）。
  - `SEARCH ... (MODSEQ n)` 搜索键（`§3.1.5`），以及 `SELECT ... (CONDSTORE)` 参数（`§3.1.8`）——两者都容易漏，imaptest 会测。
- **需改模块**：
  - `store::index`：`messages.modseq INTEGER NOT NULL`、`mailboxes.highestmodseq INTEGER`；**每次 flag/邮件增删都在同一事务里 `highestmodseq += 1` 并写回邮件行**。
  - `store::mailbox_actor`：modseq 分配的唯一入口（单写者天然满足单调性）。
  - `imap::cmd::store`：`UNCHANGEDSINCE` 条件更新 + `MODIFIED` 应答码。
  - `imap::cmd::fetch/select/status`：新数据项与应答码。
- **存储层需求**：modseq 为 `u64`，单调递增，**跨会话全局**（同一 mailbox 内）；Maildir 文件名同步失败时 modseq 不能回滚（索引是真相源）。
- **坑**：🔴 modseq 分配与 flag 写入必须**同一事务**，否则并发 `UNCHANGEDSINCE` 会漏判；`NOMODSEQ` 与 `HIGHESTMODSEQ` 二选一，不能都给。
- **验收**：`STORE 1 +FLAGS (\Seen) (UNCHANGEDSINCE 5)` 在邮件 modseq=6 时 → `OK [MODIFIED 1]` 且 flags 未变；`FETCH 1 (FLAGS) (CHANGEDSINCE 10)` 只回变化的邮件。

#### 2.4.2 QRESYNC（`RFC 7162 §3.2`）— P0，难度 5

- **用途**：客户端重连时"秒同步"——一次性拿到"哪些 UID 消失了、哪些 flag 变了"，不用逐封比对。
- **规范要点**：
  - `SELECT ... (QRESYNC (uidvalidity modseq [known-uids [seq-match-data]]))`：服务器回今天的 `EXISTS`/`RECENT`，并对 `known-uids` 中已消失的发 `* VANISHED (EARLIER) <uid set>`。
  - `UID FETCH ... (CHANGEDSINCE n VANISHED)`：返回变化 + `VANISHED (EARLIER)`。
  - `ENABLE QRESYNC` 隐含 `CONDSTORE`；`ENABLE` 之前不可用。
  - 服务器发送 `EXPUNGE` 后若客户端 `ENABLE` 了 `QRESYNC`，用 `* VANISHED` 代替 `* n EXPUNGE`。
  - `[CLOSED]` 的要求（`RFC 7162 §3.2.11`）常被记错：宣告了 `QRESYNC`/`CONDSTORE` 的服务器，在**用 `SELECT`/`EXAMINE` 隐式关闭当前选中邮箱**时**必须**回 `OK [CLOSED]`，它是"旧邮箱的应答"与"新邮箱的应答"的分界线；而 `CLOSE`/`UNSELECT` 完成后**不需要**发 `CLOSED`。
- **需改模块**：
  - `store::index`：**墓碑表** `expunged(uid, modseq, expunged_at)`（`VANISHED (EARLIER)` 的唯一数据来源）+ `messages.modseq`。
  - `imap::cmd::select`：解析 `QRESYNC (...)` 参数，计算 vanished 集合。
  - `imap::cmd::fetch`：`VANISHED` 修饰符。
  - `imap::resp`：`VANISHED`/`VANISHED (EARLIER)`/`[CLOSED]` 生成。
  - `store::mailbox_actor`：删除时写墓碑（同事务）。
- **存储层需求**：墓碑保留策略（如 30 天或 100k 条，超出裁剪并让 `modseq` 之前的客户端退化为全量 `FETCH UID`），**必须写进架构文档**——这是 QRESYNC 能否长期正确运行的关键决策。
- **坑**：
  - 🔴 没有墓碑就只能对"已知 UID 列表"逐个查存活 → O(n) 但可行；有墓碑才能精确回答。二选一必须显式决策。
  - `VANISHED (EARLIER)` 与普通 `VANISHED` 的区别：前者回答"你上次见过的 UID 里哪些没了"，后者是"本次命令期间删掉的"。
  - mailbox 被 `DELETE`/重建 → `UIDVALIDITY` 变化，客户端必须丢弃墓碑上下文。
- **验收**：
  - 客户端 A `SELECT` 记录 `HIGHESTMODSEQ`；B 删除 2 封并改 1 封 flag；A 重连 `SELECT (QRESYNC (1 5 1:100))` → 收到 `* VANISHED (EARLIER) 7,9` 与 `* 1 FETCH (UID 5 FLAGS (...) MODSEQ (...))`。
  - `ENABLE QRESYNC` 前用 `QRESYNC` 参数 → `NO`/`BAD`。
  - 墓碑被裁剪后（模拟老 modseq）→ 退化为全量同步且不报错。

#### 2.4.3 ENABLE（`RFC 5161 §3`）— P0

- **用途**：会话级开启扩展（`QRESYNC`、`UTF8=ACCEPT`），避免"扩展一旦宣告就对所有客户端生效"的兼容问题。
- **规范要点**：仅 Auth/Selected；`* ENABLED <ext>*`（只列真正生效的）；`ENABLE` 后 `CAPABILITY` **不变**（能力串不因 ENABLE 改变，变的是行为）。
- **需改模块**：`imap::session`（`enabled: EnumSet<Ext>`）。
- **坑**：🔴 `* ENABLED` 若列出未实现的扩展 → 客户端立刻发对应命令 → `BAD` 风暴。
- **验收**：`a1 ENABLE QRESYNC CONDSTORE` → `* ENABLED QRESYNC CONDSTORE`；`ENABLE FOO` → `* ENABLED`（空）且不 `BAD`。

#### 2.4.4 IDLE（`RFC 2177 §3`）— P0

- **用途**：推送新邮件/删除/flag 变化，客户端省掉轮询（Thunderbird 必用）。
- **规范要点**：Auth/Selected 可用；服务器 `+ idling` 后，客户端只允许发 `DONE`；收到 `DONE` 后 `tag OK`；期间服务器可推送任意 untagged；客户端 `SHOULD` 每 29 分钟重发一次 `IDLE`（避免自动登出）。
- **需改模块**：`imap::session`（IDLE 子状态）、`store::mailbox_actor`（订阅广播 → 唤醒）。
- **坑**：
  - 🔴 `DONE` 是**不带 tag** 的裸行，且不能与命令解析混淆；IDLE 中收到其它命令时服务器行为未定义，本实现回 `BAD` 并结束 IDLE。
  - 推送必须真正"实时"（actor 广播 → 会话写端），否则等于没实现。
  - 写阻塞时要断开（慢速读，见 `imap-core.md` §13）。
- **验收**：`a1 IDLE` → `+ idling`；外部投递一封 → 客户端在 1s 内收到 `* 1 EXISTS`；发 `DONE` → `a1 OK`。

### 2.5 检索类

#### 2.5.1 SORT（`RFC 5256 §2`）— P0，难度 4

- **用途**：服务器端排序（客户端列表按日期/发件人/主题排序）。
- **规范要点**：`SORT (<sort-key>*) <charset> <search-criteria>`；键：`ARRIVAL`、`CC`、`DATE`、`FROM`、`SIZE`、`SUBJECT`、`TO`、`REVERSE`；结果 `* SORT n n n`（`UID SORT` 时为 UID）；`charset` 影响 header 键的解码。
- **需改模块**：`search`（键抽取 + 排序）、`store::index`（排序列/缓存）、`imap::cmd::sort`（结果输出复用 `SEARCH` 管线）。
- **存储层需求**：`SUBJECT` 排序需要 **base-subject**（剥离 `Re:`/`Fwd:`/`[tag]`），建议投递时算好存索引；`DATE` 用 `INTERNALDATE`（`ARRIVAL`）或 `Date:` 头（`DATE`），两者都要可用。
- **坑**：🔴 排序不能在内存里装下全部结果后 `sort` 再输出（10 万封 = 数 MB，且违背内存预算）；用 SQL `ORDER BY`（索引列）或 `SELECT` 结果的 top-N 流式输出。header 键需 charset 解码（`UTF-8` 至少）。
- **验收**：`SORT (DATE) UTF-8 ALL` 升序正确（含 `\Recent` 邮件）；`SORT (REVERSE SIZE) US-ASCII ALL`；空结果 `* SORT`。

#### 2.5.2 THREAD（`RFC 5256 §3`）— P0，难度 4

- **用途**：会话视图（客户端线程显示）。
- **规范要点**：`THREAD REFERENCES` / `THREAD ORDEREDSUBJECT`；结果 `* THREAD (1)(2 3)(4 (5)(6))`；`UID THREAD` 用 UID。
- **需改模块**：`search`（线程算法）、`store::index`（`message_id`、`references` 原始头、`base_subject`）。
- **存储层需求**：`message_id`（去 `<>`）、`refs`（归一化列表）、`in_reply_to`；写入在投递时解析。
- **坑**：引用环路/缺失父节点必须容错（挂到根或按 subject 归并），**不能死循环**；`REFERENCES` 算法在 `In-Reply-To` 缺失时用 `References` 尾部与 subject 兜底。
- **验收**：构造 A→B→C 回复链 → `THREAD REFERENCES` 输出嵌套正确；含环的构造数据不 panic、不死循环。

#### 2.5.3 ESEARCH（`RFC 4731`）— P1

- **用途**：`SEARCH RETURN (COUNT MIN MAX ALL)` 直接返回统计，省带宽。
- **规范要点**：响应 `* ESEARCH (TAG "a1") UID COUNT 5`；`RETURN ()` 空表示不返回任何结果；`SAVE` 让后续 `FETCH` 复用（本实现 P2）。
- **需改模块**：`imap::cmd::search`（结果聚合器）、`imap::resp`。
- **坑**：`(TAG "...")` 必须回显客户端 tag；`UID` 标记只在 `UID SEARCH` 时出现；`MIN`/`MAX` 空结果时不发对应字段。

### 2.6 配额与写路径类

#### 2.6.1 UIDPLUS（`RFC 4315`）— P0

- **用途**：`APPENDUID`/`COPYUID` 让客户端立刻知道新 UID；`UID EXPUNGE` 只删指定 UID（避免误删客户端本地未同步的邮件）。
- **规范要点**：
  - `APPEND` 成功：`OK [APPENDUID uidvalidity uid]`；MULTIAPPEND 时是 UID 集合，**且单封时禁止 `n:n` 形式**（`RFC 4315 §3` 明确）。
  - `COPY` 成功：`OK [COPYUID dst-uidvalidity src-set dst-set]`，两个集合按顺序一一对应。
  - `UID EXPUNGE <uid set>`：只删指定且带 `\Deleted` 的。
- **需改模块**：`imap::resp`（应答码）、`imap::cmd::append/copy/expunge`。
- **存储层需求**：`COPY` 需要原子分配目标 UID 区间（`UPDATE mailboxes SET uidnext = uidnext + n RETURNING ...`）。
- **坑**：COPY 中源集合会被 `\Deleted` 影响吗？——`COPY` 不改变源；但 `UID EXPUNGE` 与大写 `EXPUNGE` 的差别必须精确。
- **验收**：`APPEND` → `OK [APPENDUID 1 42]`；`COPY` → `OK [COPYUID 2 1:3 10:12]`；`UID EXPUNGE 10` 只删该封。

#### 2.6.2 MOVE（`RFC 6851 §3`）— P0

- **用途**：原子"移动"（客户端拖拽），避免 `COPY`+`STORE \Deleted`+`EXPUNGE` 三步之间的可见性窗口。
- **规范要点**：`MOVE <seq set> <mailbox>` / `UID MOVE`；成功后源邮件消失 → 必须发 `* n EXPUNGE`（或 QRESYNC 下 `* VANISHED`）；`MOVE` 会返回 `COPYUID`（需 `UIDPLUS` 行为，`RFC 6851 §3.3` 要求即使没宣告 UIDPLUS 也应发）；移动的邮件**不得**保留 `\Deleted`（`RFC 6851 §3.1` 明确 `\Deleted` MUST NOT be set）。
- **需改模块**：`imap::cmd::move`（复用 COPY 核心 + EXPUNGE 核心）、`imap::resp`。
- **坑**：🔴 原子性——若"复制成功但删除失败"，客户端会看到两封一样但源还在；本实现要求 COPY 全成功 → 单事务删除源 → 再发 EXPUNGE；中途崩溃由对账修复（源仍在 + 目标多一份，客户端靠 `Message-ID` 去重是可接受降级，但要在日志告警）。
- **验收**：`MOVE 1 INBOX.Archive` → `* 1 EXPUNGE` + `OK [COPYUID ...]`；移动后目标邮件不带 `\Deleted`；`UID MOVE` 同。

#### 2.6.3 QUOTA（`RFC 9208`，原 `RFC 2087`）— P0

- **用途**：告诉客户端"邮箱满了"，并在写路径拒绝（`OVERQUOTA`）。
- **规范要点**：`GETQUOTAROOT <mailbox>` → `* QUOTAROOT <mbx> <root>` + `* QUOTA <root> (STORAGE n m)`；`SETQUOTA`（管理员）；`GETQUOTA`。写超限 → `NO [OVERQUOTA]`（或 `OVERQUOTA` 应答码）。
- **需改模块**：`quota`（计数 + 校验）、`imap::cmd::append/copy`（写前校验）、`store::index`（用量统计）。
- **存储层需求**：`quota(user, resource, usage, limit)`；usage 需与 `APPEND`/`COPY`/`EXPUNGE`/`DELETE`/`MOVE` 同事务更新（或定期重算 + 事务内增量）。
- **坑**：`COPY` 到同一邮箱也要计两次用量（复制会占磁盘）；`EXPUNGE` 后用量要立刻回落，否则客户端"删了还是满"。
- **验收**：`GETQUOTAROOT INBOX` 返回 root 与 `(STORAGE 12345 104857600)`；超限 `APPEND` → `NO [OVERQUOTA]`；删除后额度恢复。

#### 2.6.4 APPENDLIMIT（`RFC 7889`）— P1

- **用途**：事先告诉客户端单封上限（`APPENDLIMIT=52428800`），避免上传 50MB 后被拒。
- **需改模块**：`imap::session`（能力串）、`imap::cmd::append`（阈值校验）、`imap::cmd::status`（`STATUS APPENDLIMIT`）。
- **坑**：能力串值必须与 `APPEND` 实际校验阈值同一配置项，否则出现"宣告 50MB 实际拒 10MB"。
- **验收**：能力串含 `APPENDLIMIT=52428800`；`STATUS INBOX (APPENDLIMIT)` 返回值一致。

#### 2.6.5 STATUS=SIZE（`RFC 8438`）— P1

- **用途**：`STATUS INBOX (SIZE)` 返回邮箱总字节数，客户端预判配额。
- **需改模块**：`imap::cmd::status`、`store::index`（`SUM(size)` 聚合或维护 `total_size` 列）。
- **坑**：口径必须与 `RFC822.SIZE` 一致（含 CRLF 的物理字节），否则与客户端估算打架。
- **验收**：`STATUS INBOX (SIZE MESSAGES)` 的 `SIZE` == 所有邮件 `RFC822.SIZE` 之和。

### 2.7 元数据与权限类（P2）

#### 2.7.1 ID（`RFC 2971 §3`）— P0（简单但客户端会探测）

- **用途**：交换客户端/服务器标识（帮助排查兼容问题）。
- **规范要点**：`ID ("name" "x" ...)`；服务器回 `* ID (...)`；参数 `NIL` 表示"不提供"；客户端也可发 `ID NIL`。
- **需改模块**：`imap::cmd::id`（+ 会话记录客户端标识，写日志/metrics）。
- **坑**：不要把服务端版本、内网路径回给客户端（信息泄露）；字段名不区分大小写。
- **验收**：`a1 ID NIL` → `* ID (...)` + `OK`；`ID ()` 也成功。

#### 2.7.2 METADATA（`RFC 5464`）— P2

- **用途**：mailbox/用户级 key-value（`/private/comment`、`/shared/vendor/x`）。
- **需改模块**：`metadata`、`imap::cmd::metadata`、`imap::cmd::list`（`LIST` 的 `METADATA` 返回选项，需 LIST-EXTENDED）。
- **存储层需求**：`metadata(scope, mailbox, entry, value, size)`；条目名长度上限（如 512）。
- **坑**：`/shared` 与 `/private` 的权限分离在 ACL 落地前只能"用户仅访问自己"。

#### 2.7.3 ACL（`RFC 4314`）— P2，难度 5

- **用途**：共享邮箱权限（`l`/`r`/`s`/`w`/`i`/`p`/`k`/`x`/`t`/`e`/`a`/`d`/`f`）。
- **需改模块**：`acl` + **所有命令**的权限检查点 + `imap::resp`（`MYRIGHTS`）。
- **为什么 P2**：`docs/internal/decisions.md` D1/C5 是单机 1–10 用户、每人独立信箱，共享邮箱不是 MVP 需求；但一旦要做，权限检查必须从第一天就设计成"命令入口统一鉴权"（见 §4.2 的预留接口）。
- **坑**：`LIST`/`SELECT`/`APPEND`/`EXPUNGE` 各自的权限位不同（`l` vs `r` vs `i` vs `te`），逐个对照 `RFC 4314 §2.1`。

---

## 3. 架构影响总账：哪些存储结构是被扩展"倒逼"出来的

| 存储结构 | 引入它的扩展 | 不做的后果 | 何时建 |
|---|---|---|---|
| `messages.modseq` + `mailboxes.highestmodseq` | CONDSTORE / QRESYNC | 后期加列要全表重写，且历史 email 没有 modseq → 客户端缓存永久失效 | **首个版本建表即加** |
| `expunged(uid, modseq, ts)` 墓碑表 | QRESYNC `VANISHED (EARLIER)` | 只能退化为全量同步 | 首个版本建表即加 |
| `mailboxes.special_use` | SPECIAL-USE | 属性需外置配置文件，`LIST` 每次查配置 | 首个版本 |
| `mailboxes.child_count` | CHILDREN | 每次 `LIST` 聚合子查询 | 首个版本 |
| `messages.message_id` / `refs` / `base_subject` | THREAD / SORT(SUBJECT) | 每次查询解析头部 = 全量 IO | **投递时**写入 |
| `messages.summary`（ENVELOPE + MIME 树） | FETCH `ENVELOPE`/`BODYSTRUCTURE`（核心，不是扩展） | `FETCH 1:* (ENVELOPE)` 变全量读盘 | 首个版本/投递路径 |
| `quota(user, resource, usage, limit)` | QUOTA / APPENDLIMIT | 无法回复 `GETQUOTA`；无法在写前拒绝 | 首个版本 |
| `subscriptions(user, mailbox)` | SUBSCRIBE/LSUB | `LSUB` 只能靠目录约定 | 首个版本 |
| `metadata(scope, mailbox, entry, value)` | METADATA (P2) | 后期建表无痛（数据是新写的） | 可延后 |
| `acl(mailbox, user, rights)` | ACL (P2) | 同上 | 可延后 |
| `sasl_secrets(user, salt, iterations, stored_key, server_key)` | SCRAM-SHA-256 | 只能支持 PLAIN | 首个版本（若选 SCRAM） |

**结论**：`modseq`、`uidvalidity`、`highestmodseq`、`墓碑表`、`special_use`、`child_count`、`tombstone GC 策略` 这 7 项必须在首个版本的 SQLite schema 里一次到位；`SORT`/`THREAD` 需要的头字段在**投递路径**解析写入（与 `imap-core.md` §15.3 的 summary 缓存同一机制）。

---

## 4. 组合、协商与顺序约束

### 4.1 能力串生成规则（单一真源）

```text
未加密连接      : IMAP4rev1 STARTTLS LOGINDISABLED AUTH=PLAIN ID LITERAL+ ...
已加密/可信明文 : IMAP4rev1 AUTH=PLAIN AUTH=SCRAM-SHA-256 SASL-IR LITERAL+ IDLE
                  NAMESPACE CHILDREN UNSELECT UIDPLUS ENABLE CONDSTORE QRESYNC
                  COMPRESS=DEFLATE SORT THREAD=REFERENCES THREAD=ORDEREDSUBJECT
                  QUOTA=RES-STORAGE SPECIAL-USE ID MOVE APPENDLIMIT=52428800
                  STATUS=SIZE MULTIAPPEND ESEARCH LIST-EXTENDED LIST-STATUS
```

- 🔴 `ENABLE` 前后 `CAPABILITY` **不变**（`RFC 5161 §3`）—— 能力宣告的是"支持"，`ENABLE` 改的是"本次会话是否启用"。
- 🔴 `STARTTLS` 成功后必须重新下发/重算（`RFC 2595 §3.1`）。
- `APPENDLIMIT` 的值取自配置，与 `APPEND` 校验同一常量。

### 4.2 交叉约束表

| 组合 | 约束 | 违反后果 |
|---|---|---|
| `STARTTLS` → `COMPRESS` | 顺序是 TLS 之后才能 `COMPRESS`（`RFC 4978 §3` 建议在 TLS 上使用） | 明文压缩链路（安全弱化） |
| `ENABLE QRESYNC` → 用 `QRESYNC` 参数 | 必须先 `ENABLE`（`RFC 7162 §3.2`） | 客户端行为未定义，imaptest 报错 |
| `ENABLE QRESYNC` | 隐含 `CONDSTORE` 生效 | `VANISHED` 与 `MODSEQ` 不一致 |
| `QRESYNC` + 普通 `EXPUNGE` 推送 | 已 `ENABLE QRESYNC` 的会话优先用 `* VANISHED` | 客户端两套状态机混乱 |
| `MOVE` + `QRESYNC` | 源侧删除需用 `VANISHED` 表达 | 客户端认为邮件仍在 |
| `MOVE` + `UIDPLUS` | `MOVE` 的 `COPYUID` 独立于 `UIDPLUS` 宣告（6851 要求） | 客户端拿不到新 UID |
| `MULTIAPPEND` + `UIDPLUS` | `APPENDUID` 回 UID 集合；**单封禁止 `n:n`** | 老客户端解析崩 |
| `SPECIAL-USE` + `LIST-EXTENDED` | `RETURN (SPECIAL-USE)` 与基础 `LIST` 的属性必须一致 | 客户端两套树不一致 |
| `CHILDREN` + `LIST-EXTENDED` | `RETURN (CHILDREN)` 与基础 `LIST` 一致 | 同上 |
| `SORT` + `THREAD` | 共用 `base_subject`/`message_id` 索引，口径必须一致 | 排序与会话视图对不上 |
| `QUOTA` + `APPEND`/`COPY`/`MOVE` | 全部写路径都要校验与计数 | 超额写入 / 删除后额度不回落 |
| `UTF8=ACCEPT` + mailbox 名 | 只在 `ENABLE` 后切 UTF-8 模式，否则 modified UTF-7 | 中文名打不开 |
| `ID` | 任何状态都可用，不依赖认证 | 客户端探测失败告警 |

### 4.3 扩展之间的实现顺序依赖（DAG）

```text
ENABLE ──▶ QRESYNC ──▶ (需要) CONDSTORE + modseq + 墓碑表
   │
   └────▶ UTF8=ACCEPT (P2) ──▶ 需要 parser 支持 literal8
CONDSTORE ──▶ 需要 modseq 列 + 单写者 actor
MOVE ──▶ 依赖 COPY 与 EXPUNGE 的核心实现（核心文档 P11 完成后才能做）
UIDPLUS ──▶ 依赖 APPEND/COPY 返回值通道（resp 层）
SPECIAL-USE ──▶ 依赖 mailboxes.special_use 列
CHILDREN ──▶ 依赖 mailboxes.child_count 列
LIST-EXTENDED ──▶ 依赖 LIST 基础实现 + CHILDREN/SPECIAL-USE/LIST-STATUS
SORT/THREAD ──▶ 依赖投递期头部解析（summary 缓存）
QUOTA ──▶ 依赖投递/删除路径的计数钩子
```

---

## 5. 验收策略

### 5.1 每个扩展的最小协议级测试

| 扩展 | 必测命令序列（裸 TCP） |
|---|---|
| LITERAL+ | `APPEND INBOX {5+}\r\nhello`（无 `+` 响应） |
| IDLE | `IDLE` → `+ idling` → 外部投递 → `* n EXISTS` → `DONE` → `OK` |
| UIDPLUS | `APPEND`/`COPY` 的 `APPENDUID`/`COPYUID`；`UID EXPUNGE` |
| NAMESPACE | `NAMESPACE` 三域 |
| CHILDREN | `LIST "" "*"` 属性 |
| SPECIAL-USE | `CREATE ... USE (\Sent)` + `LIST` 属性 + 重复 `USE` → `NO` |
| MOVE | `MOVE`/`UID MOVE` + `EXPUNGE`/`COPYUID` + 目标不带 `\Deleted` |
| UNSELECT | 不删除 `\Deleted` |
| ENABLE | `ENABLE QRESYNC` → `* ENABLED` |
| CONDSTORE | `CHANGEDSINCE`/`UNCHANGEDSINCE`/`MODIFIED`/`HIGHESTMODSEQ` |
| QRESYNC | `SELECT (QRESYNC (...))` → `VANISHED (EARLIER)`；切换邮箱时 `OK [CLOSED]` |
| COMPRESS | deflate 流收发 |
| SORT | `SORT (DATE) UTF-8 ALL` |
| THREAD | 回复链嵌套 |
| QUOTA | `GETQUOTAROOT`/`SETQUOTA`/`OVERQUOTA` |
| ID | `ID NIL` |
| STARTTLS/LOGINDISABLED | 能力串差异 + 状态守卫 |
| SASL-IR | 一步 `AUTHENTICATE PLAIN <b64>` |
| MULTIAPPEND | 两封一次 `APPEND` + `APPENDUID` 集合 |
| ESEARCH | `SEARCH RETURN (COUNT)` → `* ESEARCH (TAG ...)` |
| LIST-EXTENDED | `LIST (SUBSCRIBED) "" "*" RETURN (CHILDREN)` |
| LIST-STATUS | `LIST "" "*" RETURN (STATUS (MESSAGES))` |
| APPENDLIMIT | 能力串值与 `STATUS APPENDLIMIT` |
| STATUS=SIZE | `STATUS INBOX (SIZE)` 与求和一致 |

### 5.2 imaptest 的扩展覆盖

```bash
imaptest host=127.0.0.1 port=143 user=u pass=p mbox=INBOX clients=10 secs=60
# 全扩展压测（imaptest 会根据 CAPABILITY 自动启用对应测试）
```
- 目标：`0 failed`。
- imaptest 对 `CONDSTORE`/`QRESYNC`/`UIDPLUS`/`MOVE`/`SORT`/`THREAD` 的覆盖相对充分，是这些扩展的主要回归手段。

---

**风险提示**
1. QRESYNC 的墓碑保留策略需要一个明确数字（建议：30 天或 100k 条，可配置），否则长期运行后 `VANISHED (EARLIER)` 会退化成全量同步——这是**唯一需要在架构文档里拍板的扩展参数**。
2. `SCRAM-SHA-256` 若要做，先定"口令存储形态"（argon2id 单哈希 vs 额外存 SCRAM 派生密钥），否则 `docs/internal/open-questions.md` O3 的兼容校验与自动升级策略会与之冲突。
3. `LIST-EXTENDED` 是纯工作量项，但它的每个返回选项都要求与基础 `LIST` 保持一致；建议把它排在 E7，避免与 CHILDREN/SPECIAL-USE 的实现互相改。

---

## 6. 实现顺序建议（扩展层）

> 前提：`imap-core.md` §18 的 P1–P11 已完成（核心命令可用、imaptest 基本跑通）。扩展必须**按依赖顺序**做，否则会返工。

| 批次 | 扩展 | 理由 |
|---|---|---|
| **E1 语法与握手** | LITERAL+ → SASL-IR → LOGINDISABLED/STARTTLS → ID | 纯协议层改动，无存储依赖；立刻减少往返、补齐合规 |
| **E2 会话与邮箱视图** | NAMESPACE → CHILDREN → SPECIAL-USE → UNSELECT → ENABLE → IDLE | 让客户端树/文件夹映射/推送全部可用；`ENABLE` 必须早于 E3 |
| **E3 写路径回调值** | UIDPLUS → APPENDLIMIT → MULTIAPPEND | 客户端"发送后保存到 Sent"依赖 `APPENDUID`；`APPENDLIMIT` 顺手 |
| **E4 同步（存储改造）** | CONDSTORE（modseq 列 + actor）→ QRESYNC（墓碑 + `VANISHED` + `[CLOSED]`） | 唯一需要改 schema 的批次，必须一次性完成；做完客户端重连体验质变 |
| **E5 移动与检索** | MOVE → SORT → THREAD → ESEARCH | `MOVE` 依赖核心 `COPY`/`EXPUNGE`；`SORT`/`THREAD` 依赖投递期头部索引 |
| **E6 配额与统计** | QUOTA → STATUS=SIZE | 依赖 E3 的写路径钩子 |
| **E7 列表聚合** | LIST-STATUS → LIST-EXTENDED | 依赖 CHILDREN/SPECIAL-USE/STATUS，放最后避免反复改 |
| **E8 传输优化** | COMPRESS=DEFLATE | 独立改动，可随时插队；弱网收益大 |
| **E9 后续（P2）** | METADATA → ACL → UTF8=ACCEPT → SORT=DISPLAY | ACL 需要给所有命令加鉴权点，改动面最大，放最后 |

**明确不做**：`CATENATE`（依赖 `URLAUTH` 子系统）、`BINARY`（`RFC 3516`，与 4rev1 客户端冲突风险高）、`MULTISEARCH`、JMAP。
