# POP3 合规矩阵（RFC 1939 + 扩展）

> 归属：POP3 实现 ｜ 日期：2026-12-01 ｜ 状态：已实现（0.1.0）
> 范围：RFC 1939 全套 + `STLS`(`RFC 2595 §4`) + `CAPA`/`RESP-CODES`/`PIPELINING`/`TOP`/`UIDL`/`IMPLEMENTATION`(`RFC 2449`) + `AUTH` SASL(`RFC 5034`)
> 上游：`docs/protocols/imap-core.md`（共享存储/解析/并发模型）、`docs/protocols/imap-extensions.md`
> 原文存档：`docs/protocols/rfc/1939.txt`
> 部署口径：995 由 nginx 终结 TLS 转发明文到 10995；110 由 Rust 直接处理并支持 `STLS`（与 IMAP 的 143/993 同构，见 `docs/internal/decisions.md` D11 / `docs/internal/open-questions.md` O2）

---

## 0. 本文约定

| 记号 | 含义 |
|---|---|
| MUST / SHOULD | RFC 1939 §2 的规范性用语（大写英文原词） |
| `RFC 1939 §6` | 可定位引用 |
| **验收** | 裸 TCP 字节断言 |
| 🔴 | MVP 必须做对；错了会丢邮件或客户端不可用 |

**与 IMAP 的根本差别**：POP3 是**单信箱、无状态、串行请求-应答**协议。没有服务器主动推送，没有部分获取，没有 flag；它的全部状态是"会话快照 + 删除标记"。因此实现上**不要复用 IMAP 的会话机制**，只复用存储层（Maildir + 索引）与传输层（缓冲、TLS、超时）。

---

## 1. 传输层与端口拓扑

| 端口 | TLS | 处理者 | 说明 |
|---|---|---|---|
| 995 | 隐式 TLS | nginx（终结）→ 明文转发 10995 | 后端必须知道"这是受信明文链路"，否则会错误地宣告 `STLS`/拒绝 `USER`/`PASS` |
| 110 | 明文 + `STLS` | Rust（`tokio` + `rustls`） | 与 IMAP 的 143 对齐 |

> 隐式 TLS 端口（995）：会话建连即 `secure=true`，`CAPA` **不宣告** `STLS`、`STLS` 回 `-ERR`（不会二层 TLS）；明文 110 仍按 `§5.2` 通告并支持 `STLS`（安全审计 M-1）。

| 项 | 要求 | RFC | 实现要点 |
|---|---|---|---|
| 行结束 | 命令与应答均以 `CRLF` 结束 | §3 | 只认 `\r\n`；裸 `\n` → `-ERR` |
| 命令长度 | 至少支持 255 octets（含 CRLF） | `RFC 2449 §4` | 超限 `-ERR`（不关闭连接；POP3 无"失步"风险） |
| 应答首行 | ≤ 512 octets（含 CRLF） | §3 | 超长必须截断文本（不影响状态词） |
| 大小写 | 关键字与参数是**大小写不敏感**的（ASCII） | §3 | `retr`/`RETR` 等价；`USER` 名参数不折叠（用户名本身大小写敏感） |
| 超时 | 若有空闲计时器，**≥ 10 分钟**；超时**不得**进入 UPDATE 状态、**不得**删除任何邮件 | §3 | 🔴 超时路径必须与 QUIT 路径完全分离，绝不能顺带提交删除 |
| greeting | 一行 `+OK ...` | §4 | 🔴 不实现 APOP 时**不要**在 banner 里放 `<进程号.时间戳>`，否则客户端会尝试 APOP 并失败 |

**验收**
- T-LINK-1：greeting 是单行 `+OK ...\r\n`，无 `<...>` 时间戳。
- T-LINK-2：发 256 字节命令 → `-ERR` 且连接保持。
- T-LINK-3：空闲超时（测试用可配置短值）→ 服务器直接关闭，邮件数不变。

---

## 2. 状态机（RFC 1939 §3、§4、§6）

```
        connection established
                  │
                  ▼
          AUTHORIZATION ──USER/PASS 或 AUTH 成功──▶ TRANSACTION
             │  │                                     │  │
             │  └────QUIT（不进入 UPDATE）──▶ 关闭      │  └── QUIT ──▶ UPDATE ──▶ 关闭
             │                                        │
             └────STLS（成功后在 AUTHORIZATION 内原地继续）┘
```

| 状态 | 进入 | 允许命令 | 退出 | RFC |
|---|---|---|---|---|
| **AUTHORIZATION** | 连接建立 + greeting | `USER`、`PASS`、`APOP`（若实现）、`AUTH`、`CAPA`、`STLS`、`QUIT` | 认证成功 → TRANSACTION；`QUIT` → 关闭（**不进 UPDATE**）；`STLS` → 仍在 AUTHORIZATION | §4 |
| **TRANSACTION** | 认证成功，服务器**已经**获取 maildrop 与排他锁 | `STAT`、`LIST`、`RETR`、`DELE`、`NOOP`、`RSET`、`TOP`、`UIDL`、`CAPA`、`QUIT` | 仅 `QUIT` → UPDATE | §5 |
| **UPDATE** | **仅当**客户端在 TRANSACTION 状态发出 `QUIT` | 无（服务器执行删除并关闭） | 关闭 | §6 |

### 2.1 硬性规则

| # | 规则 | RFC | 实现要点 |
|---|---|---|---|
| P1 | 🔴 **只有客户端主动 `QUIT` 才进入 UPDATE**；连接异常中断（RST/超时/进程崩溃）**不得**删除任何邮件 | §6 | 删除提交是 UPDATE 的独占职责；所有其它退出路径走 `abort()`，只释放锁 |
| P2 | 错误状态下的命令必须回 `-ERR` | §3 | 与 IMAP 不同，这里统一 `-ERR`（**不能**用 `BAD`/`NO` 之类） |
| P3 | 未知/未实现/语法错误命令 → `-ERR` | §3 | 客户端无法区分"未实现"与"拒绝"，所以文本要人类可读 |
| P4 | 认证失败 → `-ERR`，留在 AUTHORIZATION；连续失败计数 → 断开 | §4 | 失败计数与 IMAP 共用同一限流器；`-ERR [AUTH]`（RESP-CODES） |
| P5 | `STLS` 只允许在 AUTHORIZATION；成功后**仍在** AUTHORIZATION | `RFC 2595 §4` | 常见 bug：STLS 后误置为已认证，或误当 TRANSACTION |
| P6 | 进入 TRANSACTION 时**必须**已获取排他锁与 maildrop 快照 | §5、§6 | 快照失败 / 锁冲突 → `-ERR [IN-USE]`（`RFC 2449 §8.1.2`） |
| P7 | `QUIT` 的应答必须报告删除结果（成功 `+OK`；部分失败 `-ERR some deleted messages not removed`） | §6 | 即使 `-ERR` 也必须**释放锁、关闭连接** |

---

## 3. 应答语法

| 元素 | 规则 | 注意 |
|---|---|---|
| 状态词 | `+OK` / `-ERR`，**必须大写** | §3 |
| 单行应答 | `+OK <text>\r\n`；`-ERR <text>\r\n`；总长 ≤ 512 | 文本可为空 |
| 多行应答 | 首行 `+OK ...` → 若干行 → `.\r\n` | 只有 `.` + CRLF 是终止符 |
| dot-stuffing | 任何以 `.` 开头的**内容行**前再加一个 `.` | 客户端负责剥掉；服务器侧**流式**处理，见 §11.1 |
| 应答码 | `[CODE]` 紧跟状态词，大小写不敏感，层次用 `/` | `RFC 2449 §8`；未知码客户端必须忽略 |
| 计数 | `LIST`/`STAT` 的 octets = **CRLF 规范化后**的消息字节数，**不含** dot-stuffing 增加的字符 | §11（Message Format）——与本项目"存 CRLF"一致，直接取文件大小 |

**验收**
- T-SYN-1：`STAT` 的 octets 总和 == 所有 `LIST` 行 octets 之和。
- T-SYN-2：消息首行以 `.` 开头（如 `..leading`）→ `RETR` 输出该行时带双点，客户端还原后为单点。
- T-SYN-3：`-ERR` 文本中含 `[IN-USE]` 时位置紧跟状态词与一个空格。

---

## 4. 命令 — 状态 — 应答总表（RFC 1939 §9 命令汇总的本地口径）

| 命令 | 状态 | 参数 | 成功应答 | 多行 | 副作用 | RFC |
|---|---|---|---|---|---|---|
| `USER <name>` | AUTH | 用户名 | `+OK` | 否 | 记下待认证用户（不验证） | §4 |
| `PASS <string>` | AUTH | 口令 | `+OK maildrop has n messages (m octets)` | 否 | 认证 → TRANSACTION；取锁、建快照 | §4 |
| `APOP <name> <digest>` | AUTH | 用户名 + MD5 摘要 | `+OK` | 否 | **不实现**（见 §9.2） | §7 |
| `AUTH <mech> [initial]` | AUTH | SASL 机制 | `+ <base64>` 挑战 / `+OK` | 视机制 | 认证 → TRANSACTION | `RFC 5034` |
| `CAPA` | AUTH/TRANSACTION | 无 | `+OK Capability list follows` | 是 | 无 | `RFC 2449 §5` |
| `STLS` | AUTH | 无 | `+OK Begin TLS negotiation` | 否 | 原地升级 TLS，仍在 AUTH | `RFC 2595 §4` |
| `STAT` | TRANSACTION | 无 | `+OK n m`（邮件数 + 总字节） | 否 | 无 | §5 |
| `LIST [msg]` | TRANSACTION | 可选 msg | `+OK n messages (m octets)` / `+OK msg octets` | 无参时**是** | 无 | §5 |
| `RETR <msg>` | TRANSACTION | msg | `+OK m octets` | 是（整封 + dot-stuff） | 无（POP3 不改 `\Seen`，见 §8.3） | §5 |
| `DELE <msg>` | TRANSACTION | msg | `+OK message m deleted` | 否 | **仅标记**，UPDATE 时才真删 | §5 |
| `NOOP` | TRANSACTION | 无 | `+OK` | 否 | 无 | §5 |
| `RSET` | TRANSACTION | 无 | `+OK maildrop has n messages (m octets)` | 否 | 清除全部删除标记 | §5 |
| `QUIT` | AUTH/TRANSACTION | 无 | `+OK` | 否 | AUTH 下直接关闭；TRANSACTION 下进 UPDATE 并提交删除 | §4、§6 |
| `TOP <msg> <n>` | TRANSACTION | msg + 行数 | `+OK` | 是 | 无 | §7 |
| `UIDL [msg]` | TRANSACTION | 可选 msg | `+OK` / `+OK msg unique-id` | 无参时**是** | 无 | §7 |

**扩展能力串（`CAPA` 输出，供客户端探测）**

```text
+OK Capability list follows
TOP
USER
UIDL
RESP-CODES
PIPELINING
IMPLEMENTATION rustmail
SASL PLAIN SCRAM-SHA-256
STLS            # 仅明文连接且未升级时出现
.
```

---

## 5. 命令详解

> 统一结构：用途 → MUST/SHOULD → Rust 实现要点 → 验收。

### 5.1 `USER` / `PASS`（§4）

- **用途**：最基础的口令认证。
- **MUST**：`USER` 只记录用户名**不验证**（`+OK`）；`PASS` 才校验；`PASS` 之前发 `PASS` 之外的 TRANSACTION 命令 → `-ERR`；认证成功应答建议带邮件数（客户端据此省一个 `STAT`）。
- **Rust 要点**：`USER` 参数长度 ≤ 40（`RFC 1939 §3`）实际上限 255 总长；用户名字符集限制为可打印 ASCII，禁止 `CR`/`LF`/空格（参数本身以 CRLF 结束，空格是分隔符）。🔴 认证失败与"用户不存在"必须同文本、同耗时（沿用 IMAP 的口令校验封装，`imap-core.md §7.6`）。
- **验收**：`USER a\r\nPASS b\r\n` 两次 `+OK` 后进入 TRANSACTION（`STAT` 可用）；`PASS` 错误 → `-ERR` 且 `STAT` 仍 `-ERR`；`USER` 后直接 `RETR 1` → `-ERR`。

### 5.2 `STLS`（`RFC 2595 §4`）

- **MUST**：仅 AUTHORIZATION；**实现 `STLS` 就必须实现 `CAPA` 扩展机制**（`RFC 2595 §4` 明文要求）；应答 `+OK` 之后立刻开始 TLS 握手；成功后仍在 AUTHORIZATION；客户端在握手完成前不得发命令。
- **Rust 要点**：与 IMAP `STARTTLS`（`imap-core.md §7.4`）共用同一套 `upgrade_tls()`；能力串随 TLS 状态重算（TLS 后不再宣告 `STLS`，且 `USER`/`PASS` 始终可用——POP3 没有 `LOGINDISABLED` 概念）；握手前**必须**清空明文读缓冲。
- **隐式 TLS（995）**：会话从建连起即视为已 TLS（`serve_secure_connection`），`CAPA` 不宣告 `STLS`、`STLS` 命令回 `-ERR`，不接受二层 TLS（安全审计 M-1）。
- **验收**：`CAPA` 含 `STLS` → `STLS` → `+OK` → TLS 握手 → `CAPA` 不含 `STLS`；TRANSACTION 下 `STLS` → `-ERR`。

### 5.3 `AUTH`（SASL，`RFC 5034`）

- **用途**：SASL 认证（`PLAIN` 必做，`SCRAM-SHA-256` 建议），与 IMAP 共用 `auth::sasl`。
- **MUST**：机制列表在 `CAPA` 的 `SASL` 行宣告（`RFC 5034 §3` 更新了 `RFC 2449 §6.3` 的定义）；客户端取消用 `*`；服务器挑战行格式 `+ <base64>`；成功后 `+OK` → TRANSACTION。
- **Rust 要点**：continuation 状态机（`Expect::SaslData`）与命令循环分离；🔴 不能在 `AUTH` 进行中把挑战应答当命令解析（`+` 开头行与 `+OK` 应答易混）。
- **验收**：`AUTH PLAIN` → `+ ` → base64(`\0u\0p`) → `+OK`；`AUTH FOO` → `-ERR`；`*` 取消后仍可 `USER`/`PASS`。

### 5.4 `STAT`（§5）

- **MUST**：`+OK <邮件数> <总字节数>`；数字与 `LIST` 一致；已标记删除的邮件**不计入**（RFC 1939 规定删除标记后该消息不再计入 STAT/LIST 计数）。
- **Rust 要点**：纯索引查询（`count(*)` + `sum(size)`，排除已标记删除），零文件 IO。
- **验收**：3 封各 100 字节 → `+OK 3 300`；`DELE 1` 后 → `+OK 2 200`。

### 5.5 `LIST`（§5）

- **MUST**：无参 → 多行，每行 `msg size`；有参 → 单行 `+OK msg size`；已删标记的邮件 → `-ERR`；scan listing 只含 msg + size（**强烈不建议**附加信息，`§5` NOTE）。
- **Rust 要点**：与 `STAT` 同一索引快照；流式输出（多行逐行写，不拼整串），10 万封邮件也不能整块拼字符串。
- **验收**：`LIST` 行数与 `STAT` 第一个数字一致，且每行 `size` 与 `RETR` 的 `+OK m octets` 一致。

### 5.6 `RETR`（§5）🔴

- **用途**：下载整封邮件 —— 本协议最关键、最容易爆内存的路径。
- **MUST**：先 `+OK <octets>`，随后整封消息（dot-stuffed），最后单独一行 `.`；`<octets>` 是 CRLF 规范化后的字节数、**不含** dot-stuffing 增加的字节（§11）；消息不存在/已删 → `-ERR`。
- **Rust 要点**：
  - 流式：从 Maildir 以 64 KiB 块读取 → 逐行 dot-stuff → 写出，**内存与邮件大小无关**（CONTRIBUTING.md §2）。
  - dot-stuff 必须处理块边界：维护 `at_line_start: bool`，在每个 `\n` 之后置真；行首遇到 `.` 就多写一个 `.`。
  - 消息末尾若不以 CRLF 结束（畸形邮件），发完补一个 CRLF 再发 `.\r\n`。
  - 客户端中途断开 → 立刻取消读取、关闭文件句柄。
- **验收**：
  - T-RETR-1：3 行消息（其中一行以 `.` 开头）→ 输出含 `..`，字节数与 `LIST` 一致 + dot-stuff 增量。
  - T-RETR-2：50MB 邮件 RETR，进程 RSS 增量 < 2MB。
  - T-RETR-3：`RETR 999` → `-ERR`，连接保持可用。

### 5.7 `DELE`（§5）🔴

- **MUST**：只**标记**；标记后任何引用该编号的命令 → `-ERR`；实际删除发生在 UPDATE（`§5`："The POP3 server does not actually delete the message until the POP3 session enters the UPDATE state"）；重复 `DELE` 同一封 → `-ERR message m already deleted`。
- **Rust 要点**：会话内 `BTreeSet<u32>`（或 `Vec<bool>` 位图）存标记；**不得**在标记阶段删除索引行或文件（否则异常断开即丢信）。
- **验收**：`DELE 1` → `+OK`；`STAT` 计数减 1；`RETR 1` → `-ERR`；异常断开（不发 QUIT）→ 重新登录邮件仍在。

### 5.8 `NOOP` / `RSET`（§5）

- **MUST**：`NOOP` → `+OK`（不改变任何状态）；`RSET` → 清除全部删除标记，应答带邮件数与总量（`+OK maildrop has n messages (m octets)`）。
- **Rust 要点**：`RSET` 只清位图，不碰索引/文件。`NOOP` 不应被用作"拉新邮件"的入口（POP3 无此语义；本实现**不**在会话中感知新邮件，见 §8.1）。
- **验收**：`DELE 1` → `RSET` → `STAT` 恢复原值；`NOOP` 前后 `STAT` 不变。

### 5.9 `QUIT`（§4、§6）🔴

- **MUST**：
  - AUTH 状态下 `QUIT` → `+OK` 并关闭，**不进 UPDATE**。
  - TRANSACTION 状态下 `QUIT` → 进入 UPDATE：提交删除（`§6` 允许"部分或全部"因资源问题失败，此时 `-ERR some deleted messages not removed`）；无论成败都要释放排他锁并关闭。
  - 不得删除未被 `DELE` 标记的邮件。
- **Rust 要点**：见 §7 的提交流程；`+OK` 应在提交完成后发送（客户端据此认为已删）。
- **验收**：3 封 → `DELE 1,3` → `QUIT` → `+OK` → 重新登录 `STAT` = 1；仅 `DELE 1` 后异常断开 → 重新登录 `STAT` = 3。

### 5.10 `TOP`（§7）

- **MUST**：`TOP msg n` 返回 headers + 空行 + 正文前 n 行（不足则全给）+ `.`；`n=0` 只给 headers + 空行；仍须 dot-stuff；已删/不存在 → `-ERR`。
- **Rust 要点**：🔴 必须**提前停止**读取（找到第 n 行正文后立即关闭文件，不读完 50MB 邮件）；header 与 body 的分界是第一个空行；`n` 上限校验（`u32`，防 `TOP 1 999999999` 循环）。
- **验收**：`TOP 1 0` 只含 headers 与空行；`TOP 1 2` 含 2 行正文；RSS 不随邮件体积增长（`TOP 1 1` 读 50MB 邮件只读头部 + 1 行）。

### 5.11 `UIDL`（§7）

- **MUST**：unique-id 为 1–70 个可打印 ASCII（0x21–0x7E），在 maildrop 内唯一、**跨会话持久**（即使会话没进 UPDATE 也必须稳定）、除非邮件不存在不得重复使用；无参多行 `msg unique-id`，有参单行 `+OK msg unique-id`。
- **Rust 要点**：见 §6。
- **验收**：`UIDL` 两行格式正确；重连后同一邮件的 UIDL 不变；删除邮件后其 UIDL 不再出现。

### 5.12 `CAPA`（`RFC 2449 §5`）

- **MUST**：AUTH 与 TRANSACTION 都可用；能力串必须与实际行为一致（宣告 `STLS` 就必须能在 AUTH 状态执行；宣告 `TOP`/`UIDL` 就必须实现）；必须包含 `IMPLEMENTATION`（可选）。
- **Rust 要点**：能力由会话状态生成（TLS 与否 / 是否已认证），与 IMAP 的 `CAPABILITY` 用同一"能力提供者"抽象，避免两套硬编码。
- **验收**：明文 `CAPA` 含 `STLS`，TLS 后不含；含 `TOP USER UIDL RESP-CODES PIPELINING SASL`；每条后跟 `.`。

---

## 6. `UIDL` 的取值策略（跨 IMAP 一致性）

`UIDL` 是 POP3 客户端"已下载过"判断的唯一依据（客户端本地存 unique-id）。设计要点：

| 方案 | 取值 | 优点 | 缺点 |
|---|---|---|---|
| A（推荐） | `<uidvalidity>.<uid>`（如 `1.42`） | 与 IMAP UID 同源，索引直接给；跨会话稳定 | `UIDVALIDITY` 变化（mailbox 重建）时所有 UIDL 变 → 客户端重新下载全部（可接受，且与 IMAP 的行为一致） |
| B | Maildir 文件 basename（去掉 `:2,flags`） | 完全稳定、与索引解耦 | 外部工具改名/重投会变；与 IMAP UID 无关联，易分叉 |
| C | `Message-ID` 头 | 跨副本稳定（COPY 后相同） | 可能缺失/重复/超 70 字符；不适合做主键 |

**结论**：用 A。理由：
1. 唯一性由索引保证（`(uidvalidity, uid)` 在 mailbox 内唯一），长度稳定（≤ 20 字符，远小于 70）；
2. 与 IMAP 共享"UID 是持久锚点"的语义，`docs/protocols/imap-core.md §6` 的 `UIDVALIDITY` 递增规则同时服务两个协议；
3. `UIDVALIDITY` 变化时客户端重下，与 IMAP 客户端丢弃缓存的行为一致，不会出现两种协议看到不同邮件集合。

**必须遵守**：
- 🔴 `UIDL` 与 IMAP `UID` 的映射必须来自**同一次索引查询**（同一快照），否则并发下两个协议可能对同一邮件给出矛盾的编号。
- 邮件被 `DELE` 标记后，`UIDL` 该行不再出现（与 `LIST`/`STAT` 口径一致）。

**验收**
- T-UIDL-1：同一邮件在 IMAP `UID FETCH` 与 POP3 `UIDL` 中可对应（uid 一致）。
- T-UIDL-2：POP3 会话中 `DELE` 后 `UIDL` 列表少一封；`RSET` 后恢复。
- T-UIDL-3：值只含 0x21–0x7E，长度 ≤ 70。

---

## 7. 删除语义与 Maildir（§6）

### 7.1 三阶段模型

| 阶段 | 触发 | 动作 | 崩溃后后果 |
|---|---|---|---|
| 标记 | `DELE` | 只在会话内存位图置位 | 无（位图消失）→ 邮件仍在 ✅ |
| 提交 | `QUIT`（UPDATE） | ① 单事务：从索引删除对应行 + 更新邮箱计数/配额；② 文件 `rename` 到 `tmp/trash-<uuid>/`（批量，目录内 rename 原子）；③ 回 `+OK`；④ 后台 unlink | 若崩在 ② 之前：索引已删但文件在 → 启动对账按索引清理孤儿文件（或反向"文件为准"重建，二者择一，见 `imap-core.md §15` 的对账约定） |
| 清理 | 后台任务 | 递归删除 `tmp/trash-*`；失败只告警不阻塞 | 残留目录在下次启动清理 |

### 7.2 为什么不是"直接 unlink"

- `unlink` 逐封执行时中断 → "部分删了、部分没删"，客户端下次登录会看到剩余邮件并再删一次（幂等但会重复下载退信）。
- 先 `rename` 到 trash 让"从视野消失"这一步对客户端原子可见（索引 + rename 都很快），把慢操作（unlink）推到后台。
- 与 IMAP 的 `EXPUNGE` 共用同一套删除核心（`imap-core.md §7.15`），保证两个协议删除后状态一致。

### 7.3 与 `\Seen` / `\Deleted` 的关系

- RFC 1939 没有 flag 概念。`RETR` **不应**自动把邮件标记为 IMAP 的 `\Seen`（否则用户 IMAP 里未读的邮件被 POP3 收走后变已读，体验错乱）。
- `DELE` 的标记**不写** Maildir 的 `\Deleted`（`T` flag）：POP3 的删除意图是"读走即删"，不该污染 IMAP 视图；真正删除在 UPDATE 阶段完成。
- 🔴 但如果在同一邮件上 IMAP 已置 `\Deleted`，POP3 `QUIT` 删除它没有额外问题（都是删除）。

### 7.4 验收

- T-DEL-1：`DELE 1` 后 kill -9 服务器 → 重新启动登录 → `STAT` 数量不变（邮件未丢）。
- T-DEL-2：`DELE 1,2` + `QUIT` → 重新登录 `STAT` 少 2；`tmp/` 无残留（后台清理后）。
- T-DEL-3：`QUIT` 期间切断磁盘权限（模拟删除失败）→ `-ERR some deleted messages not removed` 且锁已释放（新会话可登录）。
- T-DEL-4：POP3 `RETR` 后 IMAP `FETCH 1 FLAGS` 不含 `\Seen`。

---

## 8. 并发与跨协议互操作 🔴

### 8.1 多会话（POP3 ↔ POP3）

- **要求**：同一 maildrop 的**排他访问**（`RFC 1939 §6` 提到 QUIT 时"releases any exclusive-access lock on the maildrop"）。
- **实现**：per-user 锁（内存 `DashMap<user, SessionGuard>` + 进程内互斥；跨进程用 `flock` 锁文件 `lock`）。第二个会话在认证成功时 → `-ERR [IN-USE] Do you have another POP session running?`（`RFC 2449 §8.1.2` 给的标准文本）。
- **快照语义**：进入 TRANSACTION 时对 maildrop 排序取快照（`Vec<(msg_no, uid, size)>`），会话期间：
  - **不感知**新到达的邮件（`STAT`/`LIST` 不变）——这是 POP3 常见且最不令人惊讶的行为；
  - 若某邮件的文件被外部（IMAP）删除 → 该编号的命令回 `-ERR no such message`，`STAT`/`LIST` 相应减少；
  - 编号**不重排**（避免客户端缓存错位）。

### 8.2 POP3 ↔ IMAP 同时打开

| 场景 | 期望行为 | 实现要点 |
|---|---|---|
| IMAP 在线，用户又开 POP3 | 允许（不加跨协议排他锁；只做 POP3↔POP3 排他） | 两者共享 Maildir + 索引；POP3 会话内的删除通过 §7 提交 |
| POP3 删除邮件后，IMAP 会话 | IMAP 在安全点收到 `* n EXPUNGE` | 复用 `imap-core.md §12.2` 的 `pending_expunge` + `mailbox_actor` 广播 |
| IMAP 删邮件后，POP3 会话 | 该编号命令 `-ERR`；`STAT` 计数减少 | 会话内按 uid 查索引，文件缺失即视为不存在 |
| IMAP `APPEND`（草稿）后 | POP3 会话**看不到**（快照语义） | 下次登录才可见 |
| 两者同时 `STORE \Seen` / `RETR` | 互不影响（POP3 不改 flags） | §7.3 |

### 8.3 与 IMAP 共享的"不该共享"的东西

| 项 | 结论 |
|---|---|
| 会话状态机 | 不复用（POP3 三状态 vs IMAP 四状态） |
| 删除实现 | **复用**（同一删除核心，避免两套删除导致对账分叉） |
| UID/UIDL 映射 | **复用**（同一次索引快照） |
| `\Recent` | POP3 不参与 `\Recent` 认领（POP3 读取不消耗 IMAP 的 `\Recent`，否则 IMAP 客户端的"新邮件"提示消失） |
| 排他锁 | POP3 自有；IMAP 不加此锁（IMAP 天生多会话） |
| 认证 | 复用 `auth::sasl` 与口令校验封装 |
| 配额 | `RETR` 不校验配额（只读）；`QUIT` 删除会释放配额 |

### 8.4 验收

- T-POP-1：两个并发 POP3 会话 → 第二个 `-ERR [IN-USE]`；第一个 `QUIT` 后第二个可登录。
- T-POP-2：POP3 会话中 `DELE 1` + `QUIT`；同时开的 IMAP 会话在 `NOOP` 收到 `* n EXPUNGE`。
- T-POP-3：IMAP 删除 1 封后，POP3 会话 `RETR` 该编号 → `-ERR`，`STAT` 减 1。
- T-POP-4：POP3 `RETR` 不消耗 IMAP `\Recent`：IMAP `SELECT` 后仍见 `RECENT`。

---

## 9. 扩展判定表

| 扩展 | RFC | 能力名 | MVP | 难度 | 客户端依赖 | 关键坑 / 决策 |
|---|---|---|---|---|---|---|
| `CAPA` | `RFC 2449 §5` | （基础） | **P0 必做** | 1 | 高 | 实现 `STLS` 的前提；能力必须与实际行为一致 |
| `TOP` | `RFC 1939 §7`、`RFC 2449 §6.1` | `TOP` | **P0** | 1 | 高 | 必须提前终止读取 |
| `UIDL` | `RFC 1939 §7`、`RFC 2449 §6.8` | `UIDL` | **P0** | 2 | 高 | 跨会话持久；见 §6 |
| `RESP-CODES` | `RFC 2449 §8` | `RESP-CODES` | **P1** | 1 | 中 | `[IN-USE]`/`[AUTH]`/`[SYS/TEMP]` 是客户端分支的依据 |
| `PIPELINING` | `RFC 2449 §6.6` | `PIPELINING` | **P1** | 2 | 中 | 必须缓冲读、顺序执行；`RETR` 等多行响应期间客户端不应 pipeline |
| `STLS` | `RFC 2595 §4` | `STLS` | **P0** | 2 | 中 | 仅 AUTH 状态；成功后仍在 AUTH |
| `SASL`（`AUTH`） | `RFC 5034` | `SASL PLAIN SCRAM-SHA-256` | **P0** | 3 | 中 | 挑战应答与命令循环分离 |
| `IMPLEMENTATION` | `RFC 2449 §6.9` | `IMPLEMENTATION` | **P1** | 1 | 低 | 别泄露版本号（写 `rustmail` 即可） |
| `USER` 能力 | `RFC 2449 §6.2` | `USER` | **P1** | 1 | 中 | 声明后客户端可跳过 `AUTH` 探测 |
| `EXPIRE` | `RFC 2449 §6.7` | `EXPIRE` | **P2** | 2 | 低 | 站点策略，需与"不删用户邮件"原则对齐 |
| `LOGIN-DELAY` | `RFC 2449 §6.5`、`§8.1.1` | `LOGIN-DELAY` | **P2** | 2 | 低 | 对 `USER` 回该码会泄露用户存在性（`§8.1.1` 明确警告），建议只在 `PASS` 后回 |
| `APOP` | `RFC 1939 §7` | （无能力名，靠 banner） | **✗ 不实现** | — | 极低 | 见 §9.2 |

### 9.1 为什么 `RESP-CODES` / `PIPELINING` 是 P1 但强烈建议现在做

- `PIPELINING` 的正确实现**不增加复杂度**：只要命令循环是"缓冲读 → 顺序处理"，天然支持。反而是"每条命令 `read_line` 一次"的写法会在客户端批量发送时丢字节。
- `RESP-CODES` 让"锁被占用"（`[IN-USE]`）与"认证失败"（`[AUTH]`）可被客户端区分，减少"客户端把锁冲突当密码错误"的经典支持工单。

### 9.2 `APOP` 判定：**不实现**（明确结论）

理由（按重要性排序）：
1. **与口令存储不兼容**：APOP 需要服务器持有明文等价物（或 MD5 密钥）来计算 `MD5(timestamp || secret)`；本项目口令用 argon2id 存哈希，无法反推。为 APOP 单独保留可逆口令等于把口令存储的安全等级降回可逆存储水平。
2. **MD5 已不安全**：`RFC 1939 §13` 时代的假设已失效；APOP 的摘要可离线暴破。
3. **没有实际需求**：现代客户端默认用 `STLS`/`995` + `USER`/`PASS` 或 `AUTH`；APOP 在国内主流客户端里基本是死配置。
4. **与 STLS 语义重复**：`STLS` 提供了更强且更简单的保护。

**落地要求**：banner **不带** `<进程.时间戳>`（否则客户端会尝试 APOP 并拿到 `-ERR` 后可能回退失败）；`CAPA` 不宣告任何 APOP 相关能力；日志里记录"客户端尝试 APOP"以便将来评估。若要支持，先解决明文等价物存储问题并在 ADR 里记录。

---

## 10. 资源上限与内存预算

| 项 | 上限 | 超限行为 | 理由 |
|---|---|---|---|
| 命令行长度 | 512 octets（协议要求 ≥255，`RFC 2449 §4`） | `-ERR`，保持连接 | 防呆；POP3 无失步风险，可继续 |
| 参数长度 | 40（`USER` 名）/ 一般 ≤ 128 | `-ERR` | `RFC 1939 §3` |
| 单连接读缓冲 | 8 KiB（空闲）→ 32 KiB（解析） | 自适应 | POP3 命令短，比 IMAP 更省 |
| 多行响应写缓冲 | 16 KiB | 背压 | `LIST`/`UIDL` 大列表流式写 |
| `RETR`/`TOP` 读块 | 64 KiB | — | 与 IMAP `FETCH` 相同的块大小 |
| 会话快照上限 | 500k 封（配置） | 拒绝登录（`-ERR [SYS/PERM]`） | 快照是 `Vec`，500k × 16B = 8MB，单用户可接受 |
| 会话空闲超时 | ≥ 10 分钟（实现 10 分钟） | 关闭，**不提交删除** | `§3` 强制 |
| 认证失败计数 | 5 次/10 分钟 | `-ERR [AUTH]` + 延迟 + 断开 | 与 IMAP 共用限流器 |
| 并发 POP3 会话 | 1/用户（排他） | `-ERR [IN-USE]` | `§6` 排他锁 |
| 每来源 IP 并发连接 | `[limits] max_connections_per_ip`（默认 64，每监听器独立计数） | 明文 110 写 `-ERR too many connections` 后关闭；隐式 TLS 995 在握手前直接关闭 TCP；连接结束/握手失败/panic 立即释放计数 | 防单 IP 占满全局 `max_connections`（安全审计 M-2） |

**内存预算**：2000 个空闲 POP3 连接 ×（8 KiB 读 + ~1 KiB 会话）≈ 18 MiB；与 IMAP 合计仍须守住 100MB 目标（`docs/internal/decisions.md` D3）。

---

## 11. 性能陷阱

### 11.1 `RETR` 的流式 dot-stuffing（最容易写成"整封读入"）

错误做法：`fs::read()` → 逐行处理 → 一次写出。50MB 邮件 × 50 并发 = 2.5GB，直接超出内存预算。

正确做法（设计草案，非实现）：

```text
state: at_line_start = true
loop {
    chunk = file.read(64 KiB)      // spawn_blocking，有界通道
    if chunk 为空: break
    for 每段（按 '\n' 切分，注意跨块边界）{
        if at_line_start && 段首 == b'.' { write_all(b".") }
        write_all(段)
        at_line_start = 段以 '\n' 结尾
    }
}
if !at_line_start { write_all(b"\r\n") }   // 畸形邮件补 CRLF
write_all(b".\r\n")
```

🔴 边界用例：`\r` 在上一块、`\n` 在下一块；行首 `.` 恰在块首；空行。

### 11.2 `TOP` 的提前终止

- 只读到"header 结束 + n 行正文"就 `close` 文件。实现上用 `BufReader` 逐行读，命中行数后立即返回，**禁止**先读全文件再截断。
- 大邮件 + `TOP 1 0`（客户端预览列表常用）必须只有头部 IO。

### 11.3 `STAT` / `LIST` / `UIDL` 必须走索引

- 三者都是"列出所有邮件"的高频命令；若实现为 `readdir` + 逐文件 `stat`，10 万封邮件会有 10 万次系统调用，客户端登录明显卡顿。
- 索引里维护 `mailbox(count, total_size)` 与 `messages(uid, size)`，登录时一次查询生成快照。

### 11.4 快照与并发

- 快照构建（认证后）是 O(n) 的索引查询；500k 封 ≈ 几十毫秒，可接受。
- 快照不可与 IMAP 的 `SELECT` 共享（`\Recent` 语义不同），但可以共享底层查询缓存。

### 11.5 其它

| 陷阱 | 后果 | 对策 |
|---|---|---|
| 每条命令 `read_line` 直接读 socket | `PIPELINING` 丢字节 | 统一缓冲读取层（与 IMAP 同一个 `framing` 实现） |
| `RETR` 时持有 mailbox actor 锁 | 阻塞 IMAP 会话 | 只读文件，不持写锁；快照只读 |
| `QUIT` 同步 unlink 大量文件 | 客户端等待 + 超时 | rename 到 trash 后立即 `+OK`，unlink 异步（§7.1） |
| 未限制 `TOP` 的 n | 循环/大响应 | `n` 校验 + 提前终止 |
| greeting 带时间戳 | 客户端尝试 APOP 失败 | §9.2 |

---

## 12. 验收测试清单

### 12.1 裸 TCP 断言（`tests/protocol/pop3_*.rs`）

| 组 | 覆盖 | 关键断言 |
|---|---|---|
| `pop3_basic` | greeting、`CAPA`、`NOOP`、`QUIT`（AUTH 状态）、未知命令 | 每行 `+OK`/`-ERR` 字节断言；`CAPA` 以 `.` 结束 |
| `pop3_auth` | `USER`/`PASS`、`AUTH PLAIN`、`AUTH` 失败、`STLS` | 状态守卫；失败同文本同时延 |
| `pop3_stat_list` | `STAT`、`LIST`、`LIST n`、`DELE` 后计数 | octets 一致性 |
| `pop3_retr` | dot-stuffing、边界、`RETR` 不存在 | 字节精确比对；RSS 断言 |
| `pop3_top` | `TOP n 0`、`TOP n 2`、越界 n | 只含头部/前 n 行 |
| `pop3_uidl` | 多行/单行、跨会话持久、删除后消失 | 值域 0x21–0x7E |
| `pop3_dele` | 标记、重复 `DELE`、`RSET`、异常断开 | kill -9 后不丢信 |
| `pop3_update` | `QUIT` 提交、部分失败 `-ERR some deleted messages not removed` | 锁释放 |
| `pop3_concurrency` | 双会话 `-ERR [IN-USE]`、与 IMAP 并行 | 跨协议删除推送 |
| `pop3_pipelining` | 一次写多条命令 | 应答顺序与内容正确 |

### 12.2 客户端验收

- Thunderbird（O1 默认）：POP3 账号首次下载全部 → 再次收取不重复 → "下载后从服务器删除"选项 → 断开重连一致性。
- `curl pop3://` 与 `openssl s_client` 手工验证 `STLS`/`AUTH`。

### 12.3 与 IMAP 的联合验收

- 同一账号 IMAP 在线时 POP3 收取并 `QUIT` 删除 → IMAP 收到 `EXPUNGE`，`EXISTS` 减少。
- POP3 收取不改 `\Seen`/`\Recent`（T-POP-4）。

---

## 13. 实现顺序建议

> 前提：`imap-core.md §18` 的存储层（P3）与传输/解析基础（P1）已完成；POP3 只复用这两层，其它全部独立。

| 阶段 | 内容 | 理由 |
|---|---|---|
| **Q1 骨架** | 传输层 + 命令循环 + 三状态机 + `+OK`/`-ERR` + `NOOP`/`QUIT`(AUTH) | 先把"能连、能退、错误应答"跑通，最便宜 |
| **Q2 认证** | `USER`/`PASS` + 排他锁 + 会话快照 + 失败限流 | 没有它拿不到 maildrop；锁与快照是后续一切的基础 |
| **Q3 只读核心** | `STAT`、`LIST`、`UIDL`（全部走索引） | 客户端登录后第一批命令；验证索引与 UIDL 策略（§6） |
| **Q4 下载核心** | `RETR`（流式 dot-stuffing）+ `TOP` + 大邮件内存测试 | 协议价值主体；内存预算在这里验证 |
| **Q5 删除与提交** | `DELE`/`RSET`/`QUIT` 的 UPDATE 提交（rename→trash→异步 unlink）+ kill -9 注入 | 破坏性路径，必须配合崩溃安全测试（CONTRIBUTING.md §4） |
| **Q6 扩展** | `CAPA` → `STLS` → `RESP-CODES` → `PIPELINING`（几乎零成本）→ `AUTH` SASL → `IMPLEMENTATION`/`USER` | `CAPA` 是 `STLS` 的前置（`RFC 2595 §4`） |
| **Q7 跨协议** | 与 IMAP 的删除推送、`\Recent` 隔离、配额钩子 | 依赖 IMAP 侧 P11（`EXPUNGE`）与 `mailbox_actor` 广播 |
| **Q8 可选** | `EXPIRE`、`LOGIN-DELAY`（P2） | 站点策略类，先不做 |

**不要做的事**

- ❌ 不要为 POP3 单独写一套 Maildir 读取器（与 IMAP 不同步会导致两个协议看到不同邮件集合）。
- ❌ 不要在 `DELE` 阶段删除文件（P1 规则的直接后果）。
- ❌ 不要复用 IMAP 的 `Session` 结构体；只复用 `transport`/`framing`/`auth`/`store`。
- ❌ 不要实现 `APOP`（见 §9.2），也不要在 banner 里放时间戳。
