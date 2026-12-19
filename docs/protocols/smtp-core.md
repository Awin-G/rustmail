# SMTP 服务端/客户端核心协议合规矩阵

> 本文是 rustmail SMTP 核心（收信侧 25/587/465 + 出站投递侧）的**唯一协议依据**。所有条目以可落码、可写测试为准；
> 引用一律 `RFC xxxx §a.b.c`。扩展的"是否做、难度、客户端依赖"判定见 `docs/protocols/smtp-extensions.md`；
> SPF/DKIM/DMARC/ARC 等安全协议见 `docs/protocols/mail-security.md`。本文只覆盖：命令/应答/状态机/超时/行长/
> 信封语义/投递失败与重试/RFC 5322 消息格式/收信侧 MIME/以及各 ESMTP 扩展的**线级**行为。
>
> 依据的 RFC：RFC 5321、RFC 5322、RFC 2045/2046/2047/2049、RFC 6532、RFC 1870、RFC 6152、RFC 6531、RFC 2920、
> RFC 3030、RFC 3207、RFC 4954、RFC 3461、RFC 3462、RFC 3463、RFC 2034、RFC 3848、RFC 6409（提交侧细节见扩展文档）。
>
> 原文离线存档：`docs/protocols/rfc/5321.txt`、`docs/protocols/rfc/5322.txt`（其余按需 `https://www.rfc-editor.org/rfc/rfcNNNN.txt`）。

## 0. 判定口径与本项目基线

### 0.1 措辞

| 词 | 含义 | 本项目的处理 |
|---|---|---|
| MUST / MUST NOT | 强制 | 违反即缺陷，必须补协议级测试 |
| SHOULD / SHOULD NOT | 强烈建议 | 偏离必须在本文件记录理由，并在代码里留注释 |
| MAY | 可选 | 由 `docs/internal/open-questions.md` 或本文取舍表裁决 |

"必须拒绝"= 返回 5yz 且不改状态（除 RFC 明确要求终止连接）；"必须接受"= 不得因该输入返回 5yz。

> **引用书写约定**：跨 RFC 一律写全 `RFC nnnn §x.y`；在同一小节内连续引用同一个小节标题所标明的 RFC 时，可简写为 `§x.y`（例：`### 1.2 SPF 算法` 之内的 `§4.6.4` 即 RFC 7208 §4.6.4）。`§1.3`/`§8.4` 这种既可能指本文又可能指 RFC 的二义位置，必须写全。


### 0.2 端口与角色基线（来自 `docs/internal/decisions.md` D11/O2/O9、README C3/C4）

| 端口 | 角色 | TLS | AUTH | 通告的 profile |
|---|---|---|---|---|
| 25 | 入站 MTA（公网收信） | 明文 + STARTTLS（机会式，rustls 实现） | 默认不通告；仅当 `relay_auth=true` 且已 TLS 才通告 | MTA profile |
| 587 | 提交（MSA） | STARTTLS（**必须**才能 AUTH） | 必须 AUTH 才能 MAIL | Submission profile（RFC 6409） |
| 465 | 隐式 TLS（nginx stream 终结） | nginx 终结；后端连接由配置标记 `tls_terminated_upstream=true` 视为已加密 | 立刻通告 AUTH | Submission profile |
| 127.0.0.1:10025 / :10087 / :10465 | 后端明文监听（非 root 高位端口，C4；端口矩阵唯一权威见 `smtp-extensions.md` §1） | — | — | 由监听器配置与 `tls_terminated_upstream` 共同决定 |

关键推论（编码时不得违反）：

1. **25 端口不得强制 STARTTLS 才能投递**（RFC 3207 §4 "A publicly-referenced SMTP server MUST NOT require use of the STARTTLS extension in order to deliver mail locally"）。策略拒绝只能基于 spam/DNSBL/DMARC 等原因，不能基于"没 TLS"。
2. 465 后端连接必须与服务端"自己谈了 TLS"**行为等价**：AUTH 立即可见、Received 头 `with` 子句记为 `ESMTPS*`、不得再通告 STARTTLS（RFC 3207 §4.2 的最后一句约束在逻辑上等同适用）。
3. 任何端口上都**禁止**在 async 上下文里做阻塞 DNS/磁盘 IO（CONTRIBUTING.md §2），本文所有"查 DNS/落盘"条目都指 `spawn_blocking` 或有界线程池。

### 0.3 硬上限基线（本文其余章节默认值，配置可改但不得放宽到破坏 RFC）

| 项 | 默认值 | 依据 |
|---|---|---|
| 命令行最大长度（含 CRLF） | 512 octets，**必须至少接受 512** | RFC 5321 §4.5.3.1.4 |
| 应答行最大长度（含 CRLF） | 512 octets | RFC 5321 §4.5.3.1.5 |
| 数据区单行最大长度（含 CRLF） | 1000 octets，**必须至少接受 1000** | RFC 5321 §4.5.3.1.6 |
| 邮件最大尺寸（SIZE 通告值） | 52 428 800（50 MiB），**必须至少接受 64 KiB** | RFC 5321 §4.5.3.1.7；CONTRIBUTING.md §2 |
| 单事务收件人数 | 100，**必须至少接受 100** | RFC 5321 §4.5.3.1.8 |
| local-part 最大 | 64 octets | RFC 5321 §4.5.3.1.1 |
| domain 最大 | 255 octets | RFC 5321 §4.5.3.1.2 |
| 反向/前向路径最大 | 256 octets | RFC 5321 §4.5.3.1.3 |
| 单连接内存预算（缓冲+状态） | 按阶段：空闲 16 KiB / 命令阶段 64 KiB / DATA 阶段 1 MiB（含 512 KiB 头块）；超阶段上限即 `421 4.3.0` 断开 | CONTRIBUTING.md §2/§3 |
| 服务端等命令超时 | 300 s | RFC 5321 §4.5.3.2.7 |
| 数据块读取超时 | 180 s | RFC 5321 §4.5.3.2.5 |
| DATA 结束后等处理结果超时（服务端侧处理） | 600 s 为客户端侧下限；服务端必须在 600 s 内回 250/5xx | RFC 5321 §4.5.3.2.6 |

## 1. 线格式基础（行、字符集、语法）

### 1.1 行终止与透明度

**用途**：所有 SMTP 语法的基石。行定义错了，后面全部命令、行长限制、DATA 结束判定都会错。

**MUST/SHOULD 条目**

- 行 = 0 个或多个数据字符 + `<CRLF>`（`0D 0A`）；符合规范的实现 **MUST NOT** 识别或产生其他任何行终止序列（RFC 5321 §2.3.8）。
- 裸 CR 或裸 LF 出现在文本中会引发问题，发送方 **MUST NOT** 发送（除非作为行终止的一部分，此时 **MUST** 成对发送）（RFC 5321 §2.3.8）。
- DATA 数据 **MUST NOT** 加额外的 `<CRLF>` 结尾；终止序列的第一个 `<CRLF>` 同时是正文最后一行的结束（RFC 5321 §4.1.1.4）。
- `<LF>.<LF>`（裸 LF 的空行加点）**MUST NOT** 被当作数据结束标志（RFC 5321 §4.1.1.4，明文 MUST NOT）。
- 点透明：发送方对以 `.` 开头的行 **MUST** 多加一个 `.`；接收方对"只有 `.` 的行"视为结束、对"以 `.` 开头且还有其他字符的行" **MUST** 删掉第一个 `.`（RFC 5321 §4.5.2）。
- 数据可含全部 128 个 ASCII 字符，**MUST** 原样投递（含空格、HT、控制字符）（RFC 5321 §4.5.2）。
- 若必须做本地存储变换，**MUST** 可逆，尤其是中继邮件（RFC 5321 §4.5.2）。

**Rust 实现要点**

- 读取层用 `BufRead::read_until(b'\n', &mut buf)` 的等价实现，然后在 `BufReader` 之上做"仅当以 `\r\n` 结尾时剥两位、否则按裸 LF 剥一位"的两分支；**禁止**在解析层再做第二次替换。
- 裸 LF 容错（互操作性决策，见 §0.1 的 SHOULD 偏离记录）：**接受**裸 LF 作为普通行结束（Internet 现状，RFC 5321 §6.4 允许容错补偿），但
  1. 数据区收到裸 LF 时**在落盘前规范化为 CRLF**，并累加指标 `smtp_bare_lf_total`；
  2. 结束判定只认严格的 `<CRLF>.<CRLF>`；收到 `\n.\n` 时**不结束**，继续读取（§4.1.1.4 MUST NOT），直到出现严格终止符或超时（§0.3 的 180 s）；
  3. 裸 CR 视为普通字节，不触发任何状态迁移。
- **DKIM 验签陷阱**：DKIM 的 body hash 是发送方按 CRLF 计算的，若我们先把裸 LF 规范化再算哈希，验签必然失败。因此数据管道必须是**双视图**：
  `raw_view`（dot-unstuffing 后、CRLF 规范化前的原始字节，供 DKIM 用）与 `normalized_view`（CRLF 规范化后，供落盘/大小统计/MIME 用）。
  两者在同一次流式扫描中产出（单遍 tee），不得二次读盘。裸 LF 消息的 DKIM 结果按 `permfail` 记录并在 `Authentication-Results` 里带 `reason="bare-lf"`，但**不得**因此单独拒信。
- 点透明必须在**流式层**做，不能等整封邮件进内存：逐行处理，`.makes` 前缀处理 1 个字节的偏移记录，禁止整封 `Vec<u8>` 拼接。
- 单行缓冲复用 `Vec<u8>` 并 `clear()`，容量上限 = `max_line_len + 2`（默认 1002），超限走 §1.3 的拒绝路径，**不得**无限增长。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 1.1.1 | `NOOP\r\n` | `250 2.0.0 Ok\r\n` |
| 1.1.2 | `NOOP\n`（裸 LF） | 接受并回 `250 2.0.0 Ok`，指标 `smtp_bare_lf_total` +1 |
| 1.1.3 | DATA 中发送 `..hello\r\n` | 落盘首字节为 `.hello\r\n`（dot-unstuff 只去一个点） |
| 1.1.4 | DATA 中发送 `a\r\n.\r\n` | 数据区恰为 `a\r\n`，无额外空行，回 `250 2.0.0 Ok` |
| 1.1.5 | DATA 中发送 `a\n.\n` 后接 `b\r\n.\r\n` | 不结束；最终正文为 `a\r\nb\r\n` |
| 1.1.6 | DATA 中发送 1000 octets 含 CRLF 的行 | 必须接受，回 `354`→`250`（不得 500） |
| 1.1.7 | DATA 中发送 1001 octets 的行（1003 含 CRLF） | `250` 之前**不得**因行长拒信；按 §1.3 的"超长行"策略处理（见该节测试断言） |

### 1.2 命令与地址语法

**用途**：决定 MAIL/RCPT 参数能否被解析、恶意输入能否进入存储层。

**MUST/SHOULD 条目**

- 命令 **MUST** 大小写不敏感；参数字符串按 ABNF 精确解析（RFC 5321 §4.1.2）。
- 非 ASCII 字节与 ASCII 控制字符 **MUST NOT** 出现在 MAIL/RCPT 的 mailbox 中；系统 **MUST NOT** 定义需要这些字符的 mailbox（RFC 5321 §4.1.2）。
- 域名字符集 **MUST NOT** 含字母/数字/连字符以外的字符（尤其 `_`）；违反且无扩展豁免时 **MUST** 回 `501`（RFC 5321 §4.1.2 末段）。
- 引号形式 local-part 与非引号形式 **MUST** 视为等价；生成侧 **SHOULD** 用最少引号（RFC 5321 §4.1.2）。
- 地址字面量：`<user@[192.0.2.1]>`、`<user@[IPv6:2001:db8::1]>` 形式 **MUST** 被识别（RFC 5321 §4.1.3）。
- 源路由 `<@a,@b:user@c>`：接收方 **MUST** 识别语法、**SHOULD** 剥掉路由只用最终域名（RFC 5321 §4.1.1.3、§3.3）。
- `Postmaster` 作为 RCPT 目标时按**大小写不敏感**处理（特例，RFC 5321 §4.1.1.3）。
- `MAIL FROM` 与 `RCPT TO` 的冒号两侧**不得有空格**（RFC 5321 §3.3）。

**Rust 实现要点**

- 解析器零拷贝：命令行走"命令词切片 + 参数切片"，只对参数做迭代解析；产出 `enum Command`（`Ehlo(Domain)`, `Mail { path, params }`, …），错误是**有类型**的 `SmtpSyntaxError`（CONTRIBUTING.md §2），由一层 `to_reply() -> Reply` 映射。
- mailbox 解析必须先判长度再判字符集：`local.len() > 64 || domain.len() > 255 || path.len() > 256` → `501 5.5.2`（§4.5.3.1.9 示例 `501 Path too long`）。
- 域名归一化：ASCII 域名小写（RFC 5321 §2.4 不要求但实现一致即可）；**不得**在 SMTP 层做 IDNA/punycode 转换（那是 SMTPUTF8 的 §3.3 语义，见 §10.3）。
- 拒绝时**必须保持状态不变**（§4.1.4：501/503 后状态与收到命令前一致）。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 1.2.1 | `mail from:<a@b.c>\r\n`（小写命令） | `250 2.1.0 Ok` |
| 1.2.2 | `MAIL FROM: <a@b.c>`（冒号后有空格） | `501 5.5.2` |
| 1.2.3 | `MAIL FROM:<a@b_c.d>` | `501 5.5.2`（下划线非法） |
| 1.2.4 | `RCPT TO:<postmaster>\r\n` | 接受（250/251），不通告 553 |
| 1.2.5 | `RCPT TO:<"joe smith"@example.com>` | 接受，内部 mailbox 键为 `joe smith@example.com` |
| 1.2.6 | `RCPT TO:<@a,@b:user@c.d>` | 接受且 envelope 记录为 `user@c.d`（路由被剥） |
| 1.2.7 | `MAIL FROM:<` + 65 字节 local-part + `@x.y>` | `501 5.5.2`（local-part 超 64） |
| 1.2.8 | 命令行 513 octets | `500 5.5.2 Line too long`，连接保持 |

### 1.3 超出行长/尺寸限制时的行为

**用途**：这是 CCR（连接保持）与 DoS 防护的分界线：超长不能崩、不能断、也不能无限吃内存。

**MUST/SHOULD 条目**

- 超限用应答码报告（示例：`500 Line too long.`、`501 Path too long`、`452 Too many recipients`、`552 Too much mail data.`）（RFC 5321 §4.5.3.1.9）。
- 收件人缓冲上限耗尽 **MUST** 用 `452`（RFC 821 的 552 是错的）；站点策略性禁多收件人 **MAY** 用 5yz（RFC 5321 §4.5.3.1.10）。
- 收件人数超限 **MUST** 有序处理：拒绝新增地址而**不得**静默丢弃已接受的（RFC 5321 §4.5.3.1.8）。
- 传输中出现超限 **SHOULD** 继续消费输入直到该消息结束再回错误（否则客户端按流水线语义会错位）；本项目按 §1.1 的行读取严格对齐，因此可以"边读边弃"。

**Rust 实现要点**

- 三级界限，逐级处置：

| 触发 | 处置 | 应答 |
|---|---|---|
| 命令行 > 512（含 CRLF） | 丢弃至下一个 CRLF，不解析 | `500 5.5.2 Line too long`，**保持连接** |
| 数据区单行 > 1000（含 CRLF） | 截断读取但**继续消费至行尾**；该消息标记 `line_too_long` | 消息结束后 `500 5.5.2 Line too long`；若已进入 DATA 且已有正文，则 DATA 结束后回 `552 5.6.0` 并**不**落盘 |
| 邮件总大小 > `max_message_size` | 边读边计数，超限后进入 `drain` 模式（读到 `<CRLF>.<CRLF>` 为止，不写盘） | 数据结束后 `552 5.3.4 Message too big` |
| 单连接缓冲超当前阶段上限（命令阶段 64 KiB / DATA 阶段 1 MiB） | 立即断开 | `421 4.3.0 Resources temporarily unavailable` 后 close |

- "drain 模式"必须有**独立的字节上限**（默认 100 MiB），防止客户端靠超长消息耗尽带宽；超限直接 close（不回 421，已无法可靠同步）。
- 不计入 1000 octets 的只有为透明而加倍的前导点（§4.5.3.1.6 明文），实现里先 dot-unstuff 再判长度。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 1.3.1 | `NOOP` 前拼 501 个 `A`（共 505 字节 + CRLF = 507） | `500 5.5.2`，连接可用（随后 `NOOP` → `250`） |
| 1.3.2 | 单行命令 511 个 `A` + CRLF（= 513） | `500 5.5.2 Line too long` |
| 1.3.3 | DATA 中一行 1001 字节 | 数据结束后回 `500 5.5.2` 或 `552 5.6.0`（二选一，实现锁定后测试锁定），连接保持 |
| 1.3.4 | 发 101 条 RCPT（均合法） | 第 101 条回 `452 4.5.3 Too many recipients`，前 100 条仍有效，DATA 可正常完成 |
| 1.3.5 | 声明 `SIZE=60000000` 的 MAIL | `552 5.3.4`（超过 SIZE 通告值） |
| 1.3.6 | 实际发送 60 MB 数据但 `SIZE=1000` | 超限后 drain，最终 `552 5.3.4`，不落盘，进程 RSS 增量 < 1 MiB |

## 2. 命令语义逐条

### 2.1 总览

| 命令 | 何时可用 | 成功应答 | 副作用 | 依据 |
|---|---|---|---|---|
| `EHLO` | 任何时候 | `250-` 多行 | 清空全部状态（等价 RSET），协商扩展 | RFC 5321 §4.1.1.1、§4.1.4 |
| `HELO` | 任何时候 | `250` | 同上但不协商扩展 | RFC 5321 §4.1.1.1 |
| `MAIL` | 无进行中事务 | `250 2.1.0` | 清空并设置 reverse-path | RFC 5321 §4.1.1.2 |
| `RCPT` | 已有 MAIL | `250 2.1.5` / `251` | 追加 forward-path | RFC 5321 §4.1.1.3 |
| `DATA` | 至少 1 个有效 RCPT | `354` → 正文 → `250 2.0.0` | 消费三个 buffer | RFC 5321 §4.1.1.4 |
| `RSET` | 任何时候 | `250 2.0.0` | 清空事务，保留 EHLO/AUTH/TLS | RFC 5321 §4.1.1.5 |
| `VRFY` | 任何时候 | `252 2.0.0` | 无 | RFC 5321 §4.1.1.6、§3.5.3 |
| `EXPN` | 任何时候 | `502 5.5.1`（本项目禁用） | 无 | RFC 5321 §4.1.1.7 |
| `HELP` | 任何时候 | `214` 多行 | 无 | RFC 5321 §4.1.1.8 |
| `NOOP` | 任何时候 | `250 2.0.0` | 无 | RFC 5321 §4.1.1.9 |
| `QUIT` | 任何时候 | `221 2.0.0` | flush 后关闭 | RFC 5321 §4.1.1.10 |
| `STARTTLS` | 已 EHLO、未 TLS、未 MAIL | `220` 后握手 | 见 §10.5 | RFC 3207 §4 |
| `AUTH` | 已 EHLO、未 TLS 视策略、无事务、未认证 | `235 2.7.0` | 设置认证身份 | RFC 4954 §4 |
| `BDAT` | 已 MAIL 且 ≥1 RCPT | `250 2.0.0` | 见 §10.4 | RFC 3030 §2、§3 |

### 2.2 EHLO / HELO

**用途**：会话初始化 + 扩展协商。**没有 EHLO 就没有扩展**，也没有 SMTPUTF8、PIPELINING、SIZE。

**MUST/SHOULD 条目**

- 会包含邮件事务的会话 **MUST** 先用 EHLO 初始化；但服务端 **SHOULD** 在无初始化时也接受非事务命令（VRFY/EXPN/HELP/NOOP/RSET）（RFC 5321 §4.1.4）。
- EHLO 参数 **MUST** 是主主机名或地址字面量（RFC 5321 §4.1.1.1、§2.3.5）。
- 服务端**可以**校验 EHLO 域名与源 IP 是否一致，但**校验失败 MUST NOT 因此拒信**（RFC 5321 §4.1.4）。
- EHLO 成功后 **MUST** 清空所有 buffer 与状态（等价 RSET）（RFC 5321 §4.1.4）。
- EHLO 失败时（501/500/502/550）**MUST** 保持原状态（RFC 5321 §4.1.4）。
- 应答格式：首行 `250-<domain> ...`，中间 `250-<KEYWORD> ...`，最后一行 `250 <KEYWORD> ...`（单行终结符是 `250 ` 而不是 `250-`）。多行应答 **MUST** 用同一应答码 + `-` 组合（RFC 5321 §4.2 的 `Reply-line` ABNF）。
- `EHLO` 通告的能力 **MUST NOT** 包含会回 500/502 的关键字（RFC 5321 §4.2.4）。

**Rust 实现要点**

- 固定通告顺序（便于测试快照比对）：`PIPELINING`、`SIZE <n>`、`8BITMIME`、`SMTPUTF8`、`CHUNKING`、`ENHANCEDSTATUSCODES`、`DSN`、`STARTTLS`（仅未 TLS 且配置开启）、`AUTH PLAIN LOGIN`（仅当策略允许该连接认证时）、`HELP`。
- 能力集由 `(port_role, tls_active, authenticated)` 三元组决定，函数化 `fn ehlo_capabilities(..) -> Vec<Capability>`，禁止在 handler 里散落 `if`。
- 多行应答总长超 512 octets/行 → 必须分行（每行独立 ≤ 512，§4.5.3.1.5）。
- EHLO 解析失败（空参数、含空格、非法域名）→ `501 5.5.4`，**状态不变**（重发 EHLO 仍可成功）。
- `HELO` 落到"仅 RFC 821 能力"的降级状态：不提供扩展；此时 `MAIL ... SIZE=`/`BODY=` 等参数 → `555 5.5.4`（§4.1.1.11）。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 2.2.1 | `EHLO client.example` | 多行 250，首行 `250-<server-hostname>`，含 `250-PIPELINING`、`250-SIZE 52428800`、`250-8BITMIME`、`250-SMTPUTF8`、`250-CHUNKING`、`250-ENHANCEDSTATUSCODES`、`250-DSN`，末行 `250 HELP` 或 `250 <最后一个关键字>`（**必须**是 `250 ` 空格形式） |
| 2.2.2 | 65536 字节 EHLO 参数 | `501 5.5.4`（或 `500 5.5.2`，取命令行超长分支），连接保持 |
| 2.2.3 | `MAIL FROM:<a@b.c>`（未 EHLO） | `503 5.5.1 Bad sequence of commands` |
| 2.2.4 | `HELO c` → `MAIL FROM:<a@b.c> SIZE=100` | `555 5.5.4`（HELO 无扩展） |
| 2.2.5 | EHLO 后 `MAIL` → `RCPT` → 再 `EHLO b` → `DATA` | 第二次 EHLO 后 `DATA` → `503 5.5.1`（状态被清空） |
| 2.2.6 | 465 端口（`tls_terminated_upstream=true`）EHLO | 通告 `AUTH`，**不**通告 `STARTTLS` |

### 2.3 MAIL

**用途**：开启事务、设置 reverse-path（退信目标）。空 reverse-path 是退信专用。

**MUST/SHOULD 条目**

- 事务已开启时发 MAIL **MUST NOT** 被接受 → `503`（RFC 5321 §4.1.4）。
- MAIL 参数不可接受时 **MUST** 回 `501` 且状态不变（RFC 5321 §4.1.4）。
- 无法识别/实现的 MAIL 参数 → `555`；暂时无法满足 → `455`（RFC 5321 §4.1.1.11）。
- 语法 `<reverse-path>` 可以是 `<>`（空，RFC 5321 §4.1.2 的 `Reverse-path = Path / "<>"`）。
- 空 reverse-path 只应用于 RFC 规定必须的场景（DSN、MDN 等）；其他消息 **SHOULD** 用非空（RFC 5321 §4.5.5）。
- MAIL **MUST** 清空 reverse-path/forward-path/mail-data 三个 buffer（RFC 5321 §4.1.1.2）。
- 服务端 **MUST** 明确回永久或临时失败（`MAIL` 的可接受性可能延后到 RCPT 再判断，那么此时可以 250）（RFC 5321 §3.3）。

**Rust 实现要点**

- **MAIL 应答里可能夹带安全策略结论**：SPF 求值、DNSBL 命中在 `MAIL` 阶段完成，其结果会与本节应答合并（`550 5.7.1` / `451 4.4.3` 等）；求值时机与结果语义以 `mail-security.md` §0.3、§1.3 为唯一依据，本节只保证状态机语义（失败时状态回到 `S2_EHLO`，事务不得开始）。
- 参数解析顺序固定：`SIZE=`、`BODY=`、`SMTPUTF8`、`AUTH=`、`RET=`、`ENVID=`；未知参数 → `555 5.5.4`；重复参数 → `501 5.5.4`。
- `SIZE` 语义见 §10.1；`BODY` 见 §10.2；`SMTPUTF8` 见 §10.3；`RET`/`ENVID` 见 §10.8。
- 空 reverse-path 判定：`<>` 之后**只允许**参数，不允许 `<` `>` 里带空格。
- 落盘/审计字段：`reverse_path: Option<Address>`（`None` = 空反向路径），中继时构造退信必须能区分 `<>` 与缺失。
- **危险默认值**：不得把空 reverse-path 改写成 postmaster（RFC 5321 §4.5.5 明文：转发时 **SHOULD NOT** 给空反向路径消息添加或改变反向路径）。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 2.3.1 | `MAIL FROM:<>` | `250 2.1.0 Ok`，内部 `reverse_path=None` |
| 2.3.2 | `MAIL FROM:<a@b.c>` → `MAIL FROM:<d@e.f>` | 第二条 `503 5.5.1` |
| 2.3.3 | `MAIL FROM:<a@b.c> FOO=BAR` | `555 5.5.4` |
| 2.3.4 | `MAIL FROM:<a@b.c> SIZE=abc` | `501 5.5.4` |
| 2.3.5 | `MAIL FROM:<a@b.c> SIZE=100 SIZE=200` | `501 5.5.4` |
| 2.3.6 | `MAIL FROM:<a@b.c>` 后 `RSET` 再 `MAIL FROM:<d@e.f>` | 两条均 `250` |
| 2.3.7 | RSET 后再 `RCPT TO:<x@y.z>`（无 MAIL） | `503 5.5.1` |

### 2.4 RCPT

**用途**：逐个声明收件人；每个 RCPT 独立成败，影响是否允许 DATA。

**MUST/SHOULD 条目**

- 无前序 MAIL 时 `RCPT` **MUST** 回 `503`（RFC 5321 §3.3 末段明文）。
- 服务端 **SHOULD** 对 `DATA` 回正应答当且仅当已有 ≥1 个有效 RCPT（RFC 2920 §3.2(3)）。
- 收件人不存在 → `550`；语法错误 → `553`；收件人缓冲耗尽 → `452`（RFC 5321 §4.1.1.3、§4.5.3.1.10）。
- 未知本地收件人探测缓解（安全审计 M-3，25 入站为主；带来源 IP 的提交会话同样计数）：同一来源 IP 在一个窗口（`[limits] rcpt_probe_window_secs`，默认 300 s）内出现达到 `rcpt_probe_threshold`（默认 10）个 `550 5.1.1` 未知本地收件人后，该 IP 在窗口剩余时间内的**后续** `RCPT` **一律**临时拒绝 `450 4.7.1`（不区分收件人是否真实存在），并记 `event=rcpt_probe`；窗口滚动后自动恢复。未超阈值前未知/已知收件人的应答与投递语义不变（未知仍 `550 5.1.1`、已知正常 `250`）；其它 IP 不受影响。
- 251/551 的语义是"地址改投"，**必须**在文本里携带新地址，客户端要能解析（RFC 5321 §4.2、§3.4）。本项目**不产生** 251/551（无内部转发），但客户端侧（出站）**必须**能解析。
- RCPT 参数字符集受扩展约束；客户端 **MUST NOT** 传服务端未通告的扩展参数（RFC 5321 §4.1.1.3 末段）。

**Rust 实现要点**

- 收件人列表用 `SmallVec<[Recipient; 16]>` 或 `Vec`，**硬上限 100**（§0.3），超限回 `452 4.5.3` 且**不回滚已有 RCPT**。
- 每个 RCPT 都要落"这条路失败的原因"（供 DATA 阶段统一决策：全部失败时的 `554 5.5.1`；部分失败仍可收）。
- 已 AUTH 的提交用户 `RCPT` 收件域必须是本地域或配置允许的中继域，否则 `550 5.7.1`（Submission profile，见 RFC 6409 §4.3）。
- 出站客户端侧实现要点：251/551 处理 → 用新地址重建 RCPT（限一次，防环）。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 2.4.1 | `MAIL FROM:<a@b.c>` → 2 个 RCPT（1 存在 1 不存在） | 分别 `250 2.1.5` 与 `550 5.1.1`；随后 `DATA` → `354` |
| 2.4.2 | 全部 RCPT 都 `550` 后 `DATA` | `554 5.5.1 No valid recipients`（不得 `354`） |
| 2.4.3 | 100 个合法 RCPT 后第 101 个 | `452 4.5.3`，前 100 个仍计入，`DATA` → `354` |
| 2.4.4 | `RCPT TO:<x@y.z> NOTIFY=BOGUS` | `501 5.5.4` |
| 2.4.5 | 已认证用户 `RCPT TO:<someone@foreign.example>`（无中继权限） | `550 5.7.1` |

### 2.5 DATA（含 BDAT 互斥，详见 §10.4）

**MUST/SHOULD 条目**

- DATA 无有效 RCPT 时 **MUST NOT** 回 `354`（应回 `503` 或 `554`）（RFC 5321 §4.3.2、RFC 2920 §3.2(3)）。
- 收完后 **MUST** 给"接受即全责"的 `250`，或明确 4yz/5yz；**不允许部分失败**（RFC 5321 §4.1.1.4）。
- 回 `250` = 承担投递/重试/退信责任（RFC 5321 §4.2.5）。
- 回 `4yz` = 服务端 **MUST NOT** 再尝试投递该消息（责任仍在客户端）（RFC 5321 §4.2.5）。
- 回 `5yz` = 服务端 **MUST NOT** 再尝试投递；客户端 **SHOULD** 不经用户复核不再重试同一服务器（RFC 5321 §4.2.5）。
- 接受邮件时 **MUST** 在正文首位插入 `Received:` 追溯头（RFC 5321 §4.1.1.4、§4.4）。
- 最终投递时 **MUST** 在正文首位插入 `Return-Path:`，保留 MAIL 的 reverse-path（RFC 5321 §4.4）。
- 已存在的 `Received:` **MUST NOT** 被修改或删除，也 **MUST NOT** 插到别的位置（RFC 5321 §4.4）。
- 消息内容 **MUST** 支持至少 64K octets（RFC 5321 §4.5.3.1.7）。
- `Received:` 的 `FOR` 子句**必须恰好一个** `<path>`（RFC 5321 §4.4）。
- 循环检测：`Received:` 超过阈值（**至少 100** 条）应拒绝（RFC 5321 §6.3）。

**Rust 实现要点**

- 数据管道：`socket → 行切分 → dot-unstuff → (raw_view for DKIM, normalized_view for store) → 流式写 spool 文件`。任何一步不得整封驻留内存（CONTRIBUTING.md §2）。
- spool 写入后立刻 `fsync` 再回 `250`（C7 崩溃安全）；回 250 前必须完成 `maildir/tmp` → `new` 的原子 rename（见存储文档，本文只要求"回 250 前数据已持久化"）。
- `Received:` 头构造（严格顺序）：`Received: from <ehlo> (<ip>) by <our-hostname> with <WITH> id <uuid> for <rcpt>; <date>`；
  基础类型 `SMTP`/`ESMTP`/`ESMTPS`/`ESMTPSA`/`ESMTPA` 见 RFC 3848 §1（TLS 用 `ESMTPS*`，认证用 `*A`）；UTF-8 变体 `UTF8SMTP`/`UTF8SMTPS`/`UTF8SMTPSA` 见 RFC 6531 §4.3；TLS 细节按 RFC 8314 §4.3 追加 `(version=... cipher=...)`。
  `date` 用 RFC 5322 §3.3 格式且**带数字时区偏移**（RFC 5321 §4.4 SHOULD）。
- 事务状态：`DATA` 结束后无论成功失败都清空 reverse-path/forward-path/buffers（§4.1.1.4）。
- 超时：数据块 180 s 无进展 → `421 4.4.2` 断开（§4.5.3.2.5 提供 3 分钟基线，服务端侧取同量级）。
- 收到 `DATA` 但此前有 `BDAT`：见 §10.4 的互斥规则（`503`）。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 2.5.1 | 完整事务（MAIL+RCPT+DATA+正文+`.`） | `354` → `250 2.0.0 Ok: queued as <id>`；落盘消息**第一行**是 `Return-Path:`，其后是 `Received:`，再其后是原有头（RFC 5321 §4.4：最终投递把 Return-Path 写正文首位，Received 由每个接收方 prepend） |
| 2.5.2 | `DATA` 后发 0 字节直接 `.` | `250`（允许空正文，但落盘必须补 `Received:`） |
| 2.5.3 | 已存在 101 条 `Received:` 的消息 | `554 5.4.6 Too many hops` |
| 2.5.4 | 收到 `250` 后立即 kill -9 进程，重启读 spool | 消息完整可投递，无半截文件（C7） |
| 2.5.5 | `Received` 头解析：断言 `from`/`by`/`with`/`id` 四子句齐全，`with` 值与连接是否 TLS/AUTH 一致 | 各 1 条断言 |

### 2.6 RSET / NOOP / HELP / QUIT / VRFY / EXPN

| 命令 | MUST/SHOULD | Rust 要点 | 验收断言 |
|---|---|---|---|
| `RSET` | 任何时候可用；清空事务但**保留** EHLO/AUTH/TLS 状态（RFC 5321 §4.1.1.5、§4.1.4） | 只清 `transaction`，不动 `session` | RSET 后 `RCPT` → `503`，`AUTH` 仍有效 |
| `NOOP` | 可带走任意参数并被忽略（RFC 5321 §4.1.1.9） | 不解析参数 | `NOOP abc` → `250 2.0.0` |
| `HELP` | 可带参数；`211`/`214` 均可（RFC 5321 §4.1.1.8） | 返回多行 214 | `HELP` → `214-` 多行，末尾 `214 ` 单行 |
| `QUIT` | 最后一条命令；**SHOULD** 即使未 EHLO 也可用（RFC 5321 §4.1.4） | flush 后优雅 close | `QUIT` → `221 2.0.0 Bye` 后 FIN |
| `VRFY` | 可以返回 `252`，避免泄露账号（RFC 5321 §3.5.3、§7.3） | 恒 `252 2.0.0 Cannot VRFY user, but will accept message` | `VRFY x` → `252`，不得 `250 <x@y>` |
| `EXPN` | 允许 `502`（RFC 5321 §4.1.1.7） | 恒 `502 5.5.1` | `EXPN list` → `502` |

**补充要点**

- `RSET` 在已 TLS/已 AUTH 连接上**不得**清除认证与加密状态（只有 EHLO/STARTTLS 会重置它们中的部分）。
- 未知命令：以 `X` 开头的私有命令**必须**回 `500`（RFC 5321 §4.1.5）；非 `X` 的未实现但已识别命令回 `502`，未识别回 `500`（RFC 5321 §4.2.4）。
- 协议错误累计上限（站点策略）：同一连接 ≥ 20 次语法错误/非法状态 → `421 4.7.0 Too many errors` 并 close（防止慢速暴力探测；此条非 RFC 强制，标注为 SHOULD 偏离）。

## 3. 命令-状态机（服务端完整图）

### 3.1 状态定义

| 状态 | 含义 | 已建立的上下文 |
|---|---|---|
| `S0_ACCEPT` | TCP 已建立，220 尚未发出 | 无 |
| `S1_GREETED` | 220 已发出，未 HELO/EHLO | 无 |
| `S2_HELO` | HELO 成功（RFC 821 能力） | `helo_name` |
| `S2_EHLO` | EHLO 成功 | `helo_name` + 扩展能力集 |
| `S3_TLS_NEG` | 已回 `220 Ready to start TLS`，等待/进行握手 | `tls_pending` |
| `S4_AUTH` | AUTH 交换中，等待客户端 Base64 应答 | `auth_mechanism`, `auth_round` |
| `S5_MAIL_OPEN` | MAIL 已接受，无有效 RCPT | `reverse_path`, mail 参数 |
| `S5_RCPT_OK` | 至少 1 个 RCPT 已接受 | + `recipients[]` |
| `S6_DATA` | 已回 354，正在读数据 | + `data_stream` |
| `S7_BDAT` | 已收到非 LAST 的 BDAT 块 | + `chunk_stream`, `bdat_count` |
| `S8_QUIT` | 已回 221，等待关闭 | — |

### 3.2 转移图（文本形式，`[命令] --应答--> 目标状态`）

```
                        ┌────────── TCP accept ──────────┐
                        ▼                                │
                    ┌────────┐  send 220 "hostname Service ready"
                    │S0_ACCEPT│──────────────┐
                    └────────┘              ▼
                                        ┌───────────┐
     ┌──────────────────────────────────│S1_GREETED │◄──────────────┐
     │                                  └───────────┘               │
     │  EHLO <domain>        -> 250-...(多行) -> S2_EHLO             │
     │  HELO <domain>        -> 250           -> S2_HELO             │
     │  EHLO/HELO 参数非法    -> 501 5.5.4     -> 原状态(不变)         │
     │  NOOP/RSET/HELP/VRFY/EXPN/QUIT 在 S1 也允许(§4.1.4)            │
     │                                                              │
     │                        ┌──────────────────────────────────────┘
     │                        ▼
     │                    ┌─────────┐    HELO 后无扩展能力
     ├───────────────────►│ S2_HELO │
     │                    └─────────┘
     │                        │
     │   ┌────────────────────┴──── EHLO 成功（清空全部状态，§4.1.4）
     │   ▼
     │ ┌─────────┐
     ├─│ S2_EHLO │
     │ └─────────┘
     │    │   │   │
     │    │   │   └── AUTH <mech> [初始应答]
     │    │   │        ├─ 未 TLS 且机制需加密层(未通告)   -> 504 5.5.4  -> S2_EHLO
     │    │   │        ├─ 机制不支持                    -> 504 5.5.4  -> S2_EHLO
     │    │   │        ├─ 需要多轮                       -> 334 -> S4_AUTH
     │    │   │        └─ 成功                          -> 235 2.7.0 -> S2_EHLO(已认证)
     │    │   │
     │    │   └── STARTTLS
     │    │        ├─ 已有 TLS/无 EHLO/事务中 -> 503 5.5.1 -> 原状态
     │    │        ├─ 临时不可用            -> 454 4.7.0 -> S2_EHLO
     │    │        └─ 允许                  -> 220 Ready to start TLS -> S3_TLS_NEG
     │    │                                     └─ 握手成功: 丢弃 EHLO/认证/事务全部状态
     │    │                                        -> S1_GREETED（客户端应重新 EHLO，§4.3）
     │    │
     │    └── MAIL FROM:<path> [params]
     │         ├─ 无 EHLO（S1/S2_HELO）且策略要求 EHLO -> 503 5.5.1
     │         ├─ 语法/参数错 -> 501/555 -> S2_EHLO
     │         ├─ SIZE 超限   -> 552 5.3.4 -> S2_EHLO
     │         └─ 接受        -> 250 2.1.0 -> S5_MAIL_OPEN
     │
     ▼
  ┌─────────────┐
  │S5_MAIL_OPEN │  RCPT TO:<path> [params]
  └─────────────┘    ├─ 收件人不存在        -> 550 5.1.1 -> 不变
        │            ├─ 语法错              -> 553 5.1.3 -> 不变
        │            ├─ 超过 100 个         -> 452 4.5.3 -> 不变
        │            ├─ 无中继权限          -> 550 5.7.1 -> 不变
        │            └─ 接受                -> 250 2.1.5 -> S5_RCPT_OK
        │  MAIL(事务中) -> 503 5.5.1         │  RSET/新 EHLO -> S2_EHLO / S2_HELO
        │  DATA(无RCPT) -> 503 5.5.1 / 554   │
        └──────────────┬────────────────────┘
                       ▼
                 ┌───────────┐
                 │S5_RCPT_OK │◄──────────────────────┐
                 └───────────┘                       │
                    │  │  │                          │
                    │  │  └── MAIL(事务中) -> 503 5.5.1
                    │  └───── RSET -> 250 -> S2_EHLO ; 新 EHLO -> S2_EHLO
                    │
                    ├── DATA
                    │    ├─ 有 ≥1 有效 RCPT -> 354 -> S6_DATA
                    │    └─ 无 -> 503/554 -> 不变
                    │
                    └── BDAT <n> [LAST]
                         ├─ 混用禁忌（已 DATA）-> 503 5.5.1
                         ├─ 长度与后续字节不符 -> 见 §10.4（回 500 并 close）
                         ├─ 非 LAST -> 250 2.0.0 块已接收 -> S7_BDAT
                         └─ LAST    -> 250 2.0.0 -> 事务结束 -> S2_EHLO

  ┌────────┐  读到 <CRLF>.<CRLF>
  │S6_DATA │──────────────┬─ 接受 -> 250 2.0.0 Ok: queued as <id> -> S2_EHLO
  └────────┘              ├─ 超限/失败 -> 552 5.3.4 / 554 5.6.0 -> S2_EHLO
                          └─ 处理超时 -> 421 4.4.2 -> S8_QUIT(close)
        │ BDAT（DATA 之后禁止）-> 503 5.5.1

  ┌────────┐  客户端发 未在允许表的命令/非法状态 -> 503 5.5.1，状态不变
  │S7_BDAT │  新 MAIL -> 503 ; RSET -> 250 且丢弃已收块 -> S2_EHLO
  └────────┘

  ┌─────────────┐  任何状态: QUIT -> 221 -> S8_QUIT(close)
  │S3_TLS_NEG   │  握手失败/超时 -> close（不发 SMTP 应答）
  └─────────────┘

  ┌────────┐
  │S8_QUIT │  flush 后 close(fd)；不再读取
  └────────┘
```

### 3.3 每状态允许的命令表（禁止组合一览）

| 状态 | 允许 | 其他命令一律 |
|---|---|---|
| `S0_ACCEPT` | （不应收到任何命令；收到了也 buffered 到 220 之后处理） | — |
| `S1_GREETED` | `EHLO` `HELO` `NOOP` `RSET` `HELP` `VRFY` `EXPN` `QUIT` | `503 5.5.1` 或 `500 5.5.1`（`STARTTLS`/`AUTH`/`MAIL` 需先 EHLO → `503`） |
| `S2_HELO` | 上表 + `MAIL`（若策略允许无扩展） | `501/503` |
| `S2_EHLO` | `EHLO` `HELO` `MAIL` `NOOP` `RSET` `HELP` `VRFY` `EXPN` `QUIT` `STARTTLS`（未 TLS） `AUTH`（策略允许时） | `503 5.5.1` |
| `S3_TLS_NEG` | 只接受 TLS 记录 | 明文命令 → close |
| `S4_AUTH` | 只接受 Base64 应答行或 `*`（取消 → `501`）（RFC 4954 §4） | 非 Base64 → `501 5.5.2`；超长 → `500 5.5.6` |
| `S5_MAIL_OPEN` | `RCPT` `RSET` `DATA`（无 RCPT → 拒） `NOOP` `QUIT` `BDAT` | `503 5.5.1` |
| `S5_RCPT_OK` | `RCPT` `RSET` `DATA` `BDAT` `NOOP` `QUIT` | `503 5.5.1` |
| `S6_DATA` | 仅数据行 + `<CRLF>.<CRLF>` | `503`（协议错位）；裸 `<LF>.<LF>` **不**结束 |
| `S7_BDAT` | `BDAT` `RSET` `QUIT` `NOOP` | `503 5.5.1`（`DATA` 与 `BDAT` 互斥） |
| `S8_QUIT` | 无 | 忽略并 close |

### 3.4 非法但必须"接受/容错"的边界（易实现错，逐条锁死）

| 场景 | 正确处理 | 错误做法 |
|---|---|---|
| 会话中第二次 EHLO | 接受，清空事务状态（RFC 5321 §4.1.4） | 回 503 |
| TLS 后再 EHLO | 必须接受并给出与明文时**可能不同**的能力集（RFC 3207 §4.2） | 沿用旧能力集 |
| 事务中 RSET 后重开事务 | 接受（新 MAIL） | 视为重复 MAIL 回 503 |
| `DATA` 之后、点之前收到 `QUIT` | 视为数据内容（`QUIT` 是正文） | 当成命令执行 |
| 消息正文里含 `MAIL FROM:` 行 | 视为正文 | 解析成命令（严重缺陷） |
| `AUTH` 成功后再 `AUTH` | `503`（RFC 4954 §4 明文 MUST reject） | 再次认证成功 |
| 事务中 `AUTH` | `503`（RFC 4954 §4 明文 MUST reject） | 允许 |
| 已 TLS 再 `STARTTLS` | `503 5.5.1`（RFC 3207 §4.2：双方都必须知道 TLS 已激活，且 EHLO 不得再通告 STARTTLS） | 二次握手 |
| `BDAT` 之后 `DATA` | `503 5.5.1` | 混用 |
| `DATA` 之后 `BDAT` | `503 5.5.1` | 混用 |
| `RSET` 于 `S7_BDAT` | `250`，丢弃已收块（RFC 3030 §2 事务可被 RSET 中止） | 保留块继续拼 |
| 流水线中 `DATA` 后紧跟正文 | 必须先回 354 再消费（RFC 2920 §3.1 "message content explicitly allowed to be the first command in a group"） | 把正文当命令 |

### 3.5 客户端（出站投递）状态机

```
IDLE ──(队列取件)──► RESOLVING ──(MX 排序)──► CONNECTING
                          │                       │
                          │ 无 MX / 永久错         │ TCP 建立
                          ▼                       ▼
                      BOUNCE                   GREETING ──(220)──► EHLO_SENT
                      (生成 DSN)                    │                  │
                          ▲                         │ 4xx/5xx/超时      │ 250 (读能力集)
                          │                         └──► RETRY        ▼
                          │                                        TLS_MAYBE
                          │                                    ├─ 通告 STARTTLS 且策略要求/允许
                          │                                    │    └─► STARTTLS_SENT ─(220)→ 握手
                          │                                    │         ├─ 成功 → EHLO_SENT(第二轮)
                          │                                    │         └─ 失败 → 策略判定(降级/重试/退信)
                          │                                    └─ 不需要 → AUTH_MAYBE
                          │
                          └── 5yz 且不可重试 ◄── MAIL/RCPT/DATA 各阶段
                                                     │
                                                  250(接受) → 从队列删除
                                                  4yz        → RETRY(退避)
                                                  5yz        → BOUNCE(该收件人) / 继续其他收件人
```

客户端必须遵守的硬规则：

- **每命令独立超时**，不得用"整个事务超时"（RFC 5321 §4.5.3.2 明文 MUST 用 per-command timeout）。
- 收到 `421` → 立刻按临时失败处理并关闭（RFC 5321 §3.8）。
- 同一目标多个收件人 **SHOULD** 用一条 `MAIL, RCPT…, DATA` 而不是多条事务（RFC 5321 §4.5.4.1）。
- 对 `MAIL` 的 5yz **MUST NOT** 缓存（RFC 5321 §4.5.4.1 明文）。
- 放弃重试（4–5 天）后 **MUST** 生成 DSN（RFC 5321 §4.5.4.1、§4.2.5）。

## 4. 应答码总表

### 4.1 格式规则

- 每条命令**恰好一个**应答（可多行）（RFC 5321 §4.2）。
- 单行：`3 位码 SP 文本 CRLF`；多行：`码 "-" [文本]` 若干行 + `码 SP [文本]` 结束行（RFC 5321 §4.2 的 `Reply-line` ABNF）。
- 客户端 **MUST** 只按应答码的第一位决策，**不得**按文本匹配（RFC 5321 §4.2 明文）；例外：220/221/251/421/551 的文本可被机器解析。
- 服务器 **MUST NOT** 发明首位不是 2/3/4/5 的码；客户端收到越界码 **SHOULD** 当致命错误（RFC 5321 §4.2）。
- 启用了 ENHANCEDSTATUSCODES 时，`x.y.z` 紧跟在应答码之后（RFC 2034 §4：`250 2.1.0 ...`）。

### 4.2 本项目应答码全表（触发条件 → 码 + 增强码）

| 码 | 增强码 | 含义 | 本项目的触发条件 | 连接 |
|---|---|---|---|---|
| 211 | 2.0.0 | 系统状态 / HELP 列表 | `HELP` 无参数（可选实现） | 保持 |
| 214 | 2.0.0 | HELP 文本 | `HELP <cmd>` | 保持 |
| 220 | 2.0.0 | 服务就绪 / STARTTLS 就绪 | 连接建立；`STARTTLS` 被接受 | 保持 |
| 221 | 2.0.0 | 关闭通道 | `QUIT` | close |
| 235 | 2.7.0 | 认证成功 | `AUTH` 完成（RFC 4954 §6） | 保持 |
| 250 | 2.0.0 / 2.1.0 / 2.1.5 | 完成 | `EHLO`/`MAIL`/`RCPT`/`RSET`/`NOOP`/`DATA` 成功 | 保持 |
| 251 | 2.1.5 | 非本地用户，将转发 | **本项目不产生**；出站客户端**必须**能解析 | 保持 |
| 252 | 2.0.0 | 无法 VRFY 但会尝试投递 | 所有 `VRFY`（**不用** `X.5.2`：RFC 3463 §3.6 的 X.5.2 严格含义是 "Syntax error"，语义不符；`2.0.0` 取 §3.1 的 "X.0.0 Other undefined Status"） | 保持 |
| 334 | 无（必须 Base64） | AUTH 挑战 | `AUTH PLAIN`/`LOGIN` 交互轮 | 保持 |
| 354 | 无 | 开始邮件输入 | `DATA` 在 ≥1 有效 RCPT 后 | 保持（转 S6） |
| 421 | 4.3.0 / 4.4.1 / 4.7.0 | 服务不可用，关闭通道 | 关停中、全局连接数超限（`4.3.0`）、单 IP 连接数超限（`4.7.0`，`[limits] max_connections_per_ip`，安全审计 M-2）、单连接缓冲超限、协议错误过多、数据块超时 | **close** |
| 450 | 4.2.0 / 4.7.1 | 邮箱暂不可用 / 临时策略限速 | 收件信箱被锁/临时满（交付暂存失败）；单 IP 未知收件人探测超阈值后窗口内的所有 `RCPT`（`4.7.1`，安全审计 M-3） | 保持 |
| 451 | 4.3.0 / 4.3.2 | 本地处理错误 | spool 写失败、内部错误（可重试） | 保持 |
| 452 | 4.5.3 / 4.3.1 / 4.2.2 | 存储/资源不足 | RCPT > 100（`4.5.3`）；spool 占用达到 `limits.max_spool_mib`（`4.3.1`，安全审计 M-8，`RCPT`/`DATA`/`DATA` 结束阶段）；收件信箱配额不足（`4.2.2`） | 保持 |
| 454 | 4.7.0 | 临时认证失败 / TLS 暂不可用 | `AUTH` 后端暂时不可用；`STARTTLS` 证书加载失败 | 保持 |
| 455 | 4.5.3 | 无法满足参数 | 扩展参数暂时无法处理（RFC 5321 §4.1.1.11） | 保持 |
| 500 | 5.5.1 / 5.5.2 / 5.5.6 | 语法错误/命令无法识别/行过长 | 未知命令、命令行 > 512、AUTH 应答行过长 | 保持 |
| 501 | 5.5.2 / 5.5.4 / 5.5.1 | 参数语法错误 | MAIL/RCPT/AUTH 参数非法、EHLO 参数非法、AUTH 取消 | 保持 |
| 502 | 5.5.1 | 未实现 | `EXPN`、未实现的已识别命令 | 保持 |
| 503 | 5.5.1 | 命令顺序错误 | 无 EHLO 时 MAIL、无 MAIL 时 RCPT、事务中 MAIL、认证后再 AUTH、DATA/BDAT 混用 | 保持 |
| 504 | 5.5.4 | 参数未实现 | 不支持的 AUTH 机制、EHLO 关键字不支持的参数 | 保持 |
| 530 | 5.7.0 | 需要认证 | 587 上未 AUTH 就 `MAIL`（RFC 4954 §6） | 保持 |
| 534 | 5.7.9 | 机制太弱 | 策略要求更强机制（RFC 4954 §6） | 保持 |
| 535 | 5.7.8 | 凭据无效 | 密码错/账号不存在（不区分，防枚举） | 保持 |
| 538 | 5.7.11 | 需要加密才能用该机制 | **不使用**：RFC 4954 §6 注明该码仅为历史保留，现代实现应在未加密时干脆不通告该机制；明文连接上发 `AUTH` 一律 `504 5.5.4` | 保持 |
| 550 | 5.1.1 / 5.7.1 / 5.6.0 / 5.7.23 | 动作未执行：邮箱不可用/策略拒绝/内容格式 | 收件人不存在（`5.1.1`）；无中继权限、DMARC p=reject、认证提交 `From` 头地址不属于该账号（`5.7.1`，安全审计 M-9）；认证提交 `From` 头缺失/重复/多地址/非法（`5.6.0`，M-9）；SPF fail（`5.7.23`，RFC 7372 §3 取代 RFC 7208 原建议的 5.7.1） | 保持 |
| 551 | 5.1.6 | 用户非本地，请试 <forward-path> | **本项目不产生**；客户端**必须**解析 | 保持 |
| 552 | 5.3.4 / 5.2.2 | 超出存储分配 | 消息超 `SIZE`、MAIL `SIZE=` 超限、信箱配额满 | 保持 |
| 553 | 5.1.3 | 邮箱名不允许 | mailbox 语法错（含非法字符/超长 local-part） | 保持 |
| 554 | 5.5.1 / 5.6.0 / 5.4.6 | 事务失败 / 无 SMTP 服务 | 无有效收件人、内容不可接受、Received 超过 100 跳 | 保持 |
| 555 | 5.5.4 | MAIL/RCPT 参数未识别 | 未知/未协商的 MAIL 或 RCPT 参数（RFC 5321 §4.1.1.11） | 保持 |

**出站客户端侧对每个码的处置表**（实现 `fn classify(reply) -> RetryPolicy`）：

| 码族 | 处置 |
|---|---|
| 2xx | 成功；`250` 后删除队列项 |
| 3xx 意外出现 | 协议错，`421`/其他按连接失败处理 |
| 4xx（含 421/450/451/452/454/455/4.7.x） | 临时失败 → 退避重试，**不**生成退信（除超过生命周期） |
| 5xx（500/501/502/503/504/550/551/552/553/554/555） | 永久失败 → 该收件人进 DSN（5yz 不重试） |
| `554` 于连接建立（问候后） | 视为该 host 不可用 → 尝试下一个 MX；全部失败则临时失败 |

### 4.3 ENHANCEDSTATUSCODES 线级要求

- EHLO 通告 `ENHANCEDSTATUSCODES`（无参数）。
- 启用后每个 2xx/4xx/5xx 应答 **MUST** 在应答码后带 `class.subject.detail`（3 段，禁止前导零）（RFC 3463 §2、RFC 2034 §4）。
- 3xx（334/354）**不带**增强码。
- **本扩展没有客户端协商机制**：服务器**无条件**在应答里带增强码，不论客户端是否 EHLO、是否认识该扩展（RFC 2034 §4 末段：必须附着，无论客户端是否用了 EHLO；§5 进一步说明本扩展故意不提供客户端请求机制）。
- **例外（必须精确）**：`220` 初始问候、以及对 `HELO`/`EHLO` 的应答**不带**增强码；`3xx`（`334`/`354`）也不带（RFC 2034 §4："all 2xx, 4xx, and 5xx response lines other than initial greeting and any response to HELO or EHLO"）。
- 多行应答**每一行**都要带同一个增强码（RFC 2034 §4），且 class 必须与主应答码一致（2xx→2.X.X 等）。
- 这与多数 ESMTP 扩展"先协商再改变行为"的模型不同，是实现时最容易搞反的一条。

## 5. 超时表

### 5.1 服务端（收信侧）

| 阶段 | 超时 | 触发后行为 | 依据 |
|---|---|---|---|
| 等 220 写出 | 30 s | close（不回码） | 实现保护 |
| 等首条命令（S1） | 300 s | `421 4.4.2` + close | RFC 5321 §4.5.3.2.7（SHOULD ≥5 分钟） |
| 会话空转（任何状态等命令） | 300 s | `421 4.4.2` + close | 同上 |
| 读单行 | 300 s | `421 4.4.2` + close | 同上（慢速攻击防护，CONTRIBUTING.md §2） |
| 数据块无进展 | 180 s | `421 4.4.2` + close | RFC 5321 §4.5.3.2.5 |
| DATA 结束到处理完成（内部） | 600 s | `421 4.4.2` + close（不落半截文件） | RFC 5321 §4.5.3.2.6 的 10 分钟下限 |
| TLS 握手 | 60 s | close（不发 SMTP 应答） | 实现保护 |
| AUTH 交换整轮 | 120 s | `454 4.7.0` | 实现保护 |
| 同一连接总时长 | 3600 s | `421 4.4.2` + close | 实现保护（防长期占用） |
| 等待配额/锁 | 30 s | `450 4.2.0` | 实现保护 |

- 超时值 **MUST** 可配置且不需重编译（RFC 5321 §4.5.3.2 明文 SHOULD）。
- 所有超时用 tokio `timeout` 包住**单次 IO**，禁止"整个会话一个超时"。

### 5.2 客户端（出站投递侧，RFC 5321 §4.5.3.2 的 SHOULD 下限）

| 阶段 | 最小超时 | 本项目取值 |
|---|---|---|
| 初始 220 | 300 s（§4.5.3.2.1） | 60 s（按 1C1G 场景收紧，需可配置） |
| MAIL 应答 | 300 s（§4.5.3.2.2） | 120 s |
| RCPT 应答 | 300 s（§4.5.3.2.3） | 120 s |
| DATA 的 354 | 120 s（§4.5.3.2.4） | 60 s |
| 每块数据传输 | 180 s（§4.5.3.2.5） | 120 s |
| DATA 结束后的 250 | 600 s（§4.5.3.2.6） | 600 s（**不得**缩短，否则重复投递） |
| 整体连接 | — | 900 s |
| 单域重试间隔 | ≥30 分钟（§4.5.4.1） | 见 `smtp-extensions.md` §8.4 |
| 放弃周期 | ≥4–5 天（§4.5.4.1） | 5 天（可配置） |

## 6. 信封语义与投递责任

### 6.1 信封 vs 头部（最容易混淆的地方）

**用途**：信封（MAIL/RCPT）决定"投给谁、退给谁"，头部（RFC 5322 `From`/`To`）只是内容。两者**必须**分开存储、分开决策。

**MUST/SHOULD 条目**

- 投递与退信**只看信封**；`From:`/`To:` 头不参与路由（RFC 5321 §3.3、§4.5.5）。
- 服务端**不得**用头部收件人个数做拒信依据（RFC 5321 §4.5.3.1.8）。
- 空 reverse-path `<>` 表示"不要对此邮件发退信"（RFC 5321 §4.5.5）。
- 中继/网关场景 **MUST NOT** 给空反向路径消息添加非空反向路径（RFC 5321 §4.5.5）。
- 最终投递 **MUST** 写 `Return-Path:`，值为信封 reverse-path（空则写 `<>`—即 `Return-Path: <>`）（RFC 5321 §4.4）。
- `Received:` **MUST** 由每个接收方 prepend（见 §2.5）。

**Rust 实现要点**

- 数据结构分离：`Envelope { reverse_path: Option<Mailbox>, recipients: Vec<Mailbox>, params }` 与 `Message { raw_bytes: SpoolFile, headers: LazyHeaderIndex }`。**禁止**从头部反推信封。
- `Return-Path` 只在"最终投递"（进入本机 mailbox）时写入，中继（转发出站）**不写**（RFC 5321 §4.4 明确"final delivery"语义）。
- 退信决策：`reverse_path == None` 时任何失败**只记审计**，绝不发 DSN（防 double-bounce，细节见 `smtp-extensions.md` §8.6）。
- 多收件人部分失败：对每个收件人独立产生 DSN，但**只发一封**聚合报告（RFC 3461 §5.2.8 的精神：一次投递尝试的多收件人状态放在同一 DSN 的多段 `message/delivery-status` 里；见 §10.8）。

**验收测试点**

| # | 场景 | 期望 |
|---|---|---|
| 6.1.1 | `MAIL FROM:<a@b.c>` + 头部 `From: other@x.y` 投递到本地 mailbox | mailbox 里 `Return-Path: <a@b.c>`（信封优先），`From:` 原样保留 |
| 6.1.2 | `MAIL FROM:<>` 的消息投递失败 | 不产生 DSN，只记审计日志 `bounce_suppressed` |
| 6.1.3 | 中继转发 `MAIL FROM:<>` 的消息 | 出站 MAIL 仍是 `MAIL FROM:<>`（不得改写） |
| 6.1.4 | 头部有 5 个 `To:` 但只有 1 个 RCPT | 正常接受，只投 1 个信箱 |

### 6.2 本地域、别名域与中继判定

- 本地域集合来自配置（`example.com`、`mail.example.com`，双域名 C2/O13）；RCPT 域名属于本地域集合 → 本地投递；否则必须是允许中继的已认证用户，否则 `550 5.7.1`（RFC 5321 §6.1、§7.9）。
- 中继判定**必须在 RCPT**做（此时才能返回 550），不得拖到 DATA（拖到 DATA 会消耗完信封内所有收件人的带宽）。
- 域名大小写：DNS 名不区分大小写（RFC 5321 §2.4），比较前小写归一。

## 7. 投递失败与重试（服务端责任边界）

**用途**：`250` 之后的失败由谁负责，是全项目 最容易被写错的语义（退信缺失与退信回环是这一语义最典型的失败模式）。

### 7.1 MUST/SHOULD 条目

- 回 `250` 后，服务端 **MUST** 负责：投递成功 / 临时失败按 §4.5.4 重试 / 永久失败或重试用尽时按 MAIL 的 reverse-path 发通知（RFC 5321 §4.2.5）。
- 回 `4yz` 后服务端 **MUST NOT** 再尝试投递该消息（RFC 5321 §4.2.5）。
- 回 `5yz` 后服务端 **MUST NOT** 再尝试投递；客户端 **SHOULD** 未经用户复核不再向同一服务器重试（RFC 5321 §4.2.5）。
- 队列策略中的每个动作都 **MUST** 有 per-command 超时（RFC 5321 §4.5.4）。
- 队列策略 **MUST NOT** 在任何情况下对错误消息再发错误消息（RFC 5321 §4.5.4 明文）。
- 失败延迟：`4xx` 的 DSN 只有 `NOTIFY=DELAY` 时才发（RFC 3461 §4.1）。
- 循环：`Received` 计数 ≥100 拒绝（RFC 5321 §6.3）。
- 队列策略 **MUST** 可配置（§4.5.4.1 明文 MUST configure）。

### 7.2 生命周期与状态（与 `smtp-extensions.md` §8.4 的队列设计对齐）

```
ACCEPTED(spool, 已回 250)
   │ 入队（持久化 + fsync）
   ▼
QUEUED ──(到重试时间)──► DELIVERING ──2xx──► DELIVERED(删除队列项)
   ▲                        │
   │                        ├─4xx → 重试计数+1 → QUEUED(下次时间=退避)
   │                        ├─5xx → BOUNCING（该收件人永不重试）
   │                        └─连接级失败 → QUEUED(尝试下一个 MX)
   │
   └──(超过 5 天 / 重试超过 N 次 / DELAY 阈值)──► BOUNCING
BOUNCING → 生成 DSN（空 reverse-path）→ 投递给原 reverse-path → 删除队列项
```

- 每个队列项必须持久化：`envelope`、`next_attempt_at`、`attempts`、`last_code`、`last_error`、`tls_state`、`dsn_params`、`created_at`。崩溃后靠它恢复（C7）。
- 每次状态迁移必须"先写 WAL/同目录 tmp+rename"再更新内存视图，禁止先回 250 后落盘。

### 7.3 验收测试点

| # | 场景 | 期望 |
|---|---|---|
| 7.3.1 | 本地投递到满配额信箱 | `452 4.3.1`（DATA 前）或 `250`+后续 DSN（取决于阶段，测试锁定一种） |
| 7.3.2 | 中继目标全 4xx 3 次后恢复 | 队列项存在，`attempts=3`，恢复后成功投递且**只**投一次 |
| 7.3.3 | 中继目标 5xx | 立即生成 DSN，`Status: 5.x.x`，不走重试 |
| 7.3.4 | 队列项处理中 kill -9 | 重启后队列项仍存在且 `attempts` 不丢（C7） |
| 7.3.5 | DSN 自身投递失败 | 不生成二级 DSN；写 `bounce_bounce` 审计并进 `postmaster` |

## 8. RFC 5322 消息格式（接收侧必须知道的部分）

**用途**：收信后要能解析头部以做 DKIM/SPF 对齐/DMARC/过滤器；解析器边界错了会导致崩溃或绕过安全检查。

### 8.1 MUST/SHOULD 条目

- 每行 **MUST** ≤ 998 字符，**SHOULD** ≤ 78（不含 CRLF）（RFC 5322 §2.1.1）。
- 头部与正文以**空行**分隔；头部是 `field-name ":" unstructured/structured`，名称 `field-name = 1*ftext`，`:` 前不得有空白（RFC 5322 §2.2、§3.6）。
- 折叠（folding）：`CRLF` 紧跟 WSP 表示续行；展开（unfolding）时**去掉** `CRLF`、**保留** WSP（RFC 5322 §2.2.3、§3.2.2）。
- `Date:` **MUST** 存在且格式符合 §3.3（`day, d month yyyy hh:mm:ss +zzzz`）；缺失/非法由 MSA 补（RFC 5322 §3.6.1）。
- `From:` **MUST** 恰好一个 mailbox（RFC 5322 §3.6.2）；`Sender:` 在多 From 时 **MUST** 出现。
- `Message-ID:` **SHOULD** 存在且全局唯一（`<id-left@id-right>`）（RFC 5322 §3.6.4）。
- `References:`/`In-Reply-To:` 中的 `msg-id` 语法（RFC 5322 §3.6.4）。
- 过时语法（§4）：**接收方 SHOULD 接受**（`obs-` 产生式），**生成方 MUST NOT 产生**。
- 头部字段名字符集受限（可打印 ASCII，`!`–`~`，无空格）（RFC 5322 §2.2、§3.6.1 的 `ftext`）。
- 消息总长 **MUST** ≥64K 可收（RFC 5321 §4.5.3.1.7）。

### 8.2 Rust 实现要点

- 头部索引**惰性**：只解析到空行为止，头字段用 `(name_range, value_range, line_ranges)` 存偏移，正文永不进内存（CONTRIBUTING.md §2）。
- 头字段总字节上限（防 DoS）：默认 **512 KiB**（与 `mail-security.md` §9.3 的 DKIM 头块上限、`smtp-extensions.md` §8.6 同值），超限 `552 5.3.4`（尺寸类系统限制用 `X.3.4 Message too big for system`，RFC 3463 §3.4；本项为工程护栏，非 RFC；DKIM 两遍扫描需要头块可驻留内存，512 KiB 是这两件事的唯一约束点）。
- 头字段数上限：默认 1000，超限同样处理（防 100 万个头的攻击）。
- 折叠展开必须在**偏移层**完成（`Cow<[u8]>`），不得复制整个头块；`Received` 链可能很长，只按需展开。
- 非法头（无冒号、名含空格、控制字符）→ **不拒信**，标记 `malformed_headers`，多余行视为正文首部（RFC 5322 §3.6 的容错取向 + §4 过时语法）。但在 MSA（587）上：缺失或非法的 `Date:` **MUST** 补（RFC 6409 §8.2）、缺失 `Message-ID:` **MUST** 补（§8.3）、需要时 **MUST** 补 `Sender:`（§8.1）；缺失 `From:` 属于地址语法强制项（RFC 6409 §5.1），本项目按 `550 5.6.0 Message missing From header` 拒绝提交（`550` 是 RFC 5321 §4.3.2 允许的 DATA 后策略拒绝码；与 `mail-security.md` §5.3 的重复 `From` 用同一码，不得凭空编造发件人）。
- `Date` 解析：接受 `+0000`/`-0800`/`GMT` 等；`obs-zone` 名称按 RFC 5322 §4.3 映射；无法解析则用接收时间并记 metric。
- 头字段名大小写不敏感比较（RFC 5322 §2.2 隐含 ASCII 不敏感比较惯例）。
- **认证提交的 `From` 归属校验（安全审计 M-9）**：在 587/465 及任何已 `AUTH` 的会话上，DATA 结束、投递/入队之前解析头 `From`：
  - 恰好一个 `From` 头、恰一个地址（`Display Name <addr>` / 裸 `addr` 均可，忽略注释）；缺失、重复 `From` 头、多地址、group 语法或畸形值 → `550 5.6.0`，不投递、不入队；
  - 若 `From` 地址域属于本地域（`server.domains`）或本平台自有域（BYOD），则该地址必须属于当前认证账号：主地址 `<账号>@<任一本地域>`、`allows_sender` 允许的地址、别名（local-part 解析回该账号）、附加登录名、或该账号已生效的自有域地址 `<账号>@<active 自有域>`；否则 `550 5.7.1`，不投递、不入队，日志 `event=submission_from_denied`；
  - 外部域（既非 `server.domains` 也非平台自有域）的 `From` 不做归属校验，避免误伤经本站提交的外部身份发信（入站 25 端口未认证邮件完全不受本项影响）；
  - 该校验独立于 `[mailauth]` 开关生效，只读 spool 文件头部前缀（≤ 512 KiB），不整封入内存。

### 8.3 验收测试点

| # | 输入 | 期望 |
|---|---|---|
| 8.3.1 | 单行 999 字符的头（无折叠） | 按 §1.3 的 DATA 行长策略处理；**不崩溃**，落盘保留原字节 |
| 8.3.2 | 折叠头 `Subject: a\r\n b\r\n` | 展开为 `a b` |
| 8.3.3 | `Subject:` 前有空格 `" Subject: x"` | 该行不是头字段 → 视为正文/畸形，标记，不拒信 |
| 8.3.4 | 1001 个头字段 | `552 5.3.4` |
| 8.3.5 | 缺失 `Date:` / `Message-ID:` 的消息经 587 提交 | 服务器补 `Date:`（RFC 6409 §8.2）与 `Message-ID:`（§8.3），落盘可见 |
| 8.3.8 | 缺失 `From:` 的消息经 587 提交 | `550 5.6.0`（RFC 6409 §5.1；不得编造发件人） |
| 8.3.6 | `Date: Mon, 01 Dec 2026 25:61:00 +0800`（非法） | 不崩溃；用接收时间替换并记 metric（587 上直接补） |
| 8.3.7 | 头含 NUL 字节 | 不崩溃；NUL 被替换/剥离并记 metric，消息仍可投递 |
| 8.3.9 | 认证提交（587/465）`From: other@example.com`（本域非本账号） | `550 5.7.1`，本地无新邮件、出站队列无新项 |
| 8.3.10 | 认证提交 `From: <本账号别名/附加登录名/@active 自有域地址>` | 放行（250） |
| 8.3.11 | 认证提交 `From: external@other.test`（外部域、MAIL FROM 是本账号） | 不拦截，正常投递/入队 |
| 8.3.12 | 认证提交多个 `From` 头 / 单头多地址 / 缺失 `From` | `550 5.6.0`，不投递 |
| 8.3.13 | 未认证 25 入站 `From: ceo@example.com` | 行为不变（继续按 SPF/DKIM/DMARC 策略处理） |

## 9. MIME（收信侧必须知道的部分：RFC 2045–2049 + 6532）

**用途**：收信侧**不需要**完整实现 MIME 渲染，但必须能安全地：定位头/正文、识别 `multipart` 边界、识别 `message/rfc822`、判断 CTE 合法性、处理 UTF-8 头（6532），并把这些信息交给过滤器/IMAP 层。

### 9.1 MUST/SHOULD 条目

- `MIME-Version: 1.0` 表示 MIME 消息（RFC 2045 §4）。
- `Content-Type` 缺省为 `text/plain; charset=us-ascii`（RFC 2045 §5.2）。
- `Content-Transfer-Encoding` 允许值：`7bit`/`8bit`/`binary`/`quoted-printable`/`base64`/`x-token`（RFC 2045 §6.1–§6.3）；收信侧遇到未知值 **MUST** 容忍（按 `7bit` 处理并标记）。
- 网络传输的 MIME 正文行 **MUST** ≤ 998 octets（RFC 2045 §2.7 "7bit Data"、§2.8 "8bit Data"；与 RFC 5322 §2.1.1 一致），QP 编码行 **MUST** ≤ 76 字符（RFC 2045 §6.7 rule 5），base64 **MUST** ≤ 76 字符（RFC 2045 §6.8）。
- `multipart` **MUST** 有 `boundary` 参数，边界行形式 `--<boundary>`，结束 `--<boundary>--`；边界 **MUST** 在行首且前一行是 CRLF；边界值长度上限 70 字符（RFC 2046 §5.1.1 及其后续段落）。
- 嵌套 multipart **MUST** 支持（深度上限自定，建议 20，防递归炸弹）。
- `message/rfc822` 内含完整消息（含自己的头），`message/global` 为 UTF-8 变体（RFC 6532 §3.7）。
- Encoded-word（RFC 2047）：只在 `*text` 字段允许处出现；每个 encoded-word ≤75 字符；相邻 encoded-word 之间 **MUST** 有空白；同一行 ≤76 字符（RFC 2047 §2、§5）。
- RFC 5322 头部可直接放 UTF-8（不做 encoded-word）当且仅当协商了 SMTPUTF8（RFC 6532 §3.1–§3.2）；收信侧 **MUST** 能解析 UTF-8 头（RFC 6532 §3）。
- 行长度限制在 UTF-8 下按 octets 计（RFC 6532 §3.4）。
- 8-bit 正文只有在协商 8BITMIME 时合法（RFC 6152 §2）；`binary` CTE 在 SMTP 上需 BINARYMIME（RFC 3030 §3），本项目不支持 BINARYMIME（见扩展文档判定）。

### 9.2 Rust 实现要点

- MIME 解析**零拷贝**：在 spool 文件上做 mmap 或 `BufReader` 流式扫描，边界匹配用 memchr 加速；只对外暴露 `PartView { headers: Range, body: Range, cte, ctype }`。
- 收信侧**不**做解码（base64/QP 解码由 IMAP 取信时按需做，或过滤器需要时流式做）；合法性检查只做"边界存在、CTE 已知、行宽/嵌套深度在限内"。
- 递归深度上限 20、单个 part 数上限 1000、boundary 长度上限 70；超限标记 `complex_mime` 并**不**拒信（避免合法但复杂的邮件被拒），但过滤器按"不可信"处理。
- CTE 非法（如 `Content-Transfer-Encoding: 8bit` 但未协商 8BITMIME 的消息）：**必须接受**（非拒信理由），标记 `cte_mismatch`。
- 头部 UTF-8：用 `encoding` crate 的"宽容解码"（非法序列替换 U+FFFD），不得 panic。

### 9.3 验收测试点

| # | 输入 | 期望 |
|---|---|---|
| 9.3.1 | `multipart/mixed` 2 个 part，边界正确 | 解析出 2 个 part（IMAP 层可见），无解码错误 |
| 9.3.2 | 缺失结束边界 `--b--` | 不崩溃；最后一个 part 按"到文件尾"处理，标记 `boundary_unterminated` |
| 9.3.3 | 20 层嵌套 multipart | 接受；第 21 层标记 `mime_depth_exceeded` 且停止下钻，不崩溃 |
| 9.3.4 | `boundary` 71 字符 | 接受但标记（RFC 2046 §5.1.1 长度约束），不拒信 |
| 9.3.5 | 头含 `=?utf-8?B?5L2g5aW9?=` | 解码为 `你好`（RFC 2047 §4.1） |
| 9.3.6 | 头含裸 UTF-8 且未协商 SMTPUTF8 | 接受并保留原字节（不破坏 8bit 数据），标记 `utf8_headers_without_smtputf8` |
| 9.3.7 | QP 行 77 字符 | 接受（只标记），因为收信侧不做规范化 |

## 10. ESMTP 扩展线级细节

> 判定（MVP? / 难度 / 客户端依赖 / 关键坑）见 `docs/protocols/smtp-extensions.md` §6。本节只写**线上字节级**行为。

### 10.1 RFC 1870 SIZE

**用途**：在传输前拒绝超大邮件，省带宽与磁盘。

**MUST/SHOULD**

- EHLO 通告 `SIZE` 且**后跟数字**表示服务端接受的最大值（RFC 1870 §4）。
- 超出 fixed maximum → `552`（RFC 1870 §4、§6.1(2)）；当前资源不足但以后可能 → `452`（§6.1(1)）。
- `MAIL FROM:<...> SIZE=<n>` 的 `n` 是 octets，含 CRLF，**不含**终止点与加倍的透明点（RFC 1870 §5）。
- 服务端**可以**接受实际大于声明值的消息（RFC 1870 §6.1 末段）；但若实际值大于**声明值**才可回 552，反之（实际小于声明）**不应**在 DATA 后回 552（RFC 1870 §6.3）。
- 服务端**可以**在 RCPT 阶段基于声明尺寸逐收件人返回 452/552（RFC 1870 §6.4）。
- 客户端 `MAIL` 收到 552 → 立即 RSET/QUIT 并判不可投递；收到 452 → RSET 后稍后重试（RFC 1870 §6.2）。

**Rust 实现要点**

- EHLO 输出 `SIZE {max_message_size}`，与真实上限**同一配置项**（禁止两处硬编码）。
- `MAIL` 的 `SIZE=` 只做**快速拒绝**；真实闸门在 DATA 流式计数（客户端可能撒谎）。
- 计数只累加 dot-unstuff 之后的 octets（含 CRLF），与 §1870 §5 一致；落盘 size = 同一计数（便于后续比对）。
- 逐收件人 SIZE 拒绝（配额）在 RCPT 做 → `452 4.2.2 Mailbox full` 或 `552 5.2.2`（配额满为永久，用 552）。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 10.1.1 | `EHLO` | 应答含 `250-SIZE 52428800`（数值 == 配置值） |
| 10.1.2 | `MAIL FROM:<a@b.c> SIZE=52428801` | `552 5.3.4`，状态回到 EHLO 后 |
| 10.1.3 | `MAIL FROM:<a@b.c> SIZE=100` 然后发 200 字节 | 接受（服务端可接受超声明），`250` |
| 10.1.4 | 发 60 MB（未声明 SIZE） | `552 5.3.4`；落盘目录无残留文件 |
| 10.1.5 | RCPT 到配额已满信箱 | `452 4.2.2`（临时）或 `552 5.2.2`（永久），测试锁定 |

### 10.2 RFC 6152 8BITMIME

**用途**：允许正文含 8-bit octets（MIME 直接携带非 ASCII），不必全部 QP/base64。

**MUST/SHOULD**

- EHLO 关键字 `8BITMIME`（无参数）（RFC 6152 §2(2)(3)）。
- `MAIL FROM:<...> BODY=7BIT|8BITMIME`，只能出现一次（RFC 6152 §3）。
- 该扩展**不解除**行长限制（仍 ≥1000 octets 的容忍度）（RFC 6152 §1 末段）。
- 客户端要用 8-bit 正文 **MUST** 先确认服务端通告 `8BITMIME`（RFC 6152 §3）。

**Rust 实现要点**

- 通告 `8BITMIME` 即表示"我接受 8-bit 正文"，实现上意味着：数据管道**禁止**任何会把第 8 位抹掉的转换（如 `String::from_utf8` 强转）；一律按字节流处理。
- `BODY=8BITMIME` 与 `BODY=7BIT` 只作记录与审计；**实际出现的 8-bit 字节不以 BODY 声明为准**（客户端可能撒谎）。声明 7BIT 但出现 8-bit 字节 → **接受**并记 `body_cte_mismatch`（不构成退信理由）。
- 与 SMTPUTF8 的联动：`BODY=8BITMIME` 只影响正文，不影响信封地址（那是 SMTPUTF8 的事）；两者可同时出现在一条 MAIL 上。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 10.2.1 | EHLO | 含 `250-8BITMIME` |
| 10.2.2 | `MAIL ... BODY=8BITMIME` + 正文含 `0xC3 0xA9` | `250`，落盘字节完全一致（无转码） |
| 10.2.3 | `MAIL ... BODY=BOGUS` | `501 5.5.4` |
| 10.2.4 | `MAIL ... BODY=7BIT` + 正文含 0x80 | 接受（不拒信），指标 `body_cte_mismatch` +1 |
| 10.2.5 | 正文行 1001 octets（8-bit） | 按 §1.3 行长策略，不因 8-bit 而额外放宽 |

### 10.3 RFC 6531 SMTPUTF8（+ RFC 6532 UTF-8 头）

**用途**：国际化的 envelope 与头部（`用户@例子.中国`）。

**MUST/SHOULD**

- 通告 `SMTPUTF8` 的服务端 **MUST** 准备好在任何 RFC 5321 允许 `<mailbox>` 的位置接受 UTF-8 字符串（RFC 6531 §3.2）。
- 需要在 DNS 查询的域名 **MUST** 按 IDNA 处理（转 A-label 或使用 Unicode-aware 解析器）（RFC 6531 §3.2）。
- 客户端需要 SMTPUTF8 能力时 **MUST** 在 MAIL 上带无值参数 `SMTPUTF8`；不需要时 **SHOULD NOT** 带（RFC 6531 §3.4）。
- 服务端拒绝"需要 ASCII 的 RCPT" → `553 5.6.7`；拒绝"需要 ASCII 的 MAIL" → `550 5.6.7`；DATA 后因 UTF-8 头拒信 → `554 5.6.9`（RFC 6531 §3.5）。
- 服务端 **SHOULD** 在 RCPT 阶段就发现"收件人无法接受国际化邮件"，而不是拖到 DATA 后（RFC 6531 §3.5 末段）。
- 通告 SMTPUTF8 且通告 DSN 的服务端 **MUST** 实现 RFC 6533（UTF-8 DSN）（RFC 6531 §3.2 末段）→ 本项目取舍：**要么同时实现 6533，要么对含 UTF-8 地址的场景禁用 DSN 参数**（见下）。
- RFC 6532：头部可直接 UTF-8；行长上限仍按 octets（RFC 6532 §3.2、§3.4）；`message/global` 类型（§3.7）。

**Rust 实现要点**

- 解析层区分两种模式：`Ascii`（默认）与 `Utf8`（MAIL 带 `SMTPUTF8`）。ASCII 模式下 mailbox 中出现 ≥0x80 字节 → `553 5.6.7`（RCPT）/`550 5.6.7`（MAIL）。
- 本地邮箱键的存储形式：以 **NFC 归一化后的 UTF-8** 作为 key，同时保存原始字节；比较用归一化形式（RFC 6532 §3.1 要求发送方使用 NFC，接收方需容忍非 NFC）。
- 域名侧：DNS 查询前统一转 punycode（`idna` crate），落库保留用户可见形式。
- **DSN×SMTPUTF8 的硬约束**：若实现 RFC 6533 暂缓，则当 envelope 含非 ASCII 且客户端请求了 `NOTIFY`/`RET` 时，**必须**按 §10.8 拒绝该 DSN 参数（`555 5.5.4`）而不是产出不合规 DSN；在 `docs/internal/open-questions.md` 记录该取舍。此为已知合规缺口，编码时必须显式处理，不能沉默。
- 不得把 UTF-8 地址做 punycode 化后**改写** envelope（那会破坏对齐/DKIM/DMARC 的 From 一致性校验）；改写只允许在 MSA 侧按 RFC 6409 §8 做且要审计。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 10.3.1 | EHLO | 含 `250-SMTPUTF8` |
| 10.3.2 | `MAIL FROM:<用户@例子.中国> SMTPUTF8` | `250` |
| 10.3.3 | `MAIL FROM:<用户@例子.中国>`（不带 SMTPUTF8，但服务端支持） | `550 5.6.7`（RFC 6531 §3.5） |
| 10.3.4 | `RCPT TO:<用户@local.example>`（ASCII 模式） | `553 5.6.7` 或按 §3.5 选 553；测试锁定 |
| 10.3.5 | SMTPUTF8 模式 + `RCPT ... NOTIFY=FAILURE`（若 6533 未实现） | `555 5.5.4`（显式拒绝，不产出不合规 DSN） |
| 10.3.6 | 头部含裸 UTF-8 + SMTPUTF8 | 接受，落盘原字节，`Received` 的 `with` 用 `UTF8SMTP*`（RFC 6531 §4.3） |

### 10.4 RFC 2920 PIPELINING + RFC 3030 CHUNKING/BDAT

#### 10.4.1 PIPELINING

**MUST/SHOULD（客户端）**

- 可出现在流水线组内任意位置：`RSET`、`MAIL`、`SEND/SOML/SAML`、`RCPT`（RFC 2920 §3.1）。
- 只能出现在组**最后**：`EHLO`、`DATA`、`VRFY`、`EXPN`、`TURN`、`QUIT`、`NOOP`（RFC 2920 §3.1 明文列举），以及**其他扩展新增命令**（`AUTH`、`STARTTLS` 均属此类 → 必须组尾）（RFC 2920 §3.1 第 3 段；RFC 3207 §4 明文 STARTTLS 必须组尾）。
- **`BDAT` 例外**：RFC 3030 §4.2 的示例明确展示了"连发 `BDAT n` + 数据 + `BDAT m` + 数据 + `BDAT 0 LAST`"的流水线用法，服务端在收满每块后逐个应答。因此本项目**必须支持** BDAT 流水线，且失败后必须把管道中后续 BDAT 块读完丢弃再回错误（RFC 3030 §2）。
- 数据正文**可以**作为一组的第一个"命令"（即上一封的正文末尾与下一封的 `RSET/MAIL` 可同组）（RFC 2920 §3.1）。
- 客户端 **MUST** 检查组内每个应答；**MUST** 用"应答计数"与"已发命令数"对齐；**MUST** 支持多行应答；**MUST NOT** 用应答码值或文本匹配来对齐（RFC 2920 §3.1）。
- 非阻塞实现可直接处理；阻塞实现 **MUST** 检查 TCP 窗口，保证整组命令一次放得进（通常 4K）（RFC 2920 §3.1）。

**MUST/SHOULD（服务端，RFC 2920 §3.2 十条）**

1. **MUST** 按收到顺序应答；
2. **SHOULD** 把 `RSET/MAIL/SEND/SOML/SAML/RCPT` 的应答缓冲后一次发出；
3. **SHOULD** 当且仅当已有 ≥1 有效 RCPT 时对 `DATA` 回正应答；
4. **MUST NOT** 在"对无有效 RCPT 的 DATA 回了正应答且随后收到空消息"后给任何人发邮件；
5. **MUST NOT** 缓冲 `EHLO/DATA/VRFY/EXPN/TURN/QUIT/NOOP` 的应答；
6. **MUST NOT** 缓冲未识别命令的应答；
7. **MUST** 在本地 TCP 输入缓冲读空时立即 flush 所有待发应答；
8. **MUST NOT** 对尚未收到的命令做假设；
9. **MUST NOT** 在任何情况下 flush 或丢弃 TCP 输入缓冲（**这条最容易写错**：读多了不能丢）；
10. **SHOULD** 在应答文本中体现它对应哪条命令。

**Rust 实现要点（服务端）**

- 结构：`read → parse one command → push reply to out_buf → 若 input_buf 空则 flush`。用 `tokio::io::BufReader` 的 `read_until` 循环 + `out_buf: Vec<u8>`，在"下一次 `read_until` 会阻塞"之前 flush。
- 实现要点 9 的具体做法：**永不**在状态机拒绝时丢弃已读入的字节；拒绝只影响当前命令，已读数据留在缓冲里继续解析。
- 读缓冲上限 64 KiB：超限说明客户端在灌流水线而服务端处理不过来 → 停止读（自然背压），不得丢数据。
- 应答缓冲上限 64 KiB：超限立即 flush。
- `DATA` 前的 flush 必须无条件（第 5 条），因为之后是原始数据流。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 10.4.1 | 一次写入 `EHLO x\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<c@d.e>\r\nDATA\r\n` | 依次 4 个应答（250… / 250 / 250 / 354），顺序与命令一致 |
| 10.4.2 | 一次写入 `EHLO x\r\nMAIL FROM:<a@b.c>\r\nDATA\r\n`（无 RCPT） | 末尾 `503 5.5.1` 或 `554 5.5.1`，**不得** `354` |
| 10.4.3 | 组内 `RCPT TO:<nonexist@local>` ×3 后 `DATA` | 3×`550`，然后 `554 5.5.1`（RFC 2920 §3.2(3)） |
| 10.4.4 | 一次写入 100 条 `RCPT` | 100 条应答全部返回且顺序正确，无丢字节（第 9 条） |
| 10.4.5 | `NOOP` 与 `MAIL` 同组 | `NOOP` 必须组尾语义被违反时不得死锁；服务端仍按序应答，不得挂起 |

#### 10.4.2 CHUNKING / BDAT（RFC 3030）

**MUST/SHOULD**

- EHLO 关键字 `CHUNKING`；动词 `BDAT SP chunk-size [SP LAST]`（RFC 3030 §2(2)(3)）。
- 数据紧跟在 BDAT 行的 `<CRLF>` 之后，服务端读满 `chunk-size` octets 后回 `250`（RFC 3030 §2）。
- 每个成功块 **MUST** 回 `250`；失败时**MUST** 先接受并丢弃该块数据再回 4xx/5xx（RFC 3030 §2）。
- `BDAT LAST` 之后再来 `BDAT` **MUST** 回 `503`，且状态不确定，**必须** `RSET` 才能继续（RFC 3030 §2）。
- `LAST` 块的 `chunk-size` 可以为 0（空消息）（RFC 3030 §2）。
- `DATA` 与 `BDAT` **MUST NOT** 在同一事务混用；`BDAT` 之后 `DATA` → `503`，`RSET` 后继续（RFC 3030 §2）。
- 服务端 **MUST** 继续支持普通 `DATA`（RFC 3030 §2(5)）。
- 支持 PIPELINING 时，失败 BDAT 之后**仍在管道里**的块 **MUST** 被接受并丢弃（RFC 3030 §2）。

**Rust 实现要点**

- 状态机多一个 `S7_BDAT`；每个块读满 `n` octets（`read_exact` 语义，禁止按行读），块数据直接流式进同一个 spool 文件。
- `chunk-size` 累计计数与 `max_message_size` 联动：超限 → 继续读满当前块再回 `552`（RFC 3030 要求先收后报），后续块进 drain。
- `BDAT 0 LAST` 必须产生"空正文"消息并正常落盘（含 `Received`）。
- **计数错误防护**：`chunk-size` > 剩余上限 + 缓冲（客户端撒谎）时，按协议**必须**读完指定 octets 才能同步；因此对 `chunk-size` 设硬上限（默认 100 MiB），超限直接 `500 5.5.2` + close（无法安全同步时的唯一选择，记日志）。
- `BDAT` 之后收到的命令若是 `RSET`：丢弃已收块，回 `250`。
- **禁止**：把 `BDAT` 当 `DATA` 处理（`BDAT` 数据**不做** dot-unstuffing！RFC 3030 是二进制通道；`BINARYMIME` 才需要绝对二进制，但 `CHUNKING` + `BODY=7BIT` 时正文仍需以 CRLF 行尾传输）。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 10.4.6 | `BDAT 10\r\n` + 10 字节 + `BDAT 0 LAST\r\n` | 两次 `250`，落盘消息为前 10 字节 + `Received` |
| 10.4.7 | `BDAT 10 LAST\r\n` + 10 字节 | `250 2.0.0`，事务结束 |
| 10.4.8 | `BDAT 10` 后 `DATA` | `503 5.5.1`，`RSET` 后可重新 `MAIL` |
| 10.4.9 | `BDAT LAST` 后再 `BDAT 5` | `503 5.5.1` |
| 10.4.10 | `BDAT 10` 但只发 5 字节再发 `NOOP\r\n` | 按块读满语义：`NOOP\r\n` 的前 5 字节被当数据，之后解析出错 → `500`；**不得**把它当命令 |
| 10.4.11 | `BDAT 107374183`（>100 MiB） | `500 5.5.2` 后 close（无法安全同步） |
| 10.4.12 | `BDAT 0 LAST` 只此一块 | `250`，空正文消息成功入队 |
| 10.4.13 | 同会话：事务 A 用 `DATA`，事务 B 用 `BDAT` | 都成功（RFC 3030 §2 允许同会话不同事务） |

### 10.5 RFC 3207 STARTTLS

**用途**：25/587 上把明文连接升级为 TLS（nginx 不参与这两条连接）。

**MUST/SHOULD**

- EHLO 通告 `STARTTLS`（无参数）；**TLS 建立后 MUST NOT** 再通告（RFC 3207 §4.2 末段）。
- `STARTTLS` 应答：`220 Ready to start TLS` / `501`（带参数）/ `454`（临时不可用）（RFC 3207 §4）。
- 握手完成后协议**重置到初始状态**；服务端 **MUST** 丢弃所有非 TLS 协商得来的知识（含 EHLO 参数）；客户端 **SHOULD** 重新 EHLO（RFC 3207 §4.2）。
- 双方 **MUST** 知道 TLS 是否激活；已激活时 **MUST NOT** 再发起 STARTTLS（RFC 3207 §4.2）。
- 公网 25 端口 **MUST NOT** 要求 TLS 才能本地投递（RFC 3207 §4）。
- 非公网服务器**可以**要求 TLS 才能收任何命令，此时除 `NOOP/EHLO/STARTTLS/QUIT` 外 **SHOULD** 回 `530`，带增强码时 **SHOULD** 用 `5.7.0`（RFC 3207 §4）。
- TLS 后服务端可判定"安全级别不足"，此时对除 `QUIT` 外所有命令回 `554`（RFC 3207 §4.1）。
- PIPELINING 时 `STARTTLS` **MUST** 是组内最后一条（RFC 3207 §4 末句）。

**Rust 实现要点**

- 状态迁移必须**物理丢弃**前一状态：`SessionState::reset_for_tls()` 把 `helo_name`、`capabilities`、`authenticated_user`、`transaction` 全部置空；**不是**"标记失效"，而是重建结构体（防漏）。
- 握手用 `tokio_rustls::TlsAcceptor`，握手期间读到的明文一律丢弃（RFC 3207 §4.2 的"协议重置"）；替换 io 层后重新进入 `S1_GREETED`，**不重发 220**。
- 证书/私钥热加载失败 → `454 4.7.0`（不 close）。
- 握手超时 60 s → close。
- 465（nginx 终结）路径**不经过**这个逻辑：后端连接按 `tls_terminated_upstream` 直接构造 `TlsState::Terminated`，但仍要产出等价的 `ESMTPS*` Received 记录与"AUTH 可用"判定。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 10.5.1 | 明文 EHLO | 含 `250-STARTTLS` |
| 10.5.2 | `STARTTLS x` | `501 5.5.4` |
| 10.5.3 | `STARTTLS` → `220 Ready to start TLS` → 握手 → `EHLO x` | 第二次 EHLO 按 TLS 状态给出能力（含 AUTH、**不含** STARTTLS） |
| 10.5.4 | 握手后直接发 `MAIL FROM:<a@b.c>`（未重新 EHLO） | `503 5.5.1`（状态已重置） |
| 10.5.5 | 握手成功后 `STARTTLS` | `503 5.5.1`（已 TLS） |
| 10.5.6 | 明文 `EHLO` 后 `AUTH PLAIN ...`（587，未 TLS） | `504 5.5.4`（机制因缺加密层而不可用，RFC 4954 §4；**不得**用 538） |
| 10.5.7 | 明文发送 `MAIL` 前握手字节（非法） | close，不得产生未定义应答 |

### 10.6 RFC 4954 AUTH

**用途**：587（及 465）提交认证。

**MUST/SHOULD**

- `AUTH SP mechanism [SP initial-response]`；成功后同会话**再 AUTH MUST** 回 `503`；事务中 `AUTH MUST` 回 `503`（RFC 4954 §4 明文）。
- 机制不支持 → `504 5.5.4`；初始应答非法/超长 → `501 5.5.2`；`*` 取消 → `501`（RFC 4954 §4）。
- 服务端挑战是 `334 ` + 纯 Base64（**不得**夹杂其他文本）（RFC 4954 §4）；空挑战为 `"334 "`（带一个空格）。
- 零长度初始应答用单个 `=` 表示（RFC 4954 §4）。
- 状态码：`235 2.7.0` 成功、`432 4.7.12`、`454 4.7.0`、`534 5.7.9`、`535 5.7.8`、`500 5.5.6`、`530 5.7.0`（均见 RFC 4954 §6）。**`538 5.7.11` 不使用**：RFC 4954 §6 注明它只为历史保留，现代实现应当在条件不满足时直接不通告该机制；未加密时的 `AUTH` 按 §4 回 `504 5.5.4`（机制无效，包括需要加密层）。
- `MAIL FROM:<> AUTH=<address>` 用于转发场景声明身份（RFC 4954 §5）。
- 认证成功后 `Received` 的 `with` 用 `ESMTPA`/`ESMTPSA`（RFC 4954 §7）。
- PLAIN over TLS 有额外要求（RFC 4954 §14）：仅允许在 TLS 上做 PLAIN（本项目据此**不**在明文连接上通告 PLAIN/LOGIN）。

**Rust 实现要点**

- 机制白名单：`PLAIN`、`LOGIN`；**不实现** `CRAM-MD5`（需要明文等价值存储或明文口令；argon2id 存储无法支持），`EXTERNAL`/`XOAUTH2` 非 MVP。
- 密码校验走 `spawn_blocking`（argon2 是 CPU 密集），每连接认证尝试上限 3 次，失败计数按（账号, IP）双维度，超限 `535` 但**照样**耗固定时间（防时序枚举）。
- 账号不存在与密码错误**统一**回 `535 5.7.8`（不区分，防枚举）。
- `EHLO` 里 `AUTH` 只通告"当前条件下允许的机制"：明文连接 → **完全不通告 AUTH 行**（RFC 4954 §6 对 538 的说明：现代实现 SHOULD NOT 通告因缺加密而不允许的机制）；已 TLS/已终结 TLS → `250-AUTH PLAIN LOGIN`。
- 认证状态保存在 `session.authenticated`，`RSET` **不清除**，`STARTTLS` **清除**（因为重置到初始状态）。
- `AUTH=` 参数（MAIL）需记录：与已认证身份不同时必须审计（防伪冒），并按 RFC 4954 §5 语义在转发时保留。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 10.6.1 | 587 明文 EHLO | **不含** `AUTH` 关键字 |
| 10.6.2 | 587 TLS 后 EHLO | 含 `250-AUTH PLAIN LOGIN` |
| 10.6.3 | `AUTH LOGIN` → `334 VXNlcm5hbWU6` → base64(user) → `334 UGFzc3dvcmQ6` → base64(pass) | `235 2.7.0` |
| 10.6.4 | `AUTH PLAIN <bad base64>` | `501 5.5.2` |
| 10.6.5 | 连续 4 次错误密码 | 前 3 次 `535 5.7.8`，第 4 次仍 `535`（或按策略 `454 4.7.0` 限速），连接不崩 |
| 10.6.6 | 成功后再 `AUTH PLAIN ...` | `503 5.5.1` |
| 10.6.7 | `MAIL` → `AUTH PLAIN ...` | `503 5.5.1` |
| 10.6.8 | `AUTH XOAUTH2` | `504 5.5.4` |
| 10.6.9 | `AUTH PLAIN` 后直接发密码行（无 334） | 必须工作（内联初始应答），`235` |
| 10.6.10 | 认证成功消息的 `Received` 的 `with` | `ESMTPSA`（TLS 且认证） |

### 10.7 ENHANCEDSTATUSCODES

见 §4.3。补充：本项目的**所有** 2xx/4xx/5xx 应答必须在通告后带增强码，且映射表集中在一处（`enum SmtpError -> (code, enhanced)`），禁止在 handler 里手写字符串。

### 10.8 RFC 3461 / 3463 DSN

**用途**：让发送方精确知道每个收件人的投递结果、避免整封退信。

**MUST/SHOULD**

- EHLO 关键字 `DSN`（RFC 3461 §3）。
- `MAIL FROM:<...> RET=FULL|HDRS`、`ENVID=<xtext>`；`RCPT TO:<...> NOTIFY=NEVER|SUCCESS,FAILURE,DELAY`、`ORCPT=<addr-type>;<xtext>`（RFC 3461 §4.1、§4.2、§4.3、§4.4）。
- `NOTIFY` 多值用逗号分隔，`NEVER` **MUST** 单独出现（RFC 3461 §4.1）。
- 未提供 `NOTIFY` 时**可**解释为 `FAILURE` 或 `FAILURE,DELAY`（RFC 3461 §4.1 末段）。
- `ORCPT` 初次提交时值 **MUST** 与原 RCPT 地址相同（xtext 编码后），整参数 ≤500 字符（RFC 3461 §4.2）。
- `ORCPT`/`ENVID` 的值用 xtext 编码：`!`–`~` 除 `+` `=` 外可原样，其余 `+HH`（大写十六进制）（RFC 3461 §4 的 xtext 定义）。
- 增强码格式 `class.subject.detail`（RFC 3463 §2），类：2 成功 / 4 持久临时失败 / 5 永久失败（RFC 3463 §2）。
- DSN 消息结构：`multipart/report; report-type=delivery-status`，第 1 段人类可读，第 2 段 `message/delivery-status`，第 3 段（可选）`message/rfc822`（原邮件头或全文，取决于 `RET`）（RFC 3462 §1、RFC 3461 §6.2）。
- `message/delivery-status` 的 per-message 字段：`Reporting-MTA`、`Original-Envelope-Id`（来自 ENVID）；per-recipient 字段：`Original-Recipient`（来自 ORCPT）、`Final-Recipient`、`Action`（failed/delayed/delivered/relayed/expanded）、`Status`、`Diagnostic-Code`、`Remote-MTA`、`Last-Attempt-Date`（RFC 3461 §6.3）。
- DSN 的 SMTP envelope：`MAIL FROM:<>`，收件人为原 reverse-path（RFC 3461 §6.1）。

**Rust 实现要点**

- DSN 参数在 **MAIL/RCPT 解析阶段**就存进 `Envelope.dsn`；**不得**在生成退信时再回头解析原始命令行。
- `Parse xtext` / `Encode xtext` 一对函数，单测覆盖 `+`/`=`/空格/非 ASCII。
- **DSN 生成必须流式**：原邮件可能 50MB，`RET=FULL` 时不能整封载入 → 生成时用 `message/rfc822` 段直接引用 spool 文件（流式拷贝），`RET=HDRS` 时只拷贝头部。
- 一封可聚合：同一投递尝试的多个收件人放同一 DSN 的多个 per-recipient 段（RFC 3461 §5.2.8 精神）。
- 空 `NOTIFY=NEVER` → 任何情况不发 DSN（但若 envelope reverse-path 非空且最终失败，**仍然**要发**投递状态**吗？不：`NEVER` 就是不发；但失败必须记审计）。
- 增强码映射表集中维护（与 §4.2 表同源）。

**验收测试点**

| # | 输入 | 期望 |
|---|---|---|
| 10.8.1 | EHLO | 含 `250-DSN` |
| 10.8.2 | `RCPT TO:<x@local> NOTIFY=NEVER,SUCCESS` | `501 5.5.4`（NEVER 必须单独） |
| 10.8.3 | `RCPT TO:<x@local> NOTIFY=SUCCESS`，投递成功 | 生成 success DSN（`Action: delivered`） |
| 10.8.4 | `MAIL ... RET=HDRS` 投递失败 | DSN 第 3 段只含原邮件头 |
| 10.8.5 | `ORCPT=rfc822;user+40example.com`（非法 hex 小写） | `501 5.5.4`（xtext hexchar 必须大写） |
| 10.8.6 | 多收件人（1 成 1 败） | 一封 DSN，2 段 per-recipient，`Status` 分别为 2.x.x / 5.1.1 |
| 10.8.7 | DSN 消息的 envelope | `MAIL FROM:<>`，`RCPT TO:<原 reverse-path>` |
| 10.8.8 | `NOTIFY=NEVER` + 最终失败 | **无** DSN 发出，审计日志有记录 |

## 11. 并发与背压

**用途**：单机 1C1G、内存随连接数近似线性（空载约 27 MB + 每连接约 28 KiB，README C1 / [内存预算](../architecture/memory-budget.md)）。SMTP 是"外部可无限灌入"的入口，必须每一层都有界。

### 11.1 分层上限（全部必须可配置，且启动时校验）

| 层 | 参数 | 默认值 | 超限行为 |
|---|---|---|---|
| TCP accept | `max_connections`（全局） | 2048（配置默认） | 立刻 `421 4.3.0` 后 close（不排队） |
| TCP accept | `max_connections_per_ip`（每监听器独立计数） | 64（配置默认，1..=`max_connections`） | 立刻 `421 4.7.0` 后 close（不排队）；连接结束（含握手失败/panic）释放计数（安全审计 M-2） |
| 每连接 | 读缓冲 | 64 KiB | 停止读（自然背压），不丢数据（RFC 2920 §3.2(9)） |
| 每连接 | 应答缓冲 | 64 KiB | 先 flush 再继续 |
| 每连接 | 总内存预算（按阶段） | 空闲 16 KiB / 命令 64 KiB / DATA 1 MiB（含 512 KiB 头块） | 超阶段上限 `421 4.3.0` + close |
| 每连接 | 数据区单行 | 1000 octets（容忍到 1000） | 见 §1.3 |
| 事务 | 收件人 | 100 | `452 4.5.3` |
| 事务 | 消息大小 | 50 MiB | `552 5.3.4` |
| 并发 DATA 写盘 | `max_inflight_data` | 16 | 新连接在 EHLO 后排队（有界队列 32，满了 `421 4.3.0`） |
| 投递 worker | `delivery_workers` | 4 | 队列有界 |
| 出站队列 + spool 磁盘 | `max_queue_items` / `max_spool_mib` | 100000 / 2048 MiB（2 GiB） | spool 目录占用（queue/deferred/active/failed/tmp）达到 `max_spool_mib` 时，`RCPT`/`DATA` 回 `452 4.3.1` 临时失败（对端稍后重试）；`DATA` 结束入队前再检查一次，超限删临时文件并回 `452 4.3.1`（安全审计 M-8） |
| DNS 并发 | 专用线程池 `spawn_blocking` 上限 | 8 | 排队，超时按临时失败 |
| 审计/指标 | 有界 channel + 丢弃计数 | 8192 | 丢弃并计数，**不得**阻塞协议路径 |

### 11.2 必须遵守的结构性规则

- **禁止** `unbounded_channel`（CONTRIBUTING.md §2）：所有 `mpsc`/`watch` 必须有容量，写侧用 `send().await` 形成背压。
- **禁止** 每连接独立 `spawn` 无上限：accept 循环用 `Semaphore` 持有 permit，permit 随连接生命周期释放。
- 数据落盘：流式写，单块 64 KiB；禁止 `read_to_end`。
- 慢速攻击（slowloris）：靠 §5.1 的 per-IO 超时杀死，不靠全局队列。
- 公平性：`max_connections_per_ip` + `421` 拒绝，防止单 IP 占满。
- 关停流程：收到 SIGTERM → 停止 accept → 对空闲/事务中连接发 `421 4.3.1 Service shutting down` → 等待 ≤30 s → 强制 close；未完成事务（已回 354 未收完）视为失败，**不得**回 250。
- 所有上限变化必须进 `docs/architecture/memory-budget.md` 并跑内存基线（CONTRIBUTING.md §2）。

### 11.3 验收测试点

| # | 场景 | 期望 |
|---|---|---|
| 11.1 | 2001 个空闲连接（`ulimit` 内） | 第 2001 个收到 `421 4.3.0` 并 close；进程 RSS 增量 < 20 MiB |
| 11.2 | 单 IP 开 `max_connections_per_ip + 1`（默认 65）个连接 | 第 65 个 `421 4.7.0 Too many connections from this IP`；其它 IP 不受影响；关闭后恢复 |
| 11.3 | 16 个连接同时灌 10MB 正文 | 全部完成，无 OOM；RSS 增量远小于邮件总量——流式处理，实测 16 × 10 MiB 在飞峰值 42.9 MiB（C1） |
| 11.4 | 一个客户端只发 `"A"` 不换行 | 300 s 后 `421 4.4.2` 断开 |
| 11.5 | 事务进行中 SIGTERM | 连接收到 `421 4.3.1`，未落半截邮件 |
| 11.6 | 出站队列灌满 10000 条 | 新入队被拒并生成 DSN（不静默丢件） |

## 12. 验收测试点总表（可直接转成集成测试）

> 协议级测试要求（CONTRIBUTING.md §4）：**裸 TCP 发包，断言应答字节**，不能只测内部函数。

| # | 分组 | 场景（裸 TCP 发包） | 断言 | RFC |
|---|---|---|---|---|
| T01 | 问候 | 连接建立不发送任何字节 | 收到 `220 <hostname> ...` 且 60 s 内到达 | §4.3.1 |
| T02 | 问候 | 连接后发 `QUIT` | `221 2.0.0`，然后 FIN | §4.1.1.10 |
| T03 | EHLO | `EHLO client` | 多行 250，末行以 `250 ` 开头（空格非 `-`），含 PIPELINING/SIZE/8BITMIME/SMTPUTF8/CHUNKING/ENHANCEDSTATUSCODES/DSN | §4.1.1.1 |
| T04 | EHLO | `EHLO` 无参数 | `501 5.5.4` | §4.1.1.1 |
| T05 | 顺序 | 未 EHLO 发 `MAIL` | `503 5.5.1` | §4.1.4 |
| T06 | 顺序 | `RCPT` 无 MAIL | `503 5.5.1` | §3.3 |
| T07 | 顺序 | 事务中再 `MAIL` | `503 5.5.1` | §4.1.4 |
| T08 | 顺序 | 无 RCPT 发 `DATA` | `503`/`554`，**绝不** `354` | §4.3.2 / RFC 2920 §3.2(3) |
| T09 | 语法 | 命令行 513 octets | `500 5.5.2`，连接保持 | §4.5.3.1.4 |
| T10 | 语法 | DATA 内单行 1001 octets | 数据后 `500 5.5.2` 或 `552 5.6.0`，连接保持 | §4.5.3.1.6 |
| T11 | 语法 | `MAIL FROM:<a@b.c>` 带未知参数 | `555 5.5.4` | §4.1.1.11 |
| T12 | 语法 | `RCPT TO:<a@b>`（无域名） | `501 5.5.2` / `553 5.1.3` | §4.1.2 |
| T13 | 信封 | `MAIL FROM:<>` 完整事务 | `250`，落盘 `Return-Path: <>` | §4.5.5 |
| T14 | 信封 | 101 个 RCPT | 第 101 个 `452 4.5.3`，前 100 仍有效 | §4.5.3.1.10 |
| T15 | DATA | 正文含 `..dot` | 落盘 `.dot` | §4.5.2 |
| T16 | DATA | 正文含 `<LF>.<LF>` 而非 `<CRLF>.<CRLF>` | **不**结束事务 | §4.1.1.4 |
| T17 | DATA | 空正文（`DATA` 后直接 `.`） | `250`，落盘含 `Received:`+`Return-Path:` | §4.1.1.4 |
| T18 | DATA | 101 条 `Received:` | `554 5.4.6` | §6.3 |
| T19 | 透明 | 正文 1000 octets 行 | 接受（不得 500） | §4.5.3.1.6 |
| T20 | SIZE | `MAIL ... SIZE=<max+1>` | `552 5.3.4` | RFC 1870 §6.1 |
| T21 | SIZE | 实发 `max+1` 字节 | `552 5.3.4`，无残留文件 | RFC 1870 §4 |
| T22 | 8BITMIME | `BODY=8BITMIME` + 高位字节 | 落盘字节一致 | RFC 6152 §3 |
| T23 | SMTPUTF8 | UTF-8 MAIL + `SMTPUTF8` | `250`；`Received` 的 `with` 为 `UTF8SMTP*` | RFC 6531 §3.4 |
| T24 | SMTPUTF8 | UTF-8 MAIL 无 `SMTPUTF8` | `550 5.6.7` | RFC 6531 §3.5 |
| T25 | PIPELINING | 一次写 `EHLO`+`MAIL`+`RCPT`+`DATA` | 4 个应答按序，四位数对齐 | RFC 2920 §3.1 |
| T26 | PIPELINING | 一次写 100 个 `RCPT` | 100 个应答，无丢字节 | RFC 2920 §3.2(9) |
| T27 | BDAT | `BDAT 10` + 10B + `BDAT 0 LAST` | 2×`250`，消息完整 | RFC 3030 §2 |
| T28 | BDAT | `BDAT LAST` 后再 `BDAT` | `503 5.5.1` | RFC 3030 §2 |
| T29 | BDAT | `BDAT` 后 `DATA` | `503 5.5.1` | RFC 3030 §2 |
| T30 | STARTTLS | 明文 `STARTTLS` → 握手 → `EHLO` | 新能力集含 AUTH、不含 STARTTLS | RFC 3207 §4.2 |
| T31 | STARTTLS | 握手后不重 EHLO 直接 `MAIL` | `503 5.5.1` | RFC 3207 §4.2 |
| T32 | STARTTLS | 已 TLS 再 `STARTTLS` | `503 5.5.1` | RFC 3207 §4.2 |
| T33 | AUTH | 587 明文 EHLO | 无 `AUTH` 关键字 | RFC 4954 §6 |
| T34 | AUTH | 587 TLS 后 `AUTH LOGIN` 全流程 | `235 2.7.0` | RFC 4954 §4 |
| T35 | AUTH | 错误密码 3 次 | 3×`535 5.7.8`，无崩溃 | RFC 4954 §6 |
| T36 | AUTH | 成功后再 `AUTH` | `503 5.5.1` | RFC 4954 §4 |
| T37 | AUTH | `AUTH FOOBAR` | `504 5.5.4` | RFC 4954 §4 |
| T38 | DSN | `NOTIFY=NEVER,FAILURE` | `501 5.5.4` | RFC 3461 §4.1 |
| T39 | DSN | 单成单败多收件人 | 一封 DSN，2 段 per-recipient | RFC 3461 §5.2.8 |
| T40 | DSN | DSN 的 envelope | `MAIL FROM:<>` | RFC 3461 §6.1 |
| T41 | 增强码 | 任意 4xx/5xx | 形如 `550 5.1.1 ...`（三段） | RFC 2034 §4 |
| T42 | 增强码 | HELO（无 EHLO）连接 | 应答**同样**带增强码（RFC 2034 §5 无协商） | RFC 2034 §5 |
| T43 | 并发 | 2000 连接 + 100 活跃事务 | RSS ≈ 基线 + 2000 × 28 KiB（≈82 MiB）+ 活跃余量 | C1 |
| T44 | 崩溃 | 回 `250` 后立刻 kill -9 | 消息完整可投递（C7） | §4.2.5 |
| T45 | 出站 | 目标 4xx 后重试时钟 | 退避间隔单调递增且符合配置 | §4.5.4.1 |
| T46 | 出站 | 目标 `MAIL` 回 5yz 两次 | 第二次**仍然**发 MAIL（不得缓存 5yz） | §4.5.4.1 |
| T47 | 出站 | 目标 5xx 于 RCPT | 该收件人进 DSN，其他收件人继续 | §4.3.2 |
| T48 | 出站 | 目标 `251 <new@addr>` | 客户端解析新地址并按 251 重投 | §3.4 |
| T49 | 循环 | 自环消息（Received 累加） | 100 跳后 `554 5.4.6`（RFC 3463 §3.5 的 X.4.6） | §6.3 |
| T50 | 审计 | `VRFY` 任意输入 | 恒 `252 2.0.0`，无账号信息泄露 | §7.3 |

## 13. 参考

| RFC | 标题 | 本文用途 |
|---|---|---|
| RFC 5321 | Simple Mail Transfer Protocol | 核心：命令/应答/状态机/超时/尺寸/信封 |
| RFC 5322 | Internet Message Format | 消息头部与行限 |
| RFC 2045 | MIME Part One: Format of Internet Message Bodies | CTE/头字段/行长 |
| RFC 2046 | MIME Part Two: Media Types | multipart 边界/message 类型 |
| RFC 2047 | MIME Part Three: Message Header Extensions | encoded-word |
| RFC 2049 | MIME Part Five: Conformance Criteria and Examples | 收信侧一致性判据 |
| RFC 6532 | Internationalized Email Headers | UTF-8 头 |
| RFC 1870 | SMTP Service Extension for Message Size Declaration | SIZE |
| RFC 6152 | SMTP Service Extension for 8-bit MIME Transport | 8BITMIME |
| RFC 6531 | SMTP Extension for Internationalized Email | SMTPUTF8 |
| RFC 2920 | SMTP Service Extension for Command Pipelining | PIPELINING |
| RFC 3030 | SMTP Service Extensions for Transmission of Large and Binary MIME Messages | CHUNKING/BDAT |
| RFC 3207 | SMTP Service Extension for Secure SMTP over TLS | STARTTLS |
| RFC 4954 | SMTP Service Extension for Authentication | AUTH |
| RFC 3461 | SMTP Service Extension for Delivery Status Notifications | DSN 参数 |
| RFC 3462 | The Multipart/Report Content Type | DSN 载体 |
| RFC 3463 | Enhanced Mail System Status Codes | 增强码 |
| RFC 2034 | SMTP Service Extension for Returning Enhanced Error Codes | ENHANCEDSTATUSCODES |
| RFC 3848 | ESMTP and LMTP Transmission Types Registration | Received 的 WITH |
| RFC 6409 | Message Submission for Mail | 587 提交（细节见扩展文档） |
| RFC 2119 | Key words for use in RFCs | MUST/SHOULD 语义 |




