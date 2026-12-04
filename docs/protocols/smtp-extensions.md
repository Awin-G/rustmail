# SMTP 提交侧与扩展矩阵（协议合规基线）

> 本文是 rustmail 的 **SMTP 提交侧（MSA）与出站投递（MTA→MTA）合规基线**：把每一处 MUST/SHOULD 落到"哪一侧、什么应答码、什么字节"，让写 Rust 的人能直接拆成代码分支，也能直接写成裸 TCP 集成测试断言。
> 依据 RFC：5321、1870、6152、6531、2920、3030、3207、4954、2034、3461、3463、3848、6409、8314、8461、7672、8689、5617、7489、7505。
> 分工：**线级命令/应答语义、状态机、DATA 透明化与行长度细节见 `smtp-core.md`（管线级）**；DKIM/SPF/DMARC/TLS 证书与 trust anchor 见 `mail-security.md`。本文只负责"端口矩阵、Submission 语义、扩展通告与义务、出站投递策略"。

> **引用书写约定**：跨 RFC 一律写全 `RFC nnnn §x.y`；在同一小节内连续引用同一个小节标题所标明的 RFC 时，可简写为 `§x.y`（例：`### 1.2 SPF 算法` 之内的 `§4.6.4` 即 RFC 7208 §4.6.4）。`§1.3`/`§8.4` 这种既可能指本文又可能指 RFC 的二义位置，必须写全。

## 0. 阅读约定与判定口径

### 0.1 措辞映射

- **MUST / MUST NOT**：不满足即判定协议不合规，必须有对应的裸 TCP 断言测试，违反即阻断发布。
- **SHOULD / SHOULD NOT**：默认实现；若偏离，必须在本文件对应小节写明偏离理由（"本方案取舍"），否则视为未完成。
- **MAY**：允许但不承诺；列入 §6 判定表时必须以 `MVP?` 列明确取舍。
- 本文所有 § 引用都可在 `/tmp/rfcsrc/rfcNNNN.txt` 中 grep 到对应标题行；**没有核对过章节号的引用只写 RFC 编号，不写 §**。

### 0.2 "MVP?" 列的判定口径

- `MVP? = 是`：进入第一个可交付版本（D15 一次做全），必须随首个版本交付并覆盖验收点。
- `MVP? = 否`：本期不实现；实现时也**不得**在 EHLO 中通告（通告了就必须支持，见 RFC 5321 §2.2.2 扩展模型）。
- `MVP? = 是（仅 252）` 这类括号限定表示"实现了该命令，但行为被固定成安全的最小形态"。
- 判定必须与本文 §6/§7 的主控清单一致；本文 §6 与 §7 的判定**不允许**互相矛盾。

### 0.3 与 `smtp-core.md` 的分工边界

| 归属 | 内容 |
|---|---|
| 本文 | 端口矩阵、Submission(587/465) 语义、EHLO 扩展通告集合、扩展两侧义务、出站 MX/TLS 策略、重试与队列参数、DSN 生成、退信回环 |
| `smtp-core.md` | 行缓冲与透明化（dot-stuffing）、命令解析状态机、逐命令合法的时序矩阵、单连接内存预算与慢速攻击防护、DATA 流式落盘 |
| `mail-security.md` | 证书/trust anchor、DKIM 签名与验证、SPF/DMARC 求值、MTA-STS 策略的密码学校验细节 |

本文凡涉及"线级细节"，只写**一句话指回**，不复制大段状态机。

## 1. 端口与协议矩阵（本方案的取舍）

### 1.1 矩阵

| 端口（公网） | 后端监听 | 角色 | TLS 由谁终结 | 要求 AUTH | 通告的扩展 | 依据 |
|---|---|---|---|---|---|---|
| 25/TCP | `127.0.0.1:10025` | 入站 MTA（收外部来信） | 明文；STARTTLS 由 Rust + rustls 做 | 否（不要求，也不提供 AUTH 给未加密会话） | `250-PIPELINING` `250-SIZE 52428800` `250-8BITMIME` `250-ENHANCEDSTATUSCODES` `250-SMTPUTF8` `250-CHUNKING` `250-DSN` `250-HELP` `250-STARTTLS`（TLS 会话建立后**不再**通告） | RFC 3207 §4（公开引用的服务器不得强制 STARTTLS 才能本地投递）；RFC 5321 §4.5.3.1.7（内容下限 64K，本项目取 50MiB） |
| 587/TCP | `127.0.0.1:10087` | Submission（MSA） | **Rust + rustls** 做 STARTTLS | **是**，MAIL 前强制 | 25 的全集 + `250-AUTH PLAIN LOGIN`（**仅 TLS 会话中**可见）；`STARTTLS` 在握手完成后消失 | RFC 6409 §3.1（587 定义为 submission）、§4.3（未认证时 MAIL 必须报错，530）、§7 Table 1（AUTH 为 MUST，PIPELINING/ENHANCEDSTATUSCODES/DSN/8BITMIME 为 SHOULD） |
| 465/TCP | `127.0.0.1:10465` | Submissions（隐式 TLS 的 MSA） | **nginx stream 终结**，后端只收到明文 | **是**，建连即视为已加密，MAIL 前强制 | 与 587 相同，但**不含 `STARTTLS`** | RFC 8314 §3.3（465 上 TLS 握手立即开始，之后交换 RFC 6409 数据，MSA 的全部要求适用）；RFC 3207 §4.2（TLS 会话已建立时服务器不得再返回 STARTTLS） |

### 1.2 465 由 nginx 终结后，后端如何标记

配置项（唯一开关，所有行为差异都由它驱动；名字与 `smtp-core.md` §0.2/§2.2.6 保持一致，不得另起别名）：

```toml
[listen.submissions]              # 465 的后端
addr = "127.0.0.1:10465"
tls_terminated_upstream = true    # 关键：TLS 已由 nginx 终结，后端不做 TLS
require_auth = true               # 由 submission_profile 强制，见下
submission_profile = true
```

`tls_terminated_upstream = true` 必须同时产生以下**可断言**的行为差异：

1. **会话状态 `tls_active = true` 在建连瞬间置位**，不经过 `STARTTLS` 命令。因此 `AUTH` 机制从第一条 `EHLO` 就可见（RFC 4954 §3 第 3 条：机制列表可以随加密状态变化）。
2. **EHLO 应答中不得出现 `STARTTLS`**。依据 RFC 3207 §4.2 末段："A server MUST NOT return the STARTTLS extension in response to an EHLO command received after a TLS handshake has completed"。客户端在本会话发 `STARTTLS` 时，服务端必须回 `503 5.5.1 Bad sequence of commands`。
3. **强制 submission profile**：未认证时 `MAIL FROM` 回 `530 5.7.0 Authentication required`（RFC 6409 §4.3，明文指定 "Reply code 530 [SMTP-AUTH] is used for this purpose"）。这一条**不依赖** `require_auth` 是否被误配成 false —— 465 监听器构造时强制覆盖为 true。
4. **Received 头 `with` 子句记为 `ESMTPS`**；若本会话已 AUTH 成功则记 `ESMTPSA`（RFC 3848 §1）。判定矩阵见本文 §4.1。
5. **Received 头追加 `(tls-nginx)` 注释**，并且**不写 `tls` 子句**。原因：nginx stream 的 `proxy_protocol` 只透传源地址，不透传协商后的 ciphersuite；而 RFC 8314 §4.3 的 `tls` 子句要求写注册的 ciphersuite 名。写一个猜的 ciphersuite 比不写更糟——**宁可不写**。ciphersuite 只在 nginx 侧 `access_log` 里记录，两边通过 session id 关联。
6. **无法做客户端证书认证直通**：nginx stream 可以 `ssl_verify_client on`，但 X.509 内容不会到后端，后端拿不到可验证的身份断言。因此 RFC 8314 §4.2、§5.5 的 client certificate authentication 在 465 上**不实现**；身份来源唯一是 `AUTH`。
7. **TLS 版本与 ciphersuite 只能由 nginx 侧保证**：后端信任链是"127.0.0.1 + 非 root 服务账号"（README C4）。即：后端**假定**来自 `127.0.0.1:10465` 的连接已经过 TLS。这个假定必须写进部署检查项，并由 `ss -ltnp` 验证 10465 不对 `0.0.0.0` 监听。

> 不选"465 也由 Rust 做 TLS"的理由：D11 已定 nginx 前置；且 rustls 与 nginx 两套证书配置会让 C6 的回滚演练变复杂。代价就是上面 6/7 两条能力缺口，接受。

### 1.3 验收测试点

- `connect 127.0.0.1:10465` → 读首行必须匹配 `^220 rustmail ESMTP`；发送 `EHLO test` → 应答中**不含** `250-STARTTLS`，且必须包含 `250-AUTH PLAIN LOGIN`（顺序不约束，但要逐行断言存在）。
- 在 10465 上不认证直接 `MAIL FROM:<a@b.c>` → 必须**恰好**收到 `530 5.7.0`。
- 在 10087 上明文 `EHLO test` → 应答中**必须含** `250-STARTTLS` 且**不含** `250-AUTH`；`STARTTLS` 握手完成后再 `EHLO test` → 必须含 `250-AUTH PLAIN LOGIN` 且**不含** `250-STARTTLS`。
- 在 10025 上 `EHLO test` → 应答中必须含 `250-SIZE 52428800`，且 SIZE 数值必须等于配置项 `smtp.max_message_size` 的当前值（改配置重启后重跑同一断言）。

## 2. RFC 6409 Submission（587）

### 2.1 用途

587 是"用户把邮件交给自己的服务商"的端口，语义上不是 relay。RFC 6409 §3.1 明确：端口 587 收到的消息定义为 submissions。这条区分直接决定：(a) 是否必须先认证；(b) 是否允许改写消息；(c) 拒信与退信的取舍。

### 2.2 关键 MUST/SHOULD（逐条标 §）

| # | 要求 | 级别 | 依据 |
|---|---|---|---|
| S1 | 会话未通过 `AUTH` 时，对 `MAIL` 必须回错误应答；本项目用 `530 5.7.0` | MUST | RFC 6409 §4.3 |
| S2 | 不得因为 `MAIL FROM:<>` 就拒绝提交（MUA 需要发空 return-path，例如 MDN） | MUST NOT | RFC 6409 §3.2 |
| S3 | 判断不出合法 return path 时，应立刻以 `550` 拒绝，而不是先收下再退信 | SHOULD | RFC 6409 §3.2 |
| S4 | 信封地址语法非法时应拒信；`MAIL`/`RCPT` 用 `501`，端数据后才发现头部地址非法用 `554` + 合适的 enhanced code | SHOULD | RFC 6409 §5.1 |
| S5 | 服务器对**任何**命令（含 `DATA`）的应答应短于 2 分钟 | SHOULD | RFC 6409 §5.3 |
| S6 | 数据语法错误回 `554`；命令本身语法错误回 `501`；按用户权限拒绝用 `550 5.7.1`；违反站点策略用 `550 5.7.0` | MAY（本项目实现） | RFC 6409 §6.3 |
| S7 | 不得提供 `ETRN`（Submission 端口） | MUST NOT | RFC 6409 §7 Table 1 |
| S8 | 必须支持 `AUTH`；应支持 `PIPELINING`、`ENHANCEDSTATUSCODES`、`DSN`、`8BITMIME`；`SIZE`/`CHUNKING`/`BINARYMIME`/`DELIVERBY`/`MTRK` 为 MAY | MUST / SHOULD / MAY | RFC 6409 §7 Table 1 与 §7 正文 |
| S9 | 可补 `Sender`（身份已知且 `From` 未给时）、可补/纠 `Date`；**应**补或替换非法/缺失的 `Message-ID` | MAY / SHOULD | RFC 6409 §8.1、§8.2、§8.3 |
| S10 | 可做传输编码转换（不损害 MIME 类型的前提下） | MAY | RFC 6409 §8.4 |
| S11 | 改写 local-part/domain 只允许命中显式本地配置的规则，禁止数据无关的全局改写；**不得**以违反 RFC 5321 约束的方式改写前向（收件人）地址 | MUST / MUST NOT | RFC 6409 §8.8 |

### 2.3 Submission 与 Relay 的行为差异（实现必须分叉）

| 维度 | Relay（25 入站/出站） | Submission（587/465） |
|---|---|---|
| AUTH | 不要求；Relay profile 永不通告 `AUTH`，客户端仍发则回 `504 5.5.4`（与本文 §7.7 同口径） | 强制（S1）；仅 TLS 会话通告 `AUTH` |
| `MAIL FROM:<>` | 接受（DSN 回程用） | 接受，且不得据此拒信（S2） |
| 消息改写 | **不改**（除加 trace 头，RFC 5321 §4.4） | 允许按 S9/S10/S11 改写 |
| 拒信策略 | 倾向"先收后退" | 倾向"立刻拒"（RFC 6409 §3.2 的 NOTE 明确即时拒绝更优，因为很多 MUA 不会匹配延迟退信） |
| 超时 | RFC 5321 §4.5.3.2 的宽松值 | 可用更短值（S5） |
| `ETRN` | 可（非 MVP） | 必须 `502`（S7） |

### 2.4 Rust 实现要点

- 会话结构里用 `enum SessionProfile { Relay, Submission }`，**在监听器构造时确定**，不要在每命令里判断端口号。`tls_terminated_upstream` 直接映射到 `SessionProfile::Submission` + `tls_active: true`。
- `require_auth_before_mail()` 作为 `MailCommand::validate()` 的**第一条**检查，早于 SIZE 检查与地址语法检查——顺序会影响客户端看到的错误码，必须固定并写进测试。
- 消息改写集中在 `submission::rewrite()` 一个函数里，返回 `(headers_changed: bool, actions: Vec<RewriteAction>)` 供审计日志使用。**改写必须在 DKIM 签名之前**（`mail-security.md` 负责签名，但顺序由这里约定）。
- S5 的 2 分钟应答上限落成 `command_response_timeout = 120s`；超时必须回 `451 4.3.0` 而不是直接断开（断开会让客户端重投，产生重复消息）。

### 2.5 验收测试点

- 明文连接 10087，`EHLO t` → `MAIL FROM:<u@example.com>` 必须回 `530 5.7.0`（逐字节前缀断言 `530 5.7.0`）。
- `STARTTLS` 后 `AUTH PLAIN` 成功，再 `MAIL FROM:<>` → 必须回 `250` 而不是 5yz（S2）。
- 认证后 `MAIL FROM:<bad@@example>` → 必须回 `501`（S4），且后续 `RSET` 可继续用同一连接发正常邮件（会话未被毒化）。
- 认证后发一封缺 `Message-ID` 的邮件，端数据后检查落盘文件：头部必须含新增的 `Message-ID:`，且 `Date:` 存在（S9）。
- 在 10087 上认证后发 `ETRN example.com` → 必须回 `502 5.5.1`（S7）。

## 3. RFC 8314 隐式 TLS（465）与本方案取舍

### 3.1 用途

RFC 8314 §3.3 定义 `submissions`（默认 465）：TCP 建连后**立即**开始 TLS 握手，握手完成后的全部协议数据都是 TLS 应用数据，且该端口提供的是 RFC 6409 定义的 MSA 服务，因此 RFC 6409 的 MSA 要求（含 AUTH 强制）一并适用。这也是本项目 465 必须走 Submission profile 的规范来源。

### 3.2 关键条目

| # | 要求 | 级别 | 依据 |
|---|---|---|---|
| T1 | 关闭连接时应先交换 TLS close alert 再终止 TCP | SHOULD | RFC 8314 §3.4 |
| T2 | MSA 生成 Received 头时，若消息经 TLS 收到，应包含 `tls` 子句记录 ciphersuite | SHOULD | RFC 8314 §4.3 |
| T3 | 服务方必须维护有效的服务器证书 | MUST | RFC 8314 §4.4 |
| T4 | 若一个服务器服务多个邮件域，可用独立 IP 和/或含多域的证书；启用 SNI 时需支持 post-SRV 主机名 | MAY（但需 SNI） | RFC 8314 §4.4 |
| T5 | 只有在 DNSSEC 签名时才可发布 TLSA 记录 | MUST NOT（否则） | RFC 8314 §4.5.4 |
| T6 | 客户端与服务端在过渡期应**同时**实现 587 STARTTLS 与 465 隐式 TLS | SHOULD | RFC 8314 §3.3 |
| T7 | 撤销某用户明文认证权限后，明文通道上不得透露凭据是否有效（必须返回相同拒绝） | MUST NOT | RFC 8314 §4.1 |
| T8 | MTA-STS 要求支持 TLS 1.2 或 TLS 1.3 及以上 | MUST | RFC 8461 §7.2 |

### 3.3 本方案的取舍（nginx 终结的代价，必须写进部署检查）

| 能力 | 465（nginx 终结） | 587（Rust+rustls） |
|---|---|---|
| TLS 终止点 | nginx stream `ssl` | rustls in-process |
| 证书与 trust anchor | nginx 侧；后端无证书 | 后端 rustls 配置 |
| 可见的 ciphersuite | **不可见**（只在 nginx log） | 可见，可写 `tls` 子句（T2） |
| 客户端证书 | **不可用于后端授权** | 可用（本期不实现） |
| TLS 版本下限 | nginx `ssl_protocols` 保证（TLSv1.2/1.3，对应 T8） | rustls 保证 |
| 后端信任假设 | `127.0.0.1` + 非 root（C4） | 无额外假设 |

**结论**：T2 在 465 上**降级为"不写 tls 子句，改为写 `(tls-nginx)` 注释"**（见本文 §1.2 第 5 条）。这是对 SHOULD 的显式偏离，偏离理由是 nginx stream 不透传协商结果；补偿措施是 nginx 侧 `access_log` 记录 `$ssl_protocol/$ssl_cipher` 并与后端 session id 关联。

**未知证书/自签证书的边界（与 §8.3 出站策略呼应，此处只定入站侧）**：入站 465 不接受来客证书做授权，因此"客户端证书校验失败"在 465 上不构成拒绝理由；凭证正确性完全由 `AUTH` 判定（T7：明文通道上无效凭据与"已被撤销"必须返回同一个 `535 5.7.8`）。

### 3.4 Rust 实现要点

- 465 监听器**不挂 rustls**：`TcpListener` → 直接构造带 `tls_active=true` 的会话。
- 关闭路径统一走 `session.shutdown()`：先 `write_all(b"221 2.0.0 Bye\r\n")`，再在 587 上发 `close_notify`，最后 `shutdown(SHUT_WR)` 并等对端 FIN 最多 5s（T1 的后端等价物；465 的 close alert 由 nginx 负责）。
- 465 与 587 共用同一个 `SubmissionServiceImpl`，差异只有 `tls_active` 初值与 STARTTLS 命令是否可用（`starttls_allowed: bool`）。

### 3.5 验收测试点

- 465 后端端口上 `EHLO` 应答逐行断言：含 `250-AUTH `，不含 `STARTTLS`；发送 `STARTTLS` 必须回 `503 5.5.1`。
- 465 上认证成功 → `MAIL FROM` → 收下整封 → 落盘文件第一行 Received 必须匹配 `with ESMTPSA `；未认证时（若配置临时放开）必须匹配 `with ESMTPS `（RFC 3848 §1，判定表见本文 §4.1）。
- 465 上 `QUIT` → 必须收到 `221 2.0.0 Bye\r\n`，且 TCP 在 5s 内被对端关闭（`close_notify`/FIN 行为）。

## 4. RFC 3848 传输类型记录 + RFC 8689 REQUIRETLS

### 4.1 RFC 3848：Received 头 `with` 子句的判定矩阵

RFC 3848 §1 在 IANA "WITH protocol types" 注册表中新增 `ESMTPA`（ESMTP + AUTH 成功）、`ESMTPS`（ESMTP + STARTTLS 成功）、`ESMTPSA`（两者都有）、`LMTP`/`LMTPA`/`LMTPS`/`LMTPSA`。RFC 4954 §7 进一步要求：认证成功后**应**在 Received 的 `with` 子句用 `ESMTPA` 或 `ESMTPSA`。RFC 6531 §4.3 追加了 `UTF8SMTP`、`UTF8SMTPA`、`UTF8SMTPS`、`UTF8SMTPSA`（以及 LMTP 变体）——触发条件是**本会话 MAIL 命令带了 `SMTPUTF8` 参数**。

判定顺序（先判 UTF8，再判 TLS，再判 AUTH；组合取 4 个维度）：

| # | 会话用了 SMTPUTF8 | 有 TLS | AUTH 成功 | `with` 值 |
|---|---|---|---|---|
| 1 | 否 | 否 | 否 | `ESMTP` |
| 2 | 否 | 否 | 是 | `ESMTPA` |
| 3 | 否 | 是 | 否 | `ESMTPS` |
| 4 | 否 | 是 | 是 | `ESMTPSA` |
| 5 | 是 | 否 | 否 | `UTF8SMTP` |
| 6 | 是 | 否 | 是 | `UTF8SMTPA` |
| 7 | 是 | 是 | 否 | `UTF8SMTPS` |
| 8 | 是 | 是 | 是 | `UTF8SMTPSA` |

伪逻辑（条件表，不是 Rust 代码）：

```
utf8 := session.mail_params.contains(SMTPUTF8)     // 只在 MAIL 成功后置位
tls  := session.tls_active                          // 587 握手完成 / 465 建连即是
auth := session.auth_identity.is_some()             // AUTH 成功
key  := (utf8, tls, auth)  --查上表--> with_clause
```

其他必须同时满足的记录要求：

- `FROM` 子句：应同时含 EHLO 给出的源主机名与 TCP 连接的 IP（address literal）——RFC 5321 §4.4。
- `BY` 子句：本机 canonical 主机名（`example.com` 侧的主机名，不用别名域）。
- 时间戳用带显式偏移的形式（`+0800`），不用时区名——RFC 5321 §4.4。
- 接收方只允许**前插** Received，不得修改/删除已有 Received，不得改变已有行顺序——RFC 5321 §4.4；网关场景同 RFC 5321 §3.7.2。
- 别名域 `mail.example.com` 收到给 `user@mail.example.com` 的信，投递到 canonical 信箱时 `FOR` 子句保留原始收件地址（不预先重写），重写动作记 `X-Rustmail-Original-To`。

### 4.2 RFC 8689 REQUIRETLS：判定与不实现理由

规范要点（逐条标 §）：

| # | 要求 | 依据 |
|---|---|---|
| R1 | EHLO 关键字 `REQUIRETLS`；不新增命令；`MAIL FROM` 增加无值参数 `REQUIRETLS`；命令行上限增加 11 octets | RFC 8689 §2 |
| R2 | 该参数**只能**在满足安全要求的会话中发出：会话必须已 TLS；MX 名必须经 DNSSEC 签名，或由 MTA-STS 策略（RFC 8461 §4.1）验证；证书必须 PKIX 链验证通过或用 DANE 验证通过；STARTTLS 之后的 EHLO 必须通告 `REQUIRETLS` | RFC 8689 §2 |
| R3 | 收到 `REQUIRETLS` 参数必须给消息打标记；若未带参数但消息头有 `TLS-Required: No`，则按头部要求打"不强制"标记；两者冲突时忽略头部 | RFC 8689 §4.1 |
| R4 | 发送带标记消息时，必须逐个 MX 找一条满足要求的路径；全部失败则**不得**发送，必须给 reverse-path 发 NDN，状态码建议 `5.7.30 REQUIRETLS support required`（不支持）或 `5.7.10 Encryption needed`（建不起 TLS） | RFC 8689 §4.2.1 |
| R5 | `TLS-Required: No` 的消息按"TLS 可选"发送：尝试 STARTTLS 但失败不终止投递 | RFC 8689 §4.2.2 |
| R6 | 用户在提交侧决定是否要求 TLS：要求则 `MAIL FROM` 带 `REQUIRETLS`；不要求必须带 `TLS-Required` 头 | RFC 8689 §4.3 |
| R7 | 由 REQUIRETLS 消息派生的所有 NDN 本身也必须带 `REQUIRETLS`；bounce 必须按 `RET=HDRS` 处理（同时有 `RET=FULL` 时忽略 `RET=FULL`）；空 return-path 的 NDN 即使下一跳不支持也不应被丢弃 | RFC 8689 §5 |

**判定：`MVP? = 否`**。理由按这个顺序给出判断理由（不是"做不到"，是"性价比不成立"）：

1. **能走通的路径只有一条**：R2 的名称验证是"DNSSEC 签名 **或** MTA-STS §4.1 验证"二选一，证书验证是"PKIX 链 **或** DANE"二选一。本期 DNSSEC 验证栈与 DANE 都不做（本文 §8.3 档 C），所以唯一可行路径是 **MTA-STS + PKIX**。后果是：**只有发布了 `mode: enforce` 的 MTA-STS 策略的收件域才可能收到 REQUIRETLS 消息**，其余一律按 R4 发 `5.7.30` 退信。这不是实现缺陷，而是本期策略栈的真实能力边界，必须在文档里写死，否则实现者会以为"多发几次就能成功"。
2. **接收侧也要实现，且是全链路不变量**：作为接收方，R3 要求给带该参数（或带 `TLS-Required` 头）的消息打标记，R7 要求由它派生的每一封 NDN 也带 `REQUIRETLS` 且按 `RET=HDRS` 处理。这意味着队列条目、DSN 生成器、退信抑制、本地别名分发（"所有实例必须同样打标"）全部要携带并强制一个"必须 TLS"标志位——任何一处漏传就是信息泄露。它是一横切特性，不是"再加一个 EHLO 关键字"。
3. **无客户端依赖**：Thunderbird（O1 的 MVP 客户端）不产生 `REQUIRETLS` 参数；入站也不会有对端因为我们不支持它而少投递（RFC 8689 不要求接收方支持）。

**不实现时的硬约束**：EHLO **不得**通告 `REQUIRETLS`；若客户端仍发 `MAIL FROM:<...> REQUIRETLS`，必须回 `555 5.5.4 Unsupported option`（MAIL 参数未识别用 555，见 RFC 5321 §4.1.1.11），且会话保持可用。这一条要写成测试，防止"半实现"。

## 5. RFC 5617 ADSP：已废弃，不实现

RFC 5617 §1 定义的 ADSP（Author Domain Signing Practices）已被 DMARC 取代：RFC 7489 §A.5 逐条记录了 ADSP 的运营缺陷（不支持子域、无 NXDOMAIN 语义、无渐进部署、无法与 SPF 协同），因此本项目**不查询、不发布、不求值任何 ADSP 记录**（`_adsp._domainkey.<domain>`），出站/入站签名策略一律走 DMARC（`docs/protocols/mail-security.md`）。

## 6. 扩展判定总表（核心交付物）

> 口径：`MVP?` 与 §7、§2、§3 的判定完全一致。`客户端依赖度` 指 Thunderbird（O1）默认行为对该扩展的依赖程度。`难度` 是"在 1C1G + 内存预算（空载约 27 MB、每连接约 28 KiB）下落地的难度"，不是"协议本身的复杂度"。

| 扩展名 | RFC | MVP? | 难度 | 客户端依赖度 | 关键坑 |
|---|---|---|---|---|---|
| SIZE | RFC 1870 | 是 | 低 | 高（大附件提交） | 通告值必须严格等于配置 `max_message_size`；`MAIL SIZE=` 只用于**提前**拒绝，**不得**用它判断 DATA 结束（RFC 1870 §6 NOTE）；声明值小于实际值时允许端数据后 552（§6.3） |
| 8BITMIME | RFC 6152 | 是 | 低 | 高 | `BODY=8BITMIME` 表示保留每个 octet 的第 8 位，**不得**偷偷做 7bit 降级；行长度仍受 1000 octets 限制（§3）；未通告（HELO 会话）时收到 0x80+：**接受并标记** `body_cte_mismatch`（RFC 6152 未给接收方 MUST reject 的要求，不得据此退信） |
| SMTPUTF8 | RFC 6531 | 是 | 中 | 中 | 必须与 8BITMIME 一起评估（UTF-8 头 + 8 位体）；DNS 查询前必须转 A-label（§3.2）；RCPT 拒非 ASCII 用 `553 5.6.7`、MAIL 用 `550 5.6.7`（§3.5） |
| PIPELINING | RFC 2920 | 是 | 中 | 高 | `EHLO/DATA/VRFY/EXPN/QUIT/NOOP` 及扩展新增命令（`STARTTLS`、`BDAT`）只能作为**一组的最后一条**（§3.1）；服务端必须按接收顺序应答，且**不得**缓冲 EHLO/DATA/VRFY/EXPN/QUIT/NOOP 的应答（§3.2 第 5 条） |
| CHUNKING / BDAT | RFC 3030 | 是 | 中 | 中 | `BDAT` 命令行后**紧跟裸字节**，必须切换到定长读取；chunk 字节数算错会让后续命令被当数据吞掉（§2 的 Note "Correct byte counting is essential"）；`BDAT LAST` 之后再 `BDAT` → `503 5.5.1`；同事务内 `DATA`/`BDAT` 混用 → `503` |
| BINARYMIME | RFC 3030 | 否 | 中 | 低 | 必须与 CHUNKING 并存且只允许在 CHUNKING 下用；解码后行长度可超 1000 octets，与流式落盘的行缓冲设计冲突；Thunderbird 不用 |
| STARTTLS | RFC 3207 | 是 | 中 | 高 | 握手完成后协议状态**重置到刚连上时**，必须丢弃 EHLO 参数与已有扩展知识（§4.2）；已 TLS 时必须不再通告（§4.2）；`STARTTLS` 必须是 pipeline 组末（§4）；TLS 已激活时再发 `STARTTLS` 必须 503 |
| AUTH | RFC 4954 | 是 | 中 | 高 | 机制列表随加密状态变化（§3）；成功后再 `AUTH` → `503`；事务中 `AUTH` → `503`（§4）；明文通道不得通告 PLAIN/LOGIN（§6："现代实现 SHOULD NOT 通告因缺少加密而不允许的机制"）；失败计数与 `454 4.7.0`/`535 5.7.8` 区分（§6） |
| ENHANCEDSTATUSCODES | RFC 2034 | 是 | 低 | 中 | 除 220 问候和 HELO/EHLO 应答外，所有 2xx/4xx/5xx 文本部分**必须**以 `d.d.d` 开头（§4）；多行应答**每一行**都要带；且与主应答码的 class 必须一致 |
| DSN | RFC 3461 | 是 | 中 | 中 | `NOTIFY` 的 `NEVER` 必须单独出现（§4.1）；`ORCPT` 必须 xtext 编码且初始提交时等于 RCPT 地址（§4.2）；DSN 自身的信封：`MAIL FROM:<>`、`NOTIFY=NEVER`、**禁用** `RET`（§6.1） |
| HELP | RFC 5321 §4.1.1.8 | 是 | 低 | 低 | 无参 `HELP` 必须支持；有参为 MAY，本项目对有参一律回无参帮助（`214`） |
| VRFY | RFC 5321 §4.1.1.6 | 是（仅 252） | 低 | 低 | 一律 `252 2.0.0 Cannot VRFY user, but will accept message`（增强码取 `2.0.0` = RFC 3463 §3.1 的 "X.0.0 Other undefined Status"；**不用** `2.5.2`，因为 RFC 3463 §3.6 的 X.5.2 严格含义是 "Syntax error"，与 252 语义不符。与 `smtp-core.md` §4.2 一致），**绝不** `250`/`551`/`553` 泄露地址存在性（RFC 5321 §7.3：为安全禁用 VRFY 时必须回 252，而不是可能被误读为验证结果的码） |
| EXPN | RFC 5321 §4.1.1.7 | 否（502） | 低 | 低 | 一律 `502 5.5.1`；§4.1.1.7 允许服务器不支持，且 502 是 §4.2.4 定义的正确码 |
| ETRN | RFC 1985 | 否 | 中 | 低 | Submission 端口 **MUST NOT** 提供（RFC 6409 §7 Table 1）；只在 25 上有意义，且需要"按域触发队列"语义，与出站队列的 per-destination 调度耦合 |
| REQUIRETLS | RFC 8689 | 否 | 高 | 极低 | 见本文 §4.2；本期唯一可行路径是 MTA-STS + PKIX，且接收侧要跟着实现"打标 + NDN 链式传播"（§4.1、§5）；通告了就必须逐 MX 找满足要求的路径并允许 `5.7.30` 退信（§4.2.1） |
| MT-PRIORITY | RFC 6710 | 否 | 中 | 极低 | 客户端不产生该参数；需要队列多级优先级调度，与"有界队列 + 公平背压"冲突 |
| DELIVERBY | RFC 2852 | 否 | 中 | 极低 | 到期时间与队列 TTL 交互复杂，实现不当会产生"永远发不出去但不退信" |
| LMTP | RFC 2033 | 否 | 中 | 无 | 只用于本机投递；本项目 Maildir 直接写盘，无需多收件人独立应答的 LMTP 语义 |
| XCLIENT / XFORWARD | 无 RFC（Postfix 私有） | 否 | 中 | 无 | 无标准；要信任非 127.0.0.1 的对端断言，直接违反 C4 的"只监听 127.0.0.1 + 非 root"模型 |
| BURL | RFC 4468 | 否 | 高 | 极低 | 需要 IMAP URL 解析 + 服务端主动拉取，跨协议耦合，且引入 SSRF 面 |
| Future-Release | RFC 4865 | 否 | 高 | 极低 | 需要可信时间源与"未来投递"存储层，队列生命周期模型要重做 |
| MTRK | RFC 3885 | 否 | 高 | 极低 | Submission 上为 MAY（RFC 6409 §7 Table 1）；需要全链路跟踪 ID 贯穿，成本高收益低 |
| MTA-STS（出站策略校验） | RFC 8461 | 是 | 中 | 无（MTA 侧） | 必须先查 `_mta-sts` TXT 再取 HTTPS 策略；`enforce` 下失败**不得**永久失败，必须先重查策略（§5）；候选按 MX 顺序遍历，失败候选视为不可达而非预过滤（RFC 8461 §8.4）；策略缓存 max_age ≤ 31557600（§3.2） |
| DANE 出站强制校验 | RFC 7672 | 否 | 高 | 无 | 依赖 DNSSEC 验证栈，当期不做；实现时 TLSA 查询错误必须使该主机"不可达"而不是降级（§2.2.1） |

## 7. 逐扩展细则（提交侧/客户端视角）

> 每节固定四段：EHLO 通告串 → 两侧义务 → 与 core 的分工 → 验收测试点。
> 通告串里的所有字节都由 `config.smtp.max_message_size` 与 `config.smtp.auth_mechanisms` 生成，**不允许**硬编码。

### 7.1 SIZE（RFC 1870）

- **EHLO 通告**：`250-SIZE 52428800`（若该行不是最后一行，则保持 `250-` 前缀；本项目把 SIZE 固定排在 `250-PIPELINING` 之后）。
- **义务**：服务端在 `MAIL FROM:<...> SIZE=<n>` 中，若 `n > 52428800` 必须回 `552 5.3.4`（RFC 1870 §6.1 的固定上限分支）；若资源紧张但可能稍后接受，回 `452 4.3.1`（§6.1 第 (1) 条）。客户端义务：只在知道确切大小时才发 `SIZE`，且估计值应偏大（§6）。
- **分工**：`MAIL` 参数解析与拒绝时机见 `smtp-core.md`；DATA 期间的字节计数与超限断流在本文件 §7.5 与 core 的流式落盘协同。
- **验收**：① `EHLO` 应答含 `250-SIZE 52428800`；② `MAIL FROM:<a@b.c> SIZE=52428801` 必须回 `552 5.3.4` 且**不**进入 DATA；③ `MAIL FROM:<a@b.c> SIZE=abc` 必须回 `501 5.5.4`。

### 7.2 8BITMIME（RFC 6152）

- **EHLO 通告**：`250-8BITMIME`（无参数）。
- **义务**：服务端接受 `BODY=8BITMIME` 后必须原样保留每个 octet 的第 8 位（§3），并在转发时保持 8 位（出站对端不支持 `8BITMIME` 时必须走 §8.3 的降级策略或退信，不得静默改成 7bit）。客户端：未收到 `8BITMIME` 时不得发送 0x80–0xFF 的正文（§3）。
- **分工**：DATA 透明化与行缓冲见 `smtp-core.md`。
- **验收**：① `EHLO` 应答含 `250-8BITMIME`；② `MAIL FROM:<a@b.c> BODY=8BITMIME` → `250`；③ `BODY=BINARYMIME` → `501 5.5.4`（BINARYMIME 非 MVP，见本文 §7.5）。

### 7.3 SMTPUTF8（RFC 6531，与 8BITMIME 联动）

- **EHLO 通告**：`250-SMTPUTF8`（无参数）。**必须**同时通告 `250-8BITMIME`——UTF-8 头几乎总伴随 8 位正文，只通告 SMTPUTF8 而不通告 8BITMIME 会让客户端行为不可预测。
- **义务**：通告后必须能接受 `<mailbox>` 任意位置出现 UTF-8（§3.2）；DNS 查询前必须把域转成 A-label（§3.2）；本地投递时 local-part 按字节精确比较（不做 Unicode 规范化，避免 `é` 的两种编码变成两个账户）。与 8BITMIME 联动：`MAIL FROM:<...> SMTPUTF8` 时消息体极可能带 8 位，因此**不得**要求客户端再显式声明 `BODY`；`<CRLF>` 仍是唯一行终止符，UTF-8 不改变行语义（RFC 5321 §2.3.8）。
- **分工**：地址语法校验与 IDNA 转换的工具位置见 `smtp-core.md`；收件人解析后的账户查找在投递路由（架构文档）。
- **验收**：① `EHLO` 应答同时含 `250-SMTPUTF8` 与 `250-8BITMIME`；② `MAIL FROM:<用户@example.com> SMTPUTF8` → `250`，落盘 Received 的 `with` 必须是 `UTF8…` 系列（本文 §4.1 表第 5–8 行）；③ 未带 `SMTPUTF8` 却发非 ASCII RCPT → 必须 `553 5.6.7`。

### 7.4 PIPELINING（RFC 2920）

- **EHLO 通告**：`250-PIPELINING`（无参数）。
- **义务（服务端）**：按接收顺序应答（§3.2 第 1 条）；可缓冲 `RSET/MAIL/RCPT` 的应答，但**不得**缓冲 `EHLO/DATA/VRFY/EXPN/QUIT/NOOP` 及未识别命令的应答（§3.2 第 5、6 条）；本地 TCP 输入缓冲被清空时必须立刻发出所有挂起应答（第 7 条）；**任何情况下**不得冲刷或丢弃 TCP 输入缓冲（第 9 条）。**不可 pipeline 的命令**（只能作为一组最后一条）：`EHLO`、`DATA`、`VRFY`、`EXPN`、`QUIT`、`NOOP`、`STARTTLS`（RFC 3207 §4 明确要求 STARTTLS 是组末）、`BDAT` **不在此列**：RFC 3030 §4.2 的示例即流水线连发 `BDAT n`+数据+`BDAT m`+数据+`BDAT 0 LAST`，服务端按块逐个应答；实现必须支持，且失败后要把管道中已在途的后续块读完丢弃（RFC 3030 §2）。
- **分工**：读写分离与应答队列的实现（bounded channel）见 `smtp-core.md`。
- **上限与背压**：单次读 burst 最多解析 **32** 条命令即主动 flush 一次应答；待写应答缓冲上限 **16 KiB**，达到上限后停止 poll 读端（tokio `poll_read` 返回 Pending），由写端 drain 后恢复——这就是背压点，不允许无界增长。
- **验收**：① `EHLO` 应答含 `250-PIPELINING`；② 一次性发送 `MAIL FROM:<a@b.c>\r\nRCPT TO:<x@example.com>\r\nRCPT TO:<y@example.com>\r\nDATA\r\n` 后必须依次收到 `250`、`250`、`250`、`354` 四条应答且顺序与命令一致；③ 在 `EHLO` 之前的同一 burst 中塞入 `DATA`，服务器必须仍然按序应答，不得丢弃已收字节（§3.2 第 9 条）。

### 7.5 CHUNKING / BDAT（RFC 3030；BINARYMIME 不做）

- **EHLO 通告**：`250-CHUNKING`。**不**通告 `BINARYMIME`（非 MVP），因此 `MAIL FROM:<...> BODY=BINARYMIME` 必须回 `501 5.5.4`。
- **义务**：`BDAT <n> [LAST]` 命令行后**紧跟恰好 n 个 octet 的裸数据**，收满后回 `250`（§2）；`BDAT LAST` 之后再 `BDAT` → `503 5.5.1` 且状态不定，必须 `RSET` 才能继续；同一事务内 `DATA` 与 `BDAT` 混用 → `503`；失败后**必须**先把该块数据读完再发 5xx/4xx（§2）。允许末块 `BDAT 0 LAST`。
- **上限与背压**（两级，与 `smtp-core.md` §10.4.2 同口径）：单块业务上限 **1 MiB**；`1 MiB < n ≤ 100 MiB` 时**必须先把 n 个字节读完丢弃**再回 `552 5.3.4`（否则剩余字节会被当命令解析）；`n > 100 MiB` 无法安全 drain → 回 `500 5.5.2` 并 close；消息总上限仍由本文 §7.1 的 50 MiB 约束；每块数据直接流式写临时文件，**不得**整块驻留内存；写盘速度不足时暂停读 socket（每连接缓冲 8 KiB 上限）。
- **分工**：`BDAT` 的状态机与临时文件生命周期见 `smtp-core.md`。
- **验收**：① `EHLO` 含 `250-CHUNKING` 且不含 `BINARYMIME`；② `BDAT 5\r\nhello\r\nBDAT 0 LAST\r\n` 必须依次回 `250`、`250`；③ `BDAT 3\r\nabc\r\nBDAT 1 LAST\r\nd\r\nBDAT 0 LAST\r\n` → 前两条 `250`，第三条 `503 5.5.1`。

### 7.6 STARTTLS（RFC 3207）

- **EHLO 通告**：`250-STARTTLS`，**仅当当前会话尚未加密**。465 后端与 587 握手完成后都不得出现该行（§4.2）。
- **义务**：`STARTTLS` 命令不接受任何参数（带参数 → `501`）；成功回 `220 2.0.0 Ready to start TLS`，随后**立即**开始握手；握手完成后协议状态重置，服务端必须丢弃 `EHLO` 参数等非 TLS 交换得来的知识（§4.2）；客户端应立刻重发 `EHLO`。失败回 `454 4.7.0`（临时不可用）。**本项目不强制 587 上的每条命令都先 STARTTLS**（RFC 6409 §7 Table 1 把 STARTTLS 列为 MAY，所以不用 §4 的 `530 Must issue a STARTTLS command first` 去挡 `EHLO/NOOP/RSET/QUIT`），但 587 是 Submission：**`MAIL` 之前必须已认证，否则回 `530 5.7.0 Authentication required`**（RFC 6409 §4.3 原文：会话未经 SMTP-AUTH 认证时，MSA 默认必须对 `MAIL` 回错误，reply code 530）。由于明文会话根本不通告 `AUTH`（本文 §7.7），客户端唯一可行路径是 `STARTTLS` → `EHLO` → `AUTH` → `MAIL`，**不存在"未加密也能提交"的路径**。`MAIL` 前必须已 `EHLO`（RFC 5321 §4.1.4：含邮件事务的会话必须先由 `EHLO` 初始化），否则回 `503 5.5.1`。
- **分工**：rustls 的握手集成、证书加载、ALPN（不使用）见 `mail-security.md`；握手前后的状态重置点见 `smtp-core.md`。
- **验收**：① 明文 `EHLO` 含 `250-STARTTLS`，握手后 `EHLO` 不含；② `STARTTLS foo` → `501`；③ 建连后不发 `EHLO` 直接 `MAIL FROM:<a@b.c>` → `503 5.5.1`。

### 7.7 AUTH（RFC 4954）

- **EHLO 通告**：`AUTH` 只在 **Submission profile 且会话已加密** 时出现（25 端口永不通告 `AUTH`；587/465 明文阶段也不通告）；出现时内容为 `250-AUTH PLAIN LOGIN`。机制选择与理由：**PLAIN + LOGIN 二者，不做 CRAM-MD5**。CRAM-MD5 需要服务端持有可用明文等价口令（或可计算的 HMAC 密钥），与 argon2id 存储（O3：兼容校验并自动升级方案）不兼容；且 PLAIN/LOGIN 在 TLS 内已足够，RFC 4954 §14 的 TLS 前置是 PLAIN 的规范要求，本项目已满足。
- **义务**：`AUTH` 成功后再 `AUTH` → `503 5.5.1`；事务中 `AUTH` → `503 5.5.1`（§4）；成功回 `235 2.7.0`；凭据错误回 `535 5.7.8`；**明文会话上发 `AUTH` 一律回 `504 5.5.4`**（机制在该会话非法，§4 原文用 504 表示"请求的机制无效，包括需要加密层"）；临时故障（后端认证服务不可用）回 `454 4.7.0`；客户端取消用单字符 `*`，服务端必须回 `501`（§4）。`MAIL FROM` 的 `AUTH=` 参数：值 xtext 编码，解码后必须是 `<mailbox>` 或 `<>`（§8 形式语法）。
- **失败计数与背压**：同一 `(源 IP, 用户名)` 15 分钟内失败 **5** 次 → 之后无论凭据对错一律 `454 4.7.0`（不透露凭据是否有效，对齐 RFC 8314 §4.1 的"不得指示凭据有效性"），窗口按 15m→1h→6h 指数放开，上限 6h；同一源 IP 并发 `AUTH` 上限 **4**（超限 `454 4.7.0`）；计数表容量上限 **10000** 条，LRU 淘汰。
- **分工**：口令哈希校验与惰性升级（bcrypt→argon2id）见 `mail-security.md`；会话状态机位置见 `smtp-core.md`。
- **验收**：① 明文 `EHLO` 无 `AUTH` 行，TLS 后 `EHLO` 有 `250-AUTH PLAIN LOGIN`；② `AUTH PLAIN <正确 base64>` → `235 2.7.0`；再发一次 `AUTH` → `503 5.5.1`；③ 连续 5 次错误口令后第 6 次必须回 `454 4.7.0` 而不是 `535 5.7.8`。

### 7.8 ENHANCEDSTATUSCODES（RFC 2034）

- **EHLO 通告**：`250-ENHANCEDSTATUSCODES`（无参数）。
- **义务**：除 `220` 问候与 `HELO`/`EHLO` 应答外，**所有** 2xx/4xx/5xx 应答的文本部分必须以 `class.subject.detail` 开头（§4）；3xx（如 `334`、`354`）**不**带；多行应答**每行**都要带（§4）；且 class 必须与主码一致（§4）；无论客户端是否 EHLO 都要带（§5）。
- **分工**：应答构造器统一封装（`Reply::enhanced(code, status, text)`），见 `smtp-core.md`。
- **验收**：① `EHLO` 含 `250-ENHANCEDSTATUSCODES`；② 对未认证 `MAIL` 的应答必须**逐字节**以 `530 5.7.0 ` 开头；③ `EHLO` 应答**整体**不带状态码（§4 明确把 "任何对 HELO 或 EHLO 的应答" 排除在强制范围外），因此 `250-PIPELINING` 之后不得出现 `250 2.0.0`。

### 7.9 DSN（RFC 3461）

- **EHLO 通告**：`250-DSN`（无参数）。
- **义务**：`MAIL` 接受 `RET=FULL|HDRS`、`ENVID=<xtext>`；`RCPT` 接受 `NOTIFY=NEVER|SUCCESS,FAILURE,DELAY`（`NEVER` 必须单独出现，§4.1）、`ORCPT=<addr-type>;<xtext>`（初始提交时必须等于 RCPT 地址，§4.2）。参数组合的限制见 §4.5。不支持的值 → `501 5.5.4`。生成 DSN 时信封规则见本文 §8.5。
- **分工**：DSN 的 MIME 组装与 `message/delivery-status` 生成见本文 §8.5；参数解析见 `smtp-core.md`。
- **验收**：① `EHLO` 含 `250-DSN`；② `RCPT TO:<x@example.com> NOTIFY=NEVER,FAILURE` → `501 5.5.4`（`NEVER` 未单独出现）；③ `MAIL FROM:<a@b.c> RET=FOO` → `501 5.5.4`。

## 8. 出站投递（MTA→MTA）

### 8.1 MX 解析与排序（RFC 5321 §5.1、§5.2）

规则（**按此顺序**执行，每一步都可断言）：

1. 先查 MX。查到 CNAME 则把结果名当作初始名重新处理（§5.1）。`NXDOMAIN` → 永久失败映射 `5.4.4`；`SERVFAIL`/超时 → 临时失败 `4.4.1`，入队重试（§5.1）。
2. 空 MX 列表 → 隐式 MX（preference 0，指向该主机名本身）（§5.1）。有 MX 时**绝不**回退到 A/AAAA（§5.1）。
3. 按 preference 升序；**同 preference 必须随机化**（§5.1）。实现上用 `rand` 打乱同组，禁止按 DNS 返回顺序。
4. 每条 MX 目标名必须至少解析出一个 A 或 AAAA；解析不出则该候选视为不可用（§5.1）。
5. **Null MX（RFC 7505）**：MX 目标为 `.` 表示该域明确不接收邮件 → 立即永久失败 `5.1.2 Bad destination system address`（RFC 3463 §3.2 的 "目的地系统不存在或无法收信" 正是这个语义），不得重试。
6. **MX 指向自身/回环**：若候选的解析结果命中本机地址集合（含 `127.0.0.1`、本机所有 A/AAAA），且目标域就是本机服务的域 → 不走 SMTP，直接转本地投递（防自环）；若目标域不是本机域 → 视为配置错误，永久失败 `5.4.4` 并写审计（避免自环：把本机 MX 当外部 MX 投递）。
7. 候选遍历：必须**按 MX 顺序逐个尝试**，成功即止；可配置尝试上限 `outbound.max_mx_candidates = 8`（§5.1 允许配置上限，但 SHOULD 至少试 2 个）。

> MTA-STS/DANE 的策略**不得**用来预过滤候选列表，只能把失败候选当作"不可达"处理（RFC 8461 §8.4）。预过滤会破坏 MX preference 的防环语义。

### 8.2 多 A/AAAA 与 IPv6（RFC 5321 §5.2）

- 单个 MX 主机名可能返回多个地址；解析器返回的顺序即尝试顺序，发送方**必须**按该顺序尝试（§5.1 关于 multihomed 主机）。本项目实际做法：对同一 MX 的地址列表做**有界轮转**——按上次成功地址优先（latency 记忆，容量上限 4096 条 LRU），首次连接失败后**不**重新排序，避免抖动。
- 不出站时做 happy-eyeballs 双栈并发。理由：1C1G 上出站并发是稀缺资源（本文 §8.4 的 per-destination 上限 4），并发 v4/v6 会把有效并发减半。采用**串行 + 短超时**：首个地址连接超时 **10s**，失败即换下一个地址。`outbound.connect_timeout = 10s`（TCP 建连）；`outbound.greeting_timeout = 300s`（等 `220`，对齐 RFC 5321 §4.5.3.2.1 的 5 分钟下限——该节区分"连不上"与"`220` 迟到"，所以建连超时短、问候超时长，两个值必须分开配）。
- IPv6-only 主机不必尝试 A，IPv4-only 主机不必尝试 AAAA（§5.2 原文举例）。

### 8.3 机会式 TLS + 强制策略

**原则**：STARTTLS 优于明文；证书校验失败的处置按"策略强度"分三档，三档之间**不允许**隐式降级。

| 档位 | 触发条件 | 证书/身份校验失败时 | 明文（对端不支持 STARTTLS）时 |
|---|---|---|---|
| A 机会式（默认） | 无 MTA-STS 策略、无 TLSA | 忽略校验结果，继续用该 TLS 会话发送；记录 `tls_verify_failed=true` 与失败原因 | 明文发送（RFC 3207 §4：公开引用的服务器不得强制 STARTTLS；客户端侧对应"允许明文"） |
| B MTA-STS `enforce` | `_mta-sts` TXT 有效且策略 mode=enforce（RFC 8461 §3.1、§3.2） | **不发送**；该候选视为不可达，继续下一个 MX（按本文 §8.4 的"失败候选视为不可达"语义） | 同左（不发送） |
| C DANE 强制 | 有可用 TLSA（本期不做） | 不发送（RFC 7672 §2.2.1） | 不发送 |

**未知证书/自签证书的回退边界（必须写清）**：

- 档 A 下**允许**回退明文发送。这是机会式安全（RFC 7435）的预期行为，但必须满足两条额外条件：① 队列条目记录 `tls_status = plaintext_after_tls_failure` 与具体原因；② 不因为回退而重试同一候选超过 1 次。
- 档 B 下**不允许**任何回退：既不能降级明文，也不能忽略证书错误。策略校验失败的候选按"不可达"跳过，全部候选失败后**不得**永久失败，必须先重查策略（RFC 8461 §5）：
  1. 失败后重新读 `_mta-sts` TXT，`id` 变化则重取 HTTPS 策略（§3.3：只接受 HTTP 200，**禁止**跟随 3xx，**禁止**用 HTTP 缓存）；
  2. 仍无新策略 → 按临时失败入队重试（§5.1 第 3 条、§5 第 2 段）。
- TLS 版本：出站要求 TLS ≥ 1.2（RFC 8461 §7.2）。低于 1.2 的对端按"TLS 协商失败"处理，档 A 回退明文，档 B 不发送。
- **TLSRPT 失败原因记录**：即使本期不发 TLSRPT 报告（O12 决定后续做），也必须按 RFC 8461 §6 的三类可报告事件落结构化字段：`policy_fetch_failure`（TXT 有效但 HTTPS 取策略失败）、`policy_refresh_failure`（有缓存策略但取新策略失败）、`starttls_or_cert_failure`（对端不支持 STARTTLS 或证书不符合策略）。字段值在审计日志里可直接映射成 TLSRPT 的 `result-type`。
- 出站策略缓存：`_mta-sts` TXT 与策略分别缓存，`max_age` 上限 31557600 秒（RFC 8461 §3.2）；缓存容量上限 **1024** 个域（LRU），超限淘汰；HTTPS 取策略失败后按 RFC 8461 §3.3 的建议对该 `id` 限流 **≥5 分钟**。DNS/HTTPS 查询一律走 `spawn_blocking` 的有界线程池（**禁止**在 async 上下文阻塞，CONTRIBUTING.md §2），线程池大小 **8**。

### 8.4 重试退避与队列语义

**RFC 5321 §4.5.4.1 的时间表（原文事实）**：

- 一次尝试失败后**必须**延迟重试；重试间隔**应**至少 30 分钟；
- 经验值是"入队后第一个小时内尝试 2 次连接，之后退到每 2–3 小时一次"；
- 放弃时间一般需要**至少 4–5 天**；
- 对 NDN 之类的通知消息**可以**用更短的放弃时间；
- 重试算法参数**必须**可配置；
- 应维护"连不上的主机 + 对应连接超时"清单，而不是每次都重排整队列；
- 客户端应极其小心缓存对端否定应答；`MAIL` 的 5yz 应答**绝不能**缓存（§4.5.4.1 末段）；
- 同一目标有多个收件人时应合并为一封（`MAIL,RCPT...,RCPT,DATA`），有 RCPT 数量上限时可分批。

**本项目参数表**（`config.outbound`，全部可热更新，缺省值如下）：

| 参数 | 缺省值 | 说明 |
|---|---|---|
| `attempt_offsets` | `[0s, 30m, 2h30m, 5h30m, 8h30m, ...]`，即第 1 次立即、第 2 次 +30m、从第 3 次起每 3h 一次 | 满足"间隔 ≥30 分钟"与"首小时 2 次"；第 2 次偏移 = 30m，第 n 次（n≥3）偏移 = 2h30m + (n−3)·3h |
| `max_lifetime_normal` | **120h（5 天）** | 满足"放弃时间 ≥4–5 天" |
| `max_lifetime_dsn` | **24h** | NDN/空 return-path 消息用短周期（RFC 5321 §4.5.4.1 允许对通知类消息设更短的放弃时间） |
| `delay_warning_after` | **4h** | 发出 `Action: delayed` 的延迟警告（仅在 `NOTIFY` 含 `DELAY` 时；RFC 3461 §4.1、§5.2.5） |
| `delay_warning_max_per_message` | **1** | 每收件人只发一次延迟警告，防止告警风暴 |
| `max_candidates_per_attempt` | 8 | 本文 §8.1 第 7 条 |
| `per_destination_concurrency` | **4** | 同一目标域同时出站连接上限 |
| `global_outbound_concurrency` | **16** | 全局出站连接上限 |
| `queue_max_entries` | **10000** | 全局队列条目上限 |
| `queue_disk_quota` | **2 GiB** | 队列目录磁盘配额 |
| `bdat_chunk_size` | 1 MiB | 出站 BDAT 分块（对齐本文 §7.5 的入站上限） |

> 逐阶段网络超时（建连、等 `220`、等 `MAIL/RCPT` 应答、`354`、数据块、端数据后 `250`）**不在本表**，以 `smtp-core.md` §5.2「客户端（出站投递侧）」为唯一权威；本表只管队列与重试语义，避免两处数值打架。

**队列条目必须有的字段**（缺一不可，缺任何一项都属未完成）：

`queue_id`、`envelope.mail_from`（可为空串表示 `<>`）、`envelope.rcpt_to[]`、`message_path`（文件系统上的临时文件名）、`size_octets`、`created_at`、`attempt_count`、`next_retry_at`、`last_error`（`{reply_code, enhanced_status, smtp_text, kind}`）、`tls_status`（`plain` / `tls_ok` / `tls_verify_failed` / `policy_blocked`）、`tls_failure_reason`（映射 TLSRPT `result-type`）、`policy_snapshot`（MTA-STS 的 `id` 与 mode）、`dsn_params`（`RET`/`ENVID`/每收件人的 `NOTIFY`/`ORCPT`）、`is_dsn`（是否本系统生成的 NDN）、`null_reverse_path`。

**崩溃安全（C7）**：

1. 入站收到端数据后，先把消息体写入 `queue/tmp/<uuid>` 并 `fsync`，再原子 `rename` 到 `queue/new/<uuid>`，再 `fsync` 父目录，**之后**才回 `250 2.0.0 Ok: queued as <queue_id>`。顺序错了就等于"答应了但没存"（违反 RFC 5321 §6.1 的接受责任）。
2. 队列状态机（`new` → `active` → `deferred` / `done` / `failed`）用原子 rename 表达，禁止在同一个文件里原地改状态。
3. 启动时扫描 `queue/`：`new` 直接入调度；`active` 里 `next_retry_at` 已过的重新入调度；`active` 里从未写过 `next_retry_at` 的条目视为崩溃残留，`attempt_count += 1` 后入调度（宁可重投也不丢）。
4. 崩溃测试用 `kill -9` 注入（CONTRIBUTING.md §4 第 3 条），断言：注入后重启，队列中消息数不减少，已回 `250` 的消息必然还在。

**有界并发与背压（C1/CONTRIBUTING.md §2）**：

- 调度器内部用**有界** mpsc（容量 **1024**）向发送 worker 派发任务；队列满时调度侧阻塞等待（背压），**不得**丢弃或扩容。
- 接受侧背压：当 `queue_max_entries` 或 `queue_disk_quota` 触顶，`MAIL FROM` 直接回 `452 4.3.1 Insufficient system storage`（RFC 1870 §6.1 第 (1) 条允许），**不**先收下再丢。
- 入站连接数上限 **200**、并发会话上限 **100**；超限时新连接先返回 `421 4.7.0 Too many connections` 再关闭。

**5yz 绝不缓存**：对 `MAIL` 的 5yz 应答只作用于当前这一封，不得写入任何"目标域不可投递"缓存（§4.5.4.1）。允许缓存的是"主机不可达 + 连接超时"，缓存 TTL **≤15 分钟**，容量上限 **2048** 条。

### 8.5 DSN 生成（RFC 3461 §6.2/§6.3、RFC 3463）

**外层结构**（RFC 3461 §6.2）：

- 顶层 `Content-Type: multipart/report; report-type=delivery-status; boundary="..."`。
- 第 1 部分：人类可读说明（`text/plain; charset=utf-8`）。
- 第 2 部分：`Content-Type: message/delivery-status`。
- 第 3 部分：原消息或其中一部分。`RET=FULL` 且是失败通知 → 应回全文；但超过 `dsn.max_original_size = 65536` octets 时只回头部（§6.2 允许"大于实现指定长度时只回头部"）。无失败通知时只回头部。

**message/delivery-status 字段（§6.3 (a)–(k)，逐条对应）**：

| 字段 | 何时必须出现 | 取值 |
|---|---|---|
| `Original-Envelope-ID` | 原 `MAIL` 带 `ENVID` 时**必须**；否则**必须不出现** | `ENVID` 的 xtext **解码后**的值（§6.3 (a)） |
| `Reporting-MTA` | **必须** | `dns; example.com`（有 FQDN 时 `MTA-name-type` 必须是 `dns`，§6.3 (b)） |
| `Original-Recipient` | 原 `RCPT` 带 `ORCPT` 时**必须**；否则**必须不出现** | 从 `ORCPT` 取值（§6.3 (d)） |
| `Final-Recipient` | **必须** | `rfc822; <信封里的收件地址>`（§6.3 (e)） |
| `Action` | **必须** | `failed` / `delayed` / `delivered` |
| `Status` | **必须** | RFC 3463 状态码；无更合适值时用 `4.0.0` 或 `5.0.0`（§6.3 (g)） |
| `Remote-MTA` | 因向该收件人投递失败而产生时**必须** | `dns; <对端 MX 主机名>`（§6.3 (h)） |
| `Diagnostic-Code` | 同上**必须** | `smtp; <对端 3 位码> <对端文本>`（§6.3 (i)，`diagnostic-type` 为 `smtp`） |

**状态码映射表**（RFC 3463 的 subject 分类；取值必须来自该文档，不允许自造）：

| 出站故障 | Status | 依据 |
|---|---|---|
| DNS 超时 / 无应答 | `4.4.1` | RFC 3463 §3.5 `X.4.1 No answer from host` |
| 连接被拒 / 连接错乱 | `4.4.2` | RFC 3463 §3.5 `X.4.2 Bad connection` |
| DNS NXDOMAIN / 无法路由 | `5.4.4` | RFC 3463 §3.5 `X.4.4 Unable to route` |
| Null MX | `5.1.2` | RFC 3463 §3.2 `X.1.2 Bad destination system address`；语义来源 RFC 7505 |
| 对端 550 邮箱不存在 | `5.1.1` | RFC 3463 §3.2 `X.1.1 Bad destination mailbox address` |
| 对端 452 邮箱满 | `4.2.2` | RFC 3463 §3.3 `X.2.2 Mailbox full` |
| 过期放弃 | `4.4.7` | RFC 3463 §3.5 `X.4.7 Delivery time expired` |
| 策略拒绝（含 MTA-STS enforce） | `5.7.1` | RFC 3463 §3.8 `X.7.1 Delivery not authorized, message refused` |
| 消息超过对端 SIZE | `5.3.4` | RFC 3463 §3.4 `X.3.4 Message too big for system` |
| REQUIRETLS 相关（本期不产生） | `5.7.30` / `5.7.10` | RFC 8689 §4.2.1 |

**DSN 自身的信封（§6.1，四条都是 MUST/MUST NOT）**：`MAIL FROM:<>`；`RCPT TO:` 复制原消息 `MAIL` 里的地址；`RET` 参数**不得**使用；`NOTIFY` 可用但其值**必须**是 `NEVER`；`ENVID`（新生成）与 `ORCPT` 可用。

**空 reverse-path 纪律**：原消息 reverse-path 为空时**绝不**生成通知（RFC 5321 §4.5.5 与 §6.1 明确：地址为 `<>` 时接收方 MUST NOT 发通知，只允许本地记录审计）。

### 8.6 退信回环防护

1. **double-bounce 抑制**：本系统生成的 NDN 的 reverse-path 是 `<>`。若该 NDN 再投递失败 → **不**生成第二封通知，直接写入 `audit/bounce-dropped.log`（结构化字段：原 `queue_id`、`Final-Recipient`、`last_error`），消息体保留 `dsn.retention_hours = 72` 小时后清理。依据：RFC 5321 §4.5.5（此类系统 SHOULD NOT 对空 reverse-path 消息作出回复）与 §6.1（地址为 `<>` 时 MUST NOT 发通知）。
2. **自环检测**：入站消息头部 `Received:` 计数 ≥ **100** → 端数据后回 `554 5.4.6 Routing loop detected`（RFC 5321 §6.3：用计数法检环时阈值通常至少 100，且服务器 MUST 有检测并停止平凡回环的机制；`5.4.6` 取 RFC 3463 §3.5）。计数在解析头部时增量统计，**不得**先把整封读进内存（流式扫描，只看头部区，头部区上限 **512 KiB**，超出按 `552 5.3.4` 拒 —— 该数值与 `smtp-core.md` §8.2、`mail-security.md` §9.3 的 DKIM 头块上限是同一个配置项）。
3. **本机域不转发**：`RCPT` 命中本机服务域（含 `example.com`、`mail.example.com` 与配置里的其他域，C2/O13）一律本地投递，**不得**排入出站队列；即使 MX 指向本机也走本地路径（本文 §8.1 第 6 条）。
4. **退信绝不退回（三层）**：① NDN 的 `MAIL FROM` 恒为 `<>`（本文 §8.5）；② 对 `<>` 的失败不再产生通知（第 1 条）；③ 对端 5yz 且我方消息 reverse-path 为 `<>` 时，只记审计并结束队列条目，**不**发起任何新的 SMTP 事务。RFC 5321 §4.5.4 的"退信绝不退回"语义在此落地。
5. **审计与限流**：`bounce-dropped.log` 与 `loop-detected.log` 每小时每类最多写 **500** 条（超出只增计数，防止日志把磁盘写满——这也是 RFC 6409 §5.2 提到的"日志必须限量以防 DoS"）。

## 9. 验收汇总清单

> 每条都能落成一个裸 TCP 集成测试（或一次文件系统断言）。`期望` 列给出可 `assert_eq!` 的字节/码/超时值。

| # | 断言（裸 TCP / 文件系统可观测） | 期望 | 关联 RFC |
|---|---|---|---|
| 1 | 10025 上 `EHLO t` 的应答行集合 | 恰好含 `250-SIZE 52428800`、`250-PIPELINING`、`250-8BITMIME`、`250-SMTPUTF8`、`250-CHUNKING`、`250-DSN`、`250-ENHANCEDSTATUSCODES`、`250-HELP`、`250-STARTTLS`；不含 `250-AUTH`、`250-BINARYMIME`、`250-REQUIRETLS`、`250-ETRN` | RFC 5321 §2.2.2、RFC 1870 §4、RFC 6152 §3、RFC 6531 §3.2、RFC 2920 §3.2、RFC 3030 §2、RFC 3461 §3、RFC 2034 §4、RFC 5321 §4.1.1.8、RFC 3207 §4 |
| 2 | 10087 明文 `EHLO t` 后再握手完成重发 `EHLO t` | 第一次含 `250-STARTTLS` 不含 `250-AUTH`；第二次含 `250-AUTH PLAIN LOGIN` 不含 `250-STARTTLS` | RFC 3207 §4.2、RFC 4954 §3 |
| 3 | 10465 上 `EHLO t` | 含 `250-AUTH PLAIN LOGIN`，不含 `250-STARTTLS` | RFC 8314 §3.3、RFC 3207 §4.2 |
| 4 | 10465 上未认证 `MAIL FROM:<a@b.c>` | 前缀 `530 5.7.0` | RFC 6409 §4.3 |
| 5 | 认证后 `MAIL FROM:<>` | `250` | RFC 6409 §3.2 |
| 6 | 认证后 `MAIL FROM:<bad@@x>` | `501`，随后 `RSET` 后正常发信仍 `250` | RFC 6409 §5.1 |
| 7 | 认证后 `ETRN x` | `502 5.5.1` | RFC 6409 §7 Table 1 |
| 8 | 10025 `EXPN list` | `502 5.5.1` | RFC 5321 §4.1.1.7、§4.2.4 |
| 9 | 10025 `VRFY user@example.com`（存在与不存在各一次） | 两次都 `252 2.0.0`，文本与字节长度完全一致 | RFC 5321 §4.1.1.6、§7.3；`smtp-core.md` §4.2 |
| 10 | `HELP` 与 `HELP MAIL` | 都是 `214` 多行，每行以 `214-`/`214 ` 开头 | RFC 5321 §4.1.1.8 |
| 11 | `MAIL FROM:<a@b.c> SIZE=52428801` | `552 5.3.4`，且未发 `354` | RFC 1870 §6.1 |
| 12 | `MAIL FROM:<a@b.c> BODY=BINARYMIME` | `501 5.5.4` | RFC 3030 §2（未通告不得使用） |
| 13 | `MAIL FROM:<用户@example.com> SMTPUTF8` 成功后落盘 | Received 的 `with` 为 `UTF8SMTP*` 系列 | RFC 6531 §4.3；`with` 值按本文 §4.1 表 |
| 14 | 未带 `SMTPUTF8` 发非 ASCII `RCPT` | `553 5.6.7` | RFC 6531 §3.5 |
| 15 | 一次写 `MAIL/RCPT/RCPT/DATA` 四行 | 依次 `250`,`250`,`250`,`354`，顺序与命令一致 | RFC 2920 §3.2(1) |
| 16 | `BDAT 5` + `hello` + `BDAT 0 LAST` | `250`、`250` | RFC 3030 §2 |
| 17 | 两个 `BDAT LAST` 连续 | 第二个 `503 5.5.1` | RFC 3030 §2 |
| 18 | `BDAT 1048577`（超单块业务上限但 ≤100 MiB） | `552 5.3.4`，且该 1 MiB+1 字节被完整读走丢弃，后续命令仍可解析 | 本文 §7.5 |
| 19 | 明文下 `AUTH PLAIN ...` | `504 5.5.4`（该会话中机制非法） | RFC 4954 §4、§6 |
| 20 | TLS 下 `AUTH PLAIN` 成功后再次 `AUTH LOGIN` | `503 5.5.1` | RFC 4954 §4 |
| 21 | 同 IP 同用户连续 6 次错误口令 | 前 5 次 `535 5.7.8`，第 6 次 `454 4.7.0` | RFC 4954 §6、RFC 8314 §4.1 |
| 22 | `STARTTLS foo` | `501` | RFC 3207 §4 |
| 23 | 任取一条 4xx 应答 | 文本部分以 `4.` 开头且与主码 class 一致 | RFC 2034 §4 |
| 24 | `RCPT ... NOTIFY=NEVER,FAILURE` | `501 5.5.4` | RFC 3461 §4.1 |
| 25 | 落盘队列目录，回 `250` 后立刻 `kill -9` 并重启 | 队列条目数不减少，该 `queue_id` 仍存在 | RFC 5321 §6.1、C7 |
| 26 | 构造 Received ≥100 条的消息 | 端数据后 `554 5.4.6` | RFC 5321 §6.3、RFC 3463 §3.5 |
| 27 | 令某 `<>` 消息全候选失败 | 不产生任何新的出站 SMTP 事务，`audit/bounce-dropped.log` 增 1 行 | RFC 5321 §4.5.5、§6.1 |
| 28 | 队列达到 `queue_max_entries` 后的 `MAIL` | `452 4.3.1` | RFC 1870 §6.1 |
| 29 | MTA-STS `enforce` 且无 TLS 的对端 | 该候选被跳过、最终**不**永久失败，`next_retry_at` 被推进 | RFC 8461 §5、§8.4 |
| 30 | 对端 MX 为 `.`（Null MX） | `5.1.2` 永久失败，`attempt_count` 不再增长 | RFC 3463 §3.2；RFC 7505 |

## 10. 参考

| RFC | 标题 | 本文用途 |
|---|---|---|
| RFC 5321 | Simple Mail Transfer Protocol | 命令/应答语义、MX 与重试时间表、trace 头、行与内容上限 |
| RFC 1870 | SMTP Service Extension for Message Size Declaration | SIZE 通告与 `MAIL SIZE=` 的拒绝语义 |
| RFC 6152 | SMTP Service Extension for 8-bit MIME Transport | `BODY=8BITMIME` 与 8 位保真 |
| RFC 6531 | SMTP Extension for Internationalized Email | SMTPUTF8、`with` 子句的 UTF8 变体、非 ASCII 应答码 |
| RFC 2920 | SMTP Service Extension for Command Pipelining | 可/不可 pipeline 的命令集合与服务端应答义务 |
| RFC 3030 | SMTP Service Extensions for Transmission of Large and Binary MIME Messages | CHUNKING/BDAT 状态机与字节计数 |
| RFC 3207 | SMTP Service Extension for Secure SMTP over Transport Layer Security | STARTTLS 命令、握手后状态重置、submission 端口适用性 |
| RFC 4954 | SMTP Service Extension for Authentication | AUTH 命令、机制协商、失败状态码、PLAIN 的 TLS 前置 |
| RFC 2034 | SMTP Service Extension for Returning Enhanced Error Codes | enhanced status code 的强制范围 |
| RFC 3461 | SMTP Service Extension for Delivery Status Notifications | NOTIFY/RET/ENVID/ORCPT 与 DSN 结构 |
| RFC 3463 | Enhanced Mail System Status Codes | Status 字段取值来源 |
| RFC 3848 | SMTP and LMTP Transmission Types Registration | `with` 子句 `ESMTP*` 系列判定 |
| RFC 6409 | Message Submission for Mail | 587 语义、MAIL 前强制 AUTH、可改写范围、扩展适用性表 |
| RFC 8314 | Cleartext Consideration and Implicit TLS for Email Submission and Access | 465 隐式 TLS、Received 的 `tls` 子句、证书与 TLSA 纪律 |
| RFC 8461 | SMTP MTA Strict Transport Security (MTA-STS) | 出站策略校验、`enforce`/`testing`/`none` 语义、候选遍历纪律、TLSRPT 事件 |
| RFC 7672 | SMTP Security via Opportunistic DANE TLS | DANE 出站强制的判定（本期不做）与其 MX 遍历规则 |
| RFC 8689 | SMTP Require TLS Option | REQUIRETLS 语义与本期不实现的理由 |
| RFC 5617 | DomainKeys Identified Mail (DKIM) Author Domain Signing Practices | ADSP，已废弃，不实现 |
| RFC 7489 | Domain-based Message Authentication, Reporting, and Conformance | 记录 ADSP 的运营缺陷、取代其功能 |
| RFC 7505 | A "Null MX" No Service Resource Record for Domains That Accept No Mail | §8.1 的 Null MX 处理 |
| RFC 1985 | SMTP Service Extension for Remote Message Queue Starting | ETRN（非 MVP） |
| RFC 2852 | Deliver By SMTP Service Extension | DELIVERBY（非 MVP） |
| RFC 3885 | SMTP Service Extension for Message Tracking | MTRK（非 MVP） |
| RFC 4468 | BURL: IMAP URL SMTP Extension | BURL（非 MVP） |
| RFC 4865 | SMTP Submission Service Extension for Future Message Release | Future-Release（非 MVP） |
| RFC 6710 | SMTP Service Extension for Message Transfer Priorities | MT-PRIORITY（非 MVP） |
| RFC 2033 | Local Mail Transfer Protocol | LMTP（非 MVP） |
| RFC 2645 | On-Demand Mail Relay (ODMR) | ATRN（非 MVP） |
| RFC 3865 | A No Soliciting SMTP Service Extension | NO-SOLICITING（非 MVP） |
| RFC 7435 | Opportunistic Security: Some Protection Most of the Time | §8.3 档 A 回退明文的理论依据 |
