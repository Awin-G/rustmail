# 邮件安全协议（SPF / DKIM / DMARC / ARC / MTA-STS / DANE / TLS-RPT）协议合规基线

> **定位**：本文只回答一个问题——**在收信/发信的哪个环节、用哪些输入、执行哪个校验、结果怎么写进头与日志、失败映射成哪个 SMTP 应答码**。
> 线级命令语法、应答码框架、ESMTP 扩展协商归 `smtp-core.md` / `smtp-extensions.md`；存储与队列归 `docs/architecture/`。
> 本文所有阈值都是**写进配置的硬数值**，没有"合理限制"这种说法。

## RFC 清单（本文引用范围）

| RFC | 标题 | 本文用途 |
|---|---|---|
| RFC 7208 | Sender Policy Framework (SPF) | 第 1 节 |
| RFC 6376 | DomainKeys Identified Mail (DKIM) Signatures | 第 2 节 |
| RFC 7489 | Domain-based Message Authentication, Reporting, and Conformance (DMARC) | 第 3 节 |
| RFC 8617 | The Authenticated Received Chain (ARC) Protocol | 第 4 节 |
| RFC 8461 | SMTP MTA Strict Transport Security (MTA-STS) | 第 5 节 |
| RFC 6698 | The DNS-Based Authentication of Named Entities (DANE) TLSA Protocol | 第 6 节 |
| RFC 7672 | SMTP Security via Opportunistic DANE TLS | 第 6 节 |
| RFC 8460 | SMTP TLS Reporting | 第 7 节 |
| RFC 8601 | Message Header Field for Indicating Message Authentication Status | 第 0/1–4 节 |
| RFC 5321 | Simple Mail Transfer Protocol | 第 0 节（DATA 语义、空反向路径） |
| RFC 5322 | Internet Message Format | 头部块、trace 字段顺序 |
| RFC 2045 | MIME Part One | DKIM quoted-printable 标签编码 |
| RFC 3463 | Enhanced Mail System Status Codes | 5.7.x / 4.4.x 增强状态码 |

补充但**未下载原文、因此只写编号不写 §**的：RFC 8301（废弃 rsa-sha1）、RFC 8463（DKIM Ed25519）、RFC 8616（EAI 对 DKIM 的更新）、RFC 7410（A-R 属性类型注册表）。这三者本文只作"编号提示"，任何实现不得据本文猜其章节内容。

**BIMI 特别说明**：任务书写的 `RFC 8696（BIMI）` 是错的——RFC 8696 的实际标题是 *Using Pre-Shared Key (PSK) in the Cryptographic Message Syntax (CMS)*，与 BIMI 无关；BIMI 至今是 IETF Internet-Draft（`draft-brand-indicators-for-message-identification`），**没有 RFC 编号**。第 8 节按草案描述，不编造任何 RFC 章节号。

---

> **引用书写约定**：跨 RFC 一律写全 `RFC nnnn §x.y`；在同一小节内连续引用同一个小节标题所标明的 RFC 时，可简写为 `§x.y`（例：`### 1.2 SPF 算法` 之内的 `§4.6.4` 即 RFC 7208 §4.6.4）。`§1.3`/`§8.4` 这种既可能指本文又可能指 RFC 的二义位置，必须写全。

## 0. 统一接入模型

### 0.1 时序与接入点

```
TCP accept (25 / 587)
  │
  ├─ 220 mail.example.com ESMTP
  │
  ▼
EHLO
  ├─[可选] SPF(HELO) 预检 ─────────────► 仅当 HELO 是多标签合法域时执行（RFC 7208 §2.3）
  │                                      结果只用于提前拒绝明显伪造，不作为最终判定
  │
  ▼
(587) AUTH ────────────────────────────► 未认证 → 530 5.7.0，不进入 MAIL
  │
  ▼
MAIL FROM <reverse-path>
  ├─► SPF(MAIL FROM) ◄── **权威判定点**（RFC 7208 §2.5：在 SMTP 事务中、MAIL 命令时刻）
  │     pass/neutral/none → 继续
  │     fail            → 立即 550 5.7.23 SPF validation failed（不进 RCPT，不传正文）
  │     temperror       → 451 4.7.24 SPF validation error（必须重试，不得拒绝）
  │     softfail        → 继续 + 标记降权
  │     permerror       → 继续 + 标记 + 审计（本站选择，见 0.4）
  ├─► DNSBL(client-ip) ──────────────────► 命中 → 550 5.7.1
  └─► 速率/并发检查 ────────────────────► 超限 → 450 4.7.0（消息级）/ 421 4.7.0（连接级）
  │
  ▼
RCPT TO
  │
  ▼
DATA → 354 → **流式**收字节到 Maildir `tmp/`（dot-unstuffing 边收边做）
  │
  ▼
<CRLF>.<CRLF>（end-of-data）
  │
  ├─► DKIM 验证：对 spool 文件**两遍扫描**（头块一遍；正文一遍算 body hash）
  ├─► DMARC 评估：From 域 + SPF 结果 + DKIM 结果 + PSL 组织域
  ├─► ARC 验证：若存在 AAR/AMS/AS 三件套则做链验证
  ├─► 写头：Received: → Received-SPF: → Authentication-Results:（顺序见 0.5）
  ├─► 决策：250 2.0.0 / 550 5.7.1 / 451 4.7.0 / 落 Junk
  │
  ▼
Maildir new/ + 审计日志 + Prometheus 指标
```

**选择与依据**

- SPF 在 **MAIL FROM 的应答里**给出结论，不在 RCPT 或 DATA 之后。依据 RFC 7208 §2.5："The authorization check is performed during the SMTP transaction at the time of the MAIL command"；同时 §2.5 明确反对事后补发退信（会构成 backscatter）。
- HELO 预检是**可选的提前拒绝**，依据 RFC 7208 §2.3（"Checking 'HELO' before 'MAIL FROM' is the RECOMMENDED sequence if both are checked"）。它**不替代** MAIL FROM 检查：§2.4 规定 HELO 检查"未执行或未得到确定性结论"时必须检查 MAIL FROM。我们的实现：HELO 预检只在 HELO 是合法多标签域且结果为 `fail` 时生效，其余一律继续到 MAIL FROM。
- 空反向路径（`MAIL FROM:<>`）不拒绝：RFC 5321 §4.5.5 要求 DSN/MDN 使用空反向路径；RFC 7208 §2.4 规定此时身份为 `postmaster@<HELO 域>`，且 §4.3 规定 local-part 缺失时补 `postmaster`。空反向路径的邮件**永不**因 SPF fail 被拒（否则退信回环），只做标记。

### 0.2 结果数据结构（Rust 契约，照抄）

```rust
/// 一封入站邮件的全部认证结论，是后续打分与加头的唯一输入。
#[derive(Debug, Clone)]
pub struct AuthResultSet {
    pub spf:      Option<SpfResult>,
    pub dkim:     Vec<DkimResult>,      // 每个 DKIM-Signature 一条，len <= 8
    pub dmarc:    Option<DmarcResult>,
    pub arc:      ArcResult,            // 无链时 cv = None，不是 Option
    pub dnsbl:    Vec<DnsblHit>,
    pub received_at: time::OffsetDateTime, // 恒为 UTC
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpfVerdict { None, Neutral, Pass, Fail, Softfail, TempError, PermError }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpfIdentity { Helo, MailFrom }

#[derive(Debug, Clone)]
pub struct SpfResult {
    pub result: SpfVerdict,
    pub identity: SpfIdentity,
    pub domain: DomainName,             // check_host() 的 <domain>
    pub sender: Option<Mailbox>,        // MAIL FROM；空反向路径时为合成的 postmaster@helo
    pub helo: DomainName,               // EHLO/HELO 参数（已校验，原样保留大小写）
    pub client_ip: std::net::IpAddr,
    pub mechanism: Option<SpfMechanism>, // 命中的 mechanism；未命中为 None（= "default"）
    pub qualifier: SpfQualifier,        // '+' / '-' / '~' / '?'
    pub exp_text: Option<String>,       // 仅 fail 且 exp 展开成功；截断到 512 字节
    pub dns_queries_used: u8,           // 必须 <= 10
    pub void_lookups_used: u8,          // 必须 <= 2
    pub elapsed_ms: u32,                // 用于 20s 总预算断言
    pub problem: Option<SpfProblem>,    // 类型化原因，禁止字符串拼接
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimVerdict { None, Pass, Fail, Policy, Neutral, TempError, PermError }

#[derive(Debug, Clone)]
pub struct DkimResult {
    pub verdict: DkimVerdict,
    pub domain: Option<DomainName>,     // d=
    pub selector: Option<Selector>,     // s=
    pub identity: Option<Mailbox>,      // i=；缺省等价 @d（RFC 6376 §6.1.1）
    pub algorithm: Option<DkimAlgorithm>, // rsa-sha1 / rsa-sha256
    pub c14n: Option<(HeaderC14n, BodyC14n)>,
    pub signed_headers: Vec<HeaderName>, // h= 列表，上限 100 项
    pub body_length: Option<u32>,       // l= 存在时记录原值（会被判 Policy，见 2.4）
    pub key_bits: Option<u16>,          // DNS 公钥长度
    pub header_index: u8,               // 该签名在头块中的物理序号，从 1 起
    pub failure: Option<DkimFailure>,   // 类型化失败点
}

#[derive(Debug, Clone)]
pub struct DmarcResult {
    pub verdict: DmarcVerdict,          // Pass / Fail / None / TempError / PermError
    pub from_domain: DomainName,        // RFC5322.From 域（A-label）
    pub org_domain: DomainName,         // PSL 计算出的组织域
    pub policy_domain: DomainName,      // 记录实际发现处（可能 = from_domain 或 org_domain）
    pub policy: Option<DmarcPolicy>,    // p/sp/adkim/aspf/pct/fo/rf/ri/rua/ruf
    pub aligned_dkim: Option<u8>,       // 命中的 DkimResult 下标
    pub aligned_spf: Option<SpfIdentity>,
    pub disposition: DmarcDisposition,  // None / Quarantine / Reject
    pub pct_selected: Option<bool>,     // pct 采样是否命中（见 3.2）
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcChainStatus { None, Pass, Fail }

#[derive(Debug, Clone)]
pub struct ArcResult {
    pub cv: ArcChainStatus,
    pub sets_seen: u8,                  // 上限 50
    pub highest_instance: Option<u8>,
    pub oldest_pass: Option<u8>,        // 全通过时为 Some(0)
    pub failed_step: Option<ArcFailure>, // 类型化：TooManySets / NotContinuous / CvFail / AmsFail / SealFail
}
```

类型化错误（CONTRIBUTING.md §2）统一收敛为两类，供应答码映射层消费：

```rust
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("spf temperror: {0}")]
    SpfTemp(SpfProblem),        // → 451 4.7.24
    #[error("spf permerror: {0}")]
    SpfPerm(SpfProblem),        // → 本站不拒绝，仅标记
    #[error("dmarc evaluable: {0}")]
    DmarcTemp(DmarcProblem),    // → 按 0.4 fail-open
    #[error("policy: {0}")]
    Policy(PolicyReject),       // → 550 5.7.1，内置应答文本模板
    #[error("rate limited: {0}")]
    RateLimited(RateKind),      // → 450 4.7.0 / 421 4.7.0
}
```

### 0.3 失败影响应答码矩阵

`25` = 入站 MTA（MX）profile；`587` = 提交（MSA）profile，必须先 AUTH。

| 检查项 | 结果 | 25 入站 | 587 提交 | 依据 |
|---|---|---|---|---|
| SPF | `pass` / `neutral` / `none` | `250`，继续 | 不执行 | RFC 7208 §2.5（本站策略：587 上反向路径属已认证用户，SPF 无判定意义） |
| SPF | `softfail` | `250` + 标记降权 | 不执行 | RFC 7208 §8.5：SHOULD NOT 仅因此拒绝 |
| SPF | `fail` | `550 5.7.23`（在 MAIL FROM 应答中） | 不执行 | RFC 7208 §8.4 + RFC 7372 §3（`X.7.23` 取代 `5.7.1`，RFC 7372 声明 updates RFC 7208） |
| SPF | `temperror` | `451 4.7.24`（在 MAIL FROM 应答中） | 不执行 | RFC 7208 §8.6 + RFC 7372 §3（`X.7.24` 取代 `4.4.3`） |
| SPF | `permerror` | `250` + 标记 + 审计 | 不执行 | RFC 7208 §8.7 说"若拒绝则应 550"，本站选择不拒绝（1–10 用户，宁收不乱丢），见 0.4 |
| DKIM | 任意 | 永不影响应答码 | 永不影响 | RFC 6376 §6.3 把处置完全交给本地策略 |
| DMARC | `pass` | `250` | 不评估 | RFC 7489 §6.6.2 |
| DMARC | `fail` + `p=reject` + 采样命中 | `550 5.7.1`（**end-of-data 之后**） | 不评估 | RFC 7489 §6.3（p=reject 语义）+ §10.3 |
| DMARC | `fail` + `p=quarantine` | `250` + 投 `Junk` | 不评估 | RFC 7489 §6.3 |
| DMARC | `fail` + `p=none` | `250` + 头 + 审计 | 不评估 | RFC 7489 §6.3 |
| DMARC | `temperror`（策略记录取不到） | `250`（fail-open）+ 标记 | 不评估 | RFC 7489 §6.6.3 允许 fail-open 或 fail-closed，本站选 fail-open |
| DMARC | `permerror`（记录语法坏） | `250` + 标记 | 不评估 | 同上；`p` 无法确定时不得编造策略 |
| ARC | `cv=fail` | `250`，只记录 | 不评估 | RFC 8617 §5.2：cv=fail MUST 当作"无链"处理；§5.2.2 只给 MAY 拒绝 |
| ARC | `cv=none` / `cv=pass` | `250` | 不评估 | RFC 8617 §4.4 |
| DNSBL | 命中 | `550 5.7.1`（MAIL FROM 阶段） | 不执行 | 本站策略（O10 内建轻量） |
| 速率 | 连接级超限 | `421 4.7.0` 后断开 | `421 4.7.0` | 本站策略 |
| 速率 | 消息级超限 | `450 4.7.0` | `450 4.7.0` | 本站策略 |

**587 上为什么不跑 DMARC：** DMARC 的三路输入在提交会话里全部失真——(a) From 域是本站域，本站策略若是 `p=reject`，一封还没签名的本地出站在 RFC 7489 §6.6.2 第 3、4 步必然拿不到对齐的 pass，会把自己 100% 拒掉；(b) MAIL FROM 由已 AUTH 用户控制，SPF 检查无意义（RFC 7208 §2.4 的被检身份在这里不成立）；(c) RFC 7489 §6.6.2 的算法前提是"入站消息"+策略发现，提交会话里策略发现的结果是本站自己的记录，构成自指。因此 587 只做**记录**，不做策略执行。"用户是否能以他人域发信"属于 send-as 授权，归 `smtp-core.md`。

### 0.4 两处必须写清的口径

1. **拒绝发生在 DATA 之后是协议强制的**。RFC 5321 §4.1.1.4：end-of-data 时"If the processing fails, the receiver MUST send a failure reply"，且"The SMTP model does not allow for partial failures at this point"；RFC 5321 §4.3.2 的 command-reply 表允许 DATA 以 5yz 结束；RFC 5321 §4.2.5 更明确区分了两种结局——`2yz` 表示责任转移给收方，`4yz` 表示"服务器 MUST NOT 再尝试投递该消息、责任仍在客户端的队列里"。所以 DMARC `p=reject` 只能在收完 50MB 之后回 `550`；而 DMARC/SPF 的**临时**失败可以在 DATA 后回 `4yz`，此时我们**不得**把邮件放进本地投递队列（否则等于一边告诉对端重试、一边自己又投一份）。
2. **是否值得在 DATA 前预判**：只有 SPF、DNSBL、HELO 语法这三类信息在 DATA 前齐备（MAIL FROM 阶段），已经前置到 MAIL FROM 应答里，节省整封传输；DMARC 需要 RFC5322.From，DKIM 需要正文，**物理上不可能前移**。因此不引入"DATA 前二次预判"逻辑——它要么无效，要么变成猜测。代价上界是 `MaxMessageSize`（50MB）× 允许并发 DATA 会话数（16），由连接级内存预算兜底（CONTRIBUTING.md §2）：单连接 DATA 缓冲上限 64KiB，超限即断，正文只落盘不进内存。

### 0.5 头字段写入顺序（精确）

CMU 顺序：我们自己 prepend 的字段**从下往上**是 `Received` → `Received-SPF` → `Authentication-Results`，最终文件里从上往下读到的顺序是：

```
Return-Path: <sender@example.com>                ← 最上：最终投递时写入（RFC 5321 §4.4）
Authentication-Results: mail.example.com; ...     ← 本站的认证结论，最先被读头者看到
Received-SPF: pass (...) ...
Received: from ... by mail.example.com ...
<原始头块>
```

- `Received-SPF` 必须在所有其它 `Received-SPF` 之上（RFC 7208 §9.1）。
- `Authentication-Results` 应插在其它 trace 字段之上（RFC 8601 §4）。
- 两者都是 trace 字段（RFC 5322 §3.6.7），`Received` 也是，故整体顺序符合 trace 字段自顶向下追加的约定。
- **`Return-Path` 在最顶**：它在"最终投递"（进入本机 mailbox）时按信封 reverse-path 写入，因此仍位于认证头之上（RFC 5321 §4.4：最终投递时在正文首位插入 `Return-Path`；中继/转发出站**不写**，见 `smtp-core.md` §6.1）。空反向路径写成 `Return-Path: <>`。

**信任边界**：入站邮件若已带 `Authentication-Results`，只要 `authserv-id` 不是 `mail.example.com`，一律**保留但只作诊断**，评分与决策只采信本站自己写的 `authserv-id=mail.example.com` 的那一条。转发/再投递出站前按 RFC 8601 §5 清除本站 trust boundary 之外的旧结果头，避免下游误信。

---

## 1. SPF（RFC 7208）

### 1.1 用途

用 DNS 里发布的 `v=spf1` 记录，判断"某个 IP 是否有权以某个域名的 MAIL FROM / HELO 身份发信"。它只认证**信封**，不认证头部 `From`；单独看 SPF 无法防伪造 `From`，其价值在于给 DMARC 提供一路对齐信号，以及在 MAIL FROM 阶段就地挡掉明显伪造、省掉整封传输。

### 1.2 算法/校验流程

1. **确定被检身份**（RFC 7208 §2.3/§2.4）：默认查 `MAIL FROM`；`MAIL FROM:<>` 时身份 = `postmaster@<HELO 域>`（§2.4 + §4.3）。HELO 预检可选。
2. **输入参数**（§4.1）：`<ip>` = TCP 对端地址（**不是** `X-Forwarded-For`，不是 `Received` 里的地址；nginx 前置只终结 993/995/465，25/587 直连所以对端地址可信）。
3. **初始处理**（§4.3）：域非多标签、标签超 63 字节、空标签不在末尾 → 直接 `none`；DNS 返回 NXDOMAIN(RCODE 3) → `none`。
4. **记录查询**（§4.4）：只查 TXT。RCODE 2 或其它非 0/3、或超时 → `temperror`。
5. **记录选择**（§4.5）：丢弃不以 `v=spf1` 开头（后接 SP 或结束）的记录；`v=spf10` 必须丢弃。剩余 0 条 → `none`；多条 → `permerror`。
6. **语法预检**（§4.6）：记录中**任意位置**有语法错误 → 立即 `permerror`，不做部分求值。
7. **term 求值**（§4.6.1/§4.6.2）：从左到右，mechanism 命中则按其 qualifier 返回（`+`→pass、`-`→fail、`~`→softfail、`?`→neutral，缺省 `+`）；未命中继续；`all` 命中即短路结束。modifier 不参与匹配（§4.6.3）。
8. **DNS 预算**（§4.6.4，硬性）：
   - 触发 DNS 的 term 总数（`include`/`a`/`mx`/`ptr`/`exists`/`redirect`）**≤ 10**，超限 → `permerror`；
   - void lookup（RCODE 0 但 answer 为 0 条，或 RCODE 3）**≤ 2**，超限 → `permerror`（RFC §11.1 明确建议在 >2 时立刻中止）；
   - 单个 `mx` 展开出的 A/AAAA 查询 **≤ 10**，超限 → `permerror`；
   - 单个 `ptr` 的 A/AAAA 查询 **≤ 10**，超出的记录忽略（与 mx 的差异见 §4.6.4 原文解释）；
   - 整个 `check_host()` 时间预算 **20s**（§4.6.4："SHOULD allow at least 20 seconds"），超时 → `temperror`。
9. **mechanism 细节**：
   - `include`（§5.2）：递归求值目标域；递归结果 pass→match，fail/softfail/neutral→not match，temperror→temperror，permerror/none→permerror。**计数共享**：递归里的查询计入同一个 10 次预算，不重置。
   - `a`（§5.3）：按连接族查 A 或 AAAA，比较 `<ip>`；`a` 也匹配 AAAA。
   - `mx`（§5.4）：先查 MX，再逐个查 A/AAAA；**无 MX 时不得套用隐式 MX 去查 A**（§5.4 明确禁止）。
   - `ptr`（§5.5）：标题就叫 "do not use"，本站**不发布、不实现**；遇到对方记录里的 `ptr` 按 not match 处理（不算语法错，§5.5 仍定义其语义，但实现上我们把它当永远不匹配，见 1.4 的取舍）。
   - `ip4`/`ip6`（§5.6）：按 CIDR 前缀匹配，`ip4` 缺省 `/32`、`ip6` 缺省 `/128`；不允许省略地址段。
   - `exists`（§5.7）：宏展开后查 **A**（即使连接是 IPv6），有记录即 match。
10. **macro 展开**（§7.2/§7.3）：`%{s}`=sender 全文、`%{l}`=local-part、`%{o}`=sender 域、`%{d}`=当前域、`%{i}`=IP、`%{p}`=校验过的 PTR 名（do not use）、`%{v}`=`in-addr`/`ip6`、`%{h}`=HELO 域；`%{c}`/`%{r}`/`%{t}` 仅允许出现在 `exp` 文本。`%` 后不跟 `{`、`%`、`-`、`_` → 语法错误 → `permerror`（§7.3）。transformer `r` 反转、`DIGIT` 取右侧 N 段，且**必须支持至少 127**（§7.3）。
11. **默认结果**（§4.7）：所有 mechanism 都没命中且无 `redirect` → `neutral`（等价隐式 `?all`）。
12. **redirect**（§6.1）：`all` 存在时必须忽略 redirect；目标域无记录或目标名畸形 → `permerror`（不是 `none`）。
13. **exp**（§6.2）：仅当 `fail` 且由 mechanism 命中产生时展开；TXT 查询 RCODE 非 0、0 条、多于 1 条、语法错 → 用默认解释文本。`exp` 的查询**不计入** 10 次预算（§4.6.4 明确 `exp` 不在其列）。

### 1.3 与 SMTP 收信流程的接入点

- 输入：`client_ip`（socket 对端）、`HELO` 字符串、`MAIL FROM` 反向路径。都不来自邮件内容。
- 做在**MAIL FROM 命令处理内**，结果直接决定该命令的应答（§2.5）。
- HELO 预检做在 `EHLO/HELO` 应答之后、`MAIL` 之前；只接受"HELO 是合法多标签域 + 结果 fail"这一种提前拒绝。
- `None`/`Neutral`/`Pass`/`Softfail`/`PermError` 一律不阻断，继续进入 RCPT。
- 结果写两个头：`Received-SPF`（§9.1 规范格式，供机器解析）与 `Authentication-Results` 的 `spf=` 项（§9.2）。

**`Received-SPF` 精确示例字节**（注意 `envelope-from` 是 addr-spec，不是 dot-atom，按 §9.1 的 ABNF 必须用 quoted-string，RFC 给出的示例也是带引号的；行折叠用 `CRLF + HTAB`）：

```
Received-SPF: pass (mail.example.com: domain of alice@example.org designates\r\n
\t192.0.2.10 as permitted sender) receiver=mail.example.com;\r\n
\tclient-ip=192.0.2.10; envelope-from="alice@example.org";\r\n
\thelo=mx.example.org; mechanism=mx:example.org; identity=mailfrom\r\n
```

失败态示例（`exp` 文本已拼接，且必须声明该文本来自发信域）：

```
Received-SPF: fail (mail.example.com: domain of alice@example.org does not\r\n
\tdesignate 192.0.2.10 as permitted sender) receiver=mail.example.com;\r\n
\tclient-ip=192.0.2.10; envelope-from="alice@example.org";\r\n
\thelo=mx.example.org; mechanism=ip4:192.0.2.0/24; identity=mailfrom\r\n
```

**`Authentication-Results` 中 SPF 的精确示例字节**（`smtp.mailfrom` 按 RFC 8601 §2.2 的 pvalue 语法 `[[local-part]@]domain-name` 可**不加引号**，与 Received-SPF 不同）：

```
Authentication-Results: mail.example.com;\r\n
\tspf=pass smtp.mailfrom=alice@example.org\r\n
```

HELO 身份时属性换成 `smtp.helo`（RFC 8601 §2.7.2 明确："property is either 'mailfrom' or 'helo'”）：

```
Authentication-Results: mail.example.com;\r\n
\tspf=softfail smtp.helo=unknown.example.net\r\n
```

temperror 时把 `reason=` 用上，且**只写已认证的信息**（RFC 8601 §4）：

```
Authentication-Results: mail.example.com;\r\n
\tspf=temperror reason="dns timeout" smtp.mailfrom=alice@example.org\r\n
```

### 1.4 Rust 实现要点

- **模块边界**：`spf::{eval, record::parse, mech, macros, dns}`；`eval` 只吃 `SpfQuery { ip, sender, helo, domain }`，不碰 socket，便于单元测试。
- **DNS 不许阻塞 async**：解析放 `spawn_blocking` + 有界线程池，或用 `hickory-resolver` 的 `TokioAsyncResolver`。**每封邮件最多 12 次在途查询**（10 次预算 + 2 次 `exp`），全局在途上限 64，超出排队而非放大。
- **记录长度**：TXT 单条 ≤ 450 字节（§3.4 的发布上限），接收侧容忍到 4096 字节；超过 4096 直接 `permerror`（不计入预算，因为解析前就失败）。
- **`ptr` 取舍**：本站不实现 `ptr` mechanism（按"永不匹配"处理并记 `mech_unsupported` 指标），理由：§5.5 本身不建议使用，而实现它需要 PTR + 最多 10 次 A/AAAA 查询，是攻击面最大、收益最小的 term。
- **`px`/`exp` 文本**：`exp` 文本必须按 §9.1 清洗——不接受控制字符、截断到 512 字节、并在应答文本里注明来自发信域（§8.4 的示例写法）。
- **`%{p}`**：因不实现 `ptr`，`%{p}` 一律展开为空串并使该 term 不匹配，同时记指标；不得在 async 上下文里做反向解析。
- **应答文本模板**：`550 5.7.23 SPF MAIL FROM check failed: <explanation>`，且第二行起 `550 5.7.23 <domain> explains: ...`（照 §8.4 的示例结构），保证多行 550 的每行都以 `550 5.7.23` 开头（RFC 5321 §4.2.1 多行应答规则，见 `smtp-core.md`）。**为什么不是 `5.7.1`**：RFC 7372 §3 注册 `X.7.23` 且原文写明它 replaces `5.7.1`（"as described in Section 8.4 of RFC 7208"），且 RFC 7372 声明 updates RFC 7208，故本项目采用更新后的更精确码。
- **`temperror` 必须重试而非拒绝**：映射 `451 4.7.24`（RFC 7208 §8.6 + RFC 7372 §3 的 `X.7.24`，取代旧的 `4.4.3`）。不得把 DNS 超时降级成 `fail`。
- **`permerror` 不拒绝**（本站选择）：记 `spf=permerror` + 审计，避免因对端 DNS 配置错误丢信；若后续裁决改为拒绝，改 0.3 矩阵第 6 行与此处即可。

### 1.5 验收测试点

| 场景 | 断言 |
|---|---|
| `v=spf1 ip4:192.0.2.10 -all`，从 192.0.2.10 连 | `250`，`Received-SPF:` 首行含 `pass`、`mechanism=ip4:192.0.2.10` |
| 同上但源 IP 192.0.2.11 | MAIL FROM 应答字节以 `550 5.7.23` 开头；**未发送 RCPT 即收到该应答** |
| **负例**：`ip4:192.0.2.0/24` 但源 192.0.2.200，MAC/HELO 伪装成对端域 | 仍 `550 5.7.23`（只看 socket 对端，不看 HELO 自述） |
| **负例**：发布两条 `v=spf1` TXT | `permerror`，`Received-SPF:` 含 `problem=`；本站不拒 |
| `v=spf1 include:_spf.a.example include:_spf.b.example ...` 11 个 include | `permerror`，且 `dns_queries_used == 10` 时中止（不是 11） |
| **负例**：10 个 `exists:` 全部指向不存在的名字 | `permerror`，`void_lookups_used == 2` 时立即中止 |
| `v=spf1 -all` 且发 `MAIL FROM:<>` | `550`？**否**：空反向路径不得因 SPF 拒绝，应 `250` 并记 `identity=helo/postmaster` |
| DNS 返回 SERVFAIL | MAIL FROM 应答为 `451 4.7.24`；队列侧不得把该事务记为永久失败 |
| `v=spf1 redirect=_spf.example.net -all` | `-all` 存在 → redirect 被忽略，源 IP 不在 `_spf` 里时按 `-all` 判 `fail` |
| `v=spf1 -all exp=explain.example.org`，explain 返回 `%{i} not allowed` | `550 5.7.23` 文本含展开后的 IP；文本 >512 字节时被截断且仍是合法折叠行 |
| HELO 为 IP 字面量 `[192.0.2.10]`（RFC 5321 §4.1.3） | HELO 预检**跳过**，不报 permerror；继续按 MAIL FROM 判 |
| 宏 `%{ir}.%{l1r+-}._spf.%{d}` | 单测断言展开结果逐字节等于 `10.2.0.192.alice._spf.example.org` |
| `%` 后跟非法字符 `-exists:%(ir).sbl.example.org` | 记录级语法错 → `permerror` |

---

## 2. DKIM（RFC 6376）

### 2.1 用途

用域名发布的公钥，验证"邮件头+正文"确实由持有该私钥的一方签署且未被篡改。它签的是**头部字段集合 + 正文**，因此能防正文篡改与关键头（From/Subject/Date）篡改；它是 DMARC 的第二路对齐信号。它对信封和传输路径不提供任何保证。

### 2.2 算法/校验流程

1. **抽取签名**（§6.1）：收集所有 `DKIM-Signature` 头，**顺序无语义**，但为防止 DoS 我们限制最多处理 **8 个**（§6.1 明确允许限制签名数）。优先处理 `d=` 与 From 域对齐的签名，其余按物理顺序。
2. **语法校验**（§6.1.1，必须"meticulous"，宽松接受在此处是安全缺陷）：
   - `v=` 必须为 `1`，否则 `PERMFAIL(incompatible version)`；
   - 必需标签 `v a b bh d h s` 缺一 → `PERMFAIL(signature missing required tag)`；
   - `i=` 缺省等价 `@d`；`i=` 的域必须是 `d=` 或 `d=` 的子域，否则 `PERMFAIL(domain mismatch)`；
   - `h=` 不含 `From` → `PERMFAIL(From field not signed)`；
   - `x=` 已过期 → `PERMFAIL(signature expired)`（本站启用）；
   - 未识别标签必须忽略但参与哈希（§3.5）。
3. **canonicalization**（§3.4，四种组合都**必须实现**，§3.4 规定 Verifiers MUST implement both）：
   - header simple（§3.4.1）：一字不改，头名不改大小写、空白不动；
   - header relaxed（§3.4.2），按序：头名转小写 → 展开续行（删掉 `CRLF+WSP` 的 CRLF，但**不得**删头值末尾的 CRLF）→ 连续 WSP 折叠为单个 SP → 删头值尾部 WSP → 删冒号前后 WSP（冒号保留）；
   - body simple（§3.4.3）：把正文末尾的 `*CRLF` 折成单个 CRLF；空正文规范化后就是 `CRLF`（2 字节）；
   - body relaxed（§3.4.4）：删行尾 WSP（**保留行末 CRLF**）→ 行内连续 WSP 折成单个 SP → 忽略末尾空行 → 非空正文若无结尾 CRLF 则补一个。
   - 校验用的两个已知值（可直接当单元测试常量）：simple 空正文 SHA-256 base64 = `frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=`；relaxed 空正文 SHA-256 base64 = `47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`（§3.4.3/§3.4.4 原文给出）。
4. **`h=` 与多重头**（§5.4.2）：`h=` 里同名头出现 k 次，就签头块中**从下往上**的 k 个实例；签名方可故意多写一次以令"追加同名头"导致验签失败。实现必须严格按此挑选实例，比对头名时大小写不敏感（§6.1.3 第 1 步）。
5. **`b=`/`bh=` 处理**（§3.7）：计算 DKIM-Signature 头自身的哈希时，`b=` 的值（含其周围空白）**视为空串**，且该头不带结尾 CRLF；`bh=`/`b=` 中的空白在 base64 重组时忽略。
6. **正文哈希**（§3.7 hash step 1）：正文按 `c=` 的 body 算法规范化，再按 `l=` 截断，算 SHA-256/SHA-1 → base64，与 `bh=` 恒时比较。不匹配 → `PERMFAIL(body hash did not verify)`。
7. **签名校验**（§3.7 hash step 2 + §6.1.3）：把 `h=` 指定的头按顺序（每个头以单个 CRLF 结尾）+ 去 `b=` 的 DKIM-Signature 头依次喂给哈希，得到头哈希；用 `a=` 指定算法对 `b=` 做 RSA 验签。不通过 → `PERMFAIL(signature did not verify)`。
8. **`l=` 判定**（本站策略，见 2.4）：含 `l=` 的签名判 `Policy`，不参与 DMARC 对齐。
9. **`t=`/`x=`**：`t=` 记录签名时间（用于告警，不做强制）；`x=` 过期命中则 `PERMFAIL`。
10. **失败分级**（§6.2 输出约定 + §6.1 的 PERMFAIL/TEMPFAIL 语义）：`PERMFAIL` = 签名丢弃；`TEMPFAIL` = DNS 临时失败，可后续重试。**注意**：一封邮件里"有坏签名、无好签名"必须与"完全没签名"同等对待（§6.1 明确 SHOULD NOT 区别对待），因此 `dkim=fail` 与 `dkim=none` 对 DMARC 的贡献都是"不通过"。

### 2.3 与 SMTP 收信流程的接入点

- 输入：**已落盘的完整邮件文件**（不是内存缓冲区）+ DNS 公钥。
- 接入点：**end-of-data 之后、决策之前**，对 spool 文件做**两遍扫描**：
  - 第 1 遍：只读头块（到首个空行为止，上限 512KiB），解析所有 `DKIM-Signature`，把每个签名的 `h=` 列表、`b=` 的字节区间、`c=`/`a=`/`d=`/`s=` 记下来；
  - 第 2 遍：顺序读正文，**流式**同时维护 simple 与 relaxed 两种 body 哈希（各 1 个 `sha2::Sha256` + 1 个 `sha1::Sha1`，共 ≤4 个 context），读完与每个签名的 `bh=` 比对；
  - 头哈希在内存里按头块切片重放（头块已限定 ≤512KiB，可驻留），不在正文流上二次读盘。
- 结果**不影响 SMTP 应答码**（RFC 6376 §6.3），只影响 DMARC 与打分。
- 写 `Authentication-Results` 的 `dkim=` 项，每个签名一条，属性用 `header.d` / `header.s` / `header.i` / `header.a`（RFC 8601 §2.7.1 明确 ptype 是 `header`，property 是 DKIM 标签名）。

**精确示例字节**（两个签名，一好一坏，折叠用 CRLF+HTAB）：

```
Authentication-Results: mail.example.com;\r\n
\tdkim=pass header.d=example.org header.s=default header.a=rsa-sha256\r\n
\theader.i=@example.org;\r\n
\tdkim=fail reason="body hash did not verify" header.d=example.net\r\n
\theader.s=s1 header.a=rsa-sha256\r\n
```

`l=` 命中时的示例（本站口径）：

```
Authentication-Results: mail.example.com;\r\n
\tdkim=policy reason="l= tag not accepted" header.d=list.example.org\r\n
\theader.s=mail header.a=rsa-sha256\r\n
```

### 2.4 Rust 实现要点

- **模块边界**：`dkim::{parse_signature, canonicalize::{header, body}, verify, keycache}`；canonicalizer 是纯函数，输入 `&[u8]` 输出写到 `impl Write`，便于对上面两个 base64 常量做单测。
- **内存约束**：正文**绝不整封读入**。做法是 `io::Read` 64KiB 块循环，同时喂给 2（simple/relaxed）× 2（sha1/sha256）个 context。因为本站拒绝 `l=`，所以正文哈希必须覆盖全正文，无需"只读到 l= 长度"的短路——这反而简化了流式实现。
- **`l=` 取舍（本站：不接受）**。理由：RFC 6376 §8.2 指出 `l=` 使中间人可"修改消息、附加纯利己内容"而不破坏签名，原文甚至建议 "Assessors might wish to ignore signatures that use the tag"；§6.1.3 则允许 Verifier 对超出 `l=` 的字节返回 `PERMFAIL(unsigned content)`。本站选择：含 `l=` 的签名判 `Policy`（RFC 8601 §2.7.1 的 policy 结果，含义是"签了但本站不接受"），**不计入 DMARC 对齐**。代价：邮件列表类流量（恰好是 `l=` 的主要来源）在本站会失去 DKIM 对齐；1–10 用户场景无此流量，可接受。若要放宽，只改 2.4 与 3.2 的对齐输入定义。
- **密钥查询**：名 `s._domainkey.d`（§3.6.2.1），TXT，多字符串**无空格拼接**（§3.6.2.2），RRset 多条时结果未定义 → 我们直接 `PERMFAIL(multiple key records)`。缓存键 = `(d, s)`，TTL 取记录 TTL 但 clamp 到 `[30s, 3600s]`，条数上限 1024，LRU。缓存必须按 `v=`/`k=`/`p=` 全量存，避免二次解析。
- **密钥长度**：`k=` 仅支持 `rsa`（§3.6.1 定义 `k=rsa`）；Ed25519 由 RFC 8463 引入，本站**不实现**，遇到 `k=ed25519` 记 `dkim=neutral(unrecognized algorithm)`。RSA 位数 512–4096 必须能验（§3.3.3："Verifiers MUST be able to validate signatures with keys ranging from 512 bits to 2048 bits"）；<1024 位判 `Policy`（§3.3.3："Verifier policies may use the length of the signing key as one metric for determining whether a signature is acceptable"）。
- **`q=`**：只认 `dns/txt`（§3.6.2.2 说这是唯一由基础规范定义的 option）；未识别 `q=` 按签名语法错忽略（§6.1.1 的"忽略整个头"），不尝试其它查询方法。
- **上限值**：签名数 8；头块 512KiB；`h=` 列表 100 项；单签名 `b=` base64 解码后 8192 字节；`bh=` 解码后 512 字节；DKIM 相关 DNS 查询每封 16 次。
- **8BITMIME / SMTPUTF8 联动**：DKIM 把正文当"octet 串"（§3.7），Body 哈希必须在**传输层编码之前**算，即必须在 **dot-unstuffing 之后**（§3.7 明确 "before transport-level encodings such as SMTP dot-stuffing"）。所以我们的顺序是：收字节 → 去 dot-stuffing → 落盘 → 对落盘文件算哈希。若客户端用了 `BINARYMIME`（BDAT）则无 dot-stuffing，但本站 25/587 不宣告 `BINARYMIME`，只有 `8BITMIME`+`SMTPUTF8`，故路径唯一。UTF-8 头只在 `SMTPUTF8` 会话出现，header relaxed 规范化对 UTF-8 字节按"非 WSP 字节"原样保留。
- **错误映射**：DKIM 的任何失败**不得**触发 4xx/5xx；`TEMPFAIL`（DNS 临时错）也只记 `dkim=temperror` 并继续。

### 2.5 验收测试点

| 场景 | 断言 |
|---|---|
| 用 `rsa-sha256`、`relaxed/relaxed` 正确签名的邮件 | `dkim=pass`；`header.d`/`header.s`/`header.a` 三项字节正确 |
| 空正文（只有头 + `CRLF`），body=simple | 单测：body 哈希 base64 == `frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=` |
| 空正文，body=relaxed | 单测：body 哈希 base64 == `47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=` |
| **负例**：签名后把正文某个字母改掉 | `dkim=fail`，`reason="body hash did not verify"`，SMTP 仍 `250` |
| **负例**：签名后追加 `\r\nX-Evil: 1`（`h=` 未覆盖该头） | **仍然 `dkim=pass`**（这是 DKIM 的正常语义，测试要断言"通过"以证明实现没过度校验） |
| **负例**：签名后修改 `Subject:`（`h=` 覆盖了它） | `dkim=fail` |
| **负例**：截断 `b=`（删掉末尾 10 个 base64 字符） | `dkim=fail` 或 `neutral`，绝不 `pass`；不得 panic |
| **负例**：`h=` 不含 `From` | `dkim=neutral`（对应 `PERMFAIL(From field not signed)`），且【不参与 DMARC 对齐】 |
| **负例**：`l=` 签名，正文在后面追加内容 | `dkim=policy reason="l= tag not accepted"`，且 DMARC 不因它 pass |
| **负例**：`d=example.org` 但 `i=@sub.example.org` | `PERMFAIL(domain mismatch)` → 该签名忽略；若 `i=@example.org` 合法 |
| **负例**：`d=com` / `d=co.uk` 的签名 | 本站配置的黑名单域 → 忽略该签名并记指标 |
| **负例**：DNS 返回两条 `_domainkey` TXT | `PERMFAIL(multiple key records)`，不随机挑一条 |
| **负例**：DNS 超时 | `dkim=temperror`，SMTP 仍 `250`（不重试整封） |
| `h=Received:Received:From:...` 且邮件有两个 Received | 正确签/验（自底向上取实例，§5.4.2） |
| 9 个 `DKIM-Signature` 头 | 只验证 8 个，第 9 个记 `neutral(signature limit)`，指标 `dkim_sig_limit_hit` +1 |
| 头块 600KiB | 不做 DKIM 验证，`dkim=neutral(reason="header block too large")`，SMTP 仍 `250` |

---

## 3. DMARC（RFC 7489）

### 3.1 用途

把 SPF、DKIM 的结果"绑到用户看得见的那个域"——`RFC5322.From`——上，并通过 DNS 里发布的 `_dmarc` 策略告诉收件方：伪造的邮件该拒绝、隔离还是放行，以及把聚合报告发到哪。它自己不发明认证技术，纯粹是**对齐 + 策略 + 报告**三件事。

### 3.2 算法/校验流程

1. **抽取 Author Domain**（§6.6.1）：取 `RFC5322.From` 的域，UTF-8 域先转 A-label。以下情况按"典型处理"（§6.6.1 列举）：
   - 多个 `From` 头 → **拒绝该邮件**（RFC 5322 禁止该形式）；
   - 单个 `From` 但含多个地址/多域 → 拒绝；
   - 无 `From` → 拒绝；
   - `From` 是 group 语法、无有效域 → 跳过 DMARC（判 `none`）。
   - 多值但语法合法的 `From`：对每个域各跑一次，取**最严的**失败策略（§6.6.1 末段）。
2. **策略发现**（§6.6.3）：先查 `_dmarc.<from_domain>`；空则查 `_dmarc.<org_domain>`（若不同）。丢弃 `v=` 不匹配的记录；剩余多条或 0 条 → 不应用 DMARC。记录缺有效 `p=` 或 `sp=` 非法时：若有合法 `rua=` 则按 `p=none` 继续，否则不应用。
3. **组织域**（§3.2）：**必须**有 Public Suffix List。算法：取 PSL 中能匹配最多标签的后缀（x 个标签），组织域 = 该后缀 + 第 x+1 个标签。**PSL 是硬依赖**：没有它 `a.b.example.co.uk` 会被算成 `co.uk`，所有对齐判断与策略发现都会错。PSL 随二进制内嵌（约 240KB 文本，压进二进制后 <100KB），并提供配置项覆盖；不启动时联网拉取。
4. **对齐**（§3.1.1/§3.1.2）：
   - DKIM 对齐：`d=` 与 From 域 **relaxed** 时组织域相等即对齐，**strict** 时字符串完全相等；
   - SPF 对齐：被 SPF 检查的域（`MAIL FROM` 的域，或 HELO 域）与 From 域同规则比较。**注意 SPF 只有 `pass` 才算**；
   - 域名比较大小写不敏感（§3.1）。
5. **评估**（§6.6.2，六步）：抽 From 域 → 查记录（无则终止）→ 做 DKIM 校验并保留每个签名的 `d=` → 做 SPF 校验并保留被检域 → 做对齐（任一 Authenticated Identifier 对齐即 pass，其余全算 fail）→ 应用策略。
6. **`pct` 采样**（§6.6.4）：`pct` 只限制"实际执行策略"的比例，不影响报告。本站实现为**确定性采样**，以便测试可复现：`xxh3(from_domain || message_id || t) % 100 < pct` 则该封被采样。**未采样**时按"不执行拒绝/隔离"处理但仍写头与报告。
7. **标签语义与默认值**（§6.3）：

   | 标签 | 取值 | 默认 | 语义 |
   |---|---|---|---|
   | `v` | `DMARC1` | 必需，且必须第一 | 版本 |
   | `p` | `none` / `quarantine` / `reject` | 政策记录必需 | 对自身域及未单独声明 `sp` 的子域生效 |
   | `sp` | 同上 | 无（= 沿用 `p`） | 仅对子域 |
   | `adkim` | `r` / `s` | `r` | DKIM 对齐模式 |
   | `aspf` | `r` / `s` | `r` | SPF 对齐模式 |
   | `pct` | 0–100 | 100 | 策略执行百分比；**不得**作用于 DMARC 报告本身 |
   | `fo` | `0`/`1`/`d`/`s` 的冒号列表 | `0` | 仅在有 `ruf` 时有意义，否则必须忽略 |
   | `rf` | `afrf` | `afrf` | 失败报告格式，只支持 `afrf` |
   | `ri` | 32 位无符号秒 | 86400 | 聚合报告间隔；MUST 能日更，SHOULD 能小时级 |
   | `rua` | 逗号分隔 DMARC URI | 无 | 聚合报告地址；MUST 支持 `mailto:` |
   | `ruf` | 同上 | 无 | 失败报告地址 |

8. **外部报告目标校验**（§7.1，必须实现，否则被当成反射放大器）：若 `rua`/`ruf` 的 host 的 Organizational Domain 与"发现策略的那个域"的 Organizational Domain 不同，则查 `_report._dmarc.<policy_domain>.<dest_host>`（原文步骤：`_report._dmarc` + 发现策略的域 + 目标 host），要求返回以 `v=DMARC1` 开头的 TXT；否则**不得**向该目标发报告。临时 DNS 错可暂缓。
9. **报告**（§7.2）：聚合报告为 XML，schema 见 §7.2 与 Appendix C，关键元素 `feedback` → `report_metadata`(`org_name`,`email`,`report_id`,`date_range.begin/end`) / `policy_published`(`domain`,`adkim`,`aspf`,`p`,`sp`,`pct`) / `record`(`row`{`source_ip`,`count`,`policy_evaluated`{`disposition`,`dkim`,`spf`,`reason`}}, `identifiers`{`header_from`}, `auth_results`{`dkim`(`domain`,`selector`,`result`,`human_result`), `spf`(`domain`,`scope`,`result`)})。传输：gzip 压缩、`application/gzip`、文件名 `<receiver>!<policy-domain>!<begin>!<end>.xml.gz`（§7.2.1.1）。
10. **作为接收方解析别人的 rua 报告**（我们会在 `admin@example.com` 收别人的报告——注意现网裸域已有 `_dmarc p=none rua=admin@example.com`）：
   - 报文体可能是 `application/gzip`、`application/zip`、`text/xml`，按 Content-Type + 魔数双判；
   - XML 解析必须**禁用外部实体与 DTD**（防 XXE / billion laughs），限制元素深度 32、单文档元素数 100 万、解压后上限 50MiB（防 zip bomb：声明解压比 > 100:1 直接丢弃）；
   - 只信任报告里 `policy_published.domain` 等于本站域的记录，其余丢弃并记指标；
   - 报告缺 `record/row/policy_evaluated` 或计数非数字 → 整份丢弃，不做部分导入。

### 3.3 与 SMTP 收信流程的接入点

- 接入点：end-of-data 之后，**依赖** SPF 结果（MAIL FROM 阶段已有）与 DKIM 结果（第 2 节已完成）。
- 顺序固定：**SPF → DKIM → DMARC**，因为 §6.6.2 第 5 步需要两者输出。
- 应答：见 0.3。`p=reject` 命中 → `550 5.7.1`（**数据已全部收完**）；`p=quarantine` → `250` + 落 `Junk`；`p=none` → `250`。
- 写 `Authentication-Results` 的 `dmarc=` 项（RFC 7489 §11.2 注册了 dmarc 方法的结果码 none/pass/fail/temperror/permerror；property 用 `header.from`，ptype `header` 依 RFC 8601 §2.3）。

**精确示例字节**（pass，p=reject 已发布）：

```
Authentication-Results: mail.example.com;\r\n
\tdmarc=pass (p=reject sp=reject) header.from=example.org\r\n
```

fail + reject：

```
Authentication-Results: mail.example.com;\r\n
\tdmarc=fail reason="p=reject" header.from=bank.example\r\n
```

无记录：

```
Authentication-Results: mail.example.com;\r\n
\tdmarc=none header.from=example.org\r\n
```

### 3.4 Rust 实现要点

- **模块边界**：`dmarc::{record, discover, align, policy, report::{aggregate, parse}, psl}`；`psl` 内嵌 `public_suffix_list` 数据并提供 `org_domain(&DomainName) -> DomainName`，单测必须覆盖 `a.b.example.co.uk → example.co.uk` 与 `x.example.com → example.com`。
- **PSL 是硬依赖**，不是可选优化：`example.com` 与 `mail.example.com` 都解析到 `example.com`，D14 的双域名兼容全靠它。
- **DNS 上限**：DMARC 最多 3 次查询（子域记录、组织域记录、`_report._dmarc` 校验）；策略记录缓存键 = 域，TTL clamp `[60s, 3600s]`，条数 ≤ 1024。
- **`rua` 上限**：单记录最多解析 **5** 个 URI；超过 5 个只取前 5 个并记指标（防止一条记录把我们变成放大器）。URI 长度 ≤ 2048；只接受 `mailto:` 与 `https:`。
- **聚合报告生成上限**：单报告解压前 ≤ 10MiB（§7.2.1.1 提到常见接收方限制就是 10MB），超出则按 `date_range` 切分；报告保留 30 天；发送失败按 24h 指数退避重试 5 次。
- **`fo` 与 `ruf`**：本站**不生成** forensic 失败报告（含个人数据，隐私代价高，1–10 用户无收益）；`ruf` 只解析不使用，`fo` 只记录。
- **时间**：`date_range.begin/end` 是 Unix 秒（Appendix C），存储与日志一律 UTC。
- **应答文本**：`550 5.7.1 Email rejected per DMARC policy for <from_domain>`（§10.3 明确建议把 "DMARC" 写进应答文本，便于对端机器识别）。

### 3.5 验收测试点

| 场景 | 断言 |
|---|---|
| SPF pass（MAIL FROM 域 = From 域）+ 无 DKIM | `dmarc=pass`，`p=reject` 时仍 `250` |
| **负例**：SPF pass 但 MAIL FROM 是 `bounce.example.net`，From 是 `example.org`（不对齐） | `dmarc=fail`；若 `_dmarc.example.org` 为 `p=reject` → DATA 后 `550 5.7.1` |
| **负例**：DKIM 签名 `d=example.net`，From `example.org` | `dmarc=fail`（未对齐） |
| DKIM `d=mail.example.org`，From `example.org`，`adkim=r` | `dmarc=pass`（relaxed 组织域相同） |
| 同上但 `adkim=s` | `dmarc=fail`（strict 要求完全相等） |
| **负例**：两个 `From` 头 | `550 5.6.0`（或本站统一的报文格式错应答），不进入 DMARC 评估 |
| `p=quarantine` + fail | `250`，邮件落到 `Junk`（断言 Maildir 目录名） |
| `pct=50` + 100 封构造相同 message-id 的信 | 采样判定与 `xxh3` 断言一致（确定性，可复现），拒绝数 = 50±0 |
| **负例**：`rua=mailto:evil@attacker.example`，无 `_report._dmarc` 授权 | 不发送任何报告；指标 `dmarc_rua_unauthorized` +1 |
| **负例**：DMARC 记录 `v=DMARC1; p=reject`（缺 `rua`） | 正常执行 reject，不因缺 `rua` 报错 |
| **负例**：`_dmarc` 返回两条 TXT | 不应用 DMARC（`dmarc=none`），不挑一条 |
| **负例**：策略记录 DNS 超时 | `dmarc=temperror`，`250`（fail-open），审计记 `dmarc_fail_open` |
| **负例**：rua 报告是 zip bomb（1KB → 500MB） | 拒绝解压，整份丢弃，进程 RSS 不变（断言采样值） |
| 组织域单测 | `a.b.c.d.example.com → example.com`；`foo.bar.co.uk → foo.co.uk`；`foo.github.io → foo.github.io`（PSL 私有段） |

---

## 4. ARC（RFC 8617）

### 4.1 用途

当邮件经过会改写内容的中间人（转发、邮件列表、扫描服务）后，DKIM 往往必然失效、SPF 也随转发方变化，DMARC 就会误杀正常邮件。ARC 让每个中间人把"我到达时看到的认证结论"（AAR）和"我看到的这条消息"（AMS）签下来、再用 AS 把整条链封起来，最终投递方能顺着链看到**上游当时的**认证结果，从而在 DMARC 失败时仍能做出合理判断。

### 4.2 算法/校验流程

1. **收集 ARC Set**（§5.2 第 1 步）：按实例号 `i=` 分组，每个 Set 必须恰好一个 AAR + 一个 AMS + 一个 AS（§4.2.1）。**上限 50 个 Set**，超过 → `cv=fail` 立即结束（§5.2 第 1 步）。
2. **最高实例 cv 检查**（§5.2 第 2 步）：最高实例的 AS 若 `cv=fail` → 整链 `cv=fail`，结束。
3. **结构校验**（§5.2 第 3 步，三个条件全要满足）：
   - 每个 Set 三件套齐全；
   - 实例号从 1 到 N 连续、无空洞、无重复；
   - 所有 AS 的 `cv` 不得为 `fail`；`i>1` 必须为 `pass`，`i=1` 必须为 `none`。
   任一不满足 → `cv=fail`，结束。
4. **验证最高实例的 AMS**（§5.2 第 4 步）：AMS 与 DKIM-Signature 语法相同（§4.1.2），但没有 `v=`、`i=` 换成实例号；校验其 body hash 与头签名。失败 → `cv=fail`。
5. **（可选）oldest-pass**（§5.2 第 5 步）：从 N-1 递减验证各 AMS，遇到实例 M 失败则 `oldest-pass = M+1`；全通过则 `oldest-pass = 0`。**此步不影响链的有效性**。
6. **从高到低验证每个 AS**（§5.2 第 6 步）：AS 的签名覆盖范围见 §5.1.1——把 ARC Set 的头字段**按实例号递增**（从 1 开始，含本次要封的 Set）依次喂入哈希；**同一个 Set 内的顺序固定为 AAR → AMS → AS**。AS 只用 `relaxed` header canonicalization，**不含正文、无 `bh=`**，且**禁止 `h=` 标签**（出现 `h=` 必须判 `cv=fail`）。任一 AS 验证失败 → `cv=fail`。
7. **结束**：全过 → `cv=pass`。
8. **`cv=fail` 的后果**（§5.2）：**必须**与"没有链"同样对待；§5.2.1 强调所有错误（含 DNS 失败）都是永久性的，**不允许**因为 DNS 临时错就放行/重试。
9. **封链（Sealer）**（§5.1）：只在两种情况下有意义——(a) 我们是"会修改消息或改变信封的中间人"（转发、重写）；(b) 我们要把本地的认证结论传递下去。封链时必须把本地 AAR 与 AMS 一起放进新 Set，`i` = 现有最大实例 + 1（无链则 1）；若检测到链已损坏，则按 §5.1.2 只对"自己新建的这一个 Set"签名并标 `cv=fail`。§5.1.3：一封邮件**只能有一条 ARC 链**，断了不能续接。

### 4.3 与 SMTP 收信流程的接入点

- 接入点：end-of-data 之后，与 DMARC **并行**评估，但**不参与 DMARC 判定输入**（DMARC §6.6.2 的输入只有 SPF 与 DKIM；ARC 的价值是在 DMARC fail 时给本地策略一个"上游说过什么"的证据）。
- 输入：头块里的 AAR/AMS/AS（无需正文之外的额外 IO；AMS 的 body hash 复用第 2 节的流式哈希通道）。
- 应答码：**任何 ARC 结果都不改变 SMTP 应答**。RFC 8617 §5.2 要求 `cv=fail` 按无链处理；§5.2.2 只允许 MAY 用 `5.7.29`（ARC validation failure）或 `5.7.26`，不是必须。本站选择不拒绝，理由：ARC 链断裂最常见原因是上游实现缺陷，直接拒信会丢正常邮件。
- 写 `Authentication-Results` 的 `arc=` 项，property 用 §6 定义的 `smtp.remote-ip` 与 `header.oldest-pass`。

**精确示例字节**：

```
Authentication-Results: mail.example.com;\r\n
\tarc=pass (i=2) smtp.remote-ip=203.0.113.7 header.oldest-pass=0\r\n
```

链断：

```
Authentication-Results: mail.example.com;\r\n
\tarc=fail reason="cv=fail at AS instance 2"\r\n
```

无链：

```
Authentication-Results: mail.example.com;\r\n
\tarc=none\r\n
```

### 4.4 Rust 实现要点

- **模块边界**：`arc::{parse_sets, validate, seal}`；`validate` 复用 `dkim::canonicalize::header`（relaxed）与 `dkim::verify` 的 RSA 验签，不复制密码学代码。
- **上限值**：Set 数 50（RFC 硬性）；实例号 1–50（§4.2.1，超范围即结构错）；AAR 单头 ≤ 64KiB；AMS/AS 单头 ≤ 16KiB；ARC 相关 DNS 查询每封 ≤ 64 次（50 个 Set × 2 个密钥，但同域名密钥走缓存，实际远低）；超出预算 → `cv=fail` + 指标，**不得**触发 4xx。
- **签名前提（S 能被信任的条件）**：只有当"我们自己的 AAR 内容是真实执行过的结果"时，封链才有意义；因此 sealing 必须在 DKIM/DMARC 都算完之后，且 AAR 只能写本次实测结果（§4.1.1）。另外，§6 要求 AAR 里**不能**包含会被下游删除的头字段引用。
- **MVP 范围**：只做**验证**，不做 sealing。理由：MVP 的投递路径是"收下 → 存 Maildir"，我们不是中介；一旦实现 O7 的转发/别名重写（会改信封或正文），**必须**同时实现 sealing，否则转发出去的邮件 DMARC 必败而下游无法区分。
- **绝不能做的事**：把 `cv=fail` 当成"DMARC fail 的豁免"；把 ARC 结果写进 DMARC 的输入。RFC 8617 §7.2.1 讨论的 "DMARC Local Policy Overrides" 是**本地策略层**的选择，不是协议嵌套。

### 4.5 验收测试点

| 场景 | 断言 |
|---|---|
| 三个 Set 的完整合法链 | `arc=pass`，`header.oldest-pass=0`，SMTP `250` |
| **负例**：中间 Set（i=2）的 AMS 被改一个字节 | `arc=fail`，SMTP 仍 `250`（不拒） |
| **负例**：i=1 的 AS `cv=fail` | `arc=fail`（结构条件 C 不满足），`failed_step=CvFail` |
| **负例**：Set 实例号 1,2,4（缺 3） | `arc=fail`，`failed_step=NotContinuous` |
| **负例**：51 个 Set | `arc=fail`，`failed_step=TooManySets`，且不因 51 个 Set 的解析而 OOM（断言 RSS 增量 < 2MiB） |
| **负例**：AS 里塞 `h=` 标签 | `arc=fail`（§4.1.3 规定 `h=` 不合法且必须导致 cv=fail） |
| **负例**：AS 验签用的 DNS 超时 | `arc=fail`（§5.2.1：所有失败皆永久），SMTP `250` |
| **负例**：i=1 的 AS `cv=pass`（应为 `none`） | `arc=fail` |
| 同一封邮件两个 Set 的 i 都是 2 | `arc=fail`，`failed_step=NotContinuous`（重复） |
| **重放**：把一条合法的 i=1 Set 复制成 i=2（头内容全同） | `arc=fail`（AS 的签名覆盖含实例号，复制后必然验不过） |

---

## 5. MTA-STS（RFC 8461）

### 5.1 用途

RFC 8461 §2 指出问题：机会式 STARTTLS 可被中间人剥离（降级攻击）。MTA-STS 让收件域用 DNS + HTTPS 发布"我的 MX 必须走 TLS、且证书必须匹配这些名字"，发件方据此**强制**校验，失败就不投递。它解决的是**出站**方向的下行降级，同时对我们自己**入站**方向也能让对端更信任。

### 5.2 算法/校验流程

1. **TXT 发现**（§3.1）：查 `_mta-sts.<policy_domain>` TXT，内容形如 `v=STSv1; id=20160831085700Z;`。要求：以 `v=STSv1` 开头；`id=` 为 1–32 个 ALPHA/DIGIT；多字符串按**无空格拼接**处理；可以跟随 CNAME（§3.1 明确 MUST follow）；过滤后**不是恰好 1 条** → 视为无策略（但这**不**清除已缓存策略，见 §5.1）。
2. **HTTPS 取策略**（§3.2/§3.3）：`https://mta-sts.<policy_domain>/.well-known/mta-sts.txt`。硬性要求：
   - 证书对 `mta-sts.<policy_domain>` 的 **DNS-ID** 有效（§3.3；只匹配 DNS-ID，通配符只允许在完整最左标签）；
   - HTTP 状态必须是 **200**；**HTTP 3xx 一律不跟随**；**不得使用 HTTP 缓存**；
   - `Content-Type` SHOULD 为 `text/plain`；
   - 取回失败后，**同一 id 的再次尝试间隔 ≥ 5 分钟**（§3.3 明确建议）。
3. **策略解析**（§3.2）：CRLF 分隔的 `key: value`，键为 `version`（必须 `STSv1`）、`mode`（`enforce`/`testing`/`none`）、`max_age`（非负整数，**上限 31557600**）、`mx`（1 个或多个，支持 `*.` 前缀通配，IDN 必须是 A-label）。`mx` 可重复；其它键重复时**只取第一份**；未知键忽略。
4. **缓存**（§5.1）：缓存键 = policy_domain，值 = (policy, id, fetch_time)。有效条件 = `now - fetch_time < max_age`。每次投递前比 `id`，id 变了就重取。
5. **应用**（§5）：对每个候选 MX 按优先级尝试，先做 MX 匹配（`mx:` 模式），再做证书校验（§4.1/§4.2：证书 SAN 要覆盖 MX 主机名）。
   - `enforce`：MX 不匹配、证书不合法、或不支持 STARTTLS → **不得投递到该主机**；
   - `testing`：允许投递，但要发 TLS-RPT 报告；
   - `none`：等同无策略。
6. **失败回退**（§5）：`enforce` 下永久失败之前，**必须先查一次 `_mta-sts` 的 `id`** 看策略是否更新；没有更新则按普通临时投递失败重试（不得直接 bounce）。
7. **报告**（§6）：若同时实现 TLS-RPT，以下事件必须可报告：有有效 TXT 但 HTTPS 取策略失败；有缓存策略时任何取策略失败（`mode=none` 除外）；投递时 MX 不支持 STARTTLS 或证书校验失败（`mode=none` 除外）。

### 5.3 与 SMTP 收信流程的接入点

MTA-STS **不参与收信应答**，它只作用于**出站投递**与**入站发布**：

- 出站：在 DNS MX 解析之后、TCP 连接之前读策略缓存；TLS 握手后校验证书；失败时按 §5 处理（跳过该 MX / 延迟投递）。
- 入站发布（O12：MVP 内做，成本低）：需要两项外部资源——
  1. DNS：`_mta-sts.example.com` 与 `_mta-sts.mail.example.com` 各一条 TXT `v=STSv1; id=<版本号>`（D14 两域都要，因为两个域都可能被当成收件域）；
  2. HTTPS：`https://mta-sts.example.com/.well-known/mta-sts.txt` 与 `https://mta-sts.mail.example.com/...`，由 nginx 静态返回 `text/plain`，**不得**重定向到裸域（§3.3 禁止 3xx）。
- 本策略内容：

  ```
  version: STSv1
  mode: enforce
  mx: mail.example.com
  mx: *.example.com
  max_age: 604800
  ```

  证书必须覆盖 `mta-sts.example.com` 与 `mta-sts.mail.example.com`（现网证书 `CN=mail.example.com` 不含，需加 SAN，见 DECISIONS 已知环境事实）。
- 收信侧写 `Authentication-Results`？**不写**——MTA-STS 不是消息认证方法，不产生 message 级结果。它的结果只进出站队列记录与 TLS-RPT。

### 5.4 Rust 实现要点

- **模块边界**：`mtasts::{txt, policy, fetch, cache, apply}`；`fetch` 用 `reqwest`（rustls）或 `hyper`，**禁用重定向**（`.redirect(Policy::none())`）与 HTTP 缓存，超时 10s，body 上限 **64KiB**（策略文件远小于此）。
- **`max_age` 上下限**：RFC 只给上限 `31557600`（一年），没给下限。本站本地策略：解析后 clamp 到 `[86400, 31557600]`；低于 86400 视为发布方配置过短，向上取到 86400 并记指标 `mtasts_max_age_clamped`（这是本地加固，不是 RFC 要求，必须写在代码注释里标明）。
- **缓存上限**：策略缓存 ≤ 256 条（1–10 用户实际只有个位数目标域），每条策略 ≤ 64KiB，总占用 < 16MiB；LRU 淘汰。
- **并发**：同一 policy_domain 的 fetch 用 single-flight，避免 100 封邮件同时拉同一个策略。
- **不得阻塞**：出站投递 worker 里 fetch 策略必须 `await` 或走独立 task；DNS TXT 查询走有界线程池。
- **失败分类**（对接 TLS-RPT §4.3.2.2）：`sts-policy-fetch-error`（取不到）、`sts-policy-invalid`（格式坏）、`sts-webpki-invalid`（HTTPS 证书不合法）。
- **与 DANE 的冲突**：若目标域同时有 DANE 与 MTA-STS，见 6.4。

### 5.5 验收测试点

| 场景 | 断言 |
|---|---|
| 发布 `mode: enforce` + `mx: mail.example.com`，对端 MX 匹配且证书合法 | 出站投递成功，日志 `mtasts=ok` |
| **负例**：MX 证书 SAN 不覆盖 `mail.example.com` | `enforce` 下**不投递**；队列状态为延迟，不是 bounce |
| **负例**：策略 `max_age: 0` | 解析后 clamp 到 86400，指标 `mtasts_max_age_clamped` +1；且不因此无限 refresh |
| **负例**：`https://mta-sts.example.com/` 返回 301 到别的域 | 不跟随，判 `sts-policy-fetch-error`，按缓存策略继续（缓存有效时） |
| **负例**：policy 文件 100KiB | 超过 64KiB 上限，判 `sts-policy-invalid` |
| **负例**：`_mta-sts` 返回两条 `v=STSv1` | 视为无策略；**已缓存的策略仍生效**（§5.1 明确） |
| **负例**：TXT id 未变但缓存已过 max_age | 必须重新 fetch（不能只比 id） |
| 本域发布检查（集成测试） | `curl -sI https://mta-sts.example.com/.well-known/mta-sts.txt` 返回 200 + `Content-Type: text/plain`，且 body 首行是 `version: STSv1` |
| **负例**：`mode: enforce` 但 MX 只支持明文 | 不投递该 MX；若所有 MX 都失败 → 延迟投递 + 记 TLS-RPT `starttls-not-supported` |

---

## 6. DANE / TLSA（RFC 6698 + RFC 7672）

### 6.1 用途

MTA-STS 的信任根是 Web PKI（几百个 CA）；DANE 把"这个 MX 该用哪张证书"直接放进 DNSSEC 签名的 DNS 里，信任根变成"域名的 DNSSEC 链"。它同时**证明 TLSA 记录的存在**（所以 TLSA 存在就意味着对方承诺支持 TLS），从而消除 STARTTLS 剥离攻击，也无须依赖任何 CA。

### 6.2 算法/校验流程

1. **TLSA 记录结构**（RFC 6698 §2.1）：`usage selector matching-type data` 三个单字节 + 关联数据。
   - `usage`（§2.1.1）：`0` PKIX-TA（CA 约束）、`1` PKIX-EE（服务证书 + 必须过 PKIX）、`2` DANE-TA（自带信任锚）、`3` DANE-EE（只比证书，不查 PKIX）；
   - `selector`（§2.1.2）：`0` 整证书、`1` SubjectPublicKeyInfo；
   - `matching type`（§2.1.3）：`0` 精确匹配、`1` SHA-256、`2` SHA-512。
   - 推荐发布 `3 1 1`（DANE-EE + SPKI + SHA-256）：换证书不必改 DNS，只要密钥不变。
2. **名称构造**（RFC 7672 §2.2.3）：对每个 MX 主机名 `<mx>`，查 `_25._tcp.<mx>` 的 TLSA（端口不是 25 时换成实际端口）。MX 名是 CNAME/DNAME 别名且全链 "secure" 时，候选基域有两个：**展开后的名字优先，未展开的原名其次**；中间跳过的名字**不是**候选。
3. **前置条件**（§2.2.2）：必须先解析 A/AAAA——一是判断可达性，二是判断 CNAME 链的 DNSSEC 状态；若地址记录是 `insecure`，**不应**再去查 TLSA（否则会给那类 TLSA 查询会 SERVFAIL 的大厂域名制造永久延迟）。
4. **DNSSEC 状态处理**（§2.1.1）：
   - `secure` 且 ≥1 条可用记录 → **必须**用 TLS，**必须**按 TLSA 认证；建立不了认证通道 → 换下一个 MX 或延迟投递，**不得**明文投递；
   - `secure` 但所有记录都不可用（算法不支持等）→ **必须**用 TLS，但不要求认证；
   - `insecure` 或 DNSSEC 证明"不存在" → 退回机会式 TLS（可以明文）；
   - **任何查询错误**（bogus / indeterminate / SERVFAIL / 超时 / 畸形应答）→ **必须**把该 MX 视为不可达，**不得**向它投递（§2.1.2 原文："MUST treat that server as unreachable and MUST NOT deliver the message via that server"）。
5. **MX 顺序与 TLSA 的关系**（§2.2.1）：MX 必须按优先级排序；**低优先级但无 TLSA 的 MX 不得被"有 TLSA 的高优先级"越过**——防环优先于通道安全。
6. **强制 DANE**（§6，可选）：配置成 "mandatory DANE" 时，没有可用 TLSA 就延迟投递，绝不降级。
7. **身份校验**（§3.1.1 / §3.2）：DANE-EE(3) 不查 PKIX、不用做名字匹配（证书名可以与 MX 名不同）；DANE-TA(2) 要把匹配的证书当信任锚再走 PKIX 路径校验。

### 6.3 与 SMTP 收信流程的接入点

- 同样**不参与收信应答**，只作用于**出站投递的 TLS 阶段**。
- 顺序：MX 解析 → (DANE 查 TLSA，若启用) → 连接 → EHLO → STARTTLS → 校验（DANE 优先，MTA-STS 次之）→ 投递。
- 结果写：出站队列记录 + TLS-RPT（`tlsa-invalid` / `dnssec-invalid` / `dane-required`，RFC 8460 §4.3.2.1）。

### 6.4 本期判定：**MVP 不做 DANE 出站校验**，也不发布 TLSA

理由（成本，不是价值）：

1. 需要**完整的 DNSSEC 验证栈**：安全感知的 stub resolver + 信任锚（root KSK 轮换）+ `secure/insecure/bogus/indeterminate` 四态输出。一个只会说"查询成功/失败"的 resolver **不能**用于 DANE——RFC 7672 §2.1.1 明确 "Security-oblivious stub resolvers MUST NOT be used"，用错等于把降级攻击变成了"永远失败"。
2. 现网环境没有 DNSSEC：`example.com` 未签，发布 TLSA 也不会被采信；对端绝大多数域名也没签，收益接近 0。
3. 内存/复杂度：DNSSEC 验证 + 负缓存 + 信任锚会让 `hickory-resolver` 常驻内存与代码体积显著上升，与 C1 的内存预算（[内存预算](../architecture/memory-budget.md)）权衡不值。

**与 MTA-STS 的优先级**（为将来实现留接口）：两者都适用时 DANE **优先**（RFC 8461 §2 把 MTA-STS 定位为 DNSSEC 不可用时的替代）；若 DANE 判定为 "secure 且认证失败"，**不得**因为 MTA-STS 是 `testing`/`none` 就放行明文。将来实现时：先 DANE 结论，再 MTA-STS 结论，取**更严**者。

### 6.5 验收测试点（为将来实现预置，当前标记 `#[ignore]`）

| 场景 | 断言 |
|---|---|
| `_25._tcp.mx.example.com` 有 `3 1 1 <sha256>` 且证书 SPKI 匹配 | TLS 建立成功，`dane=pass` |
| **负例**：`3 1 1` 哈希不匹配当前证书 | 不投递该 MX，队列延迟（不是 bounce），TLS-RPT 记 `tlsa-invalid` |
| **负例**：TLSA 查询返回 SERVFAIL | 该 MX 视为不可达；若只有一个 MX → 延迟投递；**绝不明文投递** |
| **负例**：TLSA 存在但服务器不宣告 STARTTLS | 不投递；记 `starttls-not-supported`（TLSA 存在 = 服务器承诺过 TLS） |
| **负例**：MX 无 TLSA（secure 证明不存在） | 退回机会式 TLS，可明文 |
| **负例**：两个 MX，优先级 10 有 TLSA、20 无 TLSA | 先试 10；10 失败后试 20（不得因为 10 有 TLSA 就跳过 20 的顺序约束） |
| 名称构造单测 | `_25._tcp.mx.example.com.` 逐字节正确；端口 587 时变成 `_587._tcp.` |
| `2 0 1`（DANE-TA） | 用 TLSA 证书当信任锚走 PKIX，通过则 `dane=pass` |

---

## 7. TLS-RPT（RFC 8460）

### 7.1 用途

MTA-STS/DANE 一旦生效，失败就变成"静默不投递"，运维无法从用户投诉里发现问题。TLS-RPT 让收件域发布一个上报地址，发件方把 TLS 协商/策略失败按天聚合成 JSON 发过去，从而让收件域看到"谁在因为什么原因投递失败"——它既是运维工具，也是**攻击探测**工具（失败率突增通常意味着降级攻击）。

### 7.2 算法/校验流程

1. **策略发现**（§3）：查 `_smtp._tls.<domain>` TXT，格式 `v=TLSRPTv1; rua=<URI>[,<URI>]`。丢弃不以 `v=TLSRPTv1` 开头的记录；过滤后不是恰好 1 条 → 该域不实现 TLS-RPT。多字符串无空格拼接。`rua` 支持 `mailto:` 与 `https:`；`https:` 用 POST，**允许**忽略证书校验错误（§3 明确 MAY）。多个 `rua` 时至少要有一个投递成功才算成功。
2. **报告周期**（§4.1）：按 UTC 整日 `00:00–24:00`。
3. **报告结构**（§4.4 JSON schema）：顶层 `organization-name`、`date-range{start-datetime,end-datetime}`（RFC 3339）、`contact-info`、`report-id`、`policies[]`；每个 policy 含 `policy{policy-type,policy-string,policy-domain,mx-host}` + `summary{total-successful-session-count,total-failure-session-count}` + `failure-details[]{result-type,sending-mta-ip,receiving-mx-hostname,receiving-mx-helo,receiving-ip,failed-session-count,additional-information,failure-reason-code}`。
4. **枚举值**：
   - `policy-type`：`tlsa` / `sts` / `no-policy-found`；
   - `result-type`（§4.3.1–§4.3.2）：`starttls-not-supported`、`certificate-host-mismatch`、`certificate-expired`、`certificate-not-trusted`、`validation-failure`、`tlsa-invalid`、`dnssec-invalid`、`dane-required`、`sts-policy-fetch-error`、`sts-policy-invalid`、`sts-webpki-invalid`；
   - `failure-reason-code`：自由短文本（如 `X509_V_ERR_CERT_HAS_EXPIRED`），用于给 `certificate-not-trusted` / `validation-failure` 补充细节。
5. **传输**（§5）：文件名 `<sender>!<policy-domain>!<begin>!<end>[!<unique-id>].<ext>`（§5.1）；gzip 压缩（§5.2）；邮件传输时**必须有 DKIM 签名**，且签名**不得使用 `l=`**（§5.3：否则攻击者可以追加内容）；DKIM 的 `s=tlsrpt` service type SHOULD 存在。失败重试上限 **24 小时**，宜指数退避（§5.5）。
6. **不要求报告的事件**（§4.3.4）：网络繁忙、TCP 超时等瞬时错误不必上报。

### 7.3 与 SMTP 收信流程的接入点

- **出站**：投递 worker 在 TLS 失败/策略失败时写一条本地 `tls_failure_event`（结构化，落 SQLite），日终聚合生成 JSON，按 `_smtp._tls.<目标域>` 的 `rua` 发送。发送走自己的出站队列，**不阻塞收信**。
- **入站**：MVP **不提供**报告接收端点，因此也**不发布** `_smtp._tls.example.com`。依据 O12（TLS-RPT 聚合报告后续）。发布一个没人消费的 `rua` 只会给同行制造负担。
- 一旦后续实现接收：需要一个 `tlsrpt@example.com` 信箱 + 解析器（JSON，上限 10MiB，字段严格校验），并且**只对本站域的报告做处理**。

### 7.4 Rust 实现要点

- **模块边界**：`tlsrpt::{txt, event, aggregate, json, sender}`；`event` 是本地事件表结构，`aggregate` 负责按 (policy_type, mx-host, result_type, reason_code, sending_ip/24 或 /56) 聚合计数（避免按 IP 无限增长）。
- **上限值**：单份报告 ≤ 10MiB（JSON，压缩前）；`failure-details` 单报告 ≤ 1000 条，超出按 `result-type` 截断并记 `tlsrpt_truncated`；本地事件表保留 35 天，行数上限 100 万；聚合基数（distinct 组合）上限 10000，超出丢弃并记指标。
- **`rua` 解析**：与 DMARC 一样限 5 个 URI；`mailto:` 走自己的出站队列，`https:` 用 `reqwest` POST。
- **DKIM 签名报告**：复用第 2 节的签名器，且必须断言输出签名**不含 `l=`**（`s=tlsrpt`）。
- **时间边界**：按 UTC 切日；`date-range` 用 RFC 3339 `Z` 结尾。

### 7.5 验收测试点

| 场景 | 断言 |
|---|---|
| 出站 TLS 失败 3 次（证书过期） | 本地事件表 3 行；日终报告 `total-failure-session-count=3`，`result-type=certificate-expired` |
| 报告文件名 | 匹配 `<sender>!<policy-domain>!<begin>!<end>.json.gz`，时间戳是当日 00:00 与 24:00 的 Unix 秒 |
| **负例**：`_smtp._tls` 返回两条记录 | 不上报（视为该域不实现 TLS-RPT） |
| **负例**：`mailto:` 投递失败 | 24 小时内指数退避重试；超 24h 放弃并记指标，不无限重试 |
| **负例**：报告里出现 `l=` 的 DKIM 签名 | 单测断言签名器输出的 `DKIM-Signature` 不含 `l=` 标签 |
| **负例**：`rua=https://...` 且证书不受信 | 按 §3 允许忽略证书错误继续 POST；失败也只重试到 24h |
| 成功会话 | 计入 `total-successful-session-count`，不产生 `failure-details` |
| 瞬时 TCP 超时 | 不产生 failure-details（§4.3.4 不要求上报） |

---

## 8. BIMI（`draft-brand-indicators-for-message-identification`，**不是 RFC**）

BIMI 让域名在 DMARC 强执行的前提下，把品牌标识（SVG 徽标）发布到 DNS，由支持的 MUA 在收件箱里展示。**前提条件**：该域必须已发布 DMARC 且 `p` 为 `quarantine` 或 `reject`，否则任何 MUA 都不应展示。

要点：发布记录在 `_bimi.<selector>.<domain>`（默认 selector 为 `default`）TXT，含 `v=BIMI1; l=https://...svg; a=https://...pem`；`l=` 指向的 SVG 必须是 **SVG Tiny Portable/Secure (SVG P/S)** 子集（禁脚本、禁外部引用、禁动画、尺寸与文件体积受限），`a=` 是可选的授权证据（VMC 等）。

本节**故意不给任何 § 引用**：BIMI 只有草案编号，草案的章节号会随版本变动；照抄一个"看起来像 RFC"的 § 比不写更有害。第 0.2 节的数据结构与第 9 节的打分表里也不含任何 BIMI 字段。

**本站判定：不做，且不发布。** 理由三条：(1) 展示权完全在各家 MUA/邮箱服务商手里，本站自建的 IMAP 客户端生态里没有渲染方；(2) 需要 VMC/授权证书链（`a=`），是外部付费审计，1–10 用户的内部域没有任何品牌收益；(3) SVG P/S 校验器是额外的解析攻击面，与 D2 的安全目标相反。

**"不做"落到代码上的具体含义**（验收时可 grep 断言）：收信路径里**不出现** `_bimi` 的 DNS 查询（DNS 预算表 9.3 不为它留额度）；不引入任何 SVG/XML 渲染依赖（避免把解析攻击面带进依赖树）；`bimi::publish()` 保留空实现 + 配置开关 `bimi.enabled=false`，指标 `bimi_publish_enabled` 恒为 0。

**如果将来要做**，前置链路必须先是：`_dmarc` 升到 `p=reject` 稳定运行 ≥ 30 天 → 申请授权的 Mark Certificate → 发布 `_bimi` → 实现 SVG P/S 白名单校验（拒绝 `<script>`、`<foreignObject>`、外部 `href`、`<animate>`），且校验失败只降级为"不显示"，绝不影响邮件投递。

---

## 9. 策略执行与打分

### 9.1 输入信号 → 动作

评分只做**排序与归档**，不做不可解释的黑盒。最终动作由"硬规则 + 分数"两级决定。

| # | 输入信号组合 | 动作 | 应答码 | 落盘 | 审计 |
|---|---|---|---|---|---|
| 1 | DMARC pass（且 `p=reject`） | 正常投递 | `250` | `new/` | 不记 |
| 2 | DMARC fail + `p=reject` + pct 命中 | 拒绝 | `550 5.7.1` | 不落盘（删 tmp） | 记 |
| 3 | DMARC fail + `p=quarantine` + pct 命中 | 投垃圾箱 | `250` | `Junk/` | 记 |
| 4 | DMARC fail + `p=none` | 投递 + 打标记 | `250` | `new/` | 记 |
| 5 | DMARC fail，但 ARC `cv=pass` 且 ARC 记录的上游结果是 SPF/DKIM pass | **降级为投递**（本地策略覆盖，RFC 8617 §7.2.1） | `250` | `new/` + 标记 | 记 |
| 6 | DMARC pass，但 SPF `softfail` | 投递 + 轻微降权 | `250` | `new/` | 不记 |
| 7 | DKIM 全 fail 且 SPF fail 且无 DMARC 记录 | 投递 + 高熵标记（无策略域无法强制） | `250` | `Junk/`（阈值命中） | 记 |
| 8 | SPF fail（MAIL FROM） | 拒绝在 MAIL FROM | `550 5.7.23` | 不落盘 | 记 |
| 9 | SPF temperror | 延迟 | `451 4.7.24` | 不落盘 | 记 |
| 10 | DNSBL 命中 | 拒绝 | `550 5.7.1` | 不落盘 | 记 |
| 11 | 速率超限（消息） | 延迟 | `450 4.7.0` | 不落盘 | 记 |
| 12 | 速率超限（连接） | 断开 | `421 4.7.0` | — | 记 |
| 13 | ARC `cv=fail` | 不影响投递，只降权 | `250` | `new/` | 记 |
| 14 | MTA-STS `enforce` 校验失败（出站） | 换 MX / 延迟 | 入站无关 | 队列 | 记 |
| 15 | 头部块 > 512KiB / `From` 缺失或重复 | 过大 → `552 5.3.4`；格式错 → `550 5.6.0`；均不落盘 | RFC 3463 §3.4(`X.3.4`) / §3.7(`X.6.0`)；RFC 5321 §4.2.3 |

**分数是显式的整数加权**（便于回归测试断言），建议初始值：`dmarc_pass +40`、`dmarc_fail -60`、`dkim_pass（对齐）+20`、`dkim_fail -10`、`spf_pass +20`、`spf_softfail -15`、`spf_fail -50`、`arc_pass +10`、`arc_fail -5`、`dnsbl_hit -100`（直接拒绝）。阈值：`< -50` 进 `Junk`，`>= -50` 进 `new/`。数值放配置文件，**不得硬编码**，且每条打分必须有 `reason` 记进审计日志（可解释性）。

### 9.2 类型化错误 → SMTP 应答码

| 错误类型（`AuthError`） | 基础码 | 增强码 | 触发点 |
|---|---|---|---|
| `SpfTemp(DnsTimeout \| DnsServfail)` | `451` | `4.7.24` | MAIL FROM |
| `SpfPerm(TooManyLookups \| VoidLookupLimit \| RecordSyntax)` | 不拒绝 | 记 `spf=permerror` | MAIL FROM |
| `Policy(SpfFail)` | `550` | `5.7.23` | MAIL FROM |
| `Policy(DnsblHit)` | `550` | `5.7.1` | MAIL FROM |
| `Policy(DmarcReject)` | `550` | `5.7.1` | end-of-data |
| `Policy(MalformedFrom)` | `550` | `5.6.0` | end-of-data |
| `DmarcTemp(DnsTimeout)` | 不拒绝（fail-open） | 记 `dmarc=temperror` | end-of-data |
| `RateLimited(Conn)` | `421` | `4.7.0` | 任意 |
| `RateLimited(Msg)` | `450` | `4.7.0` | RCPT / DATA 前 |
| DKIM 任何失败 | 无 | — | 仅记账 |

**应答文本**统一模板，且多行时每行都带同一个码（RFC 5321 §4.2.1）：`550 5.7.1 <SUMMARY>: <detail>`，detail 里必须含 `SPF`/`DKIM`/`DMARC`/`ARC`/`DNSBL` 之一，便于对端机器识别（RFC 7489 §10.3 建议）。

**增强码的出处**（避免实现时瞎猜）：三点式码的模板来自 RFC 3463——`X.7.1`（RFC 3463 §3.8，Delivery not authorized）、`X.7.0`（§3.8，Other or undefined security status）、`X.6.0`（§3.7，Other or undefined media error）、`X.3.4`（§3.4，Message too big for system）、`X.4.x`（§3.5，网络与路由）。**SPF 专用码 `X.7.23`/`X.7.24` 来自 RFC 7372 §3**：该文档 updates RFC 7208，并明确用它们取代 RFC 7208 §8.4/§8.6 原来给的 `5.7.1`/`4.4.3`，本项目采用更新后的码。**ARC 专用码 `X.7.29` 来自 RFC 8617** 的 IANA 段。其余 `5.7.1`（DMARC、DNSBL）按 RFC 3463 §3.8 自行实例化，不借用 SPF 的专用码。

### 9.3 性能与内存

- **DNS 缓存**：单一进程内共享。key = `(rcode, name, qtype)`，**条数上限 2048**，TTL clamp `[30s, 3600s]`（negative 缓存 TTL 取 SOA MINIMUM 与 300s 的较小者），LRU。总内存上界：2048 × (256B key + 512B value) ≈ 1.5MiB，可接受。
- **每封邮件 DNS 预算**：SPF 10（+2 `exp`）、DKIM 16、DMARC 3、ARC 64、MTA-STS 2（出站）。**超预算行为**：该子检查按"暂时无法完成"处理（SPF→temperror，DKIM→temperror，ARC→cv=fail），**不得**把预算耗尽转成 `fail`（否则攻击者可借 DNS 放大制造误拒）。
- **并发上限**：DNS 在途查询全局 64，每封邮件 12；DKIM/DMARC/ARC 的 CPU 校验并发 4（每 worker 一个），单封邮件 50MB 正文的哈希按 64KiB 块流式，单封峰值内存 = 头块上限 512KiB + 4 个哈希 context（< 4KiB）+ 64KiB 读缓冲 ≈ 580KiB。**同一条连接上不并发做两遍扫描**。
- **总时限**：SPF 20s（RFC 7208 §4.6.4 的下限要求）；DKIM 60s；DMARC 10s；ARC 30s；单封邮件认证总预算 120s，超时按 `451 4.7.0` 延迟（有类型的 `AuthTimeout`）。
- **背压**：认证任务进有界队列（容量 64），满了就延迟 `452 4.7.0`/"try again later"，**不丢邮件也不无界排队**（CONTRIBUTING.md §2）。

---

## 10. 验收测试点汇总

约定：每条都能写成"裸 TCP 发包 → 断言应答字节 / 读 Maildir 文件 → 断言头部字节"。`负` = 负例。

| # | 场景（输入构造） | 期望可观测结果 | 关联 RFC § |
|---|---|---|---|
| 1 | 合法 SPF pass + DKIM pass + DMARC pass 的邮件 | `250 2.0.0`；文件头部含 `Authentication-Results: mail.example.com;` 与 `spf=pass`、`dkim=pass`、`dmarc=pass`、`arc=none` | RFC 7208 §9.2；RFC 8601 §4 |
| 2 | SPF fail（源 IP 不在记录内） | MAIL FROM 应答 `550 5.7.1`；**未收到 354** | RFC 7208 §8.4 |
| 3 | 负 伪造 HELO：HELO 声明 `mail.bank.example` 但 SPF fail，MAIL FROM 是自己域 | HELO 预检判 fail 时仍按 MAIL FROM 结论走，不因 HELO 单独拒信（除非配置开启严格 HELO 模式） | RFC 7208 §2.3/§2.4 |
| 4 | 负 空反向路径 + `-all` | `250`，头里 `identity=helo` 或合成 postmaster；**不得 550** | RFC 7208 §2.4；RFC 5321 §4.5.5 |
| 5 | 11 个 `include` 的 SPF 记录 | `spf=permerror`，`dns_queries_used` 不超过 10，SMTP `250` | RFC 7208 §4.6.4 |
| 6 | 负 第 3 个 void lookup | `permerror`，`void_lookups_used=2` 即止 | RFC 7208 §4.6.4/§11.1 |
| 7 | SPF DNS SERVFAIL | `451 4.7.24` | RFC 7208 §8.6 + RFC 7372 §3 |
| 8 | 宏 `%{ir}.%{l1r+-}._spf.%{d}` 展开 | 单测逐字节断言 | RFC 7208 §7.2/§7.3 |
| 9 | 负 `%` 后非法字符 | 记录语法错 → `permerror` | RFC 7208 §7.3 |
| 10 | 正确 `rsa-sha256` relaxed/relaxed 签名 | `dkim=pass`；三个 `header.d/s/a` 属性正确 | RFC 6376 §3.4.2/§6.1.3 |
| 11 | 空正文 body=simple | body 哈希 == `frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=` | RFC 6376 §3.4.3 |
| 12 | 空正文 body=relaxed | body 哈希 == `47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=` | RFC 6376 §3.4.4 |
| 13 | 负 签名后改正文 | `dkim=fail`，SMTP `250` | RFC 6376 §6.1.3 |
| 14 | 负 签名后追加未签名头 | 仍 `dkim=pass`（证明未过度校验） | RFC 6376 §3.7 |
| 15 | 负 截断 `b=` | `dkim=fail`，无 panic | RFC 6376 §6.1.1 |
| 16 | 负 `h=` 不含 From | `dkim=neutral`，不计入 DMARC 对齐 | RFC 6376 §6.1.1 |
| 17 | 负 `l=` 签名 + 正文追加 | `dkim=policy`，DMARC 不因它 pass | RFC 6376 §8.2/§6.1.3 |
| 18 | 负 `d=`/`i=` 域不匹配 | 签名被忽略，`dkim=neutral` | RFC 6376 §6.1.1 |
| 19 | 负 DKIM 公钥 DNS 两条 | `dkim=neutral`，不随机选 | RFC 6376 §3.6.2.2 |
| 20 | 9 个签名头 | 只验 8 个，第 9 个记 neutral，指标 +1 | RFC 6376 §6.1 |
| 21 | 负 DMARC 对齐失败但 SPF pass（MAIL FROM 域≠From 域） | `dmarc=fail`；`p=reject` 时 end-of-data 后 `550 5.7.1` | RFC 7489 §3.1.2/§6.6.2 |
| 22 | `adkim=s` 且 `d=mail.example.org`、From=`example.org` | `dmarc=fail`（strict） | RFC 7489 §6.3 |
| 23 | 负 两个 `From` 头 | `550 5.6.0`，不进 DMARC | RFC 7489 §6.6.1 |
| 24 | `p=quarantine` + fail | `250`，落到 `Junk/` | RFC 7489 §6.3 |
| 25 | `pct=50` 确定性采样 | 拒绝数与 `xxh3` 预计算一致 | RFC 7489 §6.6.4 |
| 26 | 负 `rua` 跨组织且无 `_report._dmarc` 授权 | 不发报告，`dmarc_rua_unauthorized` +1 | RFC 7489 §7.1 |
| 27 | 负 `_dmarc` 两条 TXT | `dmarc=none` | RFC 7489 §6.6.3 |
| 28 | 负 DMARC 记录 DNS 超时 | `dmarc=temperror`，`250`（fail-open） | RFC 7489 §6.6.3 |
| 29 | 负 rua 报告 zip bomb | 整份丢弃，RSS 增量 < 1MiB | RFC 7489 §7.2 |
| 30 | 合法 3 段 ARC 链 | `arc=pass`，`header.oldest-pass=0` | RFC 8617 §5.2 |
| 31 | 负 ARC 中间 Set 被改 | `arc=fail`，SMTP 仍 `250` | RFC 8617 §5.2 |
| 32 | 负 ARC 实例号不连续（1,2,4） | `arc=fail`，`failed_step=NotContinuous` | RFC 8617 §5.2(3B) |
| 33 | 负 ARC 51 个 Set | `arc=fail`，内存增量 < 2MiB | RFC 8617 §5.2(1) |
| 34 | 负 AS 含 `h=` 标签 | `arc=fail` | RFC 8617 §4.1.3 |
| 35 | 负 MTA-STS policy 过期（`max_age` 已过且 id 未变） | 重新 fetch；fetch 失败时按缓存策略继续 | RFC 8461 §5.1 |
| 36 | 负 MTA-STS policy 返回 301 | 不跟随，`sts-policy-fetch-error` | RFC 8461 §3.3 |
| 37 | 负 TLSA 哈希不匹配（将来，`#[ignore]`） | 不投递该 MX，延迟而非 bounce | RFC 7672 §2.2 |
| 38 | 负 TLSA 查询 SERVFAIL（将来） | 该 MX 视为不可达，绝不明文投递 | RFC 7672 §2.1.2 |
| 39 | 负 TLS-RPT 上报失败 | 24h 内指数退避，超时放弃并记指标 | RFC 8460 §5.5 |
| 40 | 负 重放：把一封昨天通过认证的邮件原样再投一次 | SPF/DKIM/DMARC 结果与昨天一致（协议本身不防重放）；若 `x=` 已过期则 `dkim=fail`；审计日志记 `replay_suspect`（按 Message-ID + 时间窗去重） | RFC 6376 §3.5(`x=`)；RFC 8617 §9.5 |

---

## 11. 参考

| RFC | 标题 | 一行用途 |
|---|---|---|
| RFC 7208 | Sender Policy Framework (SPF) for Authorizing Use of Domains in Email | 信封发件域的 IP 授权，含 10 次查询 / 2 次 void 硬上限 |
| RFC 6376 | DomainKeys Identified Mail (DKIM) Signatures | 头部+正文的密码学签名与验证 |
| RFC 7489 | Domain-based Message Authentication, Reporting, and Conformance (DMARC) | From 域对齐、策略执行与聚合报告 |
| RFC 8617 | The Authenticated Received Chain (ARC) Protocol | 跨中间人的认证断言之链式封存 |
| RFC 8461 | SMTP MTA Strict Transport Security (MTA-STS) | 基于 HTTPS 策略的出站 TLS 强制 |
| RFC 6698 | The DNS-Based Authentication of Named Entities (DANE) TLSA Protocol | TLSA 记录结构与证书关联 |
| RFC 7672 | SMTP Security via Opportunistic DANE TLS | SMTP 场景下的 DANE 具体应用与 DNSSEC 错误处理 |
| RFC 8460 | SMTP TLS Reporting | TLS 失败的聚合上报（JSON） |
| RFC 8601 | Message Header Field for Indicating Message Authentication Status | `Authentication-Results` 头语法与结果注册 |
| RFC 5321 | Simple Mail Transfer Protocol | DATA 语义、空反向路径、应答序列 |
| RFC 5322 | Internet Message Format | 头块结构、trace 字段（`Received`/`Received-SPF` 顺序依据） |
| RFC 2045 | MIME Part One | DKIM 标签的 quoted-printable 编码依据 |
| RFC 3463 | Enhanced Mail System Status Codes | 模板 `X.7.1`(§3.8) / `X.6.0`(§3.7) / `X.3.4`(§3.4) / `X.5.2`(§3.6) 的实例化 |
| RFC 8301 | Cryptographic Algorithm Update for DKIM | 废弃 `rsa-sha1`（只引编号，未下载原文） |
| RFC 8463 | A New Cryptographic Signature Method for DKIM (Ed25519) | 本站不实现，仅编号提示 |
| I-D `draft-brand-indicators-for-message-identification` | Brand Indicators for Message Identification (BIMI) | 第 8 节；**非 RFC**，本站不做 |
