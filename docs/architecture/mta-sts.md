# MTA-STS 策略发布（RFC 8461）

- 状态：已实现（0.1.0）
- 关联：RFC 8461、RFC 8460、`docs/protocols/mail-security.md` §5 / §7、O12（MVP 做 MTA-STS 发布）、
  D14（双域名）、D18/D20（多域/自带域名）、D11′（TLS 就地终结）、`deploy/nginx-web.conf`
- 代码：`crates/rustmail-mailauth/src/mta_sts.rs`（生成侧）、
  `crates/rustmail-smtp/src/outbound/`（消费侧 `MtaStsPolicyProvider`，已有）
- 测试：`crates/rustmail-mailauth/tests/mta_sts_rfc8461.rs`

## 1. 范围与边界

MTA-STS 对本站有两个方向，本文件只讲**发布**（入站方向）：

| 方向 | 做什么 | 归属 |
|---|---|---|
| 发布（本文件） | 生成策略文本、计算 `id`、给出 `_mta-sts` / `_smtp._tls` TXT 建议；部署侧把文件与 DNS 记录上线 | `rustmail-mailauth::mta_sts` |
| 消费（已有） | 投递前查对端 `_mta-sts` TXT、按 id 缓存、HTTPS 取策略、`enforce` 下强制 TLS | `rustmail-smtp::outbound::MtaStsPolicyProvider` |

硬边界（对应任务约束）：

1. **只生成，不做网络发布**。库不写文件、不查 DNS、不发 HTTPS；文件落盘与 DNS 变更由部署侧
   （二进制层 / 运维）执行，避免把生成逻辑与发布权限耦合。
2. **不参与收信应答**。MTA-STS 不是消息认证方法，不产生 `Authentication-Results`，
   对 25/587 的应答码没有任何影响（`mail-security.md` §5.3）。
3. 出站消费侧与发布侧**共用同一套 `id` 语义**（§4），两边不许各自解释。

## 2. 三个发布产物

| 产物 | 内容 | 谁生成 |
|---|---|---|
| 策略文件 | `https://mta-sts.<domain>/.well-known/mta-sts.txt`，UTF-8、LF→**CRLF** | `MtaStsPolicy::render()` |
| `_mta-sts.<domain>` TXT | `v=STSv1; id=<32 位 hex>`，`id` 与策略文件内容一一对应 | `MtaStsPolicy::policy_id()` + `mta_sts_txt_record()` |
| `_smtp._tls.<domain>` TXT（可选） | `v=TLSRPTv1; rua=mailto:...`，**只有真的接收报告时才发布** | `tls_rpt_record()`，是否上线见 §8.3 |

`MtaStsSettings::publication()` 一次给齐策略文本与 id：

```rust
let settings = MtaStsSettings::from_config(&config)?;   // 启动期校验，失败即退出
if let Some(publication) = settings.publication() {      // 禁用时为 None
    // publication.text → 原子写 /var/lib/rustmail/mta-sts/mta-sts.txt
    // publication.id   → 填进 _mta-sts.<domain> TXT
    // publication.policy → 已校验的结构体（mode/mx/max_age），仅用于日志与审计
}
```

## 3. 策略文件格式（RFC 8461 §3.2）

必需字段四个，**本库固定按 `version` → `mode` → `mx`（每行一个）→ `max_age` 的顺序输出**，
每行以 CRLF 结尾（最后一行也有），只含 ASCII，无 BOM、无空行、无注释。顺序固定是为了
"内容相同 ⇒ 字节相同 ⇒ `id` 相同"。

| 字段 | 取值 | 校验 |
|---|---|---|
| `version` | 恒 `STSv1` | `StsVersion` 只有这一个变体；解析时大小写敏感 |
| `mode` | `enforce` / `testing` / `none` | ABNF 字面量大小写不敏感（RFC 5234 §2.3），`Enforce` 也接受；其它值启动期报 `MtaStsError::InvalidMode` |
| `mx` | 1–64 条；`mail.example.com`、`*.example.com`；只允许**最左** `*.` 通配 | 小写规范化、去末尾一个点、去重、非 ASCII（IDN 未做 A-label）拒绝、单条 ≤253 字节 |
| `max_age` | `0..=31557600`（RFC 8461 §3.2 上限一年） | 发布侧额外要求 ≥86400（本地加固，见 §3.1） |

本站当前策略（`mail-security.md` §5.3）：

```
version: STSv1
mode: enforce
mx: mail.example.com
mx: *.example.com
max_age: 604800
```

对应 `[mta_sts]` 配置段：

```toml
[mta_sts]
enabled = true
mode = "enforce"              # enforce / testing / none
max_age = 604800              # 7 天；范围 [86400, 31557600]
rua = "mailto:tlsrpt@example.com"   # 可选；不接收报告就不配
mx = ["mail.example.com", "*.example.com"]   # 必填（启用时），可多条
```

### 3.1 `max_age` 的三个数值

| 边界 | 值 | 依据 | 行为 |
|---|---|---|---|
| RFC 上限 | 31557600 | RFC 8461 §3.2 | `max_age` 超过直接报 `MtaStsError::MaxAgeTooLarge` |
| 发布下限 | 86400 | **本地加固**，不是 RFC 要求 | 低于报 `MtaStsError::MaxAgeTooSmall`；理由：太短等于让每个发件方每封邮件都重取策略 |
| 本站默认 | 604800 | `mail-security.md` §5.3 | `DEFAULT_MAX_AGE` |

`max_age` 决定**对端缓存多久**，不决定我们多久刷新一次文件：刷新时机见 §5.3。调小 `max_age`
只影响之后才拉策略的对端；已缓存旧策略的对端仍会按旧 `max_age` 保持，直到过期或 `id` 变化。

## 4. `id` 语义与更新（RFC 8461 §3.1 / §5.1）

### 4.1 规则

- `id` 是 `_mta-sts.<domain>` TXT 里 `v=STSv1; id=<id>` 的值，1–32 个 ALPHA/DIGIT（RFC 8461 §3.1）。
- **策略内容变化时 `id` 必须变化**：对端靠比较 `id` 决定是否重取策略（§5.1）。`id` 不变或
  只变内容不变 `id`，都会让对端长期使用旧策略，`enforce` 下等于错误地拦截/放行投递。
- `id` 只表达"这一版内容"，不带时间语义；RFC 8461 §3.1 的示例 `20160831085700Z` 只是写法之一。

### 4.2 本实现：内容 hash

`MtaStsPolicy::policy_id()` = `SHA-256(render())` 的前 16 字节，小写 hex，**恰好 32 个字符**：

- 满足 1–32 ALPHA/DIGIT 的边界（32 正好在界内，不含 `-`/`_`/`=`）；
- 内容变了 hash 必变（雪崩）；内容不变则重建策略、重启进程、重复渲染都不会换 `id`，
  不会因为时间戳或随机数让所有对端缓存无意义地失效；
- 输入只有渲染文本，因此 `id` 与"对端实际取到的字节"一一对应——没有第二处需要同步的状态。

> 不在 `id` 里混入域名：同一份策略文本用于多个域时 `id` 相同是合法的；某域策略不同则内容
> 不同、`id` 自然不同。BYOD 每域独立策略见 §7。

### 4.3 变更顺序（关键）

对端缓存项是 `(policy, id, fetch_time)`，有效条件 `now - fetch_time < max_age`；每次投递前
比 `id`，`id` 变了就重取（`mail-security.md` §5.2 步骤 4）。因此发布必须**先文件、后 TXT**：

1. 新内容原子写到 `/var/lib/rustmail/mta-sts/mta-sts.txt`；
2. 再更新 `_mta-sts.<domain>` TXT 的 `id`（同一份内容算出的新 id）；
3. 等 DNS TTL 与对端 `max_age` 自然收敛，不需要也不能主动 flush 对端缓存。

顺序反了会出问题：TXT 先换新 id、文件还是旧内容时，对端用新 id 取到旧内容并缓存——之后
`id` 不再变化，这份"新旧错配"的策略会一直被用到 `max_age` 过期。

**回滚**同理：先把文件写回旧内容，再把 TXT 的 `id` 改回旧值。不要只改 TXT。

### 4.4 对端何时会重取

| 触发 | 依据 |
|---|---|
| 投递前发现 TXT `id` 与缓存不同 | RFC 8461 §5.1 |
| 缓存年龄 ≥ `max_age`（即使 `id` 没变） | RFC 8461 §5.1；`mail-security.md` §5.2 步骤 4 |
| 取策略失败后的重试间隔 ≥ 5 分钟（建议值） | RFC 8461 §3.3；只影响消费侧，与本库无关 |

## 5. 生成流程（代码 → 文件）

### 5.1 配置 → 设置

`rustmail-core` 负责 TOML 解析（serde，`deny_unknown_fields`）；`[mta_sts]` 段（**待 core 增加**，当前尚未存在）
映射为 `MtaStsConfig`，再交给 `MtaStsSettings::from_config()`：

```rust
let config = MtaStsConfig {
    enabled: core_cfg.mta_sts.enabled,
    mode: core_cfg.mta_sts.mode.clone(),
    max_age: core_cfg.mta_sts.max_age,
    rua: core_cfg.mta_sts.rua.clone(),
    mx: core_cfg.mta_sts.mx.clone(),
};
let settings = MtaStsSettings::from_config(&config)?;  // 启动期，错误即退出
```

- 默认**关闭**：不写 `[mta_sts]` 段时 `MtaStsConfig::default()` 是 `enabled = false`，
  行为与接入前完全一致（"加载即校验"只在启用时生效）。
- 禁用时**忽略其余字段**：模板里预置了错误的 `mode`/`rua`/空 `mx` 不得阻止启动
  （与 `rustmail-core` 的 `[mailauth]` 行为一致）。
- 启用时校验顺序：`mode` → `rua` → `max_age` → `mx`；错误都是 `MtaStsError` 有类型变体。

### 5.2 写盘约定

| 项 | 值 |
|---|---|
| 路径 | `/var/lib/rustmail/mta-sts/mta-sts.txt`（`deploy/nginx-web.conf` 的 alias 目标） |
| 权限 | 文件 `0644`，owner `rustmail:rustmail`；目录 `/var/lib/rustmail/mta-sts/` 需允许 nginx worker 遍历（`0755` 或 ACL）。`/var/lib/rustmail` 其余部分仍 `0700` |
| 写法 | 同目录临时文件写入 + `fsync` + `rename` 原子替换，避免对端/nginx 读到半截文件 |
| 内容 | `MtaStsPublication::text` 的**精确字节**（CRLF，不做任何再加工） |
| 触发 | 启动时一次；`SIGHUP` 后重新生成；内容不变时字节不变（`id` 稳定） |

建议二进制层在生成/变更后打结构化日志（`event=mtasts_published domain=... id=...`）并出指标
`mtasts_published{domain}`，便于对端报错时回溯"当时发布的是哪一版"。

### 5.3 与出站消费的区别

- 发布：文件内容只有一份，`id` 由内容决定，我们**不需要**保存历史版本。
- 消费：`rustmail-smtp` 侧缓存 ≤256 条、每条 ≤64KiB（`mail-security.md` §5.4），
  按 `id` + `max_age` 判断重取；两边按同一 `id` 定义通信。

## 6. 上线流程（部署侧）

### 6.1 DNS

| 记录 | 内容 | 说明 |
|---|---|---|
| `_mta-sts.example.com` TXT | `v=STSv1; id=<32hex>` | D14：裸域被当收件域时也要有 |
| `_mta-sts.mail.example.com` TXT | 同上 | 双域各一条，`id` 必须与同一份策略文件一致 |
| `_smtp._tls.<domain>` TXT | `v=TLSRPTv1; rua=mailto:...` | 可选，见 §8.3；`tls_rpt_record()` 给建议串 |

TTL 建议 300–3600 秒：`id` 变更要尽快被对端看到，但没必要接近 0（对端本来就有缓存语义）。

### 6.2 HTTPS（RFC 8461 §3.3）

`https://mta-sts.<domain>/.well-known/mta-sts.txt` 的硬要求（对端会按 §3.3 校验）：

- 证书对 `mta-sts.<domain>` 的 **DNS-ID** 有效（通配符只允许完整最左标签）；
  当前证书 `CN=mail.example.com` **不覆盖** `mta-sts.*`，上线前必须加 SAN
  （`DECISIONS.md` 已知环境事实）。
- 状态码必须是 **200**，**任何 3xx 都不许跟**；因此 vhost 不能把 `/.well-known/mta-sts.txt`
  重定向到裸域，其余路径返回 404 即可。
- `Content-Type: text/plain`（SHOULD）。
- 对端**不得使用 HTTP 缓存**（§3.3）；本机 `deploy/nginx-web.conf` 目前带
  `Cache-Control: max-age=60`，只影响中间代理与本机调试，不影响合规对端；要严格对齐可以去掉。
- 双域两个 vhost：`mta-sts.example.com` 与 `mta-sts.mail.example.com` 都指向同一个策略文件
  （`deploy/nginx-web.conf` 已如此配置）。

部署形态（D11′ 之后）：nginx 仍在 443 上承载 web vhost，MTA-STS 静态文件由 nginx 返回；
25/587/465/993/995 与 nginx 无关。若将来 443 也交给 rustmail 进程内 rustls，由进程直接
返回同一份字节，路径约定不变。

### 6.3 验证

```bash
# 1) 文件与 DNS 的 id 一致（把 <domain> 换成两个域各做一次）
curl -sS https://mta-sts.example.com/.well-known/mta-sts.txt
dig +short TXT _mta-sts.example.com
# 2) 证书 SAN 覆盖
openssl s_client -connect mta-sts.example.com:443 -servername mta-sts.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -ext subjectAltName
# 3) 状态码/内容类型/不得 3xx
curl -sSI -o /dev/null -w '%{http_code} %{content_type}\n' https://mta-sts.example.com/.well-known/mta-sts.txt
# 4) 策略文本首行与 CRLF（服务端返回的字节应与 publication.text 完全一致）
curl -sS https://mta-sts.example.com/.well-known/mta-sts.txt | od -c | head -3
```

## 7. 多域与 BYOD（自带域名）复用

### 7.1 当前 MVP（D14 双域）

两个本地域（`example.com`、`mail.example.com`）**共用一份策略**：MX 集合相同
（`mail.example.com` + `*.example.com`），`deploy/nginx-web.conf` 的两个 vhost 也 alias
同一个文件。`MtaStsSettings` 因此只有一份，`mx` 列表由配置显式给出而不是按域推导。

### 7.2 BYOD 将来（D20 仅规划）

BYOD 域与本站域的策略**不能共用**：每个客户域的 `mx` 是它自己的 MX 集合，若共享文件，
`enforce` 会按本站 MX 匹配，等于要求发件方只投递给本站——直接违反客户意愿。扩展点：

| 维度 | MVP | BYOD |
|---|---|---|
| 策略文件 | `/var/lib/rustmail/mta-sts/mta-sts.txt` | `/var/lib/rustmail/mta-sts/<domain>/mta-sts.txt`（路径按域隔离） |
| TXT | 两条固定域 | 每域一条 `_mta-sts.<domain>` |
| vhost | 两个固定 `server_name` | 按域动态签发证书 + 每域 vhost（或 443 交给进程按 SNI 分发） |
| 生成 API | 一份 `MtaStsSettings` | 每域一份 `MtaStsConfig`（`mx` 来自该域的 MX 表），`MtaStsSettings::from_config` 不变 |
| 证书 | 现网证书加 SAN | 客户域证书的签发/续期（ACME DNS-01 或用户上传） |
| 审计 | 无 | 域级变更审计（谁改了哪个域的策略、旧/新 `id`） |

关键约束：**`v=STSv1; id=...` 的 id 是"策略文件内容"的标识**，不是"部署单元"的标识。
每域独立文件 + 独立 id 后，改 A 域不会让 B 域对端缓存失效。

## 8. 与其它机制的关系

### 8.1 出站消费（已有实现）

`MtaStsPolicyProvider` 读缓存/本地存储，按 `enforce`/`testing`/`none` 决定是否允许投递给
不匹配的 MX（`mail-security.md` §5.2 步骤 5）。发布侧的 `id` 必须与消费侧比较 `id` 的规则
一致（1–32 ALPHA/DIGIT），否则对端会视为无策略。

### 8.2 DANE 优先级

同域既有 DANE 又有 MTA-STS 时 DANE 优先，取更严者（`mail-security.md` §6.4）。发布侧不做
DANE（MVP 不发布 TLSA），本文件不涉及。

### 8.3 TLS-RPT（RFC 8460 §3）

MTA-STS 的失败是"静默不投递"，没有 TLS-RPT 就只能靠用户投诉发现。但发布 `_smtp._tls`
等于承诺接收报告，而 MVP **没有报告接收端点**（`mail-security.md` §7.3），因此：

- 本库提供 `tls_rpt_record()` 建议串，但**默认不发布**该记录；
- 真正上线前需要先有 `tlsrpt@<domain>` 信箱与 JSON 解析器（§7.3 的后续项）。

## 9. 测试证据

见 `crates/rustmail-mailauth/tests/mta_sts_rfc8461.rs`（27 个测试）与 §10 的缺口说明。覆盖点：

| 类别 | 断言 |
|---|---|
| 渲染字节 | `render()` 与期望字符串**逐字节**相等；CRLF 结尾、无裸 LF/CR、无 BOM；三种 `mode` 各一行；MX 顺序保持、多次渲染字节相同 |
| `max_age` 边界 | `0` 与 `31557600` 合法；`31557601` → `MaxAgeTooLarge`；配置下限 `86399` → `MaxAgeTooSmall` |
| `mx` 校验 | 空列表 → `EmptyMx`；单标签/空格/裸 `*`/`*.`/非最左通配/非 ASCII/超长 → `InvalidMx`；大小写与末尾点规范化；>=65 条 → `TooManyMx`；规范化后重复 → `DuplicateMx` |
| `id` | 与独立实现（`hashlib`）算出的 SHA-256 前 16 字节 hex 相等；`mode`/`max_age`/`mx`/顺序任一变化 → id 变；内容相同（不同写法）→ id 相同；32 个 ALPHA/DIGIT |
| TXT | `_mta-sts.<domain>. IN TXT "v=STSv1; id=<id>"` 精确匹配、域名小写；非法 id/域名有类型错误 |
| TLS-RPT | `_smtp._tls.<domain>. IN TXT "v=TLSRPTv1; rua=..."` 精确匹配；`mailto:`/`https:` 接受，`ftp:`/缺 scheme/逗号/空白/空地址拒绝 |
| 配置 | 默认关闭且 `publication() == None`；禁用时忽略坏字段；启用时产出 publication 且 `text == render()`、`id == policy_id()`；`mode` 大小写不敏感、非法 mode 报错；启用时空 `mx` 报错；`rua` 校验；未配 `rua` 时 `tls_rpt_record == None` |

## 10. 已知缺口

1. **二进制层未接线**：`rustmail-core` 还没有 `[mta_sts]` 配置段（本任务禁止改其他 crate），
   `rustmail` 主程序也还没有"生成 → 原子写盘 → SIGHUP 重生成 → 审计日志"的调用点；
   接线方式见 §5。
2. **IDN 未做 A-label**：`mx` 及域名参数要求 ASCII，非 ASCII 直接拒绝；需要 IDN 时由调用方先
   转 A-label（与 SPF/DKIM 的现有约定一致）。
3. **单策略文件**：MVP 一份策略服务两个本地域；BYOD 的每域文件/vhost/证书见 §7.2。
4. **无端到端校验**：本库只生成文本；`curl`/`dig` 级别的上线验收需要部署侧执行（§6.3），
   当前测试只覆盖生成逻辑，不覆盖网络可达性。
5. **TLS-RPT 只给建议串**：没有报告接收端点，因此默认不发布 `_smtp._tls`（§8.3）。
6. **证书 SAN 前置条件**：现网证书不含 `mta-sts.*`，未加 SAN 前对端会因证书不匹配拒绝取策略，
   发布不会生效（`DECISIONS.md` 已知环境事实）。

## 9. 出站消费实现（2026-12-02 补齐）

`crates/rustmail-smtp/src/outbound/mta_sts/` 已把 `MtaStsPolicyProvider` 从占位落成真实实现：

| 组件 | 行为 |
|---|---|
| `StsResolver` | 注入 `DnsResolver` 查 `_mta-sts.<domain>` TXT（`v=STSv1; id=`），id 变化才拉 `https://mta-sts.<domain>/.well-known/mta-sts.txt`；TXT 过滤后必须恰好 1 条 |
| `HttpsFetcher` | rustls + **系统根证书**，强制校验证书链与主机名；只接受 200、不跟随 3xx、body ≤64 KiB、支持 chunked/EOF 分帧；**零新增依赖**（未引入 ureq/reqwest） |
| `StsCache` | `CachedPolicy{policy,fetched_at,max_age,id}`；id 未变跳过 HTTPS；`max_age` 过期重拉（RFC 8461 §5.1）；fetch/DNS 失败保留旧策略；TXT 消失不清缓存；同 id 5 分钟失败限流；LRU ≤256 域 |
| 后台刷新 | `run_refresh(shutdown)` 默认 1h、每轮 ≤64 域；`policy()` 未命中的域进入有界待刷新队列，**投递路径绝不阻塞拉策略**（首封按"无策略"机会式投递） |
| dispatch 接线 | `enforce`：MX 必须匹配策略（支持最左 `*.`）且必须有受信 TLS，否则 deferred（不发明文、不退信）；`testing`：放行并记指标；`none`/无策略：机会式 TLS |
| 指标 | `mtasts_policy_fetch_total{result}`、`mtasts_enforced_total{result}` |

测试：`rustmail-smtp` 现 266 个（新增 53 个，全部不依赖公网，含进程内 rustls HTTPS 服务器与假 MX 的端到端 enforce 验证）。

已知缺口：TLS-RPT 只有本地指标（无 RFC 8460 上报发送端）；无 OCSP/CRL 吊销检查（RFC 8461 §4.2 为 MAY）；DANE 未实现，同域并存时"取更严者"留待 DANE；真实公网端到端待部署侧证书 SAN 补齐后验证。
