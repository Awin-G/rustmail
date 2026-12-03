# 出站队列与投递

- 状态：已实现（0.1.0）
- 关联：审计发现（退信回环、CRLF、空发件人缺失、无 TTL 清理）

## 1. spool 布局与崩溃安全

```
/var/spool/rustmail/
├── tmp/          # 写入中（流式落盘，不进入状态机）
├── queue/        # 待投递（<id>.eml + <id>.meta.json）
├── active/       # 正在投递（投递瞬间 rename 进来，防重复消费）
├── deferred/     # 等待重试（meta 里带 next_attempt_at / attempts）
└── failed/       # 永久失败（TTL 7 天 + 上限 10000 个，定时清理）
```

写入协议（崩溃安全）：
1. 写 `tmp/<id>.eml` → `fsync`；写 `tmp/<id>.meta.json` → `fsync`；
2. `rename` 两个文件到 `queue/` → `fsync(queue/)`；
3. 此时才向客户端应答 `250`（本地投递同理先落盘）。

消费协议：
```
rename(queue/<id>.* → active/)  # 独占，防多 worker 重复
投递成功 → unlink(active/*)
可重试失败 → 更新 meta(next_attempt_at, attempts+1) → rename 到 deferred/
永久失败 → rename 到 failed/ → 生成退信
```

单 worker 崩溃：`active/` 中残留文件在启动时按 `next_attempt_at` 判断是否重试；**投递语义为 at-least-once**，
重复投递靠目标端 Message-ID 去重（这是 SMTP 的固有语义，不追求 exactly-once）。

## 2. meta 结构

```json
{
  "id": "20261202T003000Z-0001-a1b2",
  "mail_from": "<alice@example.com>",
  "rcpt_to": ["bob@example.com"],
  "attempts": 2,
  "first_attempt_at": 1764630000,
  "next_attempt_at": 1764633600,
  "first_failure_at": 1764630000,
  "delayed_notified_at": null,
  "delayed_notified_count": 0,
  "last_error": "421 4.4.1 connection timed out",
  "bounce_depth": 0,
  "created_at": 1764630000,
  "size": 123456
}
```

## 3. 重试与退避

- 计划表：`[30, 1800, 3600]` 秒（**2026-12-02 用户决策**：最多 3 次重试 → 30 秒、30 分钟、1 小时，
  之后判永久失败并退信。总窗口约 1.5 小时）。
- 决策依据：个人服务器场景优先"快速失败、快速告知"，而不是经典 MTA 的 4–5 天；
  代价是遇到长时间宕机/极端灰名单的对端会更早退信。需要更长窗口时改这个数组即可
  （必须升序，任意长度）。
- 延迟警告阈值同步调为 `delayed_notify_after_secs = 1800`（30 分钟）：第 2 次重试仍失败时先给
  发件人一封 `Action: delayed`，再过 30 分钟仍失败才退信；若沿用 4 小时阈值，1.5 小时的重试窗口内
  永远不会触发延迟警告。
- 4xx（含 421/450/451/452）→ deferred；5xx → failed。
- **拒绝重试的明确永久失败**：`550 5.1.1` 用户不存在、`550 5.7.1` 被策略拒、`552` 超限、`554 5.4.6` 回环。
- 退避抖动 ±10%（防同步重试风暴）。
- 条目首次进入 `deferred/` 时写入 `first_failure_at`（延迟警告的计时起点）；此后判定只读 meta，
  不再读盘（见 §4.1）。

## 4. 退信（DSN）防回环 —— 退信回环的结构性风险在这里一次性排除

| 要求 | 实现 |
|---|---|
| 空信封发件人 | 退信一律 `MAIL FROM:<>`（RFC 5321 §4.5.5） |
| 双退信抑制 | `bounce_depth >= 1` 或原发件人为空 → **不再生成退信**，直接记 `failed/` |
| 回环检测 | 检查 `Received:` 头中本机出现次数、`X-Rustmail-Bounce` 深度、自动回复头 |
| 退信内容 | `multipart/report; report-type=delivery-status`，CRLF 严格（生成器统一 `\r\n`） |
| 退信 TTL | `failed/` 7 天清理 + 10000 上限；`deferred/` 有 `max_queue_items` 上限 |
| 自投递短路 | 本域收件人**不走出站队列**，直接调 `store` 投递（绕过外发队列会把自己的 MX 当外部 MX 投递，形成自环） |

## 4.1 延迟警告（`Action: delayed`，RFC 3461 §6.3 (f)、RFC 3464）

长排队消息在重试耗尽前**也要给发件人提示**，否则发件人在数天内对"仍在重试"一无所知。
本系统在首次临时失败后经过 `delayed_notify_after_secs`（默认 4 小时）仍未成功时，生成一份
**延迟警告 DSN**，与最终失败退信（§4）共用生成器结构，只有 `Action` 与语义不同。

### 何时发

判定只用 spool meta 里已有的时间戳，**投递热路径不因此产生额外 IO**；只有确认到期时才读一次
原消息头部（同一份头部既用于生成正文，也用于 DSN 防环判定）。四个条件同时满足才发：

| 条件 | 依据 |
|---|---|
| 本次是临时失败（4xx / 网络 / DNS 超时），条目重新进入 `deferred/` | RFC 5321 §4.5.4.1（4xx = 稍后重试） |
| `now - first_failure_at >= delayed_notify_after_secs`（默认 14400 秒 = 4 h） | RFC 3463 §3.6 `X.4.x`（持续延迟） |
| 已发次数 `delayed_notified_count < delayed_notify_max_per_message`（默认 1） | 本系统有界性要求，防通知风暴 |
| 原消息不是 DSN、反向路径非空 | RFC 5321 §4.5.5、RFC 3461 §6.1 |

首次临时失败那一刻 `now - first_failure_at = 0`，因此**至少是第二次** deferred 才可能触发；
`delayed_notify_after_secs = 0` 或 `delayed_notify_max_per_message = 0` 表示关闭。
通知次数与时间点写入 meta 的 `delayed_notified_at` / `delayed_notified_count`，
**先落 meta 再发通知**：崩溃时宁愿少一条通知，也不重复发，重启后不会重发。

### 发什么

通知邮件本身是一个 DSN（RFC 3461 §6.2 结构）：信封发件人 `<>`、`RCPT TO:` 复制原消息的
`MAIL FROM`、不带 `RET`（RFC 3461 §6.1）；顶层
`multipart/report; report-type=delivery-status`，含人类可读部分、`message/delivery-status`
与原消息头部（`text/rfc822-headers`，超过 `dsn.max_original_size` 时只回头部）。

| 字段 | 取值 |
|---|---|
| `Reporting-MTA` | `dns; <本机 FQDN>`（RFC 3461 §6.3 (b)） |
| `Original-Recipient` | 原 `RCPT` 的 `ORCPT`（有则按收件人下标对应，RFC 3461 §6.3 (d)） |
| `Final-Recipient` | `rfc822; <信封收件人>`（§6.3 (e)） |
| `Action` | `delayed`（§6.3 (f)） |
| `Status` | 沿用最后一次 SMTP 应答的增强码（`4.x.y`）；缺失或非 4xx 时用 `4.0.0`（RFC 3463 §3.6、§6.3 (g)） |
| `Remote-MTA` | 因向该收件人投递失败而产生时的对端 MX（§6.3 (h)） |
| `Diagnostic-Code` | `smtp; <对端 3 位码> <对端文本>`（§6.3 (i)） |
| `Last-Attempt-Date` | 本次尝试时间（RFC 5322 §3.3 日期，UTC） |

头里额外带 `X-Rustmail-DSN: delayed; original-id=<原队列 ID>`，作为本系统 delayed 的防环标记。

### 不发的情况

| 情况 | 处理 |
|---|---|
| 原消息反向路径为空（`<>`） | 不生成（RFC 5321 §4.5.5：不得回复空反向路径） |
| meta `is_dsn = true`，或头里已有 `X-Rustmail-DSN` / `X-Rustmail-Bounce`，或已是 `multipart/report; report-type=delivery-status` | 不生成（防 DSN 环）；计 `dsn_delayed_suppressed` |
| 已发次数达到上限 | 不生成（meta 已持久化，重启不重复） |

### 与退信（§4）的关系

| 维度 | 延迟警告 `Action: delayed` | 最终失败退信 `Action: failed` |
|---|---|---|
| 触发 | 仍在重试、超过延迟阈值 | 永久失败（5xx）或重试窗口耗尽（`4.4.7`） |
| 原条目去向 | 仍进 `deferred/`，继续重试 | 进 `failed/`，不再重试 |
| 每封次数 | ≤ `delayed_notify_max_per_message`（默认 1） | 由 `max_bounce_depth` 控制，通常 1 |
| 信封发件人 | `<>` | `<>` |
| `bounce_depth` | 不推进（delayed 通知的队列项 `bounce_depth = 0`） | 原深度 + 1 |
| 抑制 | 原消息是 DSN → 不发 | 空反向路径 / 深度达上限 → 不发 |

两者互不干扰：delayed 通知之后条目继续重试，之后若永久失败仍会正常退信；
delayed 通知自身投递失败时因为反向路径为空，只会被抑制并记审计，不会产生二级通知。

### 配置

| 键 | 默认 | 说明 |
|---|---|---|
| `[queue] delayed_notify_after_secs` | `14400`（4 h） | 首次临时失败后多久发 delayed 通知；`0` = 关闭 |
| `[queue] delayed_notify_max_per_message` | `1` | 每封原邮件最多 delayed 通知次数；`0` = 关闭 |

延迟警告与退信共用 `dsn.max_original_size` / `max_bounce_depth` 等 DSN 配置，
不额外引入原消息回附大小参数。

> 接线说明：这两个键落在 `rustmail-smtp` 的 `OutboundConfig`（默认值 14400 / 1，负阈值启动期拒绝）。
> 从 TOML 的 `[queue]` 段读取需要二进制层在 `rustmail-core::QueueConfig` 增加同名字段并在
> `rustmail/src/app.rs` 赋值——与 `attempt_offsets` / `max_queue_items` 的接线方式相同。

### 4.2 入站拒收通知（与出站 DSN 互补）

出站失败由 DSN 告知**发件人**；**入站**被拒（对端把信递给我们、我们在 250 之前拒了它）时，
对端会自己退信，本域收件人却看不到任何痕迹。`[notify]` 段把入站拒收的事实直接写进收件人的 INBOX：
`postmaster@<hostname>` 发出、绕过过滤器、后台渲染投递、**不改变 SMTP 应答**。

完整设计（触发矩阵、限流/去重、防环、日志指引、已知边界）见
[`notifications.md`](./notifications.md)，本节不重复。两者边界：

| 方向 | 谁失败 | 谁知道 | 机制 |
|---|---|---|---|
| 出站 | 本机 | 发件人 | DSN / `Action: delayed`（§4、§4.1） |
| 入站 | 对端 | 本域收件人 | 拒收通知（`notifications.md`） |

两者**绝不交叉**：出站失败不写收件人 INBOX，入站拒绝不生成 DSN。

## 5. 出站投递（MTA 侧）

```
MX 解析（hickory-resolver，带缓存）→ 按优先级排序 → 逐个尝试
  ├─ A/AAAA 并发解析，IPv4 优先、IPv6 失败回退
  ├─ 连接超时 30s，命令超时 5min（RFC 5321 §4.5.3.2 表）
  ├─ TLS：机会式 STARTTLS；若对端有 MTA-STS 策略 → 强制 TLS 且校验证书
  ├─ EHLO → 检查 SIZE/8BITMIME → MAIL/RCPT/DATA（或 BDAT）
  └─ 结果映射 → 成功 / 4xx defer / 5xx fail
```

TLS 校验：`rustls` + 系统根证书（`webpki-roots` 或 `rustls-native-certs`）；**必须验证证书链与主机名**（避免 `CERT_NONE` 这类不做校验的缺陷）。

## 6. 本地投递

```
route(recipient)：
  域 ∈ domains 表 → 用户存在？→ 配额？→ store::deliver()（先落盘再 250）
                     用户不存在 → RCPT 阶段 550 5.1.1（不收下再退信）
  域 ∉ domains → 需认证（提交端口）→ 入队出站
  未知域 + 未认证 → 550 5.7.1 relaying denied
```

**关键**：外部 MTA 投递到不存在用户，必须在 **RCPT 阶段** 拒绝（`550 5.1.1`），而不是收下再退信——
"收下再退信 + 退信又失败"正是退信风暴的起点。

## 7. 限流与防滥用

| 维度 | 默认 | 行为 |
|---|---|---|
| 单 IP 并发连接 | 20 | 超出 → `421 4.7.0 too many connections` |
| 单 IP 每分钟新连接 | 60 | 令牌桶 |
| 单用户每分钟发信 | 60 | `452 4.7.0` / `550 5.7.0` |
| 单连接接收邮件数 | 100 | `421` |
| 认证失败 | 5 次/10 分钟 → 锁 15 分钟 | 日志 `event=auth_failure` 供 fail2ban |

## 8. 指标

`smtp_queue_depth{state}`, `smtp_delivery_total{result}`, `smtp_delivery_duration_seconds`,
`smtp_bounce_total{reason}`, `smtp_dsn_delayed_total{result}`（`generated` / `suppressed`，§4.1），
`smtp_relay_tls_total{result}`。

## 9. 并发投递（2026-12-02 补齐）

worker 从"串行消费"改为 **claim（rename 认领）→ 两级令牌 → JoinSet 并发投递**：

| 参数 | 默认 | 说明 |
|---|---|---|
| `per_destination_concurrency` | 4 | 同一目标域最多 4 条并发投递（避免对同一 MX 粗暴并发被限流） |
| `global_concurrency` | 16 | 全局在飞上限；任务数恒有界（无无界 spawn） |

- 每域一个信号量，`acquire_all()` 按域名字典序取槽位（资源有序分配，死锁自由）；空闲域每轮 `prune_idle()`，内存有界；
- 条目按首个目标域轮转交错排布，防热门域占满窗口；跨域条目同时占用所有目标域槽位；
- 单在飞单元缓冲 ≤64 KiB（BDAT 分块在 worker 层钳到 64 KiB；应答行总预算 64 KiB）；
- 失败/重试/DSN 逻辑与 `active/` 崩溃恢复语义**未变**（at-least-once，靠 rename 认领防重复）。

**指标**：`outbound_in_flight`（gauge）、`outbound_destination_slots_used`（gauge）、`outbound_claim_total`（counter）。

**实测**（进程内假 MX，每封固定 10ms 处理延迟，500×1KB）：串行 84.1 msg/s（p50 2985ms）→ 单域并发 4 槽 336.4 msg/s（4.0×）→ 四域轮转 1,273.4 msg/s（15.1×）；连接峰值 4/16 验证两级封顶真实生效。
