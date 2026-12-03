# 数据模型

本页是管理 API 全部对象的字段参考：响应模型、请求体模型与枚举取值。所有定义以
`crates/rustmail-web/src/backend/types/` 为准。

## 1. 通用约定

| 约定 | 说明 |
|---|---|
| ID | 不透明字符串，≤64 字节；客户端不得解析结构。当前实现里用户 ID 等于规范化用户名，别名 ID 等于别名地址 |
| 时间 | RFC 3339 UTC，秒级精度、`Z` 结尾（RFC 3339 §5.6）；可为 `null` 的字段会注明 |
| 枚举 | `snake_case` 字符串；唯一例外是过滤器字段 `attachment-name` |
| 数组 | 空列表是 `[]`，不是 `null` |
| 只读 | 「只读」列打勾的字段由服务端维护，客户端传入会被忽略或（请求体里）直接报未知字段错误 |

## 2. 分页信封 `Page<T>`

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `items` | T[] | 是 | 当前页条目，可为空数组 |
| `page` | u32 | 是 | 当前页码，从 1 开始 |
| `per_page` | u32 | 是 | 每页条数，实际生效值（clamp 之后） |
| `total` | u64 | 是 | 过滤后的总条数 |

## 3. 错误响应

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `code` | string | 是 | 稳定错误码，见 [`index.md`](index.md#42-错误码表) |
| `message` | string | 是 | 中文说明，可展示给用户 |
| `request_id` | string | 是 | 与响应头 `X-Request-Id` 相同 |

## 4. `HealthPayload`

`GET /api/health` 的响应。

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `status` | string | 是 | 固定 `ok` |
| `version` | string | 是 | 服务端版本（`0.1.0`） |
| `hostname` | string | 是 | `server.hostname` |
| `uptime_secs` | u64 | 是 | 进程运行秒数 |

## 5. `AuthPayload`

`POST /api/login` 的响应。

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `user` | [`User`](#7-user) | 是 | 登录账号完整档案 |
| `csrf_token` | string | 是 | 64 位十六进制，写请求放在 `X-CSRF-Token` |
| `server` | `ServerInfo` | 是 | `{hostname, version}` |

`ServerInfo`：

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `hostname` | string | 是 | 对外主机名 |
| `version` | string | 是 | 服务端版本 |

## 6. `Me`

`GET /api/me` 与 `PATCH /api/me` 的响应。

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `username` | string | 是 | 主登录名，规范小写 |
| `display_name` | string \| null | 否 | 展示名，≤128 字符，空白折叠 |
| `is_admin` | bool | 是 | 是否管理员 |
| `quota_mib` | u64 | 是 | 配额（MiB） |
| `quota_used_bytes` | u64 | 是 | 已用字节 |
| `created_at` | RFC 3339 | 是 | 账号创建时间 |
| `login_names` | string[] | 是 | 全部登录名，主名排第一 |
| `csrf_token` | string | 是 | 会话 CSRF token |
| `server` | `ServerInfo` | 是 | `{hostname, version}` |

## 7. `User`

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `id` | string | 是 | 不透明 ID |
| `username` | string | 是 | 规范小写，1..=64 字节，`[a-z0-9._+-]`，字母数字开头，不含 `..` |
| `display_name` | string \| null | 否 | ≤128 字符，空白折叠 |
| `is_admin` | bool | 否 | 管理员标记 |
| `enabled` | bool | 否 | 禁用后不能登录、不能投递 |
| `quota_mib` | u64 | 否 | 1..=1048576（1 TiB） |
| `quota_used_bytes` | u64 | 是 | 已用字节，权威值来自存储索引 |
| `created_at` | RFC 3339 | 是 | 创建时间 |
| `updated_at` | RFC 3339 | 是 | 最后更新时间 |
| `last_login_at` | RFC 3339 \| null | 是 | 从未登录为 `null` |

## 8. `LoginNames`

`GET` / `POST /api/me/login-names` 的响应。

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `login_names` | string[] | 是 | 主名排第一，其后按创建顺序 |
| `max_login_names` | u32 | 是 | 每账号登录名总数上限（含主名），来自 `[auth] max_login_names` |

## 9. `ClientConfig`

`GET /api/me/client-config` 的响应。

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `username` | string | 是 | 主登录名 |
| `login_names` | string[] | 是 | 全部登录名 |
| `domains` | `DomainChoice[]` | 是 | 可收信的域 |
| `imap` | `ClientEndpoint` | 是 | 993，`security="ssl"` |
| `smtp` | `ClientEndpoint` | 是 | 587，`security="starttls"` |
| `smtp_ssl` | `ClientEndpoint` | 是 | 465，`security="ssl"` |

`DomainChoice`：

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `domain` | string | 是 | 域名 |
| `kind` | string | 是 | 当前只有 `builtin` |
| `selected` | bool | 是 | 推荐主域（配置第一个） |

`ClientEndpoint`：

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `host` | string | 是 | 服务器主机名 |
| `port` | u16 | 是 | 端口 |
| `security` | string | 是 | `ssl`（隐式 TLS）或 `starttls` |

## 10. `DnsGuide` / `DnsRecord`

`GET /api/me/dns-guide` 的响应。

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `records` | `DnsRecord[]` | 是 | 顺序固定 MX / SPF / DKIM / DMARC |

`DnsRecord`：

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `type` | string | 是 | `MX` 或 `TXT` |
| `name` | string | 是 | `@` 表示域顶点，其余为相对名 |
| `value` | string \| null | 是 | `null` 表示当前取不到 |
| `priority` | u16，可缺省 | 是 | 仅 MX 有，默认 10 |
| `note` | string | 是 | 用途说明 |

## 11. `Domain`

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `name` | string | 是 | 规范小写域名，总长 ≤253 字节 |
| `kind` | `DomainKind` | 是 | `builtin`（配置）/ `custom`（自带域） |
| `status` | `DomainStatus` | 是 | `active` / `pending` / `unverified` / `planned` |
| `is_primary` | bool | 是 | 主域（EHLO/Received 默认域） |
| `dkim_selector` | string \| null | 是 | DKIM selector，例如 `default` |
| `dkim_present` | bool | 是 | DKIM 私钥是否已加载 |
| `created_at` | RFC 3339 | 是 | |
| `note` | string \| null | 是 | 备注 |

## 12. `Alias`

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `id` | string | 是 | 不透明 ID（当前实现等于 `address`） |
| `address` | string | 是 | 收件地址，域名必须是本机已配置域 |
| `target` | string | 是 | 本地用户名或完整邮件地址 |
| `enabled` | bool | 否 | 是否生效 |
| `created_at` | RFC 3339 | 是 | |

`enabled=false` 的记录保存在管理侧状态里；投递期是否立刻按该标志跳过，取决于投递管线的实现版本。

## 13. `Filter`

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `id` | string | 是 | 不透明 ID |
| `name` | string | 否 | 1..=64 字符 |
| `user` | string | 是 | 规则归属账号；全局规则固定为 `""` |
| `enabled` | bool | 否 | 停用的规则不参与匹配 |
| `priority` | u16 | 否 | 0..=1000，数值小的先执行 |
| `field` | `FilterField` | 否 | 匹配字段 |
| `header_name` | string \| null | 否 | `field=header` 时的头名 |
| `case_sensitive` | bool | 否 | 字符串匹配是否区分大小写 |
| `op` | `FilterOp` | 否 | 操作符 |
| `value` | string | 否 | 1..=512 字节，无控制字符 |
| `action` | `FilterAction` | 否 | 命中后的动作 |
| `target` | string \| null | 否 | 动作参数，≤256 字节 |
| `hits` | u64 | 是 | 命中次数 |
| `created_at` / `updated_at` | RFC 3339 | 是 | |

## 14. `QueueItem`

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `id` | string | 是 | 队列项 ID |
| `from` | string | 是 | MAIL FROM |
| `to` | string | 是 | 当前投递的 RCPT TO |
| `subject` | string \| null | 是 | 主题（展示用，可能为 `null`） |
| `size_bytes` | u64 | 是 | 邮件大小 |
| `attempts` | u32 | 是 | 已尝试次数 |
| `state` | `QueueState` | 是 | 队列状态 |
| `created_at` | RFC 3339 | 是 | 入队时间 |
| `next_attempt_at` | RFC 3339 \| null | 是 | `null` 表示立即可投 |
| `last_error` | string \| null | 是 | 上一次失败的应答/原因 |

## 15. `AuditEntry`

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `id` | string | 是 | 审计记录 ID |
| `ts` | RFC 3339 | 是 | 发生时间 |
| `actor` | string | 是 | 操作者账号 |
| `action` | string | 是 | 动作名，见 [`audit.md`](audit.md#3-审计动作清单) |
| `target` | string \| null | 是 | 操作对象 ID/名 |
| `peer_ip` | string \| null | 是 | 客户端 IP，未知为 `null` |
| `result` | `AuditResult` | 是 | `success` / `failure` |
| `detail` | string \| null | 是 | 人类可读补充说明 |

## 16. `StatsSnapshot`

`GET /api/stats` 的响应。

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `sampled_at` | RFC 3339 | 是 | 采样时间 |
| `uptime_secs` | u64 | 是 | 进程运行秒数 |
| `memory` | `MemoryStats` | 是 | 内存 |
| `connections` | `ConnectionStats` | 是 | 连接 |
| `queue` | `QueueStats` | 是 | 队列 |
| `delivery` | `DeliveryStats` | 是 | 投递 |
| `storage` | `StorageStats` | 是 | 存储 |
| `counters` | `MetricCounter[]` | 是 | 自定义计数器透传 |

各子结构：

| 结构 | 字段 |
|---|---|
| `MemoryStats` | `rss_bytes`、`accounted_bytes`、`soft_limit_bytes`、`hard_limit_bytes`（均 u64） |
| `ConnectionStats` | `smtp_active`、`smtp_idle`、`imap_active`、`pop3_active`、`total`（u32；`total` 归一化为四项之和） |
| `QueueStats` | `depth`、`deferred`、`failed`（u64）、`oldest_secs`（u64） |
| `DeliveryStats` | `attempts_total`、`success_total`、`failure_total`（u64）、`success_rate`（f64，0..1）、`latency_p50_ms`、`latency_p95_ms`（u64） |
| `StorageStats` | `messages`、`bytes`（u64） |
| `MetricCounter` | `name`（string）、`labels`（`[string, string][]`）、`value`（f64） |

## 17. `StatsHistory` / `StatsPoint`

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `range` | string | 是 | 回显请求的 `range` |
| `step_secs` | u32 | 是 | 采样步长 |
| `points` | `StatsPoint[]` | 是 | 按时间升序，最多 `跨度/步长 + 2` 个 |

`StatsPoint`：

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `ts` | RFC 3339 | 是 | 采样时间 |
| `memory_rss_bytes` | u64 | 是 | RSS |
| `memory_accounted_bytes` | u64 | 是 | 记账内存 |
| `connections_total` | u32 | 是 | 连接总数 |
| `queue_depth` | u64 | 是 | 队列深度 |
| `delivery_success_rate` | f64 | 是 | 成功率 0..1 |

## 18. BYOD 模型

自有域名（BYOD）默认关闭（`[byod] enabled = false` → 相关端点 `501 not_implemented`）；
启用后按以下模型返回，端点细节见 [`domains-aliases.md`](domains-aliases.md) §8。

`ByodDomain`：

| 字段 | 类型 | 只读 | 说明 |
|---|---|---|---|
| `id` | string | 是 | 不透明 ID（`d_<hex>`） |
| `domain` | string | 是 | 规范化域名 |
| `username` | string | 是 | 归属账号 |
| `status` | `ByodStatus` | 是 | `pending_verify` / `pending_approval` / `active` / `rejected` |
| `reject_reason` | string \| null | 是 | 仅 `rejected` 时有值 |
| `verify_name` | string | 是 | TXT 校验记录名（`<prefix>.<domain>`） |
| `verify_token` | string | 是 | TXT 校验值（非秘密） |
| `verified` | bool | 是 | 是否已通过 TXT 校验 |
| `dns` | `ByodDnsRecord[]` | 是 | 待配置的 DNS 记录（MX/SPF/DKIM/DMARC/verify TXT） |
| `created_at` / `updated_at` | RFC 3339 | 是 | |

`ByodDnsRecord`：与 [`DnsRecord`](#10-dnsguide--dnsrecord) 同形状（`type` / `name` / `value` /
`priority` / `note`），不含私钥材料。

列表响应：`GET /api/me/domains` → `{items, max_domains_per_user, verify_txt_prefix}`；
`GET /api/admin/domains` → `{items}`。

## 19. 写入模型（请求体）

所有请求体都拒绝未知字段（`deny_unknown_fields`），未知字段 → `400 invalid_json_payload`。

`LoginRequest`：

| 字段 | 类型 | 必填 | 约束 |
|---|---|---|---|
| `username` | string | 是 | trim 后 1..=64 字节 |
| `password` | string | 是 | 1..=256 字节 |

`NewUser`：

| 字段 | 类型 | 必填 | 约束 |
|---|---|---|---|
| `username` | string | 是 | 1..=64 字节，`[a-z0-9._+-]`，字母数字开头，无 `..` |
| `password` | string | 是 | 8..=256 字节，无控制字符，首尾无空白（认证库实际只接受 8..=128） |
| `display_name` | string \| null | 否 | ≤128 字符 |
| `quota_mib` | u64 | 否 | 1..=1048576；缺省取配置默认值 |
| `is_admin` | bool | 否 | 缺省 `false` |
| `enabled` | bool | 否 | 缺省 `true` |

`UserPatch`（全部可选，`{}` 被拒绝）：

| 字段 | 类型 | 三态语义 |
|---|---|---|
| `display_name` | string \| null | 缺省=不改、`null`=清空、字符串=设置 |
| `quota_mib` | u64 | 缺省=不改 |
| `enabled` | bool | 缺省=不改 |
| `is_admin` | bool | 缺省=不改 |

`NewAlias`：

| 字段 | 类型 | 必填 | 约束 |
|---|---|---|---|
| `address` | string | 是 | `local@domain`，域名必须是本机域 |
| `target` | string | 是 | 本地用户名或完整邮件地址 |
| `enabled` | bool | 否 | 缺省 `true` |

`NewFilter`：

| 字段 | 类型 | 必填 | 约束 |
|---|---|---|---|
| `name` | string | 是 | 1..=64 字符 |
| `field` | `FilterField` | 是 | 见第 20 节 |
| `op` | `FilterOp` | 是 | 见第 20 节 |
| `value` | string | 是 | 1..=512 字节，无控制字符 |
| `action` | `FilterAction` | 是 | 见第 20 节 |
| `target` | string \| null | 否 | 需要 `target` 的动作必填，≤256 字节 |
| `header_name` | string \| null | 否 | `field=header` 时必填，1..=64 字节可见 ASCII、不含冒号 |
| `case_sensitive` | bool | 否 | 缺省 `false` |
| `priority` | u16 | 否 | 0..=1000，缺省 100 |
| `enabled` | bool | 否 | 缺省 `true` |

`FilterPatch`：字段同 `NewFilter`，全部可选；`header_name`、`target` 是字符串三态
（缺省=不改、`null`=清空、字符串=设置），`{}` 被拒绝。

`PasswordChange`（管理员重置口令）：`{"password": "…"}`，8..=256 字节（认证库实际只接受 8..=128）。

`SelfPasswordChange`：`{"current_password": "…", "new_password": "…"}`。

## 20. 枚举取值

| 枚举 | 取值 |
|---|---|
| `DomainKind` | `builtin`、`custom` |
| `DomainStatus` | `active`、`pending`、`unverified`、`planned` |
| `DomainChoice.kind` | `builtin`（当前唯一值） |
| `ClientEndpoint.security` | `ssl`、`starttls` |
| `FilterField` | `from`、`to`、`subject`、`header`、`size`、`body`、`attachment-name` |
| `FilterOp` | `contains`、`equals`、`starts_with`、`regex`、`gt`、`lt` |
| `FilterAction` | `move`、`copy`、`mark-read`、`tag`、`discard`、`forward`、`redirect`、`keep` |
| `QueueState` | `queued`、`deferred`、`delivering`、`failed` |
| `AuditResult` | `success`、`failure` |
| `ByodStatus` | `pending_verify`、`pending_approval`、`active`、`rejected` |
| `StatsRange`（请求参数） | `15m`、`1h`、`6h`、`24h` |

## 21. 服务端推导字段

| 字段 | 推导规则 |
|---|---|
| `Page.per_page` | 请求值 clamp 到 `1..=200` 后的实际值 |
| `Page.total` | 过滤后的命中总数（不受分页影响） |
| `ConnectionStats.total` | `smtp_active + smtp_idle + imap_active + pop3_active`（取与后端值中的较大者） |
| `DeliveryStats.success_rate` | `0.0..=1.0`；无投递记录时为 `0` |
| `Filter.user` | 用户规则取会话账号；全局规则固定 `""` |
| `ByodDomain.verified` | 状态为 `pending_approval` 或 `active` 时为 `true` |
| `StatsHistory.points` | 按 `range` 降采样，最多 `跨度/步长 + 2` 个点，时间升序 |

## 相关阅读

- [管理 API 总览](index.md)
- [认证与账号自助](authentication.md)
- [用户管理](users.md)
- [过滤器](filters.md)
- [管理 API 契约](../architecture/web-api.md)
