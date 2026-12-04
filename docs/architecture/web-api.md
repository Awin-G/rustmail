# 管理 API 契约（`/api/*`）与前端集成

- 状态：已实现（0.1.0）
- 关联：`docs/architecture/overview.md` §2/§6、`docs/architecture/security.md` §2/§4/§5、
  `docs/internal/decisions.md` D6/D18/D19/D20
- 代码事实来源：`crates/rustmail-web/src/backend/types/`（字段/枚举）、
  `crates/rustmail-web/src/api/`（路由）、`crates/rustmail-web/src/error.rs`（错误码）。
  **本文与代码冲突时以代码为准，并回头修本文。**

本文件是三方共同依据：二进制层（注入数据源）、`rustmail-web`（HTTP 实现）、
`web/`（前端）。任何字段/状态码/错误码变更必须先改这里再改代码。

---

## 1. 部署与边界

### 1.1 监听位置

| 项 | 值 |
|---|---|
| 监听地址 | `listen.admin`（`rustmail-core` 强制回环，默认 `127.0.0.1:8443`） |
| 对外入口 | nginx 反代 `https://<host>/` → `127.0.0.1:8443`（ADR-0001：仅 web 经 nginx） |
| API 前缀 | `/api` |
| 前端 | 同源静态资源，`GET /` 起服务；hash 路由不需要服务端 rewrite |
| 指标 | `GET /metrics`（别名 `GET /api/metrics`），**仅回环可访问** |

管理 API 永远不直接暴露公网：`rustmail-core` 在配置校验阶段拒绝非回环 `listen.admin`
（`crates/rustmail-core/src/config.rs::validate`）。

### 1.2 内容类型与编码

- 请求/响应体统一 UTF-8 JSON：`Content-Type: application/json`；错误响应带
  `application/json; charset=utf-8`。
- 时间一律 **RFC 3339 UTC**，秒级精度，`Z` 结尾：`2026-12-02T01:23:45Z`。
  解析时接受小数秒与 `±HH:MM` 偏移（折算 UTC），拒绝无偏移的本地时间。
- ID 是不透明字符串（≤64 字节），客户端不得解析其结构。
- 枚举值统一 `snake_case` 字符串。

### 1.3 请求限制

| 限制 | 值 | 超限行为 |
|---|---|---|
| 请求体 | 64 KiB（`max_body_bytes`，可配置） | `413 payload_too_large` |
| 列表 `per_page` | 默认 50，上限 200 | 超出静默 clamp 到 200 |
| 会话数 | 默认 1024 | 超出先清过期，再淘汰最久未用 |
| 登录失败 | 5 次 / 10 分钟 / (用户名, IP) | 锁定 15 分钟，`429 rate_limited` |
| 审计回扫 | 每请求最多回扫最近 64 MiB / 10 000 条（生产为 append-only JSONL，轮转由 logrotate 负责） | 只返回窗口内的记录 |

### 1.4 静态前端与体积预算

- 前端产物由 `web/` 构建，`crates/rustmail-web/build.rs` 复制到 `$OUT_DIR/frontend`
  后经 `include_dir!` **编译进二进制**；运行时无外部文件、无 CDN。
- 体积预算：**`dist/` 全部文件 gzip -9 后合计 < 300 KiB**（实测 45.4 KiB，见 `web/README.md`）。
- 静态资源：`/assets/*` 带内容哈希 → `Cache-Control: public, max-age=31536000, immutable`；
  `index.html` → `no-cache`；未知的非资源路径回落 `index.html`（SPA），未知的
  `*.js`/`*.css` 返回 404（避免把脚本请求错误回成 HTML）。

---

## 2. 通用响应约定

### 2.1 request id

- 入口 `X-Request-Id` 若为 `[A-Za-z0-9._-]{1,64}` 则复用，否则服务端生成 16 位十六进制。
- 每个响应都带 `X-Request-Id`；每条错误响应的 `request_id` 字段与之相同。
- 审计日志与结构化日志（`event=auth_failure` 等）带同一 id，可从浏览器错误提示直接
  反查（前端在错误 toast 中展示 `request_id`）。

### 2.2 统一错误格式

```json
{
  "code": "invalid_credentials",
  "message": "用户名或密码错误",
  "request_id": "9f1c2ab3d4e5f607"
}
```

| 字段 | 说明 |
|---|---|
| `code` | 稳定错误码（前端据此分支），见 §2.3 |
| `message` | 中文说明，可展示给用户，但**不得**依赖其文本做逻辑判断 |
| `request_id` | 关联服务端日志/审计 |

不额外包裹 `error` 对象；成功响应直接返回资源本体（列表为分页信封）。
`429` 额外带 `Retry-After`（秒）。

### 2.3 错误码表（`src/error.rs::code`）

| code | 典型 HTTP | 触发场景 |
|---|---|---|
| `validation_error` | 400 | 字段校验失败（用户名/密码/配额/域名/过滤器 target 等） |
| `invalid_credentials` | 401 | 登录失败（用户不存在/密码错/账号禁用，**不区分**） |
| `unauthenticated` | 401 | 无 Cookie、会话过期、会话用户已被删除 |
| `forbidden` | 403 | 账号禁用、`/metrics` 非本机访问 |
| `csrf_invalid` | 403 | 状态变更缺少/错误的 `X-CSRF-Token` |
| `origin_mismatch` | 403 | `Origin` 与 `Host` 不同源，或 `Sec-Fetch-Site: cross-site` |
| `not_found` | 404 | 资源或接口不存在 |
| `conflict` | 409 | 用户名/别名重复、删除最后一个管理员、版本冲突类语义 |
| `cannot_modify_self` | 409 | 删除/禁用/降级当前登录账号 |
| `login_name_limit` | 409 | 附加登录名数量达到 `[auth].max_login_names`（含主名） |
| `primary_not_removable` | 403 | 尝试删除主登录名（`users.username`） |
| `domain_limit` | 409 | 自有域名数量达到 `[byod].max_domains_per_user`（含未生效记录） |
| `invalid_domain_state` | 409 | 自有域名的状态不允许该操作（重复验证、删除 `active` 域、批准非待审批域） |
| `verify_failed` | 400 | 自有域名 TXT 校验失败（未生效/值不匹配/DNS 临时失败；message 带原因） |
| `read_only_resource` | 403 | 修改内置域名（只读） |
| `rate_limited` | 429 | 登录失败触发锁定 |
| `payload_too_large` | 413 | 请求体超过 64 KiB |
| `unsupported_media_type` | 415 | 非 `application/json` |
| `invalid_json_payload` | 400 | JSON 语法错误或字段类型不匹配 |
| `invalid_query` | 400 | 查询参数非法（如 `page=abc`、`state=nonsense`） |
| `not_implemented` | 501 | 契约已定义但能力未启用（`[byod] enabled = false`、未接线的自助后端） |
| `internal_error` | 500 | 服务端内部错误（细节只写日志） |
| `method_not_allowed` | 405 | 预留：路径存在但不支持该 HTTP 方法时由 axum 路由层直接返回 405（带 `Allow` 头，响应体不是统一错误结构，`code` 常量保留但不由 handler 产生） |
| `service_unavailable` | 503 | 预留：前端产物缺失等启动期异常（当前由静态资源层以纯文本 503 处理，不经本错误体） |

### 2.4 分页

请求：`?page=1&per_page=50`（`page` 从 1 开始；非法值 → `invalid_query`；越界值 clamp）。

响应：

```json
{ "items": [], "page": 1, "per_page": 50, "total": 0 }
```

- `total` 是**过滤后**总数；`items` 可以为空数组。
- 域名列表不分页（数量受 `server.domains` 约束），返回裸数组。

### 2.5 认证模型

浏览器流程：

1. `POST /api/login`（用户名+密码）→ 服务端创建内存会话，返回 `user`、`csrf_token`、
   `server`，并下发 Cookie；
2. 前端把 `csrf_token` 保存在内存（**不写 localStorage**），后续非 GET 请求带
   `X-CSRF-Token`；
3. 会话有效期默认 12 小时（滑动过期：每次访问续期），进程重启全部失效；
4. `GET /api/me` 恢复登录态（返回同一 `csrf_token`）；
5. `POST /api/logout` 销毁会话并清 Cookie。

会话 Cookie：

```
Set-Cookie: rustmail_session=<64 hex>; Path=/; HttpOnly; SameSite=Strict; Max-Age=<ttl>[; Secure]
```

- `HttpOnly`：前端 JS 读不到会话 token；
- `SameSite=Strict`：跨站请求不携带；
- `Secure`：由 `WebConfig::cookie_secure` 控制，生产经 TLS 反代时必须 `true`；
- CSRF 双层防护：SameSite + 独立 `csrf_token` + `Origin`/`Sec-Fetch-Site` 校验。

**认证成本控制**（2026-12-03 审计 A-1，详见 `security.md` §2.3）：`POST /api/login`
与 `POST /api/me/password` 的密码校验都在 per-IP 令牌桶（20 突发 / 30 次每分钟）
与认证并发闸门（面板 2 槽，排队 5 s）之内执行；未知用户名与已知账号同价，
未认证的并发请求既不会堆阻塞线程、也不会无限跑 19 MiB argon2id。

**所有改变状态的方法**（`POST/PATCH/PUT/DELETE`）都必须同时满足：
Cookie 有效、`X-CSRF-Token` 与会话内 token 常量时间相等、`Origin` 与 `Host` 同源
（若请求带 `Origin`）、`Sec-Fetch-Site` ∈ {`same-origin`, `none`}。

### 2.6 审计

以下操作写审计（追加式，含操作者、来源 IP、结果、详情）：
`login`（成功/失败）、`logout`、`user.create|update|delete|password`、
`domain.create|delete`、`alias.create|delete`、`queue.retry|delete`、
`account.profile|password|login_name.add|login_name.remove`、
`filter.create|update|delete`、`filter.global.create|update|delete`。

审计写入失败**不影响**业务响应（只记 warn 日志）。

---

## 3. 认证接口

### 3.1 `POST /api/login`

请求（`deny_unknown_fields`）：

```json
{ "username": "admin", "password": "……" }
```

- `username`：1..=64 字节，服务端按小写规范化后校验；
- `password`：1..=256 字节（登录阶段不做强度校验，避免暴露账号策略）。

成功 `200`：

```json
{
  "user": { "id": "u_1", "username": "admin", "display_name": "Administrator",
            "is_admin": true, "enabled": true, "quota_mib": 4096,
            "quota_used_bytes": 8388608,
            "created_at": "2026-12-02T01:23:45Z", "updated_at": "2026-12-02T01:23:45Z",
            "last_login_at": null },
  "csrf_token": "<64 hex>",
  "server": { "hostname": "mail.example.com", "version": "0.1.0" }
}
```

失败：

| 状态 | code | 说明 |
|---|---|---|
| 400 | `validation_error` | 用户名/密码为空或超长 |
| 401 | `invalid_credentials` | 凭据错误（账号不存在/密码错/禁用统一此码） |
| 403 | `origin_mismatch` | 跨站登录（Origin/Sec-Fetch-Site 不通过） |
| 429 | `rate_limited` | 该 `(归一主名, IP)` 已锁定，或触发 **per-IP 令牌桶**（默认 20 次突发 / 30 次每分钟，与用户名无关）；带 `Retry-After` |
| 503 | `service_unavailable` | 认证并发闸门排队超时（5 s）或等待队列已满（认证后端繁忙）；带 `Retry-After` 语义，客户端重试即可 |

**限速键**：服务端先把提交的用户名归一成**主账号名**（主名 → 附加登录名 →
`@` 前本地部分）再拼 IP（`security.md` §2.3）。因此 `alice`、`ALICE`、
`alice@任意域`、`alice` 的附加登录名共享同一个失败计数桶 —— 审计 A-4 之前
每换一个 `@域` 就是新桶，5 次/10 分钟的限速可被无限分裂。

失败日志固定字段 `event=auth_failure user=<u> peer_ip=<ip>`（fail2ban 接口，
见 `security.md` §2）。登录成功会 `touch_login` 更新 `last_login_at`。

**HTTP 契约不变**：改密后客户端仍用**旧密码**登录时，应答与失败完全相同
（`401 invalid_credentials`），但后端把它识别为 `AuthDecision::StalePassword`：
日志写 `event=auth_stale_password ... "面板登录使用旧密码"`（fail2ban 不命中），
**不累加登录限速**、账号级**不计失败、不锁号**。因此"改密后旧客户端重试"不会
把管理员锁在面板外（`security.md` §2.1）。

### 3.2 `GET /api/me`

当前账号档案（**普通账号也可调用**，目标账号取自会话）。成功 `200`：

```json
{
  "username": "alice",
  "display_name": "Alice Zhang",
  "is_admin": false,
  "quota_mib": 1024,
  "quota_used_bytes": 4096,
  "created_at": "2026-12-02T01:23:45Z",
  "login_names": ["alice", "alice-alt"],
  "csrf_token": "<64 hex>",
  "server": { "hostname": "mail.example.com", "version": "0.1.0" }
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `username` | string | 主登录名（规范小写，不可改不可删） |
| `display_name` | string \| null | 展示名（≤128 字符，空白折叠） |
| `is_admin` | bool | 是否管理员（前端据此决定是否显示管理页） |
| `quota_mib` | u64 | 配额（MiB） |
| `quota_used_bytes` | u64 | 已用字节（权威值来自存储索引） |
| `created_at` | RFC 3339 | 账号创建时间 |
| `login_names` | string[] | 全部登录名，**主名排第一**，其后按创建顺序 |
| `csrf_token` | string | 会话 CSRF token（刷新页面后靠它恢复写请求，前端不落 localStorage） |
| `server` | object | `{hostname, version}`，面板标题用 |

未登录/过期 `401 unauthenticated`。

### 3.3 `POST /api/logout`

成功 `204` + `Set-Cookie: ...; Max-Age=0`。需要 CSRF。重复登出返回 `401`（会话已删）。

### 3.4 `PATCH /api/me`

改自己的展示名（配额/管理员标记只能由管理员改）。请求（`deny_unknown_fields`）：

```json
{ "display_name": "Alice Chen" }
```

成功 `200`，响应同 `GET /api/me`。校验：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | `display_name` 缺失 / `null` / 空白 / 超 128 字符 |
| 400 | `invalid_json_payload` | 出现未知字段（例如试图带 `is_admin`） |

### 3.5 `POST /api/me/password`

先校验当前密码再改密。请求（`deny_unknown_fields`）：

```json
{ "current_password": "old-password-example", "new_password": "new-password-example" }
```

| 状态 | 结果 |
|---|---|
| 204 | 成功；`Set-Cookie` 不变（**当前会话保留**），该账号**其它会话全部撤销**（`revoke_user_except`：改密者本人不掉线，其它设备立即失效） |
| 400 `validation_error` | 新密码不满足策略（web 层：8..=256 字节、无控制字符、首尾无空白；账号库最终上限 128 字节，超出同样 400） |
| 400 `invalid_credentials` | 当前密码不正确（与登录失败同码；`UserAdmin::authenticate` 内部的账号级失败计数仍会累加，与普通登录一致） |
| 429 `rate_limited` | 触发 per-IP 令牌桶（与登录共用同一个桶），或独立限速键 `me-password|<主名>|<IP>` 已锁定（阈值/锁定时长与登录一致）；带 `Retry-After` |
| 503 `service_unavailable` | 与登录共用认证并发闸门，排队超时（审计 A-6：会话被盗时不能靠无限次猜当前密码接管账号） |

### 3.6 `GET /api/me/client-config`

邮件客户端配置（Thunderbird 等自动配置用）。成功 `200`：

```json
{
  "username": "alice",
  "login_names": ["alice"],
  "domains": [
    { "domain": "example.com", "kind": "builtin", "selected": true },
    { "domain": "mail.example.com", "kind": "builtin", "selected": false }
  ],
  "imap":     { "host": "mail.example.com", "port": 993, "security": "ssl" },
  "smtp":     { "host": "mail.example.com", "port": 587, "security": "starttls" },
  "smtp_ssl": { "host": "mail.example.com", "port": 465, "security": "ssl" }
}
```

- `host` 取 `server.hostname`，端口分别取 `listen.imaps` / `listen.submission` /
  `listen.submissions`；
- `domains`：配置域固定 `kind="builtin"`（`selected` 取配置第一个）；该账号**已生效**
  的自有域名（BYOD）追加在末尾，`kind="byod"`、`selected=false`
  （`byod.md` §4；未启用/未接线时只返回内置域，不会报错）；
- 前端按 `kind` 渲染即可（`builtin` / `byod`）；
- 本端点不返回密码、私钥或任何凭据。

### 3.7 `GET /api/me/dns-guide`

域名解析记录模板。成功 `200`：

```json
{
  "records": [
    { "type": "MX",  "name": "@", "value": "mail.example.com.", "priority": 10, "note": "收信" },
    { "type": "TXT", "name": "@", "value": "v=spf1 ip4:203.0.113.10 -all", "note": "SPF" },
    { "type": "TXT", "name": "default._domainkey", "value": "v=DKIM1; k=rsa; p=MIIB…", "note": "DKIM" },
    { "type": "TXT", "name": "_dmarc", "value": "v=DMARC1; p=none; rua=mailto:admin@example.com", "note": "DMARC" }
  ]
}
```

- 记录顺序固定（MX / SPF / DKIM / DMARC）；TXT 行没有 `priority` 字段；
- `value` 是 `string | null`：null = 该值当前取不到。前端面板显示该行并标注
  “暂不可用”、禁用复制按钮（不隐藏，便于用户看到缺哪条记录；实现见
  `web/src/pages/Mailbox.svelte`）。
  - SPF：`[server]` 监听地址绑定公网 IP 时直接取，否则启动期解析 `server.hostname`
    （2 秒超时）；解析不到为 null；
  - DKIM：从 `[mailauth.dkim_keys]` 第一把**私钥**导出的 DNS TXT 公钥；未启用/读取
    失败为 null，**私钥永不出进程**；
  - DMARC：`<domain>` 取配置的第一个域，无配置域时为 null；
  - MX：取 `server.hostname`，为空时为 null。

### 3.8 附加登录名（`/api/me/login-names`）

多登录名语义见 `security.md` §2.2：一个账号可用多个名字登录、共用同一收件箱；
主名不可改不可删，新增名可增可删，总数（含主名）不超过 `[auth].max_login_names`，
且与其它账号的主名/登录名全局唯一。

| 方法/路径 | 请求 | 响应 |
|---|---|---|
| `GET /api/me/login-names` | — | `200 {"login_names":["alice","alice-alt"],"max_login_names":2}` |
| `POST /api/me/login-names` | `{"name":"alice-alt"}` | `201`，响应同 GET |
| `DELETE /api/me/login-names/{name}` | — | `204` |

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 名字不合法（1..=64 字节、`[a-z0-9._+-]`、字母数字开头、无 `..`） |
| 403 | `primary_not_removable` | 删除主登录名 |
| 403 | `csrf_invalid` | 写请求缺 `X-CSRF-Token` |
| 404 | `not_found` | 该账号下没有这个登录名 |
| 409 | `conflict` | 与主名/其它登录名重名 |
| 409 | `login_name_limit` | 达到 `[auth].max_login_names` 上限 |
| 501 | `not_implemented` | 二进制层未注入登录名后端（开发态） |

### 3.9 全局规则（管理员，`/api/admin/filters/global`）

管理员定义 `scope='global'` 的规则：对**所有账号**生效、用户不可见也不可禁用
（语义见 [`global-filters.md`](global-filters.md)）。全部端点要求 **管理员会话**，
写操作需要 CSRF；非管理员一律 `403 forbidden`。

| 方法/路径 | 请求 | 响应 |
|---|---|---|
| `GET /api/admin/filters/global?page&per_page` | — | `200 Page<Filter>`（按 `priority, name` 升序） |
| `POST /api/admin/filters/global` | `NewFilter` | `201 Filter`（`Filter.user` 固定为 `""`） |
| `PATCH /api/admin/filters/global/{id}` | `FilterPatch` | `200 Filter`（合入语义；`{}` → 400） |
| `DELETE /api/admin/filters/global/{id}` | — | `204` |

- 校验与用户规则完全相同（字段/动作/target/`priority` 0..=1000）；
- 传**用户规则 ID** → `404 not_found`（不泄露用户规则是否存在）；
- 变更后后端整体失效规则缓存，**无需重启投递服务**；
- 用户侧 `GET /api/filters` 语义不变，绝不返回全局规则。

### 3.10 自带域名（`/api/me/domains*`）

普通账号自助：把自己拥有的域名当作**附加邮箱地址**（`<账号名>@<自有域>`）。
完整状态机/路由/DKIM 设计见 [`byod.md`](byod.md)；`[byod] enabled = false` 时
全部端点 `501 not_implemented`。

| 方法/路径 | 请求 | 响应 |
|---|---|---|
| `GET /api/me/domains` | — | `200 {items: ByodDomain[], max_domains_per_user, verify_txt_prefix}` |
| `POST /api/me/domains` | `{"domain": "example.org"}` | `201 ByodDomain`（`status = pending_verify`，含 5 条 DNS 记录） |
| `POST /api/me/domains/{id}/verify` | — | `200 ByodDomain`（成功转 `pending_approval`） |
| `DELETE /api/me/domains/{id}` | — | `204`（仅未生效记录可删） |

`ByodDomain`：

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | string | 不透明 ID（`d_<hex>`，≤64 字节） |
| `domain` | string | 规范化域名（小写、无末尾点） |
| `username` | string | 归属账号 |
| `status` | string | `pending_verify` / `pending_approval` / `active` / `rejected` |
| `reject_reason` | string\|null | 管理员驳回原因（仅 `rejected`） |
| `verify_name` | string | TXT 记录名（`<verify_txt_prefix>.<domain>`） |
| `verify_token` | string | TXT 记录值（随机 64 hex；非秘密，用户要写进 DNS） |
| `verified` | bool | 是否已通过 TXT 校验（`pending_approval`/`active`） |
| `dns` | `DnsRecord[]` | MX/SPF/DKIM/DMARC/verify TXT 五条待配置记录（与 §3.7 同形） |
| `created_at` / `updated_at` | RFC 3339 | 创建/最后状态变更时间 |

**响应永远不含私钥**：DKIM 私钥只存在服务端 `admin.db`（`byod.md` §5），HTTP 层只返回
`p=` 公钥（拼在 `dns` 的 DKIM 行里）。

错误码：格式非法 `400 validation_error`；域名已被占用 `409 conflict`；超上限
`409 domain_limit`；TXT 未通过 `400 verify_failed`（message 带记录名与期望值）；
重复验证/删除 `active` `409 invalid_domain_state`；他人域名 `404 not_found`。

### 3.11 自有域名审批（管理员，`/api/admin/domains*`）

| 方法/路径 | 请求 | 响应 |
|---|---|---|
| `GET /api/admin/domains` | — | `200 {items: ByodDomain[]}`（仅 `pending_approval`，含 TXT 校验记录） |
| `POST /api/admin/domains/{id}/approve` | `{}` | `200 ByodDomain`（转 `active`，立即生效） |
| `POST /api/admin/domains/{id}/reject` | `{"reason": "..."}` | `200 ByodDomain`（转 `rejected`；原因 1..=512 字符） |

- 非管理员一律 `403 forbidden`（[`AdminSession`]）；
- 写操作需要 CSRF（与其它管理端点一致）；
- `approve` 只接受 `pending_approval`；`reject` 接受 `pending_verify`/`pending_approval`；
- 批准后 SMTP 路由缓存与 DKIM 缓存立即按新状态工作，**不需要重启**；
- 列表**不含** DKIM 私钥（审批不需要）。

---

## 4. 用户接口

用户对象（`User`）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | string | 不透明 ID |
| `username` | string | 规范化小写，1..=64，`[a-z0-9._+-]`，字母数字开头，不含 `..` |
| `display_name` | string \| null | ≤128 字符，空白折叠 |
| `is_admin` | bool | 管理员 |
| `enabled` | bool | 禁用后不能登录、不能投递 |
| `quota_mib` | u64 | 1..=1048576（1 TiB） |
| `quota_used_bytes` | u64 | 只读，权威值来自存储索引 |
| `created_at` / `updated_at` | RFC 3339 | |
| `last_login_at` | RFC 3339 \| null | 从未登录为 null |

### 4.1 `GET /api/users`

查询：`q`（用户名/展示名子串，最多取前 128 个字符，去控制字符）、`enabled`（`true|false`）、
`page`、`per_page`。返回 `Page<User>`，按 `username` 升序。

### 4.2 `POST /api/users`

```json
{ "username": "alice", "password": "至少8字符", "display_name": "Alice",
  "quota_mib": 1024, "is_admin": false, "enabled": true }
```

- `password` 8..=128 字节、无控制字符、首尾无空白（web 层先按 ≤256 字节做粗校验，最终以账号库的 8..=128 为准）；
- `quota_mib` 缺省用 `WebConfig::default_quota_mib`（默认 1024）；
- 用户名重复 → `409 conflict`；
- 成功 `201` + `User`。

### 4.3 `GET /api/users/{id}`

`200 User`；不存在 `404 not_found`。

### 4.4 `PATCH /api/users/{id}`

```json
{ "display_name": "Alice Z", "quota_mib": 2048, "enabled": true, "is_admin": false }
```

- 全部字段可选；`{}` → `400 validation_error`；
- `display_name: null` 表示清除（三态语义：缺省=不改、null=清空、字符串=设置）；
- 不能禁用/降级**当前登录账号** → `409 cannot_modify_self`；
- 不能禁用/降级最后一个启用中的管理员 → `409 conflict`（由后端实现校验）；
- 成功 `200 User`。

### 4.5 `DELETE /api/users/{id}`

- 成功 `204`；同时撤销该用户全部 Web 会话；
- 删除自己 → `409 cannot_modify_self`；删除最后一个管理员 → `409 conflict`；
- 邮箱目录与邮件内容**不在**本接口范围内（按存储/迁移策略单独处理）。

### 4.6 `POST /api/users/{id}/password`

```json
{ "password": "新密码（8..=128 字节）" }
```

成功 `204`；服务端调用 `UserAdmin::set_password` 并撤销该用户全部会话
（若改的是自己，当前会话也会失效，前端需跳回登录页）。

---

## 5. 域名与别名接口

### 5.1 域对象（`Domain`）

| 字段 | 类型 | 说明 |
|---|---|---|
| `name` | string | 规范化小写域名 |
| `kind` | `builtin` \| `custom` | 内置（配置）/ 自带（BYOD） |
| `status` | `active` \| `pending` \| `unverified` \| `planned` | |
| `is_primary` | bool | 主域（EHLO/Received 默认域） |
| `dkim_selector` | string \| null | 例如 `default` |
| `dkim_present` | bool | 私钥是否已加载 |
| `created_at` | RFC 3339 | |
| `note` | string \| null | 运维备注 |

### 5.2 `GET /api/domains`

返回 `Domain[]`（不分页）。内置域来自 `server.domains`，**只读**。

### 5.3 `POST /api/domains`（运维侧新增内置域：未支持）

请求 `{ "name": "example.org" }`。

- 域名格式非法 → `400 validation_error`；
- 当前 `501 not_implemented`：内置域是**配置文件驱动**的（`server.domains`），不能在
  面板里加；
- 用户自带域名（BYOD）走完全不同的端点：`/api/me/domains`（§3.10），不要混用。
  两个概念的区别见 `byod.md` §1。

### 5.4 `DELETE /api/domains/{name}`

内置域 → `403 read_only_resource`；非法域名 → `400 validation_error`。

### 5.5 别名对象（`Alias`）

| 字段 | 说明 |
|---|---|
| `id` | 不透明 ID |
| `address` | 收件地址，域名必须是本机已配置域 |
| `target` | 本地用户名或完整邮件地址 |
| `enabled` | 是否生效 |
| `created_at` | RFC 3339 |

### 5.6 别名接口

| 方法/路径 | 说明 |
|---|---|
| `GET /api/aliases?q&page&per_page` | `Page<Alias>`，按地址升序 |
| `POST /api/aliases` | `{address, target, enabled?}` → `201 Alias`；地址重复 `409 conflict`；域名不在本机域列表 `400 validation_error` |
| `DELETE /api/aliases/{id}` | `204`；不存在 `404 not_found` |

地址的 local-part 走账号命名规则（字母数字开头、`[a-z0-9._+-]`），因此 **`*@domain` 形式的
catch-all 不能经 API 创建**；域级 catch-all 用 CLI：`rustmail alias catchall <domain> <user>`。

---

## 6. 队列接口

队列项（`QueueItem`）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | string | 队列 ID |
| `from` | string | MAIL FROM |
| `to` | string | 当前投递的 RCPT TO |
| `subject` | string \| null | 主题（仅展示，不解码附件） |
| `size_bytes` | u64 | 邮件大小 |
| `attempts` | u32 | 已尝试次数 |
| `state` | `queued` \| `deferred` \| `delivering` \| `failed` | |
| `created_at` | RFC 3339 | 入队时间 |
| `next_attempt_at` | RFC 3339 \| null | null 表示立即可投 |
| `last_error` | string \| null | 上一次失败的应答/原因 |

| 方法/路径 | 说明 |
|---|---|
| `GET /api/queue?state=queued&q=...&page&per_page` | `Page<QueueItem>`，按入队时间倒序；非法 `state` → `400 invalid_query` |
| `POST /api/queue/{id}/retry` | 人工重投：状态回 `queued`、清空 `next_attempt_at`/`last_error`，`204`；不存在 `404` |
| `DELETE /api/queue/{id}` | 人工移出队列：把该队列项移到 spool 的 `failed/` 保留（可追溯），**不投递、不发退信**；`204`；不存在 `404`；已是 `failed` 再删仍返回 `204`（幂等） |

重投与删除都写审计（actor 为当前登录用户）。

---

## 7. 统计接口

### 7.1 `GET /api/stats`

```json
{
  "sampled_at": "2026-12-02T01:23:45Z",
  "uptime_secs": 3661,
  "memory": { "rss_bytes": 44040192, "accounted_bytes": 18874368,
              "soft_limit_bytes": 104857600, "hard_limit_bytes": 146800640 },
  "connections": { "smtp_active": 2, "smtp_idle": 3, "imap_active": 4,
                   "pop3_active": 1, "total": 10 },
  "queue": { "depth": 7, "deferred": 2, "failed": 0, "oldest_secs": 120 },
  "delivery": { "attempts_total": 1200, "success_total": 1150, "failure_total": 50,
                "success_rate": 0.958, "latency_p50_ms": 420, "latency_p95_ms": 2100 },
  "storage": { "messages": 137, "bytes": 8388608 },
  "counters": [ { "name": "smtp_sessions_total", "labels": [["state","ok"]], "value": 12 } ]
}
```

- `connections.total` 由服务端归一化为四项之和（后端可不填）；
- `success_rate` ∈ `[0,1]`；无投递记录时为 0；
- `counters` 是协议 crate 后续接入自定义 Prometheus 指标的透传通道，
  名称/标签非法会被 `/metrics` 渲染时跳过；
- 队列类字段是**实时值**，内存/连接等由后端采样。

### 7.2 `GET /api/stats/history?range=15m|1h|6h|24h`

缺省 `1h`；其他值 → `400 validation_error`。

```json
{ "range": "1h", "step_secs": 60,
  "points": [ { "ts": "…Z", "memory_rss_bytes": 0, "memory_accounted_bytes": 0,
                "connections_total": 0, "queue_depth": 0, "delivery_success_rate": 0.0 } ] }
```

| range | span | step | 最大点数 |
|---|---|---|---|
| `15m` | 900s | 30s | 32 |
| `1h` | 3600s | 60s | 62 |
| `6h` | 21600s | 300s | 74 |
| `24h` | 86400s | 900s | 98 |

`points` 按时间升序，最多 `span/step + 2` 个点；图表只消费这一条接口。

### 7.3 `GET /metrics`（别名 `GET /api/metrics`）

- `Content-Type: text/plain; version=0.0.4; charset=utf-8`；
- **仅回环客户端可访问**（`ClientIp::is_loopback()`），否则 `403 forbidden`；
  经 nginx 反代时 `X-Forwarded-For` 只在直连对端为回环时被信任（防伪造限速键/IP）；
- 指标名（`docs/architecture/overview.md` §6 的实现）：

| 指标 | 类型 | 说明 |
|---|---|---|
| `rustmail_build_info{version,hostname}` | gauge | 恒 1 |
| `rustmail_uptime_seconds` | gauge | |
| `rustmail_memory_rss_bytes` / `rustmail_memory_accounted_bytes` | gauge | |
| `rustmail_memory_soft_limit_bytes` / `rustmail_memory_hard_limit_bytes` | gauge | |
| `rustmail_connections{type="smtp_active\|smtp_idle\|imap_active\|pop3_active"}` | gauge | |
| `rustmail_queue_depth` / `rustmail_queue_deferred` / `rustmail_queue_failed` | gauge | |
| `rustmail_queue_oldest_seconds` | gauge | |
| `rustmail_delivery_attempts_total` / `_success_total` / `_failure_total` | counter | |
| `rustmail_delivery_success_rate` | gauge | 0..1 |
| `rustmail_delivery_latency_seconds{quantile="0.5\|0.95"}` | gauge | |
| `rustmail_storage_messages` / `rustmail_storage_bytes` | gauge | |
| `rustmail_scrape_timestamp_seconds` | gauge | 采样时间 |
| `counters[]` 透传 | 由后端决定 | 名称须匹配 `[a-zA-Z_:][a-zA-Z0-9_:]*` |

---

## 8. 审计接口

`GET /api/audit?actor&action&result&since&until&page&per_page`

- `actor`/`action`：精确匹配（≤64 字节，去控制字符）；
- `result`：`success` \| `failure`；
- `since`/`until`：RFC 3339；`since > until` → `400 validation_error`；
- 返回 `Page<AuditEntry>`，按时间倒序。

审计项：

```json
{ "id": "e_1", "ts": "2026-12-02T01:23:45Z", "actor": "admin",
  "action": "user.create", "target": "u_3", "peer_ip": "198.51.100.7",
  "result": "success", "detail": "创建用户 alice" }
```

`peer_ip` 为客户端真实地址（直连为对端地址；经回环反代时取 `X-Forwarded-For`
首个地址；未知为 null）。

---

## 9. 过滤器接口

过滤器对象（`Filter`）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | string | |
| `name` | string | 1..=64 字符 |
| `enabled` | bool | |
| `priority` | u16 | 0..=1000，数值小的先执行 |
| `field` | `from` \| `to` \| `subject` \| `header` \| `size` \| `body` \| `attachment-name` | `field=header` 时必须同时给 `header_name`；`body` 受 `[filters].max_body_scan_bytes` 限制；**面板已暴露全部 7 个字段** |
| `user` | string | 规则所属账号（只读）：取**登录会话身份**；A 只能看到/修改自己的规则，跨用户返回 403 |
| `header_name` | string \| null | `field=header` 时的头名（大小写不敏感） |
| `case_sensitive` | bool | 字符串匹配是否区分大小写（默认 false） |
| `op` | `contains` \| `equals` \| `starts_with` \| `regex` \| `gt` \| `lt` | |
| `value` | string | 1..=512 字节，无控制字符 |
| `action` | `move` \| `copy` \| `mark-read` \| `tag` \| `discard` \| `forward` \| `redirect` \| `keep` | `target` 必填：`move/copy/tag/forward/redirect`；`discard/mark-read/keep` 不接受 target。**面板已暴露全部 8 个动作** |
| `target` | string \| null | `move/copy/tag/forward/redirect` 必填，≤256 字节；`discard/mark-read/keep` 必须为 null |
| `hits` | u64 | 命中次数（只读） |
| `created_at` / `updated_at` | RFC 3339 | |

| 方法/路径 | 说明 |
|---|---|
| `GET /api/filters?page&per_page` | `Page<Filter>`，按 `priority, name` 升序 |
| `POST /api/filters` | `201 Filter`；规则非法 → `400 validation_error` |
| `PATCH /api/filters/{id}` | 合入语义：先与现有规则合并再整体校验（改 `action` 必须同时满足 target 约束）；`{}` → 400 |
| `DELETE /api/filters/{id}` | `204` |

执行语义（匹配细节、动作落地、正则引擎限制）属于 SMTP 投递管线，不在本层实现；
本层只保证规则数据合法。

### 9.1 全局规则（管理员）

管理员可以定义 `scope='global'` 的全局规则：对**所有账号**生效、用户不可见也不可禁用；
用户自己的规则仍按会话身份隔离。执行顺序固定为"全局规则（按 priority 升序）→ 用户规则"，
`discard`/`redirect` 短路、`forward` 不短路的语义不变。

REST 接口已接线（§3.9）：`/api/admin/filters/global` 由 `AdminSession` 守卫，后端复用
`rustmail-admin::FilterStore` 的固有方法（`list_global_filters` / `create_global_filter` /
`update_global_filter` / `delete_global_filter`），经 `rustmail_web::backend::GlobalFilterAdmin`
trait 注入（`AppState::with_global_filters`）。数据迁移（`filters.scope` 增量列、
`user_version` 保持 2、旧行一律 `user`）、缓存代际失效与前端接线要点见
[`global-filters.md`](global-filters.md)。

---

## 10. 健康检查

`GET /api/health`（**无需登录**，仍只绑回环）：

```json
{ "status": "ok", "version": "0.1.0", "hostname": "mail.example.com", "uptime_secs": 12 }
```

未匹配的 `/api/*` 返回 `404 not_found`（不会落到前端 SPA）。

---

## 11. 安全响应头

所有响应（API + 静态）由 `src/middleware.rs` 统一补齐：

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self';
  style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self';
  connect-src 'self'; form-action 'self'; frame-ancestors 'none';
  base-uri 'none'; object-src 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=(), usb=()
Strict-Transport-Security: max-age=31536000; includeSubDomains   # hsts=true 时
Cache-Control: no-store                                          # /api/* 与 /metrics
```

- **脚本无 `unsafe-inline`**：前端构建产物无内联 `<script>`，不存在 `eval`；
- 仅样式**属性**允许内联（`style-src-attr 'unsafe-inline'`）：Svelte 会把模板中的
  `style="…"` 编译进 HTML 模板，浏览器按内联样式属性解析；`<style>` 标签仍受
  `style-src 'self'` 限制。实测（headless Chrome）除该属性级放行外无任何 CSP 违规；
- 前端不引任何外部 CDN/字体/图表库，图表是手写 SVG；
- 如需临时放开某项，必须在本文件记录理由与到期时间。

---

## 12. 前端集成约定（`web/`）

- 技术栈：Svelte 5（runes）+ Vite 8，零运行时依赖；hash 路由（`#/users`）；
- 会话恢复：启动 `GET /api/me`，401 直接进登录页；`fetch` 带 `credentials: same-origin`；
  `POST /api/login` 返回嵌套 `{user, csrf_token, server}`，`GET/PATCH /api/me` 返回**扁平**
  档案；`web/src/lib/sessionPayload.js` 统一归一化两种形状（只按 `payload.user` 取值的早期写法
  会在刷新后误判未登录，单测 `tests/session.test.js` 覆盖）；
- CSRF：`csrf_token` 只存内存，非 GET 请求统一加 `X-CSRF-Token`；
- 错误处理：统一 `ApiError{status, code, requestId}`，toast 展示 `message` 与
  `request_id`；401 自动清登录态回登录页；
- 主题：暗/亮双主题（`data-theme` + CSS 变量 + `localStorage`），默认跟随系统；
- 响应式：≥1100px 四列 KPI；≤860px 侧栏折叠为顶部导航；≤640px 新页面（我的邮箱）
  全部卡片单列、无横向溢出；≤560px 单列；
- 页面：登录、概览（KPI + 内存/队列/成功率趋势 + 连接构成 + 队列/审计预览）、
  用户、域名（含 BYOD 占位）、别名、队列、审计、过滤器、**我的邮箱（自助页）**；
- 我的邮箱（`web/src/pages/Mailbox.svelte`）：展示名 PATCH、改密（当前密码校验）、配额
  进度条（`quota_used_bytes`/`quota_mib`）、客户端配置（域名选择器 + IMAP/SMTP/SMTP-SSL
  三行 `host:port` + 传输安全，逐行复制与 Thunderbird 整块复制，`navigator.clipboard`
  不可用时回退 `document.execCommand`）、DNS 指引（逐条复制，null 值显示“暂不可用”）、
  登录名增删（主名标记不可删、剩余名额、`conflict`/`login_name_limit`/
  `primary_not_removable` 中文提示）；
- 我的过滤器：普通账号只看到自己的规则（`/api/filters` 契约不变），字段/操作符/动作用下拉，
  目标邮箱文本输入（提示不存在时自动创建）；管理员额外有「全局规则」标签页
  （`/api/admin/filters/global` CRUD，行标注“全局 · 对所有账号生效”，不显示归属账号）；
- 垃圾邮件模板：`web/src/lib/spam-template.js` 前端常量（8 条中英混合主题/正文关键词，
  `move` 到 `Junk`，优先级 10–45），预览后批量 `POST /api/filters`；重复导入按规则名跳过
  并在 toast 中提示；
- 双角色：`GET /api/me` 的 `is_admin` 决定导航——管理员看到全部管理页 + 「我的邮箱」入口
  + 全局规则标签页；普通账号只看到「我的邮箱」与「我的过滤器」，访问管理页路径会被重定向
  回 `#/me`。`/api/admin/*` 隐藏只是体验，后端仍返回 403（`web/src/lib/roles.js` 有单测）；
- 构建命令与体积数据见 `web/README.md`。

---

## 13. 二进制层注入契约

`rustmail-web` 不依赖任何协议/存储实现，二进制层负责适配并注入：

```rust
// 1) 实现 6 个 trait（async，内部自行 spawn_blocking 做阻塞 IO）
//    UserAdmin    authenticate / list|get|create|update|delete / set_password / touch_login
//    RoutingAdmin list_domains / create_domain(默认 501) / delete_domain / list|create|delete alias
//    QueueAdmin   list_queue / retry_queue_item / delete_queue_item
//    StatsSource  snapshot / history
//    AuditSource  list_audit / record
//    FilterAdmin  list|get|create|update|delete
// 2) 组装
let backends = Backends { users, routing, queue, stats, audit, filters }; // 各为 Arc<dyn Trait>
let state = AppState::new(WebConfig { hostname, cookie_secure: true, ..Default::default() }, backends)
    // 账号自助（附加登录名）：不注入时 `/api/me` 只显示主名，登录名端点返回 501
    .with_login_names(Arc::new(LoginNameAdmin 实现))
    // 管理侧全局规则：不注入时 `/api/admin/filters/global*` 返回 501
    .with_global_filters(Arc::new(GlobalFilterAdmin 实现))
    // 自带域名（BYOD）：不注入或 `[byod] enabled = false` 时 `/api/me/domains*` 与
    // `/api/admin/domains*` 都返回 501
    .with_byod(Arc::new(ByodAdmin 实现));
let app = rustmail_web::router(state);            // 或 serve_listener(state, listener, shutdown)
```

`LoginNameAdmin` / `GlobalFilterAdmin` / `ByodAdmin` 是**可选**后端（三个独立的
`with_*` 注入点），
`Backends` 的 6 个必填 trait 保持不变；`WebConfig.mail_client` 提供
`/api/me/client-config`、`/api/me/dns-guide` 的端口/域名/SPF IP/DKIM 公钥
（二进制层从 `listen.*`、`server.domains` 与 `[mailauth.dkim_keys]` 换算，私钥不进入 web 层）。

约束：

- 实现方**必须**在 trait 内把 SQLite/文件/DNS/argon2 放进 `spawn_blocking`（CONTRIBUTING.md §2），
  web 层只等 future；
- 密码校验收口在 `UserAdmin::authenticate`（argon2id 校验，`security.md` §2），web 层永远
  看不到哈希；
- `BackendError` 语义映射见 §2.3：`NotFound/Conflict/Invalid/ReadOnly/Unsupported/Forbidden/Internal`；
- 会话/限速/CSRF 全部在 web 层，不需要后端参与；
- `MemoryBackend`（`backend::mem`）仅用于单测与开发期冒烟（密码明文，**禁止生产**）。

---

## 14. 未实现与后续

| 项 | 现状 | 计划 |
|---|---|---|
| TOTP 双因子 | 未实现（`security.md` §2 标注为可选） | 契约预留：登录成功响应可扩展 `totp_required`，需在此文件先行定义 |
| BYOD 写入 | 已实现（`/api/me/domains*` + 管理员审批，`byod.md`） | 后续：管理员停用/删除 `active` 域、IDNA、`+tag` |
| 指标 IP 白名单 | 仅回环 | 如需跨机 scrape，由 nginx 白名单控制并更新 §7.3 |
| 审计落盘/轮转 | 已实现：append-only JSONL（`/var/log/rustmail/audit.jsonl`），轮转交给 logrotate | 可选：内置轮转 |
| 过滤器执行 | 后端投递管线 | 规则 CRUD 已就绪 |

---

## 15. 测试覆盖（`cargo test -p rustmail-web`）

| 文件 | 覆盖 |
|---|---|
| `src/**` 单测（42 个） | RFC 3339 往返/偏移解析、会话过期与容量淘汰、CSRF 常量时间比较、登录限速阈值、Cookie 属性、安全响应头、CSP 无 `unsafe-inline`、静态资源 Content-Type/ETag、Prometheus 渲染与标签转义、分页 clamp、字段校验 |
| `tests/security.rs`（16 个） | 登录成功/失败/限速、Cookie 属性、`/api/me`、登出 + CSRF、跨站 Origin 拒绝、会话过期、`/metrics` 仅本机（含真实 TCP + ConnectInfo）、请求体上限、JSON 语法错误、SPA 与安全头、request_id 回显 |
| `tests/api.rs`（12 个） | 用户分页/创建/校验/改名/删除/改密撤销会话、域名只读与 BYOD 501、别名 CRUD、队列筛选/重投/删除、统计与历史、审计过滤与时间范围、过滤器 CRUD 与合入校验 |
| `tests/me.rs`（26 个） | 普通账号读 `/api/me`、非管理员访问管理端点 403、配额与后端一致、展示名 PATCH/空名/超长/未知字段、改密（当前密码错/弱密码/新密码可登录/保留当前会话并撤销其它会话）、client-config 端点与域名选择、dns-guide 四条记录/null 退化/无私钥、登录名增删/上限/重名/主名不可删/不存在/CSRF、全部自助端点未登录 401、全局规则非管理员 403、管理员 CRUD/空 PATCH/非法 priority、用户侧列表看不到全局规则 |
| `tests/domains.rs`（12 个） | BYOD HTTP 契约：未接线 501、未登录 401、非管理员 403、列表上限字段、新增返回 5 条 DNS 记录且无任何私钥字段、格式/重复/超上限、验证失败原因、验证成功、他人域名 404、删除 pending 允许而 active 拒绝、管理员待审批/批准/驳回、批准后立即 active |
| `crates/rustmail/src/app.rs` 单测（4 个） | 生产接线：登录名适配器对真实 auth 库的增删查与错误映射、DKIM 公钥从私钥导出且不含私钥材料、`mailauth.enabled=false` 返回 null |
| `examples/demo.rs` | `cargo run -p rustmail-web --example demo` 起内存后端演示面板，供 UI 冒烟与二进制接入手感（非测试） |
