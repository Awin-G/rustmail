# 管理 API 总览

rustmail 的管理 API 以 `/api` 为前缀，覆盖认证、账号自助、用户/域/别名、出站队列、统计、审计与
邮件过滤器；同一进程还暴露 `/metrics` 供 Prometheus 抓取。本页是所有端点共用的约定，逐端点契约见
后续各页。

## 1. 部署边界与 Base URL

| 项 | 值 |
|---|---|
| 监听地址 | `[listen] admin`，默认 `127.0.0.1:8443`；配置校验强制回环 |
| 对外地址 | nginx 反代 `https://<hostname>/` → `127.0.0.1:8443` |
| API 前缀 | `/api` |
| 指标端点 | `/metrics`，同义路径 `/api/metrics` |

管理 API 永远不直接暴露公网：`rustmail-core` 在配置校验阶段拒绝非回环的 `[listen] admin`。

直连本机时 `BASE=http://127.0.0.1:8443`；经反代后 `BASE=https://mail.example.com`。本文所有示例
统一使用后者，Cookie 与 CSRF 处理与直连完全一致。

## 2. 内容类型与数据格式

- 请求与响应体都是 UTF-8 JSON：`Content-Type: application/json`；错误响应显式带
  `application/json; charset=utf-8`。
- 时间一律 **RFC 3339 UTC**（RFC 3339 §5.6），秒级精度、`Z` 结尾：`2026-12-02T01:23:45Z`。
  解析时接受小数秒与 `±HH:MM` 偏移（折算为 UTC），拒绝不带偏移的本地时间。
- ID 是不透明字符串（≤64 字节），客户端不得解析其结构。
- 枚举值统一 `snake_case`；唯一例外是过滤器字段值 `attachment-name`（连字符）。
- 请求体默认 **拒绝未知字段**（`deny_unknown_fields`）：多带一个字段会得到
  `400 invalid_json_payload`，不会静默忽略。
- 成功但无返回内容的操作返回 `204 No Content`，响应体为空。

## 3. 认证

### 3.1 登录与会话 Cookie

`POST /api/login` 成功后服务端创建**内存会话**并下发 Cookie：

```text
Set-Cookie: rustmail_session=<64 位十六进制>; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200[; Secure]
```

- `HttpOnly`：前端脚本读不到会话 token；
- `SameSite=Strict`：跨站请求不携带；
- `Secure`：由 `WebConfig::cookie_secure` 控制，经 TLS 反代部署时为 `true`；
- 会话有效期 12 小时，**滑动过期**（每次请求续期）；
- 会话只存内存，进程重启后全部失效，客户端需要重新登录；
- 会话总数上限 1024，超出时先清过期会话，再淘汰最久未使用的一个。

刷新页面后用 `GET /api/me` 恢复登录态：它返回同一会话的 `csrf_token`，前端无需把 token 落
`localStorage`。

### 3.2 CSRF 与同源校验

所有改变状态的方法（`POST` / `PATCH` / `PUT` / `DELETE`）必须同时满足：

| 校验 | 规则 | 失败结果 |
|---|---|---|
| `X-CSRF-Token` | 与会话内 token 常量时间相等 | `403 csrf_invalid` |
| `Origin` | 若同时存在 `Origin` 与 `Host`，两者主机名必须相同 | `403 origin_mismatch` |
| `Sec-Fetch-Site` | 缺省或 `same-origin` / `none` | `403 origin_mismatch` |

`csrf_token` 来自 `POST /api/login` 的响应体或 `GET /api/me` 的 `csrf_token` 字段，只保存在内存里。
`POST /api/login` 本身没有 CSRF token（此时还没有会话），但仍校验 `Origin` 与 `Sec-Fetch-Site`，
防止登录 CSRF。

### 3.3 权限模型

| 角色 | 判定依据 | 可访问的端点 |
|---|---|---|
| 匿名 | 无会话 Cookie | `GET /api/health`、`POST /api/login`、`GET /metrics` |
| `Session` | Cookie 有效、会话未过期、账号存在且启用 | `/api/me*`、`/api/filters*`、`POST /api/logout` |
| `AdminSession` | `Session` + `user.is_admin = true` | `/api/users*`、`/api/domains*`、`/api/aliases*`、`/api/queue*`、`/api/stats*`、`/api/audit`、`/api/admin/*` |

失败语义固定：

- 缺少 Cookie、会话过期、会话对应的账号已被删除 → `401 unauthenticated`；
- 账号被禁用 → `403 forbidden`；
- 已登录但不是管理员 → `403 forbidden`，服务端记 `event=authz_denied`。

普通账号即使知道口令并登录成功，也只能访问 `/api/me*`、`/api/filters*` 与登出。

## 4. 错误处理

### 4.1 错误响应格式

```json
{
  "code": "invalid_credentials",
  "message": "用户名或密码错误",
  "request_id": "9f1c2ab3d4e5f607"
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `code` | string | 稳定错误码，客户端据此分支 |
| `message` | string | 中文说明，可展示给用户；**不得**用文本做逻辑判断 |
| `request_id` | string | 与响应头 `X-Request-Id` 相同，用于关联日志与审计 |

错误响应额外带 `Cache-Control: no-store`；`429` 还带 `Retry-After`（秒）。成功响应直接返回资源本体，
不额外包裹 `error` 或 `data`。

### 4.2 错误码表

| 状态 | code | 触发场景 |
|---|---|---|
| 400 | `validation_error` | 字段校验失败（用户名、密码、配额、域名、别名、过滤器等） |
| 400 | `invalid_json_payload` | JSON 语法错误、字段类型不匹配、出现未知字段 |
| 400 | `invalid_query` | 查询参数非法（`page=abc`、`state=nonsense`、`since` 不是 RFC 3339 等） |
| 400 | `verify_failed` | 自有域名 TXT 校验失败（`[byod] enabled = true` 时；见 [`domains-aliases.md`](domains-aliases.md) §8） |
| 401 | `invalid_credentials` | 登录凭据错误（自助改密时当前密码错误返回 `400`，见 [`authentication.md`](authentication.md)） |
| 401 | `unauthenticated` | 无 Cookie、会话过期、会话账号已删除 |
| 403 | `forbidden` | 账号禁用、非管理员访问管理端点、`/metrics` 非本机访问 |
| 403 | `csrf_invalid` | 状态变更缺少或带错 `X-CSRF-Token` |
| 403 | `origin_mismatch` | `Origin` 与 `Host` 不同源，或 `Sec-Fetch-Site: cross-site` |
| 403 | `primary_not_removable` | 尝试删除主登录名 |
| 403 | `read_only_resource` | 删除内置域等只读资源 |
| 404 | `not_found` | 资源不存在；或 `/api/*` 未命中任何路由 |
| 405 | `method_not_allowed` | 错误码已定义，当前没有 handler 产生（见下） |
| 409 | `conflict` | 用户名/别名/登录名重复，或禁用、降级、删除最后一个管理员 |
| 409 | `cannot_modify_self` | 删除、禁用或降级当前登录账号 |
| 409 | `login_name_limit` | 登录名总数（含主名）达到 `[auth] max_login_names` |
| 409 | `domain_limit` | 自有域名数量达到 `[byod].max_domains_per_user`（含未生效记录） |
| 409 | `invalid_domain_state` | 自有域名当前状态不允许该操作（重复验证、删除 `active`、批准非待审批域） |
| 413 | `payload_too_large` | 请求体超过 64 KiB |
| 415 | `unsupported_media_type` | 请求体不是 `application/json` |
| 429 | `rate_limited` | 登录失败次数触发锁定，响应带 `Retry-After` |
| 500 | `internal_error` | 服务端内部错误；细节只写日志，不返回客户端 |
| 501 | `not_implemented` | 能力未启用：`[byod] enabled = false`（自有域名 7 个端点），或未注入的可选后端（登录名、全局规则） |
| 503 | `service_unavailable` | 错误码已定义，当前没有 handler 产生 |

两点补充：

- `405` 由 axum 路由层直接产生（带 `Allow` 头），响应体不是统一错误结构；客户端应以状态码判断，
  不要依赖错误体。
- 未匹配的 `/api/*` 返回统一结构的 `404 not_found`，不会落到前端 SPA。

## 5. 分页

请求参数：`?page=1&per_page=50`。

- `page` 从 1 开始，`0` 或缺失按 1 处理；
- `per_page` 缺省 50、上限 200，越界值**静默 clamp**，不报错；
- 非整数（`page=abc`、`per_page=-1`）→ `400 invalid_query`。

列表响应统一为分页信封：

```json
{ "items": [], "page": 1, "per_page": 50, "total": 0 }
```

`total` 是**过滤后**的总条数，`items` 可以为空数组。

不分页的例外：

- `GET /api/domains` 返回裸数组 `Domain[]`（数量受 `server.domains` 约束）；
- `GET /api/me/domains` 返回 `{items, max_domains_per_user, verify_txt_prefix}`；
- `GET /api/admin/domains` 返回 `{items}`（待审批的自有域名；`[byod] enabled = false` 时 `501`）。

## 6. 请求限制与限速

| 限制 | 值 | 超限行为 |
|---|---|---|
| 请求体大小 | 64 KiB（`max_body_bytes`） | `413 payload_too_large` |
| 列表每页条数 | 默认 50，上限 200 | 静默 clamp 到上限 |
| 登录失败 | 5 次 / 10 分钟 / (用户名, IP) | 锁定 15 分钟，`429 rate_limited` + `Retry-After` |
| 会话数 | 1024 | 先清过期，再淘汰最久未使用 |
| 会话有效期 | 12 小时（滑动） | 过期后 `401 unauthenticated` |

登录限速键是「规范化小写用户名 + 客户端 IP」。客户端 IP 取自 TCP 对端；**仅当对端是回环地址时**
才信任 `X-Forwarded-For` 的首个地址（经 nginx 反代时由 nginx 覆盖该头，直连时伪造无效）。
登录成功会清空该键的计数；命中历史密码的登录尝试不累加计数（见
[`authentication.md`](authentication.md#2-post-apilogin)）。

## 7. request id

- 入口 `X-Request-Id` 若匹配 `[A-Za-z0-9._-]{1,64}` 则原样复用，否则服务端生成 16 位十六进制；
- 每个响应都带 `X-Request-Id`，错误体的 `request_id` 与之相同；
- 审计条目与结构化日志带同一 id，可从浏览器错误提示直接反查服务端记录。

```bash
curl -sS -i -b cookies.txt https://mail.example.com/api/me | grep -i x-request-id
```

## 8. curl 快速开始

```bash
BASE=https://mail.example.com

# 1) 登录：保存会话 Cookie，并从响应里取出 csrf_token
LOGIN=$(curl -sS -c cookies.txt -X POST "$BASE/api/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<password>"}')
CSRF=$(printf '%s' "$LOGIN" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')

# 2) 读一个管理端点（GET 不需要 CSRF）
curl -sS -b cookies.txt "$BASE/api/users?per_page=5"

# 3) 写操作：带上 X-CSRF-Token
curl -sS -b cookies.txt -X POST "$BASE/api/users" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"username":"alice","password":"<password>","quota_mib":1024}'

# 4) 登出：销毁会话并清 Cookie
curl -sS -b cookies.txt -X POST "$BASE/api/logout" -H "X-CSRF-Token: $CSRF" -i
```

示例用 `sed` 从 JSON 里取 token，便于复制；正式脚本建议用 `jq -r '.csrf_token'`。所有示例中的
`<password>` 都是占位符，不要写入真实口令。

## 9. 健康检查

`GET /api/health`（**匿名**，仍只绑回环）：

```json
{ "status": "ok", "version": "0.1.0", "hostname": "mail.example.com", "uptime_secs": 12 }
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `status` | string | 固定 `ok` |
| `version` | string | 服务端版本 |
| `hostname` | string | `server.hostname` |
| `uptime_secs` | u64 | 进程运行秒数 |

```bash
curl -sS https://mail.example.com/api/health
```

## 10. 指标端点

`GET /metrics`（同义 `GET /api/metrics`）：

- 响应 `Content-Type: text/plain; version=0.0.4; charset=utf-8`，Prometheus 文本格式；
- **仅回环客户端可访问**，否则 `403 forbidden`；经 nginx 反代时需要单独白名单，且代理必须覆盖
  `X-Forwarded-For`（追加会让外部请求也能伪造回环来源）；
- 指标名与含义见 [`stats.md`](stats.md#4-指标端点)。

```bash
# 在服务器本机执行
curl -sS http://127.0.0.1:8443/metrics
```

## 11. 安全响应头

所有响应（API 与静态资源）由同一层中间件补齐：

| 响应头 | 值 |
|---|---|
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'` |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `no-referrer` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Permissions-Policy` | `geolocation=(), camera=(), microphone=(), payment=(), usb=()` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains`（`hsts=true` 时） |
| `Cache-Control` | `/api/*` 与 `/metrics` 为 `no-store` |

前端不引任何外部 CDN、字体或图表库：脚本没有内联放行，`<style>` 标签只允许同源，仅样式**属性**
允许内联（Svelte 把模板里的 `style="…"` 编译进 HTML）。这意味着 API 客户端不能假设页面会加载
外部脚本。

## 12. 版本与兼容

- 当前版本 `0.1.0`，由 `Cargo.toml` 的 workspace 版本注入，出现在 `/api/health` 与
  `/api/me` 的 `server.version`。
- `/api` 前缀与既有端点路径视为稳定契约；错误码同样是稳定契约。
- 演进规则：**新增**响应字段不破坏客户端；新增枚举取值时客户端必须能容忍未知值（渲染为原样文本
  或忽略）；删除或改名既有字段属于破坏性变更，会同步更新本文档与
  [`../architecture/web-api.md`](../architecture/web-api.md)。
- 请求体方向相反：服务端拒绝未知字段，客户端必须严格按本文档的字段表发送。
- `message` 文本只用于展示，可能调整措辞；逻辑判断一律看 `code`。

## 13. 文档导航

| 页面 | 内容 |
|---|---|
| [`authentication.md`](authentication.md) | 登录、登出、当前账号档案、改密、附加登录名 |
| [`users.md`](users.md) | 用户管理（管理员） |
| [`domains-aliases.md`](domains-aliases.md) | 域与别名；自有域名能力状态 |
| [`filters.md`](filters.md) | 用户过滤器与管理员全局规则 |
| [`queue.md`](queue.md) | 出站队列查看、重投、删除 |
| [`stats.md`](stats.md) | 仪表盘快照、趋势、Prometheus 指标 |
| [`audit.md`](audit.md) | 审计查询与动作清单 |
| [`mailbox-client.md`](mailbox-client.md) | 邮件客户端配置与 DNS 指引 |
| [`data-models.md`](data-models.md) | 全部数据模型字段表与枚举取值 |

## 相关阅读

- [管理 API 契约（架构文档）](../architecture/web-api.md)
- [安全设计](../architecture/security.md)
- [系统总览](../architecture/overview.md)
- [邮件客户端配置](../getting-started/clients.md)
- [部署总览](../deployment/index.md)
