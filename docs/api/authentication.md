# 认证与账号自助

本页覆盖登录、登出、当前账号档案（含改密）与附加登录名。这些端点都作用在**会话身份**上：目标账号
一律取自会话，客户端不能指定；管理他人账号见 [`users.md`](users.md)。

## 1. 会话与 CSRF 速查

| 端点 | 权限 | CSRF |
|---|---|---|
| `POST /api/login` | 匿名（校验 `Origin` / `Sec-Fetch-Site`） | 不需要 |
| `POST /api/logout` | `Session` | 需要 |
| `GET /api/me` | `Session` | 不需要 |
| `PATCH /api/me` | `Session` | 需要 |
| `POST /api/me/password` | `Session` | 需要 |
| `GET /api/me/login-names` | `Session` | 不需要 |
| `POST /api/me/login-names` | `Session` | 需要 |
| `DELETE /api/me/login-names/{name}` | `Session` | 需要 |

Cookie 名 `rustmail_session`，属性 `HttpOnly; SameSite=Strict; Path=/; Max-Age=43200[; Secure]`，
12 小时滑动过期，进程重启全部失效。CSRF 规则见 [`index.md`](index.md#32-csrf-与同源校验)。

## 2. `POST /api/login`

**权限**：匿名 ｜ **CSRF**：不需要（但校验 `Origin` / `Sec-Fetch-Site`） ｜ **请求体上限**：64 KiB

请求体（`deny_unknown_fields`）：

| 字段 | 类型 | 必填 | 约束 | 说明 |
|---|---|---|---|---|
| `username` | string | 是 | trim 后 1..=64 字节 | 主登录名或附加登录名，服务端按小写规范化 |
| `password` | string | 是 | 1..=256 字节 | 登录阶段不做强度校验，避免暴露口令策略 |

响应 `200`（并 `Set-Cookie: rustmail_session=…`）：

```json
{
  "user": {
    "id": "admin",
    "username": "admin",
    "display_name": "Administrator",
    "is_admin": true,
    "enabled": true,
    "quota_mib": 4096,
    "quota_used_bytes": 8388608,
    "created_at": "2026-12-02T01:23:45Z",
    "updated_at": "2026-12-02T01:23:45Z",
    "last_login_at": "2026-12-02T01:23:45Z"
  },
  "csrf_token": "<64 位十六进制>",
  "server": { "hostname": "mail.example.com", "version": "0.1.0" }
}
```

`user` 的字段语义见 [`data-models.md`](data-models.md#7-user)。登录成功会更新 `last_login_at`，并写一条
`action=login`、`result=success` 的审计。

```bash
curl -sS -c cookies.txt -X POST "$BASE/api/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<password>"}'
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 用户名为空或超过 64 字节；密码为空或超过 256 字节 |
| 400 | `invalid_json_payload` | JSON 语法错误、字段类型不对、出现未知字段 |
| 401 | `invalid_credentials` | 用户不存在、密码错误、账号禁用、账号锁定，**统一此码不区分** |
| 403 | `origin_mismatch` | `Origin` 与 `Host` 不同源，或 `Sec-Fetch-Site: cross-site` |
| 413 | `payload_too_large` | 请求体超过 64 KiB |
| 415 | `unsupported_media_type` | 未带 `Content-Type: application/json` |
| 429 | `rate_limited` | 该（用户名, IP）已锁定，响应带 `Retry-After` |

失败语义细节：

- 登录失败按 `(规范化小写用户名, 客户端 IP)` 计数：5 次 / 10 分钟 → 锁定 15 分钟；成功登录清空计数。
- 锁定期间即使密码正确也返回 `429`，`Retry-After` 是剩余锁定秒数（≥1）。
- 命中**历史密码**（账号改密后，某个客户端仍在用改密前的口令）同样返回 `401 invalid_credentials`，
  但不累加 Web 层限速计数，因此不会把来源 IP 送进防爆破黑名单。服务端日志用
  `event=auth_stale_password` 区分。
- 每次失败写一条 `action=login`、`result=failure` 的审计，`peer_ip` 为解析出的客户端 IP。

## 3. `POST /api/logout`

**权限**：`Session` ｜ **CSRF**：需要

无请求体。成功 `204`，同时下发清 Cookie：

```text
Set-Cookie: rustmail_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0[; Secure]
```

服务端删除该会话并写 `action=logout` 审计。

```bash
curl -sS -i -b cookies.txt -X POST "$BASE/api/logout" -H "X-CSRF-Token: $CSRF"
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 401 | `unauthenticated` | 会话已失效（包括重复登出：第一次登出后 Cookie 对应的会话已删除） |
| 403 | `csrf_invalid` | 缺 `X-CSRF-Token` 或不匹配 |
| 403 | `origin_mismatch` | 跨站请求 |

## 4. `GET /api/me`

**权限**：`Session` ｜ **CSRF**：不需要

当前账号档案，普通账号也可调用。响应 `200`：

```json
{
  "username": "alice",
  "display_name": "Alice Zhang",
  "is_admin": false,
  "quota_mib": 1024,
  "quota_used_bytes": 4096,
  "created_at": "2026-12-02T01:23:45Z",
  "login_names": ["alice", "alice-alt"],
  "csrf_token": "<64 位十六进制>",
  "server": { "hostname": "mail.example.com", "version": "0.1.0" }
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `username` | string | 主登录名（规范小写，不可改不可删） |
| `display_name` | string \| null | 展示名，≤128 字符，空白折叠为单个空格 |
| `is_admin` | bool | 是否管理员 |
| `quota_mib` | u64 | 配额（MiB） |
| `quota_used_bytes` | u64 | 已用字节（权威值来自存储索引） |
| `created_at` | RFC 3339 | 账号创建时间 |
| `login_names` | string[] | 全部登录名，主名排第一，其后按创建顺序 |
| `csrf_token` | string | 会话 CSRF token，刷新页面后靠它恢复写请求 |
| `server` | object | `{hostname, version}` |

`login_names` 在后端未接线时退化为只含主名的单元素数组，不影响本端点主流程。

```bash
curl -sS -b cookies.txt "$BASE/api/me"
```

错误：`401 unauthenticated`（无 Cookie / 会话过期 / 账号已删除）、`403 forbidden`（账号被禁用）。

## 5. `PATCH /api/me`

**权限**：`Session` ｜ **CSRF**：需要

只允许改展示名；配额、管理员标记、启用状态只能由管理员改。

请求体（`deny_unknown_fields`）：

| 字段 | 类型 | 必填 | 约束 | 说明 |
|---|---|---|---|---|
| `display_name` | string | 是 | trim 后非空，≤128 字符 | 缺失、`null` 或全空白都返回 `400 validation_error` |

```bash
curl -sS -b cookies.txt -X PATCH "$BASE/api/me" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"display_name":"Alice Chen"}'
```

响应 `200`，结构同 `GET /api/me`（`csrf_token` 不变）。清空展示名请走管理员的
`PATCH /api/users/{id}` 并传 `{"display_name": null}`。

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | `display_name` 缺失、为 `null`、全空白或超过 128 字符 |
| 400 | `invalid_json_payload` | 出现未知字段（例如试图带 `is_admin`） |
| 401 | `unauthenticated` | 会话失效 |
| 403 | `csrf_invalid` / `origin_mismatch` | 缺 CSRF token 或跨站 |

成功写一条 `action=account.profile` 审计。

## 6. `POST /api/me/password`

**权限**：`Session` ｜ **CSRF**：需要

先校验当前密码，再改密。

请求体（`deny_unknown_fields`）：

| 字段 | 类型 | 必填 | 约束 | 说明 |
|---|---|---|---|---|
| `current_password` | string | 是 | 1..=256 字节 | 当前口令 |
| `new_password` | string | 是 | 8..=256 字节、无控制字符、首尾无空白；认证库实际只接受 8..=128 | 新口令 |

```bash
curl -sS -i -b cookies.txt -X POST "$BASE/api/me/password" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"current_password":"<password>","new_password":"<new-password>"}'
```

成功 `204`，语义：

- 当前会话**保留**（前端不需要重新登录）；
- 同一账号的**其它**会话全部撤销，其它客户端需要重新登录；
- 写一条 `action=account.password` 审计，`detail` 里记录撤销的会话数。

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 新密码不满足策略（长度、控制字符、首尾空白） |
| 400 | `invalid_credentials` | 当前密码错误；或 `current_password` 为空 / 超过 256 字节 |
| 401 | `unauthenticated` | 会话失效 |
| 403 | `csrf_invalid` / `origin_mismatch` | 缺 CSRF token 或跨站 |

当前密码错误只返回 `400`，不参与 Web 层登录限速；但认证层的账号级失败计数仍会累加，因此反复
输错仍可能触发账号锁定。

## 7. 附加登录名

一个账号可以拥有多个登录名：主名（`users.username`）不可改不可删，附加名可增可删；所有名字都认证到
同一账号、投递到主名的 `INBOX`。总数（含主名）受 `[auth] max_login_names` 限制，默认 `2`
（主名 + 1 个附加名），配置上限 `10`。

### `GET /api/me/login-names`

**权限**：`Session` ｜ **CSRF**：不需要

```json
{ "login_names": ["alice", "alice-alt"], "max_login_names": 2 }
```

```bash
curl -sS -b cookies.txt "$BASE/api/me/login-names"
```

错误：`401 unauthenticated`；`501 not_implemented`（二进制层未注入登录名后端时）。

### `POST /api/me/login-names`

**权限**：`Session` ｜ **CSRF**：需要

请求体（`deny_unknown_fields`）：

| 字段 | 类型 | 必填 | 约束 | 说明 |
|---|---|---|---|---|
| `name` | string | 是 | 1..=64 字节，`[a-z0-9._+-]`，字母数字开头，无 `..`、不以 `.` 结尾 | 规范化小写 |

```bash
curl -sS -b cookies.txt -X POST "$BASE/api/me/login-names" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"name":"alice-alt"}'
```

成功 `201`，响应同 `GET /api/me/login-names`。错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 名字不合法（长度、字符集、首字符、`..`） |
| 401 | `unauthenticated` | 会话失效 |
| 403 | `csrf_invalid` | 缺 CSRF token |
| 409 | `conflict` | 与本人主名、他人主名或任意现有登录名重名 |
| 409 | `login_name_limit` | 登录名总数（含主名）已达 `max_login_names` |
| 501 | `not_implemented` | 二进制层未注入登录名后端 |

成功写一条 `action=account.login_name.add` 审计。

### `DELETE /api/me/login-names/{name}`

**权限**：`Session` ｜ **CSRF**：需要

路径参数 `name` 是登录名本身。成功 `204`。

```bash
curl -sS -i -b cookies.txt -X DELETE "$BASE/api/me/login-names/alice-alt" \
  -H "X-CSRF-Token: $CSRF"
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 401 | `unauthenticated` | 会话失效 |
| 403 | `csrf_invalid` / `origin_mismatch` | 缺 CSRF token 或跨站 |
| 403 | `primary_not_removable` | 目标是主登录名 |
| 404 | `not_found` | 该账号下没有这个登录名 |
| 501 | `not_implemented` | 二进制层未注入登录名后端 |

成功写一条 `action=account.login_name.remove` 审计。

## 相关阅读

- [管理 API 总览](index.md)
- [用户管理（管理员）](users.md)
- [数据模型](data-models.md)
- [安全设计](../architecture/security.md)
- [管理 API 契约](../architecture/web-api.md)
