# 用户管理（管理员）

用户管理端点用于创建、查看、修改、删除账号以及重置口令，全部要求管理员会话。普通账号的自我服务
（改展示名、改自己的口令）见 [`authentication.md`](authentication.md)。

## 1. 权限与 CSRF 速查

| 端点 | 权限 | CSRF |
|---|---|---|
| `GET /api/users` | `AdminSession` | 不需要 |
| `POST /api/users` | `AdminSession` | 需要 |
| `GET /api/users/{id}` | `AdminSession` | 不需要 |
| `PATCH /api/users/{id}` | `AdminSession` | 需要 |
| `DELETE /api/users/{id}` | `AdminSession` | 需要 |
| `POST /api/users/{id}/password` | `AdminSession` | 需要 |

非管理员一律 `403 forbidden`；未登录 `401 unauthenticated`。

路径参数 `{id}` 是**不透明**资源 ID，1..=64 字节，空串或超长返回 `400 validation_error`。当前实现里
用户 ID 与规范化用户名相同（例如 `admin`），但客户端不应依赖这一点。

## 2. `GET /api/users`

**权限**：`AdminSession` ｜ **CSRF**：不需要

查询参数：

| 参数 | 类型 | 默认 | 约束 | 说明 |
|---|---|---|---|---|
| `q` | string | 无 | ≤128 字符，trim 并去控制字符 | 用户名或展示名的子串匹配，大小写不敏感 |
| `enabled` | bool | 无 | `true` / `false` | 只返回启用或只返回禁用账号 |
| `page` | u32 | 1 | ≥1 | 页码 |
| `per_page` | u32 | 50 | 1..=200 | 每页条数，越界 clamp |

响应 `200` 为 `Page<User>`，按 `username` 升序：

```json
{
  "items": [
    {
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
    }
  ],
  "page": 1,
  "per_page": 50,
  "total": 1
}
```

```bash
curl -sS -b cookies.txt "$BASE/api/users?enabled=true&per_page=20"
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `invalid_query` | `page`/`per_page` 不是非负整数，或 `enabled` 不是 `true`/`false` |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` | 已登录但不是管理员 |

## 3. `POST /api/users`

**权限**：`AdminSession` ｜ **CSRF**：需要 ｜ **请求体上限**：64 KiB

请求体（`deny_unknown_fields`）：

| 字段 | 类型 | 必填 | 约束 | 说明 |
|---|---|---|---|---|
| `username` | string | 是 | 1..=64 字节，`[a-z0-9._+-]`，字母数字开头，不含 `..`、不以 `.` 结尾 | 规范化小写后入库 |
| `password` | string | 是 | 8..=256 字节，无控制字符，首尾无空白；认证库实际只接受 8..=128 | 初始口令 |
| `display_name` | string \| null | 否 | ≤128 字符 | 空白折叠为单个空格；空白串等于未设置 |
| `quota_mib` | u64 | 否 | 1..=1048576（1 TiB） | 缺省取 `[storage] quota_default_mib`（默认 1024） |
| `is_admin` | bool | 否 | — | 缺省 `false` |
| `enabled` | bool | 否 | — | 缺省 `true` |

```bash
curl -sS -b cookies.txt -X POST "$BASE/api/users" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"username":"alice","password":"<password>","display_name":"Alice","quota_mib":1024}'
```

响应 `201`，体为 `User`（字段表见 [`data-models.md`](data-models.md#7-user)）：

```json
{
  "id": "alice",
  "username": "alice",
  "display_name": "Alice",
  "is_admin": false,
  "enabled": true,
  "quota_mib": 1024,
  "quota_used_bytes": 0,
  "created_at": "2026-12-02T01:23:45Z",
  "updated_at": "2026-12-02T01:23:45Z",
  "last_login_at": null
}
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 用户名格式/长度、口令策略、展示名超长、配额越界 |
| 400 | `invalid_json_payload` | JSON 语法错误、类型不匹配、出现未知字段 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` / `csrf_invalid` | 非管理员，或缺 CSRF token |
| 409 | `conflict` | 用户名已存在 |
| 413 | `payload_too_large` | 请求体超过 64 KiB |

创建成功后写一条 `action=user.create` 审计，`target` 为新账号 ID。

## 4. `GET /api/users/{id}`

**权限**：`AdminSession` ｜ **CSRF**：不需要

响应 `200`，体为 `User`。

```bash
curl -sS -b cookies.txt "$BASE/api/users/alice"
```

错误：`400 validation_error`（ID 为空或超过 64 字节）、`401 unauthenticated`、`403 forbidden`、
`404 not_found`（账号不存在）。

## 5. `PATCH /api/users/{id}`

**权限**：`AdminSession` ｜ **CSRF**：需要

合入语义：只改请求体里出现的字段。全部字段可选，但**请求体不能为空**。

| 字段 | 类型 | 必填 | 约束 | 说明 |
|---|---|---|---|---|
| `display_name` | string \| null | 否 | ≤128 字符 | 三态：缺省=不改、`null`=清空、字符串=设置 |
| `quota_mib` | u64 | 否 | 1..=1048576 | 新配额 |
| `enabled` | bool | 否 | — | `false` 表示禁用账号 |
| `is_admin` | bool | 否 | — | 授予或收回管理员 |

```bash
curl -sS -b cookies.txt -X PATCH "$BASE/api/users/alice" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"display_name":"Alice Z","quota_mib":2048}'
```

响应 `200`，体为更新后的 `User`。

保护规则：

- 不能禁用或降级**当前登录账号** → `409 cannot_modify_self`；
- 不能禁用或降级**最后一个启用中的管理员** → `409 conflict`（由后端实现校验）；
- 成功写一条 `action=user.update` 审计。

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 请求体为 `{}`、展示名超长、配额越界 |
| 400 | `invalid_json_payload` | 未知字段或类型不匹配 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` / `csrf_invalid` | 非管理员，或缺 CSRF token |
| 404 | `not_found` | 账号不存在 |
| 409 | `cannot_modify_self` | 禁用或降级当前登录账号 |
| 409 | `conflict` | 禁用或降级最后一个启用中的管理员 |

## 6. `DELETE /api/users/{id}`

**权限**：`AdminSession` ｜ **CSRF**：需要

成功 `204`，语义：

- 撤销该账号全部 Web 会话（在线客户端下一次请求得到 `401`）；
- 级联删除该账号的自有域名记录（若该能力已启用）；
- 写一条 `action=user.delete` 审计。

```bash
curl -sS -i -b cookies.txt -X DELETE "$BASE/api/users/alice" -H "X-CSRF-Token: $CSRF"
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | ID 为空或超过 64 字节 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` / `csrf_invalid` | 非管理员，或缺 CSRF token |
| 404 | `not_found` | 账号不存在 |
| 409 | `cannot_modify_self` | 删除当前登录账号 |
| 409 | `conflict` | 删除最后一个启用中的管理员 |

邮箱目录与邮件内容不随本端点删除：账号删除只处理认证库与管理侧档案。

## 7. `POST /api/users/{id}/password`

**权限**：`AdminSession` ｜ **CSRF**：需要

请求体（`deny_unknown_fields`）：

| 字段 | 类型 | 必填 | 约束 | 说明 |
|---|---|---|---|---|
| `password` | string | 是 | 8..=256 字节，无控制字符，首尾无空白；认证库实际只接受 8..=128 | 新口令 |

```bash
curl -sS -i -b cookies.txt -X POST "$BASE/api/users/alice/password" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"password":"<new-password>"}'
```

成功 `204`，语义：

- 调用后端 `set_password` 写入新口令；
- **撤销该账号全部会话**（如果改的是当前登录账号，当前会话也会失效，需要重新登录）；
- 写一条 `action=user.password` 审计，`detail` 记录撤销的会话数。

错误：`400 validation_error`（口令策略）、`401 unauthenticated`、`403 forbidden` / `csrf_invalid`、
`404 not_found`。

## 8. 校验与保护规则汇总

| 规则 | 值 / 行为 |
|---|---|
| 用户名 | 1..=64 字节，`[a-z0-9._+-]`，字母数字开头，无 `..`，不以 `.` 结尾，规范化小写 |
| 口令 | 8..=256 字节，不含 C0 控制字符与 DEL，首尾不能有空白；认证库另有 8..=128 的长度限制 |
| 展示名 | ≤128 字符，连续空白折叠为一个空格 |
| 配额 | 1..=1048576 MiB；`0` 被拒绝（禁用账号请用 `enabled=false`） |
| 自保护 | 不能删除、禁用、降级当前登录账号（`409 cannot_modify_self`） |
| 最后管理员 | 不能删除、禁用、降级最后一个启用中的管理员（`409 conflict`） |
| 会话撤销 | 删除账号、重置口令都会撤销该账号的全部会话 |

## 相关阅读

- [管理 API 总览](index.md)
- [认证与账号自助](authentication.md)
- [数据模型](data-models.md)
- [审计](audit.md)
- [管理 API 契约](../architecture/web-api.md)
