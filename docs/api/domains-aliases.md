# 域与别名

域（收件域）与别名（本地寻址规则）都在管理员会话下操作。内置域来自配置文件，**只读**；自带域名
（BYOD）由用户自助提交、管理员审批，默认关闭（`[byod] enabled = false` 时相关端点返回 `501`）。

## 1. 权限与 CSRF 速查

| 端点 | 权限 | CSRF | 现状 |
|---|---|---|---|
| `GET /api/domains` | `AdminSession` | 不需要 | 可用 |
| `POST /api/domains` | `AdminSession` | 需要 | `501 not_implemented` |
| `DELETE /api/domains/{name}` | `AdminSession` | 需要 | `403 read_only_resource` |
| `GET /api/aliases` | `AdminSession` | 不需要 | 可用 |
| `POST /api/aliases` | `AdminSession` | 需要 | 可用 |
| `DELETE /api/aliases/{id}` | `AdminSession` | 需要 | 可用 |

非管理员一律 `403 forbidden`；未登录 `401 unauthenticated`。

## 2. `GET /api/domains`

**权限**：`AdminSession` ｜ **CSRF**：不需要

返回**裸数组**（不分页），域数量受 `server.domains` 约束，顺序即配置顺序：

```json
[
  {
    "name": "example.com",
    "kind": "builtin",
    "status": "active",
    "is_primary": true,
    "dkim_selector": null,
    "dkim_present": false,
    "created_at": "2026-12-02T01:23:45Z",
    "note": null
  },
  {
    "name": "mail.example.com",
    "kind": "builtin",
    "status": "active",
    "is_primary": false,
    "dkim_selector": null,
    "dkim_present": false,
    "created_at": "2026-12-02T01:23:45Z",
    "note": null
  }
]
```

字段语义见 [`data-models.md`](data-models.md#11-domain)。内置域当前一律 `kind="builtin"`、
`status="active"`；`is_primary` 标记 `server.domains` 的第一个域（或显式配置的主域）。
`dkim_selector` / `dkim_present` 由装配层注入，未注入时为 `null` / `false`，不表示 DKIM 一定没有
工作。

```bash
curl -sS -b cookies.txt "$BASE/api/domains"
```

错误：`401 unauthenticated`、`403 forbidden`。

## 3. `POST /api/domains`

**权限**：`AdminSession` ｜ **CSRF**：需要

请求体（`deny_unknown_fields`）：

| 字段 | 类型 | 必填 | 约束 | 说明 |
|---|---|---|---|---|
| `name` | string | 是 | 总长 ≤253 字节，每段 1..=63，`[a-z0-9-]`，段首尾不能是连字符 | 大小写不敏感，末尾点会被去掉 |

```bash
curl -sS -b cookies.txt -X POST "$BASE/api/domains" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"name":"example.org"}'
```

当前响应 `501 not_implemented`：

```json
{
  "code": "not_implemented",
  "message": "自带域名（BYOD）尚未启用：example.org",
  "request_id": "9f1c2ab3d4e5f607"
}
```

本端点的定位是**管理员新增自定义域**，当前未实现：域名格式合法时返回 `501`（消息里仍沿用
"自带域名（BYOD）"的旧措辞），格式非法则先返回 `400 validation_error`。**用户自有域名走
`/api/me/domains`（§8），两者不是同一件事**；内置域也不进这张表，加内置域请改配置并重启。错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 域名为空、超长、段非法、含下划线等 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` / `csrf_invalid` | 非管理员，或缺 CSRF token |
| 501 | `not_implemented` | 能力未启用（当前固定结果） |

## 4. `DELETE /api/domains/{name}`

**权限**：`AdminSession` ｜ **CSRF**：需要

路径参数 `{name}` 先按域名校验。内置域只读，因此当前固定返回：

```json
{
  "code": "read_only_resource",
  "message": "内置域名只读，不能删除：example.com",
  "request_id": "9f1c2ab3d4e5f607"
}
```

```bash
curl -sS -i -b cookies.txt -X DELETE "$BASE/api/domains/example.org" -H "X-CSRF-Token: $CSRF"
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 域名格式非法 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` / `csrf_invalid` | 非管理员，或缺 CSRF token |
| 403 | `read_only_resource` | 内置域只读（当前固定结果） |

## 5. `GET /api/aliases`

**权限**：`AdminSession` ｜ **CSRF**：不需要

查询参数：

| 参数 | 类型 | 默认 | 约束 | 说明 |
|---|---|---|---|---|
| `q` | string | 无 | ≤128 字符，trim 并去控制字符 | 地址或目标的子串匹配，大小写不敏感 |
| `page` | u32 | 1 | ≥1 | 页码 |
| `per_page` | u32 | 50 | 1..=200 | 每页条数，越界 clamp |

响应 `200` 为 `Page<Alias>`，按 `address` 升序：

```json
{
  "items": [
    {
      "id": "postmaster@example.com",
      "address": "postmaster@example.com",
      "target": "admin",
      "enabled": true,
      "created_at": "2026-12-02T01:23:45Z"
    }
  ],
  "page": 1,
  "per_page": 50,
  "total": 1
}
```

```bash
curl -sS -b cookies.txt "$BASE/api/aliases?q=postmaster"
```

错误：`400 invalid_query`、`401 unauthenticated`、`403 forbidden`。

## 6. `POST /api/aliases`

**权限**：`AdminSession` ｜ **CSRF**：需要

请求体（`deny_unknown_fields`）：

| 字段 | 类型 | 必填 | 约束 | 说明 |
|---|---|---|---|---|
| `address` | string | 是 | `local@domain`；本地部分按用户名规则（1..=64），域名按域规则 | 域名必须属于 `server.domains` |
| `target` | string | 是 | 本地用户名，或完整邮件地址 `local@domain` | 本地部分对应的账号必须已存在 |
| `enabled` | bool | 否 | — | 缺省 `true` |

语义：

- `address` 是收件地址，必须是本机域，否则 `400 validation_error`（`域名不在本机域列表`）；
- `target` 不含 `@` 时表示投递到该本地账号；含 `@` 时同时要求其本地部分账号存在（外部转发地址
  由后端记录，投递语义不在本层）；
- 地址重复 → `409 conflict`；
- 通配地址 `*@domain`（catch-all）**不经过**本端点：`address` 的本地部分必须符合用户名规则，
  `*` 会被拒绝（`400 validation_error`）。catch-all 用命令行创建：
  `rustmail alias catchall <域> <目标>`。

```bash
curl -sS -b cookies.txt -X POST "$BASE/api/aliases" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"address":"postmaster@example.com","target":"admin"}'
```

响应 `201`，体为 `Alias`（字段表见 [`data-models.md`](data-models.md#12-alias)）。

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 地址格式非法、域名不在本机域列表、目标账号不存在、带 `*` 通配 |
| 400 | `invalid_json_payload` | 未知字段或类型不匹配 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` / `csrf_invalid` | 非管理员，或缺 CSRF token |
| 409 | `conflict` | 地址（或 catch-all 键）已存在 |

## 7. `DELETE /api/aliases/{id}`

**权限**：`AdminSession` ｜ **CSRF**：需要

路径参数 `{id}` 是不透明 ID，1..=64 字节；当前实现里 `id` 等于别名地址。成功 `204`，并写
`action=alias.delete` 审计。

```bash
curl -sS -i -b cookies.txt -X DELETE "$BASE/api/aliases/postmaster@example.com" \
  -H "X-CSRF-Token: $CSRF"
```

错误：`400 validation_error`（ID 为空或超过 64 字节）、`401 unauthenticated`、
`403 forbidden` / `csrf_invalid`、`404 not_found`（别名不存在）。

> 地址长度超过 64 字节的别名可以列出，但无法经本端点删除（路径参数上限）；需要时用命令行
> `rustmail alias remove <地址>` 处理。

## 8. 自有域名（BYOD）

用户把自己拥有的域名接入本系统，用 `<账号名>@<自有域>` 收发邮件。**默认关闭**：

- `[byod] enabled = false`（默认）→ 下面 7 个端点一律 `501 not_implemented`；
- `[byod] enabled = true` → 按本文契约工作；建议同时打开 `[mailauth] enabled = true`，
  否则自有域出站邮件不做 DKIM 签名（启动日志会告警）。

状态机、DKIM 密钥管理与 SMTP 路由见 [架构：BYOD](../architecture/byod.md)，部署要求见
[部署：BYOD](../deployment/byod.md)。

### 8.0 端点总览

| 方法/路径 | 权限 | CSRF | 说明 |
|---|---|---|---|
| `GET /api/me/domains` | `Session` | 否 | 自己的域名列表 + 上限 + 验证前缀 |
| `POST /api/me/domains` | `Session` | 是 | 提交自有域名（生成 token 与独立 DKIM 密钥） |
| `POST /api/me/domains/{id}/verify` | `Session` | 是 | 校验 `<prefix>.<domain>` 的 TXT，通过后转待审批 |
| `DELETE /api/me/domains/{id}` | `Session` | 是 | 删除**未生效**记录（可重新提交）；`active` 不可删 |
| `GET /api/admin/domains` | `AdminSession` | 否 | 待审批列表（仅 `pending_approval`） |
| `POST /api/admin/domains/{id}/approve` | `AdminSession` | 是 | 批准 → `active`，立即生效 |
| `POST /api/admin/domains/{id}/reject` | `AdminSession` | 是 | 驳回 → `rejected`，附原因 |

目标账号一律取自会话：客户端不能指定账号；访问他人的域名返回 `404 not_found`（不泄露存在性）。

### 8.1 `ByodDomain` 对象

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | string | 不透明 ID（`d_<hex16>`，≤64 字节） |
| `domain` | string | 规范化域名（小写、去末尾点） |
| `username` | string | 归属账号（用户视图是本人；管理员视图是被申请人） |
| `status` | string | `pending_verify` / `pending_approval` / `active` / `rejected` |
| `reject_reason` | string \| null | 驳回原因（仅 `rejected`） |
| `verify_name` | string | TXT 校验记录名（`<verify_txt_prefix>.<domain>`） |
| `verify_token` | string | TXT 校验值（64 位 hex，要写进 DNS，不是秘密） |
| `verified` | bool | 是否已通过 TXT 校验（`pending_approval`/`active` 为 `true`） |
| `dns` | array | 5 条待配置 DNS 记录（见 §8.9） |
| `created_at` / `updated_at` | RFC 3339 | 创建 / 最后状态变更时间 |

**任何端点都不返回 DKIM 私钥**：私钥只存在服务端 `admin.db`（[byod.md §5](../architecture/byod.md)），
响应里只有拼在 `dns` 中的 `p=` 公钥。

### 8.2 `GET /api/me/domains`

响应 `200`：

```json
{
  "items": [
    { "id": "d_1a2b…", "domain": "alice.dev", "username": "alice", "status": "pending_verify",
      "reject_reason": null, "verify_name": "_rustmail-verify.alice.dev",
      "verify_token": "3f9c…", "verified": false,
      "dns": [ { "type": "MX", "name": "@", "value": "mail.example.com.", "priority": 10, "note": "收信" } ],
      "created_at": "2026-12-02T01:23:45Z", "updated_at": "2026-12-02T01:23:45Z" }
  ],
  "max_domains_per_user": 1,
  "verify_txt_prefix": "_rustmail-verify"
}
```

`items` 按创建时间升序；`max_domains_per_user` 含未生效记录。

### 8.3 `POST /api/me/domains`

请求体（`deny_unknown_fields`）：

| 字段 | 类型 | 必填 | 约束 | 说明 |
|---|---|---|---|---|
| `domain` | string | 是 | 总长 ≤253 字节，每段 1..=63，`[a-z0-9-]`，不允许非 ASCII（无 IDNA） | 自有域名；大小写不敏感，末尾点会被去掉 |

```bash
curl -sS -b cookies.txt -X POST "$BASE/api/me/domains" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"domain":"alice.dev"}'
```

成功 `201` + 完整 `ByodDomain`（`status = pending_verify`，`dns` 已含 5 条记录）。
内置域（`server.domains`、`server.hostname`）及其子域不能认领。

### 8.4 `POST /api/me/domains/{id}/verify`

无请求体。成功 `200` + `ByodDomain`（`status = pending_approval`，`verified = true`）。

校验方式：查 `<verify_txt_prefix>.<domain>` 的 TXT，忽略引号与空白后与 `verify_token` 比对。
`NXDOMAIN` / 值不匹配 / DNS 临时失败都返回 `400 verify_failed`（`message` 带记录名与期望值）。
只有 `pending_verify` 可以验证；重复验证 → `409 invalid_domain_state`。

### 8.5 `DELETE /api/me/domains/{id}`

成功 `204`。只允许删除 `pending_verify` / `pending_approval` / `rejected` 的记录；
`active` → `409 invalid_domain_state`（下线由管理员处理，避免出站队列仍用该域签名）。
删除后可重新提交同一域名。

### 8.6 `GET /api/admin/domains`

响应 `200`：

```json
{ "items": [ { "id": "d_1a2b…", "domain": "alice.dev", "username": "alice",
               "status": "pending_approval", "verify_name": "_rustmail-verify.alice.dev",
               "verify_token": "3f9c…", "verified": true, "dns": [] } ] }
```

只返回 `pending_approval` 的域名（按创建时间升序），用于人工核对 TXT 后批准。
审批建议先 `dig +short TXT <verify_name>` 抽查。

### 8.7 `POST /api/admin/domains/{id}/approve`

请求体 `{}`（空对象）。成功 `200` + `ByodDomain`（`status = active`）。
批准后该域**立即**可收信、可用作发件地址，SMTP 路由与 DKIM 缓存同步失效，无需重启。
非 `pending_approval` → `409 invalid_domain_state`；不存在 / 已被删 → `404 not_found`。

### 8.8 `POST /api/admin/domains/{id}/reject`

请求体（`deny_unknown_fields`）：

| 字段 | 类型 | 必填 | 约束 |
|---|---|---|---|
| `reason` | string | 是 | 1..=512 字符，展示给用户 |

成功 `200` + `ByodDomain`（`status = rejected`，带 `reject_reason`）。用户删除后可重新提交。

### 8.9 DNS 记录模板（`dns` 数组）

| 类型 | 名字 | 值 | 说明 |
|---|---|---|---|
| `MX` | `@` | `<server.hostname>.`（优先级 10） | 收信指向本站 |
| `TXT` | `@` | `v=spf1 ip4:<服务器公网 IP> -all` | 只允许本站代发 |
| `TXT` | `byod._domainkey` | `v=DKIM1; k=rsa; p=<公钥>` | 该域独立密钥（RSA 2048） |
| `TXT` | `_dmarc` | `v=DMARC1; p=none; rua=mailto:postmaster@<域>` | 先用观察模式 |
| `TXT` | `_rustmail-verify` | `<verify_token>` | 所有权验证 |

取不到服务器公网 IP 时，SPF 行的 `value` 为 `null`（前端隐藏该行）。

### 8.10 错误码

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 域名格式非法（含非 ASCII）、请求体字段不合法 |
| 400 | `verify_failed` | TXT 未生效 / 值不匹配 / DNS 临时失败 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `csrf_invalid` | 写操作缺 `X-CSRF-Token` |
| 403 | `forbidden` | 非管理员调用 `/api/admin/domains*` |
| 404 | `not_found` | 域名 ID 不存在，或属于其他账号 |
| 409 | `conflict` | 域名已被（任意账号）认领 |
| 409 | `domain_limit` | 达到 `[byod].max_domains_per_user`（含未生效记录） |
| 409 | `invalid_domain_state` | 当前状态不允许该操作（重复验证、删除 `active`、批准非待审批域） |
| 501 | `not_implemented` | `[byod] enabled = false` |

## 相关阅读

- [管理 API 总览](index.md)
- [数据模型](data-models.md)
- [用户管理](users.md)
- [自带域名（架构说明）](../architecture/byod.md)
- [管理 API 契约](../architecture/web-api.md)
