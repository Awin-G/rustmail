# 过滤器

过滤器是服务端的邮件规则：匹配条件（字段 + 操作符 + 值）命中后执行一个动作。用户规则按**登录身份
隔离**，`/api/filters` 只暴露当前账号自己的规则；管理员另有一套全局规则（对所有账号生效、用户不可
见），走 `/api/admin/filters/global`。本页只描述契约校验，规则的执行属于投递管线。

## 1. 权限与 CSRF 速查

| 端点 | 权限 | CSRF |
|---|---|---|
| `GET /api/filters` | `Session` | 不需要 |
| `POST /api/filters` | `Session` | 需要 |
| `PATCH /api/filters/{id}` | `Session` | 需要 |
| `DELETE /api/filters/{id}` | `Session` | 需要 |
| `GET /api/admin/filters/global` | `AdminSession` | 不需要 |
| `POST /api/admin/filters/global` | `AdminSession` | 需要 |
| `PATCH /api/admin/filters/global/{id}` | `AdminSession` | 需要 |
| `DELETE /api/admin/filters/global/{id}` | `AdminSession` | 需要 |

用户规则的归属账号只取自会话：请求体**没有** `user` 字段，带 `user` 会因未知字段被拒绝
（`400 invalid_json_payload`），无法伪造归属。

## 2. 匹配字段（`field`）

| 值 | 说明 | 额外要求 |
|---|---|---|
| `from` | `From` 头 | — |
| `to` | `To` 头 | — |
| `subject` | `Subject` 头 | — |
| `header` | 任意邮件头 | 必须同时给 `header_name` |
| `size` | 邮件字节数 | 只能配 `gt` / `lt`，`value` 必须是整数 |
| `body` | 正文 | 扫描长度受 `[filters] max_body_scan_bytes` 限制（默认 1 MiB） |
| `attachment-name` | 附件名 | 唯一带连字符的枚举值 |

## 3. 操作符（`op`）

| 值 | 适用字段 | 说明 |
|---|---|---|
| `contains` | 文本字段 | 子串匹配 |
| `equals` | 文本字段 | 全等 |
| `starts_with` | 文本字段 | 前缀匹配 |
| `regex` | 文本字段 | 正则匹配，正则程序数量受 `[filters] max_regex_programs` 限制 |
| `gt` | 仅 `size` | 大于（字节） |
| `lt` | 仅 `size` | 小于（字节） |

`size` + 文本操作符、或文本字段 + `gt`/`lt` 都会返回 `400 validation_error`。

## 4. 动作（`action`）

| 值 | 需要 `target` | 说明 |
|---|---|---|
| `move` | 是 | 移动到目标邮箱文件夹 |
| `copy` | 是 | 复制到目标邮箱文件夹 |
| `tag` | 是 | 打标签 |
| `forward` | 是 | 转发到目标地址 |
| `redirect` | 是 | 重定向到目标地址（短路后续规则） |
| `discard` | 否 | 静默丢弃 |
| `mark-read` | 否 | 标记已读 |
| `keep` | 否 | 保留（不改变投递结果） |

不需要 `target` 的动作即使传了 `target` 也会被服务端清空为 `null`，不报错；需要 `target` 的动作缺少
`target` 则返回 `400 validation_error`。

## 5. 校验规则

| 字段 | 规则 |
|---|---|
| `name` | trim 后 1..=64 **字符** |
| `value` | 1..=512 **字节**，不含控制字符；`size` 字段时必须是十进制整数 |
| `header_name` | `field=header` 时必填，1..=64 字节可见 ASCII（`0x21..=0x7e`）且不含冒号 |
| `target` | 需要 `target` 的动作必填，≤256 字节，不含控制字符 |
| `priority` | 0..=1000，数值小的先执行；缺省 100 |
| `case_sensitive` | 字符串匹配是否区分大小写，缺省 `false` |
| `enabled` | 缺省 `true`；停用的规则不参与匹配 |

## 6. `GET /api/filters`

**权限**：`Session` ｜ **CSRF**：不需要

查询参数：`page`（≥1，默认 1）、`per_page`（1..=200，默认 50）。响应 `200` 为 `Page<Filter>`，
只含当前账号自己的规则，按 `priority`、`name` 升序：

```json
{
  "items": [
    {
      "id": "f_7",
      "name": "拦截 spam",
      "user": "alice",
      "enabled": true,
      "priority": 10,
      "field": "subject",
      "header_name": null,
      "case_sensitive": false,
      "op": "contains",
      "value": "spam",
      "action": "move",
      "target": "Junk",
      "hits": 42,
      "created_at": "2026-12-02T01:23:45Z",
      "updated_at": "2026-12-02T01:23:45Z"
    }
  ],
  "page": 1,
  "per_page": 50,
  "total": 1
}
```

```bash
curl -sS -b cookies.txt "$BASE/api/filters"
```

错误：`400 invalid_query`、`401 unauthenticated`。

## 7. `POST /api/filters`

**权限**：`Session` ｜ **CSRF**：需要 ｜ **请求体上限**：64 KiB

请求体（`deny_unknown_fields`）：

| 字段 | 类型 | 必填 | 约束 | 说明 |
|---|---|---|---|---|
| `name` | string | 是 | 1..=64 字符 | 规则名，展示用 |
| `field` | enum | 是 | 见第 2 节 | 匹配字段 |
| `op` | enum | 是 | 见第 3 节 | 操作符 |
| `value` | string | 是 | 1..=512 字节，无控制字符 | 匹配值 |
| `action` | enum | 是 | 见第 4 节 | 命中后的动作 |
| `target` | string | 否 | 需要 `target` 的动作必填，≤256 字节 | 动作参数 |
| `header_name` | string | 否 | `field=header` 时必填，1..=64 字节可见 ASCII、不含冒号 | 头名 |
| `case_sensitive` | bool | 否 | — | 缺省 `false` |
| `priority` | u16 | 否 | 0..=1000 | 缺省 100 |
| `enabled` | bool | 否 | — | 缺省 `true` |

```bash
curl -sS -b cookies.txt -X POST "$BASE/api/filters" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"name":"拦截 spam","field":"subject","op":"contains","value":"spam",
       "action":"move","target":"Junk","priority":10}'
```

响应 `201`，体为 `Filter`，`user` 由服务端按会话身份填写。成功写一条 `action=filter.create` 审计。

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 名称/值/头名/目标/优先级不合法，`size` 配错操作符，缺 `target` |
| 400 | `invalid_json_payload` | 未知字段（含伪造 `user`）、类型不匹配、枚举值拼错 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `csrf_invalid` | 缺 CSRF token |
| 413 | `payload_too_large` | 请求体超过 64 KiB |

## 8. `PATCH /api/filters/{id}`

**权限**：`Session` ｜ **CSRF**：需要

合入语义：服务端先读出当前规则，把补丁字段合入后再**整体校验**，因此不会出现「改了 `action` 但漏给
`target`」的非法中间态。请求体字段与 `POST` 相同，全部可选，但**不能为空**。

| 字段 | 类型 | 说明 |
|---|---|---|
| `name` / `enabled` / `priority` / `field` / `op` / `value` / `action` / `case_sensitive` | 同 `POST` | 缺省表示保持原值 |
| `header_name` | string \| null | 三态：缺省=不改、`null`=清空、字符串=设置 |
| `target` | string \| null | 三态，同上 |

```bash
curl -sS -b cookies.txt -X PATCH "$BASE/api/filters/f_7" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"action":"discard","target":null}'
```

`field` 切走 `header` 时，`header_name` 会被清空；`action` 切成不需要 `target` 的动作时，`target`
会被清空。响应 `200` 为更新后的 `Filter`，写 `action=filter.update` 审计。

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 请求体为 `{}`，ID 为空或超过 64 字节，或合并后整体校验失败 |
| 400 | `invalid_json_payload` | 未知字段或类型不匹配 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `csrf_invalid` | 缺 CSRF token |
| 403 | `forbidden` | 规则存在但不属于当前账号 |
| 404 | `not_found` | 规则不存在 |

## 9. `DELETE /api/filters/{id}`

**权限**：`Session` ｜ **CSRF**：需要

成功 `204`；写 `action=filter.delete` 审计。

```bash
curl -sS -i -b cookies.txt -X DELETE "$BASE/api/filters/f_7" -H "X-CSRF-Token: $CSRF"
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | ID 为空或超过 64 字节 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `csrf_invalid` | 缺 CSRF token |
| 403 | `forbidden` | 规则存在但不属于当前账号 |
| 404 | `not_found` | 规则不存在 |

## 10. 管理员全局规则

全局规则对所有账号生效，用户侧 `/api/filters` **绝不返回**它们，普通账号也无权查看或停用。

### `GET /api/admin/filters/global`

**权限**：`AdminSession` ｜ **CSRF**：不需要

查询参数 `page` / `per_page`，响应 `200` 为 `Page<Filter>`，按 `priority`、`name` 升序。
`Filter.user` 固定为空字符串 `""`。

```bash
curl -sS -b cookies.txt "$BASE/api/admin/filters/global"
```

错误：`400 invalid_query`、`401 unauthenticated`、`403 forbidden`（非管理员）、
`501 not_implemented`（嵌入本 crate 但未注入全局规则后端时）。

### `POST /api/admin/filters/global`

**权限**：`AdminSession` ｜ **CSRF**：需要

请求体与校验规则完全同用户侧 `POST /api/filters`。响应 `201`，体为 `Filter`（`user=""`），
写 `action=filter.global.create` 审计。

```bash
curl -sS -b cookies.txt -X POST "$BASE/api/admin/filters/global" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"name":"全局拦截","field":"subject","op":"contains","value":"phish",
       "action":"discard","priority":5}'
```

错误：`400 validation_error`、`400 invalid_json_payload`、`401 unauthenticated`、
`403 forbidden` / `csrf_invalid`、`501 not_implemented`。

### `PATCH /api/admin/filters/global/{id}`

**权限**：`AdminSession` ｜ **CSRF**：需要

合入语义同用户侧；`{}` → `400 validation_error`。传**用户规则 ID** 时返回 `404 not_found`，
不泄露该用户规则是否存在。响应 `200` 为更新后的 `Filter`，写 `action=filter.global.update` 审计。

```bash
curl -sS -b cookies.txt -X PATCH "$BASE/api/admin/filters/global/f_9" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"priority":1}'
```

### `DELETE /api/admin/filters/global/{id}`

**权限**：`AdminSession` ｜ **CSRF**：需要

成功 `204`；写 `action=filter.global.delete` 审计。传用户规则 ID → `404 not_found`。

```bash
curl -sS -i -b cookies.txt -X DELETE "$BASE/api/admin/filters/global/f_9" \
  -H "X-CSRF-Token: $CSRF"
```

### 执行顺序

匹配顺序固定为「全局规则（按 `priority` 升序）→ 用户规则」；`discard` / `redirect` 短路后续规则，
`forward` 不短路。规则变更由后端整体失效缓存，不需要重启投递服务。

## 相关阅读

- [管理 API 总览](index.md)
- [数据模型](data-models.md)
- [全局规则（架构说明）](../architecture/global-filters.md)
- [审计](audit.md)
- [管理 API 契约](../architecture/web-api.md)
