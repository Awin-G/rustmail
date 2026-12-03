# 出站队列

出站队列端点供管理员查看待投递邮件、人工重投或删除队列项。人工操作只改变队列状态机与文件归属，
不重建邮件内容，也不会自动发退信。全部端点要求管理员会话，操作都写审计。

## 1. 权限与 CSRF 速查

| 端点 | 权限 | CSRF |
|---|---|---|
| `GET /api/queue` | `AdminSession` | 不需要 |
| `POST /api/queue/{id}/retry` | `AdminSession` | 需要 |
| `DELETE /api/queue/{id}` | `AdminSession` | 需要 |

未登录 `401 unauthenticated`；非管理员 `403 forbidden`。

## 2. `GET /api/queue`

**权限**：`AdminSession` ｜ **CSRF**：不需要

查询参数：

| 参数 | 类型 | 默认 | 约束 | 说明 |
|---|---|---|---|---|
| `state` | enum | 全部 | `queued` / `deferred` / `delivering` / `failed` | 按状态过滤 |
| `q` | string | 无 | ≤128 字符，trim 并去控制字符 | 匹配发件人（`from`）或收件人（`to`）的子串，大小写不敏感 |
| `page` | u32 | 1 | ≥1 | 页码 |
| `per_page` | u32 | 50 | 1..=200 | 每页条数，越界 clamp |

响应 `200` 为 `Page<QueueItem>`，按入队时间**倒序**（同一秒内按 ID 升序，保证翻页稳定）：

```json
{
  "items": [
    {
      "id": "q_20261202T012345Z_0007",
      "from": "alice@example.com",
      "to": "bob@example.net",
      "subject": null,
      "size_bytes": 20480,
      "attempts": 3,
      "state": "deferred",
      "created_at": "2026-12-02T01:23:45Z",
      "next_attempt_at": "2026-12-02T02:23:45Z",
      "last_error": "451 4.3.0 对方暂时拒收"
    }
  ],
  "page": 1,
  "per_page": 50,
  "total": 1
}
```

字段语义见 [`data-models.md`](data-models.md#14-queueitem)。`subject` 从邮件头读取，缺失或为空时为
`null`，且不解码 MIME 编码后的主题；`to` 是当前投递的收件人，不是整封邮件的全部收件人。

```bash
curl -sS -b cookies.txt "$BASE/api/queue?state=deferred&q=example.net&per_page=20"
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `invalid_query` | `state` 不是上述四个值之一，或 `page`/`per_page` 不是非负整数 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` | 已登录但不是管理员 |

## 3. `POST /api/queue/{id}/retry`

**权限**：`AdminSession` ｜ **CSRF**：需要

无请求体。把队列项重新排入投递：状态回到 `queued`，清空 `last_error` 与下一次重试时间，`attempts`
计数保留（便于追踪总尝试次数）。成功 `204`。

```bash
curl -sS -i -b cookies.txt -X POST "$BASE/api/queue/q_20261202T012345Z_0007/retry" \
  -H "X-CSRF-Token: $CSRF"
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 队列项 ID 为空或超过 64 字节 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` / `csrf_invalid` | 非管理员，或缺 CSRF token |
| 404 | `not_found` | 队列项不存在（已投递，或被清理出 spool） |

成功写一条 `action=queue.retry` 审计，`target` 为队列项 ID。

## 4. `DELETE /api/queue/{id}`

**权限**：`AdminSession` ｜ **CSRF**：需要

无请求体。把队列项移出待投递队列：邮件文件被移到失败区（保留以便事后查证），从此**不会**再被投递，
也**不会**给发件人发退信。成功 `204`；对已经处于失败区的项再次调用同样返回 `204`（幂等，不会重复
移动）。需要通知发件人时由发件方自行判断。

```bash
curl -sS -i -b cookies.txt -X DELETE "$BASE/api/queue/q_20261202T012345Z_0007" \
  -H "X-CSRF-Token: $CSRF"
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | 队列项 ID 为空或超过 64 字节 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` / `csrf_invalid` | 非管理员，或缺 CSRF token |
| 404 | `not_found` | 队列项不存在 |

成功写一条 `action=queue.delete` 审计，`target` 为队列项 ID。

## 相关阅读

- [管理 API 总览](index.md)
- [数据模型](data-models.md)
- [审计](audit.md)
- [出站队列（架构说明）](../architecture/queue.md)
- [管理 API 契约](../architecture/web-api.md)
