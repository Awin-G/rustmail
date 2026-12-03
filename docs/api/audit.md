# 审计

审计日志是追加式记录：登录、登出、账号与域/别名/队列/过滤器的人工变更都会写一条。本页的
`GET /api/audit` 是**只读**查询接口，要求管理员会话；写入发生在各业务端点内部，写失败只记告警日志，
不影响业务响应。

## 1. `GET /api/audit`

**权限**：`AdminSession` ｜ **CSRF**：不需要

查询参数：

| 参数 | 类型 | 默认 | 约束 | 说明 |
|---|---|---|---|---|
| `actor` | string | 无 | ≤64 字符，trim 并去控制字符 | 操作者账号，精确匹配 |
| `action` | string | 无 | ≤64 字符，trim 并去控制字符 | 动作名，精确匹配（见第 3 节） |
| `result` | enum | 无 | `success` / `failure` | 结果过滤 |
| `since` | RFC 3339 | 无 | 带偏移或 `Z` | 起始时间（含） |
| `until` | RFC 3339 | 无 | 带偏移或 `Z` | 结束时间（含） |
| `page` / `per_page` | u32 | 1 / 50 | `page ≥ 1`，`per_page 1..=200` | 分页 |

响应 `200` 为 `Page<AuditEntry>`，按时间**倒序**：

```json
{
  "items": [
    {
      "id": "e_17a1b2c3d4e50007",
      "ts": "2026-12-02T01:23:45Z",
      "actor": "admin",
      "action": "user.create",
      "target": "alice",
      "peer_ip": "198.51.100.7",
      "result": "success",
      "detail": "创建用户 alice"
    }
  ],
  "page": 1,
  "per_page": 50,
  "total": 1
}
```

字段语义见 [`data-models.md`](data-models.md#15-auditentry)。`peer_ip` 是解析后的客户端地址：直连取
TCP 对端，经回环反代时取 `X-Forwarded-For` 首个地址，未知为 `null`。

```bash
curl -sS -b cookies.txt \
  "$BASE/api/audit?action=login&result=failure&since=2026-12-02T00:00:00Z&per_page=100"
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | `since` 晚于 `until` |
| 400 | `invalid_query` | `result` 不是 `success`/`failure`；`since`/`until` 不是合法 RFC 3339；分页参数非法 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` | 已登录但不是管理员 |

`actor` / `action` 超长时会被静默截断到 64 字符（不是报错），空串等于不过滤。

## 2. 匹配语义

- `actor`、`action` 都是**精确匹配**，不支持通配或子串；要按前缀浏览请分页后自行过滤。
- 时间范围两侧都包含；只给一侧时另一侧不设限。
- 结果只有 `success` 与 `failure` 两个取值；失败的登录尝试同样入库（`actor` 为提交的用户名）。

## 3. 审计动作清单

| 动作 | 触发端点 | 结果取值 |
|---|---|---|
| `login` | `POST /api/login` | `success` / `failure` |
| `logout` | `POST /api/logout` | `success` |
| `account.profile` | `PATCH /api/me` | `success` |
| `account.password` | `POST /api/me/password` | `success` |
| `account.login_name.add` | `POST /api/me/login-names` | `success` |
| `account.login_name.remove` | `DELETE /api/me/login-names/{name}` | `success` |
| `user.create` | `POST /api/users` | `success` |
| `user.update` | `PATCH /api/users/{id}` | `success` |
| `user.delete` | `DELETE /api/users/{id}` | `success` |
| `user.password` | `POST /api/users/{id}/password` | `success` |
| `domain.create` | `POST /api/domains` | `success`（该写入当前返回 501，暂无成功记录） |
| `domain.delete` | `DELETE /api/domains/{name}` | `success`（内置域只读，暂无成功记录） |
| `alias.create` | `POST /api/aliases` | `success` |
| `alias.delete` | `DELETE /api/aliases/{id}` | `success` |
| `queue.retry` | `POST /api/queue/{id}/retry` | `success` |
| `queue.delete` | `DELETE /api/queue/{id}` | `success` |
| `filter.create` | `POST /api/filters` | `success` |
| `filter.update` | `PATCH /api/filters/{id}` | `success` |
| `filter.delete` | `DELETE /api/filters/{id}` | `success` |
| `filter.global.create` | `POST /api/admin/filters/global` | `success` |
| `filter.global.update` | `PATCH /api/admin/filters/global/{id}` | `success` |
| `filter.global.delete` | `DELETE /api/admin/filters/global/{id}` | `success` |
| `byod.domain.add` | `POST /api/me/domains` | `success`（`[byod] enabled = true` 时） |
| `byod.domain.verify` | `POST /api/me/domains/{id}/verify` | `success`（同上） |
| `byod.domain.delete` | `DELETE /api/me/domains/{id}` | `success`（同上） |
| `byod.domain.approve` | `POST /api/admin/domains/{id}/approve` | `success`（同上） |
| `byod.domain.reject` | `POST /api/admin/domains/{id}/reject` | `success`（同上） |

除登录失败外，其余动作只在成功后写入（被拒绝的请求由 HTTP 状态码与结构化日志体现）。登录被限速时
也会写一条 `failure`，`detail` 标注「登录被限速（锁定中）」。

## 4. 存储与保留

- 写入是追加式的，每条记录一行 JSON；读取按时间倒序，先取较新的记录。
- 保留策略由部署侧的日志轮转负责（滚动文件按天归档），接口本身不做删除。
- 读取有条数上限（分页之外还受单次回扫窗口约束），更早的记录请查归档文件。

## 相关阅读

- [管理 API 总览](index.md)
- [数据模型](data-models.md)
- [认证与账号自助](authentication.md)
- [安全设计](../architecture/security.md)
- [管理 API 契约](../architecture/web-api.md)
