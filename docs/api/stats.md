# 统计与指标

本页有两个数据面：管理面板用的 `GET /api/stats` 与 `GET /api/stats/history`（管理员会话），以及
Prometheus 抓取用的 `GET /metrics`（仅本机）。两者都由同一份运行时快照渲染，字段口径一致。

## 1. 权限与 CSRF 速查

| 端点 | 权限 | CSRF |
|---|---|---|
| `GET /api/stats` | `AdminSession` | 不需要 |
| `GET /api/stats/history` | `AdminSession` | 不需要 |
| `GET /metrics` | 匿名，**仅回环** | 不需要 |
| `GET /api/metrics` | 匿名，**仅回环**（同义路径） | 不需要 |

## 2. `GET /api/stats`

**权限**：`AdminSession` ｜ **CSRF**：不需要

仪表盘瞬时快照：

```json
{
  "sampled_at": "2026-12-02T01:23:45Z",
  "uptime_secs": 3661,
  "memory": {
    "rss_bytes": 44040192,
    "accounted_bytes": 18874368,
    "soft_limit_bytes": 104857600,
    "hard_limit_bytes": 146800640
  },
  "connections": {
    "smtp_active": 2, "smtp_idle": 3, "imap_active": 4, "pop3_active": 1, "total": 10
  },
  "queue": { "depth": 7, "deferred": 2, "failed": 0, "oldest_secs": 120 },
  "delivery": {
    "attempts_total": 1200, "success_total": 1150, "failure_total": 50,
    "success_rate": 0.958, "latency_p50_ms": 420, "latency_p95_ms": 2100
  },
  "storage": { "messages": 137, "bytes": 8388608 },
  "counters": [
    { "name": "smtp_sessions_total", "labels": [["state", "ok"]], "value": 12.0 }
  ]
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `sampled_at` | RFC 3339 | 采样时间 |
| `uptime_secs` | u64 | 进程运行秒数 |
| `memory` | object | `rss_bytes` / `accounted_bytes` / `soft_limit_bytes` / `hard_limit_bytes`，单位字节 |
| `connections` | object | 各协议活动连接数；`total` 由服务端归一化为四项之和 |
| `queue` | object | `depth`（待投递）、`deferred`、`failed`、`oldest_secs`（最老项等待秒数） |
| `delivery` | object | 投递尝试/成功/失败计数、成功率（`0.0..=1.0`，无记录时为 0）、P50/P95 延迟（毫秒） |
| `storage` | object | 已存储邮件数与字节数 |
| `counters` | array | 自定义计数器透传（`name` / `labels` / `value`），供协议模块扩展 |

```bash
curl -sS -b cookies.txt "$BASE/api/stats"
```

错误：`401 unauthenticated`、`403 forbidden`（非管理员）。

## 3. `GET /api/stats/history`

**权限**：`AdminSession` ｜ **CSRF**：不需要

查询参数：

| 参数 | 类型 | 默认 | 取值 | 说明 |
|---|---|---|---|---|
| `range` | string | `1h` | `15m` / `1h` / `6h` / `24h` | 时间范围，其他值 → `400 validation_error` |

各范围的点数与步长：

| `range` | 跨度 | `step_secs` | 最大点数 |
|---|---|---|---|
| `15m` | 900 s | 30 | 32 |
| `1h` | 3600 s | 60 | 62 |
| `6h` | 21600 s | 300 | 74 |
| `24h` | 86400 s | 900 | 98 |

响应 `200`：

```json
{
  "range": "1h",
  "step_secs": 60,
  "points": [
    {
      "ts": "2026-12-02T01:23:45Z",
      "memory_rss_bytes": 44040192,
      "memory_accounted_bytes": 18874368,
      "connections_total": 10,
      "queue_depth": 7,
      "delivery_success_rate": 0.958
    }
  ]
}
```

`points` 按时间升序，最多 `跨度 / step + 2` 个点（后端降采样，前端只消费这一条接口）。

```bash
curl -sS -b cookies.txt "$BASE/api/stats/history?range=6h"
```

错误：

| 状态 | code | 触发 |
|---|---|---|
| 400 | `validation_error` | `range` 不在允许集合内 |
| 401 | `unauthenticated` | 无会话或会话过期 |
| 403 | `forbidden` | 已登录但不是管理员 |

## 4. 指标端点

**权限**：匿名（仅回环，不需要会话） ｜ **CSRF**：不需要

`GET /metrics` 与 `GET /api/metrics` 输出 Prometheus 文本格式
（`Content-Type: text/plain; version=0.0.4; charset=utf-8`），**不需要登录**，但**只允许回环客户端**
访问：

- 客户端 IP 不是回环 → `403 forbidden`（`message`：`Prometheus 指标只允许本机访问`）；
- 经 nginx 反代时，应用只在直连对端是回环时才相信 `X-Forwarded-For`。代理必须**覆盖**而不是追加该
  头，并为该路径单独配置白名单，否则外部请求要么拿到 `403`，要么伪造回环来源。

```bash
# 在服务器本机执行
curl -sS http://127.0.0.1:8443/metrics
```

指标清单（前缀统一 `rustmail_`）：

| 指标 | 类型 | 标签 | 说明 |
|---|---|---|---|
| `rustmail_build_info` | gauge | `version`、`hostname` | 恒为 1 |
| `rustmail_uptime_seconds` | gauge | — | 进程运行秒数 |
| `rustmail_memory_rss_bytes` | gauge | — | 常驻内存 |
| `rustmail_memory_accounted_bytes` | gauge | — | 记账内存（连接缓冲等） |
| `rustmail_memory_soft_limit_bytes` | gauge | — | 内存软上限 |
| `rustmail_memory_hard_limit_bytes` | gauge | — | 硬水位值（`[memory] hard_limit_mib`） |
| `rustmail_connections` | gauge | `type=smtp_active\|smtp_idle\|imap_active\|pop3_active` | 各协议连接数（四条时间序列） |
| `rustmail_queue_depth` | gauge | — | 待投递队列深度（`queue/` + `active/`） |
| `rustmail_queue_deferred` | gauge | — | 延迟队列条数 |
| `rustmail_queue_failed` | gauge | — | 失败队列条数 |
| `rustmail_queue_oldest_seconds` | gauge | — | 最老队列项等待秒数 |
| `rustmail_delivery_attempts_total` | counter | — | 投递尝试次数 |
| `rustmail_delivery_success_total` | counter | — | 投递成功次数 |
| `rustmail_delivery_failure_total` | counter | — | 投递失败次数 |
| `rustmail_delivery_success_rate` | gauge | — | 投递成功率（0..1） |
| `rustmail_delivery_latency_seconds` | gauge | `quantile=0.5\|0.95` | 投递延迟分位 |
| `rustmail_storage_messages` | gauge | — | 已存储邮件数 |
| `rustmail_storage_bytes` | gauge | — | 已存储邮件字节数 |
| `rustmail_scrape_timestamp_seconds` | gauge | — | 本次采集时间（Unix 秒） |

补充规则：

- 自定义计数器（`StatsSnapshot::counters`）会以原样名称追加；名称必须匹配
  `[a-zA-Z_:][a-zA-Z0-9_:]*`，标签名不能以 `__` 开头，否则该行被跳过，不产生无法解析的文本。
- 标签值里的反斜杠、双引号、换行会被转义；非有限浮点（`NaN` / `inf`）按 `0` 输出。
- 二进制层还会在末尾追加非 Web 侧指标（出站队列、MTA-STS 策略、入站拒收通知等），名称由对应模块
  定义，可能与上表并列出现。

## 相关阅读

- [管理 API 总览](index.md)
- [数据模型](data-models.md)
- [审计](audit.md)
- [内存预算](../architecture/memory-budget.md)
- [系统总览](../architecture/overview.md)
