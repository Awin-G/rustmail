# 教程：用 REST API 做自动化

!!! abstract "适合谁 / 需要多久 / 前置条件"
    - **适合谁**：要批量建账号、加别名、导过滤器、查队列的运维；想把 rustmail 接进现有自动化的人。
    - **需要多久**：15 分钟跑通全部示例。
    - **前置条件**：一个管理员账号；能访问管理 API（服务器本机 `127.0.0.1:8443`，或经 nginx 反代的
      `https://mail.example.com`）；本机装了 `curl` 与 `jq`。
    - **做完的判定**：一次登录拿到会话与 CSRF token，之后用脚本完成建用户 → 加别名 → 导入过滤器 →
      查队列并重投，重复执行不报错。

!!! warning "两条硬规则"
    1. **管理 API 永远只监听回环**（`[listen] admin` 必须是 `127.0.0.1` 之类）。公网访问只能经 nginx 反代，
       直接对公网暴露会在配置校验阶段就失败。
    2. **所有写操作都要带 `X-CSRF-Token`**，缺了就是 `403 csrf_invalid`；token 来自登录响应，
       只存在内存里，不落 `localStorage`、也不写日志。

端点全表与字段约束见[管理 API 总览](../api/index.md) 与各分页；本教程只走最常用的五条路径。

## 1. 登录、会话与 CSRF

```bash
BASE=https://mail.example.com          # 或 http://127.0.0.1:8443（在服务器本机执行时）

LOGIN=$(curl -sS -c cookies.txt -X POST "$BASE/api/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<password>"}')
CSRF=$(printf '%s' "$LOGIN" | jq -r .csrf_token)
printf 'csrf=%s\n' "${CSRF:0:8}…"
```

- 会话 Cookie 名 `rustmail_session`，`HttpOnly; SameSite=Strict`，12 小时**滑动过期**
  （每次请求续期）；进程重启后全部失效，脚本要能重新登录。
- 会话没有落地存储：**不要**把 Cookie 或 CSRF token 写进仓库、日志或命令行参数
  （会出现在进程列表与 shell 历史里）。
- 登录本身不需要 CSRF，但仍校验 `Origin` / `Sec-Fetch-Site`：脚本里不要伪造跨站的
  `Origin: http://evil.example`，否则 `403 origin_mismatch`。
- 登录失败 5 次 / 10 分钟 / （用户名, IP）→ 锁定 15 分钟，返回 `429 rate_limited` 与
  `Retry-After`。批量脚本里请复用同一个会话，别每个请求登一次。

## 2. 建用户

```bash
curl -sS -b cookies.txt -X POST "$BASE/api/users" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d '{"username":"alice","password":"<password>","display_name":"Alice","quota_mib":1024}' \
  | jq '{id, username, quota_mib, is_admin}'
```

| 字段 | 必填 | 约束 |
|---|---|---|
| `username` | 是 | 1..=64 字节，`[a-z0-9._+-]`，字母数字开头，无 `..`、不以 `.` 结尾 |
| `password` | 是 | 8..=256 字节，无控制字符，首尾无空白（认证库实际只接受 8..=128） |
| `display_name` | 否 | ≤128 字符；空白串等于未设置 |
| `quota_mib` | 否 | 1..=1048576，缺省取 `[storage] quota_default_mib`（默认 1024） |
| `is_admin` | 否 | 缺省 `false` |

- 成功 `201`；用户名已存在 `409 conflict`；口令不满足策略 `400 validation_error`。
- 请求体**拒绝未知字段**：多带一个 `user` / `uid` 之类就 `400 invalid_json_payload`。
- 批量建账号时并发别太高：每个账号要走 Argon2id（单次工作集约 19 MiB），
  服务端并发认证被限流，串行或 2–4 并发的脚本最稳。

## 3. 加别名

```bash
curl -sS -b cookies.txt -X POST "$BASE/api/aliases" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d '{"address":"postmaster@example.com","target":"admin"}' | jq '{id, address, target}'
```

- `address` 必须是**本机域**（`[server] domains` 里的域），否则 `400 validation_error`；
- `target` 可以是本地用户名，也可以是完整地址 `local@domain`（其本地部分对应的账号必须存在）；
- 地址重复 `409 conflict`；
- **catch-all（`*@domain`）不能用这个端点**：本地部分必须符合用户名规则，`*` 会被拒。
  用命令行建：`rustmail alias catchall example.com admin`。

## 4. 导入过滤器

单条创建：

```bash
curl -sS -b cookies.txt -X POST "$BASE/api/filters" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d '{"name":"拦截明显垃圾","field":"subject","op":"contains","value":"spam",
       "action":"move","target":"Junk","priority":10}' | jq '{id, name, priority}'
```

规则字段是「7 种匹配字段 × 6 种操作符 × 8 种动作」，完整取值与校验规则见[过滤器 API](../api/filters.md)。
注意几个坑：

- 用户规则的归属账号取自**会话**，请求体里带 `user` 会被当未知字段拒绝；
- `size` 字段只能配 `gt` / `lt`，`value` 必须是十进制整数；
- `move` / `copy` / `tag` / `forward` / `redirect` 必须给 `target`，缺了 `400 validation_error`；
- `priority` 小的先执行，缺省 100。

批量导入（`rules.json` 是数组，字段同单条创建）：

```bash
cat > rules.json <<'JSON'
[
  {"name":"垃圾邮件 主题 spam","field":"subject","op":"contains","value":"spam","action":"move","target":"Junk","priority":10},
  {"name":"垃圾邮件 主题 中奖","field":"subject","op":"contains","value":"中奖","action":"move","target":"Junk","priority":20},
  {"name":"大附件 打标签","field":"size","op":"gt","value":"10485760","action":"tag","target":"big","priority":50},
  {"name":"正文 lottery","field":"body","op":"contains","value":"lottery","action":"move","target":"Junk","priority":30}
]
JSON

jq -c '.[]' rules.json | while read -r rule; do
  code=$(curl -sS -o /tmp/resp.json -w '%{http_code}' -b cookies.txt \
    -X POST "$BASE/api/filters" \
    -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -d "$rule")
  name=$(printf '%s' "$rule" | jq -r .name)
  case "$code" in
    201) echo "OK   $name" ;;
    *)   echo "FAIL $name（$code: $(jq -r .code /tmp/resp.json)）" ;;
  esac
done
```

导入后可以用 `GET /api/filters` 核对 `hits`（命中次数），确认规则真的在生效。

## 5. 查队列、重投、删除

```bash
# 按状态查：queued / deferred / delivering / failed
curl -sS -b cookies.txt "$BASE/api/queue?state=deferred&per_page=20" \
  | jq '{total, items: [.items[] | {id, from, to, attempts, last_error}]}'

# 重投一条（状态回 queued，清空 last_error，attempts 保留）
curl -sS -i -b cookies.txt -X POST "$BASE/api/queue/<id>/retry" \
  -H "X-CSRF-Token: $CSRF" | head -1

# 删掉一条（不想再投递的垃圾/测试邮件）
curl -sS -i -b cookies.txt -X DELETE "$BASE/api/queue/<id>" \
  -H "X-CSRF-Token: $CSRF" | head -1
```

`q` 参数可以按发件人或收件人子串过滤（大小写不敏感），排障时很好用：

```bash
curl -sS -b cookies.txt "$BASE/api/queue?q=example.net&per_page=50" | jq '.total'
```

字段语义与错误码见[出站队列 API](../api/queue.md)；队列积压的根因排查见
[故障排查](../deployment/troubleshooting.md) §8。

## 6. 巡检脚本片段

```bash
# 匿名健康检查（不需要会话）：版本、主机名、运行时长
curl -sS "$BASE/api/health" | jq .

# 本机指标（Prometheus 文本）：队列深度、延迟、内存水位
curl -sS http://127.0.0.1:8443/metrics | grep -E 'rustmail_queue_(depth|deferred|oldest_seconds)'

# 会话过期后自动重登的写法
api() {
  local method=$1 path=$2 body=${3:-}
  local -a args=(-sS -b cookies.txt -X "$method" "$BASE$path")
  [[ $method != GET ]] && args+=(-H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF")
  [[ -n $body ]] && args+=(-d "$body")
  curl "${args[@]}"
}

if ! api GET /api/me >/dev/null; then
  echo "会话已失效，重新登录" >&2
  LOGIN=$(curl -sS -c cookies.txt -X POST "$BASE/api/login" \
    -H 'Content-Type: application/json' -d '{"username":"admin","password":"<password>"}')
  CSRF=$(printf '%s' "$LOGIN" | jq -r .csrf_token)
fi
```

## 7. 错误处理与限制

| 状态 | code | 触发 | 脚本里怎么处理 |
|---|---|---|---|
| 400 | `validation_error` | 字段格式/长度/枚举不合法 | 修数据后重试，别原样重放 |
| 400 | `invalid_json_payload` | JSON 语法错误、类型不对、出现未知字段 | 同上；注意 `deny_unknown_fields` |
| 400 | `invalid_query` | `page=abc`、`state=` 乱填 | 修查询参数 |
| 401 | `unauthenticated` | 会话过期 / 账号被删 | 重新登录 |
| 403 | `csrf_invalid` | 缺 `X-CSRF-Token` 或不匹配 | 重新取 `GET /api/me` 的 `csrf_token` |
| 403 | `forbidden` | 非管理员访问管理端点 / 账号被禁用 | 换账号或修权限 |
| 409 | `conflict` | 用户名、别名、登录名重复 | 视为「已存在」，跳过 |
| 413 | `payload_too_large` | 请求体超 64 KiB | 分批提交 |
| 429 | `rate_limited` | 登录失败过多被锁 | 读 `Retry-After` 再退避 |
| 501 | `not_implemented` | BYOD 未启用 / 可选后端未注入 | 检查配置并重启 |

其他固定约束：

- 列表分页 `?page=1&per_page=50`，`per_page` 上限 200，越界**静默 clamp**；
- 时间一律 RFC 3339 UTC（`2026-12-02T01:23:45Z`）；
- 每个响应带 `X-Request-Id`，错误体的 `request_id` 与它一致，可拿去 grep 服务端日志与审计；
- 错误信息里的 `message` 只用于展示，**逻辑判断一律看 `code`**。

## 8. 一个能跑完的完整脚本

```bash
#!/usr/bin/env bash
set -euo pipefail

BASE=${BASE:-https://mail.example.com}
ADMIN=${ADMIN:-admin}
ADMIN_PASS=${ADMIN_PASS:?请通过环境变量提供口令}
COOKIES=$(mktemp)
trap 'rm -f "$COOKIES"' EXIT

login() {
  local resp
  resp=$(curl -sS -c "$COOKIES" -X POST "$BASE/api/login" \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PASS\"}")
  CSRF=$(printf '%s' "$resp" | jq -r .csrf_token)
  [[ -n $CSRF && $CSRF != null ]]
}

api() {   # api METHOD PATH [BODY]
  local method=$1 path=$2 body=${3:-}
  local -a args=(-sS -b "$COOKIES" -X "$method" "$BASE$path")
  if [[ $method != GET ]]; then
    args+=(-H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF")
  fi
  [[ -n $body ]] && args+=(-d "$body")
  curl "${args[@]}"
}

login

# 1) 建账号（已存在就跳过）
code=$(curl -sS -o /tmp/rm_user.json -w '%{http_code}' -b "$COOKIES" -X POST "$BASE/api/users" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d '{"username":"alice","password":"<password>","display_name":"Alice"}')
case "$code" in
  201) echo "user alice created" ;;
  409) echo "user alice exists, skip" ;;
  *)   echo "create alice failed: $code $(jq -r .code /tmp/rm_user.json)" >&2; exit 1 ;;
esac

# 2) 加别名（重复即视为完成）
code=$(curl -sS -o /tmp/rm_alias.json -w '%{http_code}' -b "$COOKIES" -X POST "$BASE/api/aliases" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d '{"address":"postmaster@example.com","target":"admin"}')
case "$code" in
  201|409) echo "alias postmaster ok" ;;
  *)       echo "alias failed: $code $(jq -r .code /tmp/rm_alias.json)" >&2; exit 1 ;;
esac

# 3) 导入一条过滤器
api POST /api/filters '{"name":"拦截明显垃圾","field":"subject","op":"contains",
  "value":"spam","action":"move","target":"Junk","priority":10}' >/dev/null
echo "filter imported"

# 4) 输出队列概况
api GET "/api/queue?state=deferred&per_page=5" | jq '{total, items: [.items[].id]}'
```

脚本里 <code>&lt;password&gt;</code> 是占位符，真实口令请走环境变量或密钥文件，不要写进代码与提交记录。

## 下一步

| 我想…… | 去看 |
|---|---|
| 全部端点与字段约束 | [API 总览](../api/index.md) · [数据模型](../api/data-models.md) |
| 用户 / 别名端点的完整契约 | [用户管理](../api/users.md) · [域与别名](../api/domains-aliases.md) |
| 过滤器字段、操作符、动作全表 | [过滤器](../api/filters.md) |
| 统计与 Prometheus 指标名 | [统计与指标](../api/stats.md) · [监控与可观测性](../operations/observability.md) |
| 审计日志怎么查 | [审计](../api/audit.md) |
| 用脚本处理自有域名审批 | [教程：接入自有域名](byod.md) |
