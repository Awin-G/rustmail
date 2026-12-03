# 邮件客户端配置与 DNS 指引

本页两个自助端点供「我的邮箱」页面与邮件客户端向导使用：`client-config` 返回客户端应填写的服务器、
端口与传输安全方式，`dns-guide` 返回域名需要配置的 DNS 记录模板。两者都只要求登录会话，且都**不返回
任何凭据**（口令、DKIM 私钥都不出现）。

## 1. 权限与 CSRF 速查

| 端点 | 权限 | CSRF |
|---|---|---|
| `GET /api/me/client-config` | `Session` | 不需要 |
| `GET /api/me/dns-guide` | `Session` | 不需要 |

## 2. `GET /api/me/client-config`

**权限**：`Session` ｜ **CSRF**：不需要

响应 `200`：

```json
{
  "username": "alice",
  "login_names": ["alice", "alice-alt"],
  "domains": [
    { "domain": "example.com", "kind": "builtin", "selected": true },
    { "domain": "mail.example.com", "kind": "builtin", "selected": false },
    { "domain": "alice.dev", "kind": "byod", "selected": false }
  ],
  "imap":     { "host": "mail.example.com", "port": 993, "security": "ssl" },
  "smtp":     { "host": "mail.example.com", "port": 587, "security": "starttls" },
  "smtp_ssl": { "host": "mail.example.com", "port": 465, "security": "ssl" }
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `username` | string | 当前账号主登录名 |
| `login_names` | string[] | 全部可用登录名，主名排第一 |
| `domains` | array | 可用作发件地址的域：`kind="builtin"` 来自 `[server] domains`，`kind="byod"` 来自已生效的自有域名（`[byod] enabled = true` 时）；`selected=true` 是推荐主域（配置第一个） |
| `imap` | object | `{host, port, security}`，`security="ssl"` 表示隐式 TLS |
| `smtp` | object | `security="starttls"`，即先连明文再升级 TLS |
| `smtp_ssl` | object | `security="ssl"`，隐式 TLS 的提交端口 |

`host` 取 `server.hostname`；端口取 `[listen] imaps` / `submission` / `submissions`（默认
993 / 587 / 465）。TLS 证书只覆盖 `server.hostname`，因此客户端必须用该主机名连接，不能用域顶点。

```bash
curl -sS -b cookies.txt "$BASE/api/me/client-config"
```

错误：`401 unauthenticated`（无会话或会话过期）。

## 3. 客户端连接参考

| 用途 | 主机 | 端口 | 加密方式 | 认证 | 说明 |
|---|---|---|---|---|---|
| 收信（IMAP） | `server.hostname` | 993 | 隐式 TLS（SSL/TLS） | 用户名 + 口令（`LOGIN` 或 `AUTH=PLAIN`，RFC 4616） | 推荐；文件夹与已读状态双向同步 |
| 发信（提交，STARTTLS） | `server.hostname` | 587 | STARTTLS（RFC 3207） | `AUTH PLAIN` / `AUTH LOGIN` | 兼容性最好 |
| 发信（提交，隐式 TLS） | `server.hostname` | 465 | 隐式 TLS | `AUTH PLAIN` / `AUTH LOGIN` | 部分客户端称为「SSL」 |
| 收信（POP3） | `server.hostname` | 995 | 隐式 TLS | `USER` / `PASS`（RFC 1939），或 `AUTH PLAIN` | 仅下载模式，不保留服务端状态 |
| 入站收信（MTA 之间） | `server.hostname` | 25 | 明文 + 可选 STARTTLS | 默认无；启用 `relay_auth` 时在 TLS 下提供 AUTH | **不是**客户端提交入口 |

SMTP 的 `AUTH PLAIN LOGIN` 只在 TLS 建立之后宣告：587 需要先 `STARTTLS`，465 本身就是 TLS。

明确**不提供**的端口与模式：

- 不开放 IMAP 明文端口 143、POP3 明文端口 110；
- 默认不接受明文口令认证：未启用明文登录时，非 TLS 的 IMAP 连接会宣告 `LOGINDISABLED`；
- 25 端口只用于入站投递，客户端发信请用 587 或 465。

用户名可以填主登录名或附加登录名；部分客户端会自动补齐成 `用户名@域`，认证层同样能解析。口令就是
账号口令，服务端不提供 OAuth2 / 应用专用密码。

### Thunderbird 配置要点

1. 手动配置账户，「传入」协议选 **IMAP**：
   - 服务器 `mail.example.com`，端口 `993`，连接安全性 **SSL/TLS**，认证方式 **Normal password**；
   - 用户名填登录名（如 `alice`），口令填账号口令。
2. 「传出」协议 SMTP：
   - 服务器 `mail.example.com`，端口 `587`，连接安全性 **STARTTLS**，认证方式 **Normal password**；
   - 若网络环境限制 587，可改用端口 `465` + **SSL/TLS**。
3. 用户名与口令在收件、发件两处必须一致；不要让客户端自动探测（探测可能试到 143/110 而失败）。
4. 首次连接若提示证书不受信任，说明证书链未正确部署，应先修证书而不是跳过校验。

## 4. `GET /api/me/dns-guide`

**权限**：`Session` ｜ **CSRF**：不需要

返回域名解析记录模板，顺序固定为 MX / SPF / DKIM / DMARC：

```json
{
  "records": [
    { "type": "MX",  "name": "@", "value": "mail.example.com.", "priority": 10, "note": "收信" },
    { "type": "TXT", "name": "@", "value": "v=spf1 ip4:203.0.113.10 -all", "note": "SPF" },
    { "type": "TXT", "name": "default._domainkey",
      "value": "v=DKIM1; k=rsa; p=MIIB…", "note": "DKIM" },
    { "type": "TXT", "name": "_dmarc",
      "value": "v=DMARC1; p=none; rua=mailto:admin@example.com", "note": "DMARC" }
  ]
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `type` | string | `MX` 或 `TXT` |
| `name` | string | 记录名：`@` 表示域顶点；其余是相对名，不含域后缀 |
| `value` | string \| null | 记录值；`null` 表示当前取不到（见下） |
| `priority` | u16，可缺省 | 仅 MX 有（默认 10） |
| `note` | string | 用途说明 |

`value = null` 的含义与原因：

- MX：`server.hostname` 为空；
- SPF：取不到服务器公网 IPv4（监听地址是 `0.0.0.0` 时需要启动期解析，2 秒超时）；
- DKIM：DKIM 未启用、私钥不可读或公钥导出失败；
- DMARC：`server.domains` 为空。

前端遇到 `null` 应提示「暂不可用」而不是隐藏整行，方便用户看到缺哪条记录。

```bash
curl -sS -b cookies.txt "$BASE/api/me/dns-guide"
```

错误：`401 unauthenticated`。

安全说明：DKIM 行给的是**从私钥导出的 DNS TXT 公钥**，私钥永远不离开进程；本端点也不返回口令或令牌。

## 相关阅读

- [管理 API 总览](index.md)
- [认证与账号自助](authentication.md)
- [数据模型](data-models.md)
- [第三方客户端兼容性验证](../getting-started/clients.md)
- [管理 API 契约](../architecture/web-api.md)
