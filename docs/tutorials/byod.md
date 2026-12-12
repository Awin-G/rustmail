# 教程：接入自己的域名（BYOD）

!!! abstract "适合谁 / 需要多久 / 前置条件"
    - **适合谁**：想让 `alice@自己的域名` 收发邮件、但不想自己运维服务器的用户；
      以及负责打开开关、审批域名的管理员。
    - **需要多久**：15–20 分钟操作，外加 DNS 生效时间（TTL 建议 300–600 秒）。
    - **前置条件**：本站已能正常收发（25 端口公网可达、`mail.<hostname>` 的 A/AAAA 正确）；
      配置里 `[byod] enabled = true`；申请人拥有该域名的 DNS 控制权。
    - **做完的判定**：`alice@alice.dev` 能收到外部来信、能发出带本域 DKIM 签名的邮件，
      `Authentication-Results` 里 `spf=pass dkim=pass dmarc=pass`。

BYOD 的边界先说清楚：本站**验证 + 审批 + 收信路由 + 独立 DKIM 签名**，域名的 DNS 始终由用户自己维护；
本站不替用户域签 TLS 证书（客户端连的始终是 `mail.<hostname>`），也不发布用户域的 MTA-STS。
设计细节见[架构：自带域名](../architecture/byod.md)，接口契约见
[域与别名 API](../api/domains-aliases.md) §8。

## 1. 管理员：打开开关

```toml
[byod]
enabled = true
max_domains_per_user = 1                 # 含未生效记录，1..=10
verify_txt_prefix = "_rustmail-verify"   # 验证记录名 <prefix>.<domain>

[mailauth]
enabled = true                           # 强烈建议同时打开，否则自有域出站邮件不签名
```

```bash
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml --check-config --check-paths
sudo systemctl restart rustmail        # [byod] 是启动期读取，systemctl reload 不生效

# 核对初始化日志
sudo journalctl -u rustmail -o cat | grep 'BYOD' | tail -1
```

关闭状态下 `/api/me/domains*` 与 `/api/admin/domains*` 一律返回
`501 not_implemented`；只开 `[byod]` 而没开 `[mailauth]` 时启动日志会有一条 WARN
提醒出站不签名。

## 2. 用户：提交域名

面板「我的邮箱 → 我的域名」里填**裸域名**（`alice.dev`，不要带 `https://`，不要带 `www.`），
点「添加域名」：

![我的邮箱：自带域名的 DNS 记录与验证状态](../assets/screenshots/panel-user-domain-active.png)

用 API 做同样的事：

```bash
BASE=https://mail.example.com
# 登录并取出 CSRF token（写操作必须带；GET 不需要）
LOGIN=$(curl -sS -c cookies.txt -X POST "$BASE/api/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"<password>"}')
CSRF=$(printf '%s' "$LOGIN" | jq -r .csrf_token)

curl -sS -b cookies.txt -X POST "$BASE/api/me/domains" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d '{"domain":"alice.dev"}' | jq .
```

响应里带 `id`（后面验证/审批都用它）、`verify_token` 与 `dns` 数组（5 条待配置记录）。
提交后状态是 `pending_verify`，此时该域**收信会被拒**、也不能发信。

## 3. 配齐 5 条 DNS 记录

| 类型 | 名字 | 值 | 说明 |
|---|---|---|---|
| `MX` | `@`（优先级 10） | `mail.<hostname>.` | 收信指向本站；**值末尾的点别漏** |
| `TXT` | `@` | `v=spf1 ip4:<服务器公网 IP> -all` | 只允许本站代发 |
| `TXT` | `byod._domainkey` | `v=DKIM1; k=rsa; p=<公钥>` | 该域独立密钥（selector 固定 `byod`） |
| `TXT` | `_dmarc` | `v=DMARC1; p=none; rua=mailto:postmaster@alice.dev` | 先用观察模式，稳定后再收紧 |
| `TXT` | `_rustmail-verify` | `<verify_token>` | 所有权验证，值必须**完全一致** |

注意：

- 记录名按「相对名」填，域名后缀由服务商自动补；`@` 表示域顶点；
- 公钥很长，部分服务商要拆成多段字符串，别多空格、别换行截断；
- SPF 的 `ip4:` 是**本站服务器**的公网 IPv4，不是用户自己的机器；
- 如果面板上 SPF 行的值是「暂不可用」（`value = null`），说明服务端取不到自己的公网 IP，
  手动按上面的模板填即可；
- 改完用 `dig` 抽查，别只看服务商网页的控制台：

```bash
D=alice.dev
dig +short MX $D
dig +short TXT $D | grep spf1
dig +short TXT byod._domainkey.$D
dig +short TXT _dmarc.$D
dig +short TXT _rustmail-verify.$D     # 应与面板上的 verify_token 一致
```

## 4. 用户：点「验证」

DNS 记录生效后，在「我的域名」里点 **验证**（或调接口）：

```bash
curl -sS -b cookies.txt -X POST "$BASE/api/me/domains/<id>/verify" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" | jq '.status, .verified'
# 期望 "pending_approval" / true
```

校验逻辑：查 `<verify_txt_prefix>.<domain>` 的 TXT，忽略引号与空白后与 `verify_token` 比对。
`NXDOMAIN`、值不匹配、DNS 临时失败都返回 `400 verify_failed`，`message` 里会带记录名与期望值。

失败时按这个顺序查：记录名是不是 `_rustmail-verify.<域>`（前缀可配）→ 值有没有多余空格/引号 →
`dig` 能不能查到 → DNS 还没传播（等 TTL，或临时调低 TTL 再验）。重复点验证会得到
`409 invalid_domain_state`，不会堆积。

## 5. 管理员：审批

通过验证的域名进入待审批列表（面板「域名审批」）：

![域名审批：待审批列表与抽检提示](../assets/screenshots/panel-admin-domain-approval.png)

**批准前请自己 `dig` 一次**：审批不会重新查 DNS，`pending_approval` 只代表「用户点验证那一刻 TXT 正确」。

```bash
# 1) 看待审批列表（含 verify_name / verify_token）
curl -sS -b admin.cookies.txt "$BASE/api/admin/domains" | jq .

# 2) 抽查 DNS
dig +short TXT _rustmail-verify.alice.dev

# 3) 批准 / 驳回
curl -sS -b admin.cookies.txt -X POST "$BASE/api/admin/domains/<id>/approve" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -d '{}'
curl -sS -b admin.cookies.txt -X POST "$BASE/api/admin/domains/<id>/reject" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d '{"reason":"MX 未生效，请检查记录后重新验证"}'
```

批准是**立即生效**的：SMTP 路由缓存 5 秒内收敛、DKIM 缓存同步失效，不需要重启服务。
驳回原因会展示给用户，用户删除记录后可以重新提交。

## 6. 收发测试

| 方向 | 怎么做 | 期望 |
|---|---|---|
| 收信 | 用外部信箱发到 `alice@alice.dev` | 投递到 alice 的 INBOX；`journalctl -u rustmail` 有投递记录 |
| 发信 | 客户端里把**发件地址**改成 `alice@alice.dev`（服务器/端口不变！） | 对端收到，且 `Authentication-Results` 含 `dkim=pass`（selector 是 `byod`） |
| 其它地址 | 发到 `bob@alice.dev` | `550 5.1.1`——自有域只开通 `<账号名>@<域>` 一个地址 |

客户端连接参数不变：主机仍是 `mail.<hostname>`、993/587/465，证书也只覆盖这个主机名，
**不要**把客户端服务器改成 `alice.dev`。

## 7. 状态机与对外行为

```text
用户提交 → pending_verify ──用户点"验证"(TXT)──▶ pending_approval ──管理员批准──▶ active
                │                                     │
                └─ 用户删除（可重提）◀────────────────┴──管理员驳回──▶ rejected（可删可重提）
```

| 状态 | 收信 | 从本域发信 | DKIM 签名 | 用户可删 |
|---|---|---|---|---|
| `pending_verify` | `550 5.7.1` | 拒绝 | 否 | 是 |
| `pending_approval` | `550 5.7.1` | 拒绝 | 否 | 是 |
| `rejected` | `550 5.7.1` | 拒绝 | 否 | 是 |
| `active` | 投递到归属账号 INBOX | 允许（仅归属账号） | 是（该域私钥） | **否** |

## 8. 限制与常见问题

| 限制 / 症状 | 说明 |
|---|---|
| 不支持非 ASCII 域名（IDNA） | 提交时直接 `400 validation_error` |
| 一个域只有一个地址 | 不做 catch-all、不支持 `+tag`；要多地址请用别名（别名属于本站内置域命名空间） |
| 每账号有上限 | `[byod].max_domains_per_user`（默认 1，含未生效记录），超限 `409 domain_limit` |
| `501 not_implemented` | `[byod] enabled = false`，或改了配置没重启 |
| `550 5.7.1 Domain not active` | 域名在库里但未验证/未审批 |
| `550 5.7.1 Relay access denied` | 该域根本不在 `user_domains` 里（没提交，或已被删） |
| 出站邮件没有 DKIM 签名 | 检查 `[mailauth].enabled = true` 与启动 WARN 日志 |
| 想下线一个 `active` 域 | 目前没有管理端接口，需要按[部署：BYOD](../deployment/byod.md) §7 的步骤在库里删除并重启 |
| 备份 | `admin.db` 里含用户域 DKIM 私钥，备份文件要与主库同等保密（`0600`），别丢公共备份桶 |

## 下一步

| 我想…… | 去看 |
|---|---|
| 让客户端用上这个自有域名发信 | [教程：客户端配置](client-setup.md) |
| 看 DNS 记录模板与常见错误 | [DNS 记录](../deployment/dns.md) |
| 用脚本批量处理域名提交/审批 | [教程：API 自动化](api-automation.md) |
| 理解状态机、DKIM 动态加载与路由 | [架构：自带域名](../architecture/byod.md) |
| 备份与恢复（含 `admin.db`） | [备份与恢复](../deployment/backup-restore.md) |
