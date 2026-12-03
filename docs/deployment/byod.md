# 自带域名（BYOD）部署

BYOD 让**用户**把自己拥有的域名接入本站，用 `<账号名>@<自有域>` 收发邮件；域名的 DNS 由用户自己维护，
本站只做**验证 + 审批 + 收信路由 + 独立 DKIM 签名**。

> 默认关闭。打开前请先读本文，特别是 §2（前置条件）与 §6（私钥备份）。

## 1. 它解决什么、不做什么

| | 说明 |
|---|---|
| 做 | 用户自助提交域名 → 按面板给出的 DNS 记录配置 → 点验证 → 管理员审批 → 生效收发 |
| 做 | 每个自有域一把**独立 DKIM 私钥**（RSA 2048），出站用该域签名 |
| 不做 | 不替用户域签 TLS 证书：客户端连的始终是 `mail.<hostname>` |
| 不做 | 不发布用户域的 MTA-STS / DANE |
| 不做 | 不托管 DNS；不给用户域做 catch-all、不支持 IDNA、一个域只有一个地址（无 `+tag`） |

设计细节（状态机、数据表、DKIM 动态加载）见 [`../architecture/byod.md`](../architecture/byod.md)；
接口契约见 [`../api/domains-aliases.md`](../api/domains-aliases.md) §8。

## 2. 前置条件

1. **本站已能正常收发**：25 端口从公网可达，`mail.<hostname>` 的 A/AAAA 记录正确（用户的 MX 会指向它）；
2. `[server].domains` 与 `[server].hostname` 已包含本站域：它们（及其子域）会被自动加入**禁止认领**列表；
3. 服务器能解析 `server.hostname` 的公网 IP（用于生成 SPF 记录；解析不到时该行 `value = null`）；
4. 磁盘上 `admin.db` 所在目录仅服务账号可写（用户域 DKIM 私钥存这里）。

## 3. 打开开关

```toml
[byod]
enabled = true                  # 总开关（默认 false）
max_domains_per_user = 1        # 每账号上限，含未生效记录；1..=10
verify_txt_prefix = "_rustmail-verify"   # 验证 TXT 记录名 <prefix>.<domain>

# 强烈建议同时打开邮件认证：否则自有域出站邮件不会做 DKIM 签名
[mailauth]
enabled = true
```

```bash
rustmail --check-config --check-paths --config /etc/rustmail/config.toml
systemctl restart rustmail          # [byod] 是启动期读取，不随 SIGHUP 生效
```

启动日志会有一条 `自带域名（BYOD）初始化完成`，字段 `enabled` / `max_domains_per_user` /
`verify_txt_prefix` 可直接核对：

```bash
journalctl -u rustmail -o cat | grep 'BYOD' | tail -1 | jq .fields
```

若只开了 `[byod]` 而没开 `[mailauth]`，会有一条 WARN 提醒出站邮件不会签名。关闭状态下
`/api/me/domains*`、`/api/admin/domains*` 一律返回 `501 not_implemented`。

## 4. 状态机与对外行为

```text
用户提交 → pending_verify ──用户点"验证"(TXT)──▶ pending_approval ──管理员批准──▶ active
                │                                     │
                └─ 用户删除（可重提）◀────────────────┴──管理员驳回──▶ rejected（用户可删可重提）
```

| 状态 | 收信 | 从本域发信 | DKIM 签名 | 用户可删 |
|---|---|---|---|---|
| `pending_verify` | `550 5.7.1` | 拒绝 | 否 | 是 |
| `pending_approval` | `550 5.7.1` | 拒绝 | 否 | 是 |
| `rejected` | `550 5.7.1` | 拒绝 | 否 | 是 |
| `active` | 投递到归属账号 INBOX | 允许（仅归属账号） | 是（该域私钥） | **否** |

`active` 之前不产生任何队列项；`active` 之后，只有 `<账号名>@<域>` 一个地址可用，该域的其它
local-part 回 `550 5.1.1`；不属于任何用户域的外部域仍按中继拒绝（`550 5.7.1`）。

## 5. 审批与 DNS 记录

用户提交后，面板（或 `GET /api/me/domains`）会给出 5 条待配置记录：

| 类型 | 名字 | 值 | 说明 |
|---|---|---|---|
| `MX` | `@` | `mail.<hostname>.`（优先级 10） | 收信指向本站 |
| `TXT` | `@` | `v=spf1 ip4:<服务器公网 IP> -all` | 只允许本站代发 |
| `TXT` | `byod._domainkey` | `v=DKIM1; k=rsa; p=<公钥>` | 该域独立密钥（selector 固定 `byod`） |
| `TXT` | `_dmarc` | `v=DMARC1; p=none; rua=mailto:postmaster@<域>` | 先观察，稳定后再收紧 |
| `TXT` | `_rustmail-verify` | `<verify_token>` | 所有权验证 |

管理员流程：

```bash
# 1) 看待审批列表（含 verify_name / verify_token）
curl -sS -b cookies.txt "https://mail.example.com/api/admin/domains" | jq .

# 2) 抽查 DNS（推荐）
dig +short TXT _rustmail-verify.alice.dev

# 3) 批准（或驳回并说明原因）
curl -sS -b cookies.txt -X POST "https://mail.example.com/api/admin/domains/d_1a2b/approve" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -d '{}'
curl -sS -b cookies.txt -X POST "https://mail.example.com/api/admin/domains/d_1a2b/reject" \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -d '{"reason":"MX 未生效"}'
```

批准是**立即生效**的：SMTP 路由缓存 5 秒内收敛，DKIM 缓存同步失效，不需要重启。
审批时不会重新查 DNS——`pending_approval` 只代表"用户点验证那一刻 TXT 正确"，所以建议批准前自己 `dig` 一次。

## 6. 备份、恢复与保密

- **`admin.db` 现在含用户域 DKIM 私钥**：备份文件必须与主库同等保密（`0600`，必要时加密存储），
  不要把 `admin.db` 放进共享目录或公共备份桶；
- 恢复后**不需要重新生成密钥**，用户侧 DNS 也不用改（私钥就在库里）；
- 轮换：目前没有自动轮换；需要轮换时由运维更新该域密钥并同步更新用户 DNS 的
  `byod._domainkey` 记录（先加新记录、等 TTL 过期，再替换）。

## 7. 下线一个自有域

当前**没有**管理端"停用/删除 `active` 域"的接口（这是已知限制）。需要下线时：

```bash
# 1) 停服务（保证没有出站队列在用该域签名）
sudo systemctl stop rustmail

# 2) 删除该域的行（库文件在 data_dir 下）
sudo sqlite3 /var/lib/rustmail/admin.db \
  "DELETE FROM user_domains WHERE domain='alice.dev';"

# 3) 启动；路由缓存 5 秒内收敛，该域立即按"非自有域"处理
sudo systemctl start rustmail
```

同时提醒用户删掉自己的 MX/DKIM/DMARC/verify 记录。

## 8. 限制与故障

| 限制 / 症状 | 说明 |
|---|---|
| 不支持 IDNA（非 ASCII 域名） | 提交时直接 `400 validation_error` |
| 一个域只有一个地址 | 不做 catch-all，不支持 `+tag`；需要多地址请用别名（别名属于内置域命名空间） |
| 每账号上限 | `[byod].max_domains_per_user`（默认 1，含未生效记录），超限 `409 domain_limit` |
| `550 5.7.1 Domain not active (pending_verify)` | 域名存在但未验证/未审批 |
| `550 5.1.1`（自有域） | 该域只开通了 `<账号>@<域>` 一个地址 |
| `550 5.7.1 Relay access denied` | 该域根本不在 `user_domains` 里 |
| 出站邮件没有 DKIM 签名 | 检查 `[mailauth].enabled = true` |
| `501 not_implemented` | `[byod] enabled = false`（或改完没重启） |

## 相关阅读

- [BYOD 设计（权威）](../architecture/byod.md)
- [管理 API：自有域名](../api/domains-aliases.md)
- [DNS 记录模板](dns.md)
- [配置参考](configuration.md)
- [备份与恢复](backup-restore.md)
