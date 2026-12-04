# 自带域名（BYOD）

> 范围：普通账号把自己拥有的域名当作**附加邮箱地址**（`<账号名>@<自有域>`）使用。
> 收信仍由本站 MTA 承担（MX 指向 `server.hostname`），**不替用户域名签证书**、不做
> 用户域的 MTA-STS/DANE。实现位于 `rustmail-admin`（存储）、`rustmail-web`（API）、
> `rustmail-smtp`（路由 + 动态 DKIM）、`crates/rustmail`（装配）。
>
> 相关：`web-api.md` §3.10/§3.11、`mail-security.md` §2（DKIM）、`security.md` §1（私钥边界）。

## 1. 为什么要做

多域（`server.domains`）解决的是"运维替所有人配置的域"；BYOD 解决的是"用户自己的域"：

| | 内置域 | 自有域名（BYOD） |
|---|---|---|
| 谁配置 | 运维（配置文件） | 用户提交 + **管理员审批** |
| 证书 | `mail.<hostname>` 的证书覆盖 | **不覆盖**：客户端仍连 `mail.<hostname>`（见 §6） |
| DKIM | `[mailauth.dkim_keys]` 静态密钥 | 每域独立 2048 位密钥，存管理库，按需加载 |
| 生效前 | 立即 | `active` 之前**不收信、不允许发信** |

设计目标：用户自助完成 90% 的配置（加域名、看 DNS 记录、点验证），管理员只做
"看一眼 DNS 验证结果 → 批准/驳回"。任何一步失败都必须有**明确的 HTTP 错误码/原因**
（`web-api.md` §3.10）。

## 2. 配置

```toml
[byod]
enabled = false                 # 默认关闭；部署时显式打开
max_domains_per_user = 1        # 1..=10；每账号上限（含未生效记录）
verify_txt_prefix = "_rustmail-verify"   # 验证记录名 <prefix>.<domain>
```

- 关闭时：`/api/me/domains*`、`/api/admin/domains*` 一律 `501 not_implemented`，
  SMTP 不注入自有域名路由，行为与接入前完全一致；
- `verify_txt_prefix` 只允许字母数字与 `_`/`-`（DNS 标签规则），长度 1..=63；
- 内置域（`server.domains` 与 `server.hostname`）**不能**被认领，其子域也不能
  （`foo.example.com` 一律拒绝，避免与本站命名空间混用）。

## 3. 状态机

```text
                 用户 POST /api/me/domains
                            │
                            ▼
                    pending_verify ──verify（TXT 匹配）──▶ pending_approval
                            │                                   │
                            │ 用户 DELETE                       ├─ 管理员 approve ─▶ active（终态）
                            ▼                                   │
                        （删除，可重提）                          └─ 管理员 reject ──▶ rejected
                                                                                     │
                                                                    用户 DELETE ◀────┘（可重提）
```

| 状态 | 收信 | 发信（提交端口） | 签名 | 用户可删 |
|---|---|---|---|---|
| `pending_verify` | 550 5.7.1 | 550 5.7.1 | 否 | 是 |
| `pending_approval` | 550 5.7.1 | 550 5.7.1 | 否 | 是 |
| `rejected` | 550 5.7.1 | 550 5.7.1 | 否 | 是 |
| `active` | 投递到归属账号 INBOX | 允许（仅归属账号） | 是（独立私钥） | 否 |

迁移都是**带状态条件的单条 UPDATE**：两个并发 `verify` 只有一个能改成
`pending_approval`，另一个拿到 `409 invalid_domain_state`（见 §7 的并发测试）。
`active` 不可由用户删除，避免"域名下线了但出站队列还在用它签名"的中间态；下线走
管理员操作（删库行 → 路由缓存 5 秒内收敛，同时清 DKIM 缓存）。

### 3.1 对外应答码

| 场景 | 应答 |
|---|---|
| 新建域名格式非法 | `400 validation_error`（message 指出原因） |
| 域名已被任意账号认领 | `409 conflict` |
| 超 `max_domains_per_user` | `409 domain_limit` |
| TXT 未生效/值不匹配/DNS 临时失败 | `400 verify_failed`（message 带记录名与期望值） |
| 状态不允许该操作（重复验证、删除 active） | `409 invalid_domain_state` |
| 他人的域名 | `404 not_found`（不泄露存在性） |
| 功能未启用 | `501 not_implemented` |

## 4. API 与数据

### 4.1 数据表

管理库 `admin.db`（**不是** auth 库：域名归属是展示/路由数据，不进认证语义）：

```sql
CREATE TABLE IF NOT EXISTS user_domains (
  id TEXT PRIMARY KEY,                 -- d_<hex16>
  user_id TEXT NOT NULL,               -- 逻辑外键 = users.username
  domain TEXT NOT NULL UNIQUE,         -- 规范化小写
  status TEXT NOT NULL CHECK (status IN
    ('pending_verify','pending_approval','active','rejected')),
  verify_token TEXT NOT NULL,          -- 32 字节随机 hex（64 字符）
  dkim_private_pem TEXT NOT NULL,      -- PKCS#8 PEM（每域独立，见 §5）
  dkim_public_b64 TEXT NOT NULL,       -- 公钥 p= 值（base64 SPKI）
  reject_reason TEXT,
  created_at INTEGER NOT NULL,         -- Unix 秒（UTC）
  updated_at INTEGER NOT NULL
);
```

- **增量表，不升 `user_version`**：`CREATE TABLE IF NOT EXISTS` 幂等，旧二进制打开
  新库时看不到这张表也不受影响（与 `filters.scope` 的做法一致）；
- 删账号时级联删除该账号的域名行（`users.rs` 的删除路径），否则域名会被"已删账号"
  永久占用；
- 域名 `UNIQUE` 是跨账号全局唯一（一个域只能属于一个账号）。

### 4.2 待配置 DNS 记录

`POST /api/me/domains` 的响应里直接给出 5 条记录（`dns` 数组，与 `/api/me/dns-guide`
同形），前端不需要自己拼：

| 类型 | 名字 | 值 | 说明 |
|---|---|---|---|
| `MX` | `@` | `<server.hostname>.`，优先级 10 | 收信指向本站 |
| `TXT` | `@` | `v=spf1 ip4:<服务器公网 IP> -all` | 只允许本站代发 |
| `TXT` | `byod._domainkey` | `v=DKIM1; k=rsa; p=<公钥>` | 该域独立密钥 |
| `TXT` | `_dmarc` | `v=DMARC1; p=none; rua=mailto:postmaster@<域>` | 先观察 |
| `TXT` | `_rustmail-verify` | `<verify_token>` | 所有权验证 |

取不到服务器公网 IP 时 SPF 行 `value = null`（前端隐藏），其余记录照常返回；
服务器公网 IP 解析逻辑与 `/api/me/dns-guide` 共用（`resolve_server_ip`）。

### 4.3 验证

`POST /api/me/domains/{id}/verify` 查 `<prefix>.<domain>` 的 TXT：

- 用与 SPF/DKIM 同一个 `DnsResolver`（hickory，异步 + 缓存），不阻塞 async worker；
- `NXDOMAIN` / 无记录 / 值不匹配 → `400 verify_failed`，message 带记录名与期望值；
- DNS 临时失败（SERVFAIL/超时）→ 同样 `400 verify_failed`，提示"稍后重试"；
- 匹配（忽略引号与空白）→ `pending_approval`，进入管理员待审批列表。

**审批时不再重查 DNS**：`pending_approval` 已经代表"某一时刻 TXT 正确"；运维若担心
用户在验证后撤掉 TXT，可在批准前自行 `dig` 一次（记录名与值在待审批列表里）。

## 5. DKIM：每域独立密钥

### 5.1 存储与访问控制

- 私钥在 `POST /api/me/domains` 时生成（RSA 2048，PKCS#8 PEM），**只写进
  `admin.db.user_domains.dkim_private_pem`**；
- `admin.db` 文件权限固定 `0600`（`AdminDb::open` 打开后立刻 `chmod`；SQLite 的
  WAL/SHM 按主库权限创建）；
- `StoredDomain` 结构**没有**私钥字段，查询列是固定白名单（禁止 `SELECT *`）；
- HTTP 响应只含 `dkim_public_b64` 与拼好的 `v=DKIM1; ...` 记录，**任何端点都不返回
  PEM**；`ByodDkimKey` 的 `Debug` 也做了脱敏；
- 私钥只在两处出现：生成时、签名前加载时（`ByodStore::dkim_private_pem`）。

### 5.2 动态加载与缓存

`MailAuth`（`rustmail-smtp/src/mailauth.rs`）原本只在启动期按
`[mailauth.dkim_keys]` 静态加载密钥，自有域名的密钥是**运行期**出现的，因此：

1. 新增 trait `ByodDkimKeys::load(domain) -> Option<ByodDkimKey{selector, pem}>`
   （阻塞语义，读 SQLite）；
2. `MailAuth::with_dynamic_keys(source)` 注入（二进制层用
   `ByodDkimSource(Arc<ByodStore>)` 适配）；
3. end-of-data 签名**之前**调用 `MailAuth::warm_signer(envelope_from).await`：
   - 静态配置已覆盖该域 → 直接返回（静态优先）；
   - 缓存命中 → 直接返回；
   - 否则 `spawn_blocking` 读库、构造 `DkimSigner`、放进内存缓存；
4. `MailAuth::sign()` 只做内存查表（静态精确域 → 动态精确域 → 静态组织域），
   **不在签名路径上做任何阻塞 IO**；
5. 域名删除/重新提交时二进制层调用 `MailAuth::invalidate_dynamic(domain)`，避免
   旧私钥被新域复用。

缓存策略：

| 层 | 内容 | 失效 |
|---|---|---|
| `ByodStore` 路由投影 | 域 → (归属账号, 状态) | 5 秒 TTL + 任何写操作立即清空 |
| `MailAuth.dynamic_cache` | 域 → `Arc<DkimSigner>` | 删除/重新提交域名时显式失效；每域最多加载一次 |

签名域 `d=` 固定为信封发件域（用户自有域），selector 固定 `byod`；DMARC 对齐
（`From:` 域 = `d=`）由用户自己的 DMARC 记录保证。

### 5.3 为什么不在请求里现读密钥

`admin.db` 是 SQLite（阻塞 IO）。如果在 `sign()` 里读库，就会在 tokio worker 上做
阻塞 IO（违反仓库 CONTRIBUTING.md §2）；把整封邮件搬到 `spawn_blocking` 又要多一份
≤50MiB 的拷贝（违反内存预算）。因此采用"签名前预热 + 签名时纯内存"的两段式。

## 6. 证书 / MTA-STS / 客户端

- **不给用户域名签证书**：客户端连接仍用 `mail.<hostname>`（证书 SAN 只有本站主机名），
  用户域只出现在**地址**与 **MX/SPF/DKIM/DMARC** 记录里；
- 用户域的入站 STARTTLS 用本站证书——这对 SMTP 是合规的：RFC 3207 §4.1 的证书校验
  针对的是**下一跳主机名**（MX 指向 `mail.<hostname>`），不是信封域；
- **MTA-STS 只发布本站 `mta_sts.mx`（`mail.<hostname>`）**；用户域不发布策略、
  不做 DANE（密钥材料在用户手里，运维无法替其签名）；
- IMAP/POP3/SMTP 提交的登录名、端口、证书都不变；用户的自有域只是**发件地址**。

## 7. 测试

| 层 | 文件 | 覆盖 |
|---|---|---|
| 存储/状态机（19） | `crates/rustmail-admin/src/byod/tests.rs` | 格式校验、内置域/子域、跨账号重复、上限、状态机、归属隔离、路由缓存即时生效、并发验证只有一胜、并发 add 不破上限、迁移幂等（不升版本）、`active` 才可读私钥、删除级联 |
| SMTP 协议级（12） | `crates/rustmail-smtp/tests/byod_routing.rs` | 裸 SMTP：`pending_*`/`rejected` 的 RCPT `550 5.7.1`、`active` 投递 INBOX、同域其它 local-part `550 5.1.1`、归属账号不存在、非自有域仍中继拒绝、提交端口自有域放行/pending 拒绝/他人域拒绝、未生效域不进队列、出站用独立密钥签名并验签通过、关闭 BYOD 行为不变 |
| 动态 DKIM（5） | `crates/rustmail-smtp/src/mailauth.rs` 单测 | 动态密钥签名 + 缓存命中（每域只读一次库）、`invalidate_dynamic` 强制重载、静态配置优先、关闭时不读库、`Debug` 脱敏 |
| 二进制装配（5） | `crates/rustmail/src/byod_tests.rs` | `ByodApi` + 真实 `ByodStore` + `MockResolver`：TXT 失败→成功→待审批→批准全流程、驳回原因、空原因拒绝、动态密钥源只对 `active` 返回、`Accounts::lookup` 只补已生效自有域发件地址 |
| HTTP 契约（12） | `crates/rustmail-web/tests/domains.rs` | 501/401/403、列表上限字段、新增返回 5 条记录且无任何私钥字段、非法/重复/超限、验证失败原因、验证成功、他人域名 404、删除 pending 允许而 active 拒绝、管理员待审批/批准/驳回、批准后立即 `active` |

## 8. 运维

1. **部署前**：`[byod] enabled = true`，确认 `server.domains` 与 `server.hostname`
   已包含本站域（它们会被自动加入"禁止认领"列表）；
2. **开放前**：确认 25 端口可从公网访问、`mail.<hostname>` 的 A/AAAA 正确——
   用户的 MX 会指向它；
3. **审批**：`GET /api/admin/domains` 看待审批列表（含 `verify_name`/`verify_token`）；
   `dig +short TXT _rustmail-verify.<domain>` 抽查后 `POST .../approve`；
4. **下线**：目前没有单独的"停用"接口；需要下线时由运维删除
   `admin.db.user_domains` 里的行并重启（或后续加管理端删除接口）。删行后
   路由缓存 5 秒内失效，SMTP 立即按"非自有域"处理（外部域 → 中继拒绝）；
5. **备份**：`admin.db` 现在含用户域名 DKIM 私钥，备份文件必须与主库同等保密
   （`0600`、加密存储）；恢复后无需重新生成密钥，用户 DNS 不用改；
6. **故障**：`RCPT` 返回 `550 5.7.1 Domain not active (pending_verify)` 表示域名
   存在但未生效（用户没验证/管理员没批）；`550 5.1.1` 表示该自有域只开通了
   `<账号>@<域>` 一个地址；`550 5.7.1 Relay access denied` 表示该域根本不在
   `user_domains` 里。
7. **限制**：不支持 IDNA（国际化域名）、不支持通配/多地址（一个域只有一个地址，
   `+tag` 也走不通——当前实现按 local-part 精确匹配）。需要这些能力时再扩展，
   不要用别名绕过（别名属于内置域命名空间）。

## 9. 已知限制与后续

- 每域只有一个地址 `<账号>@<域>`；不做 catch-all；
- 不支持 IDNA（提交时直接拒绝非 ASCII 域名）；
- 管理员没有"停用/删除生效域名"的 HTTP 端点（本阶段只做审批流，见 §8.4）；
- 用户域的出站邮件如果被对端做 MTA-STS/DANE 校验，仍以 `mail.<hostname>` 为
  下一跳；用户域本身没有 `_mta-sts` 记录（不做，见 §6）；
- 前端（下一阶段）复用 `dns` 数组渲染配置向导；`verified` 可直接驱动"等待审批/已生效"
  的徽标；已生效的域也会出现在 `/api/me/client-config` 的 `domains` 里
  （`kind = "byod"`），客户端配置页可直接选作发件地址。
