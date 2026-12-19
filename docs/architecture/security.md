# 安全设计（公网暴露服务 / 未来账号权利中心）

- 状态：已实现（0.1.0；0.2.0 安全收口 M-1/M-2/M-3/M-8/M-9/M-12 见 `docs/internal/security-fixes-0.2.md`）
- 关联：D2（健壮性优先）、D13（非 root）、ADR-0001、审计高危害项

## 1. 进程与权限

```ini
# /etc/systemd/system/rustmail.service
[Service]
User=rustmail
Group=rustmail
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/mail /var/spool/rustmail /var/lib/rustmail /etc/rustmail
LogsDirectory=rustmail
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelLogs=yes
RestrictRealtime=yes
RemoveIPC=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
SystemCallArchitectures=native
UMask=0077
LimitNOFILE=65536
```

- 只监听必要端口；管理 API 只绑 `127.0.0.1`。
- 数据目录 `0700`、密钥 `0600`、spool `0700`。
- 所有文件路径做规范化 + 越界校验（审计发现：用户名含 `..` 可穿越 maildir_base）。
- **M-12（2026-12-19）**：systemd 单元补齐 `ProtectKernelLogs`、`RemoveIPC`、`RestrictRealtime`、
  `ProtectProc=invisible`、`ProcSubset=pid`，并在 `@system-service` 白名单外追加
  `~@privileged @resources` 拒绝列表（`SystemCallErrorNumber=EPERM`）；`systemd-analyze verify`
  通过，`systemd-analyze security --offline=yes` 暴露评分 **2.1 → 1.4**（OK）；回归断言见
  `crates/rustmail/src/deploy_tests.rs`（`cargo test -p rustmail deploy_tests`）。
  `RemoveIPC` 安全依据：服务不使用 SysV sem/shm/msg，SQLite 走 `fcntl` 文件锁 + WAL，tokio 走
  futex/epoll；`ProtectProc`/`ProcSubset` 安全依据：应用只读 `/proc/self/status` 的 VmRSS
  （`crates/rustmail-admin/src/stats.rs`），`/proc/meminfo` 等不依赖；`@privileged @resources`
  拒绝依据：代码无 `libc::`、无子进程 `Command`、无 chown/切身份/`setrlimit`。
- **刻意不启用 `PrivateUsers=yes`**（残余风险）：服务需在宿主机网络命名空间绑定 25/587/465/993/995；
  开启 `PrivateUsers` 后 `CAP_NET_BIND_SERVICE` 只在子 user namespace 生效，宿主机网络命名空间里
  `bind(<1024)` 会 `EACCES`（本机 systemd 262 临时单元实测，见 `deploy/rustmail.service` 注释）。
  若未来改为高端口 + 端口转发，再评估启用。
- **出站网络不设白名单**（残余风险）：MTA 必须能向任意 MX 的 25/465/587 出站并做 DNS 查询，
  无法用 `IPAddressAllow=` 收紧；出站能力依靠最小化进程权限、`RestrictAddressFamilies` 与
  协议侧限速/队列上限约束。
- 评分剩余项（1.4）：`PrivateNetwork`/`IPAddressDeny`（出站/入站模型限制）、`PrivateUsers`
  （低端口绑定，见上）、`AmbientCapabilities`/`CapabilityBoundingSet=CAP_NET_BIND_SERVICE`
  （低端口必需）、`RestrictAddressFamilies` 的 AF_INET/AF_INET6/AF_UNIX（功能必需）、
  `DeviceAllow=char-rtc:r`（`ProtectClock` 隐含）、`RootDirectory`（不适用）；
  上线前仍建议在 staging 用生产二进制实跑一次低端口绑定/收发/DNS/SQLite/日志冒烟。
  注：`deploy/install.sh` 内嵌了一份 unit 模板（不在本项写入范围），需由安装脚本负责方同步
  上述新增指令，否则经由 `install.sh` 安装的生产单元不会带 M-12 新项。

## 2. 认证

| 场景 | 方案 |
|---|---|
| IMAP/SMTP 提交 | SASL PLAIN / LOGIN（TLS 后）+ 未来 SCRAM-SHA-256 |
| 密码存储 | **argon2id**（m=19MiB, t=2, p=1），每密码独立盐；兼容校验已有 bcrypt 哈希，成功后自动升级为 argon2 |
| 会话 | IMAP 登录后生成随机会话 ID，写入审计日志；不落盘 |
| 失败保护 | 账号级兜底：20 次/10 分钟 → 锁 15 分钟（2026-12-02 由 5 提高，避免误伤与分布式误锁）；按 IP 的暴力破解由 fail2ban 3 次即封；日志 `event=auth_failure`（fail2ban 接口）。阈值与时长可配：`[auth] max_failed_attempts`（1..=1000）/ `lockout_secs`（1..=2592000）。面板登录另有 **per-IP 令牌桶**与**认证并发闸门**（2026-12-03 审计 A-1，见 §2.3） |
| 改密后的旧密码 | 新密码**立即生效**，旧密码不能登录；被替换的哈希进 `password_history`（默认保留 10 条）。客户端仍用旧密码时返回与普通失败**完全一致**的线上应答，但**不计失败、不锁号**，日志换成 `IMAP/POP3/SMTP 认证使用旧密码` / `面板登录使用旧密码`（fail2ban 规则不命中，不封 IP）。配置 `[auth] password_history_len`（0 = 关闭，回到旧行为）。详见 §2.1 |
| 多登录名 | 一个账号可绑定多个登录名：全部认证到**主名**（`users.username`，不可改不可删）、全部投递到主名 INBOX。新增名可增可删，全局唯一（不与任何主名/登录名冲突），每账号上限 `[auth] max_login_names`（默认 2，含主名，1..=10）。删除后地址立即失效。详见 §2.2 |
| 管理员 | Web 面板**复用邮件账号库**，但要求 `is_admin`（2026-12-02 安全审计修复：此前 `AdminSession` 未校验角色，任意邮箱账号可调用管理 API）；无默认密码，首次启动生成一次性初始化令牌；TOTP 仍为可选（未实现） |
| 凭据来源 | 不写死在配置；管理员密码哈希在 `/etc/rustmail/config.toml`（0600），或环境变量覆盖 |

### 2.1 改密后的旧密码（客户端平滑期，2026-12-02）

**问题**：管理面板改密后，手机 / Thunderbird 仍拿旧密码自动重试，几秒内几十次失败
→ 账号级锁 15 分钟，同时 fail2ban 3 次即封客户端 IP，用户被自己的客户端锁在门外。

**决策**：**旧密码立即失效**（紧急改密必须立刻生效），但"旧密码尝试"与"真输错"在
账号状态与日志上彻底分开：

| 维度 | 普通错误密码 | 旧密码（命中历史） |
|---|---|---|
| 能否登录 | 否 | 否 |
| 线上应答 | IMAP `NO [AUTHENTICATIONFAILED]` / SMTP `535 5.7.8` / POP3 `-ERR [AUTH]` / 面板 `401 invalid_credentials` | **逐字节相同**（防凭据枚举） |
| `failed_attempts` | +1 | **不变** |
| `locked_until` | 达到阈值即写 | **永不写** |
| 日志 message | `IMAP/POP3/SMTP 认证失败`、`管理面板登录失败` | `IMAP/POP3/SMTP 认证使用旧密码`、`面板登录使用旧密码`（`event=auth_stale_password`，INFO） |
| fail2ban | 计数、3 次封 IP | **不命中**（message 不同） |
| 单连接失败计数 | +1（3 次后 BYE/454） | +1（防 argon2 暴力重试，不是账号级） |
| 面板登录限速 | +1（`LoginGate`，键 = 归一主名 + IP） | **不累加账号锁**；但消耗 **per-IP 令牌桶** token（§2.3，防止“已知旧密码即可无限打 1+2 次 argon2id”） |

**实现**：

- `users` 表旁新增 `password_history(user_id, password_hash, created_at)`，`set_password`
  在**同一个写事务**里把旧哈希追加进历史并裁剪到 `[auth] password_history_len`
  （默认 10，0 = 关闭；只存哈希，删号级联清理）。
- `authenticate_exact`：当前哈希校验**失败之后**才比对历史（顺序固定，避免"先查历史"
  带来的时序差异）；命中返回 `AuthOutcome::StalePassword`，**不写任何库**。
- 协议层把 `StalePassword` 映射为各自的 `AuthError::StalePassword`：
  IMAP `NO [AUTHENTICATIONFAILED]`、POP3 `-ERR [AUTH] authentication failed`、
  SMTP `535 5.7.8`（都走与普通失败同一条应答路径，字节级一致），只换日志；
  面板 `AuthDecision::StalePassword` → 401 且不写 `管理面板登录失败`。
- 配置：`[auth] password_history_len`（**0..=20**，2026-12-03 审计 A-2 由 1000 收紧；
  单次失败的比对条数另有 `HISTORY_VERIFY_BUDGET = 2` 的硬预算，见 §2.3）、
  `max_failed_attempts`（1..=1000）、`lockout_secs`（1..=2592000）。启动期
  `Config::validate` 拒绝越界/负数。

**运维**：

- `password_history_len = 0` 即回到 2026-12-02 之前的行为（旧密码按普通失败计数）。
- 排查：`journalctl -u rustmail | grep auth_stale_password` 能看到"谁还在用旧密码"
  （`user` 字段），据此提醒用户更新客户端；这类行**不会**让 fail2ban 封 IP。
- 回滚：建表只做 `CREATE TABLE IF NOT EXISTS password_history`（幂等）且**不升
  `user_version`**，旧二进制直接忽略该表即可启动，回滚只需换二进制 + 重启，
  不需要改库；回滚期间改的密码不会写历史（新版再上线后从下一次改密开始记录）。

### 2.2 附加登录名（多登录名 → 同一收件箱，2026-12-02）

**需求**：一个账号可以有多个登录名，都登录同一账号；主名不可改不可删，新增名可增可删；
新增登录名自动生成邮箱地址（`新名@域名` 投递到主名 INBOX）；默认上限 2 个登录名。

**模型**：

| 概念 | 存储 | 约束 |
|---|---|---|
| 主名 | `users.username` | 创建后不可改不可删；始终占 1 个登录名名额 |
| 附加登录名 | `login_names(username PRIMARY KEY, user_id, created_at)` | 可增可删；与 `users.username` 及其它登录名**全局唯一**；删主账号级联清理 |
| 登录名总数 | 主名 + 附加名 | `[auth] max_login_names`（默认 2，1..=10）；1 = 只允许主名 |

**行为**：

- **认证**：`UserStore::authenticate` 先把输入归一成主名（主名 / 附加名 / `名字@域名`
  的本地部分），密码、密码历史、失败计数与锁定全部挂在主账号上，成功返回的
  `AuthOutcome::Ok::username` 永远是主名 → 协议层只打开主名 Maildir，
  **不会**产生 `新名@域名` 这类错位目录。
- **投递**：`UserLookup::lookup` 在"主名直投"之后增加"登录名 → 主名"一步，
  `新名@域名` 的邮件落主名 INBOX（只有一份，不复制）；删除登录名后 RCPT 立即 550。
- **管理**：`rustmail user login-name list|add|remove <主名> [新名]`；错误路径退出码非 0
  （上限、重名、字符集、主名不存在、删除主名、跨账号删除均拒绝）。
- **字符集**：与主名同一套白名单 `[a-z0-9._-]{1,64}`，禁止 `..` 与前导 `.`；
  输入不自动转小写（`Alice` 直接判非法，避免两个写法命中同一邮箱的歧义）。

**建表与回滚**：`login_names` 用 `CREATE TABLE IF NOT EXISTS` 在启动时补建，**不升
`user_version`**（仍是 1）；回滚到旧二进制时旧代码忽略该表即可启动，回滚期间已添加的
登录名不再生效但不会损坏库。

**运维**：

- `rustmail user login-name list <主名>` 查看（主名排第一）。
- 上限调大：配置 `[auth] max_login_names`（≤10）后重启。
- 排查：日志 `event=login_name_added` / `login_name_removed` / `auth_login_name_resolved`。

### 2.3 认证成本与并发加固（2026-12-03 安全审计 A-1 / A-2 / A-3 / A-4 / A-6 / B-8）

**问题**：面板登录链路缺少任何成本控制：

- `/api/login` → `rustmail_admin::UsersBackend` → 裸 `spawn_blocking` 跑 argon2id，
  **未知用户名也跑**；协议侧用的 `AuthLimiter` 完全没有覆盖面板。生产
  `max_blocking_threads(16)` 是唯一闸门 → 16 并发未知用户名 `VmHWM +289 MiB`
  （生产 `MemoryMax=200M` 必被 cgroup OOM kill），同时阻塞池被占满、投递与 SQLite 排队；
- 密码历史把一次错密码放大成 1+10 次 argon2id（实测 4.20 s vs 0.38 s），并且
  “改过密码的账号”比“未知账号”慢 11 倍 → 可远程测量的账号存在性时序；
- 面板限速键用**原始提交串**：`admin@x1.test`、`admin@x2.test`… 每个都是新键，
  5 次/10 分钟的限速被分裂到账号锁阈值 20；
- 旧密码（命中历史）不计失败、不锁号，也不进任何限速 → 知道旧密码可无限重试；
- `AuthLimiter` 的 `Condvar::wait` 无超时、无队列上限（B-8）：阻塞池占满后所有认证
  等待者永久挂起。

**修复后的四层防护**（从外到内，缺一不可）：

| 层 | 实现位置 | 作用 | 拒绝语义 |
|---|---|---|---|
| per-IP 令牌桶 | `rustmail_web::ratelimit::IpAuthBucket` | 与用户名**无关**：未知用户名、禁用账号、旧密码命中一律先扣 token。默认 20 次突发 + 0.5 token/s（30 次/分）；扣 token 在**密码计算之前** | `429 rate_limited` + `Retry-After` |
| 归一限速键 | `AppState::login_rate_key` + `backend::LoginResolver` | 主名 → 附加登录名 → `@` 前本地部分：`alice` / `ALICE` / `alice@任意域` / 附加登录名共享同一个桶 | `429 rate_limited` |
| 认证并发闸门 | `crates/rustmail/src/auth_limiter.rs`（`AuthLimiter` 同步 / `PanelAuthGate` 异步） | 面板 2 槽 + 协议侧 2 槽 = 最多 4 个并发 argon2id ≈ 76 MiB，排队上限 5 s / 32 个等待者；超出**排队**而不是堆线程（`max_blocking_threads` 同步降到 8） | `503 service_unavailable`（面板）/ SMTP `454 4.7.0`、IMAP `NO [UNAVAILABLE]`、POP3 `-ERR [SYS/TEMP]` |
| 有界历史比对 | `rustmail_auth::HISTORY_VERIFY_BUDGET = 2` | 单次失败最多 1（当前）+2（最近两条历史）次 argon2id；**未知 / 禁用 / 锁定**分支各付一次 dummy，四条失败分支成本对齐 | — |

**为什么历史用“有界 argon2”而不是“HMAC 预筛”**（A-2 的取舍）：

- HMAC 预筛需要额外 pepper 才能避免“库泄露 → 历史密码可离线快速爆破”的安全回退，
  而 pepper 是新的运维面（密钥文件、轮换、缺失降级）；更关键的是**存量历史行**只有
  argon2id 哈希、没有明文，无法补算 HMAC，迁移必然要把老历史整段丢弃；
- 有界比对不改 schema、不新增密钥、不降低“历史只存 argon2id”的性质；
- 代价：**超过 2 次改密**之前的密码不再算“旧密码”，按普通错密码计数（会锁号）。
  产品上旧密码重试几乎都发生在改密后几秒内，影响可接受；需要时把
  `HISTORY_VERIFY_BUDGET` 调到 3–4 即可（仍是常数）。

**A-5（跨表登录名冲突）**：`create_user_full` 改为 **IMMEDIATE 事务**内先查
`users.username` 与 `login_names.username` 再插入，与 `add_login_name` 的双向检查
同一语义：并发建号 + 加登录名最多一个成功，新建账号不再能静默抢占他人登录名
（抢占会导致该地址的认证/投递归新账号，邮件错投）。

**A-6（自助改密）**：`POST /api/me/password` 的当前密码校验接入同一 per-IP 令牌桶 +
独立 `LoginGate` 键 `me-password|<主名>|<IP>`（阈值/锁定时长与登录一致）+ 同一个
认证并发闸门；成功后 `revoke_user_except`：**保留当前会话、撤销该账号其它全部会话**
（改密者本人不掉线，其它设备立即失效）。

**行为变化（对客户端可感知）**：

| 场景 | 旧行为 | 新行为 |
|---|---|---|
| 同一 IP 连续失败登录（任意用户名） | 只在账号锁阈值 20 后才受惩罚 | 第 21 次左右开始 `429`（20 突发 + 30 次/分补充），未知用户名同样受限 |
| 面板登录并发打满 | 阻塞线程堆到 16、内存打爆 | 排队；5 s 拿不到槽位 `503`，重试即可 |
| `alice@域` 变体爆破 | 每个域名一个新限速桶 | 与 `alice` 同桶 |
| 改过 3 次以上密码的账号用最老密码重试 | 识别为旧密码、不锁号 | 按普通错密码计数（可能锁号）；最近两版仍按旧密码处理 |
| 禁用 / 锁定账号 | 0 次 argon2id（可测时序） | 1 次 dummy，与未知账号等时 |

**剩余风险（明确不修的部分）**：

- 账号级 `locked_until` 仍不影响**已签发**的面板会话：guard 只查 `enabled`
  （Web 的 `User` 契约里没有锁定字段，需要动 `rustmail-admin` 的类型映射，超出本次
  文件范围）。当前缓解：改密猜测被 `me-password` 限速键挡住，登录被 per-IP 桶挡住。
- 有历史账号的错误密码仍比未知账号慢约 3 倍（1+2 vs 1），但采样速率被 per-IP 桶限制
  在 30 次/分，且不再随 `password_history_len` 放大。
- 面板闸门与协议闸门容量分开计数（合计 4），非全局 2；如需更紧，把
  `PANEL_AUTH_CONCURRENCY` 与 `Accounts::new` 里的容量都调到 1。
- per-IP 桶的键依赖 nginx 覆盖式 `X-Forwarded-For`（`deploy/` 模板问题见审计 D-1，
  属运维批次）；应用只在对端是回环时信任该头。

## 3. 传输安全

- 25：机会式 STARTTLS；587：强制 TLS；465/993/995：隐式 TLS（rustls）。
- **隐式 TLS 端口从建连起即视为已加密**（2026-12-19 安全审计 M-1）：993 IMAP 会话初始
  `tls_active=true`，greeting/`CAPABILITY` 不宣告 `STARTTLS`，发 `STARTTLS` 回 tagged `BAD`；
  995 POP3 不宣告 `STLS`、`STLS` 回 `-ERR`；不会接受"二层 TLS"。明文会话（含测试/未来的
  143/110）仍按 RFC 2595 通告并支持 STARTTLS/STLS，升级后不再通告。
- 只允许 TLS 1.3 + TLS 1.2 AEAD；禁用压缩、重协商；安全重协商不支持。
- 证书热加载（SIGHUP）；过期前 14 天告警（logger + 指标 `tls_cert_expiry_days`）。
  > 2026-12-02 审计：`tls_cert_expiry_days` 指标**尚未实现**，且生产邮件证书续期在测试机（acme.sh）单点执行，见 `docs/operations/security-audit.md` H-7。
- 出站投递：**必须校验证书链与主机名**；MTA-STS 策略存在时强制 TLS 且不允许降级。
- 不实现 SSLv3/TLS1.0/1.1（rustls 本身不提供这些协议版本）。

## 4. 内容与协议健壮性

| 风险 | 对策 |
|---|---|
| 慢速/长连接耗尽 | 读超时、命令速率限制、单连接命令数上限、每连接内存记账；**全局连接上限 + 每来源 IP 连接上限**（`[limits] max_connections_per_ip`，默认 64，SMTP/IMAP/POP3 监听器各自计数；超限 `421 4.7.0`/`* BYE`/`-ERR` 或干净关闭，连接结束/握手失败/panic 即释放；审计 M-2） |
| 单 IP 占满连接 / 队列磁盘 | 每 IP 连接上限（见上）；**spool 磁盘上限** `[limits] max_spool_mib`（默认 2048 MiB，覆盖出站队列与 DATA 临时文件；`RCPT`/`DATA` 超限回 `452 4.3.1` 临时失败，释放后自动恢复；审计 M-8） |
| 本地账号枚举（25 端口 RCPT 时序/差异） | **RCPT 探测限速**：同一 IP 窗口（默认 300 s）内超过 `rcpt_probe_threshold`（默认 10）个未知本地收件人后，窗口剩余时间该 IP 的所有 `RCPT` 回 `450 4.7.1` 并记 `event=rcpt_probe`；窗口滚动后恢复。残留：慢速/多 IP 探测仍可区分已知与未知收件人（未改变 `550 5.1.1` 语义），见 `docs/internal/security-fixes-0.2.md`（审计 M-3） |
| 认证用户伪造同域 `From` | 认证会话在 DATA 结束、投递/入队前校验 RFC5322 `From`：本地域/平台自有域（BYOD）地址必须属于当前账号（主地址、别名、附加登录名、`allows_sender`、active BYOD 地址），否则 `550 5.7.1`；缺失/重复/多地址/畸形 `From` 回 `550 5.6.0`；外部域 `From` 不拦截；未认证入站行为不变（审计 M-9） |
| SMTP 命令注入 / 行过长 | 行长上限 1000（RFC 5321 §4.5.3.1.6），超限 `500 5.5.2` |
| 头注入（CRLF in header） | 解析时拒绝裸 CR/LF；生成时统一 `\r\n` |
| MIME 炸弹 | 结构深度上限（嵌套 ≤ 32）、部件数上限、解压前大小检查 |
| 路径穿越 | 用户名/邮箱名白名单 + 规范化校验 |
| XML/HTML 注入（管理面板） | 前端框架默认转义；CSP 严格（无 inline script） |
| SSRF（管理面板 DNS 助手） | 只允许查询域名解析，不出站到任意 URL |

## 5. 审计与可观测

- `audit.log`：登录成功/失败、密码/配额/域名/DKIM 变更、队列人工操作、面板登录。append-only + 每日轮转。
- 结构化 JSON 日志含真实 `peer_ip`（ADR-0001 后天然可信）。
- fail2ban：`json` 后端按 `event=auth_failure` / `event=authz_denied` 计数；2026-12-02 起 IMAP/POP3/**SMTP**/**管理面板登录**四类失败都带 `peer`/`peer_ip`，可封 IP（详见 `docs/operations/security-audit.md` H-1/H-3）。
- 0.2.0 安全收口新增结构化日志：`event=rcpt_probe`（RCPT 未知收件人探测计数/限速拒绝，M-3）、`event=submission_from_denied` / `event=submission_from_invalid`（认证提交 `From` 拒绝，M-9）；`DeliveryMetricsSnapshot` 新增 `rejected_rcpt_probe`/`rejected_spool_full`，`ServeStatsSnapshot` 新增 `rejected_per_ip`（进程内快照/测试用，当前未新增 Prometheus 导出）。
- 指标暴露在 `127.0.0.1:8443/metrics`（不对外），由 nginx 仅对白名单开放或只本机 scraping。

## 6. 依赖与供应链

- 最小依赖树；`cargo audit`（CI）+ `cargo deny`（license/duplicate/advisory）计划接入 CI。
- 禁止 `unsafe`（CONTRIBUTING.md §2）；`#![forbid(unsafe_code)]` 加在所有 crate 根部。
- 锁定 `Cargo.lock` 入库；升级走 PR 审阅。
