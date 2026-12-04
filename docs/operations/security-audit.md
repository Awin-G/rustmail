# rustmail 安全审计报告

- 审计日期：2026-12-02（生产已上线运行，含真实邮件）
- 审计对象：`rustmail`（Rust 邮件服务器，仓库 `rustmail 仓库`）+ 生产 VPS `<server-ip>`（Ubuntu 20.04，1 vCPU / 981MB / 14G）
- 审计方式：5 组并行只读审计（网络与协议 / Web 面板与 API / 邮件安全 / 系统与数据 / 代码与依赖）+ 1 个修复工位；生产变更由审计负责人统一执行，全部可回滚
- 结论：**未发现“无需凭据即可直接接管主机/读取全部邮件”的严重漏洞；发现 1 个严重越权（面板管理 API 缺管理员校验，已修复并部署）、7 个高危（其中 3 个已修复部署）、13 个中危（2 个已修复）、若干低危/信息项**。

> 本报告不含任何密钥/口令明文；私钥只以权限位与 sha256 佐证。

---

## 1. 结论摘要

1. **最严重问题已修复**：面板 `AdminSession` 提取器只校验“已登录”，**不校验 `is_admin`**。任意启用的邮箱账号（生产 2 个账号中 1 个非管理员）登录面板后可调用全部管理 API、给自己 `is_admin=true`、重置管理员密码 → 完全接管面板。已拆分 `Session`/`AdminSession` 两层鉴权并部署（`crates/rustmail-web/src/guard.rs`），单测 + 全量测试验证。
2. **已知缺口 #1 已闭环**：SMTP 认证失败日志原先没有 `peer`（生产 7 天 114 条无 peer），fail2ban 封不了 SMTP 暴破源，账号仍可被 5 次错误密码锁定 15 分钟。现已补 `peer`+`session`、filter 覆盖 SMTP/面板登录，**生产实测：3 次错误 AUTH → 该 IP 被 ufw DENY 封禁**。
3. **已知缺口 #3 已闭环**：ufw 0.36 会把逐字节同形的规则合并，两个 jail 共用规则导致 unban 提前解封。实测 `blocktype` 区分**无效**（ufw 仍合并），改为 `[sshd]` 限定 `destination=<公网 IP>` 后规则形态不同：**生产实测两条规则共存、unban 只删自己那条**。
4. **面板指标泄露已堵**：nginx 用 `$proxy_add_x_forwarded_for` 追加 XFF、应用取首项，外部伪造 `X-Forwarded-For: 127.0.0.1` 可读 `/api/metrics`（实测 200/5939 字节）。已改为覆盖 `$remote_addr` 并加 nginx 白名单，**实测外部 403（带伪造头也 403）**。
5. **仍未修复的高危项**：系统 18 个月无补丁通道（Ubuntu 20.04 EOL、内核 5.4.0-28、无 ESM、自动升级从未运行）；无邮件数据备份；认证限流无超时（16 并发 AUTH 可饿死全站 IO）；DMARC `p=none` + `dmarc_enforce=false`（实测伪造 From 被 250 收下）；证书续期单点无告警。均为**需运维窗口/策略决策**的项，见 §6。
6. 正面：无开放中继、无明文 IMAP/POP3、无 TLS 降级、无认证绕过、无路径穿越/命令执行/SQL 注入、`unsafe` 全仓 0 处、11 个 crate 全部 `forbid(unsafe_code)`、依赖无“可利用”漏洞、systemd 沙箱评分 2.1 OK、CSP/CSRF/Cookie 属性到位、队列/过滤器 ID 防穿越。
7. 测试与构建：`cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全绿——**1697 passed / 0 failed / 112 个测试二进制**（含本次新增 5 个安全测试）；生产二进制由 `deploy/build-for-prod.sh`（zig cc → glibc ≤2.30）重建，sha256 `3fc8f6da…`。
8. 生产变更 5 类，全部有备份与回滚步骤（§4.2）。审计期间发生一次**本机 `/tmp` 写满**（16G tmpfs，编译产物占满）导致全队命令中断约 10 分钟，已恢复并按新规范改用 `$HOME/.cache` 构建，未影响生产结论。

---

## 2. 分级问题总表

| 级别 | 编号 | 问题 | 位置/证据 | 状态 |
|---|---|---|---|---|
| 严重 | S-1 | 面板管理 API 缺管理员角色校验（越权接管） | `crates/rustmail-web/src/guard.rs:33-88`；`api/users.rs:92-135/174-201` | **已修复并部署** |
| 严重 | S-2 | 生产系统无补丁通道（Ubuntu 20.04 EOL、内核 5.4.0-28、无 ESM） | `uname -r`、`apt list --upgradable`、`ua status` | 未修复（需窗口） |
| 高 | H-1 | SMTP 认证失败日志缺 `peer` → fail2ban 封不了 SMTP 暴破，账号可被打锁 | journal 114 条无 peer；`smtp/src/delivery/handler.rs` | **已修复并部署+实测** |
| 高 | H-2 | XFF 伪造 + `/api/metrics` 公网可读、登录限速键可伪造 | `nginx/sites-available/mail:10-14`、`reqctx.rs:110-120` | **已修复并部署+实测** |
| 高 | H-3 | 面板登录失败不在 fail2ban 覆盖 → 可反复锁管理员 | 旧 filter 只匹配 IMAP/POP3 | **已修复并部署+实测** |
| 高 | H-4 | 无邮件数据自动备份/恢复演练 | 生产 cron 仅证书下载脚本 | 未修复（建议） |
| 高 | H-5 | 认证限流 `Condvar::wait` 无超时 → 阻塞池饥饿 DoS | `crates/rustmail/src/auth_limiter.rs:23-30`、`main.rs:71-72` | 未修复（方案见 §6） |
| 高 | H-6 | DMARC `p=none` + `dmarc_enforce=false` → 伪造 From 可投递 | `dig TXT _dmarc`；实测伪造 From 返回 250 | 未修复（建议策略） |
| 高 | H-7 | 邮件 TLS 证书续期单点（测试机 acme）且无到期告警 | 测试机 `acme-renew.timer`+`deploy.sh`；prod certbot 无 mail lineage | 未修复（建议） |
| 中 | M-1 | 993 隐式 TLS 未置 `tls_active`：greeting 宣告 STARTTLS 且接受二层 TLS | `imap/src/session/mod.rs:280-315`、`app.rs:766-812/545` | 未修复（方案见 §6） |
| 中 | M-2 | 无 per-IP 连接限制（1024 全局连接可被单 IP 占满） | 全仓无 per-IP 连接计数 | 未修复 |
| 中 | M-3 | 25 端口 RCPT 可枚举本地账号（550 vs 250） | `RCPT no-such-user@` → 550，真实账号 → 250 | 未修复 |
| 中 | M-4 | ufw 跨 jail 同形规则合并 → unban 提前解封 | `action.d/ufw.conf`；ufw 0.36 "Skipping adding existing rule" | **已修复并部署+实测** |
| 中 | M-5 | TLS 私钥 `/etc/nginx/cert/*.key` 0644 全局可读 | `ls -l` | **已修复**（600） |
| 中 | M-6 | nginx worker 以 root 运行 | `nginx.conf: user root;` | 未修复（`server_tokens off` 已加） |
| 中 | M-7 | `config.toml` 内联明文 DKIM 私钥（两域共用一把） | `/etc/rustmail/config.toml`（640 root:rustmail） | 未修复（建议） |
| 中 | M-8 | 出站队列/spool 无磁盘上限（100000 × 50MB vs 盘余 6.6G） | `max_queue_items=100000` | 未修复 |
| 中 | M-9 | 认证用户可伪造同域 `From`（只校验信封 MAIL FROM，DKIM 仍对齐） | `delivery/handler.rs:440-469`、`mailauth.rs:317` | 未修复 |
| 中 | M-10 | 无监控/告警体系（证书、队列、RSS、fail2ban 均无告警） | 无 prometheus/alerting 配置 | 未修复 |
| 中 | M-11 | 面板明文口令副本 `/root/ops-example/admin-password.txt` 长期留存 | `ls -l /root/ops-example/` | 未修复（建议删/移） |
| 中 | M-12 | systemd 沙箱剩余差距（ProtectKernelLogs/RemoveIPC/RestrictRealtime/无出站限制） | `systemd-analyze security` 2.1 | 未修复（低风险） |
| 中 | M-13 | 账号锁定 5 次/15min 可被分布式源触发（`bantime.increment` 仅部分缓解） | `rustmail-auth/src/store.rs:28-32` | 部分缓解（§6 评估） |
| 低 | L-1 | `rsa 0.9.10` RUSTSEC-2023-0071（Marvin 时序） | `cargo tree -i rsa` | **已修复**：升级 `rsa 0.10`（2026-12-03，`cargo deny check` 通过） |
| 低 | L-2 | `curve25519-dalek 4.1.3` RUSTSEC-2026-0620（AVX-512 后端） | `cargo tree -i curve25519-dalek` | **已修复**：`ed25519-dalek` 升级 3.0，curve25519-dalek 5.1（2026-12-03） |
| 低 | L-3 | `rustls-pemfile 2.2.0` 停止维护 | `cargo tree -i rustls-pemfile` | **已修复**：PEM 解析迁移到 `rustls-pki-types`（2026-12-03） |
| 低 | L-4 | 凭据结构体 `derive(Debug)` 未脱敏（当前无 `?req` 落日志） | `web/backend/types/mod.rs:287/352`、`imap/src/auth.rs:25` | 建议 |
| 低 | L-5 | 会话 Cookie 无 `__Host-` 前缀；CSRF token 会话内固定；会话无绝对上限 | `session.rs:17,284` | 建议 |
| 低 | L-6 | 登录时序差异（未知用户跑 dummy argon2，disabled/locked 提前返回）可判断账号状态 | `store.rs:494-511` | 建议 |
| 低 | L-7 | `rustmail.db` 644（目录 700 兜底） | `ls -l /var/lib/rustmail/` | **已修复**（600） |
| 低 | L-8 | `/var/mail` 755 + 23 个测试邮件文件 644（历史数据） | `find /var/mail -perm` | 建议清理 |
| 低 | L-9 | `audit.jsonl` 无 logrotate；无 auditd | 生产 | 建议 |
| 低 | L-10 | `PermitRootLogin yes`（仅密钥）、`X11Forwarding yes`、无 `AllowUsers` | `/etc/ssh/sshd_config` | 建议收紧 |
| 低 | L-11 | `/api/health` 未认证暴露 version/hostname | 实测 200 | 建议 |
| 低 | L-12 | DMARC 无 TLS-RPT（`_smtp._tls` 未发布）；MTA-STS 仍 `mode=testing`；无 DANE/TLSA | `dig`/`curl` | 建议（见 §6 enforce 前置） |
| 低 | L-13 | 二进制 755、`Documentation=` 指向不存在的 `/opt/rustmail/docs` | `systemctl cat` | 建议 |
| 低 | L-14 | 入站无 IPv6 监听（`AAAA` 解析到生产但无监听） | `ss -tln` | 记录 |
| 信息 | I-1 | EasyTier 额外暴露 11010–11012(tcp)/11012+49160–49200(udp)，15888 监听未放行 | `ss`/`ufw` | 记录 |
| 信息 | I-2 | 同机多服务（fxa-rs/mariadb/syncserver/vaultwarden）共享 981MB 内存 | — | 记录 |
| 信息 | I-3 | `max_connections=1024` 与 `MemoryMax=200M` 不匹配（满载先 OOM） | 配置 | 记录 |
| 信息 | I-4 | `per_connection_memory_kib` 只有配置项与面板展示，未在连接层实施 | 全仓 | 建议 |

> **2026-12-03 更新**：I-4 已修复——IMAP 解析层按 `per_connection_memory_kib` 推导内联字面量上限并在分帧阶段执行，见 [`imap-core.md`](../protocols/imap-core.md) §13.2。
| 信息 | I-5 | `grep TODO/FIXME` 源码 0 处 | `grep -rn` | 已验证 |

---

## 3. 关键发现详情（证据 / 影响 / 复现 / 修复）

### 3.1 S-1 面板管理 API 缺管理员校验（严重，已修复）

**证据**

```rust
// crates/rustmail-web/src/guard.rs（修复前）
let user = state.backends().users.get_user(&session.user_id).await?...;
if !user.enabled { return Err(ApiError::forbidden("账号已被禁用")); }
// ← 缺少 is_admin 校验
Ok(AdminSession { user, session })
```

- `api/users.rs:92-135` 的 `PATCH /api/users/{id}` 允许 `{"is_admin":true}`；`:174-201` 的 `POST /api/users/{id}/password` 可重置任意用户口令；仅有一条“不能禁用/降级当前账号”的自保护。
- 生产 `users` 表 2 个账号、1 个 admin、0 disabled（`sqlite3 -readonly … SELECT`）；非管理员账号为真实邮箱账号。

**影响**：任意邮箱账号（口令即可）登录面板后可新建管理员、自我提权、重置管理员密码 → 面板完全接管；配合面板的队列/审计/过滤器能力可进一步读队列元数据、改写过滤规则（转发邮件）。

**复现**：用非管理员账号 `POST /api/login` → 拿 CSRF → `PATCH /api/users/<自己 id>` body `{"is_admin":true}` → 修复前 200。

**修复（已部署）**：拆分两层提取器，管理接口一律取 `AdminSession`（默认拒绝），`/api/me`、`/api/logout`、`/api/filters`（按会话身份隔离的用户级规则）取 `Session`；非管理员访问管理 API 返回 `403 forbidden` 并记 `event=authz_denied`。

```rust
// 修复后（crates/rustmail-web/src/guard.rs）
impl FromRequestParts<AppState> for AdminSession {
    async fn from_request_parts(parts, _state) -> Result<Self, ApiError> {
        let session = Session::from_request_parts(parts, state).await?;
        if !session.user.is_admin {
            tracing::warn!(event = "authz_denied", user = %session.user.username, "非管理员账号访问管理 API，已拒绝");
            return Err(ApiError::forbidden("需要管理员权限"));
        }
        Ok(AdminSession { .. })
    }
}
```

**验证**：`crates/rustmail-web/tests/security.rs::non_admin_session_is_forbidden_from_admin_api`（17/17 通过）——非管理员对 users/audit/queue/stats/metrics/domains/aliases 的 GET/POST/PATCH/DELETE 全部 403，`/api/me` 仍 200，管理员访问仍 200；`filter_matrix` 12 个用户级过滤器用例保持通过。

### 3.2 S-2 系统补丁通道缺失（严重，未修复）

**证据**

```text
$ uname -r                      → 5.4.0-28-generic        # 2020-04 内核
$ dpkg -l linux-image-generic   → 未安装（无元包，apt upgrade 永不升内核）
$ ua status                     → attached: false          # 无 ESM
$ apt-get -s upgrade            → 0 upgraded, 0 newly installed
$ systemctl status unattended-upgrades → active，但 /var/log/unattended-upgrades/ 无主日志
```

**影响**：Ubuntu 20.04 标准支持已于 2025-05-29 结束，整机约 18 个月无安全补丁；公网暴露 25/465/587/993/995/443/622。任何内核/OpenSSL/nginx/glibc 漏洞均无法修复。

**建议**：优先 `do-release-upgrade` 到 22.04/24.04（或挂 ESM + 装 `linux-image-generic` 并重启）；升级前先做 §4.2 的备份与演练，并预留停机窗口（1 vCPU/981MB 需注意内存）。

### 3.3 H-1 SMTP 认证失败无 `peer`（高，已修复并实测）

**证据（修复前）**

```text
$ journalctl -u rustmail --since "7 days ago" -o cat | grep -c '"SMTP 认证失败"'
114
$ … | tail -1
{"timestamp":"…","fields":{"message":"SMTP 认证失败","event":"auth_failure","user":"admin@example.com","error":"凭据无效","attempts":2},"target":"rustmail_smtp::delivery::handler"}
# 对比 IMAP：{"message":"IMAP 认证失败","peer":"127.0.0.1","failures":1}
```

**影响**：fail2ban 的 `rustmail` jail 只能取 IMAP/POP3 的 `peer`，SMTP 侧暴力破解不封 IP；账号锁定阈值 `MAX_FAILED_ATTEMPTS=5`（`rustmail-auth/src/store.rs:28`）是账号级硬锁，任何人知道账号名即可用 5 次错误口令锁 15 分钟（`LOCKOUT_SECS=900`），可反复触发。

**修复（已部署）**：`DeliveryHandler` 增连接级 `session`；`authenticate` 的全部认证日志点补 `peer`（只取 `ip()`，与 IMAP 一致）与 `session`（`s-<pid>-<seq>`）：

```json
{"timestamp":"2026-12-02T11:43:31.799746Z","level":"WARN","fields":{"message":"SMTP 认证失败","event":"auth_failure","peer":"<test-host>","session":"s-092775-000001","user":"audit-nouser-xyz","error":"凭据无效","attempts":1},"target":"rustmail_smtp::delivery::handler"}
```

**生产实测封禁**（非白名单源 `<test-host>`，经 EasyTier 隧道连 587 STARTTLS + AUTH 错误口令；账号用不存在用户避免锁真实账号）：

```text
3 次 535 5.7.8 后：
$ fail2ban-client status rustmail
|- Total failed: 3
`- Banned IP list: <test-host>
$ ufw status | grep <test-host>
Anywhere    DENY    <test-host>
$ /var/log/fail2ban.log
NOTICE [rustmail] Ban <test-host>
```

即 fail2ban 第 3 次先于账号锁定阈值 5 生效；测完已 `unbanip`，账号 `failed_attempts` 未受影响。

**测试**：`crates/rustmail-smtp/src/delivery/handler/tests.rs` 新增 4 个测试，用 `tracing-subscriber` JSON 捕获层断言 `peer` 为 IP（不含端口）、`session` 同连接稳定、`target` 可定位、message 与 peer 之间无 `}`（保证 fail2ban `[^}]*` 能命中）。

### 3.4 H-2 XFF 伪造与 `/api/metrics` 越界（高，已修复并实测）

**证据（修复前）**

```text
# mail vhost: proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;  → 应用取首项判回环
$ curl -H 'X-Forwarded-For: 127.0.0.1' https://mail.example.com/api/metrics
→ HTTP 200，5939 字节（未伪造时 403）
```

**影响**：公网可读管理指标（连接数、队列深度、认证计数等）；登录限速键与审计 `peer_ip` 都被伪造 IP 污染，使限速/审计/封禁可被绕过。

**修复（已部署）**：`proxy_set_header X-Forwarded-For $remote_addr`（单跳代理只信 nginx 看到的对端）；新增 `location = /api/metrics { allow 127.0.0.1; allow ::1; deny all; }`。

**验证（外部视角）**

```text
$ curl -o /dev/null -w '%{http_code}' https://mail.example.com/api/metrics                    → 403
$ curl -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 127.0.0.1' …/api/metrics          → 403
$ curl -o /dev/null -w '%{http_code}' https://mail.example.com/                               → 200（面板正常）
```

### 3.5 H-3 面板登录失败无 fail2ban（高，已修复并实测）

**证据**：旧 filter 只匹配 `IMAP|POP3 认证失败`；面板失败日志为 `{"message":"管理面板登录失败","peer_ip":"…","target":"web"}`，jail 计数不增长；面板自身限速 5 次/10min 后才锁 15 分钟，但 5 次错误口令可直接把 admin 打锁（账号级锁定同样生效）。

**修复（已部署）**：filter 增两条 `管理面板登录失败` + `peer_ip` 规则（两种字段顺序），与 SMTP/IMAP/POP3 共用 jail（maxretry=3）。

**生产实测**：从 `<test-host>` 对 `POST /api/login` 打 3 次错误口令（不存在用户）→ `journal` 3 条带 `peer_ip`、`fail2ban-client status rustmail` 出现该 IP、`ufw status` 出现 `REJECT`；已 unban。

**filter 回归**：`fail2ban-regex` 对 6 行合成样本（IMAP 失败、POP3 失败带端口、SMTP 失败、面板失败、SMTP 成功、IMAP 成功）→ **4 matched / 2 missed**（成功行不误封）；对生产真实 12 行样本 → 2 matched（历史 SMTP 失败无 peer 行不命中，符合预期）。

### 3.6 H-5 认证限流无超时可饿死全站 IO（高，未修复，方案已给出）

**证据**

```rust
// crates/rustmail/src/auth_limiter.rs:23-30
pub fn acquire(&self) -> AuthPermit<'_> {
    let mut active = self.active.lock()...;
    while *active >= self.limit { active = self.cv.wait(active)...; }  // 无超时、无队列上限
    *active += 1; ...
}
```

运行时 `worker_threads(2)` + `max_blocking_threads(16)`（`crates/rustmail/src/main.rs:71-72`），许可数 2（`app.rs:642`），SMTP/IMAP 的认证都在 `spawn_blocking` 内调用 `acquire()`。

**影响**：未认证攻击者约 16 并发 AUTH/LOGIN 即可让 16 个 blocking 线程全部卡在限流等待，store 读、SQLite 写、fsync、投递全部排队 → 进程存活但服务停滞（可用性 DoS）。每连接最多 3 次失败 + argon2 19MiB 让攻击成本不低，但并发 16 即可触发。

**建议修复**（未实施，风险/收益需单独评审）：`acquire` 改 `wait_timeout` + 有界等待队列（如最多 4 个等待者），超限直接返回 `454 4.7.0`（SMTP）/`NO [UNAVAILABLE]`（IMAP）；或把 argon2 挪到专用有界线程池；并评估 `max_blocking_threads` 提到 32。测试点：并发 32 次认证期间 `spawn_blocking` 的 store 读 P99 <1s。

### 3.7 H-6 DMARC 形同虚设（高，未修复，策略建议）

**证据**

```text
$ dig +short TXT _dmarc.example.com        → "v=DMARC1; p=none; rua=mailto:admin@example.com"
生产 config.toml: [mailauth] dmarc_enforce = false
实测：外部伪造 From: admin@example.com 投递 → 250 2.0.0 Ok（进 INBOX，A-R: dmarc=fail (p=none)）
```

**影响**：可冒用本站地址钓鱼内部用户/对外发信；`dmarc_enforce=false` 使外部 `p=reject` 域的伪造邮件同样收下。

**建议**：先 `p=quarantine; adkim=r; aspf=r` 并观察 `rua` 报告（需先确认 `admin@example.com` 可收报告）；再 `dmarc_enforce=true`（先仅 reject 域）；稳定后 `p=reject; sp=reject`。另建议 `_smtp._tls`（TLS-RPT）先落接收端再发布，MTA-STS 转 enforce 的前置条件（见 §6）。

### 3.8 M-1 993 隐式 TLS 未置 `tls_active`（中，未修复）

**证据**：993 隐式 TLS 连接 greeting 里宣告 `STARTTLS`，发 `a1 STARTTLS` 返回 `a1 OK Begin TLS negotiation now` 并进入二层 TLS；`session/mod.rs:280-315` 依 `tls_active` 判定，`app.rs:545` 硬编码 `allow_plaintext_login: true`，993 会话未标记已加密。

**影响**：客户端按能力协商可能被判为“可降级”而尝试 STARTTLS，导致协议错乱；`LOGINDISABLED` 安全收紧路径无法启用；违反 RFC 2595 §3.1/RFC 8314 §4.1 的隐式 TLS 语义。

**建议修复**：为 993 会话注入 `tls_active=true`、`allow_plaintext_login=false`；测试：993 `CAPABILITY` 不含 STARTTLS、发 STARTTLS 回 `BAD`、保留 `AUTH=PLAIN`。

### 3.9 M-4 ufw 跨 jail 误删（中，已修复并实测）

**证据**

```text
$ sed -n '1,20p' /etc/fail2ban/action.d/ufw.conf
actionban   = ufw insert <insertpos> <blocktype> from <ip> to <destination> $app
actionunban = ufw delete <blocktype> from <ip> to <destination> $app     # 不含 jail 标识
$ ufw 后端 `backend_iptables.py:1078` 的规则比对逻辑
→ "Skipping adding existing rule"（逐字节同形规则被合并）
```

**影响**：同一 IP 被 rustmail 与 sshd 同时封禁时只有一条规则；任一 jail `unbanip` 会删掉共用规则，另一 jail 的封禁提前解除（实测日志：`[sshd] Ban` 与 `[rustmail] Ban` 同 IP → `[sshd] Unban` 后 rustmail 封禁消失）。人工添加的同形 `REJECT` 规则也会被误删。

**修复（已部署）**：`[sshd] action = ufw[destination=<server-ip>]`（规则 `reject from IP to 公网IP`），`[rustmail] action = ufw`（规则 `reject from IP to any`）。**先试过 `blocktype=deny`，实测 ufw 仍按同形规则合并，无效**。

**实测**

```text
$ fail2ban-client set sshd banip 203.0.113.96; fail2ban-client set rustmail banip 203.0.113.96
$ ufw status | grep 203.0.113.96
Anywhere      REJECT   203.0.113.96
<server-ip>  REJECT   203.0.113.96
$ fail2ban-client set rustmail unbanip 203.0.113.96
$ ufw status | grep 203.0.113.96
<server-ip>  REJECT   203.0.113.96     # sshd 封禁保留
```

### 3.10 M-5/M-7/L-7 密钥与数据文件权限（已修 / 建议）

- M-5 已修：`/etc/nginx/cert/*.key` 原 `-rw-r--r-- root root` → `chmod 600`（nginx master 以 root 读取，worker 继承，不影响 reload）。
- L-7 已修：`/var/lib/rustmail/rustmail.db` 原 644 → 600（目录 700 兜底，仍建议收紧）。
- M-7 未修：`/etc/rustmail/config.toml` 内联两个域的 DKIM 私钥明文（640 root:rustmail），且与 `/etc/rustmail/dkim/*.pem`（600 rustmail）重复。建议改用 `dkim_keys.key_path` 引用文件，配置里只留路径；两域共用一把 key 也建议拆分（便于轮换与隔离）。

---

## 4. 修复与生产变更

### 4.1 代码修复（工作区，未 commit）

| 文件 | 改动 | 测试 |
|---|---|---|
| `crates/rustmail-smtp/src/delivery/handler.rs` | `DeliveryHandler` 增 `session`；4 个认证日志点补 `peer`/`session`；`peer_field()` 只取 IP | 4 个新测试（JSON 捕获断言） |
| `crates/rustmail-smtp/src/delivery.rs` | `session_seq` + `next_session_id()`（`s-<pid>-<seq>`） | 同上 |
| `crates/rustmail-smtp/Cargo.toml` / `Cargo.lock` | dev-dep `tracing-subscriber`（json） | 全量测试 |
| `crates/rustmail-web/src/guard.rs` | 拆 `Session` / `AdminSession`；管理接口强制 `is_admin` | `security.rs` 新测试 |
| `crates/rustmail-web/src/api/auth.rs` | `/api/me`、`/api/logout` 改用 `Session` | 既有 17 个安全测试 |
| `crates/rustmail-web/src/api/filters.rs` | 过滤器保持用户级（`Session`，按会话身份隔离） | `filter_matrix` 12 例 |
| `crates/rustmail-web/tests/security.rs` | 新增非管理员越权用例（10 个管理端点 + 自我提权 + 管理员对照） | 17 passed |
| `deploy/fail2ban/{filter.d/rustmail.conf,jail.d/rustmail.local,tests/…}` | 仓库化 filter（IMAP/POP3/SMTP/面板登录）+ jail + 正则回归测试 | `fail2ban-regex` 生产实测 |
| `deploy/README.md` | §5.1 fail2ban 更新（SMTP/面板覆盖、destination 方案、bantime.increment） | — |

**验证**（全部通过）：

```text
cargo fmt --check                                         → exit 0
cargo clippy --workspace --all-targets -- -D warnings     → exit 0
cargo test --workspace --no-fail-fast                     → 1697 passed / 0 failed（112 个测试二进制）
deploy/fail2ban/tests/test_rustmail_filter.py              → 16/16（本机无 fail2ban，语义等价正则）
生产 fail2ban-regex（真实 + 合成样本）                     → 4/6 命中，成功行 2 条不命中
```

> 说明：全量测试早期在极重负载下偶发 1 例 `rustmail-store --test append_concurrency::append_during_mailbox_rename_stays_consistent` 失败，单独连跑 3 次均通过（并发时序 flaky，与本次改动无关）；最终全量 run 一次全绿。未 `git commit`（按要求）。

### 4.2 生产变更清单（全部可回滚）

| # | 变更 | 命令/证据 | 回滚 |
|---|---|---|---|
| P-1 | 部署新二进制（含 SMTP peer + 面板鉴权） | 旧 `b6a0ee9c…` → 中间版 `9f325e48…` → 最终 `3fc8f6da…`（与工作区 HEAD+修复一致）；`install -m 0755 /tmp/rustmail-final /opt/rustmail/bin/rustmail && systemctl restart rustmail`；`systemctl is-active`=active，5 端口监听 | `cp -a /root/rustmail-audit-backup-20261202193532/rustmail.bin /opt/rustmail/bin/rustmail && systemctl restart rustmail`（回到 b6a0ee9c） |
| P-2 | nginx：XFF 覆盖、`/api/metrics` 白名单、`server_tokens off`、TLS1.2/1.3、现代套件、session tickets off | 备份 `/root/nginx-audit-backup-20261202194407/{nginx.conf,mail}`；`nginx -t` OK；`systemctl reload nginx` | `cp -a` 备份覆盖 → `nginx -t && systemctl reload nginx` |
| P-3 | TLS 私钥权限 644→600 | `chmod 600 /etc/nginx/cert/*.key` | `chmod 644 /etc/nginx/cert/*.key` |
| P-4 | fail2ban：新 filter（IMAP/POP3/SMTP/面板）+ jail（`bantime.increment`、sshd `destination` 区分） | 备份 `/root/fail2ban-audit-backup-20261202114530/`；`fail2ban-client -t` OK；`systemctl restart fail2ban` | 备份覆盖 → `fail2ban-client -t && systemctl restart fail2ban`；`fail2ban-client unban --all` 清残留 |
| P-5 | `rustmail.db` 644→600 | `chmod 600 /var/lib/rustmail/rustmail.db{,-wal,-shm}` | `chmod 644` |
| P-6 | 删除审计探针邮件（`alice` INBOX 1 封，C 组测试投递） | `find /var/mail -path "*alice*" -name "27.1796211241*" -delete` | 无需回滚（测试数据） |
| P-7 | 审计测试产生的临时封禁（`<test-host>`、`203.0.113.9x`、`203.0.113.98`） | 已全部 `unbanip`；`fail2ban-client status` 两侧 Banned IP 为空；`ufw status` 仅保留原有 `<banned-ip>` sshd 封禁 | 已清理完毕 |

**变更后验收（外部视角）**

```text
面板 https://mail.example.com/            → 200
外部 /api/metrics（含伪造 XFF）          → 403 / 403
响应头 Server                            → nginx（无版本号）
TLS 面板                                 → TLSv1.3，证书链 verify 0
邮件端口 465/993/995                     → TLSv1.3，证书 verify OK；25/587 STARTTLS 正常
fail2ban                                 → rustmail、sshd 两 jail active，Banned 为空
```

---

## 5. 已验证无问题清单（实际执行/核对，非理论）

**网络与协议（A 组）**

1. 25/465/587/993/995 均由 `rustmail` 进程直接监听；nginx 不参与邮件端口；8443 仅 127.0.0.1；无 143/110 明文端口。
2. 同一张 LE 多 SAN 证书（CN=example.com，SAN 含 `mail`、`mta-sts.*`），5 端口 serial 一致，`Verify return code: 0`，有效期 2026-12-02 → 2027-03-02。
3. TLS 仅 1.2/1.3 且仅 AEAD（nmap least strength A）；TLS1.0/1.1、CBC、RSA-kx 弱套件握手失败；无压缩。
4. 25 端口不宣告/不接受 AUTH（`504 5.5.4`）；587 明文 MAIL 返回 `530 5.7.0`；587/465 TLS 后能力一致、必须 AUTH。
5. 无开放中继：`MAIL FROM:<>` + 外域 RCPT → `550 5.7.1 Relay access denied`；本域 RCPT → 250；未认证匿名中继关闭。
6. AUTH 失败不区分用户存在性（统一 `535 5.7.8`），单连接 3 次后 `454 4.7.0`；`VRFY` 一律 252、`EXPN` 502。
7. 超长行：25KB+ 行 → `500 5.5.2 Line too long`；IMAP 9KB 行 → `BAD command line too long` 且连接保持；半行命令有 300s 读超时。
8. STARTTLS 后会话状态完整重置（RFC 3207 §4.2，代码 + 状态机测试）；IMAP/POP3 认证前命令一律拒绝。
9. 协议路径无未处理 panic（仅测试与不可达 `expect`）；头部注入防护（`received.rs` sanitize 控制字符 + 255 字节截断）。
10. 提交端口发件人归属：非空 MAIL FROM 必须属已认证账号，否则 RelayDenied。

**Web / API（B 组）**

11. HTTP→HTTPS 301；`/metrics` 外部 403；8443 仅回环。
12. 安全响应头齐全：CSP（无 inline script）、nosniff、XFO DENY、Referrer no-referrer、COOP/CORP、Permissions-Policy、HSTS。
13. 登录 CSRF：跨站 Origin / `Sec-Fetch-Site: cross-site` → 403；伪造/过期 Cookie → 401；未登录管理 API → 401。
14. 请求体上限 64KiB → 413；非法 JSON → 400；非 JSON → 415；OPTIONS/TRACE → 405；未知 `/api/*` → JSON 404；路径穿越请求被 nginx 400。
15. 无 CORS 允许头；无上传/导入接口；前端无 `@html`/`innerHTML`/`eval`（源码 + dist 核查）。
16. 会话：32B getrandom、`ct_eq` 常量时间、HttpOnly/SameSite=Strict/Secure；改密/删用户撤销会话。
17. 过滤器按会话 actor 隔离；队列 id `safe_key` 拒绝 `/ \ .. 非 ASCII`；过滤器 target 经 `mailbox_disk_name` 不能穿 maildir。
18. 错误响应固定 `{code,message,request_id}`，无堆栈/路径/SQL；审计文件 0600。
19. **本次修复后**：非管理员访问 10 个管理端点全部 403（单测 + 代码路径）。

**邮件安全（C 组）**

20. SPF 正确：`ip4+ip6 -all`，0 次 DNS 查询，覆盖真实出口；HELO 域有 SPF。
21. DKIM：两域 2048-bit RSA 可解析（e=65537），私钥 0600，签名 `relaxed/relaxed` 强制含 From、无 `l=`；真实入站 `dkim=pass`。
22. Received 信任链正确：本站前插一条（含 peer/EHLO/ID/日期，全字段 sanitize），客户端 Received 原样保留，SPF/DMARC 不解析 Received。
23. MTA-STS 发布侧合规：`id` 与内容 sha256 一致、HTTPS 200 `text/plain`、CRLF 保留、未知路径 404；25 端口 TLS1.3 + 证书 SAN 覆盖 MX。
24. 出站 rustls 强制校验，MTA-STS enforce 失败只 deferred（不降明文/不退信）；DSN 空发件人 + 深度抑制；无 catch-all（未知收件人 550）。
25. 25 端口 STARTTLS 证书有效；`_mta-sts*` TXT 与 HTTPS 策略一致。

**系统与数据（D 组）**

26. 服务非 root：`User=rustmail`、`CapEff=0x400`（仅 `CAP_NET_BIND_SERVICE`）；`NoNewPrivileges`、`ProtectSystem=strict`、`ProtectHome`、`PrivateTmp/Devices`、`SystemCallFilter=@system-service`、`RestrictAddressFamilies`、`UMask=0077`、`MemoryMax=200M`；`systemd-analyze security` 2.1 OK。
27. 密钥权限：DKIM 600、rustmail TLS key 640 root:rustmail、root SSH 600，无 world-readable 私钥（nginx 644 已修 600）。
28. 数据目录 700、spool 700、maildir 700、新邮件 600；`/etc/rustmail` 750、config 640。
29. config 无明文账号口令（argon2 存 DB）；journal/audit 日志不含正文/MIME/私钥/口令明文。
30. 监听最小化：管理 API 仅 `127.0.0.1:8443`；mariadb/fxa/sync/vaultwarden 均回环；ufw 默认 deny incoming、允许列表正确（v4+v6）。
31. SSH 仅 622、密码认证关闭、`authorized_keys` 600；`/root` 700、`/root/credentials/*` 600；无 core dump 落盘；NTP 同步正常。
32. fail2ban 两 jail 运行，`sshd.local` 已修 `ssh.service` + `sshd-session` 前缀（实测 47 failed/2 banned）；rustmail filter 经 `fail2ban-regex` 验证。

**代码与依赖（E 组）**

33. `unsafe` 全仓 0 处，11 个 crate 全部 `#![forbid(unsafe_code)]`；`TODO/FIXME` 源码 0 处。
34. SQL 全静态字符串 + `params!` 绑定；生产代码 0 处 `Command::new`；无 `[patch]`、无 git 依赖。
35. 路径穿越防护完整：用户名/邮箱名 normalize 且所有 store 写入口前置调用；admin 队列 id `safe_key`；过滤器 target 消毒。
36. 错误信息不泄露：协议应答类型化固定文本；Web 错误体固定且 `internal` 只进日志；`User` Debug 已脱敏 hash。
37. 资源上限齐全：SMTP 512/1000/20 错/300s/3600s/50MiB；IMAP 8K/50MiB/深度 8/512 键；POP3 512/5 次/600s；MIME 深度 8/部件 1024。
38. `cargo audit` 与 `cargo deny check`（advisories/licenses/bans/sources）均为 0 漏洞：L-1 rsa 升级 0.10、L-2 curve25519-dalek 随 ed25519-dalek 3.0 升级到 5.1、L-3 rustls-pemfile 迁移到 rustls-pki-types；`Cargo.lock` 已提交且与 HEAD 一致。
39. `cargo clippy --workspace --all-targets -- -D warnings` exit 0；`cargo test --workspace` 1697 passed / 0 failed。

---

## 6. 剩余风险与建议（按优先级）

1. **S-2 系统补丁**：`do-release-upgrade` 或 ESM + `linux-image-generic`，规划停机窗口；升级前先落地 §6.2 备份。
2. **H-4 备份**（建议本周内）：`/var/lib/rustmail`（DB+索引+Maildir）、`/etc/rustmail`、`/etc/nginx`、`/etc/fail2ban` 每日增量到异机（测试机），加密 + 保留 30 天；**必须做一次真实恢复演练**（当前只有上线时一次性 tgz，未加密、单盘单机）。
3. **H-5 认证限流**：按 §3.6 方案实现 `wait_timeout` + 有界队列；同时在接入层加 per-IP 连接上限（对应 M-2）。
4. **H-6 DMARC**：`p=quarantine`（先观察 rua）→ `dmarc_enforce=true` → `p=reject`；同时补 `_smtp._tls`（TLS-RPT）接收端。
5. **H-7 证书**：把 mail 证书纳入本机 certbot 或为测试机 acme 失败加告警；实现 `tls_cert_expiry_days` 指标（`docs/architecture/security.md:52` 已声明但全仓未实现），<14 天 WARN。
6. **M-1/M-2/M-3**：993 `tls_active`；per-IP 连接/认证限速；RCPT 枚举缓解（未知用户先 250 后拒收 + 速率限制）。
7. **账号锁定评估（用户点名）**：现状 5 次/10min 账号级硬锁 15min。分布式源（多个 IP 各 1 次）仍可锁账号。**建议改为**：per-IP 指数退避（fail2ban 已加 `bantime.increment`）+ 账号级软延迟（如失败后下次认证前强制 1–5s）+ 保留硬锁仅用于“同 IP 连续失败”场景；管理员账号单独收紧（如锁定阈值 3 且要求 TOTP 解锁）。改动需回归 `rustmail-auth` 现有测试。
8. **M-4 已修**：仓库与生产均记录 destination 方案；`deploy/README §5.1` 含对账与回滚。
9. **M-6/M-7/M-8/M-10/M-11**：nginx worker 降权（需核查各 vhost 与日志权限）；DKIM 改 key 文件引用并分域；队列磁盘配额；监控告警（证书/队列/RSS/fail2ban）；删除 `/root/ops-example/admin-password.txt` 明文副本。
10. **MTA-STS enforce**：技术前置已满足（25 TLS1.3 + 证书 SAN + 策略 id/格式/HTTPS 合规），但仍缺：TLS-RPT（硬前置）、证书续期可靠性、观察期；建议补完后再 `mode=enforce` 且 `max_age 86400→604800`。
11. **低危批量**：`per_connection_memory_kib` 落地；`__Host-` Cookie；CSRF token 轮换；`audit.jsonl` logrotate；`sshd` 收紧（`prohibit-password`、`X11Forwarding no`、`AllowUsers`）；`/api/health` 收敛；`Cargo.toml` 加 `[profile.release]`/`deny.toml`/`audit.toml` 基线。

---

## 7. 团队分工与产出

| 组 | 负责人 | 范围 | 产出 |
|---|---|---|---|
| A 网络与协议 | `audit-net` | 5 端口 TLS/证书、开放中继、AUTH、IMAP/POP3 状态机、资源上限 | 笔记 `/tmp/opencode/audit/A-net.md`（454 行）；30 项“已验证无问题” |
| B Web 面板与 API | `audit-web` | 鉴权/会话/Cookie/CSRF/XSS/IDOR/限速/nginx/CSP | 笔记 `/tmp/opencode/audit/B-web.md`（18KB）；发现 S-1/H-2/H-3 等 |
| C 邮件安全 | `audit-mailsec` | SPF/DKIM/DMARC/MTA-STS/Received/转发 | 笔记 `/tmp/opencode/audit/C-mailsec.md`（213 行）；30 项已验证；发现 H-6 |
| D 系统与数据 | `audit-sys` | 权限/密钥/备份/systemd/fail2ban/磁盘/补丁/SSH | 笔记 `/tmp/opencode/audit/D-sys.md`；发现 S-2/H-4/M-4 等 |
| E 代码与依赖 | `audit-code` | cargo audit/deny、unsafe、注入/穿越、错误泄露、panic、供应链、测试 | 笔记 `/tmp/opencode/audit/E-code.md`（148 行）；发现 H-5、L-1/L-2 |
| 修复工位 | `fix-smtp-peer` | SMTP `peer`/`session` + filter 仓库化 + 测试 | 4 个 SMTP 测试；`deploy/fail2ban/` |
| 审计负责人 | 独立安全审计 | 汇总定级、面板鉴权修复、生产变更与验证、报告 | 本报告 |

> 所有组均为只读审计（未改仓库/生产）；生产变更仅由审计负责人执行。

---

## 8. 附录

### 8.1 审计环境与限制

- 本机 Arch Linux（30G 内存）作为外部视角；生产 `ssh root@<server-ip>`（Ubuntu 20.04）；测试机（`<test-host>`，EasyTier 隧道）作为非白名单测试源。
- 限制：未用真实口令登录面板（避免账号锁定/fail2ban）；未做大规模洪泛/慢速攻击实测（1 vCPU 生产 + 授权边界）；未做真实恢复演练；未复现测试机侧证书续期执行；未逐条映射内核 CVE。
- 审计期间事故：本机 `/tmp`（16G tmpfs）被并行 agent 的编译产物写满 → 全队命令中断约 10 分钟；清理后按新规范改用 `$HOME/.cache` 构建，生产未受影响。

### 8.2 关键命令速查（复现用）

```bash
# 协议/TLS
openssl s_client -starttls smtp -connect <server-ip>:587 -servername mail.example.com
openssl s_client -connect <server-ip>:993 -servername mail.example.com -brief
# 中继测试（不发明文邮件）
printf 'EHLO t\r\nMAIL FROM:<t@example.org>\r\nRCPT TO:<x@example.com>\r\nQUIT\r\n' | openssl s_client -starttls smtp -connect <server-ip>:25 -quiet
# 面板指标边界
curl -o /dev/null -w '%{http_code}\n' -H 'X-Forwarded-For: 127.0.0.1' https://mail.example.com/api/metrics
# fail2ban filter 回归
fail2ban-regex /tmp/f2b-synth.log /etc/fail2ban/filter.d/rustmail.conf
# SMTP 失败行（应含 peer/session）
journalctl -u rustmail -o cat | grep '"SMTP 认证失败"' | tail -1
# 账号状态（只读）
sqlite3 -readonly /var/lib/rustmail/rustmail.db "SELECT username,failed_attempts,locked_until,is_admin,enabled FROM users;"
```

### 8.3 生产备份清单（本次审计产生的回滚点）

```text
/root/rustmail-audit-backup-20261202193532/   # 原二进制 b6a0ee9c、原 fail2ban filter/jail.local、config.toml
/root/rustmail-audit-backup-20261202115655/   # 中间版二进制 9f325e48
/root/nginx-audit-backup-20261202194407/      # nginx.conf、mail vhost
/root/fail2ban-audit-backup-20261202114530/   # 原 filter 与 jail.local
```
