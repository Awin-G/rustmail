# 架构总览

- 状态：已实现（0.1.0）
- 关联：ADR-0001（TLS 就地终结）、D3（内存预算）、D18（多域名）

## 1. 部署拓扑

```
                  ┌──────────── <server-ip> (1 vCPU / 981MB / 14G) ─────────────┐
  互联网 ──25/587/465/993/995──▶ rustmail（单进程，非 root，CAP_NET_BIND_SERVICE）│
                                                                                │
  互联网 ──80/443──▶ nginx（现有 4 个 web vhost，仅 web）──▶ 127.0.0.1:8443 ──▶ rustmail admin API
  互联网 ──25/587/465/993/995──▶ nginx 不再参与（ADR-0001）                       │
                  └──────────────────────────────────────────────────────────────┘
```

- **rustmail 单进程**：所有邮件协议 + 管理 API + 队列 worker + 定时任务。
- **nginx**：只做 web（4 个现有 vhost、ACME、MTA-STS 静态文件、管理面板反代）。
- **依赖**：SQLite（嵌入式，无服务）、文件系统（Maildir + spool）、系统 DNS 解析器（自带缓存）。

## 2. 进程内模型

| 组件 | 运行时形态 | 说明 |
|---|---|---|
| 监听器 ×5 | 每端口 1 个 accept task | 25/587/465/993/995；TLS 就地终结 |
| 连接任务 | 每连接 1 个 tokio task | 读缓冲按需增长，内存记账 |
| 阻塞池 | tokio `spawn_blocking`（专用有界池） | 文件读写、`fsync`、SQLite、DNS 的阻塞部分 |
| 队列 worker | 1~2 个后台 task | 出站投递、重试、退信、清理 |
| 定时任务 | 1 个 task（tick 5s） | 配额重算、索引校准、过期清理、证书检查、指标采样 |
| 管理 API | axum（`127.0.0.1:8443`） | 供 nginx 反代；REST + 静态前端 |
| 指标 | 内存注册表 + `/metrics` | Prometheus 文本格式 |

**线程数**：tokio worker = CPU 核数（生产 1 核 → 1 worker + 1 阻塞池线程 + 少量后台 task）。
**禁止**：在 async 上下文做阻塞调用；无界 channel；无上限并发。

**内存形态**（实测，见[内存预算](memory-budget.md)）：空载 ≈27 MiB；每多一条空闲连接约
+28 KiB（2000 条约 82 MiB，近似线性）；活跃请求短时抬高 RSS（并发认证、并发 FETCH），
大邮件流式处理、不随体积增长。配置里的 `[memory]` soft/hard limit 是运行时保护
（到点拒绝新连接 / 断开最久空闲连接），不是产品能力上限。

### 2.1 IMAP 跨会话同步（untagged 应答安全点）

多个会话可同时 `SELECT` 同一邮箱（IMAP 无排他锁）。某会话的 `APPEND`/`STORE`/`EXPUNGE`
产生的变化必须让其余会话通过 untagged 应答（`EXISTS`/`EXPUNGE`/`RECENT`/`VANISHED`）看到，
但**不能**成为并发瓶颈，也**不能**违反推送时机约束：

- **事件总线**：每个 IMAP 服务实例一个**有界** `broadcast`（容量 256，无界禁止）。
  命令边界只做 O(事件数) 的折叠（`Expunged` 的 UID 进 `pending_expunge`），不碰索引；
  `Lagged` 时标记全量重同步，永不丢事件。
- **安全点**（`RFC 3501 §5.2`、`§6.1.2`、`§6.4.1`、`§7.4.1`、`RFC 2177 §3`）：
  只在「需要一致视图的命令（`FETCH`/`STORE`/`SEARCH`/`SORT`/`THREAD`/`COPY`/`MOVE`/
  `EXPUNGE`/`UID EXPUNGE`/`CLOSE`）执行前」或「客户端显式 `NOOP`/`CHECK`/`IDLE` 唤醒时」
  把合并后的变化落成 untagged 应答；`EXPUNGE` 永远排在 `FETCH`/`STORE`/`SEARCH` 数据之前。
  执行 `APPEND` 的会话仍立即收到准确的 `* n EXISTS`（`§6.3.11` SHOULD）。
- **增量重同步**：以会话内 `(uidvalidity, 已观察 uidnext, highest_modseq)` 为水位，
  只查新增 UID 区间（`messages_in_range`）与墓碑 `vanished_since`；`Lagged`/`RENAME`/
  `UIDVALIDITY` 变化/1 小时安全阀才退回全量 `uids()`。
- **写合并**：untagged 应答与命令的 tagged 应答一次写出，避免服务器侧 Nagle +
  客户端 delayed ACK 的 ~40ms 停顿。

实测：10 会话共用 INBOX 并发 `APPEND` 从 ≈205 提升到 ≈2,080 封/s（约 10×，达到独立邮箱
对照的 85%），单连接与读路径不回归。设计与 A/B 数据见
`docs/operations/benchmarks.md` §5.7.5。

## 3. crate 布局

```
rustmail/                 二进制入口：配置加载、TLS、监听器、信号、优雅退出
├── rustmail-core/        配置模型、错误类型、地址/域名规范化、日志、指标
├── rustmail-store/       Maildir 读写 + SQLite 索引、UID/UIDVALIDITY、配额、过滤器执行
├── rustmail-smtp/        SMTP 状态机、命令解析、DKIM/SPF/DMARC、出站队列、退信
├── rustmail-imap/        IMAP 解析器（arena 零拷贝）、命令执行、IDLE 通知
├── rustmail-pop3/        POP3 状态机、与 IMAP 的互操作锁
├── rustmail-web/         axum 管理 API + 内嵌前端产物
├── rustmail-auth/        用户库、argon2id 口令、bcrypt 兼容校验并自动升级、密码历史（旧密码识别）、会话与锁定
└── tests/                协议级集成测试（裸 TCP 断言 + 真实客户端）
```

依赖方向单向：`smtp/imap/pop3/web → store → core`；`rustmail → 全部`。协议 crate 之间不互相依赖。

## 4. 请求生命周期（以收信为例）

```
accept → TLS(可选) → 220 问候 → HELO/EHLO → MAIL → RCPT×n → DATA/BDAT
   │                                                        │
   │                                   限流/内存记账/超时校验 ←┘
   │                                                        │
   │  RCPT 阶段：本地域判定（多域表）→ 收件人存在性/配额预检 → 550/451/250
   │  DATA 阶段：写入 spool/tmp（流式，落盘后 fsync）→ 引入 Received/Return-Path
   │  → DKIM 验签 + SPF/DMARC（结果写入 Authentication-Results）
   │  → 路由：本地投递（store）或转发出站（queue）
   └ 250 2.0.0 OK（所有收件人成功）
```

关键不变量：
1. **先落盘再应答**：`250` 只在数据文件 `fsync` + rename 完成后发出（崩溃不丢信，可能重复 → 靠 Message-ID 去重）。
2. **单次事务内存有上限**：消息流式处理，任何时刻进程内不持有完整邮件。
3. **失败必须可归因**：每个 4xx/5xx 都有增强状态码与结构化日志。

## 5. 配置（`/etc/rustmail/config.toml`）

```toml
[server]
hostname = "mail.example.com"
domains = ["example.com", "mail.example.com"]   # 多域：同一账号，任意域可用
data_dir = "/var/lib/rustmail"
maildir_base = "/var/mail"
spool_dir = "/var/spool/rustmail"

[listen]
smtp = "0.0.0.0:25"
submission = "0.0.0.0:587"
submissions = "0.0.0.0:465"
imaps = "0.0.0.0:993"
pop3s = "0.0.0.0:995"
admin = "127.0.0.1:8443"

[tls]
cert = "/etc/rustmail/tls/fullchain.pem"
key  = "/etc/rustmail/tls/privkey.pem"

[limits]
max_message_size = 52428800      # 50 MiB（SIZE 广告上限）
max_recipients = 100
max_connections = 2048
idle_timeout_secs = 1800
read_timeout_secs = 300
per_connection_memory_kib = 256  # 单连接内存上限（超限断连）

[memory]
soft_limit_mib = 100             # 超过后拒绝新连接（451/NO/BYE）
hard_limit_mib = 140             # 超过后主动断最旧空闲连接

[storage]
index_flush_interval_ms = 1000
uidvalidity_keep_days = 30       # QRESYNC 墓碑保留
quota_default_mib = 1024

[queue]
retry_intervals_secs = [30, 1800, 3600]   # 3 次重试后判永久失败
max_queue_items = 100000
max_bounce_depth = 1

[mailauth]
enabled = true                 # SPF/DKIM/DMARC 校验 + 出站 DKIM 签名
spf_enforce = true             # false 只记录
dmarc_enforce = false          # MVP 只记录
max_verify_bytes = 26214400    # 超过则跳过验签/签名（验签需整封入内存，故有字节上限）
# [[mailauth.dkim_keys]] domain=... selector=... private_key_path=...

[notify]
enabled = true                 # 入站拒收通知：被拒邮件在收件人 INBOX 留一封 postmaster@ 通知
max_per_hour = 10              # 每个收件人每小时上限；0 = 不限
cooldown_secs = 60             # 同一 (对端 IP, MAIL FROM, 原因) 去重窗口
notify_admin = false           # 没有可用收件人时是否通知兜底账号
admin_account = "postmaster"   # 兜底账号（local-part）；生产无 postmaster 时可设 "admin"
notify_temp_failures = false   # 4xx 是否也通知（默认关闭，避免与 DSN delayed 重复）
# 触发矩阵/限流/防环/日志指引：docs/architecture/notifications.md

[auth]
argon2_memory_kib = 19456       # OWASP 2024 推荐（argon2id, m=19MiB, t=2, p=1）
argon2_iterations = 2
argon2_parallelism = 1
legacy_bcrypt = true     # 兼容校验已有的 bcrypt 哈希，首次登录后自动升级
```

## 6. 可观测性

- **日志**：JSON 行（`tracing`），字段固定：`ts, level, target, conn_id, peer_ip, user, session, cmd, code, latency_us, msg`。
  与 fail2ban 的接口：认证失败固定输出 `event=auth_failure user=<u> peer_ip=<ip>`。
- **指标**（Prometheus）：`smtp_sessions_total`, `smtp_messages_total{result}`, `smtp_queue_depth`, `smtp_delivery_latency_seconds`,
  `imap_connections`, `imap_commands_total{cmd}`, `store_bytes`, `memory_accounted_bytes`, `tls_handshake_total{result}`,
  `notify_total{result}`, `notify_suppressed_total{reason}`（入站拒收通知，见 `notifications.md`），
  以及面板认证防护计数器 `rustmail_web_auth_stale_password_total`（旧密码命中）、
  `rustmail_web_auth_ip_limited_total`（per-IP 令牌桶 429）、`rustmail_web_auth_busy_total`
  （并发闸门 503）（2026-12-03 审计 A-1 / A-3，见 `security.md` §2.3）。
- **审计**：登录、改密、配额变更、域名变更、DKIM 轮换、队列人工操作 → `audit.log`（append-only，含操作者与来源 IP）。

## 7. 优雅退出

`SIGTERM`：停止 accept → 现有连接完成当前命令后关闭（IMAP 发 `* BYE`）→ 队列 worker 把 in-flight 消息写回 deferred → 刷索引 → 退出（超时 30s 强杀）。
`SIGHUP`：热加载 TLS 证书并重新生成 MTA-STS 策略文件（证书续期用）；**不重读 `config.toml`**，其余配置改动需要 `systemctl restart rustmail`。
