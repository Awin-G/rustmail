# 配置参考

本页逐段列出 `/etc/rustmail/config.toml` 的全部字段、类型、默认值、是否必填与校验规则，并说明校验命令、热加载范围与文件权限。默认值来自 `crates/rustmail-core/src/config.rs` 的 `impl Default`，范围来自同文件的 `validate()`；示例文件见 `deploy/config.example.toml`。

## 1. 加载与校验流程

服务启动与 `user` / `alias` 子命令都会执行同一套流程：

```text
读取文件 → TOML 解析（deny_unknown_fields） → normalize（域名小写去重等）
        → validate（数值范围与段间约束） → 失败即退出
```

关键事实：

- 顶层 13 个段：`[server] [listen] [tls] [limits] [memory] [storage] [queue] [auth] [mailauth] [mta_sts] [filters] [notify] [byod]`；
- `[server] [listen] [tls]` **没有** `#[serde(default)]`，三段必填、字段缺一即解析失败；其余 10 段可整段省略，取默认值；
- **所有**结构体都带 `deny_unknown_fields`：键名拼错、多写一个未知段都会直接报解析错误，而不是被静默忽略；
- `normalize` 会规范主机名与域名（小写、去重）、把 `notify.admin_account` 转小写、去掉 `byod.verify_txt_prefix` 首尾空白、规范化 DKIM 域名；
- 非法的 `server.domains` 条目会在 normalize 阶段被丢弃，如果全部被丢弃会导致"domains 不能为空"的报错——域名写错时优先检查这里。

## 2. `[server]`（必填）

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `hostname` | string | — | 是 | 对外主机名，用于 EHLO 与 `Received`；非空且为合法域名，保存时转小写 |
| `domains` | string[] | — | 是 | 本地投递域；非空；每项必须是合法域名，规范化小写并去重 |
| `data_dir` | path | — | 是 | 用户库与管理库所在目录（`rustmail.db`、`admin.db`） |
| `maildir_base` | path | — | 是 | Maildir 根目录，用户邮件在 `<maildir_base>/<user>/Maildir` |
| `spool_dir` | path | — | 是 | 出站队列目录（deferred/active/failed） |

```toml
[server]
hostname = "mail.example.com"
domains = ["example.com", "mail.example.com"]
data_dir = "/var/lib/rustmail"
maildir_base = "/var/mail"
spool_dir = "/var/spool/rustmail"
```

## 3. `[listen]`（必填）

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `smtp` | SocketAddr | — | 是 | 入站 MTA，示例 `0.0.0.0:25` |
| `submission` | SocketAddr | — | 是 | STARTTLS 提交，示例 `0.0.0.0:587` |
| `submissions` | SocketAddr | — | 是 | 隐式 TLS 提交，示例 `0.0.0.0:465` |
| `imaps` | SocketAddr | — | 是 | IMAPS，示例 `0.0.0.0:993` |
| `pop3s` | SocketAddr | — | 是 | POP3S，示例 `0.0.0.0:995` |
| `admin` | SocketAddr | — | 是 | 管理 API；**必须回环**，否则配置校验失败（安全设计 §1） |

```toml
[listen]
smtp = "0.0.0.0:25"
submission = "0.0.0.0:587"
submissions = "0.0.0.0:465"
imaps = "0.0.0.0:993"
pop3s = "0.0.0.0:995"
admin = "127.0.0.1:8443"
```

## 4. `[tls]`（必填）

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `cert` | path | — | 是 | 证书链 PEM（含中间证书）；不得为空 |
| `key` | path | — | 是 | 私钥 PEM；不得为空；建议 `0600` |

```toml
[tls]
cert = "/etc/rustmail/tls/fullchain.pem"
key = "/etc/rustmail/tls/privkey.pem"
```

两个字段只在 `--check-config --check-paths` 时检查文件是否存在；服务启动时会真正加载，加载失败即启动失败。SAN 要求与续期见 [tls.md](tls.md)。

## 5. `[limits]`

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `max_message_size` | u64 | `52428800` | 否 | 单封上限（50 MiB），范围 1..=104857600（100 MiB） |
| `max_recipients` | usize | `100` | 否 | 单次事务收件人数上限，范围 1..=1000 |
| `max_connections` | usize | `2048` | 否 | 全局连接数上限，不得为 0 |
| `max_connections_per_ip` | usize | `64` | 否 | 每个来源 IP 的同时连接上限，范围 1..=`max_connections`；SMTP/IMAP/POP3 各监听器**独立计数**。超限连接：SMTP 25/587 与 465（TLS 流上）回 `421 4.7.0` 后关闭；IMAP 明文回 `* BYE`、POP3 明文回 `-ERR`；IMAP 993 / POP3 995 在 TLS 握手前直接关闭 TCP（握手前无法发明文协议错误）。连接结束（含握手失败/panic）即释放计数。用于防止单个 IP 占满全局连接（安全审计 M-2，行为见 [smtp-core.md](../protocols/smtp-core.md) §11.1、[imap-core.md](../protocols/imap-core.md) §12.4、[pop3.md](../protocols/pop3.md) §10） |
| `rcpt_probe_threshold` | u32 | `10` | 否 | 同一来源 IP（25 入站为主；带来源 IP 的提交会话同样计数）在一个窗口内允许的**未知本地收件人** RCPT 次数，范围 1..=1000。超过后该 IP 在窗口剩余时间内的 RCPT 一律临时拒绝（`450 4.7.1 Too many unknown recipients`），日志 `event=rcpt_probe`；窗口滚动后自动恢复。未知收件人本身仍是 `550 5.1.1`（安全审计 M-3，见 [smtp-core.md](../protocols/smtp-core.md) §4.2、[security.md](../architecture/security.md) §3.1） |
| `rcpt_probe_window_secs` | u64 | `300` | 否 | RCPT 探测计数窗口（秒），范围 1..=86400 |
| `max_spool_mib` | u64 | `2048` | 否 | spool（出站队列 `queue/`/`deferred/`/`active/`/`failed/` + DATA 临时文件 `tmp/`）磁盘占用上限（MiB），范围 1..=65536。入队前与 DATA 阶段检查；超限时 `RCPT`/`DATA` 回 `452 4.3.1` 临时失败（对端稍后重试），防止队列/在途邮件写满磁盘（安全审计 M-8，见 [smtp-core.md](../protocols/smtp-core.md) §10.5、[queue.md](../architecture/queue.md)） |
| `idle_timeout_secs` | u64 | `1800` | 否 | 空闲超时（秒），无额外范围校验 |
| `read_timeout_secs` | u64 | `300` | 否 | 读超时（秒），无额外范围校验 |
| `per_connection_memory_kib` | u64 | `256` | 否 | 单连接内存预算，范围 1..=65536；同时用于推导 IMAP 内联字面量上限（默认 64 KiB / 累计 128 KiB，见 [imap-core.md](../protocols/imap-core.md) §13.2） |
| `spill_budget_mib` | u64 | `512` | 否 | 跨连接共享的外置字面量磁盘预算（MiB，1..=65536）；超过后新的 spill 请求返回 `NO [TOOBIG]`，临时文件删除后归还（见 [imap-core.md](../protocols/imap-core.md) §13.2） |
| `spill_dir` | path | `<data_dir>/spill` | 否 | spill 临时目录；必须与数据目录在同一个可写磁盘上（生产建议独立目录并限制权限 `0700`） |

```toml
[limits]
max_message_size = 52428800
max_recipients = 100
max_connections = 2048
max_connections_per_ip = 64
rcpt_probe_threshold = 10
rcpt_probe_window_secs = 300
max_spool_mib = 2048
idle_timeout_secs = 1800
read_timeout_secs = 300
per_connection_memory_kib = 256
```

`[limits]` 中与 0.2.0 安全收口相关的三项（`max_connections_per_ip`、`rcpt_probe_*`、`max_spool_mib`）都默认开启；
生产模板（`deploy/production/config.toml`）与示例保持一致。调参建议：

- 前面有反向代理/网关且已做每源连接限制时，可把 `max_connections_per_ip` 上调，但仍应 ≤ `max_connections`；
- 共享出口 IP 的办公网/校园网用户较多时，可把 `rcpt_probe_threshold` 适当提高（例如 30）或把窗口缩短；
- 磁盘余量充足且出站队列重试较久时，可把 `max_spool_mib` 调到物理盘可用空间的 50% 以内（不要超过 65536）。

## 6. `[memory]`

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `soft_limit_mib` | u64 | `100` | 否 | 超过后拒绝新连接；必须小于 `hard_limit_mib` |
| `hard_limit_mib` | u64 | `140` | 否 | 超过后断开最久空闲连接；配置校验上限 150（实现约束，不是内存上限承诺） |

```toml
[memory]
soft_limit_mib = 100
hard_limit_mib = 140
```

这两个水位是**运行时保护**：软水位先起作用（拒绝新连接），硬水位兜底（断开最久空闲连接）；`soft_limit_mib >= hard_limit_mib` 或 `hard_limit_mib > 150` 都会让配置校验失败，其中 150 是校验代码里的数值边界（实现约束），不是产品承诺的内存上限。systemd 单元另有 `MemoryMax=200M` 作为 cgroup 兜底。

实际内存取决于连接数与活跃负载，不取决于这两个水位——空载约 27 MiB、每空闲连接约 28 KiB、2000 条空闲连接约 82 MiB，容量规划公式见[内存预算](../architecture/memory-budget.md) §5。

## 7. `[storage]`

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `index_flush_interval_ms` | u64 | `1000` | 否 | 索引刷盘间隔（毫秒），无额外校验 |
| `uidvalidity_keep_days` | u32 | `30` | 否 | QRESYNC 墓碑保留天数，无额外校验 |
| `quota_default_mib` | u64 | `1024` | 否 | 新账号默认配额；`user add --quota-mib` 可覆盖 |
| `fsync_policy` | string | `"always"` | 否 | 落盘策略：`always` 或 `batched`（大小写与首尾空白被规范化） |
| `fsync_max_batch` | usize | `128` | 否 | `batched` 时单批合并上限，仅该策略下校验 1..=4096 |
| `fsync_max_delay_ms` | u64 | `5` | 否 | `batched` 时凑批最长等待，仅该策略下校验 1..=1000 |

```toml
[storage]
index_flush_interval_ms = 1000
uidvalidity_keep_days = 30
quota_default_mib = 1024
fsync_policy = "always"
fsync_max_batch = 128
fsync_max_delay_ms = 5
```

`batched` 组提交不会牺牲 ack 语义（应答仍等到持久化完成），适合机械盘；NVMe 上保持默认 `always` 即可。

## 8. `[queue]`

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `retry_intervals_secs` | u64[] | `[30, 1800, 3600]` | 否 | 重试间隔；不能为空，必须非降序（升序或相等） |
| `max_queue_items` | usize | `100000` | 否 | 队列条数上限，无额外校验 |
| `max_bounce_depth` | u8 | `1` | 否 | 退信嵌套深度上限，无额外校验 |
| `delayed_notify_after_secs` | u64 | `1800` | 否 | 临时失败多久后发 `Action: delayed` 警告；≤2592000（30 天），0 = 关闭 |
| `delayed_notify_max_per_message` | u32 | `1` | 否 | 每封原邮件最多几封延迟警告；≤10，0 = 关闭 |

```toml
[queue]
retry_intervals_secs = [30, 1800, 3600]
max_queue_items = 100000
max_bounce_depth = 1
delayed_notify_after_secs = 1800
delayed_notify_max_per_message = 1
```

## 9. `[auth]`

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `argon2_memory_kib` | u32 | `19456` | 否 | Argon2 内存参数；不得低于 8192（8 MiB） |
| `argon2_iterations` | u32 | `2` | 否 | Argon2 迭代次数，无额外校验 |
| `argon2_parallelism` | u32 | `1` | 否 | Argon2 并行度，无额外校验 |
| `legacy_bcrypt` | bool | `true` | 否 | 允许兼容校验既有 bcrypt 哈希；校验通过后按新参数升级为 Argon2 |
| `password_history_len` | u32 | `10` | 否 | 密码历史条数；≤1000，0 = 关闭历史比对 |
| `max_failed_attempts` | u32 | `20` | 否 | 账号级失败阈值，范围 1..=1000 |
| `lockout_secs` | u64 | `900` | 否 | 锁定时长（秒），范围 1..=2592000（30 天） |
| `max_login_names` | u32 | `2` | 否 | 每账号登录名总数（**含主名**），范围 1..=10 |

```toml
[auth]
argon2_memory_kib = 19456
argon2_iterations = 2
argon2_parallelism = 1
legacy_bcrypt = true
password_history_len = 10
max_failed_attempts = 20
lockout_secs = 900
max_login_names = 2
```

`password_history_len` 的作用：改密后旧密码**立即不能登录**，但客户端仍用旧密码重试时不计失败、不锁号，日志单独标记，避免手机/桌面客户端把账号锁死。语义见 `docs/architecture/security.md` §2.1。

## 10. `[mailauth]`

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `enabled` | bool | `false` | 否 | 总开关；关闭时不读密钥、不查 DNS |
| `spf_enforce` | bool | `true` | 否 | SPF `fail` 是否拒收（`550 5.7.23`）；`false` 只记录 |
| `dmarc_enforce` | bool | `false` | 否 | DMARC `p=reject` 是否拒收（`550 5.7.1`）；默认只记录 |
| `dkim_verify` | bool | `true` | 否 | 是否对入站邮件验签（结果只写头，不影响应答码） |
| `dkim_keys` | table[] | `[]` | 否 | 出站签名密钥表，按顺序取最先匹配项 |
| `max_verify_bytes` | u64 | `26214400` | 否 | 超过该字节数跳过验签/签名；启用时不得为 0，且 ≤104857600 |
| `dns_timeout_ms` | u64 | `2000` | 否 | 单次 DNS 查询超时（毫秒），范围 200..=10000 |

`[[mailauth.dkim_keys]]` 子表：

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `domain` | string | — | 是 | 签名域（`d=`），必须是 `server.domains` 中的已知域 |
| `selector` | string | — | 是 | 选择器（`s=`），对应 `<selector>._domainkey.<domain>`；1..=253 字节、无控制字符/空白 |
| `private_key_path` | path | — | 是 | PKCS#8 PEM 私钥路径；启用时文件必须存在 |

```toml
[mailauth]
enabled = false
spf_enforce = true
dmarc_enforce = false
dkim_verify = true
max_verify_bytes = 26214400
dns_timeout_ms = 2000

# 启用后再打开；每个 domain 一把密钥，domain + selector 必须唯一
# [[mailauth.dkim_keys]]
# domain = "example.com"
# selector = "default"
# private_key_path = "/etc/rustmail/dkim/example.com.default.pem"
```

注意：`enabled = false` 时整个段的域校验与私钥存在性校验都会跳过；一旦打开，私钥缺失属于启动期致命错误。DNS 记录（SPF/DKIM/DMARC）见 [dns.md](dns.md)。

## 11. `[mta_sts]`

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `enabled` | bool | `false` | 否 | 是否生成并发布策略文件 |
| `mode` | string | `"enforce"` | 否 | `enforce` / `testing` / `none`；启用时校验，大小写不敏感 |
| `max_age` | u32 | `86400` | 否 | 策略缓存秒数；启用时 1..=31557600，发布侧另要求 ≥86400 |
| `rua` | string \| null | `null` | 否 | TLS-RPT 上报地址（`mailto:` / `https:`），留空不发布 `_smtp._tls` |
| `mx` | string[] | `[]` | 否 | 允许的 MX 模式；启用时不能为空 |

```toml
[mta_sts]
enabled = true
mode = "testing"
max_age = 86400
# rua = "mailto:tlsrpt@example.com"
mx = ["mail.example.com", "*.example.com"]
```

启用后策略写入 `/var/lib/rustmail/mta-sts/mta-sts.txt`，由 nginx 以 HTTPS 提供；`_mta-sts` TXT 的 `id` 随内容变化。发布细节见 [dns.md](dns.md) 与 `docs/architecture/mta-sts.md`。

## 12. `[filters]`

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `enabled` | bool | `true` | 否 | 是否启用投递期过滤 |
| `max_body_scan_bytes` | u64 | `1048576` | 否 | 单封正文扫描上限（1 MiB）；≤268435456，0 = 不扫正文 |
| `timeout_ms` | u64 | `50` | 否 | 单条消息匹配总预算（毫秒），范围 1..=5000 |
| `max_cached_users` | usize | `16` | 否 | 规则缓存用户数，范围 1..=1024 |
| `max_rules` | usize | `128` | 否 | 单用户规则数上限，无额外校验 |
| `max_regex_programs` | usize | `32` | 否 | 单用户正则程序数上限，无额外校验 |

```toml
[filters]
enabled = true
max_body_scan_bytes = 1048576
timeout_ms = 50
max_cached_users = 16
max_rules = 128
max_regex_programs = 32
```

## 13. `[notify]`

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `enabled` | bool | `true` | 否 | 入站拒收通知总开关 |
| `max_per_hour` | u32 | `10` | 否 | 每个收件人每小时上限；≤1000，0 = 不限 |
| `cooldown_secs` | u64 | `60` | 否 | 同一 (对端 IP, 信封发件人, 原因) 去重窗口；≤86400，0 = 不去重 |
| `notify_admin` | bool | `false` | 否 | 收件箱不存在时是否投给兜底账号 |
| `notify_temp_failures` | bool | `false` | 否 | 4xx 临时拒绝是否也通知（避免与 DSN 重复） |
| `admin_account` | string | `"postmaster"` | 否 | 兜底账号 local-part；非空、≤64 字节、仅字母数字与 `. _ -`，保存时转小写 |

```toml
[notify]
enabled = true
max_per_hour = 10
cooldown_secs = 60
notify_admin = false
notify_temp_failures = false
admin_account = "postmaster"
```

若部署中没有 `postmaster` 账号，可改成已有的管理员账号（例如 `"admin"`）。通知语义见 `docs/architecture/notifications.md`。

## 14. `[byod]`

| 字段 | 类型 | 默认值 | 必填 | 说明 |
|---|---|---|---|---|
| `enabled` | bool | `false` | 否 | 用户自带域名总开关；默认关闭 |
| `max_domains_per_user` | u32 | `1` | 否 | 每账号自有域名上限，范围 1..=10（无论开关都校验） |
| `verify_txt_prefix` | string | `"_rustmail-verify"` | 否 | 验证 TXT 的主机名前缀；1..=63 字节、仅字母数字与 `_ -`（无论开关都校验） |

```toml
[byod]
enabled = false
max_domains_per_user = 1
verify_txt_prefix = "_rustmail-verify"
```

默认关闭：关闭时 `/api/me/domains*`、`/api/admin/domains*` 返回 `501 not_implemented`。启用步骤（含
`[mailauth] enabled = true` 的要求与私钥备份）见 [byod.md](byod.md)。

## 15. 校验、热加载与重启

### 15.1 校验命令

```bash
# 只校验结构与数值边界（不启动服务）
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml --check-config
# 输出示例：配置有效: hostname=mail.example.com domains=[...] 内存上限=140MiB

# 追加校验 TLS 文件存在性（两个参数必须一起用）
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml --check-config --check-paths
```

`--check-paths` 单独使用不会退出：它校验完路径后会继续启动服务，所以只做检查时务必带上 `--check-config`。

### 15.2 热加载范围

| 变更 | 生效方式 | 命令 |
|---|---|---|
| 证书/私钥文件内容 | SIGHUP 热加载，不中断连接 | `sudo systemctl reload rustmail` |
| `[mta_sts]` 策略文件 | SIGHUP 按启动时已加载的配置重新生成文件 | `sudo systemctl reload rustmail` |
| 其余任何 `config.toml` 字段（含 `[mta_sts]` 取值） | **必须重启** | `sudo systemctl restart rustmail` |
| 二进制版本 | 重启 | 见 [upgrade.md](upgrade.md) |

当前实现里 SIGHUP 只做两件事：重载证书、按现有配置重新生成 MTA-STS 策略文件（`crates/rustmail/src/main.rs` 的信号分支）。**配置文件本身不会被重新读取**，修改任何字段后都必须 `restart`。

验证证书热加载：

```bash
echo QUIT | openssl s_client -connect 127.0.0.1:993 \
  -servername mail.example.com 2>/dev/null | openssl x509 -noout -dates
```

重启会重新绑定全部监听器，短暂中断在途连接；SIGTERM 走优雅退出（最长 30 秒，IMAP 回 `* BYE`）。

### 15.3 `deny_unknown_fields` 的坑

所有段都拒绝未知键。常见的启动失败：

- 键名拼错：`max_mesage_size` → 报 unknown field（报错会指出段名与键名）；
- 段名拼错：`[mail_auth]` → 未知段，报错；
- 把可选段写成必填段的子表（例如 `[[server.domains]]`）→ 类型不匹配。

### 15.4 文件权限

```bash
sudo chown root:rustmail /etc/rustmail/config.toml
sudo chmod 0640 /etc/rustmail/config.toml
```

配置内含主机名、路径与 DKIM 私钥路径等，不应 world-readable；服务以 `rustmail` 身份读取，所以属组必须是 `rustmail`。改完权限后跑一次 §15.1 的校验，再 `restart`。

## 相关阅读

- [部署总览](index.md)
- [安装与首次启动](install.md)
- [证书与 TLS](tls.md)
- [DNS 记录](dns.md)
- [升级](upgrade.md)
- [排错](troubleshooting.md)
- [架构总览](../architecture/overview.md)
- [安全设计](../architecture/security.md)
