# 更新日志

本文件记录用户可见的变更。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [0.2.0] — 2026-12-19

安全收口 + 部署/运维开箱 + 文档可信度。审计剩余 6 个中危全部修复，新增 Docker、aarch64
发布包、备份脚本、监控告警与审计报告刷新。

### 安全

- **993 隐式 TLS 标记（审计 M-1）**：IMAPS 会话建立即标记 `tls_active=true`，不再宣告
  `STARTTLS`，收到 `STARTTLS` 回 `BAD`、不再接受二层 TLS；`AUTH=PLAIN` 能力正常；
  143 明文会话仍可升级；POP3S 行为核对并补测试。
- **per-IP 连接上限（审计 M-2）**：新增 `[limits] max_connections_per_ip`（默认 64，
  范围 `1..=max_connections`），SMTP/IMAP/POP3 各监听器独立计数；超限时 SMTP 回
  `421 4.7.0`、IMAP `* BYE`、POP3 `-ERR`，993/995 在握手前关闭；连接结束/失败/panic
  由 RAII 释放；其它 IP 不受影响。
- **RCPT 枚举缓解（审计 M-3）**：新增 `[limits] rcpt_probe_threshold`（默认 10）与
  `rcpt_probe_window_secs`（默认 300）；同 IP 窗口内未知本地收件人达到阈值后，窗口剩余
  时间该 IP 的 RCPT 统一回 `450 4.7.1`，窗口滚动自动恢复；阈值内语义不变；输出
  `event=rcpt_probe` 日志。慢速/分布式探测仍可区分账号，属已知残留风险。
- **spool 磁盘上限（审计 M-8/B-7）**：新增 `[limits] max_spool_mib`（默认 2048，范围
  `1..=65536`）；入站 DATA 逐块记账、RCPT 预检、入队前复核、出站队列与过滤器转发副本
  共用预算；超限回 `452 4.3.1` 临时失败；队列释放后自动恢复。
- **认证提交 `From` 校验（审计 M-9）**：认证会话提交时，若头 `From` 的域是本地平台域
  （`server.domains` + 账号 active BYOD 域），该地址必须属于当前账号（主地址/多域地址、
  `allows_sender`、别名、附加登录名、active BYOD），否则 `550 5.7.1`；畸形/缺失/重复
  `From` 回 `550 5.6.0`；外部域 `From` 不拦截；未认证 25 入站行为不变。
- **systemd 沙箱收紧（审计 M-12）**：新增 `ProtectKernelLogs`、`RestrictRealtime`、
  `RemoveIPC`、`ProtectProc=invisible`、`ProcSubset=pid`、`SystemCallFilter=~@privileged
  @resources`、`SystemCallErrorNumber=EPERM`；`systemd-analyze security` 评分 2.1 → 1.4；
  `PrivateUsers` 因低端口绑定实测不可用而刻意不启用（文档写明理由）。单元
  `Documentation=` 改为文档站 URL（L-13）。

### 部署与运维

- **Docker 镜像 + compose**：多阶段 `Dockerfile`（运行时 128MB、非 root、tini、
  `CAP_NET_BIND_SERVICE`、`/api/health` 健康检查）；`docker-compose.yml` 含 rustmail +
  nginx 面板 sidecar（443，内部 8443 不直出）；`docker/entrypoint.sh` 提供 `init` 首次
  初始化（配置、自签/导入证书、每域 DKIM、管理员、DNS 清单），随机密码只打印一次或写入
  `0600` 文件；`.github/workflows/docker.yml` 推送 `ghcr.io/awin-g/rustmail`
  （amd64 + arm64）；新增 [Docker 部署](docs/deployment/docker.md)。
- **aarch64 支持**：`deploy/build-for-prod.sh --arch aarch64`（zig 交叉编译到
  glibc 2.31 目标，最高符号 `GLIBC_2.30`）；发布流水线改为 x86_64 + aarch64 matrix，
  产物为 `rustmail-<ver>-<arch>-linux-gnu.tar.gz` 并合并 `SHA256SUMS`；`install.sh`
  按 `uname -m` 自动选包；qemu 下验证 `--version`/`--check-config`/`user add`。
- **备份与恢复**：`deploy/backup.sh`（SQLite 在线 `.backup` + `integrity_check`、校验、
  轮转、`--verify`、`--restore` 带失败回滚保留旧目录、`--dry-run`、`--include-spool`）+
  `rustmail-backup.service` / `.timer`（每日 03:30）；文档补充脚本用法、异机恢复与加密建议。
- **监控与告警**：`deploy/monitoring/` 提供 26 条 Prometheus 告警规则（覆盖实例存活、
  内存水位、连接数、队列、投递成功率/延迟、面板认证限速、磁盘、TLS 证书）、21 面板
  Grafana 仪表盘与部署说明；`deploy/check-mail-ports.sh` 巡检 25/465/587/993/995 的
  监听、TLS 握手与证书剩余天数。
- **依赖与 CI**：cargo 小版本组升级（serde/tokio/rustls 0.23.49/rcgen/psl/regex）并适配
  rustls 弃用的 `builder()`（改用 `builder_with_provider(aws-lc-rs)` +
  `with_safe_default_protocol_versions()`，TLS 策略与校验语义不变）；`sha2` 0.10.9 → 0.11.3；
  GitHub Actions 升级（checkout@v7、setup-node@v7、setup-python@v7、
  upload-pages-artifact@v5、deploy-pages@v5），保留 `dtolnay/rust-toolchain@1.100.0`
  作为 MSRV 门槛；Dependabot 忽略该工具链的自动升级；前端 svelte 5.61.0 / vite 8.4.3 /
  vite-plugin-svelte 7.3.3。

### 文档与可信度

- **安全审计报告重写**：`docs/operations/security-audit.md` 改为「当前状态（0.2.0）+
  2026-12-02 历史快照」；此前已修的 H-5、A-1…A-6、B-1/B-2/B-8、C-1、D-1 更正为已修复；
  仍存在的运维/策略项与低危项如实列出；M-1/M-2/M-3/M-8/M-9/M-12 标为 0.2.0 修复。
- **`SECURITY.md`**：移除示例邮箱占位；主渠道改为 GitHub Security Advisories（私密
  漏洞报告）；支持版本与响应时限保留。
- **英文 README**（`README.en.md`）与中文 README 语言切换；新增
  [与其他邮件服务器对比](docs/getting-started/comparison.md) 与
  [路线图](ROADMAP.md)；新增 Docker / 备份 / 监控入口；README 徽章更新为 2,030 测试、
  linux x86_64 | aarch64。
- **新增/更新文档**：Docker 部署、备份恢复、可观测性告警、aarch64 交叉构建、
  一键安装（架构自动选包）、配置参考（4 个新 `[limits]` 字段）、协议文档
  （993 能力、RCPT 探测限速、From 校验、spool 上限）、安全架构说明。

### 修复

- `locks_after_five_failures_in_window` 与 `stale_password` 的锁定时长断言改为用最后一次
  尝试前后的时间戳夹逼，慢机器/CI 上不再因 20 次失败耗时 >2s 误报。
- `deploy/install.sh` 内嵌的 systemd 单元模板与 `deploy/rustmail.service` 同步
  （新的沙箱硬化项）。

### 升级说明

- **新增配置字段均有默认值**，旧配置可直接被 0.2.0 读取；建议把新字段显式写入
  `config.toml`（见 [配置参考](docs/deployment/configuration.md) §5）。
- **行为变化**：993 上发送 `STARTTLS` 现在返回 `BAD`（客户端不应在隐式 TLS 端口发
  STARTTLS）；认证提交的本域 `From` 必须属于当前账号；同一 IP 窗口内 >10 个未知收件人
  会触发 5 分钟 `450 4.7.1`；spool 默认上限 2 GiB（大流量场景可上调 `max_spool_mib`）；
  每 IP 每监听器默认最多 64 连接（可调 `max_connections_per_ip`）。
- **systemd 单元更新**：建议同步新的 `deploy/rustmail.service` 并 `daemon-reload`；
  旧单元仍可运行，但不会带新的沙箱项。
- 数据格式、邮箱布局、`rustmail.db` / `admin.db` schema 无破坏性变更；升级/回滚步骤见
  [升级教程](docs/tutorials/upgrade.md)。
- aarch64 首次提供官方发布包；`install.sh` 会自动选择架构。

## [0.1.2] — 2026-12-18

部署体验与文档站更新。

### 新增

- **交互式一键安装脚本** `deploy/install.sh`：9 步向导（环境检查 → 域名 → TLS →
  管理员 → 路径 → 二进制 → 配置 → DKIM → systemd/nginx + 自检），每步五段式说明、
  非法输入重问、系统修改前确认；支持 `--dry-run` / `--yes` / `--non-interactive` /
  `--prefix`（免 root 测试）/ `--repair` / `--overwrite` / `--uninstall [--purge]`。
  结束时打印 **DNS 配置清单**（A / MX / SPF / DKIM / DMARC + 可选 MTA-STS/TLS-RPT）、
  PTR 与 25 端口提示、`dig` 验证命令与客户端参数。
- **文档站改版**：GitHub Pages 落地页重做（暗色 Hero、内存圆环仪表盘、终端演示、
  动效），新增「教程」区 5 篇（VPS 部署、客户端、BYOD、API 自动化、升级回滚）、
  `deployment/one-click` 一键安装文档。
- 发布包开始附带 `deploy/install.sh`（0755）；发布打包对缺失的部署模板容错。

### 修复

- `append_during_mailbox_rename_stays_consistent` 并发用例在慢机器/CI 上因调度抖动
  误报：改为调度无关断言（并发期 acked > 0 + 改名后 20 次连续 APPEND 必成功）。
- 安装脚本在最小化系统上的三个真实问题：缺 `openssl` 时在 DKIM 步骤才失败、
  缺 `sudo` 时创建管理员失败、独立运行（无仓库模板）时找不到模板。

### 升级说明

- 从 0.1.1 升级：替换二进制与配置（新增部署模板时按需更新 systemd 单元 / nginx 模板），
  计划任务与数据目录不变。详见 `docs/tutorials/upgrade.md`。

## [0.1.1] — 2026-12-10

安全修复版本，建议所有 0.1.0 用户升级。

### 安全

- 升级 `serde_json` 1.0.154 → 1.0.157，修复两个 RustSec 公告：
  - **RUSTSEC-2026-0649**：从 `Map` 反序列化 `RawValue` 时跳过 JSON 校验，可注入额外字段；
  - **RUSTSEC-2026-0650**：解析不可信输入可能造成栈溢出。
- `cargo audit` / `cargo deny check` 恢复为零漏洞；CI 新增每周 RustSec 扫描。

## [Unreleased]

### 工程化

- 默认分支改为 `main`；CI 拆分为 fmt / clippy / test / rustdoc / MSRV / cargo-deny / 前端 /
  文档站 / 部署模板独立任务。
- 新增 tag 触发的发布流水线：构建内嵌前端、zig 交叉编译 glibc 2.31 产物、打包并校验
  `SHA256SUMS` 后发布 GitHub Release（流程见 `RELEASING.md`）。
- 新增每周 RustSec 与依赖策略扫描、Dependabot 分组更新、cargo-deny 配置、
  `rust-toolchain.toml` / `rustfmt.toml` / `clippy.toml` / `.editorconfig`。
- 新增 MkDocs Material 文档站（`mkdocs.yml`，部署到 GitHub Pages）与 `make` 常用命令。
- 补齐开源仓库社区文件：CODE_OF_CONDUCT、SUPPORT、issue 表单、release 归类；
  README 增补贡献/支持/发布入口，测试规模更新为 1,963。
- 依赖安全：`rsa` 升级到 0.10（修复 RUSTSEC-2023-0071 Marvin 时序问题），
  `ed25519-dalek` 升级到 3.0（curve25519-dalek 5.1，修复 RUSTSEC-2026-0620），
  PEM 解析从无人维护的 `rustls-pemfile` 迁移到 `rustls-pki-types`；
  `cargo audit` 与 `cargo deny check` 均为 0 漏洞。

## [0.1.0] — 2026-12-02

首个公开版本。单进程提供 SMTP / IMAP / POP3、邮件认证、规则过滤器、管理面板与 REST API。

### 新增 · 协议

- **SMTP 入站（25）**：ESMTP 全套扩展、`BDAT`/chunking、8BITMIME、SMTPUTF8 协商、
  行长与 CRLF 严格规范化、`Received` 头注入、连接/发送/收件人限流。
- **SMTP 提交（587 STARTTLS + AUTH / 465 隐式 TLS）**：`PLAIN`/`LOGIN` 认证，
  25 端口永不通告 `AUTH`。
- **出站投递**：MX 解析（含 null MX、隐式 MX）、并发投递（两级令牌 + 有界并发）、
  队列重试（默认 30s / 30min / 1h，3 次后判永久失败）、TLS 强制策略、`5.4.4` 永久失败分类。
- **DSN**：RFC 3461 延迟警告（`Action: delayed`）与退信（空发件人）；
  双退信抑制与回环检测，自投递短路到本地存储，避免自环。
- **IMAP 4rev1**：完整命令集 + `IDLE`、`LITERAL+`、`MOVE`、`UNSELECT`、`NAMESPACE`、
  `SPECIAL-USE`、`UIDPLUS`、`CONDSTORE`、`QRESYNC`、`COMPRESS`、`SORT`、`THREAD`、`QUOTA`、
  `ENABLE`、`ID`；untagged 应答安全点与跨会话增量同步。
- **POP3**：RFC 1939 全套 + `STLS`、`UIDL`、`TOP`、`RESP-CODES`；与 IMAP 的互操作锁。
- **别名路由**：`alias add/catchall/remove/list`，RCPT 阶段解析，catch-all 按域兜底。

### 新增 · 存储与账号

- **Maildir 兼容布局** + 自有 SQLite 索引（UID/UIDVALIDITY、flags、modseq、墓碑），
  可被 mbsync / notmuch / rsync 等工具直接读取。
- **崩溃安全**：落盘后才 ack；`kill -9` / 断电 / OOM 后索引自愈，消息内容永不重写。
- **fsync 策略可配**：`always`（每封两次 fsync）或 `batched`（并发 APPEND 组提交）。
- **账号库**：argon2id 口令哈希、bcrypt 兼容校验并自动升级、密码历史（旧密码重试不计失败、
  不锁号）、账号级锁定阈值与窗口可配（默认 20 次 / 15 分钟）、多登录名（主名 + 附加名，共用一个收件箱）。
- **默认邮箱幂等补建**：`rustmail user repair-mailboxes`，导入账号补 `Junk` 等特殊邮箱。

### 新增 · 邮件认证与策略

- **入站校验**：SPF（RFC 7208）、DKIM 验签（RFC 6376）、DMARC（RFC 7489），
  结果写入 `Authentication-Results` / `Received-SPF`；`spf_enforce` / `dmarc_enforce` 可分别控制是否拒信。
- **出站签名**：多域多 selector DKIM 私钥，按配置顺序匹配；私钥只存路径，不进入日志与管理 API。
- **MTA-STS**（RFC 8461）：策略生成与磁盘发布（`/var/lib/rustmail/mta-sts/mta-sts.txt`）、
  policy id、出站 TXT/HTTPS 拉取与 `enforce` 下不降级。
- **入站拒收通知**：被拒邮件在收件人 INBOX 留一封 `postmaster@` 纯文本通知，
  带每人每小时上限与 `(对端 IP, MAIL FROM, 原因)` 去重窗口。

### 新增 · 过滤器

- 规则引擎：字段 `from/to/subject/header/size/body/attachment-name` ×
  操作符 `contains/equals/starts_with/regex/gt/lt` × 动作
  `move/copy/mark-read/tag/discard/forward/redirect/keep`，`priority` 0–1000。
- **管理员全局规则**：对所有账号生效、用户不可见不可禁用；执行顺序"全局 → 用户"，
  `discard`/`redirect` 短路、`forward` 不短路。
- 单封正文扫描上限、匹配超时、规则数/正则程序数上限全部可配；匹配失败 fail-open。

### 新增 · 管理面板与 API

- **Svelte 5 + Vite** 前端，产物 `include_dir!` 编译进二进制（部署不需要 Node、无外部 CDN）。
- **双角色面板**：管理员（概览 KPI / 用户 / 域名 / 别名 / 队列 / 审计 / 过滤器 / 全局规则）
  与普通账号（我的邮箱：改密、配额、客户端配置、DNS 指引、登录名、我的过滤器、垃圾邮件模板）。
- **REST API**：`/api/login`、`/api/me*`、`/api/users*`、`/api/aliases*`、`/api/filters*`、
  `/api/admin/filters/global*`、`/api/stats*`、`/api/queue*`、`/api/audit*`、`/api/health`、`/metrics`。
- **会话安全**：Cookie 会话（`HttpOnly` + `SameSite=Strict`）、`X-CSRF-Token`、
  `Origin`/`Sec-Fetch-Site` 同源校验；CSP 无 `unsafe-inline` 脚本。

### 新增 · 运维

- **systemd 单元**：非 root + `CAP_NET_BIND_SERVICE`，`ProtectSystem=strict`、
  系统调用过滤、`MemoryMax=200M`、`MALLOC_ARENA_MAX=2`。
- **glibc 兼容构建**：`deploy/build-for-prod.sh`（zig cc → `x86_64-linux-gnu.2.31`，
  产物自动校验 GLIBC 符号上限）。
- **nginx 只做 web**：面板反代、`/metrics` 白名单、MTA-STS 静态发布；邮件端口 TLS 在进程内终结。
- **fail2ban 规则**：认证失败日志过滤 + jail（第 3 次失败先于账号锁定封 IP）。
- **CLI**：`user add/passwd/delete/list/import/repair-mailboxes/login-name`、
  `alias add/catchall/remove/list`、`--check-config` / `--check-paths`。

### 性能

- IMAP 跨会话同步改为事件合并 + 安全点增量重同步：10 会话共用 INBOX 并发 `APPEND`
  ≈205 → ≈2,080 封/s（约 10×）。
- `APPEND` 三段式缩小写锁临界区：同用户并发 ≈5.7×。
- fsync 组提交（`batched`）：机械盘上并发 `APPEND` 显著提升。
- UID 分配与索引插入合并为单事务，消除半个 UID 可见窗口。
- 改用 mimalloc + 限制 blocking 线程池（每线程 glibc arena 会放大 RSS）。
- DNS 查询超时可配（默认 2 s），避免慢 DNS 阻塞接收路径。

### 修复

- 修复 `RENAME` / `DELETE` 与并发 `APPEND` 的竞态（此前会静默失败）。
- IMAP 分帧错误映射为 tagged `BAD` 并可安全重同步（不再一律 `BYE` 断连）。
- `BODYSTRUCTURE` 单 part 扩展字段顺序符合 RFC 3501 §7.4.2。
- `MAIL FROM` / `RCPT TO` 宽容解析（冒号后空格、无角括号地址）。
- 兼容客户端用 `user@domain` 形式作为登录名。
- 账号锁定阈值 5 → 20，避免客户端自动重试或分布式扫描误锁。
- 管理面板 4 项越权/信息泄露问题（来源 IP、`X-Forwarded-For` 伪造、跨 jail 封禁互相删除）。

### 文档

- 新增完整的部署手册、配置参考、REST API 契约、协议合规矩阵与架构决策记录（见 `docs/`）。
- 性能基准报告与安全审计报告公开（`docs/operations/`）。
