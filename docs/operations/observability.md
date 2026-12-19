# 监控与可观测性

rustmail 自带三类可观测输出：**Prometheus 指标**、**结构化日志**、**审计日志**。不需要额外
sidecar，也不需要外部 APM。

## 1. 指标

- 端点：`GET /metrics`（别名 `GET /api/metrics`），Prometheus 文本格式；
- **只允许回环客户端访问**，经 nginx 反代时用 `allow 127.0.0.1; deny all;` 限制
  （见[反向代理](../deployment/reverse-proxy.md)）；
- 完整指标名、类型与标签见[统计接口](../api/stats.md#4)。

抓取配置示例：

```yaml
scrape_configs:
  - job_name: rustmail
    static_configs:
      - targets: ["127.0.0.1:8443"]
    metrics_path: /metrics
    scheme: http
```

跨机抓取时不要直接把 8443 暴露到公网：用 nginx 白名单 vhost，或在抓取侧走 SSH 隧道。

### 建议的告警

| 告警 | 表达式（示意） | 含义 |
|---|---|---|
| 内存高于预期 | `rustmail_memory_rss_bytes > 120*1024*1024` | 高于「空载 27 MB + 2000 连接 82 MB + 活跃余量」的常见区间；先看连接数、并发认证与队列（[容量规划](../architecture/memory-budget.md)） |
| 队列积压 | `rustmail_queue_depth > 500` | 出站受阻（对端封禁、DNS、TLS 失败） |
| 投递成功率下滑 | `rustmail_delivery_success_rate < 0.9` | 看 `rustmail_delivery_failure_total` 与日志 |
| 延迟恶化 | `rustmail_delivery_latency_seconds{quantile="0.95"} > 30` | 对端或网络问题 |
| 空闲连接堆积 | `rustmail_connections{type="smtp_idle"} > 200` | 可能被慢速攻击，检查读超时与限流 |
| 进程重启 | `time() - rustmail_uptime_seconds < 300` 连续触发 | 崩溃循环，查 journald |
| 采集停滞 | `time() - rustmail_scrape_timestamp_seconds > 120` | 进程卡死或抓取目标掉线 |

> 上表是早期示意；可直接落地的 26 条规则、Grafana 仪表盘、blackbox/node_exporter 与
> Alertmanager 配置见 §5 与 `deploy/monitoring/`。其中"认证失败"只有面板侧
> `rustmail_web_auth_*` 指标，协议侧认证失败没有 Prometheus 计数器（见 §5.4）。

## 2. 结构化日志

- 输出到 journald（`StandardOutput=journal`，`SyslogIdentifier=rustmail`），JSON 行；
- 固定字段：`ts`、`level`、`target`、`conn_id`、`peer_ip`、`user`、`session`、`cmd`、`code`、
  `latency_us`、`msg`；
- 日志级别用环境变量 `RUSTMAIL_LOG`（默认 `info`；排查时可临时 `debug`）。

常用查询：

```bash
journalctl -u rustmail -f                                   # 实时
journalctl -u rustmail --since "10 min ago" -o cat | jq .   # JSON 展开
journalctl -u rustmail -o cat | grep 'event=auth_failure'   # 认证失败（fail2ban 依据）
journalctl -u rustmail -o cat | grep '"level":"ERROR"' | tail -50
```

轮转与保留策略见[防火墙与日志](../deployment/firewall.md#4-journald)。

## 3. 审计日志

管理员与账号自助的高风险操作会写审计事件：登录成功/失败、登出、用户增删改与改密、
域名/别名变更、队列重投与删除、登录名增删、过滤器（含全局规则）增删改。

- 查询：`GET /api/audit?actor&action&result&since&until&page&per_page`（见[审计接口](../api/audit.md)）；
- 每条含 `actor`、`action`、`target`、`peer_ip`、`result`、`detail`、时间；
- 审计写入失败**不影响**业务响应（只记 warn），因此它不承担"计费级"强一致职责。

## 4. 进程与主机层面

| 项 | 命令 |
|---|---|
| 是否在跑、重启次数 | `systemctl status rustmail` |
| 端口监听 | `ss -ltnp \| grep rustmail` |
| 内存/线程 | `systemd-cgtop -m` 或 `cat /proc/$(pidof rustmail)/status` |
| 启动期配置校验 | `rustmail --check-config --config /etc/rustmail/config.toml` |
| 沙箱评分 | `systemd-analyze security rustmail` |

## 5. 告警规则与仪表盘

监控资源包在 `deploy/monitoring/`，配套说明见
[`deploy/monitoring/README.md`](../../deploy/monitoring/README.md)：

| 文件 | 说明 |
|---|---|
| `prometheus-rustmail.rules.yml` | 26 条告警规则，每条带 `severity`、`summary`、`description`、`runbook` |
| `grafana-dashboard.json` | 可导入的 Grafana 仪表盘（21 个面板，`uid=rustmail-overview`） |
| `README.md` | 抓取拓扑、Prometheus/blackbox/node_exporter/Alertmanager 配置、验证与限制 |
| `deploy/check-mail-ports.sh` | 可选：25/465/587/993/995 监听 + TLS 握手 + 证书天数（STARTTLS 补充） |

### 5.1 抓取与访问方式

`/metrics` 只允许回环（`GET /metrics` 或 `/api/metrics`；`ClientIp.is_loopback()`），且
`X-Forwarded-For` 只在直连对端是回环时才被信任。因此：

- **本机 Prometheus**（推荐）：直接抓 `http://127.0.0.1:8443/metrics`；
- **跨机**：用 SSH 隧道把远端 `127.0.0.1:8443` 映射到监控机回环，或在邮件主机跑
  Prometheus Agent；**不要**直接把 8443 暴露到公网；
- **经 nginx 白名单**：模板 `deploy/nginx-web.conf` 的 `/metrics` 只放行回环；只加
  `allow <监控机IP>` 并不会让应用放行（应用从 XFF 看到的是非回环 IP，仍返回 403）。若确实
  必须经 nginx 跨机抓，只能在 `/metrics` 这个 location 里同时做源 IP 白名单 + 把
  `X-Forwarded-For` 覆盖为 `127.0.0.1`（访问控制由 nginx 承担），并保留 TLS/网络 ACL；
  示例见 `deploy/monitoring/README.md` §1.2。不要把白名单配成 `allow all`。

目标 job 命名与规则对应：`job="rustmail"`（/metrics）、`job="node"`（node_exporter）、
`job="blackbox-tls"` / `"blackbox-https"` / `"blackbox-http"`（blackbox_exporter）。

### 5.2 告警规则清单与处置

完整表达与阈值见 `deploy/monitoring/prometheus-rustmail.rules.yml`；每条规则的 `runbook`
指向在线文档。下表是离线速查：

| 告警（级别） | 触发（概览） | 处置 / runbook |
|---|---|---|
| `RustmailInstanceDown`（critical） | `up{job="rustmail"} == 0` 持续 2m | 查进程/8443/`/metrics` 403：[troubleshooting §2](../deployment/troubleshooting.md#2) |
| `RustmailMetricsUnreachable`（warning） | `probe_success{job="blackbox-http"} == 0` 持续 3m | 独立探测 `/metrics` 非 2xx（含 403）：[§12](../deployment/troubleshooting.md#12-502-401-403-metrics-403) |
| `RustmailMetricsStale`（warning） | `time() - rustmail_scrape_timestamp_seconds > 300` 且 `up==1`，持续 5m | 采样停滞/事件循环卡住/时钟异常：[§12](../deployment/troubleshooting.md#12-502-401-403-metrics-403) |
| `RustmailProcessRestarted`（warning） | `time() - rustmail_uptime_seconds < 300` 持续 2m | 计划重启可忽略；反复触发查崩溃循环：[§2](../deployment/troubleshooting.md#2) |
| `RustmailMemoryRssNearSoft`（warning） | RSS > 85% `rustmail_memory_soft_limit_bytes` 持续 10m | 看连接/队列/泄漏，核对内存预算：[§11](../deployment/troubleshooting.md#11-limit) |
| `RustmailMemoryRssNearHard`（critical） | RSS > 90% `rustmail_memory_hard_limit_bytes` 持续 5m | 接近硬水位/OOM，立即处置：[§11](../deployment/troubleshooting.md#11-limit) |
| `RustmailMemoryAccountedHigh`（warning） | 记账内存 > 80% soft_limit 持续 10m | 连接缓冲过高，结合连接数判断：[§11](../deployment/troubleshooting.md#11-limit) |
| `RustmailConnectionsNearLimit`（warning） | 总连接 ≥900 持续 10m（生产参考 `max_connections=1024` 的 ~90%；示例配置 2048 对应 1800） | 看协议分布/来源，限流或调大配置（同步改阈值）：[§11](../deployment/troubleshooting.md#11-limit) |
| `RustmailSmtpIdleHigh`（warning） | `rustmail_connections{type="smtp_idle"} > 200` 持续 10m | 慢速攻击/连接未正常退出；结合生效/超时配置 |
| `RustmailQueueBacklog`（warning） | `rustmail_queue_depth > 500` 持续 10m | 出站受阻（对端 4xx、DNS、TLS、25 被封）：[§8](../deployment/troubleshooting.md#8) |
| `RustmailQueueDeferredHigh`（warning） | `rustmail_queue_deferred > 500` 持续 10m | 大量重试等待：[§8](../deployment/troubleshooting.md#8) |
| `RustmailQueueOldestStuck`（warning） | `rustmail_queue_oldest_seconds > 3600` 持续 10m | worker 卡住或持续重试：[§8](../deployment/troubleshooting.md#8) |
| `RustmailQueueFailedHigh`（warning） | `rustmail_queue_failed > 10` 持续 10m | 终态失败，看 `/api/queue` 与日志：[§8](../deployment/troubleshooting.md#8) |
| `RustmailDeliverySuccessRateLow`（warning） | `rustmail_delivery_success_rate < 0.9` 且尝试 >50，持续 10m | 注意是进程生命周期口径，重启清零：[§8](../deployment/troubleshooting.md#8) |
| `RustmailDeliveryFailureRateHigh`（critical） | 15m 失败率 >50% 且尝试 ≥20，持续 10m | 系统性出站故障，查 25/DNS/TLS/550：[§7](../deployment/troubleshooting.md#7-550-57) |
| `RustmailDeliveryFailureSpike`（warning） | 10m 失败增量 >20，持续 5m | 对端/网络/DNS 抖动：[§8](../deployment/troubleshooting.md#8) |
| `RustmailDeliveryLatencyP95High`（warning） | P95 >30s 持续 10m | 对端/网络慢、DNS 超时：[§10](../deployment/troubleshooting.md#10-dns) |
| `RustmailPanelAuthRateLimitedSpike`（warning） | 5m `rustmail_web_auth_ip_limited_total` 增量 >20，持续 5m | 面板疑似爆破（仅面板），查 fail2ban/来源 IP：[§14](../deployment/troubleshooting.md#14-fail2ban) |
| `RustmailPanelAuthBusy`（warning） | 5m `rustmail_web_auth_busy_total` 增量 >5，持续 5m | 面板认证并发闸门 503，查登录洪泛：[§14](../deployment/troubleshooting.md#14-fail2ban) |
| `RustmailPanelAuthStalePassword`（info） | 15m `rustmail_web_auth_stale_password_total` 增量 >10，持续 5m | 客户端仍用旧密码，提醒更新：[§9](../deployment/troubleshooting.md#9) |
| `RustmailDiskSpaceLow`（warning） | 根分区可用 <15% 持续 10m | 见 §5.5 磁盘处置 |
| `RustmailDiskSpaceCritical`（critical） | 根分区可用 <5% 持续 5m | 立即清理/扩容，防写坏数据 |
| `RustmailDiskWillFillSoon`（warning） | 6h 趋势外推 24h 内写满且可用 <25%，持续 30m | 查 Maildir/spool/备份/日志增长源 |
| `RustmailTlsCertExpiringSoon`（warning） | HTTPS 证书（`blackbox-https`）剩余 <14 天且 ≥3 天，持续 10m | 续期并 reload [§6](../deployment/troubleshooting.md#6)；邮件端口证书另查 `check-mail-ports.sh` |
| `RustmailTlsCertExpiringCritical`（critical） | HTTPS 证书（`blackbox-https`）剩余 <3 天或已过期，持续 5m | 立即续期/reload，见 §5.3 |
| `RustmailTlsProbeFailed`（critical） | `probe_success{job=~"blackbox-(tls\|https)"} == 0` 持续 5m | 握手/端口/SNI/HTTP 状态，见 §5.3 与 [§6](../deployment/troubleshooting.md#6) |

阈值是经验起点：`[limits] max_connections`、`[memory]`、`[queue]`、业务量或磁盘布局改变
后，同步调整规则与仪表盘刻度。`RustmailConnectionsNearLimit` 的 900 与仪表盘 1024 刻度按
生产参考配置 `deploy/production/config.toml` 的 `max_connections = 1024`（~90%）硬编码；
`deploy/config.example.toml` 默认 2048，对应阈值 1800、仪表盘上限 2048。

### 5.3 证书到期监控（blackbox_exporter）

blackbox_exporter 的 **HTTP(S) 探测**输出 `probe_ssl_earliest_cert_expiry`（Unix 秒，证书链
最早到期时间）；**`tcp` prober（`tcp_ssl`）不输出该指标**，只输出 `probe_success`。
`deploy/monitoring/README.md` 给出 `blackbox.yml` 与抓取 job；要点：

- `blackbox-tls`：`tcp_ssl` 模块探测 `127.0.0.1:465/993/995`（隐式 TLS），
  `tcp_ssl.tls_config.server_name` 必须与证书 SAN 一致；`insecure_skip_verify: false`。
  它用于握手/端口探测（`probe_success` → `RustmailTlsProbeFailed`），**不提供证书到期天数**；
- `blackbox-https`：`https_200` 模块探测 `https://mail.example.com/`、
  `https://mta-sts.mail.example.com/.well-known/mta-sts.txt`（需要 nginx 证书/MTA-STS 正常；
  配置 `no_follow_redirects: true` 以免跟着 301 测到别的主机证书）。这是
  `probe_ssl_earliest_cert_expiry` 与证书到期规则（`job="blackbox-https"`）的来源；
- `blackbox-http`：`http_2xx` 探测 `http://127.0.0.1:8443/metrics`，用于
  `RustmailMetricsUnreachable`；
- 规则用 `probe_ssl_earliest_cert_expiry{job="blackbox-https"} - time()` 换算剩余时间：
  ≤14 天 warning、≤3 天 critical；要求 `probe_ssl_earliest_cert_expiry > 0`，避免把
  "无证书/探测失败"误判成到期；`probe_success == 0` 由 `RustmailTlsProbeFailed` 兜底；
- **证书覆盖面**：若邮件端口与 nginx HTTPS 使用同一张证书（同一 ACME 证书，常见），
  `blackbox-https` 的到期告警已覆盖续期风险；若 `/etc/rustmail/tls` 与 nginx 是不同证书，
  需用 `deploy/check-mail-ports.sh` 的证书天数检查兜底，或再加指向邮件主机名的 HTTPS 探针；
- **STARTTLS 与 tcp 限制**：blackbox 的 `tcp` prober 不支持 STARTTLS（25/587），也不输出
  证书到期指标；25/587 以及 465/993/995 的证书天数用 `deploy/check-mail-ports.sh` 或
  外部监控补充：

```bash
sudo /usr/local/sbin/check-mail-ports.sh --host 127.0.0.1 --servername mail.example.com
# cron: */5 * * * * root /usr/local/sbin/check-mail-ports.sh --quiet --servername mail.example.com
```

该脚本检查 25/465/587/993/995 的 TCP 监听、TLS 握手与证书剩余天数，低于 `--warn-days`
（默认 14）或失败时退出非零；只做握手/到期，不校验证书链。

### 5.4 认证失败监控的边界

- Prometheus 侧只有 **Web 管理面板** 的计数器：
  `rustmail_web_auth_ip_limited_total`（429）、`rustmail_web_auth_busy_total`（503）、
  `rustmail_web_auth_stale_password_total`（旧密码重试，不计账号失败）；
- SMTP/IMAP/POP3 协议认证失败**没有**独立指标（全仓无 `*_auth_failure_total`）；
  继续用 [fail2ban 与 journald](../deployment/firewall.md)：

```bash
journalctl -u rustmail --since '-5 min' -o cat | grep -c '"event":"auth_failure"'
sudo fail2ban-client status rustmail
```

如果有 Loki/日志告警，可对 `event=auth_failure` 做 `count_over_time` 突增告警（示例见
`deploy/monitoring/README.md` §5.1）；不要把面板指标当成协议侧认证失败计数。

### 5.5 磁盘告警处置

磁盘规则依赖 node_exporter（`job="node"`、默认 `mountpoint="/"`；`/var` 单独挂载时改
`mountpoint`）。收到 `RustmailDiskSpaceLow/Critical` 或 `RustmailDiskWillFillSoon` 时：

```bash
df -h / /var /var/mail /var/backups 2>/dev/null
du -sh /var/mail /var/lib/rustmail /var/spool/rustmail /var/backups/rustmail 2>/dev/null
sudo journalctl --disk-usage
sudo journalctl --vacuum-size=200M          # 按需；保留排查所需日志
# 旧备份：确认异机/加密副本存在后，再清理 /var/backups/rustmail 中不需要的归档
```

优先保证 `/var/mail`、`/var/lib/rustmail`、`/var/spool/rustmail` 的写入空间；备份前先确认
目标分区余量（见[备份与恢复](../deployment/backup-restore.md) §9）。清理队列用面板
`GET /api/queue` 重投/删除，不要直接删 spool 文件。

### 5.6 Grafana 仪表盘

`deploy/monitoring/grafana-dashboard.json` 可直接导入（Grafana 10/11，`uid=rustmail-overview`），
包含 21 个面板：顶部状态卡（`up`、uptime、连接数、队列深度、投递成功率、RSS 水位）、
RSS/内存水位、连接数（按协议与上限）、出站队列深度/最老等待/队列状态、投递成功/失败速率、
投递延迟 P50/P95、邮件吞吐（`smtp_delivery_total` + 存储增长近似）、面板认证异常、TLS 证书
剩余天数、根分区可用空间、Maildir/Spool/存储用量。

- 依赖 `job="rustmail"` 的面板开箱即用；证书面板需要 `blackbox-https`（`tcp_ssl` 不产出证书到期指标），
  磁盘面板需要 `node`；
- 导入时按提示选择 Prometheus 数据源（JSON 的 `__inputs` 声明了 `DS_PROMETHEUS`）；
- 面板清单、provisioning 方式与已知限制见 `deploy/monitoring/README.md` §4/§8。

### 5.7 路由、验证与演练

- 路由建议：`critical` → 电话/IM/值班；`warning` → 邮件；`info` → 日报；按
  `alertname, instance` 分组；用 inhibit 规则在 `RustmailInstanceDown` 时抑制同实例
  warning/info、在磁盘/证书 critical 时抑制对应 warning。完整 Alertmanager 样例见
  `deploy/monitoring/README.md` §3；
- 静态验证：`promtool check rules deploy/monitoring/prometheus-rustmail.rules.yml`
  （预期 `SUCCESS: 26 rules found`）、YAML/JSON 解析、`jq` 检查面板 id/gridPos；
- 运行时验证：`curl -sS http://127.0.0.1:8443/metrics | grep '^rustmail_'`、Prometheus 的
  `up{job="rustmail"}` 与 `/api/v1/rules`、blackbox 的 `tcp_ssl`（握手）与 `https_200`
  （证书到期，`probe_ssl_earliest_cert_expiry`）、
  node_exporter 的 `node_filesystem_*`；具体命令见 `deploy/monitoring/README.md` §7；
- 演练：在维护窗口/测试实例停服务、调低 `--warn-days`、用测试目录模拟磁盘不足、面板错误
  登录；不要在生产实例上强制 OOM、写满磁盘或停服务。

### 5.8 已知限制

- 协议侧认证失败无 Prometheus 指标（§5.4）；
- 连接数上限未暴露为指标，阈值/面板刻度为生产参考配置（1024）硬编码；用示例默认 2048
  时按 90% 同步调整；
- 跨机抓 `/metrics` 需 SSH 隧道/本机 agent 或按 §5.1 单独为 `/metrics` 覆盖 XFF；
  nginx `allow` 白名单本身不能让应用放行；
- 证书/磁盘规则依赖 blackbox_exporter/node_exporter；未部署时对应规则无数据/不触发。
  证书到期规则绑定 `blackbox-https`（`probe_ssl_earliest_cert_expiry` 仅 HTTP(S) prober 输出）；
  `blackbox-tls` 只给握手 `probe_success`；邮件端口 465/993/995/25/587 的证书天数由
  `check-mail-ports.sh` 补充；若邮件端口与 HTTPS 证书不同，必须有该脚本（或额外 HTTPS 探针/
  ssl_exporter）才算覆盖完整；
- `rustmail_delivery_success_rate` 是进程生命周期口径；`rate(rustmail_storage_messages[5m])`
  是对 gauge 的近似吞吐，仅用于趋势；
- 本仓库只提供规则/仪表盘/脚本，未在仓库内实跑 Prometheus/Grafana 端到端；上线前按
  §5.7 在目标环境验证。

## 相关阅读

- [统计接口与指标清单](../api/stats.md)
- [基准报告](benchmarks.md)
- [故障排查](../deployment/troubleshooting.md)
- [防火墙与日志轮转](../deployment/firewall.md)
- [备份与恢复](../deployment/backup-restore.md)
- [监控资源包说明](../../deploy/monitoring/README.md)
