# rustmail 监控与告警

本目录是可直接落地的监控资源包：Prometheus 告警规则、Grafana 仪表盘与部署说明。
配套文档：[监控与可观测性](../../docs/operations/observability.md)、
[故障排查](../../docs/deployment/troubleshooting.md)、
[备份与恢复](../../docs/deployment/backup-restore.md)。

| 文件 | 用途 |
|---|---|
| `prometheus-rustmail.rules.yml` | 26 条告警规则（可用性、内存/连接、队列/投递、面板认证、磁盘、TLS 证书） |
| `grafana-dashboard.json` | 可导入的 Grafana 仪表盘（21 个面板，`uid=rustmail-overview`） |
| `README.md` | 本文件：抓取拓扑、Prometheus/blackbox/node_exporter/Alertmanager 配置、验证与限制 |
| `../check-mail-ports.sh` | 可选的邮件端口巡检（25/465/587/993/995 监听 + TLS 握手 + 证书剩余天数），适合 cron |

> 范围说明：本仓库只提供**配置与文档**，不会自动在你的机器上安装 Prometheus、Grafana、
> node_exporter、blackbox_exporter 或 Alertmanager。下面给的是可直接粘贴的配置样例。

## 1. 指标端点与抓取拓扑

### 1.1 `/metrics` 只允许回环

`GET /metrics`（别名 `GET /api/metrics`）输出 Prometheus 文本，**只允许回环客户端**：

- 端点由 `crates/rustmail-web/src/api/stats.rs` 暴露；`ClientIp.is_loopback()` 不成立时返回
  `403 forbidden`（`Prometheus 指标只允许本机访问`）；
- `X-Forwarded-For` 只在**直连对端是回环**时才被信任（`crates/rustmail-web/src/reqctx.rs`）；
- 仓库模板 `deploy/nginx-web.conf` 的 `/metrics` 只 `allow 127.0.0.1; allow ::1; deny all;`，
  且 `proxy_set_header X-Forwarded-For $remote_addr;`。

因此，"经 nginx 白名单跨机抓"有一个容易踩的坑：即使 nginx 放行了监控机 IP，应用从
`X-Forwarded-For` 看到的仍是监控机的非回环 IP，会返回 `403`。**白名单本身不能让跨机抓取通过。**

### 1.2 三种推荐拓扑

**A. 本机 Prometheus（最简单，推荐）**

Prometheus 与 rustmail 跑在同一台机器，直接抓 `127.0.0.1:8443/metrics`：

```yaml
scrape_configs:
  - job_name: rustmail
    scrape_interval: 30s
    metrics_path: /metrics
    scheme: http
    static_configs:
      - targets: ["127.0.0.1:8443"]
```

**B. 跨机抓取：SSH 隧道 / 本机 agent（推荐）**

监控机建立隧道，把远端回环 8443 映射到本地回环：

```bash
ssh -N -L 127.0.0.1:18443:127.0.0.1:8443 ops@mail.example.com
# 然后 Prometheus 抓 127.0.0.1:18443/metrics
```

也可以把 Prometheus Agent / 轻量 exporter 部署在邮件主机上，再 remote_write 到中心 Prometheus。

**C. nginx 白名单（仅当必须经 nginx 跨机抓时）**

在 `deploy/nginx-web.conf` 的 `location = /metrics` 上放行监控机 IP，并**只在该 location**
把 XFF 覆盖为回环，让应用的回环检查通过（访问控制由 nginx 的 `allow/deny` 承担）：

```nginx
location = /metrics {
    allow 203.0.113.10;      # 监控机 IP，按实际替换
    allow 127.0.0.1;
    allow ::1;
    deny all;
    proxy_pass http://127.0.0.1:8443;
    # 仅此 location：应用只有在 XFF 为回环时才放行 /metrics
    proxy_set_header X-Forwarded-For 127.0.0.1;
}
```

注意：这相当于把 `/metrics` 暴露给白名单来源，应配合 TLS、源 IP 白名单和网络 ACL；不要把
`allow all` 或 `0.0.0.0/0` 配上去。**不要**为了省事修改应用的回环检查。若同时要代理
`/api/metrics`，需要给它同样的白名单与 XFF 覆盖（同时不要暴露到公网）。

### 1.3 指标命名

- 核心指标由 `crates/rustmail-web/src/metrics.rs` 渲染，`rustmail_*` 前缀；
- `rustmail_disk_maildir_bytes` / `rustmail_disk_spool_bytes` 由
  `crates/rustmail-admin/src/stats.rs` 作为自定义计数器注入；
- `rustmail_web_auth_*`（面板限速、并发闸门、旧密码）在 `append_auth_metrics` 末尾追加；
- 二进制层还会追加 `smtp_*`、`outbound_*`、`mtasts_*`、`notify_*`（见
  `crates/rustmail/src/app.rs` 的 `with_extra_metrics` 与
  `crates/rustmail-smtp/src/outbound/metrics.rs`、`mta_sts.rs`、`delivery/notify/state.rs`）。
- 完整指标清单见[统计与指标](../../docs/api/stats.md#4)与
  [监控与可观测性](../../docs/operations/observability.md)。

> **没有协议侧认证失败计数器**：全仓没有 `smtp_auth_failure_total` / `imap_auth_failure_total`
> / `pop3_auth_failure_total` 之类的指标。协议认证失败只写日志 `event=auth_failure`，由
> fail2ban 与 journald 覆盖；Prometheus 侧只有 Web 面板的 `rustmail_web_auth_*` 三个计数器。

## 2. 接入 Prometheus

### 2.1 安装规则

```bash
# 在仓库目录执行
promtool check rules deploy/monitoring/prometheus-rustmail.rules.yml
# 预期：SUCCESS: 26 rules found

sudo install -d -m 0755 /etc/prometheus/rules
sudo install -m 0644 deploy/monitoring/prometheus-rustmail.rules.yml \
  /etc/prometheus/rules/rustmail.rules.yml

# prometheus.yml 的 rule_files 引用它：
#   rule_files:
#     - /etc/prometheus/rules/rustmail.rules.yml
promtool check config /etc/prometheus/prometheus.yml
curl -sS -X POST http://127.0.0.1:9090/-/reload    # 或 sudo systemctl reload prometheus
```

### 2.2 完整 `prometheus.yml` 抓取样例

下面包含 `rustmail`、`node`、`blackbox-http`、`blackbox-tls`、`blackbox-https` 五个 job，
与规则文件里的 job 名一一对应。按实际主机名/证书名/路径修改后使用。

```yaml
global:
  scrape_interval: 30s
  evaluation_interval: 30s

rule_files:
  - /etc/prometheus/rules/rustmail.rules.yml

scrape_configs:
  - job_name: rustmail
    scrape_interval: 30s
    metrics_path: /metrics
    scheme: http
    static_configs:
      - targets: ["127.0.0.1:8443"]

  - job_name: node
    static_configs:
      - targets: ["127.0.0.1:9100"]

  # 独立探测 /metrics 是否可达（含 403/非 2xx），告警 RustmailMetricsUnreachable
  - job_name: blackbox-http
    metrics_path: /probe
    params:
      module: [http_2xx]
    static_configs:
      - targets: ["http://127.0.0.1:8443/metrics"]
    relabel_configs:
      - source_labels: [__address__]
        target_label: __param_target
      - source_labels: [__param_target]
        target_label: instance
      - target_label: __address__
        replacement: 127.0.0.1:9115

  # 邮件端口 TLS 握手（465/993/995 隐式 TLS；25/587 是 STARTTLS，blackbox 的 tcp 探针不支持）。
  # 注意：blackbox 的 tcp 探针只输出 probe_success，不输出证书到期指标；证书到期见下方 blackbox-https
  - job_name: blackbox-tls
    metrics_path: /probe
    params:
      module: [tcp_ssl]
    static_configs:
      - targets:
          - 127.0.0.1:465
          - 127.0.0.1:993
          - 127.0.0.1:995
    relabel_configs:
      - source_labels: [__address__]
        target_label: __param_target
      - source_labels: [__param_target]
        target_label: instance
      - target_label: __address__
        replacement: 127.0.0.1:9115

  # HTTPS 证书（管理面板 / MTA-STS）：probe_ssl_earliest_cert_expiry 的唯一来源，证书到期规则依赖它
  - job_name: blackbox-https
    metrics_path: /probe
    params:
      module: [https_200]
    static_configs:
      - targets:
          - https://mail.example.com/
          - https://mta-sts.mail.example.com/.well-known/mta-sts.txt
    relabel_configs:
      - source_labels: [__address__]
        target_label: __param_target
      - source_labels: [__param_target]
        target_label: instance
      - target_label: __address__
        replacement: 127.0.0.1:9115
```

### 2.3 node_exporter 与 blackbox_exporter

**node_exporter**（用于磁盘告警与仪表盘磁盘面板）：

```bash
# 仅本机监听，交给本机 Prometheus 抓；如需跨机抓取请加防火墙/ACL
node_exporter --web.listen-address=127.0.0.1:9100
```

默认规则匹配 `job="node"`、`mountpoint="/"`；若 `/var` 单独挂载，把规则与面板查询里的
`mountpoint` 改为 `/var`（或复制一份），并把 job 名改成你实际使用的名字。

**blackbox.yml** 样例：

```yaml
modules:
  # 邮件端口隐式 TLS：465/993/995
  tcp_ssl:
    prober: tcp
    timeout: 5s
    tcp:
      tls: true
      tls_config:
        server_name: mail.example.com   # 必须与证书 SAN 匹配；按实际主机名改
        insecure_skip_verify: false     # 自签证书才考虑 true（不推荐）
      preferred_ip_protocol: ip4

  # HTTPS：面板 / MTA-STS（要求 200 且证书通过系统信任链校验）
  https_200:
    prober: http
    timeout: 5s
    http:
      preferred_ip_protocol: ip4
      valid_status_codes: [200]
      no_follow_redirects: true       # 证书规则要求测到目标自身证书，不跟 301 到别的主机
      tls_config:
        insecure_skip_verify: false

  # 本机 /metrics 探测
  http_2xx:
    prober: http
    timeout: 5s
    http:
      preferred_ip_protocol: ip4
      valid_status_codes: [200]
```

启动示例：

```bash
blackbox_exporter --config.file=/etc/blackbox_exporter/blackbox.yml \
  --web.listen-address=127.0.0.1:9115
```

**证书到期监控写法**：blackbox 的 HTTP(S) 探测输出 `probe_ssl_earliest_cert_expiry`
（Unix 秒，链上最早到期的证书）。**但该指标只由 blackbox 的 HTTP(S) prober 输出**：

- `blackbox-https`（`https_200` 模块，探测 443/MTA-STS）会输出
  `probe_ssl_earliest_cert_expiry`；证书规则 `RustmailTlsCertExpiringSoon/Critical` 绑定
  `job="blackbox-https"`，用 `probe_ssl_earliest_cert_expiry - time()` 换算剩余时间：
  ≤14 天 warning、≤3 天 critical；
- `blackbox-tls`（`tcp_ssl` 模块，探测 465/993/995）只输出 `probe_success`，**不输出**
  `probe_ssl_earliest_cert_expiry`。它用于握手/端口探测（`RustmailTlsProbeFailed`）；
  邮件端口的证书天数由 `../check-mail-ports.sh`（cron/外部监控）覆盖；
- 若邮件端口与 nginx 使用**同一张**证书（同一 ACME 证书，常见），`blackbox-https` 的到期
  告警已覆盖续期风险；若 `/etc/rustmail/tls` 与 nginx 是**不同证书**，请用
  `check-mail-ports.sh` 的证书检查兜底，或再加一个指向邮件主机名 443 的 HTTPS 探针
  （证书天数相同则同样有效）；不要把 `tcp_ssl` 当成会产出证书到期指标的探针；
- `tcp_ssl.tls_config.server_name` 必须与证书 SAN 一致；`blackbox-https` 的 target 使用 URL
  时由 HTTP prober 自动处理 SNI；`https_200` 配了 `no_follow_redirects: true`，避免重定向
  到别的主机后测到的是另一张证书；
- 证书已过期导致握手失败时，`probe_ssl_earliest_cert_expiry` 可能不存在，此时由
  `RustmailTlsProbeFailed`（`probe_success == 0`）与 `check-mail-ports.sh` 兜底。

**STARTTLS（25/587）**：blackbox_exporter 的 `tcp` prober 只支持"连上即 TLS"，不支持
SMTP STARTTLS，因此 25/587 的握手与证书由 `../check-mail-ports.sh` 或外部监控覆盖；
465/993/995 的证书天数也需要该脚本（见上）：

```bash
# 默认探测 25/465/587/993/995（25/587 走 STARTTLS，其余隐式 TLS）
sudo /usr/local/sbin/check-mail-ports.sh --host 127.0.0.1 --servername mail.example.com

# cron：每 5 分钟；--quiet 下全部正常无输出，非零退出码触发 cron 邮件/监控告警
*/5 * * * * root /usr/local/sbin/check-mail-ports.sh --quiet --servername mail.example.com
```

安装：

```bash
sudo install -m 0755 deploy/check-mail-ports.sh /usr/local/sbin/check-mail-ports.sh
```

`check-mail-ports.sh` 只检查 TCP 监听、TLS 握手与证书到期；**不校验证书链是否受信任**
（交给 blackbox 的 `probe_success`）。输出示例：

```text
[OK]   993/tls   (implicit) 监听正常，TLS 握手成功；证书剩余 57 天（到期：Feb 14 12:00:00 2027 GMT）
[WARN] 465/tls   (implicit) TLS 握手成功；证书剩余 9 天（≤14 天阈值，到期：...）
[FAIL] 587/smtp  (STARTTLS) TCP 已连通，但 TLS 握手失败（证书/协议/SNI/服务端配置）
汇总：共 5 个端口，OK 3，WARN 1，FAIL 1
```

退出码：`0` 全部正常；`1` 有端口失败或证书低于 `--warn-days`；`2` 用法错误。

## 3. Alertmanager 路由建议

按 `severity` 分级、`component` 分组，避免把 critical 淹没在 warning 里。样例（Alertmanager
v0.25+ 的 `matchers` 写法；旧版用 `match`）：

```yaml
route:
  receiver: ops-mail
  group_by: [alertname, instance]
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 4h
  routes:
    - matchers: [severity="critical"]
      receiver: ops-page          # 电话/IM/值班机器人
      continue: false
    - matchers: [component="rustmail", severity="warning"]
      receiver: ops-mail
      continue: true
    - matchers: [severity="info"]
      receiver: ops-digest        # 每日摘要

inhibit_rules:
  # 实例抓不到时，抑制同一实例的 warning/info，减少噪音
  - source_matchers: [alertname="RustmailInstanceDown"]
    target_matchers: [component="rustmail", severity=~"warning|info"]
    equal: [instance]

  # 磁盘 critical 时抑制同实例的 warning
  - source_matchers: [alertname="RustmailDiskSpaceCritical"]
    target_matchers: [alertname=~"RustmailDiskSpaceLow|RustmailDiskWillFillSoon"]
    equal: [instance]

  # 证书 critical 时抑制同实例的“即将到期” warning
  - source_matchers: [alertname="RustmailTlsCertExpiringCritical"]
    target_matchers: [alertname="RustmailTlsCertExpiringSoon"]
    equal: [instance]
```

接收器（`ops-mail` / `ops-page` / `ops-digest`）按你的邮件/IM 通道填写；`ops-page` 建议只接
`critical`，`info` 只进日报。若没有 Alertmanager，可先用 Prometheus 的 `/alerts` 页面观察，
但不要长期无人看。

## 4. Grafana 仪表盘

`grafana-dashboard.json` 是 Grafana 10/11 可导入的仪表盘（`schemaVersion: 39`，
`uid: rustmail-overview`）：

- **导入**：Grafana → Dashboards → Import → Upload JSON → 选择 Prometheus 数据源
  （JSON 内 `__inputs` 声明了 `DS_PROMETHEUS`，导入时会提示映射）；
- **provisioning**：把 JSON 复制到 Grafana 的 dashboards 目录（例如
  `/var/lib/grafana/dashboards/rustmail-overview.json`），在 provisioning 的
  `providers` 中指向该目录后重启/等待 Grafana 扫描；
- 面板每 30 秒刷新，默认时间范围 `now-6h`；文档链接指向在线文档站。

面板清单（id 与标题）：

| id | 面板 | 主要指标 / 查询 |
|---|---|---|
| 1 | 实例状态 | `up{job="rustmail"}` |
| 2 | 运行时长 | `rustmail_uptime_seconds` |
| 3 | 当前连接数 | `sum(rustmail_connections)` |
| 4 | 出站队列深度 | `rustmail_queue_depth` |
| 5 | 投递成功率 | `rustmail_delivery_success_rate * 100` |
| 6 | RSS 水位（/软上限） | `100 * rustmail_memory_rss_bytes / rustmail_memory_soft_limit_bytes` |
| 7 | RSS 与内存水位 | `rustmail_memory_rss_bytes`、`rustmail_memory_accounted_bytes`、`rustmail_memory_soft_limit_bytes`、`rustmail_memory_hard_limit_bytes` |
| 8 | 内存水位（占软/硬上限 %） | RSS 与 soft/hard 的比值 |
| 9 | 连接数 vs max_connections | `sum(rustmail_connections)`（上限按生产参考 1024 画刻度；示例配置 2048 时按需改） |
| 10 | 连接数（按协议） | `rustmail_connections`（`type` 标签） |
| 11 | 出站队列深度 | `rustmail_queue_depth` / `_deferred` / `_failed` |
| 12 | 最老队列项等待 | `rustmail_queue_oldest_seconds` |
| 13 | 投递成功率 | `rustmail_delivery_success_rate * 100` |
| 14 | 投递成功 / 失败速率 | `rate(rustmail_delivery_{success,failure,attempts}_total[5m])` |
| 15 | 邮件吞吐 | `rate(smtp_delivery_total[5m])`（按 `result`）、`rate(rustmail_storage_messages[5m])` |
| 16 | 投递延迟（P50 / P95） | `rustmail_delivery_latency_seconds{quantile=...}` |
| 17 | 认证异常（面板防护计数） | `rate(rustmail_web_auth_{ip_limited,busy,stale_password}_total[5m])` |
| 18 | TLS 证书剩余天数（HTTPS 探针） | `(probe_ssl_earliest_cert_expiry{job="blackbox-https"} - time()) / 86400` |
| 19 | 根分区可用空间 | `node_filesystem_avail_bytes / node_filesystem_size_bytes` |
| 20 | rustmail 磁盘用量 | `rustmail_disk_maildir_bytes`、`rustmail_disk_spool_bytes`、`rustmail_storage_bytes` |
| 21 | 出站队列状态明细 | `smtp_queue_depth`（按 `state`） |

依赖：1–17、20–21 只需要 `job="rustmail"`；18 需要 `blackbox-https`（`tcp_ssl` 不产出证书到期指标）；
19 需要 `node`。未部署的 exporter 对应面板显示 "No data"，不影响其他面板。

## 5. 告警清单与处置

规则文件共 26 条；每条都带 `severity`、`summary`、`description`、`runbook`（在线文档 URL）。
下表是离线速查（处置细节看链接文档）：

| # | 告警 | 级别 | 触发（概览） | 处置 / 文档 |
|---|---|---|---|---|
| 1 | `RustmailInstanceDown` | critical | `up{job="rustmail"} == 0` 持续 2m | 进程/8443/`/metrics` 403；[troubleshooting §2](../../docs/deployment/troubleshooting.md#2) |
| 2 | `RustmailMetricsUnreachable` | warning | `probe_success{job="blackbox-http"} == 0` 持续 3m | 独立探测 `/metrics` 非 2xx；[§12](../../docs/deployment/troubleshooting.md#12-502-401-403-metrics-403) |
| 3 | `RustmailMetricsStale` | warning | `time() - rustmail_scrape_timestamp_seconds > 300`（且 up==1）持续 5m | 采样停滞/时钟异常；[§12](../../docs/deployment/troubleshooting.md#12-502-401-403-metrics-403) |
| 4 | `RustmailProcessRestarted` | warning | `time() - rustmail_uptime_seconds < 300` 持续 2m | 计划重启可忽略；反复触发查崩溃循环；[§2](../../docs/deployment/troubleshooting.md#2) |
| 5 | `RustmailMemoryRssNearSoft` | warning | RSS > 85% `soft_limit` 持续 10m | 连接/队列/泄漏；[§11](../../docs/deployment/troubleshooting.md#11-limit) |
| 6 | `RustmailMemoryRssNearHard` | critical | RSS > 90% `hard_limit` 持续 5m | 接近硬水位/OOM；[§11](../../docs/deployment/troubleshooting.md#11-limit) |
| 7 | `RustmailMemoryAccountedHigh` | warning | 记账内存 > 80% `soft_limit` 持续 10m | 连接缓冲过高；[§11](../../docs/deployment/troubleshooting.md#11-limit) |
| 8 | `RustmailConnectionsNearLimit` | warning | 总连接 ≥900 持续 10m（生产参考 1024 的 ~90%；示例配置 2048 对应 1800） | 看协议分布/来源；改过 `max_connections` 要调阈值；[§11](../../docs/deployment/troubleshooting.md#11-limit) |
| 9 | `RustmailSmtpIdleHigh` | warning | `smtp_idle > 200` 持续 10m | 慢速攻击/连接未退出；[observability](../../docs/operations/observability.md) |
| 10 | `RustmailQueueBacklog` | warning | `rustmail_queue_depth > 500` 持续 10m | 出站受阻；[§8](../../docs/deployment/troubleshooting.md#8) |
| 11 | `RustmailQueueDeferredHigh` | warning | `rustmail_queue_deferred > 500` 持续 10m | 大量重试等待；[§8](../../docs/deployment/troubleshooting.md#8) |
| 12 | `RustmailQueueOldestStuck` | warning | `rustmail_queue_oldest_seconds > 3600` 持续 10m | worker 卡住/持续重试；[§8](../../docs/deployment/troubleshooting.md#8) |
| 13 | `RustmailQueueFailedHigh` | warning | `rustmail_queue_failed > 10` 持续 10m | 终态失败；面板 `/api/queue`；[§8](../../docs/deployment/troubleshooting.md#8) |
| 14 | `RustmailDeliverySuccessRateLow` | warning | `success_rate < 0.9` 且 `attempts_total > 50` 持续 10m | 注意是进程累计值；[§8](../../docs/deployment/troubleshooting.md#8) |
| 15 | `RustmailDeliveryFailureRateHigh` | critical | 15m 失败率 >50% 且尝试 ≥20，持续 10m | 系统性出站故障；[§7](../../docs/deployment/troubleshooting.md#7-550-57) |
| 16 | `RustmailDeliveryFailureSpike` | warning | 10m 失败增量 >20，持续 5m | 对端/网络/DNS；[§8](../../docs/deployment/troubleshooting.md#8) |
| 17 | `RustmailDeliveryLatencyP95High` | warning | P95 >30s 持续 10m | 对端/网络/DNS；[§10](../../docs/deployment/troubleshooting.md#10-dns) |
| 18 | `RustmailPanelAuthRateLimitedSpike` | warning | 5m `rustmail_web_auth_ip_limited_total` 增量 >20，持续 5m | 面板疑似爆破；**仅面板**；[§14](../../docs/deployment/troubleshooting.md#14-fail2ban) |
| 19 | `RustmailPanelAuthBusy` | warning | 5m `rustmail_web_auth_busy_total` 增量 >5，持续 5m | 面板认证 503；[§14](../../docs/deployment/troubleshooting.md#14-fail2ban) |
| 20 | `RustmailPanelAuthStalePassword` | info | 15m `rustmail_web_auth_stale_password_total` 增量 >10，持续 5m | 客户端仍用旧密码；[§9](../../docs/deployment/troubleshooting.md#9) |
| 21 | `RustmailDiskSpaceLow` | warning | 根分区可用 <15% 持续 10m | 清理/扩容；[observability](../../docs/operations/observability.md) |
| 22 | `RustmailDiskSpaceCritical` | critical | 根分区可用 <5% 持续 5m | 立即处理，防写坏；[observability](../../docs/operations/observability.md) |
| 23 | `RustmailDiskWillFillSoon` | warning | 6h 趋势外推 24h 内写满且可用 <25%，持续 30m | 查增长源；[observability](../../docs/operations/observability.md) |
| 24 | `RustmailTlsCertExpiringSoon` | warning | HTTPS 证书剩余 <14 天且 ≥3 天（`blackbox-https`），持续 10m | 续期/reload；邮件端口证书另查 `check-mail-ports.sh`；[§6](../../docs/deployment/troubleshooting.md#6) |
| 25 | `RustmailTlsCertExpiringCritical` | critical | HTTPS 证书剩余 <3 天或已过期（`blackbox-https`），持续 5m | 立即续期并 reload；[§6](../../docs/deployment/troubleshooting.md#6) |
| 26 | `RustmailTlsProbeFailed` | critical | `probe_success{job=~"blackbox-(tls\|https)"} == 0` 持续 5m | 握手/端口/SNI/HTTP 状态；[§6](../../docs/deployment/troubleshooting.md#6) |

### 5.1 协议侧认证失败（无 Prometheus 指标）

`rustmail_web_auth_*` 只覆盖 Web 面板。SMTP/IMAP/POP3 的认证失败仍靠 fail2ban + journald；
如需在 Prometheus/Loki 侧告警，可在日志管道（如 Grafana Loki + promtail/journald）加一条：

```yaml
# 仅示意：取决于你的日志收集 label（journald 的 _SYSTEMD_UNIT 等）
groups:
  - name: rustmail-journal-auth
    rules:
      - alert: RustmailProtocolAuthFailureSpike
        expr: sum by (instance) (count_over_time({job="rustmail-journal"} |= "event=auth_failure" [5m])) > 30
        for: 5m
        labels:
          severity: warning
          component: rustmail
        annotations:
          summary: "rustmail 协议侧认证失败突增（journald 日志）"
          description: "过去 5 分钟 event=auth_failure 超过 30 次；结合 fail2ban-client status rustmail 与来源 IP 判断是否爆破。"
          runbook: "https://awin-g.github.io/rustmail/deployment/troubleshooting/#14-fail2ban"
```

排查命令（不依赖 Loki）：

```bash
journalctl -u rustmail --since '-5 min' -o cat | grep -c '"event":"auth_failure"'
sudo fail2ban-client status rustmail
```

不要把 `rustmail_web_auth_ip_limited_total` 误当成协议认证失败计数。

### 5.2 阈值调整提示

- `RustmailConnectionsNearLimit`、`RustmailSmtpIdleHigh`、队列/失败阈值、内存百分比是
  **经验值**；按你的 `[limits] max_connections`、`[memory]`、`[queue]` 与业务量调整。
- `RustmailDeliverySuccessRateLow` 用的是进程生命周期口径（重启归零）；长期观察优先看
  `RustmailDeliveryFailureRateHigh`（15m 滑动窗口）。
- 磁盘规则默认 `/`；如果 `/var` 单独挂载，请改 `mountpoint`，否则可能漏报/误报。

## 6. 指标与源码证据

规则/仪表盘用到的指标都能在源码或外部 exporter 找到定义；核心 `rustmail_*` 来自
`/metrics`（`docs/api/stats.md` §4）：

| 指标 | 来源 / 证据 |
|---|---|
| `rustmail_uptime_seconds`、`rustmail_memory_rss_bytes`、`rustmail_memory_accounted_bytes`、`rustmail_memory_soft_limit_bytes`、`rustmail_memory_hard_limit_bytes`、`rustmail_connections`、`rustmail_queue_depth`、`rustmail_queue_deferred`、`rustmail_queue_failed`、`rustmail_queue_oldest_seconds`、`rustmail_delivery_attempts_total`、`rustmail_delivery_success_total`、`rustmail_delivery_failure_total`、`rustmail_delivery_success_rate`、`rustmail_delivery_latency_seconds`、`rustmail_storage_messages`、`rustmail_storage_bytes`、`rustmail_scrape_timestamp_seconds` | `crates/rustmail-web/src/metrics.rs`（`render`，约 L26–L220）；由 `crates/rustmail-web/src/api/stats.rs` 的 `metrics()` 调用（L68–L87） |
| `rustmail_web_auth_stale_password_total`、`rustmail_web_auth_ip_limited_total`、`rustmail_web_auth_busy_total` | `crates/rustmail-web/src/metrics.rs` 的 `append_auth_metrics`（约 L337–L373），`api/stats.rs` L87 调用 |
| `rustmail_disk_maildir_bytes`、`rustmail_disk_spool_bytes` | `crates/rustmail-admin/src/stats.rs` `snapshot_sync` 的 `counters`（约 L379–L388），经 `metrics.rs` 原样输出 |
| `smtp_delivery_total`、`smtp_queue_depth` | `crates/rustmail-smtp/src/outbound/metrics.rs` `render_prometheus`（L78 起）；由 `crates/rustmail/src/app.rs` L453–L477 注入 |
| `probe_success`、`probe_ssl_earliest_cert_expiry` | blackbox_exporter（本仓库不实现），需按 §2.3 部署；后者仅 HTTP(S) prober 输出 |
| `node_filesystem_avail_bytes`、`node_filesystem_size_bytes` | node_exporter（本仓库不实现），需按 §2.3 部署 |
| `up` | Prometheus 内建（抓取成功=1） |

核对命令（在仓库根目录）：

```bash
grep -n 'rustmail_memory_rss_bytes\|rustmail_queue_depth\|rustmail_delivery_success_rate' \
  crates/rustmail-web/src/metrics.rs
grep -n 'rustmail_disk_maildir_bytes' crates/rustmail-admin/src/stats.rs
grep -n 'smtp_delivery_total\|smtp_queue_depth' crates/rustmail-smtp/src/outbound/metrics.rs
# 反证：没有协议侧 auth failure 指标
grep -rn 'auth_failure_total\|auth_failures_total\|smtp_auth.*total' crates --include='*.rs' || true
```

## 7. 验证

### 7.1 静态校验（可在仓库/CI 执行）

```bash
promtool check rules deploy/monitoring/prometheus-rustmail.rules.yml
# 预期：SUCCESS: 26 rules found（本仓库验证使用 promtool 3.17.0）

python3 -c 'import yaml; yaml.safe_load(open("deploy/monitoring/prometheus-rustmail.rules.yml")); print("YAML OK")'
jq -e '.panels | length' deploy/monitoring/grafana-dashboard.json
jq -e '[.panels[].id] | length == (unique | length)' deploy/monitoring/grafana-dashboard.json
```

### 7.2 运行时验证（部署后）

```bash
# 1) 直连回环拿指标（应 200 且出现 rustmail_*）
curl -sS -o /tmp/metrics.txt -w '%{http_code}\n' http://127.0.0.1:8443/metrics
grep -E '^(rustmail_|smtp_|outbound_|mtasts_|notify_)' /tmp/metrics.txt | head

# 2) 非回环来源应被拒绝（403）；不要为了测试把 8443 暴露公网
#    可在另一台机器上试（预期 curl 返回 403 或连接被防火墙拒绝）

# 3) Prometheus 目标与规则
curl -sS 'http://127.0.0.1:9090/api/v1/targets' | jq -r '.data.activeTargets[] | "\(.labels.job) \(.health) \(.lastError)"'
curl -sS 'http://127.0.0.1:9090/api/v1/query?query=up%7Bjob%3D%22rustmail%22%7D' | jq -r '.data.result[] | "\(.metric.instance) \(.value[1])"'
curl -sS 'http://127.0.0.1:9090/api/v1/rules' | jq -r '.data.groups[].rules[] | "\(.name) \(.state)"' | grep -c 'Rustmail'

# 4) blackbox：TCP TLS 握手（tcp_ssl 只返回 probe_success，不含证书到期指标）
curl -sS 'http://127.0.0.1:9115/probe?module=tcp_ssl&target=127.0.0.1:993' \
  | grep -E '^probe_success '
#    以及 HTTPS 证书到期（应返回 probe_ssl_earliest_cert_expiry 与 probe_success）
curl -sS 'http://127.0.0.1:9115/probe?module=https_200&target=https://mail.example.com/' \
  | grep -E '^(probe_success|probe_ssl_earliest_cert_expiry) '

# 5) node_exporter：磁盘
curl -sS http://127.0.0.1:9100/metrics | grep -E '^node_filesystem_(avail|size)_bytes'
```

### 7.3 端口巡检脚本

```bash
bash -n deploy/check-mail-ports.sh
deploy/check-mail-ports.sh --host 127.0.0.1 --servername mail.example.com
deploy/check-mail-ports.sh --ports '10025:smtp,10465:tls' --servername mail.example.test --quiet
```

`--ports` 支持自定义端口与模式（测试/非标准端口用）；默认列表为
`25:smtp,465:tls,587:smtp,993:tls,995:tls`，与 `deploy/config.example.toml` 的
`[listen]` 对应。此脚本只做 TCP 监听、TLS 握手与证书到期检查，不替代 blackbox 的证书链校验。

### 7.4 告警触发演练建议

在维护窗口、或对测试实例执行：

- 停掉 `rustmail` 或让 `/metrics` 不可达：验证 `RustmailInstanceDown`、
  `RustmailMetricsUnreachable`（若有 blackbox-http）与 Alertmanager 路由；
- 用自签/短期证书或临时调低 `--warn-days`：验证证书 warning/critical（`check-mail-ports.sh`）；
- 在测试目录填大文件模拟磁盘不足（不要在生产根分区做）：验证磁盘告警与抑制规则；
- 面板反复错误登录：观察 `rustmail_web_auth_ip_limited_total` 增长与告警。

不要在生产实例上为了验证而强制 OOM、写满磁盘或停服务。

## 8. 已知限制

- **协议侧认证失败无 Prometheus 指标**（见 §5.1）；本包不伪造该指标，协议爆破走
  fail2ban/journald。
- **连接数上限未暴露**：`RustmailConnectionsNearLimit` 的 900 与仪表盘 1024 刻度按生产
  参考配置 `[limits] max_connections = 1024` 的 ~90% 硬编码；若用 `config.example.toml`
  默认 2048，请把阈值改为 1800、仪表盘上限改为 2048；其他值按 90% 同步调整。
- **跨机抓 `/metrics`**：nginx `allow` 白名单不足以让应用放行；需 SSH 隧道/本机抓取，或按
  §1.2 C 对 `/metrics` 单独覆盖 XFF。不要把 `/metrics` 直接暴露到公网。
- **证书告警依赖 blackbox_exporter 的 HTTPS 探针**：不装 blackbox 时 `probe_*` 系列无数据，
  相关规则与面板不触发/显示 No data；`tcp_ssl` 只给 `probe_success`、**不输出**证书到期指标。
  证书到期规则绑定 `blackbox-https`；邮件端口 465/993/995/25/587 的证书天数由
  `check-mail-ports.sh` 补充。若邮件端口与 HTTPS 用不同证书，必须有该脚本（或额外 HTTPS
  探针/ssl_exporter）才算覆盖完整。
- **磁盘规则依赖 node_exporter**：默认 `job="node"`、`mountpoint="/"`；自定义 job/挂载点
  需同步修改规则与面板。
- **`rustmail_delivery_success_rate` 是进程生命周期口径**，重启后从 0 重新累计；短窗口判断
  应看失败率/失败增量规则。
- **`rate(rustmail_storage_messages[5m])` 是 gauge 的近似吞吐**，只用于仪表盘趋势参考。
- **`smtp_*` / `outbound_*` / `mtasts_*` / `notify_*`** 是二进制层追加的非 `rustmail_` 前缀
  指标；本包只用了 `smtp_queue_depth`、`smtp_delivery_total`，其余如 `smtp_bounce_total`、
  `mtasts_*`、`notify_*` 可按需自行扩展面板/规则（定义见源码与 `docs/api/stats.md`）。
- 本包未实际启动 Prometheus/Grafana 做端到端截图验证；静态校验使用
  `promtool check rules`、YAML/JSON 解析与指标名源码逐项 grep，运行时验证需在目标环境执行。

## 相关阅读

- [监控与可观测性](../../docs/operations/observability.md)
- [统计与指标](../../docs/api/stats.md)
- [故障排查](../../docs/deployment/troubleshooting.md)
- [备份与恢复](../../docs/deployment/backup-restore.md)
- [防火墙与防爆破](../../docs/deployment/firewall.md)
- [内存预算](../../docs/architecture/memory-budget.md)
