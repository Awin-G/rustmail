# 监控与可观测性

rustmail 自带三类可观测输出：**Prometheus 指标**、**结构化日志**、**审计日志**。不需要额外
sidecar，也不需要外部 APM。

## 1. 指标

- 端点：`GET /metrics`（别名 `GET /api/metrics`），Prometheus 文本格式；
- **只允许回环客户端访问**，经 nginx 反代时用 `allow 127.0.0.1; deny all;` 限制
  （见[反向代理](../deployment/reverse-proxy.md)）；
- 完整指标名、类型与标签见[统计接口](../api/stats.md#4-指标端点)。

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

轮转与保留策略见[防火墙与日志](../deployment/firewall.md#4-journald-日志轮转)。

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

## 相关阅读

- [统计接口与指标清单](../api/stats.md)
- [基准报告](benchmarks.md)
- [故障排查](../deployment/troubleshooting.md)
- [防火墙与日志轮转](../deployment/firewall.md)
