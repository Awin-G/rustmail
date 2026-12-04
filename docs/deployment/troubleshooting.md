# 故障排查

按"症状 → 命令 → 原因/修复"组织。先看速查表定位方向，再跳到对应小节；命令均假定服务名 `rustmail`、配置 `/etc/rustmail/config.toml`。

## 1. 速查表

| 症状 | 第一条命令 | 跳到 |
|---|---|---|
| 服务起不来 / 反复重启 / 226 | `journalctl -u rustmail -b --no-pager` | §2 |
| 启动报配置错误 | `rustmail --check-config` | §3 |
| 启动报 Permission denied | `namei -l /etc/rustmail/config.toml` | §4 |
| 端口绑定失败 / 缺端口 | `ss -ltnp \| grep -E ':(25\|587\|465\|993\|995)\b'` | §5 |
| 客户端提示证书错误 | `openssl s_client -connect …` | §6 |
| 外发被拒 `550 5.7.*` | `journalctl -u rustmail \| grep '550'` | §7 |
| 队列越积越多 | `curl -s 127.0.0.1:8443/metrics \| grep queue` | §8 |
| 客户端连不上 / 认证失败 | 端口与加密方式对照 | §9 |
| 解析不出对端 MX | `dig +short MX <对端域>` | §10 |
| 内存顶到上限 / 连接被拒 | `curl -s 127.0.0.1:8443/metrics \| grep memory` | §11 |
| 面板 502 / 401 / 403、`/metrics` 403 | `ss -ltnp \| grep 8443` | §12 |
| reload 后证书没变 | `journalctl -u rustmail \| grep SIGHUP` | §13 |
| 用户被 fail2ban 封了 | `fail2ban-client status rustmail` | §14 |
| 客户端看不到"已发送/垃圾箱" | `rustmail user repair-mailboxes` | §15 |

## 2. 服务起不来

```bash
systemctl status rustmail --no-pager          # Active/退出码/最后几行
journalctl -u rustmail -b --no-pager -n 100   # 本次启动的完整原因
systemd-analyze verify /etc/systemd/system/rustmail.service
```

先看 journal 的第一条 error，后面通常是被它带出来的连锁失败。若是 `status=226/NAMESPACE`：`ProtectSystem=strict` 只允许写 `ReadWritePaths` 里的 `/var/mail`、`/var/spool/rustmail`、`/var/lib/rustmail`、`/etc/rustmail`，日志目录由 `LogsDirectory=rustmail` 自动创建；哪个目录不存在或不可写就补哪个：

```bash
sudo install -d -o rustmail -g rustmail -m 0700 /var/lib/rustmail /var/spool/rustmail /var/log/rustmail
sudo install -d -o rustmail -g rustmail -m 0755 /var/mail
sudo chown -R rustmail:rustmail /var/lib/rustmail /var/spool/rustmail /var/mail
```

目录都在却仍报 226，检查 `systemctl cat rustmail` 里被 drop-in 改过的路径项。

## 3. 启动报配置错误

```bash
sudo -u rustmail /opt/rustmail/bin/rustmail --config /etc/rustmail/config.toml --check-config
```

配置严格解析（`deny_unknown_fields`，加载即校验）：`unknown field` 是键名拼错或用了新版本的键；`missing field` 是 `[server]` / `[listen]` / `[tls]` 缺必填项（这三段没有默认值）；`listen.admin 必须绑定回环` 表示写成了 `0.0.0.0:8443`；`soft_limit_mib … 必须小于 hard_limit_mib`、`hard_limit_mib` 超过配置校验上限、`必须在 1..=` 都是数值校验（上限值属于实现约束，见 [configuration.md](configuration.md) §6）。改完重跑 `--check-config`，通过后 `systemctl restart rustmail`（`reload` 不重读配置，见 §13）。

## 4. 启动报 Permission denied

```bash
namei -l /etc/rustmail/config.toml
namei -l /etc/rustmail/tls/privkey.pem
```

配置必须 `0640 root:rustmail`（`0600 root:root` 会让服务读不到）；数据目录 `0700 rustmail:rustmail`；DKIM 私钥必须 `0600` 且 group/other 无权限位，否则报 `has insecure mode`；证书/私钥至少 `0640 root:rustmail`。用 root 建过账号或手工拷过文件后最容易留下 root 属主目录，`chown -R` 修一次即可。

## 5. 端口绑定失败 / 缺端口

```bash
ss -ltnp | grep -E ':(25|587|465|993|995|8443)\b'
journalctl -u rustmail -b | grep -i '绑定'
systemctl cat rustmail | grep -E 'AmbientCapabilities|CapabilityBoundingSet'
```

绑定低端口靠单元里的 `AmbientCapabilities=CAP_NET_BIND_SERVICE`：报 `Permission denied` 时检查单元是否被 drop-in 覆盖或换成了自写 unit，`systemd-analyze security rustmail.service` 可看整体暴露面。报"地址已被占用"则是旧进程没退干净或 25 被别的 MTA 占着：`ss -ltnp | grep ':25 '` 找 PID，必要时 `systemctl restart rustmail`。

## 6. 客户端提示证书错误

```bash
echo QUIT | openssl s_client -connect 127.0.0.1:993 -servername mail.example.com 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
```

按可能性排序：SAN 不含客户端使用的名字（尤其 `mta-sts.*`）、证书过期、`fullchain.pem` 缺中间证书、证书与私钥不配对。用裸域登录却只签了 `mail.` 也会报名字不匹配；要求见 [tls.md](tls.md) §1。

## 7. 外发被拒：`550 5.7.*`

```bash
journalctl -u rustmail --since '-30 min' | grep -E '550|551|554'
```

| 应答码 | 含义 / 处理 |
|---|---|
| `550 5.7.23` | 入站 SPF `fail`，`MAIL FROM` 阶段拒绝；确认不是自己在做中继 |
| `550 5.7.1` | 未认证中继、发件人不属于该账号、或 DMARC `p=reject`；用 587/465 认证后发 |
| `550 5.1.1` | 收件人不存在；核对账号/别名（`rustmail user list`、`rustmail alias list`） |
| `452 4.2.2` | 收件人配额满；清理邮箱或调 `[storage] quota_default_mib` |
| `451 4.7.24` | SPF 校验临时失败（DNS 超时）；见 §10 |
| `530 5.7.0` | 提交端口要求先认证；客户端打开 SMTP AUTH |
| `535 5.7.8` | 认证失败；核对密码/登录名（旧密码与错误密码应答一致） |

## 8. 队列积压

```bash
curl -s http://127.0.0.1:8443/metrics | grep -E 'rustmail_queue_(depth|deferred|failed|oldest_seconds)'
journalctl -u rustmail --since '-1 hour' | grep -Ei '投递|defer|bounce'
```

`depth` 持续上涨且 `oldest_seconds` 很大，多半是出站 25 被云厂商封禁或对端持续 `4xx`；先验证 `nc -vz gmail-smtp-in.l.google.com 25`。单封卡住用面板 `GET /api/queue` 找条目，`POST /api/queue/{id}/retry` 重投、`DELETE /api/queue/{id}` 放弃。重试计划 `[30, 1800, 3600]` 秒，三次失败即退信，总窗口约 1.5 小时。

## 9. 客户端连不上 / 认证失败

| 用途 | 端口 | 加密 | 认证 |
|---|---|---|---|
| SMTP 提交 | 587 | STARTTLS（必须） | 是 |
| SMTP 提交 | 465 | 隐式 TLS（SSL/TLS） | 是 |
| IMAP | 993 | 隐式 TLS | 是 |
| POP3 | 995 | 隐式 TLS | 是 |
| MTA 间收信 | 25 | STARTTLS（机会式） | 否，且不能用于发信 |

高频错配：465 配成 STARTTLS（或 587 配成 SSL）、用 25 发信、主机名与证书 SAN 不一致。认证失败细节见 [security.md](../architecture/security.md) §2。

## 10. DNS 解析失败

```bash
dig +short MX gmail.com
dig +short TXT _mta-sts.example.com
cat /etc/resolv.conf
```

服务用系统解析器查 SPF/DKIM/DMARC/MTA-STS。`dig` 正常但服务报超时，通常是对慢递归 `[mailauth] dns_timeout_ms`（默认 2000，范围 200–10000）不够；`temperror` 是临时失败：SPF 侧回 `451 4.7.24`，对端会重试，不是丢信。

## 11. 内存水位触发（软/硬 limit）

```bash
curl -s http://127.0.0.1:8443/metrics | grep -E 'rustmail_memory_|rustmail_connections'
systemctl status rustmail | grep Memory
```

`rustmail_memory_rss_bytes` 是常驻、`rustmail_memory_accounted_bytes` 是连接缓冲记账、`rustmail_memory_soft_limit_bytes` / `hard_limit_bytes` 是两个水位的配置值。到软水位拒绝新连接，到硬水位断开最久空闲连接；单元里 `MemoryMax=200M` 是 cgroup 兜底。处理：调回 `[limits] max_connections` / `per_connection_memory_kib`，确认 `MALLOC_ARENA_MAX=2` 没被覆盖（`systemctl show rustmail -p Environment`）；`[memory]` 调到超过配置校验的上限会被直接拒绝，放宽水位前先按[内存预算](../architecture/memory-budget.md) §5 的公式核对机器规格。

## 12. 面板 502 / 401 / 403 与 `/metrics` 403

```bash
ss -ltnp | grep 8443
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8443/api/me   # 期望 401
```

502 = nginx 连不上 `127.0.0.1:8443`：进程挂了、启动失败（§2–§4）、或 `[listen] admin` 被改成非回环。401/403 看响应体 `code`：`unauthenticated` 重新登录；`forbidden` 是账号被禁用或 `/metrics` 非本机；`invalid_credentials` 是登录失败（连续失败会命中限速）。写操作 403 还常见于 nginx 把 `Host` 改写成 `$proxy_host`，导致 `Origin` 与 `Host` 不同源（CSRF 校验失败），见 [reverse-proxy.md](reverse-proxy.md) §2。`/metrics` 只允许回环：公网访问必然 403，属预期，本机抓取用 `curl -s http://127.0.0.1:8443/metrics`。

## 13. reload 后证书没变

```bash
journalctl -u rustmail --since '-5 min' | grep SIGHUP
```

成功是 `SIGHUP：TLS 证书已热加载`（新连接立刻用新证书）；失败是 `SIGHUP：证书热加载失败，继续使用旧证书`——按提示查文件存在性、权限与证书链；完全没日志说明 `reload` 没发出去（单元被改过、`ExecReload` 丢失），可用 `systemctl kill -s HUP rustmail` 手动发一次。文件已更新但客户端仍看旧证书时，重连客户端并用 `openssl s_client` 复核服务端实际出示的证书。

## 14. 被 fail2ban 误封 / 不生效

```bash
sudo fail2ban-client status rustmail
sudo tail -n 50 /var/log/fail2ban.log
sudo ufw status | grep -E 'DENY|REJECT'
```

误封白名单 IP：把出口 IP 加进 `/etc/fail2ban/jail.local` 的 `[DEFAULT] ignoreip`（占位符 `<your-egress-ip>`，按当前出口 IP 填），`fail2ban-client reload`；已封的先 `fail2ban-client set rustmail unbanip <IP>`。完全不生效：检查 filter 的 `journalmatch = _SYSTEMD_UNIT=rustmail.service` 与日志里是否真有 `peer`/`peer_ip` 字段。账号锁定（`[auth] max_failed_attempts`）与 IP 封禁是两套机制，分别看 `failed_attempts` 与 jail 的 Ban list。

## 15. 客户端看不到"已发送/垃圾箱"

新账号首次打开存储时才创建默认邮箱，恢复/导入来的账号可能只有 INBOX。补建（幂等，不改已有邮件与 UID）：

```bash
sudo -u rustmail /opt/rustmail/bin/rustmail user repair-mailboxes \
  --config /etc/rustmail/config.toml
```

输出逐邮箱列出 `+ 新建` / `~ 已存在，补写 SPECIAL-USE` / `= 已存在，跳过` 与末尾小结。临时提日志级别：`systemctl edit rustmail` 加 `Environment=RUSTMAIL_LOG=debug` 后重启，排查完删掉 drop-in。

## 相关阅读

- [部署总览](index.md)
- [安装步骤](install.md)：目录、权限、systemd 单元
- [配置参考](configuration.md)：字段与取值范围
- [TLS 证书与续期](tls.md)
- [反向代理与 MTA-STS 发布](reverse-proxy.md)
- [防火墙与防爆破](firewall.md)
- [备份与恢复](backup-restore.md)
- [升级与回滚](upgrade.md)
