# 教程：从 v0.1.2 升级到 v0.2.0（含回滚）

!!! abstract "适合谁 / 需要多久 / 前置条件"
    - **适合谁**：已经在跑 rustmail v0.1.2、要升到 v0.2.0 的运维。
    - **需要多久**：10 分钟（其中重启停机数秒）。
    - **前置条件**：现有实例的 root/sudo；已完成一次可用的备份；磁盘剩余 ≥ 新二进制 + 队列余量。
    - **做完的判定**：`rustmail --version` 是 0.2.0、五个邮件端口与面板都在、收发各测试一封正常，
      且随时能在 1 分钟内换回 v0.1.2。

rustmail 是「单二进制 + 文件系统状态」：升级就是替换 `/opt/rustmail/bin/rustmail` 后重启，
回滚就是把上一版二进制换回来。**没有蓝绿双跑**——重启期间邮件端口不可用数秒，
客户端会自动重连、对端 MTA 会按标准重试，不需要额外配合。

风险集中在三处，本教程按顺序处理：**二进制与目标机 glibc 不匹配**、
**配置里出现新版本不认识的键**、**升级前没备份**。

## 1. 升级前

```bash
# 1) 记录当前版本与产物指纹，回滚时用来确认换回了哪一版
/opt/rustmail/bin/rustmail --version
sha256sum /opt/rustmail/bin/rustmail | tee /root/rustmail-prev.sha256

# 2) 现有配置能被当前版本完整接受（两个参数必须一起用）
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml --check-config --check-paths

# 3) 备份：邮件、账号库、spool、配置与密钥
#    脚本示例见 docs/deployment/backup-restore.md §3，确认备份产物可读再继续
sudo /usr/local/sbin/rustmail-backup.sh
ls -lh /var/backups/rustmail/            # 换成你自己的备份路径

# 4) 磁盘与队列
df -h /var /var/spool
curl -s http://127.0.0.1:8443/metrics | grep -E 'rustmail_queue_(depth|deferred)'
```

配置留一份副本（新版本可能写过新键，回滚时上一版会因未知字段拒绝启动）：

```bash
sudo cp -a /etc/rustmail/config.toml /root/config.toml.bak
```

新版本的变更点（新增/改名的配置键、schema 变化）以发布说明与
[配置参考](../deployment/configuration.md) 为准，不要凭记忆升级。

## 2. 下载并校验 v0.2.0

```bash
V=0.2.0
case "$(uname -m)" in
  x86_64|amd64)  ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) echo "不支持的架构 $(uname -m)" >&2; exit 1 ;;
esac
cd /tmp
curl -LO https://github.com/awin-g/rustmail/releases/download/v${V}/rustmail-${V}-${ARCH}-linux-gnu.tar.gz
curl -LO https://github.com/awin-g/rustmail/releases/download/v${V}/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
tar xzf rustmail-${V}-${ARCH}-linux-gnu.tar.gz
cd rustmail-${V}-${ARCH}-linux-gnu

./bin/rustmail --version               # 期望 rustmail 0.2.0
# 目标机 glibc 底线自检：最高 GLIBC 符号版本必须 ≤ 本机 glibc
readelf -V bin/rustmail 2>/dev/null | grep -oP 'GLIBC_\K[0-9]+\.[0-9]+' | sort -Vu | tail -1
ldd --version | head -1
```

发布包里的二进制是用 `zig cc` 交叉编到 `<arch>-linux-gnu.2.31` 的，Ubuntu 20.04 及以上都能跑
（x86_64 与 aarch64 都提供官方包）。
如果 `--version` 直接报 `GLIBC_2.xx not found`，说明拿错产物（或者是自己 `cargo build` 的开发机版本），
换回发布包里的 `bin/rustmail`。

> **0.2.0 的升级注意点**（不涉及数据迁移）：
> - 新增 4 个 `[limits]` 字段（`max_connections_per_ip`、`rcpt_probe_threshold`、
>   `rcpt_probe_window_secs`、`max_spool_mib`），都有默认值，旧配置可直接启动；建议显式写入并核对默认值。
> - 认证提交的本域 `From` 现在必须属于当前账号（否则 `550 5.7.1`）；同 IP 未知收件人超过阈值会
>   临时 `450 4.7.1`；993 不再接受 `STARTTLS`；spool 默认上限 2 GiB。
> - systemd 单元新增沙箱硬化项（`ProtectKernelLogs`、`RemoveIPC`、`RestrictRealtime` 等），
>   建议一并替换 `deploy/rustmail.service` 并 `daemon-reload`；`Documentation=` 改为文档站。
> - 回滚到 0.1.2 仍然安全（数据格式与 schema 未变）；若新配置里写了 0.1.2 不认识的字段，
>   回滚时需恢复旧配置（本教程开始时已备份）。

## 3. 替换与重启

```bash
# 1) 保留上一版，便于分钟级回滚
sudo cp -a /opt/rustmail/bin/rustmail /opt/rustmail/bin/rustmail.prev

# 2) 新二进制先落到临时名，校验后再原子替换（避免运行中的进程被写半截）
sudo install -m 0755 bin/rustmail /opt/rustmail/bin/rustmail.new
sudo sha256sum /opt/rustmail/bin/rustmail.new     # 与 sha256sum -c 的输出比对
sudo mv /opt/rustmail/bin/rustmail.new /opt/rustmail/bin/rustmail

# 3) 更新单元文件（v0.2.0 的包里有加固后的 deploy/rustmail.service）
sudo install -m 0644 deploy/rustmail.service /etc/systemd/system/rustmail.service
sudo systemctl daemon-reload
# 建议顺带核对新单元：systemd-analyze security rustmail.service | head -3

# 4) 重启：SIGHUP 只重载证书与 MTA-STS，升级必须 restart 才会换掉进程
sudo systemctl restart rustmail
```

## 4. 升级后验证

```bash
# 版本与进程
/opt/rustmail/bin/rustmail --version
systemctl status rustmail --no-pager

# 五个邮件端口 + 管理 API 都在监听
sudo ss -ltnp | grep -E ':(25|587|465|993|995|8443)\b'

# 新版本若收紧了校验，这一步会暴露配置/证书路径问题
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml --check-config --check-paths

# 面板与反代
curl -sSI -o /dev/null -w '%{http_code}\n' https://mail.example.com/

# TLS 仍正常（跑在真实主机名上时把 127.0.0.1 换成服务器 IP 也可）
echo QUIT | openssl s_client -connect 127.0.0.1:993 -servername mail.example.com 2>/dev/null \
  | openssl x509 -noout -dates

# 无错误日志；队列没有异常堆积
sudo journalctl -u rustmail -b -p err --no-pager
curl -s http://127.0.0.1:8443/metrics | grep -E 'rustmail_queue_(depth|deferred|oldest_seconds)'
```

再做一次端到端：外部信箱发一封进来、本域账号发一封出去、用 IMAP 客户端收一次。
建议观察 24 小时再删除 `rustmail.prev`，磁盘紧张时至少保留到下一次成功升级。

## 5. 回滚

```bash
sudo install -m 0755 /opt/rustmail/bin/rustmail.prev /opt/rustmail/bin/rustmail
sudo systemctl restart rustmail
/opt/rustmail/bin/rustmail --version          # 确认回到 0.1.2
```

回滚不需要改数据（见 §6）。如果升级前后改过配置，把副本一起放回：

```bash
sudo install -m 0640 -o root -g rustmail /root/config.toml.bak /etc/rustmail/config.toml
sudo systemctl restart rustmail
```

## 6. 配置与数据兼容性

配置解析是严格的（`deny_unknown_fields` + 加载即校验），不兼容的表现是**直接启动失败**，
而不是「带着错配置跑起来」——这是好事，回滚也简单。

| 数据 | 升级影响 | 回滚影响 |
|---|---|---|
| Maildir（`/var/mail`） | 布局稳定（UID 前缀 + 标准 `:2,` flags） | 上一版可直接读 |
| 账号库 `rustmail.db` | 幂等建表 / `ALTER TABLE` 演进，不升 `user_version` | 上一版忽略新增表即可启动 |
| 面板库 `admin.db` | 同上（BYOD 启用时还含用户域 DKIM 私钥） | 同上 |
| 每用户 `index.db` | 索引可丢弃可重建 | 上一版按自己的 schema 使用或重建 |
| 出站 spool | 目录布局（`queue/ active/ deferred/ failed/`）稳定 | 上一版继续消费 |
| MTA-STS 策略文件 | 启动/`SIGHUP` 时重新生成 | 重新生成 |

所以「升级失败就换回上一版二进制」是安全操作；新版本写入的、上一版不认识的数据不会损坏库。
0.2.0 没有破坏性的数据格式变更，也没有升 `user_version`。
需要留意的历史包袱：索引里缓存过渲染结果时，新版本改了渲染逻辑不会自动失效，
必要时按[存储设计](../architecture/storage.md) §9 做一次性清理或重建索引。

## 7. 常见失败

| 现象 | 原因 | 处理 |
|---|---|---|
| 启动即退出，日志含 `GLIBC_2.xx not found` | 用了开发机 `cargo build` 的产物 | 换发布包里的 `bin/rustmail` |
| 启动失败，报未知配置字段 | 配置里有本版本不认识的键 | `--check-config` 定位，按[配置参考](../deployment/configuration.md) 修正 |
| 端口绑定失败 | 旧进程没退干净，或单元被 drop-in 覆盖丢了 capability | `ss -ltnp`、`systemctl cat rustmail` |
| 面板 502 | 8443 未监听（进程启动失败） | `journalctl -u rustmail -b`，先修启动问题 |
| 升级后内存告警 | cgroup 仍是升级前的值 / `[memory]` 配置变化 | 核对 `MemoryMax=200M` 与 `soft_limit_mib` / `hard_limit_mib` |
| 回滚后起不来 | 上一版读到了新配置的新键 | 放回 `/root/config.toml.bak` 再重启 |
| 升级后证书报错 | 新版本收紧了证书/私钥权限校验 | 私钥 `0600 rustmail:rustmail`、证书 `0644`，见 [TLS](../deployment/tls.md) §2 |

## 下一步

| 我想…… | 去看 |
|---|---|
| 升级前把备份做扎实 | [备份与恢复](../deployment/backup-restore.md) |
| 逐项核对配置字段 | [配置参考](../deployment/configuration.md) |
| 看安装路径与 systemd 单元细节 | [安装与首次启动](../deployment/install.md) |
| 判断上线是否达标 | [验证快照](../operations/verification.md) |
| 升级后出问题 | [故障排查](../deployment/troubleshooting.md) |
