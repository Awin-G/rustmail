# 升级与回滚

rustmail 是单二进制 + 文件系统状态：升级就是替换 `/opt/rustmail/bin/rustmail` 后重启，
回滚就是把上一版二进制换回来。风险集中在三处：**二进制与目标机 glibc 不匹配**、
**配置里出现新版本不认识的键**、**升级前没备份**。本页按这个顺序展开。

## 1. 升级前检查

```bash
# 1) 记录当前版本与产物指纹，回滚时用来确认换回了哪一版
/opt/rustmail/bin/rustmail --version
sha256sum /opt/rustmail/bin/rustmail

# 2) 现有配置能被当前版本完整接受
sudo -u rustmail /opt/rustmail/bin/rustmail --config /etc/rustmail/config.toml \
  --check-config --check-paths

# 3) 备份（邮件、账号库、spool、配置与密钥）——见 backup-restore.md
sudo /usr/local/sbin/rustmail-backup.sh

# 4) 磁盘与队列：磁盘留出 ≥ 新二进制 + 队列余量；队列尽量清空再升级
df -h /var /var/spool
curl -s http://127.0.0.1:8443/metrics | grep -E 'rustmail_queue_(depth|deferred)'
```

新版本的变更点（新增/改名的配置键、schema 变化、依赖变化）以仓库的发布说明与
`docs/deployment/configuration.md` 为准；不要凭记忆升级。

## 2. 准备二进制

生产二进制必须用 `deploy/build-for-prod.sh` 产出（zig cc 交叉编译到
`<arch>-linux-gnu.2.31`）；`x86_64` 产物在 `target/prod-glibc231/release/rustmail`，
`aarch64` 产物在 `target/prod-glibc231-aarch64/release/rustmail`：

```bash
./deploy/build-for-prod.sh                  # 本机架构 x86_64
./deploy/build-for-prod.sh --arch aarch64   # 交叉编译 arm64

# 上线前必查：ELF 架构正确、最高 GLIBC 符号版本不得超过目标机的 glibc
file target/prod-glibc231/release/rustmail
readelf -V target/prod-glibc231/release/rustmail 2>/dev/null \
  | grep -oP 'GLIBC_\K[0-9]+\.[0-9]+' | sort -Vu | tail -1
sha256sum target/prod-glibc231/release/rustmail
```

也可以直接从 [GitHub Release](https://github.com/awin-g/rustmail/releases) 下载对应架构的
`rustmail-X.Y.Z-<arch>-linux-gnu.tar.gz` 并用 `SHA256SUMS` 校验。

直接在开发机上 `cargo build --release` 的产物会要求更新的 glibc，拷到老发行版上会以
`version 'GLIBC_2.xx' not found` 启动失败——这类产物只能用于本地测试。

## 3. 替换与重启

```bash
# 1) 保留上一版，便于分钟级回滚
sudo cp -a /opt/rustmail/bin/rustmail /opt/rustmail/bin/rustmail.prev

# 2) 新二进制先落到临时名，校验后再原子替换（避免运行中的进程被写半截）
sudo install -m 0755 target/prod-glibc231/release/rustmail /opt/rustmail/bin/rustmail.new
sudo sha256sum /opt/rustmail/bin/rustmail.new        # 与构建机上的 sha256 比对
sudo mv /opt/rustmail/bin/rustmail.new /opt/rustmail/bin/rustmail

# 3) 单元文件有变化时一并更新
sudo install -m 0644 deploy/rustmail.service /etc/systemd/system/rustmail.service
sudo systemctl daemon-reload

# 4) 重启（SIGHUP 只重载证书与 MTA-STS，不重读配置，升级必须 restart）
sudo systemctl restart rustmail
```

## 4. 升级后验证

```bash
# 版本与进程
/opt/rustmail/bin/rustmail --version
systemctl status rustmail --no-pager

# 五个邮件端口 + 管理 API 都在监听
ss -ltnp | grep -E ':(25|587|465|993|995|8443)\b'

# 配置与证书路径仍有效（新版本若收紧了校验，这里会暴露）
sudo -u rustmail /opt/rustmail/bin/rustmail --config /etc/rustmail/config.toml \
  --check-config --check-paths

# 面板与反代
curl -sSI -o /dev/null -w '%{http_code}\n' https://mail.example.com/

# TLS 仍正常
echo QUIT | openssl s_client -connect 127.0.0.1:993 -servername mail.example.com 2>/dev/null \
  | openssl x509 -noout -dates

# 无错误日志；队列没有异常堆积
journalctl -u rustmail -b -p err --no-pager
curl -s http://127.0.0.1:8443/metrics | grep -E 'rustmail_queue_(depth|deferred|oldest_seconds)'
```

再做一次端到端：外部信箱发一封进来、本域账号发一封出去、用 IMAP 客户端收一次。
建议观察 24 小时再删除 `rustmail.prev`，磁盘紧张时可只留这一份。

## 5. 回滚

```bash
sudo install -m 0755 /opt/rustmail/bin/rustmail.prev /opt/rustmail/bin/rustmail
sudo systemctl restart rustmail
/opt/rustmail/bin/rustmail --version          # 确认回到上一版
```

回滚不需要改数据（见 §7）。如果升级前改过 `config.toml`，把升级前的副本一起放回：

```bash
sudo install -m 0640 -o root -g rustmail /root/config.toml.bak /etc/rustmail/config.toml
```

## 6. 配置不兼容时的行为

配置解析是严格的（`deny_unknown_fields` + 加载即校验），不兼容的表现是**直接启动失败**，
而不是"带着错配置跑起来"：

| 情况 | 行为 | 定位方式 |
|---|---|---|
| 配置里有多余/拼错的键 | 解析失败，服务不启动 | `--check-config` 报未知字段 |
| `[server]` / `[listen]` / `[tls]` 缺字段 | 解析失败（这三段没有默认值） | 报错指向缺失字段 |
| `listen.admin` 不是回环 | 校验失败 | 错误信息明确要求回环 |
| 数值越界（内存、限额、超时、枚举值） | 校验失败 | 报错给出允许区间 |
| 新版本新增了必填项/改了默认值 | 可能在 `--check-config` 或启动装配阶段失败 | 对照 `configuration.md` 补齐 |

操作习惯：

1. 覆盖 `/etc/rustmail/config.toml` 前先留副本（`cp -a` 到 `/root/`）；
2. **先**用新二进制 `--check-config` 验证新配置，**再** `systemctl restart`；
3. 记住 `systemctl reload`（SIGHUP）**只**重载证书与重新生成 MTA-STS 策略，改了任何配置字段
   都必须 `restart` 才生效；
4. 回滚时把升级前的配置副本一起放回：新版本可能已经写过新键，上一版会因未知字段拒绝启动。

## 7. 数据兼容性

| 数据 | 升级影响 | 回滚影响 |
|---|---|---|
| Maildir（`/var/mail`） | 布局稳定：文件名含 UID 前缀 + 标准 `:2,` flags | 上一版可直接读 |
| 账号库 `rustmail.db` | schema 用幂等建表/`ALTER TABLE` 演进；不升 `user_version` | 上一版忽略新增表即可启动 |
| 面板库 `admin.db` | 同上 | 同上 |
| 每用户 `index.db` | 索引可丢弃可重建 | 上一版按自己的 schema 使用或重建 |
| 出站 spool | 目录布局（`queue/ active/ deferred/ failed/`）稳定 | 上一版继续消费 |
| MTA-STS 策略文件 | 升级/重启时重新生成 | 重新生成 |

回滚期间新版本写入的、上一版不认识的数据（例如新表里的记录）不会损坏库；重新升级回来
即可继续使用。反过来，上一版写的数据新版本都认识——所以"升级失败就换回上一版二进制"
是安全操作。

需要留意的历史包袱：索引里缓存过渲染结果时，新版本改了渲染逻辑不会自动失效，
必要时按 [storage.md](../architecture/storage.md) §9 的说明做一次性清理或重建索引。

## 8. 常见失败

| 现象 | 原因 | 处理 |
|---|---|---|
| 启动即退出，日志含 `GLIBC_2.xx not found` | 用了开发机构建的二进制 | 重新用 `build-for-prod.sh` 产出并替换 |
| 启动失败，报未知配置字段 | 配置里有本版本不认识的键 | `--check-config` 定位，按 `configuration.md` 修正 |
| 端口绑定失败 | 旧进程没退干净，或单元被 drop-in 覆盖丢了 capability | `ss -ltnp`、`systemctl cat rustmail` |
| 面板 502 | 8443 未监听（进程启动失败） | 看 `journalctl -u rustmail -b` |
| 升级后内存告警 | cgroup 仍是升级前的值 / 新版本默认值变化 | 核对 `MemoryMax=200M` 与 `[memory]` 配置 |
| 回滚后起不来 | 上一版读到了新配置的新键 | 放回升级前的 `config.toml` 副本 |

## 相关阅读

- [部署总览](index.md)
- [构建与产物](build.md)：生产二进制与 GLIBC 校验
- [安装步骤](install.md)：systemd 单元、capability、目录权限
- [配置参考](configuration.md)：全部字段与默认值
- [备份与恢复](backup-restore.md)：升级前必做
- [故障排查](troubleshooting.md)
- [存储设计](../architecture/storage.md)：索引可重建与摘要缓存失效
