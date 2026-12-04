# 备份与恢复

rustmail 的数据全部落在文件系统上：邮件在 `/var/mail`（Maildir），账号与索引在
`/var/lib/rustmail` 与各用户的 `.rustmail/` 下，出站队列在 `/var/spool/rustmail`，
配置与密钥在 `/etc/rustmail`。备份 = 把这几个目录收起来；恢复 = 放回原位并让索引自愈。

## 1. 要备什么

| 路径 | 内容 | 必要性 | 备注 |
|---|---|---|---|
| `/var/mail` | 每用户 Maildir 与 `.rustmail/` 索引 | **必须** | 邮件本体；索引可重建 |
| `/var/lib/rustmail/rustmail.db` | 账号、口令哈希、登录名 | **必须** | 丢了等于所有账号重建 |
| `/var/lib/rustmail/admin.db` | 面板写过的东西（规则、域名、审计索引） | 必须 | 与 `rustmail.db` 一起备/一起恢复 |
| `/var/spool/rustmail` | 出站队列（`queue/ active/ deferred/ failed/`） | 建议 | 不备则重启后在途邮件丢失 |
| `/etc/rustmail/config.toml` | 配置 | **必须** | `0640 root:rustmail` |
| `/etc/rustmail/dkim/` | DKIM 私钥 | **必须** | 丢了就要换 selector 重发 DNS |
| `/etc/rustmail/tls/` | 证书与私钥 | 建议 | 可重签，但重签期间客户端会告警 |
| `/var/log/rustmail/audit.jsonl` | 审计日志（append-only） | 可选 | 合规/取证需要时备 |
| `/var/lib/rustmail/mta-sts/` | MTA-STS 策略文件 | 不需要 | 启动与 `SIGHUP` 时自动重生成 |

不要备份的：journald 日志（`/var/log/journal`，用 `journalctl` 管理）、构建产物、`/tmp`。

## 2. 一致性与停机窗口

| 数据 | 热备是否安全 | 正确做法 |
|---|---|---|
| Maildir（`cur/ new/`） | 是 | 文件一旦落到 `new/` 就不再改写，`rsync` 直接同步；排除 `tmp/`（写入中的半成品） |
| `rustmail.db`、`admin.db` | 否（WAL 模式下直接拷可能不一致） | `sqlite3 <db> ".backup '<dest>'"`，或**停服务**后整体打包 |
| 每用户 `.rustmail/index.db` | 否 | 同 SQLite；也可以不备，恢复了会按 Maildir 重建 |
| `/var/spool/rustmail` | 基本安全 | 与 Maildir 同一窗口内同步即可 |

两种可落地的模式：

- **短停机快照（最省心，推荐）**：`systemctl stop rustmail` → 打包上述目录 → 启动。
  小站点的窗口通常几十秒，队列在 stop 时会把 in-flight 消息写回 `deferred/`。
- **热备**：Maildir 用 `rsync` 增量；两个账号库用 `sqlite3 ".backup"`；spool 整体复制。
  恢复时若索引与 Maildir 有微小差异，由启动校准修正（§5）。

## 3. 备份脚本示例

```bash
#!/bin/sh
# /usr/local/sbin/rustmail-backup.sh —— 短停机快照，保留最近 7 份
set -eu

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
ROOT=/srv/backup/rustmail
DEST="$ROOT/$STAMP"
mkdir -p "$DEST"

# 1) 停服务，拿到一致快照；退出时无论成败都启动
systemctl stop rustmail
trap 'systemctl start rustmail' EXIT

# 2) 账号库：即便停机，也用 .backup 保证 SQLite 头与 WAL 一致
sqlite3 /var/lib/rustmail/rustmail.db ".backup '$DEST/rustmail.db'"
sqlite3 /var/lib/rustmail/admin.db    ".backup '$DEST/admin.db'"

# 3) 邮件、队列、配置与密钥
rsync -aHAX --numeric-ids /var/mail/                 "$DEST/mail/"
rsync -aHAX --numeric-ids /var/spool/rustmail/       "$DEST/spool/"
tar -C / -czf "$DEST/etc-rustmail.tar.gz" etc/rustmail

# 4) 校验与留档
( cd "$DEST" && sha256sum rustmail.db admin.db etc-rustmail.tar.gz > SHA256SUMS )
echo "backup $STAMP done: $DEST"

# 5) 只保留最近 7 份
ls -1dt "$ROOT"/*/ | tail -n +8 | xargs -r rm -rf
```

```bash
sudo chmod 0750 /usr/local/sbin/rustmail-backup.sh
sudo mkdir -p /srv/backup/rustmail
```

用 systemd timer 每天一次（也可换成 cron）：

```ini
# /etc/systemd/system/rustmail-backup.service
[Unit]
Description=rustmail backup snapshot
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/rustmail-backup.sh
```

```ini
# /etc/systemd/system/rustmail-backup.timer
[Unit]
Description=Daily rustmail backup
[Timer]
OnCalendar=*-*-* 03:30:00
Persistent=true
[Install]
WantedBy=timers.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now rustmail-backup.timer
systemctl list-timers | grep rustmail-backup
```

最后把 `/srv/backup/rustmail` 同步到另一台机器或对象存储；备份和主机同盘等于没备份。
申请证书的私钥、DKIM 私钥都在 `/etc/rustmail`，备份介质本身要限权（`0700`）。

## 4. 恢复步骤

```bash
# 1) 停服务（不要在运行中覆盖库文件）
sudo systemctl stop rustmail

# 2) 还原账号库与邮件
sudo install -m 0600 -o rustmail -g rustmail <backup>/rustmail.db /var/lib/rustmail/rustmail.db
sudo install -m 0600 -o rustmail -g rustmail <backup>/admin.db    /var/lib/rustmail/admin.db
sudo rsync -aHAX <backup>/mail/  /var/mail/
sudo rsync -aHAX <backup>/spool/ /var/spool/rustmail/
sudo tar -C / -xzf <backup>/etc-rustmail.tar.gz      # 配置 + 证书 + DKIM 私钥

# 3) 权限：目录 0700、配置 0640 root:rustmail、私钥 0600
sudo chown -R rustmail:rustmail /var/mail /var/lib/rustmail /var/spool/rustmail
sudo chmod 0700 /var/lib/rustmail /var/spool/rustmail
sudo chown root:rustmail /etc/rustmail/config.toml
sudo chmod 0640 /etc/rustmail/config.toml
sudo chown -R rustmail:rustmail /etc/rustmail/dkim && sudo chmod 0600 /etc/rustmail/dkim/*.pem
sudo chown -R rustmail:rustmail /etc/rustmail/tls
sudo chmod 0600 /etc/rustmail/tls/privkey.pem && sudo chmod 0644 /etc/rustmail/tls/fullchain.pem

# 4) 先校验再启动
sudo -u rustmail /opt/rustmail/bin/rustmail --config /etc/rustmail/config.toml \
  --check-config --check-paths
sudo systemctl start rustmail
sudo systemctl status rustmail --no-pager

# 5) 补默认邮箱（导入/恢复的账号可能只有 INBOX），并让索引自愈
sudo -u rustmail /opt/rustmail/bin/rustmail user repair-mailboxes \
  --config /etc/rustmail/config.toml
```

```bash
# 6) 验收：端口、证书、收发各一条
ss -ltnp | grep -E ':(25|587|465|993|995|8443)\b'
echo QUIT | openssl s_client -connect 127.0.0.1:993 -servername mail.example.com 2>/dev/null \
  | openssl x509 -noout -dates
journalctl -u rustmail -b -p err --no-pager
```

恢复后第一次启动会在后台跑「启动校准」，把 Maildir 与索引对齐，属正常现象；
日志里出现 `校准：已修复索引与磁盘差异` 说明校准生效了。

## 5. 索引自愈

设计前提：**索引可丢弃、邮件不能丢**。

- 启动时对每个用户、每个邮箱做增量校准：文件有 UID 前缀但索引没有 → 补录并复用 UID；
  索引有行但文件不存在 → 删行并写墓碑；文件名 flags 与索引不一致 → 以文件为准。
- 默认邮箱（`Sent/Drafts/Trash/Junk/Archive`）缺失时用
  `rustmail user repair-mailboxes` 幂等补建；已存在的邮箱不动邮件、UID、UIDVALIDITY。
- 手动删索引是最后手段：停机后把 `<user>/.rustmail/index.db` 移走，再启动，
  会重新建库并按 Maildir 扫描补录。代价是索引里才有的状态（关键字标、modseq、配额快照）
  丢失，客户端需要重新同步；**不要**把它当成常规恢复手段。
- 索引损坏不会导致退信：收信先落 Maildir 再记索引，崩溃窗口内未确认的写入按协议允许重试。

## 6. 演练建议

每季度至少一次：

1. 在临时目录（或另一台机器）按 §4 恢复一份备份，用 `--check-config --check-paths` 验证；
2. 用 IMAP 客户端连上去，抽查 `INBOX`/`Sent` 的邮件数、最近几封内容、标志位；
3. 检查队列恢复情况（面板 `GET /api/queue` 或 `/var/spool/rustmail/queue` 文件数）；
4. 记录恢复耗时与遇到的问题，发现缺口就改脚本，而不是等真出事再试。

## 相关阅读

- [部署总览](index.md)
- [安装步骤](install.md)：目录与权限
- [配置参考](configuration.md)：`[server]` 路径字段
- [升级与回滚](upgrade.md)：升级前必须先备份
- [故障排查](troubleshooting.md)：索引与队列相关症状
- [存储设计](../architecture/storage.md)：Maildir 布局、崩溃一致性与启动校准
- [出站队列](../architecture/queue.md)：spool 布局与 at-least-once 语义
