# 备份与恢复

rustmail 的数据全部落在文件系统上：邮件在 `/var/mail`（Maildir），账号与索引在
`/var/lib/rustmail` 与各用户的 `.rustmail/` 下，出站队列在 `/var/spool/rustmail`，
配置与密钥在 `/etc/rustmail`。备份 = 把这几个目录收起来；恢复 = 放回原位并让索引自愈。

> **摘要**：日常用 `deploy/backup.sh`（安装为 `/usr/local/sbin/rustmail-backup.sh`）+
> `rustmail-backup.timer` 每日 03:30 自动备份；`--verify` 校验归档；`--restore` 做安全恢复；
> 手工命令与脚本仍保留在 §5/§6 作为对照与救急。**备份必须离机并加密**，因为归档里有
> DKIM/TLS 私钥和 `admin.db` 里的 BYOD 私钥。

## 1. 要备什么

| 路径 | 内容 | 必要性 | 备注 |
|---|---|---|---|
| `/var/mail` | 每用户 Maildir 与 `.rustmail/` 索引 | **必须** | 邮件本体；索引可重建 |
| `/var/lib/rustmail/rustmail.db` | 账号、口令哈希、登录名 | **必须** | 丢了等于所有账号重建 |
| `/var/lib/rustmail/admin.db` | 面板写过的东西（规则、域名、审计索引）与 **BYOD 用户域 DKIM 私钥** | **必须** | 与 `rustmail.db` 一起备/一起恢复；保密等级等同私钥 |
| `/var/spool/rustmail` | 出站队列（`queue/ active/ deferred/ failed/`） | 建议 | 脚本默认**不**备；需要时加 `--include-spool` |
| `/etc/rustmail/config.toml` | 配置 | **必须** | `0640 root:rustmail` |
| `/etc/rustmail/dkim/` | DKIM 私钥 | **必须** | 丢了就要换 selector 重发 DNS |
| `/etc/rustmail/tls/` | 证书与私钥 | 建议 | 可重签，但重签期间客户端会告警 |
| `/var/log/rustmail/audit.jsonl` | 审计日志（append-only） | 可选 | 合规/取证需要时单独备；**脚本不含** |
| `/var/lib/rustmail/mta-sts/` | MTA-STS 策略文件 | 不需要 | 启动与 `SIGHUP` 时自动重生成（脚本仍会一并带上） |
| `/var/lib/rustmail/spill/` | 大邮件落盘临时区 | 不需要 | 脚本随 `/var/lib/rustmail` 一并打包，但不保证一致 |

不要备份的：journald 日志（`/var/log/journal`，用 `journalctl` 管理）、构建产物、`/tmp`。

`deploy/backup.sh` 默认打包 `/etc/rustmail`、`/var/lib/rustmail`、`/var/mail`；
`--include-spool` 再加上 `/var/spool/rustmail`。审计日志不在脚本内，按需另外同步。

## 2. 一致性与停机窗口

| 数据 | 热备是否安全 | 正确做法 |
|---|---|---|
| Maildir（`cur/ new/`） | 是 | 文件一旦落到 `new/` 就不再改写；**排除 `tmp/`**（写入中的半成品） |
| `rustmail.db`、`admin.db` | 否（WAL 模式下直接拷可能不一致） | `sqlite3 <db> ".backup '<dest>'"`，或**停服务**后整体打包 |
| 每用户 `.rustmail/index.db` | 否 | 同 SQLite；也可不备，恢复后按 Maildir 重建（索引可丢弃、邮件不能丢） |
| `/var/spool/rustmail` | 基本安全 | 与 Maildir 同一窗口内同步；队列会随投递变化，热备不保证逐条精确 |

两种可落地的模式：

- **短停机快照（最省心）**：`systemctl stop rustmail` → 打包上述目录 → 启动。
  小站点的窗口通常几十秒，队列在 stop 时会把 in-flight 消息写回 `deferred/`。
- **热备（脚本默认）**：Maildir 直接读 `cur/new`（跳过 `tmp/`）；账号库、管理库与每用户索引
  用 `sqlite3 .backup` 在线备份，并在备份后执行 `PRAGMA integrity_check`；spool 仅在
  `--include-spool` 时读取。热备可用，但**跨目录不是全局原子快照**：恢复后由启动校准对齐
  Maildir 与索引（§10），极少数情况下可能丢在途队列条目或刚提交的索引行。

没有 `sqlite3` 时脚本会回退为 `cp` 直接复制数据库（并打警告）：**热备一致性无法保证**，
建议安装 `sqlite3`（Debian/Ubuntu：`sudo apt-get install -y sqlite3`；Arch：
`sudo pacman -S sqlite`）或停服务后再备份。

## 3. 一键备份脚本（推荐）

脚本：`deploy/backup.sh`；systemd 单元：`deploy/rustmail-backup.service` 与
`deploy/rustmail-backup.timer`。

### 3.1 安装

```bash
# 在仓库根目录执行
sudo install -m 0755 deploy/backup.sh /usr/local/sbin/rustmail-backup.sh
sudo install -m 0644 deploy/rustmail-backup.service /etc/systemd/system/rustmail-backup.service
sudo install -m 0644 deploy/rustmail-backup.timer   /etc/systemd/system/rustmail-backup.timer
sudo systemctl daemon-reload
```

安装位置说明：

| 路径 | 用途 |
|---|---|
| `/usr/local/sbin/rustmail-backup.sh` | 脚本本体；unit 的 `ExecStart` 与 `upgrade.md` 引用的手工命令都是这个路径 |
| `/etc/systemd/system/rustmail-backup.service` | `oneshot` 备份服务，由 timer 触发或手工 `systemctl start` |
| `/etc/systemd/system/rustmail-backup.timer` | 每日定时器（`enable --now` 它） |

也可以直接从仓库运行 `sudo deploy/backup.sh`（用于试跑/开发）；生产建议按上表安装。

### 3.2 脚本做什么

1. 在备份目录内建 `0700` 临时暂存目录，把 `/etc/rustmail`、`/var/lib/rustmail`、`/var/mail`
   （以及可选的 `/var/spool/rustmail`）复制进去：
   - 跳过 Maildir 的 `tmp/`（`Maildir/tmp` 与 `Maildir/.*/tmp`）；
   - 跳过 SQLite 库文件及其 `-wal`/`-shm`/`-journal`，改由在线备份生成一致副本；
   - 符号链接解引用为实际内容，归档只含普通文件与目录（便于安全校验/恢复）。
2. 对 `rustmail.db`、`admin.db`、每用户 `.rustmail/index.db` 逐个执行
   `sqlite3 <src> ".backup '<dest>'"`，再做 `PRAGMA integrity_check`（必须返回 `ok`）。
   找不到 `sqlite3` 时回退 `cp` 并输出警告。
3. 写 `MANIFEST.txt`（时间、主机、包含内容、SQLite 方式/版本、DB 数量、是否含 spool）。
4. 打包成 `rustmail-YYYYmmdd-HHMMSS.tar.gz`（**本地时间**），生成同名 `.sha256`；
   归档与校验文件权限 `0600`，目标目录 `0700`。
5. 自动校验：`tar -tzf` 结构/条目类型（拒绝绝对路径、`..`、符号链接/硬链接/设备等）+
   `sha256` 比对；校验通过后才轮转旧备份。
6. `--keep N` 只清理匹配 `rustmail-YYYYmmdd-HHMMSS.tar.gz` 的旧归档（及其 `.sha256`），
   不碰目录里的其他文件；先校验新归档再删旧归档。

脚本不自动 stop/start `rustmail`，也不修改业务目录。

### 3.3 产出与权限

```text
/var/backups/rustmail/                # 0700 root:root（--target 可改；脚本会 chmod 0700）
├── rustmail-20261219-033000.tar.gz          # 0600
└── rustmail-20261219-033000.tar.gz.sha256   # 0600，内容："<sha256>  <归档文件名>"
```

目录里还会有一个 0 字节的 `.backup.lock`（`flock` 并发保护，避免两个备份同时跑）；
它不是备份内容，不会参与轮转。

归档内部布局（相对系统根）：

```text
MANIFEST.txt
etc/rustmail/...
var/lib/rustmail/...
var/mail/...
var/spool/rustmail/...                # 仅 --include-spool 时
```

`MANIFEST.txt` 记录 `sqlite_method=sqlite3 .backup（在线备份）` 或 `raw-copy`、
`sqlite_dbs=N`、`spool_included=yes|no`、`created_at_utc` 等；恢复前可用
`tar -xOzf <归档> MANIFEST.txt` 查看。

### 3.4 常用命令与选项

```bash
# 手工备份（默认 /var/backups/rustmail，保留最近 7 份，不含队列）
sudo /usr/local/sbin/rustmail-backup.sh

# 带上出站队列，并保留 14 份
sudo /usr/local/sbin/rustmail-backup.sh --include-spool --keep 14

# 演练：只打印计划，不写任何文件
sudo /usr/local/sbin/rustmail-backup.sh --dry-run

# 校验最新一份；也可指定归档（校验 tar 完整性、条目类型/结构、sha256）
sudo /usr/local/sbin/rustmail-backup.sh --verify
sudo /usr/local/sbin/rustmail-backup.sh --verify /var/backups/rustmail/rustmail-20261219-033000.tar.gz

# 恢复（先停服务；详见 §7）
sudo /usr/local/sbin/rustmail-backup.sh --restore /var/backups/rustmail/rustmail-20261219-033000.tar.gz
```

| 选项 | 说明 |
|---|---|
| `--target DIR` | 备份输出目录；默认 `<root>/var/backups/rustmail`，会被设为 `0700` |
| `--keep N` | 仅保留最近 N 份（默认 7，最小 1）；旧归档与 `.sha256` 一并清理 |
| `--include-spool` | 同时备份 `/var/spool/rustmail` 出站队列（默认不含） |
| `--root PREFIX` | 系统根前缀（默认 `/`）；测试/演练时指向假根目录，不碰真实系统 |
| `--dry-run` | 只打印计划，不写任何文件；可与 `--verify`/`--restore` 组合 |
| `--quiet` / `-q` | 静默：只输出警告/错误（适合 cron） |
| `--no-color` | 禁用颜色；非 TTY 或 `NO_COLOR` 会自动禁用 |
| `--verify [归档]` | 校验指定归档；省略归档时校验目标目录最新一份 |
| `--restore <归档>` | 恢复（`/` 下需要 root；见 §7） |
| `--owner USER:GROUP` | 恢复时属主（默认 `rustmail:rustmail`；非 rustmail 部署或测试用） |
| `--no-checksum` | 校验/恢复时跳过 `.sha256` 比对（仅在丢失 `.sha256` 时救急；不推荐） |
| `--force` | 恢复时即使检测到服务在运行也继续（不推荐） |

退出码：`0` 成功；`1` 运行失败；`2` 用法错误。`--quiet` 下成功无输出，失败仍会打到
stderr。systemd 下输出进 journald：`journalctl -u rustmail-backup -n 100 --no-pager`。

### 3.5 与手工快照的取舍

- 日常/自动：用脚本，热备、带在线 SQLite 备份与校验；
- 升级/迁移/重大变更前：可先 `sudo systemctl stop rustmail` 再跑脚本（快照更一致），
  或使用 §5 的短停机快照；恢复前务必确认服务已停；
- 需要审计日志/更细粒度保留：脚本之外单独同步 `/var/log/rustmail/audit.jsonl`，或改用
  restic/borg 等支持加密与保留策略的工具，并保留本脚本的 SQLite/权限/校验逻辑作参考。

## 4. systemd timer（每日 03:30）

`deploy/rustmail-backup.timer`：

- `OnCalendar=*-*-* 03:30:00`：**系统本地时区** 03:30；
- `RandomizedDelaySec=10min`：03:30 起 0–10 分钟内随机触发，避免多机同时压备份盘；
- `Persistent=true`：停机/关机错过后，下次启动补跑一次；
- `Unit=rustmail-backup.service`：触发 `oneshot` 服务（`ExecStart=/usr/local/sbin/rustmail-backup.sh`）。

```bash
sudo systemctl enable --now rustmail-backup.timer
systemctl list-timers --all | grep rustmail-backup
systemctl status rustmail-backup.timer --no-pager

# 立即测试一次（不等到 03:30）
sudo systemctl start rustmail-backup.service
journalctl -u rustmail-backup -n 80 --no-pager

# 查看上次备份
sudo ls -lh /var/backups/rustmail/
```

需要改目标目录/保留份数/是否含队列时，编辑 `ExecStart`（例如加
`--target /srv/backup/rustmail --keep 14 --include-spool`），然后
`sudo systemctl daemon-reload`。服务以 `root` 运行（读 `/etc/rustmail` 0700 目录与
`/var/mail`，写 `/var/backups/rustmail`）；单元里设了 `ProtectSystem=full`、
`ProtectHome=yes`、`PrivateTmp=yes`、`NoNewPrivileges=yes` 等硬化项，并把 I/O 放到 idle
调度。若把 `--target` 改到 `/var` 之外，可能需要相应调整 `ProtectSystem`/`ReadWritePaths`。

需要固定 UTC 触发时，把 `OnCalendar` 改成 `*-*-* 03:30:00 UTC`。用 cron 代替 timer 时：

```cron
30 3 * * * root /usr/local/sbin/rustmail-backup.sh --quiet
```

## 5. 手工备份脚本示例（自定义流程 / 无 timer 时）

> 下面是短停机快照的独立示例（备份到 `/srv/backup/rustmail`，与 `deploy/backup.sh` 的
> `/var/backups/rustmail` 互不影响），适合不想用 systemd timer、或希望完全停服做一致快照的场景。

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

手工方案需要自行做好：`rsync` 前的 `tmp/` 处理（示例未排除 Maildir `tmp/`，停服后通常已
无写入，但目录可能仍有残留）、密码/密钥权限、异机同步与加密。若同时使用本仓库的
`rustmail-backup.timer`，不要让它和手工方案写同一个脚本路径/目标目录，避免互相覆盖。

## 6. 恢复步骤（手工）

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

`/var/mail` 根目录保持 `0755`，其下用户目录/Maildir 目录 `0700`、文件 `0600`；
`/var/lib/rustmail/mta-sts` 需让 nginx 能遍历：目录 `0755`、文件 `0644`；其余
`/var/lib/rustmail` 仍是 `0700`。用脚本恢复时这些权限会自动处理（见 §7）。

## 7. 用脚本恢复（`--restore`）

`--restore` 是"安全优先"的恢复：**先校验、再动现有数据、失败自动回滚**，但**不会自动
停止/启动 rustmail**，也不自动启停 nginx。

### 7.1 流程

1. 检查：`/` 下要求 root；检测到 `rustmail` 服务仍在运行会拒绝（除非 `--force`，不推荐）；
2. 校验归档：`tar -tzf` 结构 + 条目类型（仅普通文件/目录；拒绝绝对路径、`..`、符号链接等）
   + `.sha256` 比对（`--no-checksum` 仅救急）；
3. 解包到目标根下的临时目录，检查 `etc/rustmail`、`var/lib/rustmail`、`var/mail` 存在；
4. 在暂存目录内按部署规范修复权限/属主（属主默认 `rustmail:rustmail`；`/` 下用户不存在会
   报错，可用 `--owner` 指定；测试根下缺失用户会跳过 `chown` 仅修权限位）；
5. 把现有目标目录改名为 `<路径>.pre-restore-<YYYYmmdd-HHMMSS>` 保留，再把恢复目录移入原位；
   任何一步失败自动把旧目录移回并删除已安装的新目录；
6. 归档不含 `/var/spool/rustmail` 时，现有 spool 原样保留（不删也不覆盖）；含则一并恢复；
7. 打印后续步骤，由你手动 `--check-config --check-paths`、`systemctl start rustmail` 并验
   收；确认无误后再删除 `.pre-restore-*`。

### 7.2 命令

```bash
ARCHIVE=/var/backups/rustmail/rustmail-20261219-033000.tar.gz

# 1) 先停服务（脚本会检查；服务仍在运行会拒绝）
sudo systemctl stop rustmail

# 2) 演练：校验归档并打印计划，不写任何文件
sudo /usr/local/sbin/rustmail-backup.sh --restore "$ARCHIVE" --dry-run

# 3) 正式恢复
sudo /usr/local/sbin/rustmail-backup.sh --restore "$ARCHIVE"

# 4) 校验配置并启动
sudo -u rustmail /opt/rustmail/bin/rustmail --config /etc/rustmail/config.toml \
  --check-config --check-paths
sudo systemctl start rustmail
sudo systemctl status rustmail --no-pager

# 5) 补默认邮箱、抽查邮件/队列；确认后删除旧目录
sudo -u rustmail /opt/rustmail/bin/rustmail user repair-mailboxes \
  --config /etc/rustmail/config.toml
sudo rm -rf /etc/rustmail.pre-restore-* /var/lib/rustmail.pre-restore-* \
            /var/mail.pre-restore-* /var/spool/rustmail.pre-restore-*
```

恢复完成后，建议对照 §6 的验收命令检查端口、证书、IMAP 邮件数/最近邮件/标志位、队列与日志。

### 7.3 测试根（`--root`，不动真实系统）

```bash
# 用假数据目录演练（非 root 也可；测试 root 下跳过 systemd 检查）
/usr/local/sbin/rustmail-backup.sh --root /tmp/ops-test/root --dry-run
/usr/local/sbin/rustmail-backup.sh --root /tmp/ops-test/root
/usr/local/sbin/rustmail-backup.sh --root /tmp/ops-test/root --verify
/usr/local/sbin/rustmail-backup.sh --root /tmp/ops-test/restore-root \
  --owner "$(id -un):$(id -gn)" --restore /tmp/ops-test/root/var/backups/rustmail/rustmail-*.tar.gz
```

`--root` 只影响脚本读取/写入的系统路径与默认备份目录，**不会**调用 systemd。测试数据请放
`/tmp/opencode` 之类临时目录；真实 `/etc/rustmail`、`/var/mail` 不会被碰到。

### 7.4 校验失败与救急

- `--verify` 报 `缺少校验文件`：说明只拿到了归档没有 `.sha256`。先确认传输/来源可信；确实
  只有归档时可加 `--no-checksum`（仅靠 `tar -tzf` 完整性），但这会失去防篡改/防损坏比对，
  **不推荐**；
- 报 `路径穿越条目` / `归档含非普通文件/目录`：归档不是本脚本生成或被篡改，**不要恢复**；
- 报 `sha256 校验失败`：归档损坏或被替换，重新从源端/加密备份取；
- 恢复中途失败：脚本已自动回滚并保留 `.pre-restore-*`；先检查磁盘空间、权限、挂载点与
  归档完整性，再决定重试或走 §6 手工恢复。若 `.pre-restore-*` 残留，磁盘上的现有数据仍是
  恢复前状态，可把它们移回原位。

## 8. 异机恢复

目标：备份机/新主机接管邮件服务。归档自带 `/etc/rustmail`、两个账号库、Maildir 与索引；
**不要**在旧主机仍在收发时把同一份数据恢复到新主机并同时对外服务（会产生分叉/重复投递）。

### 8.1 准备目标主机

1. 安装与备份时相同/兼容版本的 rustmail 二进制到 `/opt/rustmail/bin/rustmail`，创建
   `rustmail` 系统用户与目录（见[安装步骤](install.md) §1–§2）；本步骤**先不启动**服务；
2. 把归档与 `.sha256` 复制到目标机的 `/var/backups/rustmail/`（保持 `0600`，目录 `0700`），
   并校验传输后 sha256 一致；
3. 确认目标机磁盘空间至少能容纳归档解包后的 Maildir + 库 + 余量；
4. 先 `--verify` 与 `--dry-run` 再正式 `--restore`：

```bash
# 在源机/备份机
sha256sum rustmail-YYYYmmdd-HHMMSS.tar.gz
scp rustmail-YYYYmmdd-HHMMSS.tar.gz rustmail-YYYYmmdd-HHMMSS.tar.gz.sha256 \
  root@new-host:/var/backups/rustmail/

# 在目标机（先不启动服务）
sudo install -m 0755 deploy/backup.sh /usr/local/sbin/rustmail-backup.sh
sudo /usr/local/sbin/rustmail-backup.sh --verify /var/backups/rustmail/rustmail-YYYYmmdd-HHMMSS.tar.gz
sudo /usr/local/sbin/rustmail-backup.sh --restore /var/backups/rustmail/rustmail-YYYYmmdd-HHMMSS.tar.gz --dry-run
sudo /usr/local/sbin/rustmail-backup.sh --restore /var/backups/rustmail/rustmail-YYYYmmdd-HHMMSS.tar.gz
```

### 8.2 切换与验收

1. **先停旧主机**（`sudo systemctl stop rustmail`），最好再做网络隔离，避免旧主机继续收信/
   重试队列；把旧主机的 DNS TTL 提前调低；
2. 目标机按 §7.2 第 4–5 步启动；若主机名/IP/域名变化，编辑 `/etc/rustmail/config.toml` 的
   `[server] hostname` / `domains` / `[listen]`，并按实际更新：
   - DNS：MX、A/AAAA、SPF、DKIM（selector 不变时记录不变）、DMARC、MTA-STS（`_mta-sts` TXT）；
   - 证书：若域名未变，归档里的证书可直接用；若主机名变化，需重签并更新 `/etc/rustmail/tls/`
     与 nginx 证书，再 `SIGHUP`/重启；
   - 队列：若归档含 spool（`--include-spool`），恢复后在途邮件会继续投递；若未含，旧队列
     未迁入，需要旧主机先清空队列或手工迁移 `/var/spool/rustmail`；
   - BYOD 域名：`admin.db` 已随归档恢复；若服务主机名变化，按 BYOD 文档检查 DNS 验证与审批状态；
3. 验收（与 §6 相同）：端口 `25/587/465/993/995/8443`、证书日期、`--check-config --check-paths`、
   IMAP 登录/邮件数/最近邮件/标志位、发一封测试信、`journalctl -u rustmail -b -p err`；
4. 确认新主机正常后再切回 DNS/撤销旧主机；旧的 `.pre-restore-*` 与旧主机数据按保留策略处理。

### 8.3 常见坑

- **旧主机没停/没隔离**：两边都收信、各自重试队列，恢复后会出现重复或丢信；至少-stop 旧服务；
- **只恢复 Maildir 不恢复索引**：可启动自愈，但客户端会重新同步；脚本会同时恢复索引库；
- **权限没修**：`rustmail` 用户读不到 `0600` 的 DKIM/TLS 私钥或 `0700` 的数据目录；脚本恢复
  会自动修权限，手工恢复按 §6 第 3 步；
- **目标机有旧配置/旧数据**：`--restore` 会先改名保留为 `*.pre-restore-*`，但请确认磁盘空间；
- **归档缺 `.sha256`**：先补齐再恢复；不要常规使用 `--no-checksum`。

## 9. 加密、异地与保留策略

### 9.1 为什么必须加密 + 离机

归档里有：DKIM 私钥、TLS 私钥、`admin.db` 中的 BYOD 用户域 DKIM 私钥、账号口令哈希、
全部邮件内容（个人隐私）。脚本在本机只保证目录 `0700`、归档/校验文件 `0600`；**同盘备份
等于没备份，明文备份带走等于泄露密钥与邮件**。

- **3-2-1 原则**：至少 3 份副本、2 种介质、1 份异地；例如本机 `/var/backups/rustmail` +
  备份机磁盘 + 异地/对象存储；
- **离机前加密**：用 `age`、GPG 或 restic/borg 等加密仓库；不要把明文 `tar.gz` 放进共享
  目录、公共对象存储桶或网盘；
- **密钥与密文分离**：加密私钥/口令保存在离线位置或密码管理器，不要和备份放同一目录/同一
  台机器；丢失解密密钥 = 备份不可用；
- **对象存储**：若用云对象存储，至少启用服务端加密 + 桶私有 + 最小权限 + 版本/对象锁，并
  确认服务商/租户边界满足你的合规要求；高敏感场景仍应客户端加密；
- **传送**：`scp`/`rsync` over SSH 或加密通道；到站后校验 sha256；
- **审计日志**：脚本不含 `/var/log/rustmail/audit.jsonl`；合规需要时单独加密备份。

`age` 示例（仅示意，按实际收件人/密钥路径替换）：

```bash
# 加密（在邮件主机或备份机）
age -r "$AGE_RECIPIENT" -o /var/backups/rustmail/rustmail-YYYYmmdd-HHMMSS.tar.gz.age \
  /var/backups/rustmail/rustmail-YYYYmmdd-HHMMSS.tar.gz
sha256sum /var/backups/rustmail/rustmail-YYYYmmdd-HHMMSS.tar.gz.age \
  > /var/backups/rustmail/rustmail-YYYYmmdd-HHMMSS.tar.gz.age.sha256

# 恢复前解密到 0600 文件（校验 .sha256 仍由脚本对明文归档做）
age -d -i /path/to/age-key.txt -o /var/backups/rustmail/restore.tar.gz \
  /var/backups/rustmail/rustmail-YYYYmmdd-HHMMSS.tar.gz.age
chmod 0600 /var/backups/rustmail/restore.tar.gz
```

若用 restic/borg 托管备份，保留本脚本产出的 `.tar.gz`/`.sha256` 作为恢复单元即可；异机
恢复前先在临时目录/测试根演练一次（`--root`）。

### 9.2 保留策略

- **本机**：脚本默认保留最近 7 份（`--keep 7`），每小时/每日按盘量调整；只清理匹配
  `rustmail-YYYYmmdd-HHMMSS.tar.gz` 的归档及 `.sha256`，不碰其他文件；
- **离机**：建议至少保留 30 天日备 + 每月 1 份保留更长（如 6–12 个月），用 GFS/对象存储
  生命周期或 restic/borg 的 `forget --keep-daily/--keep-monthly`；保留策略要和恢复演练绑定，
  别保留一堆从未验证过的归档；
- **扩容/清理**：备份前确认目标分区余量；每份备份大小约等于 `/etc/rustmail` +
  `/var/lib/rustmail` + `/var/mail`（含 spool 再加队列）。磁盘告警见
  [监控与可观测性](../operations/observability.md)（`RustmailDiskSpaceLow` 等）；
- **暂停/退役**：停用或迁移后保留最后一份完整备份与解密密钥，按数据保留/隐私要求销毁
  其余副本与 `.pre-restore-*`。

### 9.3 权限与保密提醒

| 路径/文件 | 属主:属组 | 权限 |
|---|---|---|
| `/var/backups/rustmail`（`--target`） | `root:root` | `0700` |
| `rustmail-*.tar.gz`、`*.sha256` | `root:root` | `0600` |
| `/etc/rustmail` | `rustmail:rustmail` | `0700` |
| `/etc/rustmail/config.toml` | `root:rustmail` | `0640` |
| `/etc/rustmail/dkim/*` | `rustmail:rustmail` | `0600` |
| `/etc/rustmail/tls/privkey.pem` | `rustmail:rustmail` | `0600` |
| `/etc/rustmail/tls/fullchain.pem` | `rustmail:rustmail` | `0644` |
| `/var/lib/rustmail`、`/var/spool/rustmail` | `rustmail:rustmail` | `0700` |
| `/var/lib/rustmail/*.db` | `rustmail:rustmail` | `0600` |
| `/var/lib/rustmail/mta-sts/` / `mta-sts.txt` | `rustmail:rustmail` | `0755` / `0644` |
| `/var/mail` / 用户目录 / 邮件文件 | `rustmail:rustmail` | `0755` / `0700` / `0600` |

> **BYOD 私钥保密**：`admin.db` 里直接存了用户自带域名的 DKIM 私钥（见
> [BYOD 架构](../architecture/byod.md) §6 与 [ADR-0002](../architecture/adr/0002-byod-domains.md)）。
> 因此归档、`.sha256`、解密副本、任何离机拷贝都要和主库同等保密（`0600`、加密、最小权限），
> 不要把 `admin.db` 单独放到共享目录或公共备份桶；怀疑泄露时按密钥泄露流程旋转 BYOD DKIM
> 私钥并通知用户更新 DNS。`rustmail.db` 的口令是 argon2id 哈希（不可逆），但同样不应外泄。

## 10. 索引自愈

设计前提：**索引可丢弃、邮件不能丢**。

- 启动时对每个用户、每个邮箱做增量校准：文件有 UID 前缀但索引没有 → 补录并复用 UID；
  索引有行但文件不存在 → 删行并写墓碑；文件名 flags 与索引不一致 → 以文件为准。
- 默认邮箱（`Sent/Drafts/Trash/Junk/Archive`）缺失时用
  `rustmail user repair-mailboxes` 幂等补建；已存在的邮箱不动邮件、UID、UIDVALIDITY。
- 手动删索引是最后手段：停机后把 `<user>/.rustmail/index.db` 移走，再启动，
  会重新建库并按 Maildir 扫描补录。代价是索引里才有的状态（关键字标、modseq、配额快照）
  丢失，客户端需要重新同步；**不要**把它当成常规恢复手段。
- 索引损坏不会导致退信：收信先落 Maildir 再记索引，崩溃窗口内未确认的写入按协议允许重试。
- 脚本备份的是 SQLite 在线快照；如果归档恢复后索引与 Maildir 仍有微小差异，由启动校准
  修正，必要时再 `repair-mailboxes`。

## 11. 演练建议

每季度至少一次，**用脚本做一次真实恢复演练**并记录耗时/问题：

1. **跑一次备份**：`sudo systemctl start rustmail-backup.service` 或
   `sudo /usr/local/sbin/rustmail-backup.sh --include-spool`；确认
   `ls -l /var/backups/rustmail` 目录 `0700`、归档/`.sha256` `0600`，`MANIFEST.txt` 的
   `sqlite_method` 为 `sqlite3 .backup（在线备份）`（不是 `raw-copy`）；
2. **校验**：`sudo /usr/local/sbin/rustmail-backup.sh --verify`；可额外用 `--verify <归档>`
   抽查旧归档；
3. **恢复演练**：在临时根目录（或孤立演练机）用 `--root` + `--restore` 恢复一份，或用真实
   目标机按 §7/§8 恢复；验证：
   - `--check-config --check-paths` 通过；
   - 账号能登录，`INBOX`/`Sent` 邮件数、最近几封内容与标志位正确；
   - 出站队列恢复情况（面板 `GET /api/queue` 或 spool 文件数，若归档含 spool）；
   - DKIM/TLS 私钥权限 `0600`、config `0640 root:rustmail`、`/var/mail` `0755` 等；
   - BYOD 域名与 `admin.db` 中私钥可用（按 BYOD 文档的 DNS/审批检查）；
4. **异机/加密演练**：从异地加密副本解密 → 校验 → 恢复演练，确认密钥可用、流程不依赖
   单机；记录恢复耗时（RTO）与可接受的数据丢失窗口（RPO）；
5. **记录与改进**：把演练日期、归档名、耗时、问题与修复写入运维记录；发现缺口就改脚本/
   文档，而不是等真出事再试。

建议同时把备份成功/失败与磁盘空间纳入监控：`journalctl -u rustmail-backup`、timer 状态、
[监控与可观测性](../operations/observability.md) 的磁盘与实例告警。

## 相关阅读

- [部署总览](index.md)
- [安装步骤](install.md)：目录与权限
- [配置参考](configuration.md)：`[server]` 路径字段
- [升级与回滚](upgrade.md)：升级前必须先备份
- [故障排查](troubleshooting.md)：索引与队列相关症状
- [监控与可观测性](../operations/observability.md)：`/metrics`、告警规则与磁盘/证书监控
- [自带域名（BYOD）](byod.md)：`admin.db` 中的私钥与保密要求
- [存储设计](../architecture/storage.md)：Maildir 布局、崩溃一致性与启动校准
- [出站队列](../architecture/queue.md)：spool 布局与 at-least-once 语义
