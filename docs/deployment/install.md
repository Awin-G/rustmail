# 安装与首次启动

本页把生产二进制落到服务器上：创建系统用户与目录、安装配置和 systemd 单元、解释 capability 与沙箱、完成首次启动验证并创建第一个管理员账号。命令默认在仓库根目录、以 sudo 执行。

!!! tip "想省事？用一键安装脚本"
    如果不想逐条执行本页命令，可以直接运行交互式脚本，一条命令完成环境检查、域名/TLS/管理员、
    二进制下载（含 SHA256 校验）、配置与 DKIM 生成、systemd 与可选 nginx、启动自检，最后打印
    可直接照抄的 DNS 清单（含 PTR 与 25 端口提示）：

    ```bash
    curl -fsSL https://raw.githubusercontent.com/awin-g/rustmail/main/deploy/install.sh | sudo bash
    ```

    支持 `--dry-run`、`--yes`、`--non-interactive` 与 `--prefix` 测试模式，参数与交互流程见
    [一键安装](one-click.md)。下面的手工步骤适合需要逐项控制或排错的场景。

## 1. 创建系统用户

```bash
sudo useradd --system --user-group --no-create-home \
  --shell /usr/sbin/nologin rustmail
getent passwd rustmail     # 确认 uid/gid 存在
```

服务以非 root 身份运行，绑定 25/587/465/993/995 这五个特权端口靠 systemd 授予的 `CAP_NET_BIND_SERVICE`，不需要 root。

## 2. 创建目录与权限

| 路径 | 属主:属组 | 权限 | 用途 |
|---|---|---|---|
| `/opt/rustmail/bin` | `root:root` | `0755` | 二进制目录 |
| `/etc/rustmail` | `rustmail:rustmail` | `0700` | 配置、证书与 DKIM 私钥目录（`tls/`、`dkim/` 同属主） |
| `/var/lib/rustmail` | `rustmail:rustmail` | `0700` | 用户库、管理库、MTA-STS 策略 |
| `/var/spool/rustmail` | `rustmail:rustmail` | `0700` | 出站队列 |
| `/var/mail` | `rustmail:rustmail` | `0755` | Maildir 根，服务在其下建用户目录 |
| `/var/log/rustmail` | 由 systemd 创建 | `0755`（默认） | `LogsDirectory=rustmail` 自动创建；可用 `LogsDirectoryMode=` 调整 |

```bash
sudo install -d -o root     -g root     -m 0755 /opt/rustmail/bin
sudo install -d -o rustmail -g rustmail -m 0700 \
  /etc/rustmail /etc/rustmail/tls /etc/rustmail/dkim \
  /var/lib/rustmail /var/spool/rustmail
sudo install -d -o rustmail -g rustmail -m 0755 /var/mail
```

注意事项：

- **不要手工创建 `/var/log/rustmail`**：交给 systemd 的 `LogsDirectory=` 创建，属主与权限才会正确；手工建错会让 `ReadWritePaths` 校验失败（systemd 报 `226/NAMESPACE`）。
- 如果这台机器上还有其它 MTA 在使用 `/var/mail`，先确认再改属主；`/etc/rustmail/tls` 里的私钥必须是 `0600`、证书 `0644`，属主 `rustmail`，签发与续期流程见 [tls.md](tls.md)。

## 3. 安装二进制

```bash
# 构建机上的产物（见 build.md）
sha256sum target/prod-glibc231/release/rustmail

# 传到服务器 /tmp 后比对，再安装
sha256sum /tmp/rustmail
sudo install -m 0755 /tmp/rustmail /opt/rustmail/bin/rustmail
/opt/rustmail/bin/rustmail --version
```

不要在服务器上直接 `cargo build`：服务器通常没有工具链，且系统 glibc 与构建机不同。

## 4. 安装配置

```bash
sudo install -m 0640 -o root -g rustmail \
  deploy/config.example.toml /etc/rustmail/config.toml
sudoedit /etc/rustmail/config.toml
```

必须修改的字段：

- `[server] hostname`：对外主机名，例如 `mail.example.com`；
- `[server] domains`：本地投递域，例如 `["example.com", "mail.example.com"]`；
- `[server] data_dir` / `maildir_base` / `spool_dir`：与 §2 的目录一致；
- `[listen]`：六个监听地址（默认即为本节表格中的端口）；
- `[tls] cert` / `key`：指向 `/etc/rustmail/tls/` 下的实际文件。

配置权限必须是 `0640 root:rustmail`：服务以 `rustmail` 读取，root 可写；写成 `0600 root:root` 会让服务启动时报 `Permission denied`。字段语义与默认值见 [configuration.md](configuration.md)。

## 5. 安装 systemd 单元

```bash
sudo install -m 0644 deploy/rustmail.service /etc/systemd/system/rustmail.service
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/rustmail.service
```

单元关键项（源文件 `deploy/rustmail.service`）：

| 配置 | 值 | 作用 |
|---|---|---|
| `User` / `Group` | `rustmail` / `rustmail` | 非 root 运行 |
| `AmbientCapabilities` | `CAP_NET_BIND_SERVICE` | 允许绑定 <1024 端口，且跨 `execve` 保留 |
| `CapabilityBoundingSet` | `CAP_NET_BIND_SERVICE` | 只保留这一项能力 |
| `NoNewPrivileges` / `ProtectSystem` / `ProtectHome` | `yes` / `strict` / `yes` | 禁止提权；系统目录只读、家目录不可见 |
| `PrivateTmp` / `PrivateDevices` | `yes` / `yes` | 独立 /tmp 与设备视图 |
| `ReadWritePaths` | `/var/mail /var/spool/rustmail /var/lib/rustmail /etc/rustmail` | 仅这些路径可写 |
| `LogsDirectory` | `rustmail` | 自动创建 `/var/log/rustmail` 并加入可写路径 |
| `Environment` | `MALLOC_ARENA_MAX=2` | 压住 glibc 每线程 arena 的内存 |
| `ExecStart` | `/opt/rustmail/bin/rustmail --config /etc/rustmail/config.toml` | 启动命令 |
| `ExecReload` | `/bin/kill -HUP $MAINPID` | `systemctl reload` 触发证书热加载 |
| `Restart` / `RestartSec` / `TimeoutStopSec` | `on-failure` / `3` / `30` | 崩溃拉起与优雅退出窗口 |
| `MemoryMax` / `TasksMax` / `LimitNOFILE` | `200M` / `4096` / `65536` | cgroup 资源兜底 |

## 6. capability 与安全边界

- 25/587/465/993/995 是特权端口，非 root 进程默认不能 `bind`。systemd 的 `AmbientCapabilities=CAP_NET_BIND_SERVICE` 让进程在保持 `User=rustmail` 的同时获得这一项能力；`CapabilityBoundingSet` 把能力集合收窄到只剩它。
- `ReadWritePaths` 里的路径**必须已存在**（§2 已创建）；缺失时服务启动失败并报 `226/NAMESPACE` 一类错误。

验证进程实际能力与沙箱评分：

```bash
sudo grep CapEff /proc/$(pidof rustmail)/status    # 期望 0000000000000400（仅 CAP_NET_BIND_SERVICE）
sudo systemd-analyze security rustmail             # 确认 PrivateTmp/ProtectSystem/NoNewPrivileges/ReadWritePaths
systemctl show rustmail -p User -p AmbientCapabilities -p CapabilityBoundingSet
```

详细安全设计见 `docs/architecture/security.md` §1。

## 7. 首次启动与验证

```bash
# 1) 只校验配置与文件存在性（必须两个参数一起用）
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml --check-config --check-paths

# 2) 启动并设为开机自启
sudo systemctl enable --now rustmail
systemctl status rustmail --no-pager

# 3) 确认监听端口：5 个邮件端口对外，8443 只在回环
sudo ss -ltnp | grep -E ':(25|587|465|993|995|8443)\b'

# 4) 查看启动日志
sudo journalctl -u rustmail -n 50 --no-pager

# 5) 本机端口连通性抽查
for p in 25 587 465 993 995; do
  timeout 3 bash -c "echo >/dev/tcp/127.0.0.1/$p" && echo "$p open"
done
```

期望结果：

- `25`、`587`、`465`、`993`、`995` 监听 `0.0.0.0`（或配置的地址）且本机抽查全部 `open`；`8443` 只监听 `127.0.0.1`，不能出现在公网地址上；
- 日志出现 "rustmail 启动" 与各监听器就绪信息，无持续报错。

启动失败时按 [troubleshooting.md](troubleshooting.md) 的"服务起不来"一节排查（配置权限、证书路径、端口占用、`ReadWritePaths`）。

## 8. 创建第一个管理员账号

```bash
# 以服务用户执行，保证 /var/lib/rustmail/rustmail.db 属主正确
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml user add admin --admin --quota-mib 2048

# 查看账号
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml user list
```

- 不传 `--password` 时命令会提示输入密码；`--password <pw>` 会留在 shell 历史与进程参数里，不建议用于生产；管理员账号复用邮件账号库，**面板登录要求 `is_admin`**，普通账号只能看到自助页面；
- 如果误用 root 执行了账号命令，事后把数据目录属主改回：`sudo chown -R rustmail:rustmail /var/lib/rustmail`；
- 账号命令在服务运行期间也可以执行，改动立即生效；批量操作建议放在低峰期。

常用账号与别名命令：

| 命令 | 作用 |
|---|---|
| `rustmail user add <名> [--password <pw>] [--admin] [--quota-mib N]` | 新建账号 |
| `rustmail user passwd <名>` | 重置密码（旧密码立即失效） |
| `rustmail user delete <名>` | 删除账号 |
| `rustmail user list` | 列出账号与配额、管理员标记 |
| `rustmail user repair-mailboxes [--user <名>]` | 幂等补建默认邮箱（Sent/Drafts/Trash/Junk/Archive） |
| `rustmail user login-name <list\|add\|remove> <主名> [新名]` | 管理附加登录名（总数受 `[auth] max_login_names` 限制） |
| `rustmail alias add <地址> <目标>` / `catchall <域> <目标>` | 新建别名 / 域级 catch-all |
| `rustmail alias remove <地址>` / `rustmail alias list` | 删除/列出别名 |
| `rustmail user import <路径>` | 从外部账号库批量导入（保留原密码哈希），无此需求可忽略 |

下表省略了可执行文件前缀 `/opt/rustmail/bin/` 与 `--config /etc/rustmail/config.toml`；子命令同样接受 `--config <路径>`，可放在参数之后。

## 9. 服务管理

| 操作 | 命令 |
|---|---|
| 启动 / 停止 | `sudo systemctl start rustmail` / `sudo systemctl stop rustmail` |
| 重启 / 重载 | `sudo systemctl restart rustmail`（配置改动）/ `sudo systemctl reload rustmail`（仅证书与 MTA-STS 策略） |
| 状态 / 端口 | `systemctl status rustmail --no-pager` / `sudo ss -ltnp \| grep rustmail` |
| 实时日志 / 最近错误 | `sudo journalctl -u rustmail -f` / `sudo journalctl -u rustmail -p err --since '-1 hour'` |

日志与审计是两条流：服务日志走 stdout → journald，轮转由 journald 控制（`/etc/systemd/journald.conf` 的 `SystemMaxUse`）；审计日志由服务追加写入 `/var/log/rustmail/audit.jsonl`（JSON Lines、append-only），目录由 `LogsDirectory=rustmail` 创建并授权。仓库未随附 logrotate 配置，长期运行请自行加轮转规则，参考 [firewall.md](firewall.md) 的日志一节。

日志级别用环境变量 `RUSTMAIL_LOG`（默认 `info`），临时调高可用 drop-in：

```bash
sudo systemctl edit rustmail   # 添加 [Service] 段与 Environment=RUSTMAIL_LOG=debug
sudo systemctl restart rustmail
```

## 相关阅读

- [部署总览](index.md)
- [系统要求](requirements.md)
- [构建](build.md)
- [配置参考](configuration.md)
- [证书与 TLS](tls.md)
- [防火墙与防爆破](firewall.md)
- [排错](troubleshooting.md)
- [安全设计](../architecture/security.md)
