# 防火墙、防爆破与日志

公网邮件服务器要同时满足两件事：该开的端口一个不少（25/587/465/993/995 与 80/443），
不该开的端口一个不开（尤其 `127.0.0.1:8443`），再叠一层基于认证失败日志的 IP 封禁。
本页给 ufw 规则、fail2ban（认证失败封禁）的安装与验证、以及 journald 日志轮转与常用查询。

## 1. 端口矩阵

| 端口 | 协议 | 用途 | 是否对外 | 谁监听 |
|---|---|---|---|---|
| 25 | TCP | SMTP 入站（STARTTLS，不认证） | 是 | rustmail（进程内 TLS） |
| 587 | TCP | Submission（STARTTLS + AUTH） | 是 | rustmail |
| 465 | TCP | Submission（隐式 TLS + AUTH） | 是 | rustmail |
| 993 | TCP | IMAPS | 是 | rustmail |
| 995 | TCP | POP3S | 是 | rustmail |
| 80 | TCP | HTTP（ACME 挑战、跳转 443） | 是 | nginx |
| 443 | TCP | HTTPS（面板、MTA-STS 静态） | 是 | nginx |
| 8443 | TCP | 管理 API（明文 HTTP，仅回环） | **否** | rustmail |

8443 不要放行：配置校验会拒绝非回环的 `[listen] admin`，公网访问统一走 443 反代（见 [reverse-proxy.md](reverse-proxy.md)）。

## 2. ufw 规则

```bash
sudo apt-get install -y ufw

# 默认策略：入站拒绝、出站放行（出站要允许，否则投递与 DNS 查询全挂）
sudo ufw default deny incoming
sudo ufw default allow outgoing

# 邮件端口
sudo ufw allow 25/tcp
sudo ufw allow 587/tcp
sudo ufw allow 465/tcp
sudo ufw allow 993/tcp
sudo ufw allow 995/tcp

# web（面板与 ACME）
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp

# 保留 SSH（端口按自己实际情况，示例为 22）
sudo ufw allow 22/tcp

sudo ufw enable
sudo ufw status numbered
```

- 只放行 `tcp`，不要放行 `udp` 的邮件端口。
- 云厂商的安全组/防火墙是**第二层**，ufw 放行不代表安全组放行；两边都要开。
- 改完用外部机器验证：`nc -vz mail.example.com 25` 等逐个端口探测，别只看 `ufw status`。
- ufw 规则是系统级持久化，重启后仍在；不要用 `iptables` 手工加临时规则绕开它。

## 3. fail2ban：认证失败即封 IP

### 3.1 为什么要它

账号级锁定阈值 `[auth] max_failed_attempts` 默认 20 次 / `lockout_secs` 900 秒；但公网上的 587/465/993 谁都能打，知道账号名（例如 `admin`）就能用错误密码把账号锁住。fail2ban 在**第 3 次**失败就把源 IP 封 1 小时，通常先于账号锁定生效。

### 3.2 安装

```bash
sudo apt-get install -y fail2ban
sudo systemctl enable --now fail2ban
```

仓库里维护两个配置文件，在仓库根目录把它们装到系统路径（不要在服务器上另存一份手改版）：

```bash
# filter：从 journald 的 JSON 日志里抓认证失败行
sudo install -m 0644 deploy/fail2ban/filter.d/rustmail.conf \
  /etc/fail2ban/filter.d/rustmail.conf

# jail drop-in：只含 [rustmail] 段
sudo install -m 0644 deploy/fail2ban/jail.d/rustmail.local \
  /etc/fail2ban/jail.d/rustmail.local

sudo fail2ban-client reload
sudo fail2ban-client status          # 应看到 rustmail、sshd 两个 jail
sudo fail2ban-client status rustmail
```

### 3.3 `[DEFAULT]` 与白名单

`jail.d/rustmail.local` 里**不要**再定义 `[DEFAULT]`：drop-in 的 `[DEFAULT]` 会覆盖 `/etc/fail2ban/jail.local` 的 `[DEFAULT]`，把 SSH 与 rustmail 共用的 `bantime` / `findtime` / `ignoreip` 一起改掉。这些共用项统一写在 `/etc/fail2ban/jail.local`：

```ini
# /etc/fail2ban/jail.local（节选）
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 3
bantime.increment = true          # 重复违规指数退避
bantime.factor    = 2
bantime.maxtime   = 1w
# 回环必须保留：本机验收脚本会产生认证失败，不能把自己封掉
# 出口 IP 是占位符，部署时按**当前**出口 IP 填，不要写死、不要猜
ignoreip = 127.0.0.1/8 ::1 <your-egress-ip>

[rustmail]
enabled  = true
backend  = systemd
filter   = rustmail
maxretry = 3
findtime = 10m
bantime  = 1h
action   = ufw

[sshd]
enabled  = true
port     = 22
backend  = systemd
maxretry = 3
# 目的地址与 rustmail 的 "to any" 不同，两条 ufw 规则才不会被合并
action   = ufw[destination=<server-ip>]
```

白名单要点：

- `127.0.0.1/8` 与 `::1` 必须保留——面板与 CLI 的本机验收会产生认证失败日志。
- `<your-egress-ip>` 是**占位符**：部署时填入运维/用户当前的公网出口 IP。用户网络可能变化
  （换宽带、手机热点），一旦变化要更新；不要把它写成一个"看起来像"的固定值。
- 两个 jail 的 `action` 必须产生**形态不同**的 ufw 规则（`sshd` 限定 destination，
  `rustmail` 保持 `to any`），否则 ufw 会把同形规则合并，一个 jail 解封会顺手删掉另一个。

### 3.4 验证

```bash
# 从非白名单来源，对同一账号连续 3 次错误密码（IMAP 993 或 SMTP 587 AUTH）
# 然后看 jail 与 ufw 两边：
sudo fail2ban-client status rustmail         # Currently banned 应出现该 IP
sudo ufw status | grep -E 'DENY|REJECT'      # 应看到 reject from <IP> to any

# 第 4 次连接应被直接拒绝；测完立刻解封，别把测试源锁一小时
sudo fail2ban-client set rustmail unbanip <测试源 IP>

# 白名单自测：从回环或白名单 IP 做 3 次错误登录，日志应是 Ignore 而不是 Ban
sudo tail -n 20 /var/log/fail2ban.log
```

覆盖范围：IMAP、POP3、SMTP 的认证失配，以及管理面板登录失败（`peer_ip` 字段）。「认证使用旧密码」（`event=auth_stale_password`）刻意不匹配，不会被封——客户端拿旧密码重试属于正常现象，见 [security.md](../architecture/security.md) §2.1。

## 4. journald 日志轮转

rustmail 的日志走 stdout → systemd-journald（单元里 `StandardOutput=journal`），
大小与轮转由 journald 控制，不是应用配置。小磁盘机器建议限容：

```bash
sudo mkdir -p /etc/systemd/journald.conf.d
sudo tee /etc/systemd/journald.conf.d/10-size.conf >/dev/null <<'EOF'
[Journal]
SystemMaxUse=50M
SystemMaxFileSize=8M
RuntimeMaxUse=16M
EOF

sudo systemctl restart systemd-journald
sudo journalctl --vacuum-size=50M
sudo journalctl --disk-usage
```

- `/var/log/rustmail` 由单元的 `LogsDirectory=rustmail` 自动创建；日志本体在 journal 里，
  不要在那儿找大文件。
- ufw / kernel / 登录日志由系统 logrotate 管理，`/var/log/*.1` 变大时按需压缩或清理。

## 5. 常用查询

```bash
# 最近 1 小时
journalctl -u rustmail --since '-1 hour'

# 只看消息正文（JSON 行原样，便于 grep / 交给 fail2ban）
journalctl -u rustmail -o cat | grep '认证失败'

# 跟踪实时日志
journalctl -u rustmail -f

# 本次启动以来的错误
journalctl -u rustmail -b -p err

# 改密后还在用旧密码的客户端（不会被封，只提示用户更新）
journalctl -u rustmail | grep auth_stale_password

# 临时提高日志级别：覆盖单元环境变量后重启（新的 RUSTMAIL_LOG 生效）
sudo systemctl edit rustmail    # 加 Environment=RUSTMAIL_LOG=debug
sudo systemctl restart rustmail
```

## 相关阅读

- [部署总览](index.md)
- [安装步骤](install.md)：systemd 单元与 capability
- [反向代理与 MTA-STS 发布](reverse-proxy.md)
- [故障排查](troubleshooting.md)：被误封、端口绑不上、日志定位
- [安全设计](../architecture/security.md)：认证失败与账号锁定策略
