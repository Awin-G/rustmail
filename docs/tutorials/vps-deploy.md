# 教程：从一台空 VPS 到能收发信

!!! abstract "适合谁 / 需要多久 / 前置条件"
    - **适合谁**：第一次自建邮件服务器、手上只有一台空 VPS 和一个域名的人。
    - **需要多久**：30–45 分钟操作，外加 DNS 生效时间（TTL 300–600 秒，最长按 1 小时算）。
    - **前置条件**：Ubuntu 22.04（x86_64 或 aarch64）、1 vCPU / 1 GiB 内存起、固定公网 IPv4、
      域名 DNS 控制权、**云厂商已放行 25 端口出站**（部分厂商默认封禁，需提交解封申请）。
    - **做完的判定**：外部信箱能发信进来、本域账号能发信出去，对面 `Authentication-Results`
      里 `spf=pass dkim=pass dmarc=pass`。

本教程把 [部署总览](../deployment/index.md) 的 10 步压成一条可复制粘贴的路径；每个细节的权威说明
都在对应参考页里，遇到没讲清的地方按提示跳过去看。

## 1. 基础系统

```bash
sudo apt-get update && sudo apt-get upgrade -y
sudo apt-get install -y curl ca-certificates ufw jq dnsutils

# 时区随意，但时钟必须准：TLS 有效期与 DKIM 签名时间都依赖它
sudo timedatectl set-timezone Asia/Shanghai
timedatectl status | grep -i synchronized     # 期望 System clock synchronized: yes

# 主机名用对外主机名，和后面 [server] hostname、MX 目标保持一致
sudo hostnamectl set-hostname mail.example.com
```

> 下文所有 `example.com` / `mail.example.com` / `<server-ip>` 都是占位符，换成自己的值。
> 邮件域是 `example.com`，主机名是 `mail.example.com`，这是最常见的单域形态。

## 2. 装二进制

发布包是「二进制 + 配置示例 + systemd 单元 + nginx 模板」，服务器上不需要编译器。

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
./bin/rustmail --version          # 期望 rustmail 0.2.0
```

### 2.1 用户与目录

服务以非 root 用户运行，绑定 25/587/465/993/995 靠 systemd 授予的 `CAP_NET_BIND_SERVICE`。

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin rustmail
sudo install -d -o root     -g root     -m 0755 /opt/rustmail/bin
sudo install -d -o rustmail -g rustmail -m 0700 \
  /etc/rustmail /etc/rustmail/tls /etc/rustmail/dkim \
  /var/lib/rustmail /var/spool/rustmail
sudo install -d -o rustmail -g rustmail -m 0755 /var/mail

sudo install -m 0755 bin/rustmail /opt/rustmail/bin/rustmail
```

!!! warning "不要手工创建 `/var/log/rustmail`"
    目录交给 systemd 的 `LogsDirectory=rustmail` 创建，属主和 `ReadWritePaths` 才会匹配；
    手工建错会出现 `226/NAMESPACE` 启动失败。

### 2.2 配置

```bash
sudo install -m 0640 -o root -g rustmail deploy/config.example.toml /etc/rustmail/config.toml
sudoedit /etc/rustmail/config.toml
```

必须改的四处（其余默认值可以先不动，逐项含义见[配置参考](../deployment/configuration.md)）：

```toml
[server]
hostname = "mail.example.com"
domains = ["example.com", "mail.example.com"]
data_dir = "/var/lib/rustmail"
maildir_base = "/var/mail"
spool_dir = "/var/spool/rustmail"

[listen]          # 六个字段都必填，没有默认值
smtp = "0.0.0.0:25"
submission = "0.0.0.0:587"
submissions = "0.0.0.0:465"
imaps = "0.0.0.0:993"
pop3s = "0.0.0.0:995"
admin = "127.0.0.1:8443"     # 必须回环，否则配置校验直接失败

[tls]
cert = "/etc/rustmail/tls/fullchain.pem"
key = "/etc/rustmail/tls/privkey.pem"
```

权限必须是 `0640 root:rustmail`：服务用户能读、root 能写。写成 `0600 root:root` 会
`Permission denied`。

### 2.3 systemd 单元

```bash
sudo install -m 0644 deploy/rustmail.service /etc/systemd/system/rustmail.service
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/rustmail.service
```

单元里已经写好非 root、`NoNewPrivileges`、`ProtectSystem=strict`、`ReadWritePaths`、
`MemoryMax=200M`、`ExecReload=/bin/kill -HUP $MAINPID`。逐项解释见
[安装与首次启动](../deployment/install.md) §5。

## 3. TLS 证书

邮件端口（25/587/465/993/995）的 TLS 在 rustmail 进程内终结，所以证书要**直接给进程**。
证书 SAN 必须覆盖 `mail.example.com`、`example.com`，启用 MTA-STS 时再加
`mta-sts.example.com` / `mta-sts.mail.example.com`——`*.example.com` **盖不住裸域**。

推荐 acme.sh + DNS-01（不依赖 80 端口，续期全自动，一次签出全部名字）：

```bash
curl https://get.acme.sh | sh -s email=admin@example.com
# 服务商 API 凭据由 hook 读取，变量名随 hook 不同；这里以 DNSPod 的 dns_dp 为例
export DP_Id="<dns-api-id>"
export DP_Key="<dns-api-key>"

~/.acme.sh/acme.sh --issue --dns dns_dp \
  -d example.com -d mail.example.com \
  -d mta-sts.example.com -d mta-sts.mail.example.com

~/.acme.sh/acme.sh --install-cert -d example.com \
  --key-file       /etc/rustmail/tls/privkey.pem \
  --fullchain-file /etc/rustmail/tls/fullchain.pem \
  --reloadcmd      "chown rustmail:rustmail /etc/rustmail/tls/*.pem \
                    && chmod 0600 /etc/rustmail/tls/privkey.pem \
                    && chmod 0644 /etc/rustmail/tls/fullchain.pem \
                    && systemctl reload rustmail"
```

没有 DNS API？也可以走 certbot webroot，但要先把 80 端口的 nginx 配起来，见
[TLS 证书与续期](../deployment/tls.md) §3.2。

```bash
# 证书就位后立刻校验覆盖的名字
sudo openssl x509 -noout -subject -dates -ext subjectAltName -in /etc/rustmail/tls/fullchain.pem
```

## 4. DKIM 与 DNS 记录

收信能不能进、发信会不会被判垃圾，几乎全由 DNS 决定。**先配 DNS，再启动服务**。

### 4.1 生成 DKIM 私钥

```bash
sudo openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out /etc/rustmail/dkim/example.com.default.pem
sudo chown rustmail:rustmail /etc/rustmail/dkim/example.com.default.pem
sudo chmod 0600 /etc/rustmail/dkim/example.com.default.pem    # 权限宽了会被拒绝加载

# 导出 DNS 公钥（输出的那串就是下面 TXT 里的 p=）
sudo -u rustmail openssl pkey -in /etc/rustmail/dkim/example.com.default.pem \
  -pubout -outform DER | base64 -w0
```

在配置里登记并打开邮件认证：

```toml
[mailauth]
enabled = true
spf_enforce = true
dmarc_enforce = false          # 先只记录，稳定后再考虑收紧

[[mailauth.dkim_keys]]
domain = "example.com"
selector = "default"
private_key_path = "/etc/rustmail/dkim/example.com.default.pem"
```

### 4.2 要配的记录

| 记录 | 名字 | 类型 | 值（示例） | 作用 |
|---|---|---|---|---|
| A | `mail.example.com` | A | `<server-ip>` | MX 指向的主机 |
| MX | `example.com` | MX | `10 mail.example.com.` | 收信入口 |
| MX | `mail.example.com` | MX | `10 mail.example.com.` | `mail.` 域也能收信 |
| SPF | `example.com` | TXT | `v=spf1 ip4:<server-ip> -all` | 声明本域发信 IP |
| SPF | `mail.example.com` | TXT | `v=spf1 ip4:<server-ip> -all` | 同上 |
| DKIM | `default._domainkey.example.com` | TXT | `v=DKIM1; k=rsa; p=<4.1 输出的公钥>` | 出站签名公钥 |
| DMARC | `_dmarc.example.com` | TXT | `v=DMARC1; p=none; rua=mailto:dmarc@example.com` | 对齐策略与报告 |

要点（完整版见 [DNS 记录](../deployment/dns.md)）：

- MX 的值是 FQDN，**末尾的点不能漏**；MX 目标必须是 A/AAAA，不能指 CNAME。
- 一个域只能有**一条** `v=spf1` 开头的 TXT；两条即 `permerror`，等于没有 SPF。
- DKIM 公钥很长，部分服务商需要拆成多段字符串，注意最后一段不要多空格或换行。
- 建议把 `<server-ip>` 的反解（PTR）设成 `mail.example.com`：不参与收信，但影响外发信誉。
- 先用 `p=none` 观察一段时间，再按 `quarantine` → `reject` 收紧。
- MTA-STS / TLS-RPT 是可选项，等收发跑稳了再按 [MTA-STS 策略](../architecture/mta-sts.md) 配。

### 4.3 校验 DNS

```bash
D=example.com
dig +short A   mail.$D
dig +short MX  $D                      # 应只有一条 10 mail.example.com.
dig +short TXT $D | grep spf1          # 应只有一条 v=spf1
dig +short TXT default._domainkey.$D   # v=DKIM1; k=rsa; p=...
dig +short TXT _dmarc.$D               # v=DMARC1; ...
dig -x <server-ip> +short              # 建议 mail.example.com.
```

## 5. 防火墙与防爆破

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing         # 出站必须放行，否则投递与 DNS 全挂
sudo ufw allow 22/tcp                   # 换成你自己的 SSH 端口
sudo ufw allow 25,587,465,993,995/tcp
sudo ufw allow 80,443/tcp               # ACME 与面板；纯邮件可暂不放 80/443
sudo ufw enable
sudo ufw status numbered
```

- 云厂商的安全组是**第二层**，两边都要放行；ufw 放行不代表云端放行。
- **不要**放行 8443：管理 API 只允许回环，公网访问统一走 443 反代。
- 加一层 fail2ban（第 3 次认证失败封 IP，通常先于账号锁定生效）：

```bash
sudo apt-get install -y fail2ban
sudo install -m 0644 deploy/fail2ban/filter.d/rustmail.conf /etc/fail2ban/filter.d/
sudo install -m 0644 deploy/fail2ban/jail.d/rustmail.local  /etc/fail2ban/jail.d/
sudo fail2ban-client reload && sudo fail2ban-client status rustmail
```

细节与 `[DEFAULT]` 覆盖坑见[防火墙与防爆破](../deployment/firewall.md)。

## 6. 首次启动与验证

```bash
# 1) 只校验配置与文件存在性（两个参数必须一起用）
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml --check-config --check-paths

# 2) 启动并开机自启
sudo systemctl enable --now rustmail
systemctl status rustmail --no-pager

# 3) 端口：5 个邮件端口对外，8443 只在回环
sudo ss -ltnp | grep -E ':(25|587|465|993|995|8443)\b'

# 4) 健康检查（匿名）
curl -s http://127.0.0.1:8443/api/health
# {"status":"ok","version":"0.2.0","hostname":"mail.example.com","uptime_secs":3}

# 5) 证书真的用上了
echo QUIT | openssl s_client -connect 127.0.0.1:993 -servername mail.example.com 2>/dev/null \
  | openssl x509 -noout -subject -dates -ext subjectAltName

# 6) 日志无持续报错
sudo journalctl -u rustmail -b -p err --no-pager
```

## 7. 建账号

```bash
# 以服务用户执行，保证 /var/lib/rustmail/rustmail.db 属主正确
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml user add admin --admin --quota-mib 2048
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml user add alice
sudo -u rustmail /opt/rustmail/bin/rustmail \
  --config /etc/rustmail/config.toml user list
```

面板默认只监听 `127.0.0.1:8443`，要浏览器访问得先配 nginx 反代
（模板在发布包 `deploy/nginx-web.conf`，步骤见[反向代理](../deployment/reverse-proxy.md)）。
只想先在服务器上确认 API 通不通，用 `curl` 就够；临时排查可以 `ssh -L 8443:127.0.0.1:8443`
转发，但浏览器直连明文 HTTP 可能不保存会话 Cookie，写操作请用 `curl`。

## 8. 端到端验收

按顺序做完这五项，就算上线成功：

1. **收信**：用外部信箱（Gmail / QQ）给 `alice@example.com` 发一封，
   `sudo journalctl -u rustmail -n 20 --no-pager` 应看到投递记录；
2. **取信**：客户端或 `openssl s_client` 连 993 能 `SELECT INBOX` 看到那封信
   （命令见[快速开始](../getting-started/quickstart.md) §6）；
3. **发信**：从客户端往外部信箱发一封，对端应能收到；
4. **认证结果**：在收到的邮件头里看 `Authentication-Results: ... spf=pass dkim=pass dmarc=pass`；
5. **队列与指标**：`curl -s http://127.0.0.1:8443/metrics | grep rustmail_queue_`，
   队列深度应回到 0，没有持续 `deferred`。

## 9. 常见坑

| 现象 | 原因 | 处理 |
|---|---|---|
| 服务起不来，`226/NAMESPACE` | `ReadWritePaths` 里的目录没建，或手工建了 `/var/log/rustmail` | 按 §2.1 建目录，删掉手工建的日志目录后重试 |
| 启动报 `Permission denied` | `config.toml` 权限不是 `0640 root:rustmail`，或私钥属主不对 | `chown`/`chmod` 后重启 |
| 收不到外部来信 | MX 没生效、MX 指向 CNAME、云安全组没放 25 | `dig +short MX 域名`、`nc -vz mail.example.com 25` |
| 能收不能发 | 云厂商默认封禁**出站 25** | 控制台提交解封申请；期间本域自投递是通的，容易误判 |
| 外发被判垃圾 / `spf=permerror` | 同一域两条 `v=spf1` TXT，或漏了 `ip4:` | 合并成一条，加 `-all` |
| `dkim=temperror` / `dkim=none` | 选择器写错、公钥截断、多了空格 | 重导公钥，核对记录名 `default._domainkey.<域>` |
| 客户端提示证书不受信任 | 证书没覆盖客户端连接的主机名，或链不全 | 用 `mail.example.com` 连接，检查 SAN 与 fullchain |
| 面板 502 / 打不开 | 8443 未监听（进程没起来），或 nginx `Host` 头写错 | `journalctl -u rustmail`、`ss -ltnp`、nginx 用 `Host $host` |
| 日志里 `audit_write_failed` | 手工前台运行，`/var/log/rustmail` 不可写 | 生产用 systemd 启动即可（`LogsDirectory=` 会建目录授权） |
| 改配置不生效 | `systemctl reload` 只重载证书与 MTA-STS，不重读配置 | 改任何字段都要 `systemctl restart rustmail` |

## 下一步

| 我想…… | 去看 |
|---|---|
| 让 Thunderbird / 手机连上 | [教程：客户端配置](client-setup.md) |
| 让用户接入自己的域名 | [教程：接入自有域名](byod.md) |
| 配 nginx 面板反代与 MTA-STS 静态发布 | [反向代理与 MTA-STS](../deployment/reverse-proxy.md) |
| 定时备份邮件、账号库与配置 | [备份与恢复](../deployment/backup-restore.md) |
| 配监控与告警 | [监控与可观测性](../operations/observability.md) |
| 升级到新版本 | [教程：升级与回滚](upgrade.md) |
| 上线出问题 | [故障排查](../deployment/troubleshooting.md) |
