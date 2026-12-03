# TLS 证书与续期

rustmail 在进程内终结全部邮件端口的 TLS（25/587 的 STARTTLS，465/993/995 的隐式 TLS），
证书与私钥由 `/etc/rustmail/tls/` 下的两个文件提供，`SIGHUP` 时热加载。
nginx 只负责 80/443 上的 web（管理面板与 MTA-STS 静态文件），两套证书彼此独立，见下文 §4。

## 1. 证书必须覆盖的名字

`[server] hostname` 与 `[server] domains` 里的每个域必须出现在邮件端口证书的 SAN 里；MTA-STS 的 HTTPS 端点 `mta-sts.<domain>` 由 443 上的 nginx 提供，nginx 的证书也要覆盖它们。最省事的做法是全部进**同一张多 SAN 证书**：

| 名字 | 来源 | 谁校验 |
|---|---|---|
| `mail.example.com` | `[server] hostname` | 邮件客户端；也是 MX 目标 |
| `example.com` | `[server] domains` | 用裸域登录的客户端 |
| `mail.example.com` | `[server] domains` | 用 `mail.` 前缀登录的客户端 |
| `mta-sts.example.com` | 每个域一条 | 取策略的对端 MTA（RFC 8461 §3.3） |
| `mta-sts.mail.example.com` | 每个域一条 | 同上（双域时两个都要） |

建议把全部名字放进**同一张多 SAN 证书**，而不是依赖通配符：

- `*.example.com` 覆盖 `mail.example.com` 与 `mta-sts.example.com`，但**不覆盖**裸域 `example.com`；
- `mta-sts.mail.example.com` 是两级名字，`*.example.com` 也覆盖不到；
- RFC 8461 §3.3 只接受「完整的、最左标签」通配符，多级名字不能靠通配符凑。

检查现有证书覆盖了哪些名字：`openssl x509 -noout -ext subjectAltName -in /etc/rustmail/tls/fullchain.pem`。

## 2. 文件与权限

| 路径 | 内容 | 权限 / 属主 |
|---|---|---|
| `/etc/rustmail/tls/` | 证书目录 | `0700 rustmail:rustmail`（或 `0750 root:rustmail`） |
| `/etc/rustmail/tls/fullchain.pem` | 服务器证书 + 中间证书 | `0644 rustmail:rustmail` |
| `/etc/rustmail/tls/privkey.pem` | 私钥 | `0600 rustmail:rustmail` |

证书是公开信息，`0644` 无妨；要害是**私钥除 root 与 rustmail 之外不可读**——`0644` 的私钥会被拒绝部署。
签发工具以 root 运行、写入这两个文件，所以续期后要把属主改回 `rustmail` 并收紧私钥权限。

配置里只放路径（`deploy/config.example.toml`）：

```toml
[tls]
cert = "/etc/rustmail/tls/fullchain.pem"
key  = "/etc/rustmail/tls/privkey.pem"
```

`[tls]` 是必填段。启动前可以用 `rustmail --check-config --check-paths` 校验路径指向的文件是否存在
（`--check-paths` 只检查 `cert` / `key` 两个文件，不检查 DKIM 私钥——后者在服务启动装配时才加载）。

## 3. 两条签发路径

### 3.1 acme.sh + DNS-01（推荐）

DNS-01 不依赖 80 端口，一次能签出全部名字，续期完全自动化。以 DNSPod 的 hook 为例
（其他服务商把 `dns_dp` 换成对应的 `dns_xxx`）：

```bash
# 安装 acme.sh（任意方式均可，这里用官方脚本）
curl https://get.acme.sh | sh -s email=admin@example.com

# DNS 服务商 API 凭据由 hook 读取（变量名随 hook 不同，这里是 DNSPod）
export DP_Id="<dns-api-id>"
export DP_Key="<dns-api-key>"

# 一次签发：裸域、mail 域、两个 mta-sts 端点进同一张证书
acme.sh --issue --dns dns_dp \
  -d example.com -d mail.example.com \
  -d mta-sts.example.com -d mta-sts.mail.example.com

# 安装到 rustmail 的路径；续期后收紧权限并重载服务
acme.sh --install-cert -d example.com \
  --key-file       /etc/rustmail/tls/privkey.pem \
  --fullchain-file /etc/rustmail/tls/fullchain.pem \
  --reloadcmd      "chown rustmail:rustmail /etc/rustmail/tls/*.pem \
                    && chmod 0600 /etc/rustmail/tls/privkey.pem \
                    && chmod 0644 /etc/rustmail/tls/fullchain.pem \
                    && systemctl reload rustmail"
```

- acme.sh 默认签 ECC P-256 证书，rustls 支持；需要 RSA 时加 `--keylength 2048`。
- 要签通配符时写 `-d '*.example.com'`，但裸域 `example.com` 与两级名字 `mta-sts.mail.example.com` 仍要各自的 `-d`。
- `--install-cert` 只在**续期成功后**才触发 `--reloadcmd`；手工替换证书文件后要自己执行
  `systemctl reload rustmail`。
- 如果 nginx 的 vhost 引用的是同一对文件，把 `--reloadcmd` 改成
  `systemctl reload rustmail && systemctl reload nginx`；若 nginx 用自己的证书路径（见 §6），
  为它单独配 reload。

### 3.2 certbot + webroot

webroot 方式要求 80 端口能对外提供 `/.well-known/acme-challenge/`。
在 80 端口的 vhost 里加：

```nginx
location ^~ /.well-known/acme-challenge/ {
    root /var/www/letsencrypt;
    default_type text/plain;
}
```

然后签发：

```bash
sudo apt-get install -y certbot
sudo mkdir -p /var/www/letsencrypt

sudo certbot certonly --webroot -w /var/www/letsencrypt \
  -d example.com -d mail.example.com \
  -d mta-sts.example.com -d mta-sts.mail.example.com
```

certbot 的产物在 `/etc/letsencrypt/live/example.com/`（目录 0700，仅 root 可读），服务用户读不到，所以要复制到 rustmail 的路径并改属主。放在 deploy hook 里，续期后自动生效：

```bash
# /etc/letsencrypt/renewal-hooks/deploy/rustmail.sh
#!/bin/sh
set -e
install -m 0644 -o rustmail -g rustmail \
  /etc/letsencrypt/live/example.com/fullchain.pem /etc/rustmail/tls/fullchain.pem
install -m 0600 -o rustmail -g rustmail \
  /etc/letsencrypt/live/example.com/privkey.pem   /etc/rustmail/tls/privkey.pem
systemctl reload rustmail
```

```bash
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/rustmail.sh
sudo certbot renew --dry-run          # 演练续期与 hook
```

## 4. 热加载

`systemctl reload rustmail` 会发 `SIGHUP`（单元里 `ExecReload=/bin/kill -HUP $MAINPID`）。
SIGHUP 做两件事：

1. 重新读盘并原子替换 rustls 的 `ServerConfig`（`reload()`）：**新连接用新证书，已有连接不受影响**；
2. 重新生成 MTA-STS 策略文件（启用 `[mta_sts]` 时）。

注意 SIGHUP **不会重新读取** `/etc/rustmail/config.toml`：改 `[tls]` 路径、`hostname` 或 `domains` 都必须 `systemctl restart rustmail`。

验证热加载结果（不必从外部连接，本机就能看有效期）：

```bash
# 993 隐式 TLS
echo QUIT | openssl s_client -connect 127.0.0.1:993 -servername mail.example.com 2>/dev/null \
  | openssl x509 -noout -subject -dates -ext subjectAltName

# 465 隐式 TLS
echo QUIT | openssl s_client -connect 127.0.0.1:465 -servername mail.example.com 2>/dev/null \
  | openssl x509 -noout -dates

# 587 / 25 是 STARTTLS，要显式协商
openssl s_client -connect 127.0.0.1:587 -starttls smtp -servername mail.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -dates

# 服务端日志：成功是 info，失败是 error 且继续用之前的证书
journalctl -u rustmail -n 30 --no-pager | grep SIGHUP
```

对应日志：`SIGHUP：TLS 证书已热加载`；失败时 `SIGHUP：证书热加载失败，继续使用旧证书`
（此时连接不会中断，但客户端会继续看到之前的证书）。

## 5. 续期与到期监控

- **自动续期**：acme.sh 会写 cron（`acme.sh --list`、`acme.sh --cron` 手动跑一轮）；certbot 由 `certbot.timer` 驱动（`systemctl list-timers | grep certbot`）。
- **到期自检**：`openssl x509 -checkend` 的退出码即判据，适合放进每日 timer：

```bash
# 14 天内到期时退出码非 0（1209600 秒）
openssl x509 -checkend 1209600 -noout -in /etc/rustmail/tls/fullchain.pem \
  || echo "rustmail 证书将在 14 天内到期"
```

- 续期脚本自身失败也要能报警：`journalctl -u certbot` / `acme.sh --list` 的 `Next renew`。
- 证书文件变了但服务没 reload 的症状是「续期成功、客户端仍报到期」，见 [troubleshooting.md](troubleshooting.md) §13。

## 6. nginx 的证书

nginx 在 443 上同时承载面板与 MTA-STS 静态文件，所以它的证书也必须覆盖
`mail.example.com`、`mta-sts.<domain>` 这些名字（`deploy/nginx-web.conf` 里两个 vhost 共用一对
`/etc/nginx/cert/*.pem`）。两种做法都可行：

- 让 nginx 直接引用 `/etc/rustmail/tls/` 的同一对文件（最省事，续期一处生效两处）；
- 或让 nginx 用自己的路径，续期后各自 reload（见 §3 的 `--reloadcmd`）。

无论哪种，`nginx -t` 通过后再 `systemctl reload nginx`。

## 7. 为什么不是 nginx 终结邮件 TLS

ADR-0001 的结论：邮件协议字节不经过 nginx，由进程直接 `accept()`，这样 SPF、限流、审计日志和
fail2ban 拿到的都是真实对端 IP；TLS 也只有一处配置（证书、SNI、ALPN）。nginx 保留 80/443 的 web，
不承担 25/587/465/993/995。

## 相关阅读

- [部署总览](index.md)
- [安装步骤](install.md)
- [配置参考](configuration.md)：`[tls]`、`[server]` 字段与取值
- [反向代理与 MTA-STS 发布](reverse-proxy.md)
- [DNS 记录模板](dns.md)
- [故障排查](troubleshooting.md)
- [安全设计](../architecture/security.md)：非 root、回环、沙箱
- [ADR-0001：TLS 在进程内终结](../architecture/adr/0001-tls-termination-in-process.md)
