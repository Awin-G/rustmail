# DNS 记录：MX / SPF / DKIM / DMARC / MTA-STS / TLS-RPT

邮件能不能收发、外发会不会被判垃圾，几乎全由 DNS 决定。本页给出每条记录的模板、作用与
常见错误；域名一律用 `example.com`（裸域）与 `mail.example.com`（主机名）示意，
实际部署替换成自己的 `[server] domains` 与 `hostname`，`<server-ip>` 换成公网 IPv4。

## 1. 记录总览

| 记录 | 名称 | 类型 | 值（示例） | 作用 |
|---|---|---|---|---|
| MX | `example.com` | MX | `10 mail.example.com.` | 收信入口（RFC 5321 §5.1） |
| MX | `mail.example.com` | MX | `10 mail.example.com.` | 该域也能作为收件域 |
| SPF | `example.com` | TXT | `v=spf1 ip4:<server-ip> -all` | 声明本域发信 IP（RFC 7208 §3、§5.6） |
| DKIM | `default._domainkey.example.com` | TXT | `v=DKIM1; k=rsa; p=<公钥>` | 出站签名公钥（RFC 6376 §3.6.1） |
| DMARC | `_dmarc.example.com` | TXT | `v=DMARC1; p=none; rua=mailto:dmarc@example.com` | 对齐策略与报告（RFC 7489 §6.3） |
| MTA-STS | `_mta-sts.example.com` | TXT | `v=STSv1; id=<32 位十六进制>` | 声明策略版本（RFC 8461 §3.1） |
| MTA-STS | `mta-sts.example.com` | HTTPS | `/.well-known/mta-sts.txt` | 策略本体（RFC 8461 §3.3） |
| TLS-RPT | `_smtp._tls.example.com` | TXT | `v=TLSRPTv1; rua=mailto:tlsrpt@example.com` | TLS 失败报告（RFC 8460 §3） |

`server.domains` 里每个域都要各自配一套（MX / SPF / DKIM / DMARC / `_mta-sts`），
不要只配裸域、让 `mail.` 域"蹭"过去——收件域是按 RCPT 的域名逐个判定的。

## 2. MX

```dns
example.com.       3600 IN MX 10 mail.example.com.
mail.example.com.  3600 IN MX 10 mail.example.com.
```

- 值末尾的点表示 FQDN，漏了点会被当成相对名（`mail.example.com.example.com`）。
- MX 目标必须是 **A/AAAA 记录**，不能指向 CNAME（RFC 5321 §5.1）。
- 优先级只有一条时用 `10` 即可；不要配多条指向同一主机的不同优先级来"做冗余"，
  对端只按优先级选，不会给你负载均衡。
- `mail.example.com` 既是主机名又是收件域时，自指 MX 是正常的（`deploy/nginx-web.conf`
  的双域部署即如此）。
- 反解（PTR）不参与收信，但影响外发信誉：`<server-ip>` 的 PTR 应指向 `mail.example.com`，
  并在 `[server] hostname` 里使用同一个名字。

## 3. SPF

```dns
example.com.      3600 IN TXT "v=spf1 ip4:<server-ip> -all"
mail.example.com. 3600 IN TXT "v=spf1 ip4:<server-ip> -all"
```

- 一个域只能有**一条** `v=spf1` 开头的 TXT；出现两条即 `permerror`，等于没有 SPF。
- 有 IPv6 出口时把 `ip6:<前缀>` 一起写进去，不要用 `a`/`mx` 机制代替（会额外消耗查询次数）。
- `-all`（硬失败）是目标状态；过渡期可以先 `~all` 观察。SPF `fail` 时服务默认在 `MAIL FROM`
  阶段回 `550 5.7.23`（`[mailauth] spf_enforce = false` 则只记录）。
- SPF 只约束信封发件人；对转发场景它天然会误判，DMARC 才是最终兜底。
- `[mailauth] enabled = false`（模板默认）时不做 SPF 校验，记录仍应提前配好，否则外发会被
  对端按"无 SPF"降权。

## 4. DKIM

先在自己的服务器上生成密钥（`<domain>` 与 `<selector>` 换成实际值，selector 默认 `default`）：

```bash
sudo openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out /etc/rustmail/dkim/example.com.default.pem
sudo chown rustmail:rustmail /etc/rustmail/dkim/example.com.default.pem
sudo chmod 0600 /etc/rustmail/dkim/example.com.default.pem   # 权限宽了会被拒绝加载
```

在配置里登记（每个域一把）：

```toml
[mailauth]
enabled = true

[[mailauth.dkim_keys]]
domain = "example.com"
selector = "default"
private_key_path = "/etc/rustmail/dkim/example.com.default.pem"
```

导出 DNS 公钥（服务端不提供单独 CLI，这个命令算出的值与面板一致）：

```bash
sudo openssl pkey -in /etc/rustmail/dkim/example.com.default.pem \
  -pubout -outform DER | base64 -w0
# 输出即 p= 的值，拼成：
# v=DKIM1; k=rsa; p=<上一条命令的输出>
```

记录名是 `<selector>._domainkey.<domain>`，值为 `v=DKIM1; k=rsa; p=<公钥>`。
也可以直接取面板登录后 `GET /api/me/dns-guide` 返回的 DKIM 行（它给的就是完整 TXT 值；
未配置密钥时该行 `value` 为 `null`）。

- 1024 位能过校验但会被扣分，2048 位是当前通行选择；不要超过 4096。
- 轮换用"新 selector + 新密钥"，新旧记录并存一段时间再删旧记录，避免发信中断。
- 公钥很长，部分 DNS 服务商要拆成多段字符串（`"v=DKIM1; k=rsa; " "p=..."`），
  注意最后一段不要多出换行或空格。

## 5. DMARC

```dns
_dmarc.example.com. 3600 IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
```

- 记录名是 `_dmarc.<domain>`，不是 `<domain>`。
- 建议分三步收紧：`p=none`（只收报告）→ `p=quarantine` → `p=reject`；直接上 `p=reject` 又没配好 SPF/DKIM 对齐，会让正常外发被拒。
- 对齐模式默认宽松（`adkim=r; aspf=r`），用子域发信时通常不需要改成严格。
- 接收报告需要 `rua` 指向真实可读的信箱；报告是聚合 XML，量大时别指着个人信箱人肉看。
- 服务端默认只记录不拒绝（`[mailauth] dmarc_enforce = false`）；打开后 `p=reject` 命中会在 end-of-data 后回 `550 5.7.1`。

## 6. MTA-STS

MTA-STS 由两个产物组成，缺一不可：

1. **策略文件**：`https://mta-sts.example.com/.well-known/mta-sts.txt`，由 rustmail 在启动与
   `SIGHUP` 时生成到 `/var/lib/rustmail/mta-sts/mta-sts.txt`，nginx 静态发布（见
   [reverse-proxy.md](reverse-proxy.md) §4）；
2. **TXT 记录**：`_mta-sts.example.com` 的 `v=STSv1; id=<id>`，`id` 是策略文件内容的标识。

配置（`[mta_sts]` 默认关闭）：

```toml
[mta_sts]
enabled = true
mode = "testing"              # enforce / testing / none；上线先 testing
max_age = 86400               # 秒，范围 [86400, 31557600]
mx = ["mail.example.com"]     # 必填，启用时至少一条；收信主机名
# rua = "mailto:tlsrpt@example.com"   # 可选，配了才建议发布 _smtp._tls
```

`--check-config` 对 `max_age` 只校验到 `1..=31557600`，低于 86400 的值能过校验、却会在启动生成策略时报
`MaxAgeTooSmall`，所以按 `[86400, 31557600]` 填。

`id` 的取法（三者应一致）：

- 启动日志：`MTA-STS 策略已生成（_mta-sts TXT 的 id 用此值）` 里的 `id` 字段；
- 或对策略文件算 hash 的前 32 个十六进制字符（`id` = SHA-256(文件内容) 的前 16 字节）：`sha256sum /var/lib/rustmail/mta-sts/mta-sts.txt | cut -c1-32`。

```dns
_mta-sts.example.com.      3600 IN TXT "v=STSv1; id=<32 位十六进制>"
_mta-sts.mail.example.com. 3600 IN TXT "v=STSv1; id=<同上>"
```

**顺序很重要**：改策略时先让新文件落盘（重启或 `systemctl reload rustmail`），再改 TXT 的 `id`；反过来会让对端拿新 `id` 取到旧内容并缓存到 `max_age` 过期。`mode` 从 `testing` 提到 `enforce` 前，建议先观察 1–2 周的 TLS 报告。

## 7. TLS-RPT

```dns
_smtp._tls.example.com. 3600 IN TXT "v=TLSRPTv1; rua=mailto:tlsrpt@example.com"
```

只有**真的会接收并解析报告**时才发布这条记录：发布等于对外承诺接收报告，收不到/没人看反而
掩盖问题。当前版本只生成策略文件与建议串，没有报告接收端点，因此默认不发布 `_smtp._tls`；
要发布请先准备好 `tlsrpt@<domain>` 信箱与解析流程。

## 8. 校验命令

```bash
D=example.com

dig +short MX  $D                      # 应只有一条 10 mail.example.com.
dig +short TXT $D | grep spf1          # 应只有一条 v=spf1
dig +short TXT default._domainkey.$D   # v=DKIM1; k=rsa; p=...
dig +short TXT _dmarc.$D               # v=DMARC1; ...
dig +short TXT _mta-sts.$D             # v=STSv1; id=...
dig +short A   mail.$D                 # <server-ip>

# MTA-STS：文件可达、证书覆盖、id 与文件一致
curl -sS https://mta-sts.$D/.well-known/mta-sts.txt
curl -sSI -o /dev/null -w '%{http_code}\n' https://mta-sts.$D/.well-known/mta-sts.txt
openssl s_client -connect mta-sts.$D:443 -servername mta-sts.$D </dev/null 2>/dev/null \
  | openssl x509 -noout -ext subjectAltName
```

外发自检：给自己的 Gmail / QQ 信箱发一封，查看对方 `Authentication-Results` 头里
`spf=`、`dkim=`、`dmarc=` 是否全为 `pass`。

## 9. TTL 建议

| 记录 | TTL | 理由 |
|---|---|---|
| MX / SPF / DKIM / DMARC | 3600 | 变更不频繁 |
| `_mta-sts` TXT | 300–3600 | `id` 变更要尽快被对端看到 |
| `_smtp._tls` | 3600 | 变更不频繁 |

## 10. 常见错误

| 现象 | 原因 |
|---|---|
| 外发被判垃圾 / `spf=permerror` | 同一域有两条 `v=spf1` TXT，或漏了 `ip4:` |
| `dkim=temperror` / `dkim=none` | 选择器名不匹配（`<selector>._domainkey` 写错）、公钥截断或多了空格 |
| `dmarc=none` | `_dmarc` 记录名写错、或记录值缺 `v=DMARC1` |
| 收不到信、`550 5.1.1` 之外无响应 | MX 指向 CNAME，或 A 记录没跟上 |
| MTA-STS 不生效 | 证书不含 `mta-sts.<domain>` SAN、策略路径返回 3xx、TXT `id` 与文件不一致 |
| 对端拒收本域邮件 | 本域 DMARC 太严 + 自己外发未签名/未对齐，先把 `p` 降回 `none` |

## 相关阅读

- [部署总览](index.md)
- [TLS 证书与续期](tls.md)：证书 SAN 要求
- [反向代理与 MTA-STS 发布](reverse-proxy.md)：静态文件与 vhost
- [防火墙与防爆破](firewall.md)
- [MTA-STS 策略发布设计](../architecture/mta-sts.md)：策略格式、`id` 语义、变更顺序
- [邮件安全与认证](../protocols/mail-security.md)：SPF/DKIM/DMARC 判定细节
