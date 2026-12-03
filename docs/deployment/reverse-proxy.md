# 反向代理与 MTA-STS 静态发布

nginx 只做 80/443 的 web：把管理面板反向代理到 `127.0.0.1:8443`，并把
`/.well-known/mta-sts.txt` 作为静态文件发布。邮件端口 25/587/465/993/995 由 rustmail 直接监听，
nginx 不配置任何 SMTP/IMAP/POP3 代理段。

## 1. 职责边界

| 组件 | 监听 | 职责 | TLS |
|---|---|---|---|
| rustmail | `0.0.0.0:25/587/465/993/995` | 全部邮件协议 + TLS 终结 | 进程内 rustls（见 [tls.md](tls.md)） |
| rustmail | `127.0.0.1:8443` | 管理 API + 内嵌前端（明文 HTTP，仅回环） | 无（回环可信） |
| nginx | `:80` / `:443` | 面板反代、MTA-STS 静态文件、ACME | nginx 自己的证书 |

`127.0.0.1:8443` 不允许对公网开放：配置校验会直接拒绝非回环的 `[listen] admin`，
防火墙也不要放行 8443（见 [firewall.md](firewall.md)）。

## 2. 面板 vhost

把 `deploy/nginx-web.conf` 的内容装到 nginx 的 conf.d（例如 `/etc/nginx/conf.d/mail.conf`），
把域名替换成自己的：

```nginx
# 管理面板：https://mail.example.com/ → rustmail 管理 API（127.0.0.1:8443）
server {
    listen 443 ssl;
    http2 on;                      # nginx < 1.25.1 写成 listen 443 ssl http2;
    server_name mail.example.com;

    ssl_certificate     /etc/nginx/cert/mail.example.com.pem;
    ssl_certificate_key /etc/nginx/cert/mail.example.com.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;

    location / {
        proxy_pass http://127.0.0.1:8443;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $remote_addr;   # 覆盖，不要用 $proxy_add_x_forwarded_for
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
        client_max_body_size 2m;   # 外层保险；应用层请求体上限是 64 KiB
    }
}
```

几个必须保留的细节：

- **`Host $host`**：应用用 `Origin` 与 `Host` 做同源校验，改成 `$proxy_host` 会让面板的
  CSRF 校验失败（登录后所有写操作 403）。
- **`X-Forwarded-For` / `X-Real-IP`**：应用只在对端是回环时信任该头，用它拿真实客户端 IP。
  缺了它，面板登录限速与审计日志里全是 `127.0.0.1`。
- 🔴 **`X-Forwarded-For` 必须用 `$remote_addr` 覆盖，不能追加**：用 `$proxy_add_x_forwarded_for`
  时，客户端自带的 `X-Forwarded-For: <任意 IP>` 会成为列表首项，而应用取首项作为真实来源 →
  伪造该头即可绕过 `/api/login` 的 `(用户名, IP)` 登录限速，并污染审计日志。
  `$remote_addr` 只保留 nginx 看到的对端地址，语义正确。仓库的 `deploy/nginx-web.conf` 已按此写法，
  并有 `deploy/check-web-config.sh` 做回归断言。
- **`proxy_http_version 1.1`**：管理 API 用长连接与流式响应。
- **`client_max_body_size`**：nginx 的 2m 只是外层上限；应用层 `DefaultBodyLimit` 是 64 KiB，
  超过会在应用侧返回 413。不要为了"能传大文件"把它放大到几十 MB——应用仍会拒绝。
- 前端已 `include_dir!` 编进二进制，nginx **不需要**再配静态目录或 `try_files`：SPA 路由由
  应用的 fallback 处理，直接 `proxy_pass` 即可。

## 3. `/metrics` 白名单

Prometheus 指标只允许本机访问，nginx 侧再加一层白名单：

```nginx
    location = /metrics {
        allow 127.0.0.1;
        allow ::1;
        deny all;
        proxy_pass http://127.0.0.1:8443;
    }
```

这层是必要的：nginx 反代时应用看到的对端是 `127.0.0.1`，应用会进一步读
`X-Forwarded-For` 判断真实客户端 IP，非回环一律 `403`（错误码 `forbidden`）。
所以从公网访问 `/metrics` 会在 nginx 就被 `deny all` 拒绝；从本机直连则可用：

```bash
# 本机抓取（推荐：直连回环，不经 nginx）
curl -s http://127.0.0.1:8443/metrics | head

# 经 nginx 从本机访问（X-Forwarded-For=127.0.0.1，仍算回环）
curl -s https://mail.example.com/metrics | head
```

`/api/metrics` 是同一份文本的别名，同样受回环限制。指标内容包括 `rustmail_memory_*`、
`rustmail_connections`、`rustmail_queue_*`、`rustmail_delivery_*`、`rustmail_storage_*` 等，
完整指标清单见 [监控与可观测性](../operations/observability.md) 与 [troubleshooting.md](troubleshooting.md)。

## 4. MTA-STS 静态发布

策略文件由 rustmail 在启动时（以及每次 `SIGHUP`）生成到
`/var/lib/rustmail/mta-sts/mta-sts.txt`，nginx 只做静态返回：

```nginx
    # 策略文件（路径与 [server] data_dir 下的 mta-sts/ 对应）
    location = /.well-known/mta-sts.txt {
        alias /var/lib/rustmail/mta-sts/mta-sts.txt;
        default_type text/plain;
        add_header Cache-Control "max-age=60";
    }
```

再给 `mta-sts.<domain>` 配独立 vhost。RFC 8461 §3.3 要求策略**必须经 HTTPS 获取**，
证书对该名字的 DNS-ID 有效，状态码必须 200、不能跟 3xx：

```nginx
# mta-sts.<domain> 的独立 vhost：只发布策略文件，其余路径 404
server {
    listen 443 ssl;
    http2 on;
    server_name mta-sts.example.com mta-sts.mail.example.com;

    ssl_certificate     /etc/nginx/cert/mail.example.com.pem;   # 需含 mta-sts.* SAN
    ssl_certificate_key /etc/nginx/cert/mail.example.com.key;

    location = /.well-known/mta-sts.txt {
        alias /var/lib/rustmail/mta-sts/mta-sts.txt;
        default_type text/plain;
        add_header Cache-Control "max-age=60";
    }
    location / { return 404; }
}
```

要点：

- **不要重定向**：`return 301 https://example.com/...`、把 `http` 跳到 `https` 之外的多余跳转都会
  让对端把策略视为不可取（RFC 8461 §3.3 明确不接受 3xx）。
- `Cache-Control: max-age=60` 只影响中间代理与本机调试，合规对端本来就不使用 HTTP 缓存；
  要严格对齐可以去掉。
- 文件是 **CRLF 行尾**、末尾也有 CRLF，nginx 原样返回即可，不要用任何重写/编码模块加工。
- `/var/lib/rustmail/mta-sts/` 目录需要让 nginx worker 能遍历（`0755` 或 ACL），
  文件本身 `0644`；`/var/lib/rustmail` 其余部分仍是 `0700`。
- `/api/me/dns-guide` 给出 MX / SPF / DKIM / DMARC 四条记录模板，可作填写参考；`_mta-sts` 的
  `id` 不在这里，取启动日志里的值（见 [dns.md](dns.md) §6）。

## 5. 安全头

CSP、`X-Content-Type-Options`、`X-Frame-Options`、`Referrer-Policy`、HSTS 等安全响应头
由**应用层**下发（对 `/api/*` 与 `/metrics` 还会加 `Cache-Control: no-store`）。
应用只在响应里**缺少**该头时补充，因此：

- nginx **不要**再设置同名头，尤其不要覆盖 `Content-Security-Policy`——一旦 nginx 设置了，
  应用就不会再覆盖它，前端可能直接白屏；
- 需要收紧时，改应用配置或前端，而不是在 nginx 里叠一层。

## 6. 校验与重载

```bash
# 1) 语法检查（必须先过，再 reload）
sudo nginx -t

# 2) 重载（不断连）
sudo systemctl reload nginx

# 3) 面板与 MTA-STS 的自检
curl -sSI -o /dev/null -w '%{http_code}\n' https://mail.example.com/            # 200/302
curl -sSI -o /dev/null -w '%{http_code} %{content_type}\n' \
  https://mta-sts.example.com/.well-known/mta-sts.txt                          # 200 text/plain
curl -s  https://mta-sts.example.com/.well-known/mta-sts.txt | od -c | head -3 # 看 CRLF
```

策略文件与 DNS 的 `id` 是否一致，见 [dns.md](dns.md) §6。

## 7. 常见故障

| 现象 | 原因 | 处理 |
|---|---|---|
| 面板 502 | 8443 没监听（服务没起 / 崩了 / 配置校验失败） | `ss -ltnp \| grep 8443`、`systemctl status rustmail` |
| 登录后写操作 403 | `Host` 被改写成 `$proxy_host`，Origin 与 Host 不同源 | 改回 `proxy_set_header Host $host` |
| 请求 413 | 请求体超过应用层 64 KiB 上限 | 正常行为；检查客户端是否在传大文件 |
| MTA-STS 取到 404 | `alias` 路径错、文件未生成（`[mta_sts] enabled = false`）、目录不可遍历 | 看文件是否存在、`namei -l` 查权限 |
| 公网访问 `/metrics` 403 | nginx `deny all`，或应用判定非回环 | 属预期；抓取应在本机做 |
| 对端报 MTA-STS 证书错误 | nginx 证书不含 `mta-sts.<domain>` SAN | 重签证书（[tls.md](tls.md) §1） |

## 相关阅读

- [部署总览](index.md)
- [TLS 证书与续期](tls.md)
- [DNS 记录模板](dns.md)
- [防火墙与防爆破](firewall.md)
- [故障排查](troubleshooting.md)
- [MTA-STS 策略发布设计](../architecture/mta-sts.md)
- [安全设计](../architecture/security.md)
