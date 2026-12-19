# 快速开始（本地试跑）

目标：在一台 Linux 开发机上，用 **10 分钟**起一个只监听本机、高位端口的测试实例，
验证「建账号 → SMTP 提交 → IMAP 取信 → 面板 API 可用」。

> 这是**试跑配置**：自签证书、明文 HTTP 面板、临时目录。对外提供服务请按
> [部署总览](../deployment/index.md) 安装。

## 0. 前提

| 需要 | 说明 |
|---|---|
| Rust | `rust-version = 1.100`（`rustup show` 确认） |
| Linux | `x86_64` 或 `aarch64`（arm64）；需要能绑定本地端口；不需要 root（高位端口） |
| openssl | 生成自签证书、手工验证 TLS |
| Node.js | **可选**，只在需要真实面板界面时构建前端；不装则面板显示占位页 |

> 本文命令以 `x86_64` 为例，`aarch64` 主机上的本地构建与运行步骤相同。需要 glibc 2.31
> 兼容的生产二进制或跨架构构建（如在 x86_64 上构建 aarch64）时，用
> `./deploy/build-for-prod.sh [--arch aarch64]`，产物目录与校验方法见
> [构建](../deployment/build.md)。官方发布包同样提供 x86_64 与 aarch64 两个架构。

## 1. 构建

```bash
git clone <repo-url> rustmail && cd rustmail
cargo build --release -p rustmail    # 首次构建约 3–6 分钟
./target/release/rustmail --version
```

## 2. 准备目录与自签证书

```bash
ROOT=/tmp/rustmail-dev
mkdir -p "$ROOT"/{data,mail,spool,tls}

openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout "$ROOT/tls/key.pem" -out "$ROOT/tls/cert.pem" \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

## 3. 写测试配置

```bash
cat > "$ROOT/config.toml" <<'EOF'
[server]
hostname = "localhost"
domains  = ["example.test"]
data_dir    = "/tmp/rustmail-dev/data"
maildir_base = "/tmp/rustmail-dev/mail"
spool_dir    = "/tmp/rustmail-dev/spool"

# 全部高位端口 + 只监听回环，不需要 root / capability
[listen]
smtp        = "127.0.0.1:1025"
submission  = "127.0.0.1:1587"
submissions = "127.0.0.1:1465"
imaps       = "127.0.0.1:1993"
pop3s       = "127.0.0.1:1995"
admin       = "127.0.0.1:18443"

[tls]
cert = "/tmp/rustmail-dev/tls/cert.pem"
key  = "/tmp/rustmail-dev/tls/key.pem"

[mailauth]
enabled = false      # 试跑不碰 DNS/DKIM；生产按 deployment/ 配
EOF

# 先校验配置，再校验证书/目录是否存在（两个开关必须一起用：只写 --check-paths 会直接启动服务）
./target/release/rustmail --check-config --check-paths --config "$ROOT/config.toml"
# 期望输出：配置有效: hostname=localhost domains=["example.test"] 内存上限=140MiB
```

## 4. 建一个账号

```bash
# 服务未启动也能建账号：只打开用户库
./target/release/rustmail user add admin --admin --password '<password>' --config "$ROOT/config.toml"
./target/release/rustmail user list --config "$ROOT/config.toml"
```

## 5. 启动（前台，便于看日志）

```bash
RUSTMAIL_LOG=info ./target/release/rustmail --config "$ROOT/config.toml"
```

另开一个终端验证（下面 `18443` 若被占用，改配置里的 `[listen] admin` 端口即可）：

```bash
# 健康检查（匿名）
curl -s http://127.0.0.1:18443/api/health
# {"status":"ok","version":"0.1.0","hostname":"localhost","uptime_secs":3}

# 端口都在监听
ss -ltnp | grep -E ':(1025|1587|1465|1993|1995|18443)\b'
```

## 6. 验证 SMTP 提交与 IMAP 取信

用 `curl` 的 SMTP 客户端能力提交一封邮件（1465 隐式 TLS，或 1587 + STARTTLS）：

```bash
cat > /tmp/hello.eml <<'EOF'
Subject: hello
From: admin@example.test
To: admin@example.test

it works
EOF

# 465 隐式 TLS
curl -sS --url smtps://127.0.0.1:1465 \
  --user 'admin:<password>' \
  --mail-from 'admin@example.test' --mail-rcpt 'admin@example.test' \
  --upload-file /tmp/hello.eml

# 或者 587 STARTTLS（-k 仅因为用的是自签证书）
curl -sS -k --url smtp://127.0.0.1:1587 --ssl-reqd \
  --user 'admin:<password>' \
  --mail-from 'admin@example.test' --mail-rcpt 'admin@example.test' \
  --upload-file /tmp/hello.eml
```

IMAP 读 INBOX：

```bash
printf 'a1 LOGIN admin <password>\r\na2 SELECT INBOX\r\na3 FETCH 1 (BODY[HEADER.FIELDS (SUBJECT)])\r\na4 LOGOUT\r\n' \
  | openssl s_client -quiet -connect 127.0.0.1:1993 -servername localhost 2>/dev/null
```

## 7. 面板 API

```bash
# 登录（返回 user + csrf_token）
curl -s -c "$ROOT/cookies" -X POST http://127.0.0.1:18443/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<password>"}' | head -c 400

# 带会话读取概览数据（GET 不需要 CSRF）
curl -s -b "$ROOT/cookies" http://127.0.0.1:18443/api/stats | head -c 400
```

面板前端界面（可选）：

```bash
cd web && npm ci && npm run build && cd ..
cargo build --release -p rustmail    # 重新编译后内嵌 web/dist
```

> 试跑配置下 Cookie 的 `Secure` 属性取决于 `WebConfig::cookie_secure`（生产反代场景必须为 `true`），
> 浏览器直连 `http://127.0.0.1:18443` 可能不保存会话 Cookie；用 `curl` 或经 HTTPS 反代访问面板。
> 详见 [API 总览](../api/index.md) 与 [反向代理](../deployment/reverse-proxy.md)。

> 试跑时日志里可能看到 `audit_write_failed ... /var/log/rustmail` 告警：审计文件默认写
> `/var/log/rustmail/audit.jsonl`，由 systemd 的 `LogsDirectory=` 创建并授权。手工前台运行时
> 该目录不可写，**不影响收信与 API**；生产部署按 [install.md](../deployment/install.md) 安装即可。

## 8. 收尾

```bash
# 停服务：回到前台终端 Ctrl-C（SIGINT 优雅退出）
rm -rf /tmp/rustmail-dev
```

## 下一步

| 我想 | 看这里 |
|---|---|
| 装到真实域名、对外收发 | [部署总览](../deployment/index.md) |
| 逐项调配置 | [配置参考](../deployment/configuration.md) |
| 让 Thunderbird 连上 | [客户端配置](clients.md) |
| 用 API 写脚本 | [API 总览](../api/index.md) |

## 相关阅读

- [开始使用](index.md)
- [客户端配置](clients.md)
- [部署总览](../deployment/index.md)
- [故障排查](../deployment/troubleshooting.md)
