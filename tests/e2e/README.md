# 端到端验证脚本（本地真实进程）

在开发机上用真实监听端口跑一圈协议验证，不依赖 Docker、不依赖外部网络。

## 用法

```bash
# 1. 构建
cargo build --release -p rustmail

# 2. 准备目录 + 自签证书（端口全部 >1024，无需 root）
export E2E=/tmp/rustmail-e2e
mkdir -p $E2E/{data,mail,spool,tls}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout $E2E/tls/key.pem -out $E2E/tls/cert.pem -days 7 -nodes \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost"
cp tests/e2e/config.example.toml $E2E/config.toml

# 3. 建账号并启动
./target/release/rustmail user add admin --password '<SET-ME>' --config $E2E/config.toml
RUSTMAIL_LOG=info ./target/release/rustmail --config $E2E/config.toml &

# 4. 协议验证（25 入站 / 587 STARTTLS+AUTH / 465 隐式 TLS / IMAPS / 拒绝路径）
python3 tests/e2e/protocol_e2e.py

# 5. 内存基线（S1：1000 空闲 IMAP 连接，每连接 ~24KiB）
ulimit -n 16384 && python3 tests/e2e/idle_conns.py 1000 10993
```

## 当前基线（2026-12-02，release，开发机）

| 指标 | 数值 |
|---|---|
| 空载 RSS（无客户端） | 11.4 MB（目标 ≤50MB） |
| 1000 空闲 IMAP 连接 | 21 → 44 MB（23.6 KiB/连接） |
| 二进制大小 | 14.2 MB（含内嵌前端 45KB gzip） |
| 优雅退出（SIGTERM） | 全部监听器收尾后退出，<10s |
