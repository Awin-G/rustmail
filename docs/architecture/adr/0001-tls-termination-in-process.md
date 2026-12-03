# ADR-0001：邮件端口不经 nginx，TLS 由 rustmail 进程内 rustls 终结

- 状态：**已采纳（Accepted）**
- 日期：2026-12-02
- 取代：nginx stream 前置终结 993/995 TLS 的混合方案
- 关联：健壮性优先、内存预算、非 root 部署、多域名模型

## 背景

要让 25/587/465/993/995 五个端口都提供 TLS，有两种做法：

| 方案 | 做法 | 代价 |
|---|---|---|
| A. nginx stream 前置 | nginx 终结 993/995（465/587 也由它代理），应用层只处理明文 | 两套 TLS 配置面、两套证书加载、两套限流与日志 |
| B. 进程内终结（本决策） | rustmail 自己 `accept()` 五个端口，TLS 在进程内完成 | 需要应用层自己实现连接缓冲、超时与限流 |

决定性证据是**对端 IP**：nginx stream 不做 PROXY protocol 时，后端看到的连接源地址恒为
`127.0.0.1`。在方案 A 的一次真实部署里，41,601 行日志中的对端 IP **全部**是 `127.0.0.1`——
SPF、DNSBL、速率限制、防爆破（fail2ban）与审计日志因此**全部失效**。这不是配置疏忽，
而是"流式代理前置"的固有代价。

## 边界

nginx 不会消失，只是被剥离出邮件协议栈。80/443 仍由 nginx 承载（多个 web vhost、ACME、
MTA-STS 静态文件、管理面板反代）：

| 组件 | 职责 | TLS 位置 |
|---|---|---|
| **rustmail** | 25 / 587 / 465 / 993 / 995 全部邮件协议；管理 API 监听 `127.0.0.1:8443`（明文 HTTP，仅回环） | **进程内 rustls 终结**（含 25/587 的 STARTTLS） |
| **nginx** | 80 / 443 的 web vhost、反代管理面板到 `127.0.0.1:8443`、ACME、`/.well-known/mta-sts.txt` 静态发布 | nginx 终结（仅 web） |

判定标准：**任何邮件协议字节都不经过 nginx**。管理面板是普通 HTTP，走 nginx 无副作用
（nginx 用 `X-Forwarded-For` 传真实 IP，面板限流与审计不受影响）。

## 决策

1. rustmail 直接 `accept()` 25/587/465/993/995，拿到真实对端 IP；
2. TLS 统一由 `tokio-rustls` + `aws-lc-rs` 提供，证书 / SNI / ALPN 一处定义；
3. 25/587 的 STARTTLS 用 rustls `ServerConnection` 在明文协商后接管同一 TCP 流
   （不引入第二种 TLS 实现）；
4. 低端口绑定**不需要 root**：systemd `AmbientCapabilities=CAP_NET_BIND_SERVICE` + `User=rustmail`；
5. 管理面板是 axum 服务（`127.0.0.1:8443`，h2/h1 由 nginx 到客户端协商，内部明文即可）；
6. 证书由 ACME 客户端签发（本文写作时用 `acme.sh` + DNS-01）；rustmail 收到 `SIGHUP` 热加载证书
   （`ArcSwap<ServerConfig>`）。

## 安全性论证（rustls vs nginx/OpenSSL）

| 维度 | 结论 |
|---|---|
| 内存安全 | rustls 纯 Rust 实现，没有 Heartbleed 式的 C 内存错误攻击面 |
| 协议面 | rustls 不实现 SSLv3 / TLS1.0 / TLS1.1，不支持重协商（CVE-2009-3555 类），默认 TLS1.3 + TLS1.2 AEAD-only |
| 默认配置 | rustls 默认仅 PFS 套件；nginx 的安全性依赖手写 `ssl_protocols` / `ssl_ciphers` 是否正确 |
| 供应链 | `aws-lc-rs` 是 BoringSSL 的 AWS 分支，持续审计且通过 FIPS 验证；`ring` 是等价可选后端 |
| 运维成熟度 | nginx 的优势（热重载、限流、缓冲）在邮件侧由应用层替代；web 侧 nginx 仍在 |
| 缺失项 | OCSP stapling 需自行提供——Let's Encrypt 2025 起已弃用 OCSP 转 CRL，影响趋近于零；证书热加载自实现约 50 行 |

## 性能论证（本机实测，2026-12-02）

方法：同一 ECDSA P-256 证书、TLS1.3、`openssl s_time -new`（不复用会话）、单客户端顺序握手
5 秒 × 3 轮；对比 `tokio-rustls(aws-lc-rs)` 与 `openssl s_server`（即 nginx 用的同一 TLS 库）。

| 轮次 | rustls（连接数/6s） | OpenSSL s_server（连接数/6s） |
|---|---|---|
| 1 | 7,704 | 8,107 |
| 2 | 9,098 | 8,023 |
| 3 | 9,240 | 8,039 |
| 会话复用 | 9,292 | 8,057 |

结论：**同量级，暖机后 rustls 略优**。该测试受单线程 `s_time` 客户端限制（约 1,500 握手/s），
不代表服务端上限，但足以说明"换成 rustls 不会比 nginx/OpenSSL 更慢"。
数据通路两者都走 AES-NI/AVX 硬件指令，差异只在记录层拷贝（rustls 用 `BytesMut` 零拷贝切片）。

## 代价与缓解

| 代价 | 缓解 |
|---|---|
| 失去 nginx 的连接缓冲与慢速攻击防护（邮件端口） | 应用层：每连接内存记账、读/写超时、命令数上限、速率限制 |
| 失去 `limit_req` | 应用层令牌桶（per-IP / per-user），指标进 Prometheus |
| 防爆破规则要重写 | rustmail 输出 JSON 结构化日志（含真实 IP），fail2ban 用 `json` 后端解析 |
| 证书续期链路 | 沿用 ACME 客户端；deploy hook 改为 `systemctl reload rustmail` |
| 多子域 SNI 管理 | `ArcSwap<HashMap<ServerName, CertifiedKey>>`；内置域只是几行数据 |

## 多域名与 BYOD（后续）

SNI 证书映射与 `domains` / `domain_dkim_keys` / `domain_tls` 三张表从第一天建模。
用户自带域名的流程见 [ADR-0002](0002-byod-domains.md)。

## 验收

1. `openssl s_client -connect <server-ip>:993 -servername mail.example.com` 握手成功，
   TLS1.3，证书链完整；
2. `nmap --script ssl-enum-ciphers -p 993,995,465,587,25` 评级 ≥ A；
3. 25/587 STARTTLS 升级后状态重置（`AUTH` 仅 TLS 后可见，RFC 3207 §4）；
4. `ss -ltnp` 显示服务以 `User=rustmail` 运行、`CapEff` 含 `cap_net_bind_service`，无 root；
5. 证书替换后 `SIGHUP` 热加载生效且不中断现有连接；
6. 2000 空闲连接 RSS 增量 < 60 MB；
7. 465 的 `Received: ... with ESMTPS (TLS1.3:...)` 记录真实套件
   （nginx 终结 TLS 时该记录无法生成，RFC 8314 §4.3 SHOULD）。

## 相关阅读

- [架构总览](../overview.md)
- [安全设计](../security.md)
- [部署：TLS](../../deployment/tls.md)
- [ADR-0002：BYOD](0002-byod-domains.md)
