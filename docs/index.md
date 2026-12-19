---
template: home.html
hide:
  - navigation
---

## 特性一览

<div class="rm-features">
<div class="rm-feature"><div class="rm-feature-head"><span class="rm-feature-icon">▤</span><h3>单进程，五个协议</h3></div><p>SMTP（25 / 587 / 465）、IMAP4rev1（993）、POP3（995）、出站队列、定时任务与 REST 管理 API 全在<b>同一个二进制</b>里。没有独立数据库服务，存储是 Maildir + 嵌入式 SQLite；nginx 只负责 80/443 上的 Web 面板，邮件链路的 TLS 在进程内终结。</p></div>
<div class="rm-feature"><div class="rm-feature-head"><span class="rm-feature-icon">◔</span><h3>内存可控且可预测</h3></div><p>实测空载 <b>27.1 MiB</b>，每多一条空闲 IMAP 连接约 <b>+28 KiB</b>，2000 条空闲连接约 <b>82.2 MiB</b>（近似线性，R² = 0.999）。大邮件流式落盘，<b>内存与邮件大小无关</b>；活跃认证 / FETCH 峰值 94.7–98.7 MiB，请求结束即回落。</p></div>
<div class="rm-feature"><div class="rm-feature-head"><span class="rm-feature-icon">✉</span><h3>协议完整，可被真实客户端验证</h3></div><p>IMAP 4rev1 + 14 个可实现扩展（IDLE / MOVE / CONDSTORE / QRESYNC / SORT / THREAD / QUOTA …），ESMTP 全套扩展（8BITMIME / SMTPUTF8 / BDAT / DSN），POP3 全套；已用 mbsync、msmtp、Roundcube 真实客户端跑通并用字节级断言测试覆盖。</p></div>
<div class="rm-feature"><div class="rm-feature-head"><span class="rm-feature-icon">⛨</span><h3>邮件安全一条龙</h3></div><p>入站 SPF / DKIM / DMARC 校验并写入 <code>Authentication-Results</code>，出站 DKIM 签名，MTA-STS 策略生成与发布，TLS-RPT 建议记录；配置里可分别控制「只记录」还是「拒收」，收紧节奏由你决定。</p></div>
<div class="rm-feature"><div class="rm-feature-head"><span class="rm-feature-icon">◎</span><h3>用户自带域名（BYOD）</h3></div><p>用户把自己的域名接进来：自助提交 → 5 条 DNS 记录 → TXT 所有权验证 → 管理员审批 → 立即生效。每个自有域一把独立 DKIM 私钥，收信路由与出站签名自动跟上，域名 DNS 始终由用户自己掌握。</p></div>
<div class="rm-feature"><div class="rm-feature-head"><span class="rm-feature-icon">▦</span><h3>自带面板与 REST API</h3></div><p>管理员看用户 / 域名审批 / 别名 / 队列 / 审计 / 统计 / 全局规则；普通账号看配额、客户端参数、DNS 指引、过滤器与改密。同一套能力都有 REST API（Cookie 会话 + CSRF），还有 Prometheus <code>/metrics</code> 与 JSON 日志。</p></div>
</div>
## 30 秒开始

!!! tip "只想要「能收发」，不想读文档？"
    30 秒能跑通的只是**二进制就位**；真正对外收发请直接跟
    [VPS 上线教程](tutorials/vps-deploy.md) 走一遍，DNS、证书、系统单元一次配齐。

=== "下载发布二进制（推荐）"

    ```bash
    # glibc ≥ 2.31；x86_64 / aarch64（按 uname -m 选包）；发布包含二进制、配置示例、systemd 单元与 nginx 模板
    V=0.2.0
    case "$(uname -m)" in x86_64|amd64) A=x86_64 ;; aarch64|arm64) A=aarch64 ;; *) echo 不支持的架构 ;; esac
    curl -LO https://github.com/awin-g/rustmail/releases/download/v${V}/rustmail-${V}-${A}-linux-gnu.tar.gz
    curl -LO https://github.com/awin-g/rustmail/releases/download/v${V}/SHA256SUMS
    sha256sum -c SHA256SUMS --ignore-missing

    tar xzf rustmail-${V}-${A}-linux-gnu.tar.gz
    ./rustmail-${V}-${A}-linux-gnu/bin/rustmail --version
    ```

=== "从源码构建"

    ```bash
    # 需要 Rust ≥ 1.100（edition 2024）；不装 Node 也能编译，此时面板显示占位页
    git clone https://github.com/awin-g/rustmail.git && cd rustmail
    cargo build --release -p rustmail
    ./target/release/rustmail --version
    ```

接下来按 [本地 10 分钟试跑](getting-started/quickstart.md) 起一个只监听回环的测试实例
（自签证书、高位端口），验证「建账号 → SMTP 提交 → IMAP 取信 → 面板 API」全链路。



## 内存随负载怎么变

![rustmail 内存基线：空载 + 每连接成本 + 负载峰值](assets/memory-load.png)

一句话解释：**内存的主要变量是「同时开着的连接数」和「同时在跑的认证 / 查询」，不是「邮件有多大」。**
空载 27.1 MiB；每多一条空闲 IMAPS 连接约 +28 KiB（250 / 500 / 1000 / 2000 条实测
34.3 / 42.6 / 55.1 / 82.2 MiB）；并发 FETCH 与 Argon2 认证会把峰值短时抬到
94.7 / 98.7 MiB，请求结束即回落。大邮件走流式处理，内存不随体积增长。

完整实测表、容量规划公式与采集命令见 [内存预算](architecture/memory-budget.md)；
机器怎么选见 [系统要求](deployment/requirements.md)。



## 界面

<div class="rm-shots" markdown>
<figure markdown>
  ![管理员概览](assets/screenshots/panel-admin-dashboard.png)
  <figcaption><strong>管理员概览</strong>：RSS 水位、连接构成、队列深度与投递成功率，30 秒自动刷新</figcaption>
</figure>
<figure markdown>
  ![我的邮箱](assets/screenshots/panel-user-mailbox.png)
  <figcaption><strong>我的邮箱（账号自助）</strong>：客户端参数一键复制、配额、登录名、DNS 指引与改密</figcaption>
</figure>
<figure markdown>
  ![过滤器](assets/screenshots/panel-user-filters.png)
  <figcaption><strong>过滤器</strong>：字段 × 操作符 × 动作的服务端规则，垃圾邮件模板可一键批量导入</figcaption>
</figure>
<figure markdown>
  ![域名审批](assets/screenshots/panel-admin-domain-approval.png)
  <figcaption><strong>域名审批</strong>：用户自带域名通过 TXT 校验后进入待审批列表，批准即生效、驳回需写原因</figcaption>
</figure>
</div>

> 截图为演示实例（`demo.test` 演示数据），实际界面以装好的版本为准。



## 我该读哪几页

| 我想…… | 从这里开始 |
|---|---|
| 5 分钟在本机跑起来 | [快速开始](getting-started/quickstart.md) |
| 从一台空 VPS 上线到能收发信 | [教程：VPS 上线](tutorials/vps-deploy.md) |
| 让 Thunderbird / Outlook / 手机连上 | [教程：客户端配置](tutorials/client-setup.md) |
| 把自己的域名接进来（BYOD） | [教程：自带域名](tutorials/byod.md) |
| 用 REST API 建用户、加别名、导过滤器、查队列 | [教程：API 自动化](tutorials/api-automation.md) |
| 从 v0.1.2 升到 v0.2.0（含回滚） | [教程：升级与回滚](tutorials/upgrade.md) |
| 逐项查配置字段与默认值 | [配置参考](deployment/configuration.md) |
| 理解内部设计（存储 / 队列 / 内存 / 安全） | [架构总览](architecture/index.md) |
| 核对协议合规性与 RFC 条文 | [协议合规总览](protocols/index.md) |
| 看性能数据、安全审计、验收标准 | [运维与质量](operations/index.md) |
| 和别的邮件服务器比一比、判断要不要选它 | [和其他邮件服务器对比](getting-started/comparison.md) |
| 看接下来做什么、明确不做什么 | [路线图](https://github.com/awin-g/rustmail/blob/main/ROADMAP.md) |
| 写脚本接管理 API | [API 总览](api/index.md) |



## 文档约定

- 技术文档为中文；协议术语、RFC 引用、代码标识符保持英文，RFC 引用可定位到小节
  （`RFC 5321 §4.5.3.1.6`）。
- 配置字段以 `crates/rustmail-core/src/config.rs` 为准，HTTP 契约以
  [管理 API 契约](architecture/web-api.md) 与 `crates/rustmail-web/` 为准；文档与代码冲突时以代码为准。
- 示例中的域名、IP、口令均为占位符（`mail.example.com`、`<server-ip>`、`<password>`），
  **不要**直接用于生产。


<div class="rm-footer" markdown>
想参与开发？看[贡献指南](https://github.com/awin-g/rustmail/blob/main/CONTRIBUTING.md) ·
发现安全漏洞？走[安全披露流程](https://github.com/awin-g/rustmail/blob/main/SECURITY.md)（**不要**公开 issue） ·
许可证 [MIT](https://github.com/awin-g/rustmail/blob/main/LICENSE) © 2026 rustmail contributors
</div>

