# 和其他邮件服务器比一比

> **一句话**：如果你要的是「1–10 个账号、一台小 VPS、自带管理面板、安装即用、内存可控」的单机
> 邮件服务器，rustmail 值得先试；如果你需要群件（webmail / 日历 / ActiveSync）、强反垃圾、
> 多节点、企业目录，或更看重十年以上的生态与社区，成熟的 Postfix + Dovecot、Mailcow、
> Docker Mailserver、Maddy 往往更合适。

本文是**选型参考，不是排名**。竞品信息以各自官方文档为准（核查时点 2026-12），rustmail 的
数字只引用本仓库实测，**不对竞品做性能实测，也不拿竞品的功能清单当靶子**；如果你发现事实
错误，欢迎开 issue 或 PR 更正。

## 1. 按场景快速选择

| 你的情况 | 更可能合适 |
|---|---|
| 1–10 个账号、1C1G 小 VPS、想自带面板/API、要 BYOD、愿意用 0.x 项目 | **rustmail** |
| 需要长期验证、模块化、milter/插件生态、LDAP/SQL 后端、大规模或商业支持 | **Postfix + Dovecot** |
| 开箱即用要 webmail、日历、联系人、ActiveSync、Rspamd/ClamAV，接受多容器与更高内存 | **Mailcow** |
| 想用 Docker Compose 一条命令得到 Postfix + Dovecot + Rspamd + ClamAV，且社区活跃 | **Docker Mailserver** |
| 喜欢 Go 单二进制和纯配置文件，只要 SMTP/IMAP，不需要面板、POP3、过滤器 | **Maddy** |
| 必须 JMAP | 这四家都不提供 JMAP；需要 Sieve / LDAP / 多节点 / 商业 SLA 的，看 Postfix + Dovecot、Mailcow 或 DMS（见 §3） |

## 2. 总表

| 维度 | rustmail | Postfix + Dovecot | Mailcow | Docker Mailserver | Maddy |
|---|---|---|---|---|---|
| 形态 | 单进程 Rust 二进制 + 内嵌前端 | 多个独立守护进程（常再加 webmail/反垃圾组件） | Docker Compose 多容器套件（Postfix、Dovecot、SOGo、Rspamd、ClamAV 等） | 单容器内多服务（Postfix、Dovecot、Rspamd、Amavis、SpamAssassin、ClamAV 等） | 单二进制 Go，模块化配置 |
| SMTP | 25 入站 / 587 提交 / 465 隐式 TLS | 是（Postfix） | 是 | 是 | 是 |
| IMAP | IMAP4rev1 + 14 个扩展 | 是（Dovecot） | 是 | 是 | 是（README 标注 IMAP 存储 beta） |
| POP3 | 是（995，TLS） | 是（Dovecot） | 是 | 是 | 否 |
| Web 管理面板 / API | **内建**双角色面板 + REST API | 需另配（PostfixAdmin / Roundcube 等） | **内建**管理 UI/API（能力强） | 以 CLI/配置文件为主，可加外部面板 | 无内建面板，配置文件 |
| 反垃圾 / 杀毒 | 无内建第三方反垃圾/杀毒；SPF/DKIM/DMARC + 规则过滤器 | 需自行组合 Rspamd/SpamAssassin/ClamAV/milter | 集成 Rspamd + ClamAV 等 | 集成 Rspamd/Amavis/SpamAssassin/ClamAV 等 | 自带 SPF/DKIM/DMARC/DANE/MTA-STS 校验；不捆绑反垃圾/杀毒套件 |
| 服务端规则 | 内建规则引擎（7 字段 × 6 操作符 × 8 动作）；无 Sieve（0.4.0 计划） | Dovecot Sieve + 插件生态 | Sieve + SOGo 过滤 | Dovecot Sieve / 基本支持 | 模块化规则管线（非 Sieve） |
| 多域 / BYOD | 多域；BYOD 用户自助提交 + TXT 验证 + 管理员审批 | 多域，手工配置 | 多域，管理 UI | 多域，配置文件 | 多域，配置 |
| 存储 | Maildir + SQLite 索引（无外部数据库） | Maildir/mbox + 可选 SQL/LDAP | 文件 + MySQL/Redis 等 | 文件 + 纯配置文件（无 SQL） | 文件 + SQLite/MySQL/PostgreSQL |
| 资源 | 本仓库实测：空载 **27.1 MiB**；2000 空闲 IMAP **82.2 MiB**；大邮件流式处理 | 取决于组件与配置（多进程） | 官方要求最低 **6 GiB RAM + 1 GiB swap**、20 GiB 磁盘（默认配置，见其文档） | 取决于启用组件（ClamAV/Amavis 等较重） | 单进程、资源占用较低（未在本仓库同机实测） |
| 扩展 / 生态 | 较小；0.x；单一维护者；无 milter/插件 | 极大；milter、插件、托管商与商业支持 | 大；活跃社区与商业支持 | 大；活跃社区 | 中等；Go 模块化，社区较小 |
| 运维复杂度 | 一个二进制 + 配置 + systemd；nginx 只做 80/443 | 较高；组件多、配置项多 | 高；多容器、资源要求高 | 中；单容器但配置项不少 | 低–中；单二进制 + 配置文件 |
| 适合规模 | 1–10 账号、单机（设计目标） | 小到大规模 | 小团队到中大型 | 小团队到中型 | 小到中型 |
| 许可证 | MIT | 以各组件为准（Postfix / Dovecot 各自许可证） | GPL-3.0 | MIT | GPL-3.0（含早期 MIT 部分） |

> 表中「本仓库实测」来自[基准报告](../operations/benchmarks.md)与[内存预算](../architecture/memory-budget.md)
> （开发机 NVMe、release 构建、环回）；竞品的资源要求来自其官方文档，实际占用取决于你的配置与负载。
> Mailcow 资源要求见 [mailcow: Prepare your system](https://docs.mailcow.email/getstarted/prerequisite-system/)；
> Docker Mailserver 组件见 [其 README](https://github.com/docker-mailserver/docker-mailserver)；
> Maddy 的协议与 IMAP 状态见 [maddy.email](https://maddy.email/) 与其 [README](https://github.com/foxcpp/maddy)；
> Postfix / Dovecot 见 [postfix.org](https://www.postfix.org/) 与 [dovecot.org](https://dovecot.org/)。

## 3. 逐个看：对方强在哪、rustmail 取舍在哪

### 3.1 rustmail vs Postfix + Dovecot

**Postfix + Dovecot 的强项**：这是自建邮件的事实标准，二十多年生产验证；模块化、配置粒度极细；
milter / Sieve / LMTP / 多种账号后端（LDAP、SQL、PAM）与反垃圾/过滤生态完整；遇到非标准需求
通常有现成答案；大规模部署、故障排查资料和人才储备都远多于新项目。

**rustmail 的取舍**：把 SMTP / IMAP / POP3 / 队列 / 管理面板 / API 收进一个进程，换来更低的
空载内存、更少的进程与配置面、内建双角色面板、BYOD 与规则过滤器；代价是协议与扩展的覆盖面
不如 Dovecot/Postfix，没有 milter/插件生态，不能接企业目录，社区与踩坑资料少。它也**不试图**
替代 Postfix 的复杂路由/策略能力。

**什么时候选 Postfix + Dovecot**：需要 LDAP/AD、复杂中继/路由、milter、Sieve、长期大规模运行，
或团队已有成熟的 Postfix 运维经验。

### 3.2 rustmail vs Mailcow

**Mailcow 的强项**：一套 compose 提供邮件 + 群件：Postfix、Dovecot、SOGo（webmail、日历、联系人、
ActiveSync）、Rspamd、ClamAV 等；管理 UI 成熟，域名/邮箱/别名/DKIM/反垃圾配置都能在界面完成；
社区和商业支持成熟，适合需要「一个后台把邮件与协作都管起来」的团队。

**rustmail 的取舍**：不做群件、不捆绑反垃圾/杀毒、不依赖多容器；空载内存与部署面按本仓库实测
控制在「一个小 VPS 就够」的范围。代价是：没有 webmail/日历/ActiveSync，没有 Rspamd/ClamAV，
也没有 Mailcow 那样成熟的管理 UI 与社区规模。资源门槛也完全不同——Mailcow 官方要求最低
6 GiB 内存（默认配置），rustmail 面向的是 1C1G 级别的单机。

**什么时候选 Mailcow**：需要群件与开箱即用的反垃圾/杀毒，服务器内存与运维预算充足，希望有
成熟社区与商业支持。

### 3.3 rustmail vs Docker Mailserver（DMS）

**DMS 的强项**：社区活跃、维护者多；在单个容器里打包 Postfix + Dovecot + Rspamd + Amavis +
SpamAssassin + ClamAV + OpenDKIM/OpenDMARC + Fail2ban 等；用纯配置文件管理、无 SQL，易版本化；
LDAP、Sieve、反垃圾/杀毒等成熟能力都有；`setup` 脚本与文档完善。

**rustmail 的取舍**：不需要 Docker 也能原生装成 systemd 服务（也提供 Docker/compose 入口，
见[部署：Docker](../deployment/docker.md)）；内建面板与 REST API、BYOD 自助流程、POP3、规则
过滤器是它相对 DMS 的便利点，资源占用也更轻。代价是反垃圾/杀毒、LDAP、Sieve 和多年社区积累
都不如 DMS；如果你已经在用 Docker 且需要完整反垃圾栈，DMS 更省事。

**什么时候选 DMS**：接受容器化、需要反垃圾/杀毒/LDAP/Sieve，偏好「一个容器 + 配置文件」而非
自建面板，重视社区与长期维护记录。

### 3.4 rustmail vs Maddy

**Maddy 的强项**：Go 单二进制、模块化配置，目标与 rustmail 最接近——用一个进程替代
Postfix + Dovecot + OpenDKIM + OpenSPF + OpenDMARC 等；原生支持 SMTP / IMAP、DKIM、SPF、DMARC、
DANE、MTA-STS 等；资源占用低；社区比 rustmail 更早起步。

**rustmail 的取舍**：rustmail 多了 POP3、内建双角色面板与 REST API、BYOD 自助流程、规则过滤器、
拒收通知；存储是 Maildir + SQLite 索引，便于外部工具读取。Maddy 的优势在于 DANE 等协议能力、
模块化管线与更成熟的社区；它没有内建 Web 管理面板，不提供 POP3，README 目前仍把 IMAP 存储
标为 beta（2026-11 时点）。两者都是小规模单机自托管的取向，选哪个更多取决于你要不要把管理
放进 Web 面板、是否要 POP3，以及愿意承担多大的 0.x 项目风险。

**什么时候选 Maddy**：只要 SMTP/IMAP、偏好纯配置文件、不需要面板/POP3/过滤器，或者需要 DANE。

## 4. rustmail 的边界与已知不足

选 rustmail 之前，请把下面这些当成产品事实而不是缺点列表：

- **规模**：设计目标是 1–10 个账号的单机部署。不是多节点/集群方案，也没做过大规模压测。
- **成熟度**：0.1.x，没有 1.0 的接口稳定性承诺；单一维护者；没有商业支持与 SLA。
- **审计**：目前是维护者自审 + 修复复核，**不是第三方认证或红队渗透测试**；仍有未修复的运维/中危项，
  逐条列在[安全审计报告](../operations/security-audit.md) §1.3–§1.4。把这个链接读完再决定。
- **无内建第三方反垃圾/杀毒**：只做 SPF/DKIM/DMARC、MTA-STS、规则过滤器与拒收通知；强反垃圾
  请在网关或上游完成。
- **无群件**：没有 webmail、日历、联系人、ActiveSync。
- **协议边界**：无 JMAP、无 Sieve（0.4.0 计划）、无 DANE（短期不做，见
  [ROADMAP](https://github.com/awin-g/rustmail/blob/main/ROADMAP.md)）。
- **账号后端**：本地 SQLite，不支持 LDAP/AD/外部 SQL。
- **语言**：完整文档以中文为主；英文 README 已提供，文档站与 UI 的英文在 0.3.0 计划中。
- **运维仍需自己做**：备份、监控告警、系统补丁、DMARC 强制、证书续期、nginx 降权等，仓库给工具
  与文档，但不替你执行。
- **数据可迁移性**：邮件是标准 Maildir，协议是标准 SMTP/IMAP/POP3，退出成本不高；但目前没有
  从 Postfix/Dovecot/Mailcow 等一键导入账号与配置的工具。

## 5. 什么时候别选 rustmail

出现以下任一情况，成熟方案更稳妥：

1. **需要 webmail / 日历 / 联系人 / ActiveSync** —— 选 Mailcow，或 Postfix+Dovecot 搭配 Roundcube/SOGo。
2. **需要内建反垃圾/杀毒（Rspamd、ClamAV 等）** —— 选 Mailcow、Docker Mailserver，或自建反垃圾网关。
3. **账号规模超过约 10 个，或需要多节点/高可用** —— Postfix+Dovecot、Mailcow 或托管服务。
4. **需要 LDAP/AD/SQL 账号后端、复杂中继/路由、milter/插件** —— Postfix+Dovecot（或 DMS + LDAP）。
5. **必须 JMAP 或 Sieve** —— 当前都不支持（Sieve 在 0.4.0 计划中）。
6. **要求 1.0 级接口稳定性、长期维护承诺、商业 SLA 或供应商支持** —— 选成熟项目或商业邮件服务。
7. **合规要求第三方审计/认证** —— 当前只有公开的自审报告，没有第三方认证。
8. **只接受英文文档、英文界面** —— 目前完整文档为中文，英文文档/UI 在 0.3.0 计划中。
9. **希望「装完就有人管」** —— rustmail 是自托管软件，备份、监控、补丁、DMARC 策略都需要你自己做。

反过来，如果你**只想让 1–10 个人在一台小 VPS 上稳定收发信，想要自带面板/API、BYOD 和较低内存，
并愿意接受 0.x 项目的不确定性**，rustmail 的设计正好对齐这个场景。

## 6. 对比时的事实与局限

- **核查时点**：2026-12。竞品迭代很快，选型前请以各项目当天官方文档为准。
- **rustmail 数字**：27.1 MiB 空载、28 KiB/空闲连接、2000 空闲连接 82.2 MiB 等均来自本仓库实测，
  采集方法与环境见[基准报告](../operations/benchmarks.md)、[内存预算](../architecture/memory-budget.md)；
  这些数字**不能**直接外推到其他机器或竞品。
- **竞品数字**：只引用官方明确写出的要求（如 Mailcow 的最低内存/磁盘），不做同机横评，不比较
  「谁更快」。
- **功能对比**：按官方 README/文档的公开能力整理；「不支持」指未在官方文档中看到该能力，不代表
  不能通过外部组件组合实现（例如 Postfix/DMS 可以外接反垃圾、webmail）。
- **立场**：本文由 rustmail 维护者整理，必然带有视角偏差；请把它当作「rustmail 自述适合/不适合
  什么」的说明，而不是中立第三方评测。

## 相关阅读

- [快速开始](quickstart.md) — 10 分钟在本机跑起来
- [部署总览](../deployment/index.md) — 从 VPS 到能收发
- [安全审计报告](../operations/security-audit.md) — 当前状态与仍未修复项
- [内存预算](../architecture/memory-budget.md) — 资源数字怎么来的
- [路线图](https://github.com/awin-g/rustmail/blob/main/ROADMAP.md) — 0.2.0 / 0.3.0 / 0.4.0 / 1.0
- [English README](https://github.com/awin-g/rustmail/blob/main/README.en.md)
