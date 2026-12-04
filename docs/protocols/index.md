# 协议合规

这里不是 RFC 的翻译，而是**逐条列出"必须做到什么"以及"用哪个测试证明"**的合规矩阵。
写协议代码或评审协议改动时先查这里，再去读 RFC 原文。

| 页面 | 覆盖 | 主要 RFC |
|---|---|---|
| [SMTP 核心](smtp-core.md) | 服务端/客户端命令与状态机、行长、CRLF、DATA/BDAT 语义、应答码归属 | RFC 5321、RFC 5322 |
| [SMTP 扩展](smtp-extensions.md) | 提交侧 profile、`SIZE`/`SMTPUTF8`/`8BITMIME`/`CHUNKING`/`AUTH`/`STARTTLS` 的取舍 | RFC 1870、6531、6152、3030、4954、3207 |
| [IMAP 核心](imap-core.md) | IMAP4rev1 命令集、untagged 应答时机、状态机 | RFC 3501 |
| [IMAP 扩展](imap-extensions.md) | `IDLE`/`LITERAL+`/`MOVE`/`UNSELECT`/`NAMESPACE`/`SPECIAL-USE`/`UIDPLUS`/`CONDSTORE`/`QRESYNC`/`COMPRESS`/`SORT`/`THREAD`/`QUOTA`/`ENABLE`/`ID` | RFC 2177、2088、6851、3691、2342、6154、4315、4551、5162、5161、4978、5256、2087、4466/5162、4731、2971 |
| [POP3](pop3.md) | RFC 1939 全套 + `STLS`/`UIDL`/`TOP` | RFC 1939、2595、2449、2384 |
| [邮件安全协议](mail-security.md) | SPF / DKIM / DMARC / ARC / MTA-STS / DANE / TLS-RPT | RFC 7208、6376、7489、8617、8461、7672、8460 |

## 怎么读这些矩阵

每张表一行一条要求，通常包含：

| 列 | 含义 |
|---|---|
| 条目 | 要求的一句话描述 |
| 来源 | `RFC xxxx §y` —— 必须可定位 |
| 级别 | `MUST` / `SHOULD` / `MAY`，以及本项目的取舍（做 / 不做 / 为什么） |
| 验收 | 对应的测试名，或"裸 TCP 字节断言"的具体断言点 |
| 状态 | 已实现 / 计划中 / 明确不做 |

出现以下情况时，改动必须同时更新矩阵与测试：

1. 新增或取消一个命令/扩展；
2. 改变应答码、状态码或 untagged 应答时机；
3. 改变长度/字符集/超时等"规范里有数字"的限制。

## RFC 原文存档

`rfc/` 目录存放本项目实现时依赖的 RFC 纯文本（如 `rfc/5321.txt`），便于离线查阅与逐字比对。
引用时仍然写 `RFC 5321 §4.5.3.1.6` 这种可定位格式，不要只写"见 rfc/5321.txt"。

## 相关阅读

- [架构总览](../architecture/index.md)
- [IMAP 跨会话同步](../architecture/overview.md)
- [存储设计](../architecture/storage.md)
