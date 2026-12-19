//! 认证提交会话的 RFC 5322 `From` 头解析（安全审计 M-9）。
//!
//! 提交端口只校验信封 `MAIL FROM` 时，认证用户可以伪造同域 `From` 头（如
//! `alice` 发 `From: ceo@example.com`），服务器照常本地投递 / 出站 DKIM 签名。
//! 本模块只负责**解析并确认唯一地址**；地址是否归属认证账号由
//! `DeliveryService::verify_submission_from` 判定。
//!
//! # 解析策略（fail-closed）
//!
//! - 必须**恰好一个**物理 `From` 头（RFC 5322 §3.6.2 禁止重复）。
//! - 值必须是**单个** mailbox：顶层逗号（多地址）、group 语法（`undisclosed-recipients:;`）、
//!   显示名里未加引号的 `@`、多余的尖括号或尾随垃圾、畸形地址一律拒绝；
//!   绝不“取第一个地址”绕过（`attacker@evil, ceo@example.com` 必拒）。
//! - 注释 `(Alice)` 在引号外忽略（支持嵌套与 `\)` 转义），引号内的 `,` / `>` / `(` 不误判。
//! - 只接受带域名的地址：`From: postmaster` 这类无域地址按畸形处理。
//! - 头块必须含 `\r\n\r\n` 分隔空行；头块超过 `MAX_HEADER_BLOCK`（512KiB）、
//!   缺终止 CRLF、畸形字段名等解析错误统一按 [`FromCheckError::MalformedHeader`] 拒绝
//!   （调用方映射为 `550 5.6.0`），不 panic。
//! - 域名复用 `crate::protocol::split_path_and_rest` 规范化（小写；非 ASCII 域名按 SMTPUTF8
//!   原样保留）。本地域与 BYOD 域都是 ASCII，非 ASCII 域名不会命中平台域，由调用方按
//!   外部域处理；本模块不会把任何解析失败当作“外部域放行”。
//!
//! # 内存
//!
//! [`read_header_prefix`] 最多只读 [`HEADER_PREFIX_LIMIT`]（`MAX_HEADER_BLOCK + 4`）字节：
//! 50MiB 的邮件也不会整封入内存；头块超长 / 无分隔空行由 [`parse_from`] 拒绝。

use std::path::Path;

use rustmail_mailauth::message::{MAX_HEADER_BLOCK, ParsedMessage};

use crate::protocol::{Mailbox, split_path_and_rest};

/// 读取 spool 文件头部时最多读的字节数：`MAX_HEADER_BLOCK` 头块 + `\r\n\r\n` 分隔符。
///
/// 恰好 512KiB 的头块，其分隔空行结束于 `MAX_HEADER_BLOCK + 2` 字节处；多读 2 字节
/// 用于覆盖“分隔符跨界”的边界，同时仍能把读放大锁死在 512KiB + 4。
pub(super) const HEADER_PREFIX_LIMIT: usize = MAX_HEADER_BLOCK + 4;

/// `From` 头校验失败原因（调用方统一映射为 `SmtpError::FromHeaderInvalid`，`550 5.6.0`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FromCheckError {
    /// 头块本身无法解析：无头/正文分隔空行、超长、缺终止 CRLF 或畸形字段。
    MalformedHeader,
    /// 没有 `From` 物理头。
    Missing,
    /// 多个 `From` 物理头（RFC 5322 §3.6.2 禁止）。
    MultipleHeaders,
    /// 单个 `From` 但含多个地址（顶层逗号）。
    MultipleAddresses,
    /// group 语法（`undisclosed-recipients:;`）或引号外顶层的 `:` / `;`。
    GroupSyntax,
    /// 地址语法无法解析、无域名，或显示名/尖括号结构有歧义。
    MalformedAddress,
}

impl FromCheckError {
    /// 日志用的稳定原因标识。
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::MalformedHeader => "malformed_header",
            Self::Missing => "missing",
            Self::MultipleHeaders => "multiple_headers",
            Self::MultipleAddresses => "multiple_addresses",
            Self::GroupSyntax => "group_syntax",
            Self::MalformedAddress => "malformed_address",
        }
    }
}

/// 读取 spool 文件的头部前缀（阻塞；调用方放进 `spawn_blocking`）。
///
/// 最多读 [`HEADER_PREFIX_LIMIT`] 字节；文件更短时读到 EOF 为止。
pub(super) fn read_header_prefix(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)?;
    // 小邮件不预分配 512KiB；头块很大时 `read_to_end` 最多增长到上限。
    let mut prefix = Vec::with_capacity(8 * 1024);
    file.take(HEADER_PREFIX_LIMIT as u64)
        .read_to_end(&mut prefix)?;
    Ok(prefix)
}

/// 从 spool 头部前缀解析唯一 `From` 地址。
///
/// 输入必须包含头/正文分隔空行（`\r\n\r\n`）；否则按 [`FromCheckError::MalformedHeader`]
/// 拒绝。只接受**恰好一个** `From` 物理头、且值为**单个** mailbox：多地址、group 语法、
/// 显示名/尖括号歧义、解析失败一律拒绝，绝不“取第一个”绕过。
pub(super) fn parse_from(prefix: &[u8]) -> Result<Mailbox, FromCheckError> {
    if !prefix.windows(4).any(|window| window == b"\r\n\r\n") {
        return Err(FromCheckError::MalformedHeader);
    }
    let message = ParsedMessage::parse(prefix).map_err(|_| FromCheckError::MalformedHeader)?;
    let mut fields = message.fields_named("from");
    let field = fields.next().ok_or(FromCheckError::Missing)?;
    if fields.next().is_some() {
        return Err(FromCheckError::MultipleHeaders);
    }
    // RFC 5322 头字段应为 ASCII / RFC 2047 encoded-word；非 UTF-8 原字节按畸形拒绝，
    // 避免 lossy 替换后把不可信字节“洗”成合法地址。
    if field.value_str().is_none() {
        return Err(FromCheckError::MalformedAddress);
    }
    parse_value(&field.unfolded_value())
}

/// 解析 `From` 值（已去折叠）：恰好一个 mailbox，返回规范化地址。
fn parse_value(raw: &str) -> Result<Mailbox, FromCheckError> {
    let stripped = strip_comments(raw)?;
    let text = stripped.trim();
    if text.is_empty() {
        return Err(FromCheckError::MalformedAddress);
    }

    // 顶层扫描：引号内、尖括号内不算分隔符；注释已在上一步去掉。
    let mut in_quotes = false;
    let mut escaped = false;
    let mut in_angle = false;
    let mut angle_start: Option<usize> = None;
    let mut angle_end: Option<usize> = None;
    let mut multiple_addresses = false;
    let mut group_syntax = false;
    let mut malformed_angle = false;
    for (index, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '<' => {
                // 第二个 `<`（含闭合后的）说明不是单个 `display-name <addr>`。
                if angle_start.is_some() {
                    malformed_angle = true;
                } else {
                    in_angle = true;
                    angle_start = Some(index);
                }
            }
            '>' => {
                if in_angle {
                    in_angle = false;
                    angle_end = Some(index);
                } else {
                    malformed_angle = true;
                }
            }
            ',' if !in_angle => multiple_addresses = true,
            ':' | ';' if !in_angle => group_syntax = true,
            _ => {}
        }
    }
    if in_quotes || in_angle || angle_start.is_some() != angle_end.is_some() {
        return Err(FromCheckError::MalformedAddress);
    }
    if group_syntax {
        return Err(FromCheckError::GroupSyntax);
    }
    if multiple_addresses {
        return Err(FromCheckError::MultipleAddresses);
    }
    if malformed_angle {
        return Err(FromCheckError::MalformedAddress);
    }

    let addr_spec = match (angle_start, angle_end) {
        (Some(open), Some(close)) => {
            let display = &text[..open];
            // 显示名里未加引号的 `@` 会让“显示名 vs 第二个地址”产生歧义
            // （如 `ceo@example.com <alice@example.com>`），按畸形拒绝而不是忽略前半段。
            if has_unquoted_at(display) {
                return Err(FromCheckError::MalformedAddress);
            }
            if !text[close + 1..].trim().is_empty() {
                return Err(FromCheckError::MalformedAddress);
            }
            &text[open + 1..close]
        }
        (None, None) => text,
        _ => return Err(FromCheckError::MalformedAddress),
    };

    let addr_spec = addr_spec.trim();
    if addr_spec.is_empty() || has_unquoted_whitespace(addr_spec) {
        return Err(FromCheckError::MalformedAddress);
    }
    // 复用协议层地址解析（含 quoted local-part、地址字面量、域名小写规范化）。
    let wrapped = format!("<{addr_spec}>");
    let (path, rest) =
        split_path_and_rest(&wrapped, false).map_err(|_| FromCheckError::MalformedAddress)?;
    if !rest.is_empty() {
        return Err(FromCheckError::MalformedAddress);
    }
    let mailbox = path
        .as_mailbox()
        .cloned()
        .ok_or(FromCheckError::MalformedAddress)?;
    // RFC 5322 From 的 mailbox 是 addr-spec（name-addr/addr-spec），必须带域名；
    // 无域名的 `postmaster` 只对 SMTP 信封路径合法，不能作为 From 放行。
    if mailbox.domain().is_none() {
        return Err(FromCheckError::MalformedAddress);
    }
    Ok(mailbox)
}

/// 去掉 RFC 5322 注释（`( ... )`，支持嵌套与 quoted-pair），保留引号内内容。
///
/// 注释替换成一个空格（避免 `Alice(comment)<a@b>` 粘连）；引号内的 `(` / `)` 不改。
/// 未闭合的注释、引号或多余的 `)` 按畸形地址拒绝。
fn strip_comments(value: &str) -> Result<String, FromCheckError> {
    let mut out = String::with_capacity(value.len());
    let mut depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in value.chars() {
        if depth > 0 {
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            continue;
        }
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                escaped = true;
                out.push(ch);
            }
            '"' => {
                in_quotes = !in_quotes;
                out.push(ch);
            }
            '(' if !in_quotes => {
                depth = 1;
                out.push(' ');
            }
            ')' => return Err(FromCheckError::MalformedAddress),
            _ => out.push(ch),
        }
    }
    if depth > 0 || in_quotes {
        return Err(FromCheckError::MalformedAddress);
    }
    Ok(out)
}

/// 引号外是否出现 `@`（显示名歧义检查）。
fn has_unquoted_at(text: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in text.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '@' => return true,
            _ => {}
        }
    }
    false
}

/// 引号外是否含空白（无尖括号时必须整串就是一个 addr-spec）。
fn has_unquoted_whitespace(text: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in text.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            _ if ch.is_whitespace() => return true,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected(address: &str) -> Mailbox {
        let (path, _) = split_path_and_rest(&format!("<{address}>"), false).expect("测试地址合法");
        path.as_mailbox().cloned().expect("测试地址是 mailbox")
    }

    /// 用一条完整 `From:` 头 + 分隔空行构造前缀，覆盖真实 spool 的字节形态。
    fn parse(value: &str) -> Result<Mailbox, FromCheckError> {
        let raw = format!("From: {value}\r\n\r\nbody\r\n");
        parse_from(raw.as_bytes())
    }

    #[test]
    fn bare_address_and_domain_are_normalized() {
        let mailbox = parse("alice@EXAMPLE.COM").unwrap();
        assert_eq!(mailbox.local(), "alice");
        assert_eq!(mailbox.domain(), Some("example.com"));
        assert_eq!(mailbox, expected("alice@example.com"));
    }

    #[test]
    fn angle_brackets_display_name_and_quoted_comma_are_accepted() {
        assert_eq!(
            parse("<alice@example.com>").unwrap(),
            expected("alice@example.com")
        );
        assert_eq!(
            parse("Alice <alice@example.com>").unwrap(),
            expected("alice@example.com")
        );
        assert_eq!(
            parse("\"Doe, John\" <john@example.com>").unwrap(),
            expected("john@example.com")
        );
        // 引号内的 `>` 不能被当成尖括号结束符。
        assert_eq!(
            parse("\"A > B\" <alice@example.com>").unwrap(),
            expected("alice@example.com")
        );
    }

    #[test]
    fn quoted_local_part_may_contain_comma_and_gt() {
        assert_eq!(
            parse("\"alice,test\"@example.com").unwrap(),
            expected("\"alice,test\"@example.com")
        );
        assert_eq!(
            parse("\"a>b\"@example.com").unwrap(),
            expected("\"a>b\"@example.com")
        );
    }

    #[test]
    fn folded_display_name_and_address_are_parsed() {
        let raw = b"From: Alice\r\n <alice@example.com>\r\nSubject: folded\r\n\r\nbody\r\n";
        assert_eq!(parse_from(raw).unwrap(), expected("alice@example.com"));
        let quoted = b"From: \"Doe,\r\n John\" <john@example.com>\r\n\r\nbody\r\n";
        assert_eq!(parse_from(quoted).unwrap(), expected("john@example.com"));
    }

    #[test]
    fn comments_are_ignored() {
        assert_eq!(
            parse("alice@example.com (Alice)").unwrap(),
            expected("alice@example.com")
        );
        assert_eq!(
            parse("Alice (ops) <alice@example.com>").unwrap(),
            expected("alice@example.com")
        );
        assert_eq!(
            parse("alice@example.com (outer (nested))").unwrap(),
            expected("alice@example.com")
        );
    }

    #[test]
    fn encoded_word_display_name_is_accepted() {
        let value = "=?UTF-8?B?5byg5LiJ?= <alice@example.com>";
        assert_eq!(parse(value).unwrap(), expected("alice@example.com"));
    }

    #[test]
    fn received_header_before_from_does_not_interfere() {
        let raw = b"Received: from client.example by mail.example.test with ESMTP id abc\r\n\
                    From: Alice <alice@example.com>\r\nSubject: hi\r\n\r\nbody\r\n";
        assert_eq!(parse_from(raw).unwrap(), expected("alice@example.com"));
    }

    #[test]
    fn missing_from_header_is_rejected() {
        let raw = b"Subject: hi\r\n\r\nbody\r\n";
        assert_eq!(parse_from(raw), Err(FromCheckError::Missing));
    }

    #[test]
    fn multiple_from_headers_are_rejected() {
        let raw = b"From: alice@example.com\r\nFrom: ceo@example.com\r\n\r\nbody\r\n";
        assert_eq!(parse_from(raw), Err(FromCheckError::MultipleHeaders));
    }

    #[test]
    fn multiple_addresses_are_rejected() {
        for value in [
            "attacker@evil.test, ceo@example.com",
            "alice@example.com, bob@example.com",
            "<a@b.test>, <c@d.test>",
            "alice@example.com,",
        ] {
            assert_eq!(
                parse(value),
                Err(FromCheckError::MultipleAddresses),
                "多地址必须拒绝: {value:?}"
            );
        }
    }

    #[test]
    fn group_syntax_is_rejected() {
        for value in [
            "undisclosed-recipients:;",
            "Group: alice@example.com;",
            "undisclosed-recipients: alice@example.com;",
        ] {
            assert_eq!(
                parse(value),
                Err(FromCheckError::GroupSyntax),
                "group 语法必须拒绝: {value:?}"
            );
        }
    }

    #[test]
    fn malformed_from_values_are_rejected() {
        for value in [
            "",
            "Not An Address",
            "alice",
            "Alice alice@example.com",
            "alice@ evil.com",
            "alice@example.com (unterminated",
            "alice@example.com )",
            "<alice@example.com> junk",
            "Alice <alice@example.com> <bob@example.com>",
            "alice@example.com <alice@example.com>",
            "<alice@example.com",
            "alice@example..com",
        ] {
            assert_eq!(
                parse(value),
                Err(FromCheckError::MalformedAddress),
                "畸形 From 必须拒绝: {value:?}"
            );
        }
    }

    #[test]
    fn missing_header_body_separator_is_rejected() {
        assert_eq!(
            parse_from(b"From: alice@example.com\r\n"),
            Err(FromCheckError::MalformedHeader)
        );
        assert_eq!(parse_from(b""), Err(FromCheckError::MalformedHeader));
    }

    #[test]
    fn oversized_header_block_is_rejected() {
        let mut raw = b"From: alice@example.com\r\nX-Big: ".to_vec();
        raw.resize(MAX_HEADER_BLOCK + 32, b'a');
        raw.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse_from(&raw), Err(FromCheckError::MalformedHeader));
    }

    #[test]
    fn malformed_other_header_field_is_rejected() {
        let raw = b"From: alice@example.com\r\nBad Header: x\r\n\r\nbody\r\n";
        assert_eq!(parse_from(raw), Err(FromCheckError::MalformedHeader));
    }

    #[test]
    fn read_header_prefix_is_bounded() {
        use std::io::Write as _;
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let total = HEADER_PREFIX_LIMIT + 4096;
        let content = vec![b'a'; total];
        file.write_all(&content).unwrap();
        let prefix = read_header_prefix(file.path()).unwrap();
        assert_eq!(prefix.len(), HEADER_PREFIX_LIMIT);
        assert_eq!(prefix, content[..HEADER_PREFIX_LIMIT]);
    }

    #[test]
    fn read_header_prefix_returns_short_file_verbatim() {
        use std::io::Write as _;
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"From: x\r\n\r\n").unwrap();
        assert_eq!(read_header_prefix(file.path()).unwrap(), b"From: x\r\n\r\n");
    }
}
