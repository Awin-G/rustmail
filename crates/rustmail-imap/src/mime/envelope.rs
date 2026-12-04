//! `ENVELOPE`（`RFC 3501 §7.4.2`）：RFC 5322 头部字段 + 地址列表解析。
//!
//! 地址解析覆盖常见形态：`Name <user@example.com>`、`"Quoted" <u@h>`、
//! `user@example.com`、`Group: a@b, c@d;`（组用 `NIL NIL "group" NIL` 起止标记，
//! 与 Dovecot 一致的简化实现）。畸形输入不 panic，退化为 `NIL` 字段。

use super::headers::HeaderBlock;
use super::push_nstring;

/// `ENVELOPE` 中的一个地址。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Address {
    /// 显示名（`personal`）。
    pub name: Option<Vec<u8>>,
    /// 源路由（`RFC 5322` 已废弃，恒为 `NIL`）。
    pub adl: Option<Vec<u8>>,
    /// 本地部分（组名时也放这里）。
    pub mailbox: Option<Vec<u8>>,
    /// 域名（组时 `NIL`）。
    pub host: Option<Vec<u8>>,
}

impl Address {
    fn group_start(name: Vec<u8>) -> Self {
        Self {
            name: None,
            adl: None,
            mailbox: Some(name),
            host: None,
        }
    }

    fn group_end() -> Self {
        Self::default()
    }
}

/// `ENVELOPE` 的 10 个字段（`RFC 3501 §7.4.2` 顺序固定）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Envelope {
    pub date: Option<Vec<u8>>,
    pub subject: Option<Vec<u8>>,
    pub from: Vec<Address>,
    pub sender: Vec<Address>,
    pub reply_to: Vec<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub bcc: Vec<Address>,
    pub in_reply_to: Option<Vec<u8>>,
    pub message_id: Option<Vec<u8>>,
}

impl Envelope {
    /// 从 RFC 5322 头部构建；缺省字段用 `RFC 3501 §7.4.2` 的语义补 `NIL`。
    pub fn from_headers(header: &HeaderBlock) -> Self {
        let from = address_field(header, "from");
        let sender = if from.is_empty() {
            Vec::new()
        } else {
            address_field(header, "sender")
        };
        let reply_to = if from.is_empty() {
            Vec::new()
        } else {
            address_field(header, "reply-to")
        };
        Self {
            date: header
                .value("date")
                .map(|value| super::trim(value).to_vec()),
            subject: header
                .value("subject")
                .map(|value| super::trim(value).to_vec()),
            from,
            sender,
            reply_to,
            to: address_field(header, "to"),
            cc: address_field(header, "cc"),
            bcc: address_field(header, "bcc"),
            in_reply_to: header
                .value("in-reply-to")
                .map(|value| super::trim(value).to_vec()),
            message_id: header
                .value("message-id")
                .map(|value| strip_angle_brackets(super::trim(value))),
        }
    }

    /// 追加 `ENVELOPE (...)` 到输出缓冲（字符串按需使用 quoted/literal）。
    pub fn render(&self, out: &mut Vec<u8>) {
        out.push(b'(');
        push_nstring(out, self.date.as_deref());
        out.push(b' ');
        push_nstring(out, self.subject.as_deref());
        for addresses in [
            &self.from,
            &self.sender,
            &self.reply_to,
            &self.to,
            &self.cc,
            &self.bcc,
        ] {
            out.push(b' ');
            render_address_list(out, addresses);
        }
        out.push(b' ');
        push_nstring(out, self.in_reply_to.as_deref());
        out.push(b' ');
        push_nstring(out, self.message_id.as_deref());
        out.push(b')');
    }
}

fn address_field(header: &HeaderBlock, name: &str) -> Vec<Address> {
    let mut addresses = Vec::new();
    for field in header.get_all(name) {
        addresses.extend(parse_address_list(&field.value));
    }
    addresses
}

fn strip_angle_brackets(value: &[u8]) -> Vec<u8> {
    if value.len() >= 2 && value[0] == b'<' && value[value.len() - 1] == b'>' {
        value[1..value.len() - 1].to_vec()
    } else {
        value.to_vec()
    }
}

fn render_address_list(out: &mut Vec<u8>, addresses: &[Address]) {
    if addresses.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for (index, address) in addresses.iter().enumerate() {
        if index > 0 {
            out.push(b' ');
        }
        out.push(b'(');
        push_nstring(out, address.name.as_deref());
        out.push(b' ');
        push_nstring(out, address.adl.as_deref());
        out.push(b' ');
        push_nstring(out, address.mailbox.as_deref());
        out.push(b' ');
        push_nstring(out, address.host.as_deref());
        out.push(b')');
    }
    out.push(b')');
}

/// 解析地址列表（逗号分隔；支持引号、注释与组语法）。
pub fn parse_address_list(value: &[u8]) -> Vec<Address> {
    let mut addresses = Vec::new();
    for token in split_tokens(value) {
        let cleaned = strip_comments(token.text);
        let cleaned = super::trim(&cleaned);
        if cleaned.is_empty() {
            if token.terminator == b';' {
                addresses.push(Address::group_end());
            }
            continue;
        }
        if let Some(colon) = top_level_position(cleaned, b':') {
            let group = super::unquote(&cleaned[..colon]);
            if !group.is_empty() {
                addresses.push(Address::group_start(group));
            }
            let remainder = super::trim(&cleaned[colon + 1..]);
            if let Some(address) = parse_single(remainder) {
                addresses.push(address);
            }
        } else if let Some(address) = parse_single(cleaned) {
            addresses.push(address);
        }
        if token.terminator == b';' {
            addresses.push(Address::group_end());
        }
    }
    addresses
}

struct Token<'a> {
    text: &'a [u8],
    terminator: u8,
}

fn split_tokens(value: &[u8]) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut start = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    let mut comment_depth = 0u32;
    let mut angle = 0u32;
    for (index, byte) in value.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if quoted => escaped = true,
            b'"' if comment_depth == 0 => quoted = !quoted,
            b'(' if !quoted => comment_depth += 1,
            b')' if !quoted => comment_depth = comment_depth.saturating_sub(1),
            b'<' if !quoted && comment_depth == 0 => angle += 1,
            b'>' if !quoted && comment_depth == 0 => angle = angle.saturating_sub(1),
            b',' | b';' if !quoted && comment_depth == 0 && angle == 0 => {
                tokens.push(Token {
                    text: &value[start..index],
                    terminator: *byte,
                });
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < value.len() {
        tokens.push(Token {
            text: &value[start..],
            terminator: b',',
        });
    }
    tokens
}

fn top_level_position(bytes: &[u8], needle: u8) -> Option<usize> {
    let mut quoted = false;
    let mut escaped = false;
    let mut comment_depth = 0u32;
    for (index, byte) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if quoted => escaped = true,
            b'"' if comment_depth == 0 => quoted = !quoted,
            b'(' if !quoted => comment_depth += 1,
            b')' if !quoted => comment_depth = comment_depth.saturating_sub(1),
            _ if !quoted && comment_depth == 0 && *byte == needle => return Some(index),
            _ => {}
        }
    }
    None
}

fn strip_comments(bytes: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(bytes.len());
    let mut quoted = false;
    let mut escaped = false;
    let mut depth = 0u32;
    for byte in bytes {
        if escaped {
            escaped = false;
            output.push(*byte);
            continue;
        }
        match byte {
            b'\\' if quoted => {
                escaped = true;
                output.push(*byte);
            }
            b'"' if depth == 0 => {
                quoted = !quoted;
                output.push(*byte);
            }
            b'(' if !quoted => depth += 1,
            b')' if !quoted && depth > 0 => depth -= 1,
            _ if depth == 0 => output.push(*byte),
            _ => {}
        }
    }
    output
}

fn parse_single(token: &[u8]) -> Option<Address> {
    let token = super::trim(token);
    if token.is_empty() {
        return None;
    }
    let (name, address_part) = match (
        token.iter().position(|byte| *byte == b'<'),
        token.iter().rposition(|byte| *byte == b'>'),
    ) {
        (Some(open), Some(close)) if open < close => {
            let name = super::trim(&token[..open]);
            let name = super::unquote(name);
            (
                Some(name).filter(|value| !value.is_empty()),
                &token[open + 1..close],
            )
        }
        _ => (None, token),
    };
    let address_part = super::trim(address_part);
    if address_part.is_empty() {
        return name.map(|name| Address {
            name: Some(name),
            ..Address::default()
        });
    }
    let (mailbox, host) = match address_part.iter().rposition(|byte| *byte == b'@') {
        Some(at) => {
            let mailbox = super::unquote(super::trim(&address_part[..at]));
            let host = super::trim(&address_part[at + 1..]).to_vec();
            (
                (!mailbox.is_empty()).then_some(mailbox),
                (!host.is_empty()).then_some(host),
            )
        }
        None => (Some(super::unquote(address_part)), None),
    };
    Some(Address {
        name,
        adl: None,
        mailbox,
        host,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mime::headers::{LineReader, MAX_HEADER_BYTES, read_header};

    fn header(input: &[u8]) -> HeaderBlock {
        let mut reader = LineReader::new(std::io::Cursor::new(input.to_vec()), 0);
        read_header(&mut reader, MAX_HEADER_BYTES)
            .expect("读取头部")
            .expect("头部存在")
    }

    #[test]
    fn parses_display_name_and_angle_addr() {
        let addresses = parse_address_list(b"Alice <a@example.com>, bob@example.org");
        assert_eq!(addresses.len(), 2);
        assert_eq!(addresses[0].name.as_deref(), Some(&b"Alice"[..]));
        assert_eq!(addresses[0].mailbox.as_deref(), Some(&b"a"[..]));
        assert_eq!(addresses[0].host.as_deref(), Some(&b"example.com"[..]));
        assert_eq!(addresses[1].mailbox.as_deref(), Some(&b"bob"[..]));
        assert!(addresses[1].name.is_none());
    }

    #[test]
    fn handles_quoted_names_with_commas() {
        let addresses = parse_address_list(b"\"Doe, John\" <j@example.com>");
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].name.as_deref(), Some(&b"Doe, John"[..]));
        assert_eq!(addresses[0].host.as_deref(), Some(&b"example.com"[..]));
    }

    #[test]
    fn handles_groups() {
        let addresses = parse_address_list(b"Friends: a@b, c@d;");
        assert_eq!(addresses.len(), 4, "组起止 + 两个地址: {addresses:?}");
        assert_eq!(addresses[0].mailbox.as_deref(), Some(&b"Friends"[..]));
        assert!(addresses[0].host.is_none());
        assert_eq!(addresses[3], Address::default(), "组结束标记");
    }

    #[test]
    fn envelope_renders_nil_for_missing_fields() {
        let block = header(b"From: Alice <a@example.com>\r\nSubject: hi\r\n\r\n");
        let envelope = Envelope::from_headers(&block);
        let mut out = Vec::new();
        envelope.render(&mut out);
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with(
            "(NIL \"hi\" ((\"Alice\" NIL \"a\" \"example.com\")) NIL NIL NIL NIL NIL NIL NIL)"
        ));
        assert!(
            text.ends_with("NIL NIL)"),
            "缺省 to/cc/bcc/in-reply-to/message-id = NIL"
        );
    }

    #[test]
    fn eight_bit_subject_uses_literal() {
        let block = header(b"Subject: \xc3\xa9\r\n\r\n");
        let envelope = Envelope::from_headers(&block);
        let mut out = Vec::new();
        envelope.render(&mut out);
        assert!(
            out.windows(3).any(|window| window == b"{\x32}"),
            "8-bit 值必须走 literal"
        );
    }
}
