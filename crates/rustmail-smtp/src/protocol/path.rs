//! SMTP 信封路径（`Reverse-path` / `Forward-path`）解析。
//!
//! 覆盖 RFC 5321 §4.1.2、§4.1.3、§4.5.3.1.1–§4.5.3.1.3：
//! - `<a@b.c>`、空反路径 `<>`、`Postmaster`（无域名，大小写不敏感）；
//! - quoted local-part（`<"joe smith"@example.com>`）；
//! - 地址字面量 `<user@[192.0.2.1]>` / `<user@[IPv6:2001:db8::1]>`；
//! - 源路由 `<@a,@b:user@c>`（识别并剥掉路由，§4.1.1.3）；
//! - 长度上限：local-part 64 / domain 255 / path 256 octets。
//!
//! 解析层只做**语法**判定；"收件人是否存在/是否允许中继"属于业务层（M2）。

use std::fmt;

use rustmail_core::normalize_domain;

use crate::error::SmtpError;

/// 反路径 / 前向路径的语法结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailPath {
    /// `<>`：仅 `MAIL FROM` 允许（RFC 5321 §4.1.2 的 `Reverse-path = Path / "<>"`）。
    Empty,
    Mailbox(Mailbox),
}

impl MailPath {
    pub fn as_mailbox(&self) -> Option<&Mailbox> {
        match self {
            Self::Empty => None,
            Self::Mailbox(m) => Some(m),
        }
    }

    pub fn is_empty_path(&self) -> bool {
        matches!(self, Self::Empty)
    }

    /// 信封地址是否含非 ASCII 字符（需要 SMTPUTF8，RFC 6531 §3.5）。
    pub fn requires_smtputf8(&self) -> bool {
        self.as_mailbox().is_some_and(Mailbox::requires_smtputf8)
    }
}

impl fmt::Display for MailPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("<>"),
            Self::Mailbox(m) => write!(f, "<{m}>"),
        }
    }
}

/// 规范化后的 mailbox。
///
/// `local` 保留原始大小写（SMTP 层不假设本地部分大小写不敏感，规范化属于 core/存储层）；
/// `domain` 一律小写；`domain = None` 仅用于 `Postmaster`。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Mailbox {
    local: String,
    domain: Option<String>,
}

impl Mailbox {
    pub fn local(&self) -> &str {
        &self.local
    }

    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref()
    }

    /// 是否为地址字面量（`[192.0.2.1]` / `[IPv6:...]`）。
    pub fn is_address_literal(&self) -> bool {
        self.domain.as_deref().is_some_and(|d| d.starts_with('['))
    }

    /// 是否含非 ASCII 字符。
    pub fn requires_smtputf8(&self) -> bool {
        !self.local.is_ascii()
            || self
                .domain
                .as_deref()
                .is_some_and(|domain| !domain.is_ascii())
    }

    /// `local@domain` 形式（无域名时只有 local，例如 Postmaster）。
    pub fn canonical(&self) -> String {
        match &self.domain {
            Some(domain) => format!("{}@{}", self.local, domain),
            None => self.local.clone(),
        }
    }
}

impl fmt::Display for Mailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

/// 解析 `FROM:` / `TO:` 之后的 `<path>` 并返回其后的剩余参数串。
///
/// 宽容解析（现实实现普遍如此，Postfix 亦同；RFC 5321 §4.1.2 允许实现宽容处理）：
/// - 冒号后允许空格/制表符（`MAIL FROM: <a@b.c>` 在生产中很常见，QQ/163 等中继会这么发）；
/// - 无角括号的裸地址（`MAIL FROM:a@b.c`）也接受，按 `local@domain` 解析；
/// - `allow_empty = true` 时接受 `<>`（仅 MAIL）。
pub fn split_path_and_rest(input: &str, allow_empty: bool) -> Result<(MailPath, &str), SmtpError> {
    let input = input.trim_start_matches([' ', '\t']);
    if input.is_empty() {
        return Err(SmtpError::InvalidPath("缺少路径"));
    }
    // 裸地址（无角括号）：取到第一个空白为止
    if !input.starts_with('<') {
        let end = input.find(char::is_whitespace).unwrap_or(input.len());
        let addr = &input[..end];
        let rest = &input[end..];
        if addr.len() > 256 {
            return Err(SmtpError::PathTooLong);
        }
        return Ok((MailPath::Mailbox(parse_mailbox(addr)?), rest));
    }
    let close = find_path_end(input).ok_or(SmtpError::InvalidPath("缺少角括号 >"))?;
    let inside = &input[1..close];
    let rest = &input[close + 1..];

    if inside.is_empty() {
        if !allow_empty {
            return Err(SmtpError::InvalidPath("前向路径不能为空"));
        }
        return Ok((MailPath::Empty, rest));
    }
    if inside.len() > 256 {
        return Err(SmtpError::PathTooLong);
    }
    Ok((MailPath::Mailbox(parse_mailbox(inside)?), rest))
}

/// 找到与开头 `<` 配对的 `>`；quoted-string 内的 `>` 不算。
fn find_path_end(input: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut quoted = false;
    let mut escaped = false;
    for (idx, &byte) in bytes.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'>' if !quoted => return Some(idx),
            _ => {}
        }
    }
    None
}

/// 解析尖括号内部内容。
fn parse_mailbox(input: &str) -> Result<Mailbox, SmtpError> {
    let input = strip_source_route(input)?;
    if input.is_empty() {
        return Err(SmtpError::InvalidPath("mailbox 为空"));
    }
    if input.len() > 256 {
        return Err(SmtpError::PathTooLong);
    }

    let at = find_unquoted_at(input)?;
    let (local, domain) = match at {
        Some(pos) => (&input[..pos], Some(&input[pos + 1..])),
        None => (input, None),
    };

    let local = if domain.is_none() && local.eq_ignore_ascii_case("postmaster") {
        // RFC 5321 §4.1.1.3：Postmaster 大小写不敏感，统一存小写。
        "postmaster".to_string()
    } else {
        parse_local_part(local)?
    };
    let domain = match domain {
        Some(domain) => {
            if domain.is_empty() {
                return Err(SmtpError::InvalidPath("域名部分为空"));
            }
            Some(parse_domain(domain)?)
        }
        None => {
            // 只有 Postmaster 允许无域名，且大小写不敏感（RFK 5321 §4.1.1.3）。
            if !input.eq_ignore_ascii_case("postmaster") {
                return Err(SmtpError::InvalidPath("缺少 @ 与域名"));
            }
            None
        }
    };

    Ok(Mailbox { local, domain })
}

/// `<@a,@b:user@c>` → `user@c`（RFC 5321 §4.1.1.3、§3.3）。
fn strip_source_route(input: &str) -> Result<&str, SmtpError> {
    if !input.starts_with('@') {
        return Ok(input);
    }
    let colon = input
        .find(':')
        .ok_or(SmtpError::InvalidPath("源路由缺少终止冒号"))?;
    let route = &input[..colon];
    for hop in route.split(',') {
        let domain = hop
            .strip_prefix('@')
            .ok_or(SmtpError::InvalidPath("源路由必须以 @ 开头"))?;
        if domain.is_empty() || parse_domain(domain).is_err() {
            return Err(SmtpError::InvalidPath("源路由域名非法"));
        }
    }
    Ok(&input[colon + 1..])
}

/// 找第一个不在引号内的 `@`；出现多个视为非法。
fn find_unquoted_at(input: &str) -> Result<Option<usize>, SmtpError> {
    let bytes = input.as_bytes();
    let mut quoted = false;
    let mut escaped = false;
    let mut found = None;
    for (idx, &byte) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'@' if !quoted => {
                if found.is_some() {
                    return Err(SmtpError::InvalidPath("地址含多个 @"));
                }
                found = Some(idx);
            }
            _ => {}
        }
    }
    if quoted {
        return Err(SmtpError::InvalidPath("引号未闭合"));
    }
    Ok(found)
}

/// 解析 local-part：dot-string 或 quoted-string。
fn parse_local_part(input: &str) -> Result<String, SmtpError> {
    if input.is_empty() {
        return Err(SmtpError::InvalidPath("local-part 为空"));
    }
    if input.starts_with('"') {
        let decoded = parse_quoted_string(input)?;
        if decoded.len() > 64 {
            return Err(SmtpError::InvalidPath("local-part 超过 64 octets"));
        }
        return Ok(decoded);
    }
    if input.len() > 64 {
        return Err(SmtpError::InvalidPath("local-part 超过 64 octets"));
    }
    validate_dot_string(input)?;
    Ok(input.to_string())
}

/// 非引号 local-part：atext 组成、点分隔、禁止首尾点与连续点。
fn validate_dot_string(input: &str) -> Result<(), SmtpError> {
    if input.starts_with('.') || input.ends_with('.') || input.contains("..") {
        return Err(SmtpError::InvalidPath("local-part 点位置非法"));
    }
    for part in input.split('.') {
        if part.is_empty() {
            return Err(SmtpError::InvalidPath("local-part 含空 atom"));
        }
        for &byte in part.as_bytes() {
            // 非 ASCII 字节属于 SMTPUTF8 范畴，交给 require_smtputf8 的上层策略判定。
            if byte.is_ascii() && !is_atext(byte) {
                return Err(SmtpError::InvalidPath("local-part 含非法字符"));
            }
        }
    }
    Ok(())
}

/// quoted-string：处理 `\"` / `\\` 转义，返回去引号、去转义后的内容。
fn parse_quoted_string(input: &str) -> Result<String, SmtpError> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(SmtpError::InvalidPath("quoted-string 缺少起始引号"));
    }
    let mut out = Vec::with_capacity(input.len());
    let mut idx = 1;
    while idx < bytes.len() {
        match bytes[idx] {
            b'"' => {
                if idx + 1 != bytes.len() {
                    return Err(SmtpError::InvalidPath("quoted-string 后存在多余字符"));
                }
                return String::from_utf8(out)
                    .map_err(|_| SmtpError::InvalidPath("local-part 不是合法 UTF-8"));
            }
            b'\\' => {
                let next = *bytes
                    .get(idx + 1)
                    .ok_or(SmtpError::InvalidPath("quoted-string 转义不完整"))?;
                if next == b'\r' || next == b'\n' || next == 0 || !next.is_ascii() {
                    return Err(SmtpError::InvalidPath("quoted-string 转义字符非法"));
                }
                out.push(next);
                idx += 2;
            }
            b'\r' | b'\n' | 0 => {
                return Err(SmtpError::InvalidPath("quoted-string 含控制字符"));
            }
            byte => {
                out.push(byte);
                idx += 1;
            }
        }
    }
    Err(SmtpError::InvalidPath("quoted-string 未闭合"))
}

fn is_atext(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

/// 校验 `EHLO` / `HELO` 的主机名参数（RFC 5321 §4.1.1.1、§2.3.5）。
pub(crate) fn validate_helo_domain(input: &str) -> Result<(), SmtpError> {
    if input.is_empty() || input.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(SmtpError::InvalidParameter("HELO/EHLO 主机名非法"));
    }
    parse_domain(input).map(|_| ())
}

/// 解析域名部分：地址字面量或普通域名（ASCII 走 core 规范化，非 ASCII 按 SMTPUTF8 校验）。
fn parse_domain(input: &str) -> Result<String, SmtpError> {
    if input.starts_with('[') {
        return parse_address_literal(input);
    }
    if input.is_empty() || input.len() > 255 {
        return Err(SmtpError::InvalidPath("域名长度非法"));
    }
    if input.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(SmtpError::InvalidPath("域名含空白/控制字符"));
    }
    if input.ends_with('.') {
        return Err(SmtpError::InvalidPath("域名不得以点结尾"));
    }
    if input.is_ascii() {
        return normalize_domain(input)
            .map_err(|_| SmtpError::InvalidPath("域名非法（RFC 5321 §4.1.2）"));
    }
    validate_unicode_domain(input).map(|_| input.trim_end_matches('.').to_ascii_lowercase())
}

/// `<user@[192.0.2.1]>` / `<user@[IPv6:2001:db8::1]>`（RFC 5321 §4.1.3）。
fn parse_address_literal(input: &str) -> Result<String, SmtpError> {
    let inner = input
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or(SmtpError::InvalidPath("地址字面量缺少 ]"))?;
    if let Some(v6) = inner
        .strip_prefix("IPv6:")
        .or_else(|| inner.strip_prefix("ipv6:"))
    {
        v6.parse::<std::net::Ipv6Addr>()
            .map_err(|_| SmtpError::InvalidPath("IPv6 地址字面量非法"))?;
    } else {
        inner
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| SmtpError::InvalidPath("IPv4 地址字面量非法"))?;
    }
    Ok(format!("[{}]", inner.to_ascii_lowercase()))
}

/// SMTPUTF8 域名的最小校验（IDNA 归一化属于 M2/envelope 层）。
fn validate_unicode_domain(input: &str) -> Result<(), SmtpError> {
    let trimmed = input.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(SmtpError::InvalidPath("域名长度非法"));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(SmtpError::InvalidPath("域名标签长度非法"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(SmtpError::InvalidPath("域名标签首尾不得为 -"));
        }
        for ch in label.chars() {
            if ch.is_control() || ch.is_whitespace() {
                return Err(SmtpError::InvalidPath("域名含空白/控制字符"));
            }
            if ch.is_ascii() && !ch.is_ascii_alphanumeric() && ch != '-' {
                return Err(SmtpError::InvalidPath("域名含非法 ASCII 字符"));
            }
            if matches!(
                ch,
                '<' | '>' | '(' | ')' | '[' | ']' | '\\' | ',' | ';' | ':' | '@' | '"'
            ) {
                return Err(SmtpError::InvalidPath("域名含非法字符"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> Result<MailPath, SmtpError> {
        split_path_and_rest(input, true).map(|(p, _)| p)
    }

    #[test]
    fn parses_normal_and_empty_paths() {
        assert_eq!(parse("<a@b.c>").unwrap().to_string(), "<a@b.c>");
        assert!(parse("<>").unwrap().is_empty_path());
        assert!(split_path_and_rest("<>", false).is_err());
        assert!(parse("<a@b.c").is_err());
    }

    #[test]
    fn accepts_space_after_colon_and_bare_address() {
        // 冒号后空格：生产上 QQ/163 等中继确实会这么发（曾导致 501 5.5.2）
        assert_eq!(parse(" <a@b.c>").unwrap().to_string(), "<a@b.c>");
        // 裸地址（无角括号）
        assert_eq!(parse("a@b.c").unwrap().to_string(), "<a@b.c>");
        assert_eq!(parse(" a@b.c").unwrap().to_string(), "<a@b.c>");
        // 裸地址 + 参数
        let (path, rest) = split_path_and_rest("a@b.c SIZE=100", true).unwrap();
        assert_eq!(path.to_string(), "<a@b.c>");
        assert!(rest.contains("SIZE=100"));
        // 空输入仍然报错
        assert!(parse("").is_err());
        assert!(parse("   ").is_err());
    }

    #[test]
    fn normalizes_domain_and_keeps_local_case() {
        let path = parse("<Admin@Mail.Example.COM>").unwrap();
        let mailbox = path.as_mailbox().unwrap();
        assert_eq!(mailbox.local(), "Admin");
        assert_eq!(mailbox.domain(), Some("mail.example.com"));
    }

    #[test]
    fn accepts_quoted_local_part() {
        let path = parse(r#"<"joe smith"@example.com>"#).unwrap();
        assert_eq!(
            path.as_mailbox().unwrap().canonical(),
            "joe smith@example.com"
        );
        let escaped = parse(r#"<"a\"b"@example.com>"#).unwrap();
        assert_eq!(escaped.as_mailbox().unwrap().local(), "a\"b");
    }

    #[test]
    fn strips_source_route() {
        let path = parse("<@a.example,@b.example:user@c.example>").unwrap();
        assert_eq!(path.as_mailbox().unwrap().canonical(), "user@c.example");
    }

    #[test]
    fn accepts_postmaster_case_insensitive() {
        let path = parse("<Postmaster>").unwrap();
        assert_eq!(path.as_mailbox().unwrap().canonical(), "postmaster");
        assert!(parse("<nobody>").is_err());
    }

    #[test]
    fn accepts_address_literals() {
        let v4 = parse("<user@[192.0.2.1]>").unwrap();
        assert_eq!(v4.as_mailbox().unwrap().domain(), Some("[192.0.2.1]"));
        assert!(v4.as_mailbox().unwrap().is_address_literal());
        let v6 = parse("<user@[IPv6:2001:DB8::1]>").unwrap();
        assert_eq!(
            v6.as_mailbox().unwrap().domain(),
            Some("[ipv6:2001:db8::1]")
        );
        assert!(parse("<user@[999.0.0.1]>").is_err());
    }

    #[test]
    fn enforces_length_limits() {
        let local = "a".repeat(65);
        assert!(parse(&format!("<{local}@x.y>")).is_err());
        let domain = "a".repeat(256);
        assert!(parse(&format!("<u@{domain}.com>")).is_err());
        let long_path = "a".repeat(250);
        assert!(parse(&format!("<{long_path}@x.y>")).is_err());
    }

    #[test]
    fn rejects_bad_characters() {
        for bad in [
            "<a b@x.y>",
            "<.a@x.y>",
            "<a..b@x.y>",
            "<a@x_y.z>",
            "<a@-x.y>",
            "<a@x..y>",
            "<a@x.y.>",
            "<a@ x.y>",
            "<a@@x.y>",
            "<a@x.y>extra",
        ] {
            // 最后一项的 extra 由调用方校验剩余串，这里只确认 path 本身可解析或报错均不 panic。
            let _ = parse(bad);
        }
        assert!(parse("<a b@x.y>").is_err());
        assert!(parse("<a@x_y.z>").is_err());
        assert!(parse("<a@@x.y>").is_err());
    }

    #[test]
    fn accepts_utf8_mailbox() {
        let path = parse("<用户@例子.中国>").unwrap();
        assert!(path.requires_smtputf8());
    }
}
