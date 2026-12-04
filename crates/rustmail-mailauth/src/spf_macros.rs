//! RFC 7208 §7 宏语法与展开。
//!
//! 语法（§7.1 ABNF）：
//!
//! ```text
//! macro-expand = ( "%{" macro-letter transformers *delimiter "}" ) / "%%" / "%_" / "%-"
//! macro-letter = "s" / "l" / "o" / "d" / "i" / "p" / "v" / "h" / "c" / "r" / "t"
//! transformers = *DIGIT [ "r" ]
//! delimiter    = "." / "-" / "+" / "," / "/" / "_" / "="
//! ```
//!
//! 展开算法（§7.3 原文语义）：
//!
//! 1. 取 macro-letter 对应值；
//! 2. 若出现 transformers 或 delimiter：按 delimiter 集合切分（缺省 `.`，**保留空段**），
//!    可选 `r` 反转段序，可选 DIGIT 取右侧 N 段，最后用 `.` 重新拼接；
//! 3. 大写 macro-letter 在展开后做 URL 转义（RFC 3986 unreserved 之外全部 `%XX`）。
//!
//! `%{c}` / `%{r}` / `%{t}` 只允许在 `exp` 文本里使用（§7.2），mechanism 的 domain-spec
//! 里出现即语法错 → 上层判 `permerror`。

use std::net::IpAddr;

use crate::is_valid_domain;

/// 一个宏字符串（字面量与宏混排）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MacroString {
    chunks: Vec<Chunk>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Chunk {
    Literal(String),
    Macro(MacroTerm),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MacroTerm {
    letter: char,
    digits: Option<usize>,
    reverse: bool,
    delimiters: Vec<char>,
    uppercase: bool,
}

/// 宏展开上下文（一次 `check_host()` 内固定）。
#[derive(Debug, Clone, Copy)]
pub(crate) struct MacroContext<'a> {
    pub sender: &'a str,
    pub sender_local: &'a str,
    pub sender_domain: &'a str,
    pub domain: &'a str,
    pub ip: IpAddr,
    pub helo: &'a str,
    pub receiver: &'a str,
    pub validated_ptr: Option<&'a str>,
    pub timestamp: i64,
}

/// 宏语法错误（映射为 SPF `permerror`）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MacroError {
    /// `%` 后跟了非法字符（§7.3 明确是语法错）。
    #[error("invalid '%' escape near: {0}")]
    BadEscape(String),
    /// 宏体缺少 `}`。
    #[error("unterminated macro")]
    Unterminated,
    /// 宏字母不在允许集合内。
    #[error("unknown macro letter: {0}")]
    UnknownLetter(char),
    /// `%{c}`/`%{r}`/`%{t}` 出现在非 exp 上下文。
    #[error("macro %{{{0}}} is only allowed in exp text")]
    ExpOnlyLetter(char),
    /// DIGIT transformer 为 0（§7.3：MUST be nonzero）。
    #[error("macro DIGIT transformer must be nonzero")]
    ZeroDigit,
    /// 宏体为空。
    #[error("empty macro body")]
    Empty,
}

const MACRO_LETTERS: &[char] = &['s', 'l', 'o', 'd', 'i', 'p', 'v', 'h', 'c', 'r', 't'];
const EXP_ONLY_LETTERS: &[char] = &['c', 'r', 't'];
const DELIMITERS: &[char] = &['.', '-', '+', ',', '/', '_', '='];

impl MacroString {
    /// 解析宏字符串。`in_exp = true` 时允许 `c`/`r`/`t`。
    pub(crate) fn parse(value: &str, in_exp: bool) -> Result<Self, MacroError> {
        let mut chunks = Vec::new();
        let mut literal = String::new();
        let bytes: Vec<char> = value.chars().collect();
        let mut index = 0usize;
        while index < bytes.len() {
            let current = bytes[index];
            if current != '%' {
                literal.push(current);
                index += 1;
                continue;
            }
            // 处理 '%' 引导的转义/宏
            if !literal.is_empty() {
                chunks.push(Chunk::Literal(std::mem::take(&mut literal)));
            }
            let Some(next) = bytes.get(index + 1).copied() else {
                return Err(MacroError::BadEscape("%".to_string()));
            };
            match next {
                '%' => {
                    literal.push('%');
                    index += 2;
                }
                '_' => {
                    literal.push(' ');
                    index += 2;
                }
                '-' => {
                    literal.push_str("%20");
                    index += 2;
                }
                '{' => {
                    let mut end = index + 2;
                    while end < bytes.len() && bytes[end] != '}' {
                        end += 1;
                    }
                    if end >= bytes.len() {
                        return Err(MacroError::Unterminated);
                    }
                    let body: String = bytes[index + 2..end].iter().collect();
                    chunks.push(Chunk::Macro(parse_macro_body(&body, in_exp)?));
                    index = end + 1;
                }
                other => {
                    let tail: String = bytes[index..].iter().collect();
                    return Err(MacroError::BadEscape(format!("{other} in {tail}")));
                }
            }
        }
        if !literal.is_empty() {
            chunks.push(Chunk::Literal(literal));
        }
        Ok(Self { chunks })
    }

    /// 展开为字符串（不做域名长度截断）。
    pub(crate) fn expand(&self, ctx: &MacroContext<'_>) -> String {
        let mut out = String::new();
        for chunk in &self.chunks {
            match chunk {
                Chunk::Literal(text) => out.push_str(text),
                Chunk::Macro(term) => out.push_str(&term.expand(ctx)),
            }
        }
        out
    }

    /// 展开为 `<target-name>`（§7.3：超过 253 字节时从左侧删除标签）。
    pub(crate) fn expand_domain(&self, ctx: &MacroContext<'_>) -> String {
        let mut domain = self.expand(ctx);
        while domain.len() > 253 {
            let Some((_, rest)) = domain.split_once('.') else {
                break;
            };
            domain = rest.to_string();
        }
        domain
    }

    /// 纯字面量的文本（含宏时返回 `None`；仅测试断言用）。
    #[cfg(test)]
    pub(crate) fn literal_text(&self) -> Option<String> {
        if !self
            .chunks
            .iter()
            .all(|chunk| matches!(chunk, Chunk::Literal(_)))
        {
            return None;
        }
        Some(
            self.chunks
                .iter()
                .map(|chunk| match chunk {
                    Chunk::Literal(text) => text.as_str(),
                    Chunk::Macro(_) => "",
                })
                .collect(),
        )
    }
}

fn parse_macro_body(body: &str, in_exp: bool) -> Result<MacroTerm, MacroError> {
    if body.is_empty() {
        return Err(MacroError::Empty);
    }
    let chars: Vec<char> = body.chars().collect();
    let letter = chars[0].to_ascii_lowercase();
    if !MACRO_LETTERS.contains(&letter) {
        return Err(MacroError::UnknownLetter(chars[0]));
    }
    if !in_exp && EXP_ONLY_LETTERS.contains(&letter) {
        return Err(MacroError::ExpOnlyLetter(letter));
    }
    let mut index = 1usize;
    let mut digits_text = String::new();
    while index < chars.len() && chars[index].is_ascii_digit() {
        digits_text.push(chars[index]);
        index += 1;
    }
    let digits = if digits_text.is_empty() {
        None
    } else {
        let parsed: usize = digits_text.parse().map_err(|_| MacroError::ZeroDigit)?;
        if parsed == 0 {
            return Err(MacroError::ZeroDigit);
        }
        Some(parsed)
    };
    let mut reverse = false;
    if index < chars.len() && chars[index] == 'r' {
        reverse = true;
        index += 1;
    }
    let mut delimiters = Vec::new();
    while index < chars.len() {
        let ch = chars[index];
        if !DELIMITERS.contains(&ch) {
            return Err(MacroError::UnknownLetter(ch));
        }
        delimiters.push(ch);
        index += 1;
    }
    Ok(MacroTerm {
        letter,
        digits,
        reverse,
        delimiters,
        uppercase: chars[0].is_ascii_uppercase(),
    })
}

impl MacroTerm {
    fn expand(&self, ctx: &MacroContext<'_>) -> String {
        let raw = match self.letter {
            's' => ctx.sender.to_string(),
            'l' => ctx.sender_local.to_string(),
            'o' => ctx.sender_domain.to_string(),
            'd' => ctx.domain.to_string(),
            'i' => ip_macro_value(ctx.ip),
            'p' => ctx.validated_ptr.unwrap_or("unknown").to_string(),
            'v' => match ctx.ip {
                IpAddr::V4(_) => "in-addr".to_string(),
                IpAddr::V6(_) => "ip6".to_string(),
            },
            'h' => ctx.helo.to_string(),
            'c' => ip_display_value(ctx.ip),
            'r' => ctx.receiver.to_string(),
            't' => ctx.timestamp.to_string(),
            _ => String::new(),
        };
        let transformed = if self.digits.is_some() || self.reverse || !self.delimiters.is_empty() {
            transform(&raw, self)
        } else {
            raw
        };
        if self.uppercase {
            url_escape(&transformed)
        } else {
            transformed
        }
    }
}

/// 按 delimiter 切分 → 可选反转 → 取右侧 N 段 → 用 `.` 拼接。
fn transform(raw: &str, term: &MacroTerm) -> String {
    let delimiters: Vec<char> = if term.delimiters.is_empty() {
        vec!['.']
    } else {
        term.delimiters.clone()
    };
    let mut parts: Vec<&str> = raw.split(|ch| delimiters.contains(&ch)).collect();
    if term.reverse {
        parts.reverse();
    }
    if let Some(count) = term.digits {
        let start = parts.len().saturating_sub(count);
        parts = parts[start..].to_vec();
    }
    parts.join(".")
}

/// `%{i}`：IPv4 为点分四段；IPv6 为反转的半字节点分形式（§7.3）。
fn ip_macro_value(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let mut labels = Vec::with_capacity(32);
            for byte in v6.octets() {
                labels.push(format!("{:x}", byte >> 4));
                labels.push(format!("{:x}", byte & 0x0f));
            }
            labels.join(".")
        }
    }
}

/// `%{c}`：给人类读的 IP 形式（IPv6 用 RFC 4291 压缩形式）。
fn ip_display_value(ip: IpAddr) -> String {
    ip.to_string()
}

/// RFC 3986 unreserved 之外的字节做 `%XX`（大写十六进制）。
fn url_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// 校验展开后的 `<target-name>` 是否可当作 DNS 名查询。
///
/// §4.8 没有规定非法 domain-spec 的处理；本项目选择**判 not match**（文档 §1.2 第 9 步的
/// “未定义”处不制造 `permerror`，避免把对端的宏错误变成我们拒信）。
pub(crate) fn is_queryable_domain(domain: &str) -> bool {
    is_valid_domain(domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn context<'a>(domain: &'a str) -> MacroContext<'a> {
        MacroContext {
            sender: "strong-bad@email.example.com",
            sender_local: "strong-bad",
            sender_domain: "email.example.com",
            domain,
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)),
            helo: "mx.example.org",
            receiver: "mail.example.com",
            validated_ptr: None,
            timestamp: 1_700_000_000,
        }
    }

    fn expand(macro_text: &str) -> String {
        let ctx = context("email.example.com");
        MacroString::parse(macro_text, false).unwrap().expand(&ctx)
    }

    #[test]
    fn rfc7208_simple_macros() {
        assert_eq!(expand("%{s}"), "strong-bad@email.example.com");
        assert_eq!(expand("%{o}"), "email.example.com");
        assert_eq!(expand("%{d}"), "email.example.com");
        assert_eq!(expand("%{l}"), "strong-bad");
        assert_eq!(expand("%{h}"), "mx.example.org");
        assert_eq!(expand("%{v}"), "in-addr");
    }

    #[test]
    fn rfc7208_digit_transformers() {
        assert_eq!(expand("%{d4}"), "email.example.com");
        assert_eq!(expand("%{d3}"), "email.example.com");
        assert_eq!(expand("%{d2}"), "example.com");
        assert_eq!(expand("%{d1}"), "com");
    }

    #[test]
    fn rfc7208_reverse_and_delimiters() {
        assert_eq!(expand("%{dr}"), "com.example.email");
        assert_eq!(expand("%{d2r}"), "example.email");
        assert_eq!(expand("%{l-}"), "strong.bad");
        assert_eq!(expand("%{lr}"), "strong-bad");
        assert_eq!(expand("%{lr-}"), "bad.strong");
        assert_eq!(expand("%{l1r-}"), "strong");
    }

    #[test]
    fn rfc7208_ipv4_macro_examples() {
        let ctx = context("example.com");
        assert_eq!(
            MacroString::parse("%{ir}.%{v}._spf.%{d2}", false)
                .unwrap()
                .expand(&ctx),
            "3.2.0.192.in-addr._spf.example.com"
        );
        assert_eq!(
            MacroString::parse("%{lr-}.lp.%{ir}.%{v}._spf.%{d2}", false)
                .unwrap()
                .expand(&ctx),
            "bad.strong.lp.3.2.0.192.in-addr._spf.example.com"
        );
    }

    #[test]
    fn ipv6_macro_uses_dotted_nibbles() {
        let mut ctx = context("example.com");
        ctx.ip = IpAddr::V6("2001:db8::cb01".parse::<Ipv6Addr>().unwrap());
        assert_eq!(
            MacroString::parse("%{ir}.%{v}", false)
                .unwrap()
                .expand(&ctx),
            "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6"
        );
    }

    #[test]
    fn uppercase_letter_url_escapes() {
        let ctx = MacroContext {
            sender: "a b@example.org",
            ..context("example.org")
        };
        assert_eq!(
            MacroString::parse("%{S}", false).unwrap().expand(&ctx),
            "a%20b%40example.org"
        );
    }

    #[test]
    fn percent_escapes_for_literal_chars() {
        assert_eq!(expand("a%%b%_c%-d"), "a%b c%20d");
    }

    #[test]
    fn invalid_percent_escape_is_syntax_error() {
        assert!(matches!(
            MacroString::parse("%(ir).sbl.example.org", false),
            Err(MacroError::BadEscape(_))
        ));
    }

    #[test]
    fn exp_only_letters_are_rejected_in_mechanisms() {
        assert_eq!(
            MacroString::parse("%{c}", false),
            Err(MacroError::ExpOnlyLetter('c'))
        );
        assert!(MacroString::parse("%{c}", true).is_ok());
    }

    #[test]
    fn zero_digit_transformer_is_rejected() {
        assert_eq!(
            MacroString::parse("%{d0}", false),
            Err(MacroError::ZeroDigit)
        );
    }

    #[test]
    fn long_domain_is_truncated_from_the_left() {
        let long = format!("{}.example.com", "a".repeat(300));
        let ctx = MacroContext {
            domain: &long,
            ..context("example.com")
        };
        let expanded = MacroString::parse("%{d}", false)
            .unwrap()
            .expand_domain(&ctx);
        assert!(expanded.len() <= 253);
        assert!(expanded.ends_with("example.com"));
    }

    #[test]
    fn ptr_macro_uses_unknown_without_validated_ptr() {
        assert_eq!(expand("%{p}"), "unknown");
    }
}
