//! RFC 5322 头块/正文切分（**保留原始字节**，供 DKIM 规范化逐字节重放）。
//!
//! DKIM 的 `simple` 规范化要求“头字段一个字节都不能改”（RFC 6376 §3.4.1），因此这里
//! 不做任何解码/重编码：每个 [`HeaderField`] 都保存 `name: value CRLF` 的原始切片。
//!
//! 解析是**宽松的**（接受 obs- 风格续行、允许未知头），但边界是硬的：
//! - 头块上限 [`MAX_HEADER_BLOCK`]（`docs/protocol/mail-security.md` §2.4 定为 512KiB）；
//! - 头字段名只允许可打印 ASCII（RFC 5322 §2.2 `field-name`）；
//! - 续行只允许以 SP/HTAB 开头；首行以 WSP 开头视为畸形。

use thiserror::Error;

/// 头块大小上限（512KiB）。超过则调用方按策略拒绝或跳过 DKIM（见协议文档 §2.5）。
pub const MAX_HEADER_BLOCK: usize = 512 * 1024;

/// 头字段解析错误。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MessageError {
    /// 头块超过 [`MAX_HEADER_BLOCK`]。
    #[error("header block too large: {size} bytes")]
    HeaderBlockTooLarge {
        /// 实际大小。
        size: usize,
    },
    /// 头字段名缺失或含非法字符。
    #[error("malformed header field name at offset {offset}")]
    MalformedFieldName {
        /// 出错字段在头块内的字节偏移。
        offset: usize,
    },
    /// 头字段缺少冒号。
    #[error("header field missing ':' at offset {offset}")]
    MissingColon {
        /// 出错字段在头块内的字节偏移。
        offset: usize,
    },
    /// 头字段以空白开头（无主的续行）。
    #[error("orphan continuation line at offset {offset}")]
    OrphanContinuation {
        /// 出错字段在头块内的字节偏移。
        offset: usize,
    },
    /// 头块没有以 CRLF 结束。
    #[error("header block not terminated by CRLF")]
    UnterminatedHeader,
}

/// 一个物理头字段。
///
/// `raw` 包含终止 CRLF（与消息里的字节完全一致）；`name` 保留原始大小写。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderField {
    /// 原始字段名（冒号前，大小写保留）。
    pub name: String,
    /// 原始字节，含字段名、冒号、值、折叠空白与终止 CRLF。
    pub raw: Vec<u8>,
    /// 该字段在头块内的字节偏移。
    pub offset: usize,
}

impl HeaderField {
    /// 头字段名的小写形式（DKIM/DMARC 比对用，RFC 5322 §2.2 规定头名大小写不敏感）。
    pub fn name_lower(&self) -> String {
        self.name.to_ascii_lowercase()
    }

    /// 冒号之后、终止 CRLF 之前的原始值字节（折叠空白保留）。
    pub fn value_raw(&self) -> &[u8] {
        // raw 形如 `Name: value\r\n`；冒号位置由第一个 ':' 决定。
        let start = self.raw.iter().position(|b| *b == b':').unwrap_or(0) + 1;
        let end = self.raw.len().saturating_sub(2).max(start);
        &self.raw[start..end]
    }

    /// 值按 UTF-8 解码（失败返回 `None`；DKIM 规范化不得依赖此函数）。
    pub fn value_str(&self) -> Option<&str> {
        std::str::from_utf8(self.value_raw()).ok()
    }

    /// 去掉折叠后的值（把 `CRLF WSP` 折叠为单个空格，再去首尾空白）。
    ///
    /// 仅用于 From/Message-ID 等语义解析，不用于签名。
    pub fn unfolded_value(&self) -> String {
        let value = String::from_utf8_lossy(self.value_raw());
        let mut out = String::with_capacity(value.len());
        let mut chars = value.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
                // 吃掉续行前导空白
                while matches!(chars.peek(), Some(' ') | Some('\t')) {
                    chars.next();
                }
                out.push(' ');
            } else {
                out.push(ch);
            }
        }
        out.trim().to_string()
    }
}

/// 解析后的消息视图：头字段 + 正文，均借用原始输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMessage<'a> {
    /// 头块（含每个字段的终止 CRLF，不含分隔空行）。
    pub header_block: &'a [u8],
    /// 正文（可能为空；不做 dot-unstuffing——调用方必须在落盘前完成，见协议文档 §2.4）。
    pub body: &'a [u8],
    /// 按物理顺序排列的头字段。
    pub fields: Vec<HeaderField>,
}

impl<'a> ParsedMessage<'a> {
    /// 切分头块与正文。`raw` 必须是客户端发来的原始字节（CRLF 行尾）。
    pub fn parse(raw: &'a [u8]) -> Result<Self, MessageError> {
        if raw.len() > MAX_HEADER_BLOCK && !has_header_separator(raw) {
            return Err(MessageError::HeaderBlockTooLarge { size: raw.len() });
        }
        let (header_block, body) = match find_header_separator(raw) {
            // 分隔空行的第一个 CRLF 同时是最后一个头字段的终止符，要留在头块里。
            Some(index) => (&raw[..index + 2], &raw[index + 4..]),
            None => (raw, &raw[raw.len()..]),
        };
        if header_block.len() > MAX_HEADER_BLOCK {
            return Err(MessageError::HeaderBlockTooLarge {
                size: header_block.len(),
            });
        }
        if !header_block.is_empty() && !header_block.ends_with(b"\r\n") {
            return Err(MessageError::UnterminatedHeader);
        }
        let fields = parse_fields(header_block)?;
        Ok(Self {
            header_block,
            body,
            fields,
        })
    }

    /// 某个头名的全部实例（物理顺序，大小写不敏感）。
    pub fn fields_named<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'s HeaderField> + 's {
        let wanted = name.to_ascii_lowercase();
        self.fields
            .iter()
            .filter(move |field| field.name_lower() == wanted)
    }

    /// 第一个同名头的去折叠值。
    pub fn first_value(&self, name: &str) -> Option<String> {
        self.fields_named(name)
            .next()
            .map(HeaderField::unfolded_value)
    }

    /// RFC5322.From 的域（A-label 未转换；调用方负责 IDNA）。
    ///
    /// 按 RFC 7489 §6.6.1 的“典型处理”区分：缺失/重复/多地址/group 语法分别返回不同错误，
    /// 由 DMARC 层决定是拒信（格式错）还是跳过（group）。
    pub fn from_domain(&self) -> Result<String, FromError> {
        let mut from_fields = self.fields_named("from");
        let Some(field) = from_fields.next() else {
            return Err(FromError::Missing);
        };
        if from_fields.next().is_some() {
            return Err(FromError::MultipleHeaders);
        }
        parse_from_value(&field.unfolded_value())
    }

    /// RFC5322.Message-ID 的去折叠值（DMARC `pct` 确定性采样用）。
    pub fn message_id(&self) -> Option<String> {
        self.fields_named("message-id")
            .next()
            .map(HeaderField::unfolded_value)
    }
}

/// 从 `From` 头值抽取单一作者域时的失败原因。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FromError {
    /// 没有 `From` 头。
    #[error("missing From header")]
    Missing,
    /// 多个 `From` 头（RFC 5322 §3.6.2 禁止）。
    #[error("multiple From headers")]
    MultipleHeaders,
    /// 单个 `From` 但含多个地址。
    #[error("multiple addresses in From")]
    MultipleAddresses,
    /// group 语法（如 `undisclosed-recipients:;`），无作者域。
    #[error("From uses group syntax")]
    GroupSyntax,
    /// 抽取出的域语法非法。
    #[error("invalid From domain: {domain}")]
    InvalidDomain {
        /// 原始域字符串（已截断到 128 字节防止日志膨胀）。
        domain: String,
    },
}

fn has_header_separator(raw: &[u8]) -> bool {
    find_header_separator(raw).is_some()
}

fn find_header_separator(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_fields(header_block: &[u8]) -> Result<Vec<HeaderField>, MessageError> {
    if header_block.is_empty() {
        return Ok(Vec::new());
    }
    let mut fields = Vec::new();
    let mut field_start = 0usize;
    // 逐逻辑行扫描：非续行开启新字段。
    let mut offset = 0usize;
    while offset < header_block.len() {
        let line_end = match header_block[offset..]
            .windows(2)
            .position(|window| window == b"\r\n")
        {
            Some(relative) => offset + relative + 2,
            None => header_block.len(),
        };
        let line = &header_block[offset..line_end];
        let starts_with_wsp = matches!(line.first(), Some(b' ') | Some(b'\t'));
        // 只有“整个头块的第一行就是续行”才是畸形；第一个字段自己的续行发生
        // fields 仍为空是正常的。
        if starts_with_wsp && offset == 0 {
            return Err(MessageError::OrphanContinuation { offset });
        }
        if !starts_with_wsp && offset > field_start {
            // 上一字段到此结束。
            fields.push(parse_field(header_block, field_start, offset)?);
            field_start = offset;
        }
        offset = line_end;
        if line_end == header_block.len() {
            break;
        }
    }
    if field_start < header_block.len() {
        fields.push(parse_field(header_block, field_start, header_block.len())?);
    }
    Ok(fields)
}

fn parse_field(header_block: &[u8], start: usize, end: usize) -> Result<HeaderField, MessageError> {
    let raw = header_block[start..end].to_vec();
    let colon = raw
        .iter()
        .position(|b| *b == b':')
        .ok_or(MessageError::MissingColon { offset: start })?;
    let name_bytes = &raw[..colon];
    let valid_name = !name_bytes.is_empty()
        && name_bytes
            .iter()
            .all(|b| (0x21..=0x7e).contains(b) && *b != b':');
    if !valid_name {
        return Err(MessageError::MalformedFieldName { offset: start });
    }
    let name = String::from_utf8_lossy(name_bytes).into_owned();
    Ok(HeaderField {
        name,
        raw,
        offset: start,
    })
}

/// 从去折叠后的 `From` 值里抽 addr-spec 的域。
fn parse_from_value(value: &str) -> Result<String, FromError> {
    let value = strip_comments(value);
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(FromError::Missing);
    }
    // group 语法：顶层出现 ':' 且没有被 '<>' 包裹。
    if let Some(colon) = top_level_char(trimmed, ':') {
        let before = &trimmed[..colon];
        if !before.contains('<') && !before.contains('@') {
            return Err(FromError::GroupSyntax);
        }
    }
    let addr_spec = if let (Some(open), Some(close)) = (trimmed.rfind('<'), trimmed.rfind('>')) {
        if open < close {
            &trimmed[open + 1..close]
        } else {
            trimmed
        }
    } else {
        // 没有尖括号：只允许出现一个顶层逗号（= 一个地址）。
        if top_level_char(trimmed, ',').is_some() {
            return Err(FromError::MultipleAddresses);
        }
        trimmed
    };
    // addr-spec 里顶层再出现逗号 = 多地址。
    if top_level_char(addr_spec, ',').is_some() {
        return Err(FromError::MultipleAddresses);
    }
    let addr_spec = addr_spec.trim();
    // 取最后一个 '@' 之后的部分（quoted local-part 里也可能有 '@'）。
    let Some((_, domain)) = addr_spec.rsplit_once('@') else {
        return Err(FromError::InvalidDomain {
            domain: truncate(addr_spec, 128),
        });
    };
    let domain = domain.trim().trim_matches(['"', '\'']);
    if !crate::is_valid_domain(domain) {
        return Err(FromError::InvalidDomain {
            domain: truncate(domain, 128),
        });
    }
    Ok(crate::normalize_domain(domain))
}

/// 删除括号注释（支持嵌套与引号内不删）。
fn strip_comments(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            if depth == 0 {
                out.push(ch);
            }
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' if depth == 0 => {
                in_quotes = !in_quotes;
                out.push(ch);
            }
            '(' if !in_quotes => depth += 1,
            ')' if !in_quotes && depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            _ => out.push(ch),
        }
    }
    out
}

/// 顶层（不在引号/尖括号/括号内）第一次出现某字符的位置。
fn top_level_char(value: &str, needle: char) -> Option<usize> {
    let mut in_quotes = false;
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut escaped = false;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '<' if !in_quotes => angle += 1,
            '>' if !in_quotes => angle = angle.saturating_sub(1),
            '(' if !in_quotes => paren += 1,
            ')' if !in_quotes => paren = paren.saturating_sub(1),
            _ => {}
        }
        if !in_quotes && angle == 0 && paren == 0 && ch == needle {
            return Some(index);
        }
    }
    None
}

fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_string();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

/// 渲染 `CRLF` 拼接后的头字段（签名/测试辅助）。
pub fn concat_fields<'a>(fields: impl IntoIterator<Item = &'a HeaderField>) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(&field.raw);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] =
        b"From: Alice <alice@example.org>\r\nSubject: hi\r\n\tfolded\r\n\r\nbody\r\n";

    #[test]
    fn splits_header_block_and_body_at_blank_line() {
        let message = ParsedMessage::parse(SAMPLE).unwrap();
        assert_eq!(message.fields.len(), 2);
        assert_eq!(message.fields[0].name, "From");
        assert_eq!(message.body, b"body\r\n");
        assert_eq!(
            message.header_block,
            b"From: Alice <alice@example.org>\r\nSubject: hi\r\n\tfolded\r\n"
        );
    }

    #[test]
    fn folded_value_is_unfolded_for_semantic_use() {
        let message = ParsedMessage::parse(SAMPLE).unwrap();
        assert_eq!(message.first_value("subject").as_deref(), Some("hi folded"));
    }

    #[test]
    fn from_domain_extracts_addr_spec_domain() {
        let message = ParsedMessage::parse(SAMPLE).unwrap();
        assert_eq!(message.from_domain().unwrap(), "example.org");
    }

    #[test]
    fn from_domain_handles_display_name_with_comma_in_quotes() {
        let raw = b"From: \"Doe, John\" <john@example.org>\r\n\r\n";
        let message = ParsedMessage::parse(raw).unwrap();
        assert_eq!(message.from_domain().unwrap(), "example.org");
    }

    #[test]
    fn multiple_from_headers_are_rejected() {
        let raw = b"From: a@example.org\r\nFrom: b@example.org\r\n\r\n";
        let message = ParsedMessage::parse(raw).unwrap();
        assert_eq!(message.from_domain(), Err(FromError::MultipleHeaders));
    }

    #[test]
    fn multiple_addresses_in_one_from_are_rejected() {
        let raw = b"From: a@example.org, b@example.org\r\n\r\n";
        let message = ParsedMessage::parse(raw).unwrap();
        assert_eq!(message.from_domain(), Err(FromError::MultipleAddresses));
    }

    #[test]
    fn group_syntax_is_detected() {
        let raw = b"From: undisclosed-recipients:;\r\n\r\n";
        let message = ParsedMessage::parse(raw).unwrap();
        assert_eq!(message.from_domain(), Err(FromError::GroupSyntax));
    }

    #[test]
    fn comment_is_ignored_when_extracting_domain() {
        let raw = b"From: bob@example.org (Bob)\r\n\r\n";
        let message = ParsedMessage::parse(raw).unwrap();
        assert_eq!(message.from_domain().unwrap(), "example.org");
    }

    #[test]
    fn orphan_continuation_line_is_rejected() {
        let raw = b" continuation\r\nFrom: a@example.org\r\n\r\n";
        assert_eq!(
            ParsedMessage::parse(raw),
            Err(MessageError::OrphanContinuation { offset: 0 })
        );
    }

    #[test]
    fn header_block_limit_is_enforced() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"X-Large: ");
        raw.extend(std::iter::repeat_n(b'a', MAX_HEADER_BLOCK));
        raw.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(
            ParsedMessage::parse(&raw),
            Err(MessageError::HeaderBlockTooLarge { .. })
        ));
    }

    #[test]
    fn message_id_is_extracted() {
        let raw = b"Message-ID: <abc@example.org>\r\n\r\n";
        let message = ParsedMessage::parse(raw).unwrap();
        assert_eq!(message.message_id().as_deref(), Some("<abc@example.org>"));
    }
}
