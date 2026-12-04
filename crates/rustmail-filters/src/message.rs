//! 投递期消息视图：头部（已解析、已去折行）+ 正文**流式**来源。
//!
//! 投递管线（SMTP `DATA`/`BDAT` 落 spool 之后）负责：
//!
//! 1. 解析信封与头部（`parse_header_block`，头部上限 [`MAX_HEADER_BYTES`]）；
//! 2. 把信封/头部填进 [`MessageContext`]；
//! 3. 把正文件以 [`BodySource::Reader`] 交给引擎 —— 引擎按块扫描，
//!    **不整封读入内存**（内存上限 = 块大小 + 每规则定长 carry，见 `engine` 常量）。
//!
//! 附件名由 MIME 解析方（`attachment_names_from_headers` 只能看到顶层头部）填进
//! `attachment_names`，多部件内部的 `filename` 由解析器负责。

use std::io::{Cursor, Read};
use std::path::PathBuf;

/// 头部块读取上限（含所有头字段，`RFC 5322` 常见最大值 64 KiB）。
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// 单个头字段值的上限（防单头膨胀）。
pub const MAX_HEADER_VALUE_BYTES: usize = 8 * 1024;
/// 附件名收集上限（防多部件爆炸撑内存）。
pub const MAX_ATTACHMENT_NAMES: usize = 64;
/// 单个附件名上限。
pub const MAX_ATTACHMENT_NAME_BYTES: usize = 256;

/// 一个已解析的头字段（折行已展开）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// 头名（保留原始大小写，比较时不敏感）。
    pub name: String,
    /// 头值（折行已展开为单空格分隔，首尾空白已去除）。
    pub value: String,
}

impl Header {
    /// 构造。
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }

    /// 头名是否匹配（大小写不敏感）。
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
}

/// 正文来源。
#[derive(Default)]
pub enum BodySource {
    /// 没有正文（例如只做头部匹配的消息，或已被前一条规则消费）。
    #[default]
    Absent,
    /// 已在内存里的正文（单测 / 小邮件）。
    Bytes(Vec<u8>),
    /// 流式来源（spool 文件、spool 临时文件等）。
    Reader(Box<dyn Read + Send>),
    /// spool 文件路径（延迟打开，仅用于日志定位）。
    Path(PathBuf),
}

impl BodySource {
    /// 空正文。
    pub fn absent() -> Self {
        Self::Absent
    }

    /// 内存正文。
    pub fn bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Bytes(bytes.into())
    }

    /// 流式正文。
    pub fn reader(reader: impl Read + Send + 'static) -> Self {
        Self::Reader(Box::new(reader))
    }

    /// spool 文件起源（打开失败时视为无正文，由调用方再决定是否重试）。
    pub fn path(path: impl Into<PathBuf>) -> Self {
        Self::Path(path.into())
    }

    /// 取走内部来源（`Absent` / `Path` 打不开时返回 `None`）。
    pub fn take_reader(&mut self) -> Option<Box<dyn Read + Send>> {
        match std::mem::take(self) {
            Self::Absent => None,
            Self::Bytes(bytes) => Some(Box::new(Cursor::new(bytes))),
            Self::Reader(reader) => Some(reader),
            Self::Path(path) => match std::fs::File::open(&path) {
                Ok(file) => Some(Box::new(file)),
                Err(err) => {
                    tracing::warn!(path = %path.display(), error = %err, "打开过滤器正文来源失败，按无正文处理");
                    None
                }
            },
        }
    }

    /// 是否没有正文。
    pub fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }
}

impl std::fmt::Debug for BodySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str("BodySource::Absent"),
            Self::Bytes(bytes) => f
                .debug_tuple("BodySource::Bytes")
                .field(&format_args!("{} bytes", bytes.len()))
                .finish(),
            Self::Reader(_) => f.write_str("BodySource::Reader"),
            Self::Path(path) => f.debug_tuple("BodySource::Path").field(path).finish(),
        }
    }
}

/// 一条待过滤消息的视图（不含整封邮件字节）。
pub struct MessageContext<'a> {
    /// 归属用户（引擎按用户加载规则；这里用于审计日志）。
    pub user: &'a str,
    /// `MAIL FROM`（信封发件人；空字符串表示 `<>`）。
    pub from: &'a str,
    /// 当前投递的 `RCPT TO`。
    pub to: &'a str,
    /// 主题（已解码；无则空字符串）。
    pub subject: &'a str,
    /// 头部列表（已去折行）。
    pub headers: &'a [Header],
    /// 邮件字节数（`RFC822.SIZE` 口径）。
    pub size: u64,
    /// 附件名（MIME 解析方提供）。
    pub attachment_names: &'a [String],
    /// 正文来源（被 `evaluate` 取走后变为 `Absent`）。
    pub body: BodySource,
}

impl<'a> MessageContext<'a> {
    /// 用信封最小信息构造（头部/附件为空，无正文）。
    pub fn new(user: &'a str, from: &'a str, to: &'a str, subject: &'a str) -> Self {
        Self {
            user,
            from,
            to,
            subject,
            headers: &[],
            size: 0,
            attachment_names: &[],
            body: BodySource::Absent,
        }
    }
}

impl std::fmt::Debug for MessageContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageContext")
            .field("user", &self.user)
            .field("from", &self.from)
            .field("to", &self.to)
            .field("subject", &self.subject)
            .field("headers", &self.headers.len())
            .field("size", &self.size)
            .field("attachment_names", &self.attachment_names)
            .field("body", &self.body)
            .finish()
    }
}

/// 头部块解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderParse {
    /// 解析出的头字段（顺序保持原样）。
    pub headers: Vec<Header>,
    /// 消耗的字节数（含空行分隔符；未找到空行时为头部块长度）。
    pub consumed: usize,
    /// 是否因超过 [`MAX_HEADER_BYTES`] 或单头长度上限被截断。
    pub truncated: bool,
}

/// 解析头部块：按 `CRLF` 分行、以空行结束、展开折行（续行以空格/TAB 开头）。
///
/// 不可信输入处理：行长度、头数、头名长度都有上限；畸形行跳过而不是报错
/// （过滤器不应让投递失败）；返回值里的 `consumed` 指向正文起点。
pub fn parse_header_block(block: &[u8]) -> HeaderParse {
    let limit = block.len().min(MAX_HEADER_BYTES);
    let mut headers: Vec<Header> = Vec::new();
    let mut consumed = 0usize;
    let mut truncated = false;
    let mut current: Option<Header> = None;
    let mut lines = 0usize;

    while consumed < limit {
        let rest = &block[consumed..limit];
        let (line, advance) = match find_line_end(rest) {
            Some(found) => found,
            None => {
                // 没有换行：整段都是最后一行（未正常结束的头部块）。
                if rest.is_empty() {
                    break;
                }
                (rest, rest.len())
            }
        };
        consumed += advance;
        lines += 1;
        if lines > 512 {
            truncated = true;
            break;
        }
        if line.is_empty() {
            // 空行 = 头部结束。
            if let Some(header) = current.take() {
                headers.push(header);
            }
            return HeaderParse {
                headers,
                consumed,
                truncated,
            };
        }
        let is_continuation = matches!(line.first(), Some(b' ' | b'\t'));
        if is_continuation {
            let Some(header) = current.as_mut() else {
                continue; // 孤立续行：跳过
            };
            if header.value.len() >= MAX_HEADER_VALUE_BYTES {
                truncated = true;
                continue;
            }
            let text = String::from_utf8_lossy(line);
            let text = text.trim();
            if !text.is_empty() {
                header.value.push(' ');
                let room = MAX_HEADER_VALUE_BYTES.saturating_sub(header.value.len());
                header.value.push_str(truncate_str(text, room));
            }
            continue;
        }
        if let Some(header) = current.take() {
            headers.push(header);
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue; // 畸形行：没有冒号，跳过
        };
        let name = String::from_utf8_lossy(&line[..colon]).trim().to_string();
        if name.is_empty() || name.len() > rule_header_name_limit() {
            truncated = true;
            continue;
        }
        if name.bytes().any(|byte| byte.is_ascii_control()) {
            continue;
        }
        let mut value = String::from_utf8_lossy(&line[colon + 1..])
            .trim()
            .to_string();
        if value.len() > MAX_HEADER_VALUE_BYTES {
            value = truncate_str(&value, MAX_HEADER_VALUE_BYTES).to_string();
            truncated = true;
        }
        current = Some(Header { name, value });
    }
    if let Some(header) = current.take() {
        headers.push(header);
    }
    HeaderParse {
        headers,
        consumed,
        truncated,
    }
}

fn rule_header_name_limit() -> usize {
    crate::rule::MAX_HEADER_NAME_BYTES
}

/// 从块开头找一行：返回（不含行尾的行字节，含行尾的推进字节数）。
fn find_line_end(rest: &[u8]) -> Option<(&[u8], usize)> {
    let lf = rest.iter().position(|byte| *byte == b'\n')?;
    let content = if lf > 0 && rest[lf - 1] == b'\r' {
        &rest[..lf - 1]
    } else {
        &rest[..lf]
    };
    Some((content, lf + 1))
}

fn truncate_str(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// 从（顶层）头部提取附件名：`Content-Disposition: attachment; filename=...` /
/// `Content-Type: ...; name=...`。
///
/// 只覆盖顶层头部；多部件内部各段的 `filename` 需要 MIME 解析器按 part 调用本函数
/// 或自行填充 `MessageContext::attachment_names`。`RFC 2231` 的 `filename*=`
/// 编码形式不解码（已知缺口，见 crate 文档）。
pub fn attachment_names_from_headers(headers: &[Header]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for header in headers {
        let is_disposition = header.is("content-disposition");
        let is_type = header.is("content-type");
        if !is_disposition && !is_type {
            continue;
        }
        let key = if is_disposition { "filename" } else { "name" };
        if let Some(value) = header_param(&header.value, key) {
            push_attachment_name(&mut names, value);
        }
        if names.len() >= MAX_ATTACHMENT_NAMES {
            break;
        }
    }
    names
}

fn push_attachment_name(names: &mut Vec<String>, value: &str) {
    let value = value.trim();
    if value.is_empty() || value.len() > MAX_ATTACHMENT_NAME_BYTES {
        return;
    }
    if value.bytes().any(|byte| byte.is_ascii_control()) {
        return;
    }
    if names.iter().any(|existing| existing == value) {
        return;
    }
    if names.len() < MAX_ATTACHMENT_NAMES {
        names.push(value.to_string());
    }
}

/// 从 `key=value` 形式的头部参数里取值（支持引号与反斜杠转义）。
fn header_param<'a>(value: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = value;
    while let Some(semi) = rest.find(';') {
        rest = &rest[semi + 1..];
        let rest_trimmed = rest.trim_start();
        let Some(eq) = rest_trimmed.find('=') else {
            continue;
        };
        let name = rest_trimmed[..eq].trim();
        if !name.eq_ignore_ascii_case(key) {
            continue;
        }
        let raw = rest_trimmed[eq + 1..].trim_start();
        if let Some(stripped) = raw.strip_prefix('"') {
            let bytes = stripped.as_bytes();
            let mut end = 0usize;
            let mut escaped = false;
            for (index, byte) in bytes.iter().enumerate() {
                if escaped {
                    escaped = false;
                    continue;
                }
                match byte {
                    b'\\' => escaped = true,
                    b'"' => {
                        end = index;
                        break;
                    }
                    _ => {}
                }
            }
            if end == 0 {
                return None;
            }
            return Some(&stripped[..end]);
        }
        let end = raw.find(|ch: char| ch == ';' || ch.is_ascii_whitespace());
        let unquoted = match end {
            Some(end) => &raw[..end],
            None => raw,
        };
        if unquoted.is_empty() {
            return None;
        }
        return Some(unquoted);
    }
    None
}
