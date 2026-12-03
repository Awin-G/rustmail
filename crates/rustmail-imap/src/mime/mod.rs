//! MIME 解析（`FETCH BODYSTRUCTURE` / `BODY[<part>]` / `ENVELOPE` 的数据来源）。
//!
//! 设计原则（`imap-core.md` §15.2/§15.3 的内存与 IO 要求）：
//! - 头部进内存（≤ [`headers::MAX_HEADER_BYTES`]），正文**只记偏移**；
//! - MIME 树用流式行扫描定位 boundary，不把邮件正文读进内存；
//! - 每个 part 的 `size` 直接由区间长度得出，`lines` 用 [`headers::LineReader`] 计数。
//!
//! ⚠️ 已知偏离：存储层没有在投递时缓存 `ENVELOPE`/`BODYSTRUCTURE`（`docs/architecture/storage.md`
//! 的 `messages.summary` 列尚未实现），因此这两个数据项会**现场扫描该邮件头部/MIME 树**。
//! 单封邮件仍受 [`headers::MAX_HEADER_BYTES`] 与流式扫描约束，不违反"整封邮件不进内存"。

pub mod bodystructure;
pub mod envelope;
pub mod headers;
pub mod section;
pub mod tree;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

pub use bodystructure::render_bodystructure;
pub use envelope::{Address, Envelope, parse_address_list};
pub use headers::{HeaderBlock, HeaderField, LineReader, LineSpan, MAX_HEADER_BYTES, read_header};
pub use section::{SectionSource, SectionSpecOwned, TailOwned, own_section, resolve_section_owned};
pub use tree::{MimeDocument, MimePart};

/// MIME 解析错误（会话层映射为 `NO` / `NO [LIMIT]` / `NO [SERVERBUG]`）。
#[derive(Debug, thiserror::Error)]
pub enum MimeError {
    #[error("I/O 错误: {0}")]
    Io(#[from] io::Error),
    #[error("邮件头超过 {limit} 字节上限")]
    HeaderTooLarge { limit: u64 },
    #[error("MIME 嵌套深度超过上限")]
    TooDeep,
    #[error("MIME part 数量超过上限")]
    TooManyParts,
    #[error("section 不存在")]
    SectionNotFound,
    #[error("邮件文件不存在: {0}")]
    Missing(PathBuf),
}

pub type Result<T> = std::result::Result<T, MimeError>;

/// 一个 part 在文件中的定位信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartLocation {
    /// 头部起点（= part 起点）。
    pub header_start: u64,
    /// 正文起点（头部块之后）。
    pub body_start: u64,
    /// 正文终点（父 boundary 之前；根 part 为文件长度）。
    pub body_end: u64,
}

impl PartLocation {
    pub fn size(&self) -> u64 {
        self.body_end.saturating_sub(self.body_start)
    }
}

/// 打开邮件文件（只读）。
pub fn open_message(path: &Path) -> Result<std::fs::File> {
    std::fs::File::open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            MimeError::Missing(path.to_path_buf())
        } else {
            MimeError::Io(error)
        }
    })
}

/// `Content-Type` 解析结果（`RFC 2045 §5`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentType {
    pub main: Vec<u8>,
    pub sub: Vec<u8>,
    pub params: Vec<(Vec<u8>, Vec<u8>)>,
}

impl ContentType {
    /// 缺省 `text/plain; charset=us-ascii`（`RFC 2045 §5.2`）。
    pub fn default_text_plain() -> Self {
        Self {
            main: b"text".to_vec(),
            sub: b"plain".to_vec(),
            params: vec![(b"charset".to_vec(), b"us-ascii".to_vec())],
        }
    }

    pub fn parse(value: &[u8]) -> Self {
        let mut segments = split_semicolons(value);
        let Some(first) = segments.next() else {
            return Self::default_text_plain();
        };
        let main_value = trim(first);
        let mut main = Vec::new();
        let mut sub = Vec::new();
        if let Some(slash) = main_value.iter().position(|byte| *byte == b'/') {
            main.extend_from_slice(trim(&main_value[..slash]));
            sub.extend_from_slice(trim(&main_value[slash + 1..]));
        } else {
            main.extend_from_slice(main_value);
            sub.extend_from_slice(b"plain");
        }
        if main.is_empty() {
            return Self::default_text_plain();
        }
        let mut params = Vec::new();
        for segment in segments {
            let segment = trim(segment);
            if segment.is_empty() {
                continue;
            }
            if let Some(equals) = segment.iter().position(|byte| *byte == b'=') {
                let name = trim(&segment[..equals]);
                let value = unquote(trim(&segment[equals + 1..]));
                params.push((name.to_vec(), value.to_vec()));
            }
        }
        Self { main, sub, params }
    }

    pub fn is_multipart(&self) -> bool {
        self.main.eq_ignore_ascii_case(b"multipart")
    }

    pub fn is_message_rfc822(&self) -> bool {
        self.main.eq_ignore_ascii_case(b"message") && self.sub.eq_ignore_ascii_case(b"rfc822")
    }

    pub fn is_text(&self) -> bool {
        self.main.eq_ignore_ascii_case(b"text")
    }

    pub fn param(&self, name: &str) -> Option<&[u8]> {
        self.params
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, value)| value.as_slice())
    }

    pub fn boundary(&self) -> Option<&[u8]> {
        self.param("boundary").filter(|value| !value.is_empty())
    }

    pub fn charset(&self) -> Option<&[u8]> {
        self.param("charset")
    }

    /// 大写主类型（`BODYSTRUCTURE` 回显用）。
    pub fn main_upper(&self) -> String {
        String::from_utf8_lossy(&self.main).to_ascii_uppercase()
    }

    /// 大写子类型。
    pub fn sub_upper(&self) -> String {
        String::from_utf8_lossy(&self.sub).to_ascii_uppercase()
    }
}

impl fmt::Display for ContentType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}",
            String::from_utf8_lossy(&self.main),
            String::from_utf8_lossy(&self.sub)
        )
    }
}

/// 按 `;` 切分但忽略引号内的分号。
fn split_semicolons(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for (index, byte) in value.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b';' if !quoted => {
                segments.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    segments.push(&value[start..]);
    segments.into_iter()
}

/// 追加 IMAP 字符串：7-bit 可见 ASCII → quoted（转义 `\` 与 `"`），否则 literal。
pub(crate) fn push_string(out: &mut Vec<u8>, value: &[u8]) {
    if value.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        out.push(b'"');
        for byte in value {
            if matches!(byte, b'"' | b'\\') {
                out.push(b'\\');
            }
            out.push(*byte);
        }
        out.push(b'"');
    } else {
        out.push(b'{');
        push_u64(out, value.len() as u64);
        out.extend_from_slice(b"}\r\n");
        out.extend_from_slice(value);
    }
}

/// 追加 `nstring`（`NIL` 或字符串）。
pub(crate) fn push_nstring(out: &mut Vec<u8>, value: Option<&[u8]>) {
    match value {
        Some(value) => push_string(out, value),
        None => out.extend_from_slice(b"NIL"),
    }
}

/// 追加十进制数字（无分配）。
pub(crate) fn push_u64(out: &mut Vec<u8>, value: u64) {
    let mut buffer = [0u8; 20];
    let mut index = buffer.len();
    let mut value = value;
    loop {
        index -= 1;
        buffer[index] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&buffer[index..]);
}

pub(crate) fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map(|index| index + 1)
        .unwrap_or(start);
    &bytes[start..end.max(start)]
}

/// 去掉成对引号并展开 `\\` / `\"`。
pub(crate) fn unquote(bytes: &[u8]) -> Vec<u8> {
    let bytes = trim(bytes);
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        let mut output = Vec::with_capacity(bytes.len() - 2);
        let mut index = 1;
        while index + 1 < bytes.len() {
            if bytes[index] == b'\\' && index + 2 < bytes.len() {
                output.push(bytes[index + 1]);
                index += 2;
            } else {
                output.push(bytes[index]);
                index += 1;
            }
        }
        output
    } else {
        bytes.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_type_parses_params_and_quotes() {
        let parsed = ContentType::parse(b"multipart/mixed; boundary=\"abc\"; charset=UTF-8");
        assert!(parsed.is_multipart());
        assert_eq!(parsed.sub_upper(), "MIXED");
        assert_eq!(parsed.boundary(), Some(&b"abc"[..]));
        assert_eq!(parsed.charset(), Some(&b"UTF-8"[..]));
    }

    #[test]
    fn content_type_defaults_for_missing_or_broken() {
        assert_eq!(ContentType::parse(b""), ContentType::default_text_plain());
        let parsed = ContentType::parse(b"text/html; Charset=ISO-8859-1");
        assert_eq!(parsed.main_upper(), "TEXT");
        assert_eq!(parsed.sub_upper(), "HTML");
        assert_eq!(parsed.charset(), Some(&b"ISO-8859-1"[..]));
    }

    #[test]
    fn unquote_handles_escapes() {
        assert_eq!(unquote(b"\"a\\\"b\""), b"a\"b".to_vec());
        assert_eq!(unquote(b"plain"), b"plain".to_vec());
    }
}
