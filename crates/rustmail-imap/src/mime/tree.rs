//! MIME 树构建：流式扫描 boundary，part 只保存区间与头部。
//!
//! 结构对应 `RFC 2045/2046`：`multipart/*` 的每个子 part 递归解析；
//! `message/rfc822` 的内嵌邮件单独解析（`BODY[3.HEADER]` / `BODY[3.1]` 的数据来源）。

use std::io::{Seek, SeekFrom};

use super::headers::{HeaderBlock, LineReader, MAX_HEADER_BYTES, read_header};
use super::{ContentType, MimeError, PartLocation, Result, trim, unquote};

/// MIME 嵌套深度上限（防构造数据把解析栈打爆；超出后降级为叶子 part）。
pub const MAX_MIME_DEPTH: u8 = 8;
/// 单封邮件的 part 数上限（同上）。
pub const MAX_MIME_PARTS: u32 = 1024;
/// 判断 boundary 只需要行首几十字节。
const BOUNDARY_PREFIX_SLACK: usize = 8;

/// `Content-Disposition` 解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disposition {
    pub kind: Vec<u8>,
    pub params: Vec<(Vec<u8>, Vec<u8>)>,
}

/// MIME 树中的一个 part。
#[derive(Debug, Clone)]
pub struct MimePart {
    /// 从 1 开始的 part 路径（`BODY[2.1]` → `[2, 1]`）；根为 `[]`。
    pub path: Vec<u32>,
    pub location: PartLocation,
    pub header: HeaderBlock,
    pub content_type: ContentType,
    pub id: Option<Vec<u8>>,
    pub description: Option<Vec<u8>>,
    pub encoding: Vec<u8>,
    pub disposition: Option<Disposition>,
    pub language: Vec<Vec<u8>>,
    pub content_location: Option<Vec<u8>>,
    pub children: Vec<MimePart>,
    /// `message/rfc822` 的被封装邮件。
    pub embedded: Option<Box<MimeDocument>>,
}

impl MimePart {
    /// 按 part 路径查找（`BODY[1]` / `BODY[2.1]` / `BODY[3.1]`）。
    pub fn find(&self, path: &[u32]) -> Option<&MimePart> {
        let Some((&first, rest)) = path.split_first() else {
            return Some(self);
        };
        if first == 0 {
            return None;
        }
        if let Some(embedded) = &self.embedded {
            let root = &embedded.part;
            if !root.children.is_empty() {
                return root
                    .children
                    .get(first as usize - 1)
                    .and_then(|child| child.find(rest));
            }
            if first == 1 {
                return root.find(rest);
            }
            return None;
        }
        self.children
            .get(first as usize - 1)
            .and_then(|child| child.find(rest))
    }

    pub fn is_multipart(&self) -> bool {
        !self.children.is_empty() || self.content_type.is_multipart()
    }
}

/// 一封完整邮件（根 part + 被封装邮件递归）。
#[derive(Debug, Clone)]
pub struct MimeDocument {
    pub part: MimePart,
    /// 邮件总字节数。
    pub len: u64,
}

impl MimeDocument {
    /// 解析整个邮件文件（`file` 需从头可寻址；`len` 为文件字节数）。
    pub fn parse(file: &mut std::fs::File, len: u64) -> Result<Self> {
        let mut parser = Parser { file, parts: 0 };
        let part = parser.parse_part(0, len, Vec::new(), 0)?;
        Ok(Self { part, len })
    }

    /// 只有头部、不扫描 MIME 树的轻量版本（`BODY[HEADER]` / `ENVELOPE` / `RFC822.HEADER`）。
    pub fn header_only(header: HeaderBlock, file_len: u64) -> Self {
        let body_start = header.end().min(file_len);
        let content_type = header
            .get("content-type")
            .map(|field| ContentType::parse(&field.value))
            .unwrap_or_else(ContentType::default_text_plain);
        Self {
            part: MimePart {
                path: Vec::new(),
                location: PartLocation {
                    header_start: header.start,
                    body_start,
                    body_end: file_len,
                },
                header,
                content_type,
                id: None,
                description: None,
                encoding: b"7BIT".to_vec(),
                disposition: None,
                language: Vec::new(),
                content_location: None,
                children: Vec::new(),
                embedded: None,
            },
            len: file_len,
        }
    }
}

struct Parser<'a> {
    file: &'a mut std::fs::File,
    parts: u32,
}

impl Parser<'_> {
    fn next_part_index(&mut self) -> Result<()> {
        self.parts = self.parts.saturating_add(1);
        if self.parts > MAX_MIME_PARTS {
            return Err(MimeError::TooManyParts);
        }
        Ok(())
    }

    fn parse_part(&mut self, start: u64, end: u64, path: Vec<u32>, depth: u8) -> Result<MimePart> {
        self.next_part_index()?;
        let end = end.max(start);
        self.file.seek(SeekFrom::Start(start))?;
        let cap = (end - start).min(MAX_HEADER_BYTES);
        let header = {
            let mut reader = LineReader::new(&mut *self.file, start);
            reader.set_end(end);
            match read_header(&mut reader, cap) {
                Ok(Some(header)) => header,
                Ok(None) => HeaderBlock {
                    start,
                    raw: Vec::new(),
                    fields: Vec::new(),
                },
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                    return Err(MimeError::HeaderTooLarge {
                        limit: MAX_HEADER_BYTES,
                    });
                }
                Err(error) => return Err(MimeError::Io(error)),
            }
        };
        let body_start = header.end().min(end);
        let content_type = header
            .get("content-type")
            .map(|field| ContentType::parse(&field.value))
            .unwrap_or_else(ContentType::default_text_plain);
        let id = content_id(&header);
        let description = header
            .value("content-description")
            .map(|value| trim(value).to_vec());
        let encoding = header
            .value("content-transfer-encoding")
            .map(|value| trim(value).to_ascii_uppercase())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| b"7BIT".to_vec());
        let disposition = parse_disposition(&header);
        let language = parse_language(&header);
        let content_location = header
            .value("content-location")
            .map(|value| trim(value).to_vec());
        let mut part = MimePart {
            path,
            location: PartLocation {
                header_start: start,
                body_start,
                body_end: end,
            },
            header,
            content_type,
            id,
            description,
            encoding,
            disposition,
            language,
            content_location,
            children: Vec::new(),
            embedded: None,
        };

        if depth >= MAX_MIME_DEPTH {
            tracing::warn!(
                depth,
                part = ?part.path,
                "MIME 嵌套超过上限，降级为叶子 part"
            );
            return Ok(part);
        }
        if part.content_type.is_multipart() {
            let Some(boundary) = part.content_type.boundary().map(<[u8]>::to_vec) else {
                tracing::warn!(part = ?part.path, "multipart 缺少 boundary，按叶子 part 处理");
                return Ok(part);
            };
            let ranges = self.scan_children(body_start, end, &boundary)?;
            for (index, (child_start, child_end)) in ranges.into_iter().enumerate() {
                if self.parts >= MAX_MIME_PARTS {
                    break;
                }
                let mut child_path = part.path.clone();
                child_path.push(u32::try_from(index + 1).unwrap_or(u32::MAX));
                let child = self.parse_part(child_start, child_end, child_path, depth + 1)?;
                part.children.push(child);
            }
        } else if part.content_type.is_message_rfc822() && self.parts < MAX_MIME_PARTS {
            let embedded = self.parse_part(body_start, end, Vec::new(), depth + 1)?;
            part.embedded = Some(Box::new(MimeDocument {
                part: embedded,
                len: end.saturating_sub(body_start),
            }));
        }
        Ok(part)
    }

    /// 扫描 multipart body，返回每个子 part 的 `(start, end)`。
    fn scan_children(
        &mut self,
        body_start: u64,
        body_end: u64,
        boundary: &[u8],
    ) -> Result<Vec<(u64, u64)>> {
        // 上一次 `read_header` 的 `BufReader` 可能已预读，必须先回到 body 起点。
        self.file.seek(SeekFrom::Start(body_start))?;
        let prefix_cap = boundary.len().saturating_add(BOUNDARY_PREFIX_SLACK);
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut open: Option<u64> = None;
        let mut last_content_end = body_start;
        {
            let mut reader = LineReader::new(&mut *self.file, body_start);
            reader.set_end(body_end);
            while let Some((span, prefix)) = reader.scan_line(prefix_cap)? {
                let line_end = reader.pos();
                match boundary_kind(&prefix, boundary) {
                    Some(closing) => {
                        if let Some(start) = open.take() {
                            ranges.push((start, last_content_end));
                        }
                        if closing {
                            break;
                        }
                        open = Some(line_end);
                        last_content_end = line_end;
                    }
                    None => {
                        if open.is_some() {
                            last_content_end = span.content_end();
                        }
                    }
                }
            }
        }
        if let Some(start) = open {
            // 未闭合的 multipart：把剩余内容当作最后一个 part（容错）。
            ranges.push((start, last_content_end.max(start)));
        }
        Ok(ranges)
    }
}

/// `Some(true)` = 收尾 boundary（`--boundary--`），`Some(false)` = 分隔 boundary。
fn boundary_kind(prefix: &[u8], boundary: &[u8]) -> Option<bool> {
    let mut expected = Vec::with_capacity(boundary.len() + 2);
    expected.extend_from_slice(b"--");
    expected.extend_from_slice(boundary);
    if !prefix.starts_with(&expected) {
        return None;
    }
    let rest = trim_end(&prefix[expected.len()..]);
    if rest.is_empty() {
        Some(false)
    } else if rest == b"--" {
        Some(true)
    } else {
        None
    }
}

fn trim_end(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map(|index| index + 1)
        .unwrap_or(0);
    &bytes[..end]
}

fn content_id(header: &HeaderBlock) -> Option<Vec<u8>> {
    let value = trim(header.value("content-id")?);
    let value = unquote(value);
    if value.len() >= 2 && value[0] == b'<' && value[value.len() - 1] == b'>' {
        Some(value[1..value.len() - 1].to_vec())
    } else if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

fn parse_disposition(header: &HeaderBlock) -> Option<Disposition> {
    let value = header.value("content-disposition")?;
    let mut segments = split_params(value);
    let kind = unquote(trim(segments.next()?));
    if kind.is_empty() {
        return None;
    }
    let mut params = Vec::new();
    for segment in segments {
        let segment = trim(segment);
        if let Some(equals) = segment.iter().position(|byte| *byte == b'=') {
            params.push((
                trim(&segment[..equals]).to_vec(),
                unquote(trim(&segment[equals + 1..])),
            ));
        }
    }
    Some(Disposition { kind, params })
}

fn split_params(value: &[u8]) -> impl Iterator<Item = &[u8]> {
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

fn parse_language(header: &HeaderBlock) -> Vec<Vec<u8>> {
    let Some(value) = header.value("content-language") else {
        return Vec::new();
    };
    value
        .split(|byte| *byte == b',')
        .map(|piece| unquote(trim(piece)))
        .filter(|piece| !piece.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn parse_bytes(bytes: &[u8]) -> MimeDocument {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("mail");
        let mut file = std::fs::File::create(&path).expect("create");
        file.write_all(bytes).expect("write");
        drop(file);
        let mut file = std::fs::File::open(&path).expect("open");
        MimeDocument::parse(&mut file, bytes.len() as u64).expect("parse")
    }

    const MULTIPART: &[u8] = b"From: a@example.com\r\n\
Subject: hi\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"XYZ\"\r\n\
\r\n\
preamble\r\n\
--XYZ\r\n\
Content-Type: text/plain; charset=UTF-8\r\n\
\r\n\
hello\r\n\
--XYZ\r\n\
Content-Type: application/octet-stream\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
AAEC\r\n\
--XYZ--\r\n\
epilogue\r\n";

    #[test]
    fn parses_multipart_children_and_ranges() {
        let document = parse_bytes(MULTIPART);
        assert!(document.part.content_type.is_multipart());
        assert_eq!(document.part.children.len(), 2);
        let first = &document.part.children[0];
        assert_eq!(first.path, vec![1]);
        assert_eq!(first.content_type.to_string(), "text/plain");
        assert_eq!(first.content_type.charset(), Some(&b"UTF-8"[..]));
        let second = &document.part.children[1];
        assert_eq!(second.path, vec![2]);
        assert_eq!(second.encoding, b"BASE64".to_vec());
        assert_eq!(second.location.size(), 4);
        assert_eq!(first.location.size(), 5);
    }

    #[test]
    fn finds_parts_by_path() {
        let document = parse_bytes(MULTIPART);
        assert!(document.part.find(&[1]).is_some());
        assert!(document.part.find(&[2]).is_some());
        assert!(document.part.find(&[3]).is_none());
        assert!(document.part.find(&[0]).is_none());
        assert!(document.part.find(&[]).is_some());
    }

    #[test]
    fn message_rfc822_has_embedded_document() {
        let message: &[u8] = b"Content-Type: message/rfc822\r\n\r\n\
From: inner@example.com\r\n\
Subject: inner\r\n\
\r\n\
body\r\n";
        let document = parse_bytes(message);
        let embedded = document.part.embedded.as_ref().expect("内嵌邮件");
        assert_eq!(embedded.part.header.value("subject"), Some(&b"inner"[..]));
        assert!(
            document.part.find(&[1]).is_some(),
            "BODY[1] = 内嵌邮件的正文"
        );
    }

    #[test]
    fn singlepart_message_defaults_to_text_plain() {
        let document = parse_bytes(b"Subject: x\r\n\r\nbody\r\n");
        assert_eq!(document.part.content_type.to_string(), "text/plain");
        assert!(document.part.children.is_empty());
        assert_eq!(
            document.part.location.body_start,
            document.part.header.end()
        );
    }

    #[test]
    fn boundary_with_trailing_whitespace_is_recognised() {
        let raw: &[u8] = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n\
--b  \r\n\
Content-Type: text/plain\r\n\
\r\n\
x\r\n\
--b--\r\n";
        let document = parse_bytes(raw);
        assert_eq!(document.part.children.len(), 1);
    }
}
