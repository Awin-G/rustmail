//! RFC 5322 / MIME 头部解析（流式、常数内存）。
//!
//! 只把**头部**读进内存（上限 [`MAX_HEADER_BYTES`]），正文一律用
//! [`LineReader`] 按行扫描，仅记录偏移与行长；单行多长都不会把整行读进内存。

use std::io::{self, BufRead, BufReader, Read};

/// 头部读取上限：1 MiB（`imap-core.md` §13 的内存红线；超限回 `NO [LIMIT]`）。
pub const MAX_HEADER_BYTES: u64 = 1024 * 1024;
/// 单行前缀扫描缓冲上限（判断 MIME boundary 只需要几十字节）。
pub const LINE_PREFIX_CAP: usize = 256;

/// 一行在文件中的位置（`start` 为行首偏移，`len` 为不含 CRLF 的内容长度）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineSpan {
    pub start: u64,
    pub len: u64,
}

impl LineSpan {
    pub fn content_end(&self) -> u64 {
        self.start.saturating_add(self.len)
    }
}

/// 带行号/偏移追踪的流式行读取器。
///
/// `end` 用于把扫描限制在某个 MIME part 的 body 区间内：`BufReader` 允许预读，
/// 但本类型只把 `[pos, end)` 的字节算作本区间的行。
pub struct LineReader<R: Read> {
    inner: BufReader<R>,
    pos: u64,
    end: Option<u64>,
    previous_byte: Option<u8>,
}

impl<R: Read> LineReader<R> {
    pub fn new(reader: R, start: u64) -> Self {
        Self {
            inner: BufReader::with_capacity(8 * 1024, reader),
            pos: start,
            end: None,
            previous_byte: None,
        }
    }

    /// 限制扫描终点（不含）。
    pub fn set_end(&mut self, end: u64) {
        self.end = Some(end.max(self.pos));
    }

    pub fn pos(&self) -> u64 {
        self.pos
    }

    /// 扫描下一行：返回行位置 + 最多 `prefix_cap` 字节的行前缀（不含 CRLF）。
    ///
    /// 行再长也只保留前缀，内容长度通过 [`LineSpan::len`] 返回；常数内存。
    pub fn scan_line(&mut self, prefix_cap: usize) -> io::Result<Option<(LineSpan, Vec<u8>)>> {
        let start = self.pos;
        let mut content_len = 0u64;
        let mut prefix: Vec<u8> = Vec::new();
        loop {
            let available = self.inner.fill_buf()?;
            let limit = match self.end {
                Some(end) => {
                    let remaining = end.saturating_sub(self.pos);
                    remaining.min(available.len() as u64) as usize
                }
                None => available.len(),
            };
            let slice = &available[..limit];
            if slice.is_empty() {
                if content_len == 0 {
                    return Ok(None);
                }
                // 文件末尾没有换行：整段就是一行内容（结尾 CR 属于内容）。
                return Ok(Some((
                    LineSpan {
                        start,
                        len: content_len,
                    },
                    prefix,
                )));
            }
            match slice.iter().position(|byte| *byte == b'\n') {
                Some(index) => {
                    let mut content = content_len + index as u64;
                    let mut push_len = index;
                    let strip_cr = if index > 0 {
                        slice[index - 1] == b'\r'
                    } else {
                        self.previous_byte == Some(b'\r')
                    };
                    if strip_cr && content > 0 {
                        content -= 1;
                        if index > 0 {
                            push_len -= 1;
                        }
                    }
                    let push = push_len.min(prefix_cap.saturating_sub(prefix.len()));
                    prefix.extend_from_slice(&slice[..push]);
                    let consume = index + 1;
                    self.previous_byte = Some(b'\n');
                    self.inner.consume(consume);
                    self.pos += consume as u64;
                    return Ok(Some((
                        LineSpan {
                            start,
                            len: content,
                        },
                        prefix,
                    )));
                }
                None => {
                    let take = slice.len();
                    let push = take.min(prefix_cap.saturating_sub(prefix.len()));
                    prefix.extend_from_slice(&slice[..push]);
                    content_len += take as u64;
                    self.previous_byte = Some(slice[take - 1]);
                    self.inner.consume(take);
                    self.pos += take as u64;
                }
            }
        }
    }

    /// 扫描下一行并保留完整内容；单行内容超过 `cap` 时报错（头部解析用）。
    pub fn scan_line_full(&mut self, cap: usize) -> io::Result<Option<(u64, Vec<u8>)>> {
        let Some((span, prefix)) = self.scan_line(cap)? else {
            return Ok(None);
        };
        if span.len > prefix.len() as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "header line exceeds limit",
            ));
        }
        Ok(Some((span.start, prefix)))
    }

    /// 统计 `[start, end)` 内的行数（`BODYSTRUCTURE` 的 `body-fld-lines`）。
    pub fn count_lines(mut self) -> io::Result<u64> {
        let mut lines = 0u64;
        while self.scan_line(0)?.is_some() {
            lines += 1;
        }
        Ok(lines)
    }
}

/// 一个头部字段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderField {
    /// 字段名（小写，比较用；`RFC 3501 §6.4.4`：字段名不区分大小写）。
    pub name: String,
    /// 原始字节（含折行，不含结尾 CRLF）。
    pub raw: Vec<u8>,
    /// 展开折行后的值（已 trim）。
    pub value: Vec<u8>,
}

impl HeaderField {
    pub fn value_str(&self) -> String {
        String::from_utf8_lossy(&self.value).into_owned()
    }
}

/// 解析后的头部块。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderBlock {
    /// 头部在文件中的起始偏移。
    pub start: u64,
    /// 原始头部字节（含与正文之间的空行；无空行时为到 EOF 的全部字节）。
    pub raw: Vec<u8>,
    /// 按出现顺序的字段。
    pub fields: Vec<HeaderField>,
}

impl HeaderBlock {
    /// 头部块结束（= 正文起点）。
    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.raw.len() as u64)
    }

    pub fn get(&self, name: &str) -> Option<&HeaderField> {
        self.fields
            .iter()
            .find(|field| field.name.eq_ignore_ascii_case(name))
    }

    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a HeaderField> + 'a {
        self.fields
            .iter()
            .filter(move |field| field.name.eq_ignore_ascii_case(name))
    }

    pub fn value(&self, name: &str) -> Option<&[u8]> {
        self.get(name).map(|field| field.value.as_slice())
    }

    pub fn value_str(&self, name: &str) -> Option<String> {
        self.get(name).map(HeaderField::value_str)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.fields
            .iter()
            .any(|field| field.name.eq_ignore_ascii_case(name))
    }
}

/// 从当前位置读取头部块（`headers + 空行`）。
///
/// 返回 `Ok(None)` 表示读到的头部为空（例如 part 内容立即结束）。
pub fn read_header<R: Read>(
    reader: &mut LineReader<R>,
    cap: u64,
) -> io::Result<Option<HeaderBlock>> {
    let start = reader.pos();
    let mut raw: Vec<u8> = Vec::new();
    let mut lines: Vec<(u64, Vec<u8>)> = Vec::new();
    loop {
        let remaining = cap.saturating_sub(raw.len() as u64);
        if remaining == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "header exceeds limit",
            ));
        }
        let cap_line = usize::try_from(remaining).unwrap_or(usize::MAX);
        let Some((line_start, line)) = reader.scan_line_full(cap_line)? else {
            break;
        };
        if line.is_empty() {
            // 空行 = 头部结束；把它计入 raw（`BODY[HEADER]` 必须包含结尾空行）。
            raw.extend_from_slice(b"\r\n");
            break;
        }
        raw.extend_from_slice(&line);
        raw.extend_from_slice(b"\r\n");
        lines.push((line_start, line));
        if raw.len() as u64 > cap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "header exceeds limit",
            ));
        }
    }
    let fields = build_fields(&lines);
    Ok(Some(HeaderBlock { start, raw, fields }))
}

/// 把原始头部行解析成字段（支持折行续行）。
fn build_fields(lines: &[(u64, Vec<u8>)]) -> Vec<HeaderField> {
    let mut fields: Vec<HeaderField> = Vec::new();
    for (_, line) in lines {
        let is_continuation = matches!(line.first(), Some(b' ') | Some(b'\t'));
        if is_continuation && !fields.is_empty() {
            let field = fields.last_mut().expect("非空");
            field.raw.extend_from_slice(b"\r\n");
            field.raw.extend_from_slice(line);
            let trimmed = trim_ascii(line);
            if !field.value.is_empty() && !trimmed.is_empty() {
                field.value.push(b' ');
            }
            field.value.extend_from_slice(trimmed);
            continue;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            // 畸形头（无冒号）：保留为名为空串的字段，不 panic。
            fields.push(HeaderField {
                name: String::new(),
                raw: line.clone(),
                value: trim_ascii(line).to_vec(),
            });
            continue;
        };
        let mut name = String::with_capacity(colon);
        for byte in &line[..colon] {
            name.push((*byte as char).to_ascii_lowercase());
        }
        fields.push(HeaderField {
            name,
            raw: line.clone(),
            value: trim_ascii(&line[colon + 1..]).to_vec(),
        });
    }
    fields
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse(input: &[u8]) -> HeaderBlock {
        let mut reader = LineReader::new(Cursor::new(input.to_vec()), 0);
        read_header(&mut reader, MAX_HEADER_BYTES)
            .expect("读取头部")
            .expect("头部存在")
    }

    #[test]
    fn parses_fields_and_folding() {
        let block =
            parse(b"From: Alice <a@example.com>\r\nSubject: hello\r\n world\r\n\r\nbody\r\n");
        assert_eq!(
            block.get("from").unwrap().value_str(),
            "Alice <a@example.com>"
        );
        assert_eq!(block.get("SUBJECT").unwrap().value_str(), "hello world");
        assert_eq!(block.end(), 55);
        assert_eq!(block.raw.last(), Some(&b'\n'));
    }

    #[test]
    fn header_without_blank_line_reads_to_eof() {
        let block = parse(b"Subject: x\r\n");
        assert_eq!(block.fields.len(), 1);
        assert_eq!(block.end(), 12);
    }

    #[test]
    fn line_reader_tracks_spans_and_strips_crlf() {
        let mut reader = LineReader::new(Cursor::new(b"a\r\n\r\nbc".to_vec()), 0);
        let first = reader.scan_line(16).unwrap().unwrap();
        assert_eq!((first.0.start, first.0.len), (0, 1));
        let second = reader.scan_line(16).unwrap().unwrap();
        assert_eq!((second.0.start, second.0.len), (3, 0));
        let third = reader.scan_line(16).unwrap().unwrap();
        assert_eq!((third.0.start, third.0.len), (5, 2));
        assert!(reader.scan_line(16).unwrap().is_none());
    }

    #[test]
    fn bounded_reader_never_crosses_end() {
        let mut reader = LineReader::new(Cursor::new(b"aaaa\r\nbbbb\r\n".to_vec()), 0);
        reader.set_end(6);
        let span = reader.scan_line(16).unwrap().unwrap();
        assert_eq!(span.0.len, 4);
        assert!(reader.scan_line(16).unwrap().is_none(), "end 之后不再产出");
    }

    #[test]
    fn huge_single_line_does_not_allocate() {
        let mut data = vec![b'x'; 200_000];
        data.extend_from_slice(b"\r\n");
        let mut reader = LineReader::new(Cursor::new(data), 0);
        let (span, prefix) = reader.scan_line(64).unwrap().unwrap();
        assert_eq!(span.len, 200_000);
        assert_eq!(prefix.len(), 64);
    }
}
