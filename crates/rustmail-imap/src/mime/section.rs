//! `FETCH BODY[...]` 的 section 解析（`imap-core.md` §8.2）。
//!
//! 只返回「从哪儿读多少」：整封/正文/头部走 [`SectionSource::File`] 区间（流式输出），
//! `HEADER.FIELDS` 这类需要筛选的走 [`SectionSource::Buffer`]（受头部 1 MiB 上限约束）。
//! 部分取 `<origin.octets>` 由调用方在拿到长度后统一裁剪，并回显 `<origin>`。
//!
//! [`SectionSpecOwned`] 是 `'static` 版本：FETCH 在 `spawn_blocking` 里解析时不能持有
//! 指向命令 arena 的 `AString`，因此在进阻塞池之前把字段名复制成 `Vec<u8>`。

use crate::ast::{AString, CommandArena, PartTail, SectionSpec};
use crate::mime::headers::HeaderBlock;
use crate::mime::tree::{MimeDocument, MimePart};
use crate::mime::{MimeError, Result};

/// section 数据的来源。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SectionSource {
    /// 文件区间（`offset` 绝对偏移）。
    File { offset: u64, len: u64 },
    /// 已在内存里组装好的字节（≤ 头部上限）。
    Buffer(Vec<u8>),
}

impl SectionSource {
    pub fn len(&self) -> u64 {
        match self {
            Self::File { len, .. } => *len,
            Self::Buffer(bytes) => bytes.len() as u64,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `PartTail` 的所有权版本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TailOwned {
    Content,
    Mime,
    Header,
    Text,
    HeaderFields { not: bool, fields: Vec<Vec<u8>> },
}

/// `SectionSpec` 的所有权版本（可跨 `spawn_blocking`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SectionSpecOwned {
    Full,
    Header,
    Text,
    HeaderFields { not: bool, fields: Vec<Vec<u8>> },
    Part { path: Vec<u32>, tail: TailOwned },
}

/// 把 AST section 转成所有权版本（字段名从 arena 复制一次）。
pub fn own_section(spec: &SectionSpec, arena: &CommandArena) -> SectionSpecOwned {
    match spec {
        SectionSpec::Full => SectionSpecOwned::Full,
        SectionSpec::Header => SectionSpecOwned::Header,
        SectionSpec::Text => SectionSpecOwned::Text,
        SectionSpec::HeaderFields { not, fields } => SectionSpecOwned::HeaderFields {
            not: *not,
            fields: resolve_fields(fields, arena),
        },
        SectionSpec::Part { path, tail } => SectionSpecOwned::Part {
            path: path.clone(),
            tail: match tail {
                PartTail::Content => TailOwned::Content,
                PartTail::Mime => TailOwned::Mime,
                PartTail::Header => TailOwned::Header,
                PartTail::Text => TailOwned::Text,
                PartTail::HeaderFields { not, fields } => TailOwned::HeaderFields {
                    not: *not,
                    fields: resolve_fields(fields, arena),
                },
            },
        },
    }
}

fn resolve_fields(fields: &[AString], arena: &CommandArena) -> Vec<Vec<u8>> {
    fields
        .iter()
        .map(|field| field.to_cow(arena).into_owned())
        .collect()
}

/// 解析 section（`file_len` 为邮件文件字节数，`BODY[]` 用）。
pub fn resolve_section_owned(
    document: &MimeDocument,
    file_len: u64,
    spec: &SectionSpecOwned,
) -> Result<SectionSource> {
    match spec {
        SectionSpecOwned::Full => Ok(SectionSource::File {
            offset: 0,
            len: file_len,
        }),
        SectionSpecOwned::Header => Ok(header_range(&document.part)),
        SectionSpecOwned::Text => Ok(body_range(&document.part)),
        SectionSpecOwned::HeaderFields { not, fields } => Ok(SectionSource::Buffer(
            select_header_fields(&document.part.header, *not, fields),
        )),
        SectionSpecOwned::Part { path, tail } => {
            let part = document.part.find(path).ok_or(MimeError::SectionNotFound)?;
            match tail {
                TailOwned::Content => Ok(body_range(part)),
                TailOwned::Mime => Ok(header_range(part)),
                TailOwned::Header => {
                    let embedded = part.embedded.as_ref().ok_or(MimeError::SectionNotFound)?;
                    Ok(header_range(&embedded.part))
                }
                TailOwned::Text => {
                    let embedded = part.embedded.as_ref().ok_or(MimeError::SectionNotFound)?;
                    Ok(body_range(&embedded.part))
                }
                TailOwned::HeaderFields { not, fields } => {
                    let embedded = part.embedded.as_ref().ok_or(MimeError::SectionNotFound)?;
                    Ok(SectionSource::Buffer(select_header_fields(
                        &embedded.part.header,
                        *not,
                        fields,
                    )))
                }
            }
        }
    }
}

fn header_range(part: &MimePart) -> SectionSource {
    SectionSource::File {
        offset: part.location.header_start,
        len: part
            .location
            .body_start
            .saturating_sub(part.location.header_start),
    }
}

fn body_range(part: &MimePart) -> SectionSource {
    SectionSource::File {
        offset: part.location.body_start,
        len: part.location.size(),
    }
}

/// `HEADER.FIELDS (...)`：按字段名（大小写不敏感）筛选原始头行，补结尾空行。
fn select_header_fields(header: &HeaderBlock, not: bool, fields: &[Vec<u8>]) -> Vec<u8> {
    let mut output = Vec::new();
    for field in &header.fields {
        let matched = fields
            .iter()
            .any(|name| field.name.as_bytes().eq_ignore_ascii_case(name));
        if matched != not {
            output.extend_from_slice(&field.raw);
            output.extend_from_slice(b"\r\n");
        }
    }
    output.extend_from_slice(b"\r\n");
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_command;
    use std::io::Write;

    const MESSAGE: &[u8] = b"From: Alice <a@example.com>\r\n\
Subject: hello\r\n\
X-Foo: bar\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\
\r\n\
--b\r\n\
Content-Type: text/plain; charset=UTF-8\r\n\
\r\n\
part one\r\n\
--b\r\n\
Content-Type: message/rfc822\r\n\
\r\n\
From: inner@example.com\r\n\
Subject: inner\r\n\
\r\n\
inner body\r\n\
--b--\r\n";

    struct Fixture {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        document: MimeDocument,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("mail");
        let mut file = std::fs::File::create(&path).expect("create");
        file.write_all(MESSAGE).expect("write");
        drop(file);
        let mut file = std::fs::File::open(&path).expect("open");
        let document = MimeDocument::parse(&mut file, MESSAGE.len() as u64).expect("parse");
        Fixture {
            _dir: dir,
            path,
            document,
        }
    }

    fn parse_fetch(input: &[u8]) -> crate::ast::ParsedCommand {
        parse_command(input).expect("解析 FETCH")
    }

    fn section_specs(command: &crate::ast::ParsedCommand) -> Vec<SectionSpecOwned> {
        use crate::ast::{Command, FetchItem};
        let Command::Fetch { items, .. } = command.command() else {
            panic!("不是 FETCH");
        };
        items
            .iter()
            .map(|item| match item {
                FetchItem::BodySection(body) => own_section(body.section().spec(), command.arena()),
                _ => panic!("期望 BODY section"),
            })
            .collect()
    }

    fn materialise(fixture: &Fixture, source: SectionSource) -> Vec<u8> {
        match source {
            SectionSource::Buffer(bytes) => bytes,
            SectionSource::File { offset, len } => {
                use std::io::{Read, Seek, SeekFrom};
                let mut file = std::fs::File::open(&fixture.path).expect("open");
                file.seek(SeekFrom::Start(offset)).expect("seek");
                let mut buffer = vec![0u8; usize::try_from(len).expect("len")];
                file.read_exact(&mut buffer).expect("read");
                buffer
            }
        }
    }

    #[test]
    fn full_header_text_sections() {
        let fixture = fixture();
        let command = parse_fetch(b"a1 FETCH 1 BODY[]\r\n");
        let specs = section_specs(&command);
        let source = resolve_section_owned(&fixture.document, MESSAGE.len() as u64, &specs[0])
            .expect("resolve");
        assert_eq!(source.len(), MESSAGE.len() as u64);

        let command = parse_fetch(b"a1 FETCH 1 BODY[HEADER]\r\n");
        let specs = section_specs(&command);
        let bytes = materialise(
            &fixture,
            resolve_section_owned(&fixture.document, MESSAGE.len() as u64, &specs[0])
                .expect("resolve"),
        );
        assert!(bytes.ends_with(b"\r\n\r\n"), "头部必须含结尾空行");
        assert!(
            !bytes.windows(8).any(|window| window == b"part one"),
            "HEADER 不含正文"
        );

        let command = parse_fetch(b"a1 FETCH 1 BODY[TEXT]\r\n");
        let specs = section_specs(&command);
        let bytes = materialise(
            &fixture,
            resolve_section_owned(&fixture.document, MESSAGE.len() as u64, &specs[0])
                .expect("resolve"),
        );
        assert!(bytes.starts_with(b"--b\r\n"), "TEXT 从正文开始");
    }

    #[test]
    fn header_fields_filters_case_insensitively() {
        let fixture = fixture();
        let command = parse_fetch(b"a1 FETCH 1 BODY[HEADER.FIELDS (from SUBJECT)]\r\n");
        let specs = section_specs(&command);
        let bytes = materialise(
            &fixture,
            resolve_section_owned(&fixture.document, MESSAGE.len() as u64, &specs[0])
                .expect("resolve"),
        );
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("From: Alice"), "{text}");
        assert!(text.contains("Subject: hello"), "{text}");
        assert!(!text.contains("X-Foo"), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
    }

    #[test]
    fn header_fields_not_excludes_selected() {
        let fixture = fixture();
        let command = parse_fetch(b"a1 FETCH 1 BODY[HEADER.FIELDS.NOT (FROM)]\r\n");
        let specs = section_specs(&command);
        let bytes = materialise(
            &fixture,
            resolve_section_owned(&fixture.document, MESSAGE.len() as u64, &specs[0])
                .expect("resolve"),
        );
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("From: Alice"), "{text}");
        assert!(text.contains("Subject: hello"), "{text}");
    }

    #[test]
    fn part_sections_and_mime_headers() {
        let fixture = fixture();
        let command = parse_fetch(b"a1 FETCH 1 (BODY[1] BODY[1.MIME] BODY[2.HEADER])\r\n");
        let specs = section_specs(&command);
        let body = materialise(
            &fixture,
            resolve_section_owned(&fixture.document, MESSAGE.len() as u64, &specs[0])
                .expect("part 1"),
        );
        assert_eq!(body, b"part one".to_vec());
        let mime = materialise(
            &fixture,
            resolve_section_owned(&fixture.document, MESSAGE.len() as u64, &specs[1])
                .expect("part 1 mime"),
        );
        let text = String::from_utf8_lossy(&mime);
        assert!(text.contains("Content-Type: text/plain"), "{text}");
        let nested = materialise(
            &fixture,
            resolve_section_owned(&fixture.document, MESSAGE.len() as u64, &specs[2])
                .expect("part 2 header"),
        );
        let text = String::from_utf8_lossy(&nested);
        assert!(text.contains("Subject: inner"), "{text}");
    }

    #[test]
    fn missing_part_is_reported() {
        let fixture = fixture();
        let command = parse_fetch(b"a1 FETCH 1 BODY[9]\r\n");
        let specs = section_specs(&command);
        let error = resolve_section_owned(&fixture.document, MESSAGE.len() as u64, &specs[0])
            .expect_err("不存在的 part");
        assert!(matches!(error, MimeError::SectionNotFound));
    }
}
