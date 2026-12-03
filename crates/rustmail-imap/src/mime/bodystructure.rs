//! `BODYSTRUCTURE` / `BODY` 渲染（`RFC 3501 §7.4.2`）。
//!
//! `BODY`（非扩展）与 `BODYSTRUCTURE` 的唯一差别是后者带 `disposition`/`language`/
//! `location` 三个扩展字段（`imap-core.md` §8.1）。part 的 `size` 直接取区间长度，
//! `lines` 用流式行计数，不把正文读进内存。

use std::fs::File;
use std::io::{Seek, SeekFrom};

use super::headers::LineReader;
use super::tree::{Disposition, MimePart};
use super::{ContentType, MimeError, Result, push_nstring, push_string, push_u64};

/// 渲染一个 part 的 bodystructure。
///
/// `extensible == true` 时输出 `BODYSTRUCTURE`（带扩展字段），否则输出 `BODY`。
pub fn render_bodystructure(
    file: &mut File,
    part: &MimePart,
    extensible: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    if !part.children.is_empty() {
        out.push(b'(');
        for (index, child) in part.children.iter().enumerate() {
            if index > 0 {
                out.push(b' ');
            }
            render_bodystructure(file, child, extensible, out)?;
        }
        out.push(b' ');
        push_string(out, part.content_type.sub_upper().as_bytes());
        if extensible {
            out.push(b' ');
            render_params(out, &part.content_type);
            out.push(b' ');
            render_disposition(out, part.disposition.as_ref());
            out.push(b' ');
            render_language(out, &part.language);
            out.push(b' ');
            push_nstring(out, part.content_location.as_deref());
        }
        out.push(b')');
        return Ok(());
    }

    out.push(b'(');
    push_string(out, part.content_type.main_upper().as_bytes());
    out.push(b' ');
    push_string(out, part.content_type.sub_upper().as_bytes());
    out.push(b' ');
    render_params(out, &part.content_type);
    out.push(b' ');
    push_nstring(out, part.id.as_deref());
    out.push(b' ');
    push_nstring(out, part.description.as_deref());
    out.push(b' ');
    push_string(out, &part.encoding);
    out.push(b' ');
    push_u64(out, part.location.size());

    if let Some(embedded) = &part.embedded {
        out.push(b' ');
        let envelope = super::Envelope::from_headers(&embedded.part.header);
        envelope.render(out);
        out.push(b' ');
        render_bodystructure(file, &embedded.part, extensible, out)?;
        out.push(b' ');
        push_u64(out, count_lines(file, part.location)?);
    } else if part.content_type.is_text() {
        out.push(b' ');
        push_u64(out, count_lines(file, part.location)?);
    }

    if extensible {
        // `RFC 3501 §7.4.2`：body-ext-1part = md5 [dsp [lang [loc]]]，
        // 顺序必须是 md5 → disposition → language → location。
        out.push(b' ');
        out.extend_from_slice(b"NIL"); // body-fld-md5（未使用）
        out.push(b' ');
        render_disposition(out, part.disposition.as_ref());
        out.push(b' ');
        render_language(out, &part.language);
        out.push(b' ');
        push_nstring(out, part.content_location.as_deref());
    }
    out.push(b')');
    Ok(())
}

fn render_params(out: &mut Vec<u8>, content_type: &ContentType) {
    if content_type.params.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for (index, (name, value)) in content_type.params.iter().enumerate() {
        if index > 0 {
            out.push(b' ');
        }
        push_string(out, name);
        out.push(b' ');
        push_string(out, value);
    }
    out.push(b')');
}

fn render_disposition(out: &mut Vec<u8>, disposition: Option<&Disposition>) {
    let Some(disposition) = disposition else {
        out.extend_from_slice(b"NIL");
        return;
    };
    out.push(b'(');
    push_string(out, &disposition.kind);
    out.push(b' ');
    if disposition.params.is_empty() {
        out.extend_from_slice(b"NIL");
    } else {
        out.push(b'(');
        for (index, (name, value)) in disposition.params.iter().enumerate() {
            if index > 0 {
                out.push(b' ');
            }
            push_string(out, name);
            out.push(b' ');
            push_string(out, value);
        }
        out.push(b')');
    }
    out.push(b')');
}

fn render_language(out: &mut Vec<u8>, languages: &[Vec<u8>]) {
    match languages {
        [] => out.extend_from_slice(b"NIL"),
        [single] => push_string(out, single),
        many => {
            out.push(b'(');
            for (index, language) in many.iter().enumerate() {
                if index > 0 {
                    out.push(b' ');
                }
                push_string(out, language);
            }
            out.push(b')');
        }
    }
}

/// 统计 part 正文的行数（`body-fld-lines`）；流式扫描，常数内存。
fn count_lines(file: &mut File, location: super::PartLocation) -> Result<u64> {
    file.seek(SeekFrom::Start(location.body_start))?;
    let mut reader = LineReader::new(&mut *file, location.body_start);
    reader.set_end(location.body_end);
    reader.count_lines().map_err(MimeError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mime::tree::MimeDocument;
    use std::io::Write;

    fn render(raw: &[u8], extensible: bool) -> String {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("mail");
        let mut file = std::fs::File::create(&path).expect("create");
        file.write_all(raw).expect("write");
        drop(file);
        let mut file = std::fs::File::open(&path).expect("open");
        let document = MimeDocument::parse(&mut file, raw.len() as u64).expect("parse");
        let mut out = Vec::new();
        render_bodystructure(&mut file, &document.part, extensible, &mut out).expect("render");
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn singlepart_text_has_lines_and_extension_fields() {
        let raw = b"Content-Type: text/plain; charset=UTF-8\r\n\r\nhello\r\nworld\r\n";
        let body = render(raw, false);
        assert!(
            body.starts_with("(\"TEXT\" \"PLAIN\" (\"charset\" \"UTF-8\") NIL NIL \"7BIT\" 14 2)"),
            "{body}"
        );
        let structure = render(raw, true);
        assert!(structure.ends_with(" NIL NIL NIL NIL)"), "{structure}");
    }

    #[test]
    fn singlepart_extension_fields_are_md5_then_disposition() {
        // `RFC 3501 §7.4.2`：md5 → disposition → language → location。
        let raw = b"Content-Type: text/plain; charset=UTF-8\r\n\
Content-Disposition: attachment; filename=\"a.txt\"\r\n\
Content-Language: en\r\n\
Content-Location: /a\r\n\
\r\n\
hi\r\n";
        let structure = render(raw, true);
        assert_eq!(
            structure,
            "(\"TEXT\" \"PLAIN\" (\"charset\" \"UTF-8\") NIL NIL \"7BIT\" 4 1 \
             NIL (\"attachment\" (\"filename\" \"a.txt\")) \"en\" \"/a\")",
            "{structure}"
        );
    }

    #[test]
    fn multipart_lists_children_and_subtype() {
        let raw = b"Content-Type: multipart/alternative; boundary=bb\r\n\r\n\
--bb\r\n\
Content-Type: text/plain\r\n\r\n\
a\r\n\
--bb\r\n\
Content-Type: text/html\r\n\r\n\
<b>\r\n\
--bb--\r\n";
        let structure = render(raw, false);
        assert!(structure.starts_with("((\"TEXT\" \"PLAIN\""), "{structure}");
        assert!(structure.contains("\"HTML\""));
        assert!(structure.ends_with("\"ALTERNATIVE\")"), "{structure}");
    }

    #[test]
    fn message_rfc822_embeds_envelope_and_structure() {
        let raw = b"Content-Type: message/rfc822\r\n\r\n\
From: a@b\r\n\
Subject: inner\r\n\
Content-Type: text/plain\r\n\r\n\
body\r\n";
        let structure = render(raw, false);
        assert!(
            structure.starts_with("(\"MESSAGE\" \"RFC822\""),
            "{structure}"
        );
        assert!(structure.contains("\"inner\""));
        assert!(structure.contains("\"TEXT\" \"PLAIN\""));
    }
}
