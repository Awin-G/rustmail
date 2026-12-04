//! `FETCH` 数据项解析（RFC 3501 §6.4.5、§9；`imap-core.md` §8.1、§8.2）。
//!
//! 关键点（对应 `imap-core.md` §4.5 歧义表）：
//! - A2：`BODY`/`BODY.PEEK`/`RFC822` 之后的 `[` `]` 必须走专门 section 解析器，
//!   不能把 `BODY[]` 当 atom 截断；
//! - A3：section 之后的 `<origin.octets>` 单独解析；
//! - `BODY` 不带 `[]` 是合法数据项（非扩展 MIME 结构），`BODY.PEEK` 必须带 `[]`。

use crate::ast::{AString, FetchBodyItem, FetchItem, FetchSection, PartTail, Partial, SectionSpec};
use crate::error::ParseError;

use super::cursor::Cursor;

/// `FETCH` 数据项列表：单个数据项、括号列表或宏。
pub(crate) fn parse_items(cur: &mut Cursor<'_>) -> Result<Vec<FetchItem>, ParseError> {
    let items = if cur.peek() == Some(b'(') {
        cur.bump();
        cur.enter_bracket()?;
        let mut items = Vec::new();
        loop {
            if cur.eat(b')') {
                cur.leave_bracket();
                break;
            }
            if !items.is_empty() {
                if !cur.eat(b' ') {
                    return Err(ParseError::UnexpectedToken { pos: cur.pos() });
                }
                cur.skip_spaces();
                if cur.eat(b')') {
                    cur.leave_bracket();
                    break;
                }
            }
            items.push(parse_item(cur)?);
        }
        items
    } else {
        vec![parse_item(cur)?]
    };
    validate_macros(&items)?;
    Ok(items)
}

/// 宏必须单独使用（RFC 3501 §6.4.5）。
fn validate_macros(items: &[FetchItem]) -> Result<(), ParseError> {
    if items.len() > 1 && items.iter().any(FetchItem::is_macro) {
        return Err(ParseError::MacroMixedWithItems);
    }
    Ok(())
}

fn parse_item(cur: &mut Cursor<'_>) -> Result<FetchItem, ParseError> {
    let name = take_name(cur)?;
    if name.eq_ignore_ascii_case(b"BODY") || name.eq_ignore_ascii_case(b"BODY.PEEK") {
        let peek = name.len() > b"BODY".len();
        if cur.peek() != Some(b'[') {
            return if peek {
                Err(ParseError::InvalidFetchItem)
            } else {
                Ok(FetchItem::Body)
            };
        }
        let section = parse_section(cur)?;
        return Ok(FetchItem::BodySection(FetchBodyItem::new(peek, section)));
    }
    let item = if name.eq_ignore_ascii_case(b"ALL") {
        FetchItem::All
    } else if name.eq_ignore_ascii_case(b"FAST") {
        FetchItem::Fast
    } else if name.eq_ignore_ascii_case(b"FULL") {
        FetchItem::Full
    } else if name.eq_ignore_ascii_case(b"FLAGS") {
        FetchItem::Flags
    } else if name.eq_ignore_ascii_case(b"UID") {
        FetchItem::Uid
    } else if name.eq_ignore_ascii_case(b"INTERNALDATE") {
        FetchItem::InternalDate
    } else if name.eq_ignore_ascii_case(b"RFC822.SIZE") {
        FetchItem::Rfc822Size
    } else if name.eq_ignore_ascii_case(b"ENVELOPE") {
        FetchItem::Envelope
    } else if name.eq_ignore_ascii_case(b"BODYSTRUCTURE") {
        FetchItem::BodyStructure
    } else if name.eq_ignore_ascii_case(b"RFC822") {
        FetchItem::Rfc822
    } else if name.eq_ignore_ascii_case(b"RFC822.HEADER") {
        FetchItem::Rfc822Header
    } else if name.eq_ignore_ascii_case(b"RFC822.TEXT") {
        FetchItem::Rfc822Text
    } else if name.eq_ignore_ascii_case(b"MODSEQ") {
        FetchItem::ModSeq
    } else {
        return Err(ParseError::InvalidFetchItem);
    };
    // 只有 BODY/BODY.PEEK 可以带 section；其余项后跟 `[` 是非法输入。
    if cur.peek() == Some(b'[') {
        return Err(ParseError::InvalidFetchItem);
    }
    Ok(item)
}

/// `section = "[" [section-spec] "]"` + 可选 `<origin.octets>`。
fn parse_section(cur: &mut Cursor<'_>) -> Result<FetchSection, ParseError> {
    cur.expect(b'[')?;
    if cur.eat(b']') {
        return Ok(FetchSection::new(SectionSpec::Full, parse_partial(cur)?));
    }
    let spec = if cur.peek().is_some_and(|byte| byte.is_ascii_digit()) {
        parse_part(cur)?
    } else {
        match parse_msgtext(cur)? {
            MsgText::Header => SectionSpec::Header,
            MsgText::Text => SectionSpec::Text,
            MsgText::HeaderFields { not, fields } => SectionSpec::HeaderFields { not, fields },
        }
    };
    cur.expect(b']')?;
    Ok(FetchSection::new(spec, parse_partial(cur)?))
}

/// `section-text` 的三种形态（`MIME` 只在 part 之后合法）。
enum MsgText {
    Header,
    Text,
    HeaderFields { not: bool, fields: Vec<AString> },
}

fn parse_msgtext(cur: &mut Cursor<'_>) -> Result<MsgText, ParseError> {
    let name = take_name(cur)?;
    if name.eq_ignore_ascii_case(b"HEADER") {
        return Ok(MsgText::Header);
    }
    if name.eq_ignore_ascii_case(b"TEXT") {
        return Ok(MsgText::Text);
    }
    if name.eq_ignore_ascii_case(b"HEADER.FIELDS") {
        return Ok(MsgText::HeaderFields {
            not: false,
            fields: parse_header_fields(cur)?,
        });
    }
    if name.eq_ignore_ascii_case(b"HEADER.FIELDS.NOT") {
        return Ok(MsgText::HeaderFields {
            not: true,
            fields: parse_header_fields(cur)?,
        });
    }
    Err(ParseError::InvalidSection)
}

/// `HEADER.FIELDS` 之后的 `SP header-list`；字段列表不得为空（§9）。
fn parse_header_fields(cur: &mut Cursor<'_>) -> Result<Vec<AString>, ParseError> {
    cur.arg_start()?;
    cur.expect(b'(')?;
    cur.enter_bracket()?;
    let mut fields = Vec::new();
    loop {
        if cur.eat(b')') {
            cur.leave_bracket();
            break;
        }
        let Some(field) = cur.parse_astring(false)? else {
            return Err(ParseError::InvalidSection);
        };
        fields.push(field);
        if cur.eat(b')') {
            cur.leave_bracket();
            break;
        }
        if !cur.eat(b' ') {
            return Err(ParseError::UnexpectedToken { pos: cur.pos() });
        }
        cur.skip_spaces();
    }
    if fields.is_empty() {
        return Err(ParseError::InvalidSection);
    }
    Ok(fields)
}

/// `section-part = nz-number *("." nz-number)` + 可选 `"." section-text`。
fn parse_part(cur: &mut Cursor<'_>) -> Result<SectionSpec, ParseError> {
    let mut path = Vec::new();
    loop {
        path.push(cur.parse_nz_number()?);
        if cur.peek() == Some(b'.') {
            cur.bump();
            if cur.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                continue;
            }
            let tail = parse_part_tail(cur)?;
            return Ok(SectionSpec::Part { path, tail });
        }
        return Ok(SectionSpec::Part {
            path,
            tail: PartTail::Content,
        });
    }
}

fn parse_part_tail(cur: &mut Cursor<'_>) -> Result<PartTail, ParseError> {
    let name = take_name(cur)?;
    if name.eq_ignore_ascii_case(b"MIME") {
        return Ok(PartTail::Mime);
    }
    if name.eq_ignore_ascii_case(b"HEADER") {
        return Ok(PartTail::Header);
    }
    if name.eq_ignore_ascii_case(b"TEXT") {
        return Ok(PartTail::Text);
    }
    if name.eq_ignore_ascii_case(b"HEADER.FIELDS") {
        return Ok(PartTail::HeaderFields {
            not: false,
            fields: parse_header_fields(cur)?,
        });
    }
    if name.eq_ignore_ascii_case(b"HEADER.FIELDS.NOT") {
        return Ok(PartTail::HeaderFields {
            not: true,
            fields: parse_header_fields(cur)?,
        });
    }
    Err(ParseError::InvalidSection)
}

/// `<origin.octets>`（RFC 3501 §6.4.5）。
fn parse_partial(cur: &mut Cursor<'_>) -> Result<Option<Partial>, ParseError> {
    if cur.peek() != Some(b'<') {
        return Ok(None);
    }
    cur.bump();
    let origin = cur.parse_number()?;
    cur.expect(b'.')?;
    let octets = cur.parse_nz_number()?;
    cur.expect(b'>')?;
    Ok(Some(Partial::new(origin, octets)))
}

/// 读数据项名：字母 / 数字 / `.`（`RFC822.SIZE`、`BODY.PEEK` 都靠 `.` 分隔）。
fn take_name<'a>(cur: &mut Cursor<'a>) -> Result<&'a [u8], ParseError> {
    let start = cur.pos();
    while let Some(byte) = cur.peek() {
        if !byte.is_ascii_alphanumeric() && byte != b'.' {
            break;
        }
        cur.bump();
    }
    if cur.pos() == start {
        return Err(ParseError::InvalidFetchItem);
    }
    Ok(cur.bytes(start, cur.pos() - start))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    fn parse_input(input: &[u8]) -> Result<Vec<FetchItem>, ParseError> {
        let limits = Limits::default();
        let literals: [crate::parser::cursor::LiteralMeta; 0] = [];
        let mut cursor = Cursor::new(input, &literals, &limits, false);
        let items = parse_items(&mut cursor)?;
        cursor.finish()?;
        Ok(items)
    }

    #[test]
    fn parses_single_and_parenthesized_items() {
        assert_eq!(parse_input(b"FLAGS").expect("合法"), vec![FetchItem::Flags]);
        assert_eq!(
            parse_input(b"(FLAGS UID RFC822.SIZE INTERNALDATE)").expect("合法"),
            vec![
                FetchItem::Flags,
                FetchItem::Uid,
                FetchItem::Rfc822Size,
                FetchItem::InternalDate
            ]
        );
        assert!(parse_input(b"()").expect("空列表合法").is_empty());
    }

    #[test]
    fn body_section_variants() {
        let items = parse_input(b"BODY[]").expect("合法");
        assert!(matches!(&items[0], FetchItem::BodySection(item) if !item.peek()));

        let items = parse_input(b"BODY.PEEK[]").expect("合法");
        assert!(matches!(&items[0], FetchItem::BodySection(item) if item.peek()));

        let items = parse_input(b"BODY[HEADER.FIELDS (DATE FROM)]").expect("合法");
        match &items[0] {
            FetchItem::BodySection(item) => match item.section().spec() {
                SectionSpec::HeaderFields { not: false, fields } => assert_eq!(fields.len(), 2),
                other => panic!("section 解析错误: {other:?}"),
            },
            other => panic!("数据项解析错误: {other:?}"),
        }
    }

    #[test]
    fn partial_and_part_paths() {
        let items = parse_input(b"BODY[2.1.MIME]<0.1024>").expect("合法");
        match &items[0] {
            FetchItem::BodySection(item) => {
                match item.section().spec() {
                    SectionSpec::Part { path, tail } => {
                        assert_eq!(path, &[2, 1]);
                        assert_eq!(tail, &PartTail::Mime);
                    }
                    other => panic!("section 解析错误: {other:?}"),
                }
                let partial = item.section().partial().expect("应有 partial");
                assert_eq!(partial.origin(), 0);
                assert_eq!(partial.octets(), 1024);
            }
            other => panic!("数据项解析错误: {other:?}"),
        }
    }

    #[test]
    fn rejects_macros_mixed_and_bad_sections() {
        assert_eq!(
            parse_input(b"(ALL FLAGS)"),
            Err(ParseError::MacroMixedWithItems)
        );
        assert_eq!(parse_input(b"BODY.PEEK"), Err(ParseError::InvalidFetchItem));
        assert!(matches!(
            parse_input(b"BODY[HEADER.FIELDS NIL]"),
            Err(ParseError::UnexpectedToken { .. })
        ));
        assert_eq!(
            parse_input(b"BODY[HEADER.FIELDS ()]"),
            Err(ParseError::InvalidSection)
        );
        assert!(matches!(
            parse_input(b"BODY[9"),
            Err(ParseError::UnexpectedToken { .. })
        ));
    }
}
