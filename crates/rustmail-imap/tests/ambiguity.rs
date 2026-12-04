//! `imap-core.md` §4.5 解析歧义表 A1–A17 的逐条用例 + 字面量边界。
//!
//! 每个用例都输入**原始字节**，断言解析结果或具体错误类型。

mod common;

use common::*;
use rustmail_imap::ParseError;
use rustmail_imap::ast::{
    Command, FetchItem, Flag, ImapDate, PartTail, SearchKey, SectionSpec, StatusItem, StrForm,
};

#[test]
fn a1_nil_versus_quoted_nil() {
    // 裸 NIL 是 nil，不是字符串：mailbox 位置不接受 NIL（A1）。
    assert_eq!(parse_err(b"A1 SELECT NIL\r\n"), ParseError::NilNotAllowed);
    assert_eq!(
        parse_err(b"A1 STATUS NIL (MESSAGES)\r\n"),
        ParseError::NilNotAllowed
    );

    // "NIL" 是长度 3 的字符串，必须与裸 NIL 区分。
    let parsed = parse(b"A1 STATUS \"NIL\" (MESSAGES)\r\n");
    match parsed.command() {
        Command::Status { mailbox, .. } => {
            assert_eq!(text(&parsed, mailbox), "NIL");
            assert_eq!(mailbox.form(), StrForm::Quoted { escaped: false });
        }
        other => panic!("应为 STATUS：{other:?}"),
    }
}

#[test]
fn a2_body_section_brackets_are_not_atoms() {
    // `BODY` 是数据项；`BODY[]` 是带 section 的数据项；`BODY[HEADER]` 又是另一种。
    let parsed = parse(b"A1 FETCH 1 BODY\r\n");
    assert!(matches!(
        parsed.command(),
        Command::Fetch { items, .. } if items == &[FetchItem::Body]
    ));

    let parsed = parse(b"A1 FETCH 1 BODY[]\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => match &items[0] {
            FetchItem::BodySection(item) => {
                assert_eq!(item.section().spec(), &SectionSpec::Full)
            }
            other => panic!("应为 BODY[]：{other:?}"),
        },
        other => panic!("应为 FETCH：{other:?}"),
    }

    let parsed = parse(b"A1 FETCH 1 BODY[HEADER.FIELDS.NOT (DATE)]\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => match &items[0] {
            FetchItem::BodySection(item) => match item.section().spec() {
                SectionSpec::HeaderFields { not: true, fields } => {
                    assert_eq!(fields.len(), 1);
                    assert_eq!(text(&parsed, &fields[0]), "DATE");
                }
                other => panic!("应为 HEADER.FIELDS.NOT：{other:?}"),
            },
            other => panic!("应为 BODY[...]：{other:?}"),
        },
        other => panic!("应为 FETCH：{other:?}"),
    }
}

#[test]
fn a3_partial_origin_octets_are_separate() {
    let parsed = parse(b"A1 FETCH 1 BODY[]<2048.4096>\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => match &items[0] {
            FetchItem::BodySection(item) => {
                let partial = item.section().partial().expect("应有 partial");
                assert_eq!(partial.origin(), 2048);
                assert_eq!(partial.octets(), 4096);
            }
            other => panic!("应为 BODY[]：{other:?}"),
        },
        other => panic!("应为 FETCH：{other:?}"),
    }

    // 起点越界也是合法请求（响应回 `<origin>` + 空 literal，属 M3）。
    let parsed = parse(b"A1 FETCH 1 BODY[]<99999.10>\r\n");
    assert!(matches!(parsed.command(), Command::Fetch { .. }));

    // octets 必须非零（RFC 3501 §9 的 nz-number）。
    assert_eq!(
        parse_err(b"A1 FETCH 1 BODY[]<0.0>\r\n"),
        ParseError::InvalidNumber
    );
}

#[test]
fn a4_peek_variants_differ_only_by_peek_flag() {
    let parsed = parse(b"A1 FETCH 1 (BODY[] BODY.PEEK[])\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => {
            assert_eq!(items.len(), 2);
            match (&items[0], &items[1]) {
                (FetchItem::BodySection(plain), FetchItem::BodySection(peek)) => {
                    assert!(!plain.peek());
                    assert!(peek.peek());
                    assert_eq!(plain.section().spec(), peek.section().spec());
                }
                other => panic!("应为两个 BODY section：{other:?}"),
            }
        }
        other => panic!("应为 FETCH：{other:?}"),
    }
}

#[test]
fn a5_store_flag_list_may_omit_parentheses() {
    let bare = parse(b"A1 STORE 1 +FLAGS \\Deleted\r\n");
    let paren = parse(b"A1 STORE 1 +FLAGS (\\Deleted)\r\n");
    match (bare.command(), paren.command()) {
        (
            Command::Store {
                flags: bare_flags, ..
            },
            Command::Store {
                flags: paren_flags, ..
            },
        ) => {
            assert_eq!(bare_flags.flags(), &[Flag::Deleted]);
            assert_eq!(paren_flags.flags(), &[Flag::Deleted]);
        }
        other => panic!("应为两个 STORE：{other:?}"),
    }

    // 不带的写法允许一次给多个 flag。
    let parsed = parse(b"A1 STORE 1 -FLAGS \\Seen \\Flagged\r\n");
    match parsed.command() {
        Command::Store { flags, .. } => assert_eq!(flags.flags(), &[Flag::Seen, Flag::Flagged]),
        other => panic!("应为 STORE：{other:?}"),
    }
}

#[test]
fn a6_silent_suffix_is_case_insensitive() {
    for input in [
        &b"A1 STORE 1 +FLAGS.SILENT (\\Seen)\r\n"[..],
        &b"A1 STORE 1 +flags.silent (\\Seen)\r\n"[..],
        &b"A1 STORE 1 +FlAgS.SiLeNt (\\Seen)\r\n"[..],
    ] {
        let parsed = parse(input);
        match parsed.command() {
            Command::Store { flags, .. } => assert!(flags.silent()),
            other => panic!("应为 STORE：{other:?}"),
        }
    }
}

#[test]
fn a7_command_flag_item_and_key_names_are_case_insensitive() {
    let parsed = parse(b"a1 fEtCh 1 fLaGs\r\n");
    assert!(matches!(
        parsed.command(),
        Command::Fetch { items, .. } if items == &[FetchItem::Flags]
    ));

    let parsed = parse(b"a1 SeArCh uNsEeN dElEtEd\r\n");
    match parsed.command() {
        Command::Search(search) => {
            assert_eq!(search.keys(), &[SearchKey::Unseen, SearchKey::Deleted])
        }
        other => panic!("应为 SEARCH：{other:?}"),
    }

    let parsed = parse(b"a1 fetch 1 body.peek[header.fields (from)]\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => match &items[0] {
            FetchItem::BodySection(item) => {
                assert!(item.peek());
                match item.section().spec() {
                    SectionSpec::HeaderFields { fields, .. } => {
                        assert_eq!(text(&parsed, &fields[0]), "from");
                    }
                    other => panic!("应为 HEADER.FIELDS：{other:?}"),
                }
            }
            other => panic!("应为 BODY.PEEK[...]：{other:?}"),
        },
        other => panic!("应为 FETCH：{other:?}"),
    }
}

#[test]
fn a8_inbox_case_is_preserved() {
    let parsed = parse(b"A1 SELECT InBoX\r\n");
    match parsed.command() {
        Command::Select { mailbox, .. } => {
            assert_eq!(span_bytes(&parsed, mailbox), b"InBoX".to_vec());
        }
        other => panic!("应为 SELECT：{other:?}"),
    }
}

#[test]
fn a9_modified_utf7_is_preserved_verbatim() {
    let parsed = parse(b"A1 CREATE &AOk-t&AOk-\r\n");
    match parsed.command() {
        Command::Create { mailbox } => {
            assert_eq!(span_bytes(&parsed, mailbox), b"&AOk-t&AOk-".to_vec());
        }
        other => panic!("应为 CREATE：{other:?}"),
    }
}

#[test]
fn a10_literal_does_not_end_the_command() {
    let parsed = parse(b"A1 LOGIN {5}\r\nadmin {6}\r\npasswd\r\n");
    match parsed.command() {
        Command::Login { user, password } => {
            assert_eq!(text(&parsed, user), "admin");
            assert_eq!(text(&parsed, password), "passwd");
        }
        other => panic!("应为 LOGIN：{other:?}"),
    }
}

#[test]
fn a11_leading_zeros_allowed_negative_rejected() {
    // `{007}` = 7 字节字面量（RFC 3501 §4.3 允许前导零）。
    let parsed = parse(b"A1 SEARCH TEXT {007}\r\n1234567\r\n");
    match parsed.command() {
        Command::Search(search) => match &search.keys()[0] {
            SearchKey::Text(value) => assert_eq!(text(&parsed, value), "1234567"),
            other => panic!("应为 TEXT：{other:?}"),
        },
        other => panic!("应为 SEARCH：{other:?}"),
    }

    // sequence set 中的前导零合法（= 1），负号非法。
    let parsed = parse(b"A1 FETCH 007 FLAGS\r\n");
    assert!(matches!(parsed.command(), Command::Fetch { .. }));
    assert_eq!(
        parse_err(b"A1 FETCH -1 FLAGS\r\n"),
        ParseError::InvalidSequenceSet
    );
}

#[test]
fn a12_quoted_string_escapes() {
    let parsed = parse(b"A1 LOGIN \"a\\\"b\" \"a\\\\b\"\r\n");
    match parsed.command() {
        Command::Login { user, password } => {
            assert_eq!(text(&parsed, user), "a\"b");
            assert_eq!(text(&parsed, password), "a\\b");
        }
        other => panic!("应为 LOGIN：{other:?}"),
    }

    // 非法转义（RFC 3501 §4.3 只允许 `\"` 与 `\\`）。
    assert_eq!(
        parse_err(b"A1 CREATE \"a\\q\"\r\n"),
        ParseError::InvalidQuotedChar
    );
}

#[test]
fn a13_charset_must_be_first_keyword() {
    let parsed = parse(b"A1 SEARCH CHARSET US-ASCII ALL\r\n");
    match parsed.command() {
        Command::Search(search) => assert!(search.charset().is_some()),
        other => panic!("应为 SEARCH：{other:?}"),
    }
    assert_eq!(
        parse_err(b"A1 SEARCH ALL CHARSET UTF-8\r\n"),
        ParseError::CharsetNotFirst
    );
}

#[test]
fn a14_status_item_list_may_be_empty_or_multi() {
    let parsed = parse(b"A1 STATUS INBOX ()\r\n");
    match parsed.command() {
        Command::Status { items, .. } => assert!(items.is_empty()),
        other => panic!("应为 STATUS：{other:?}"),
    }
    let parsed = parse(b"A1 STATUS INBOX (MESSAGES UIDNEXT)\r\n");
    match parsed.command() {
        Command::Status { items, .. } => {
            assert_eq!(items, &[StatusItem::Messages, StatusItem::UidNext])
        }
        other => panic!("应为 STATUS：{other:?}"),
    }
}

#[test]
fn a15_unknown_command_is_an_error() {
    assert_eq!(parse_err(b"A1 XFOO\r\n"), ParseError::UnknownCommand);
    assert_eq!(parse_err(b"A1 FOO BAR\r\n"), ParseError::UnknownCommand);
}

#[test]
fn a16_uid_subcommands_are_restricted() {
    for input in [
        &b"A1 UID FETCH 1 FLAGS\r\n"[..],
        &b"A1 UID STORE 1 +FLAGS (\\Seen)\r\n"[..],
        &b"A1 UID SEARCH ALL\r\n"[..],
        &b"A1 UID COPY 1 Archive\r\n"[..],
        &b"A1 UID MOVE 1 Archive\r\n"[..],
        &b"A1 UID EXPUNGE 1:5\r\n"[..],
    ] {
        assert!(
            parse(input).command().is_uid(),
            "应为 UID 形式：{:?}",
            String::from_utf8_lossy(input)
        );
    }
    assert_eq!(
        parse_err(b"A1 UID IDLE\r\n"),
        ParseError::InvalidUidSubcommand
    );
    assert_eq!(
        parse_err(b"A1 UID NOOP\r\n"),
        ParseError::InvalidUidSubcommand
    );
}

#[test]
fn a17_empty_line_is_rejected() {
    assert_eq!(parse_err(b"\r\n"), ParseError::EmptyLine);
    // 只有空白也算缺 tag。
    assert_eq!(parse_err(b"   \r\n"), ParseError::MissingTag);
}

#[test]
fn literal_header_then_crlf_is_a_literal() {
    // `{5}` 后跟换行 = 字面量头，后面 5 字节是内容，命令继续。
    let parsed = parse(b"A1 SELECT {5}\r\nINBOX\r\n");
    match parsed.command() {
        Command::Select { mailbox, .. } => assert_eq!(text(&parsed, mailbox), "INBOX"),
        other => panic!("应为 SELECT：{other:?}"),
    }

    // 字面量内容里的 `{5}` 和 CRLF 不得被当成新的字面量头。
    let parsed = parse(b"A1 SEARCH TEXT {5}\r\n{5}\r\n\r\n");
    match parsed.command() {
        Command::Search(search) => match &search.keys()[0] {
            SearchKey::Text(value) => assert_eq!(text(&parsed, value), "{5}\r\n"),
            other => panic!("应为 TEXT：{other:?}"),
        },
        other => panic!("应为 SEARCH：{other:?}"),
    }
}

#[test]
fn literal_zero_length_is_valid() {
    let parsed = parse(b"A1 SEARCH TEXT {0}\r\n\r\n");
    match parsed.command() {
        Command::Search(search) => match &search.keys()[0] {
            SearchKey::Text(value) => assert_eq!(text(&parsed, value), ""),
            other => panic!("应为 TEXT：{other:?}"),
        },
        other => panic!("应为 SEARCH：{other:?}"),
    }
}

#[test]
fn literal_inside_search_header_fields_argument() {
    // 搜索串以字面量给出（含冒号与空格，atom 无法表达）。
    let parsed = parse(b"A1 SEARCH HEADER Subject {8}\r\nRe: test\r\n");
    match parsed.command() {
        Command::Search(search) => match &search.keys()[0] {
            SearchKey::Header { field, value } => {
                assert_eq!(text(&parsed, field), "Subject");
                assert_eq!(text(&parsed, value), "Re: test");
            }
            other => panic!("应为 HEADER：{other:?}"),
        },
        other => panic!("应为 SEARCH：{other:?}"),
    }
}

#[test]
fn literal_plus_and_plain_literals_can_mix() {
    let parsed = parse_with(
        b"A1 LOGIN {5}\r\nadmin {6+}\r\npasswd\r\n",
        &config_literal_plus(),
    );
    match parsed.command() {
        Command::Login { user, password } => {
            assert_eq!(text(&parsed, user), "admin");
            assert_eq!(text(&parsed, password), "passwd");
        }
        other => panic!("应为 LOGIN：{other:?}"),
    }
}

#[test]
fn part_path_with_header_and_mime() {
    let parsed = parse(b"A1 FETCH 1 (BODY[3.HEADER] BODY[3.TEXT] BODY[1.MIME])\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => {
            let tails: Vec<&PartTail> = items
                .iter()
                .map(|item| match item {
                    FetchItem::BodySection(body) => match body.section().spec() {
                        SectionSpec::Part { tail, .. } => tail,
                        other => panic!("应为 part：{other:?}"),
                    },
                    other => panic!("应为 BODY section：{other:?}"),
                })
                .collect();
            assert_eq!(
                tails,
                vec![&PartTail::Header, &PartTail::Text, &PartTail::Mime]
            );
        }
        other => panic!("应为 FETCH：{other:?}"),
    }
}

#[test]
fn search_date_accepts_quoted_form() {
    let parsed = parse(b"A1 SEARCH SENTON \"1-Feb-1994\"\r\n");
    match parsed.command() {
        Command::Search(search) => assert_eq!(
            search.keys()[0],
            SearchKey::SentOn(ImapDate::new(1, 2, 1994).expect("日期合法"))
        ),
        other => panic!("应为 SEARCH：{other:?}"),
    }
}
