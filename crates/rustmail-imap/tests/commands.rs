//! 正常命令全表（RFC 3501 §5 命令-状态-应答总表 + MVP 扩展命令）。
//!
//! 每个测试都从**原始字节**出发，断言 AST 的关键字段；字符串断言走 arena 解析，
//! 不假设解析器内部布局。

mod common;

use common::*;
use rustmail_imap::ast::{
    Command, FetchItem, Flag, ImapDate, PartTail, SearchKey, SectionSpec, StatusItem, StoreMode,
};

#[test]
fn any_state_commands_and_tag_preservation() {
    for (input, expected) in [
        (&b"a1 CAPABILITY\r\n"[..], Command::Capability),
        (&b"a1 NOOP\r\n"[..], Command::Noop),
        (&b"a1 LOGOUT\r\n"[..], Command::Logout),
        (&b"a1 STARTTLS\r\n"[..], Command::StartTls),
        (&b"a1 CHECK\r\n"[..], Command::Check),
        (&b"a1 CLOSE\r\n"[..], Command::Close),
        (&b"a1 EXPUNGE\r\n"[..], Command::Expunge),
        (&b"a1 IDLE\r\n"[..], Command::Idle),
        (&b"a1 NAMESPACE\r\n"[..], Command::Namespace),
        (&b"a1 UNSELECT\r\n"[..], Command::Unselect),
    ] {
        let parsed = parse(input);
        assert_eq!(parsed.tag_bytes(), b"a1");
        assert_eq!(parsed.command(), &expected);
        assert_eq!(parsed.command().name(), expected.name());
    }

    // RFC 3501 §4.1：tag 必须原样回显，不得规范化。
    let parsed = parse(b"aB-9.Z CAPABILITY\r\n");
    assert_eq!(parsed.tag_bytes(), b"aB-9.Z");
}

#[test]
fn login_and_authenticate() {
    let parsed = parse(b"A1 LOGIN user secret\r\n");
    match parsed.command() {
        Command::Login { user, password } => {
            assert_eq!(text(&parsed, user), "user");
            assert_eq!(text(&parsed, password), "secret");
        }
        other => panic!("应为 LOGIN：{other:?}"),
    }

    // 大小写不敏感的命令名（A7）。
    let parsed = parse(b"A1 lOgIn UsEr PaSs\r\n");
    assert!(matches!(parsed.command(), Command::Login { .. }));

    // 两个字面量共享同一条命令行（A10）。
    let parsed = parse(b"A1 LOGIN {5}\r\nadmin {6}\r\npasswd\r\n");
    match parsed.command() {
        Command::Login { user, password } => {
            assert_eq!(text(&parsed, user), "admin");
            assert_eq!(text(&parsed, password), "passwd");
            assert!(user.is_literal() && password.is_literal());
        }
        other => panic!("应为 LOGIN：{other:?}"),
    }

    let parsed = parse(b"A1 AUTHENTICATE PLAIN\r\n");
    match parsed.command() {
        Command::Authenticate {
            mechanism,
            initial_response,
        } => {
            assert_eq!(text(&parsed, mechanism), "PLAIN");
            assert!(initial_response.is_none());
        }
        other => panic!("应为 AUTHENTICATE：{other:?}"),
    }

    // SASL-IR（RFC 4959）：初始应答直接跟在机制后面。
    let parsed = parse(b"A1 AUTHENTICATE PLAIN AGZvbwBiYXI=\r\n");
    match parsed.command() {
        Command::Authenticate {
            initial_response, ..
        } => {
            let response = initial_response.expect("应有 SASL-IR 初始应答");
            assert_eq!(text(&parsed, &response), "AGZvbwBiYXI=");
        }
        other => panic!("应为 AUTHENTICATE：{other:?}"),
    }
}

#[test]
fn mailbox_management() {
    let parsed = parse(b"A1 SELECT INBOX\r\n");
    match parsed.command() {
        Command::Select {
            mailbox, read_only, ..
        } => {
            assert_eq!(text(&parsed, mailbox), "INBOX");
            assert!(!read_only);
        }
        other => panic!("应为 SELECT：{other:?}"),
    }
    assert_eq!(parse(b"A1 SELECT INBOX\r\n").command().name(), "SELECT");

    let parsed = parse(b"A1 EXAMINE INBOX\r\n");
    match parsed.command() {
        Command::Select { read_only, .. } => assert!(read_only),
        other => panic!("应为 EXAMINE：{other:?}"),
    }
    assert_eq!(parse(b"A1 EXAMINE INBOX\r\n").command().name(), "EXAMINE");

    let parsed = parse(b"A1 CREATE \"My Folder\"\r\n");
    match parsed.command() {
        Command::Create { mailbox } => assert_eq!(text(&parsed, mailbox), "My Folder"),
        other => panic!("应为 CREATE：{other:?}"),
    }

    let parsed = parse(b"A1 DELETE a/b\r\n");
    match parsed.command() {
        Command::Delete { mailbox } => assert_eq!(text(&parsed, mailbox), "a/b"),
        other => panic!("应为 DELETE：{other:?}"),
    }

    let parsed = parse(b"A1 RENAME old new\r\n");
    match parsed.command() {
        Command::Rename { from, to } => {
            assert_eq!(text(&parsed, from), "old");
            assert_eq!(text(&parsed, to), "new");
        }
        other => panic!("应为 RENAME：{other:?}"),
    }

    let parsed = parse(b"A1 SUBSCRIBE nope\r\n");
    assert!(matches!(parsed.command(), Command::Subscribe { .. }));
    let parsed = parse(b"A1 UNSUBSCRIBE nope\r\n");
    assert!(matches!(parsed.command(), Command::Unsubscribe { .. }));
}

#[test]
fn list_lsub_and_status() {
    // LIST 的 pattern 允许 `*` / `%` 通配（list-mailbox）。
    let parsed = parse(b"A1 LIST \"\" *\r\n");
    match parsed.command() {
        Command::List { reference, pattern } => {
            assert_eq!(text(&parsed, reference), "");
            assert_eq!(text(&parsed, pattern), "*");
        }
        other => panic!("应为 LIST：{other:?}"),
    }
    let parsed = parse(b"A1 LIST \"ref\" \"%\"\r\n");
    match parsed.command() {
        Command::List { reference, pattern } => {
            assert_eq!(text(&parsed, reference), "ref");
            assert_eq!(text(&parsed, pattern), "%");
        }
        other => panic!("应为 LIST：{other:?}"),
    }
    assert!(matches!(
        parse(b"A1 LSUB \"\" *\r\n").command(),
        Command::Lsub { .. }
    ));

    // A14：空列表合法。
    let parsed = parse(b"A1 STATUS INBOX ()\r\n");
    match parsed.command() {
        Command::Status { mailbox, items } => {
            assert_eq!(text(&parsed, mailbox), "INBOX");
            assert!(items.is_empty());
        }
        other => panic!("应为 STATUS：{other:?}"),
    }

    let parsed = parse(b"a1 status INBOX (MESSAGES recent uidnext UIDVALIDITY UNSEEN)\r\n");
    match parsed.command() {
        Command::Status { items, .. } => assert_eq!(
            items,
            &[
                StatusItem::Messages,
                StatusItem::Recent,
                StatusItem::UidNext,
                StatusItem::UidValidity,
                StatusItem::Unseen,
            ]
        ),
        other => panic!("应为 STATUS：{other:?}"),
    }
}

#[test]
fn append_with_flags_and_internaldate() {
    let parsed = parse(b"A1 APPEND INBOX {5}\r\nhello\r\n");
    match parsed.command() {
        Command::Append {
            mailbox,
            flags,
            date_time,
            message,
        } => {
            assert_eq!(text(&parsed, mailbox), "INBOX");
            assert!(flags.is_none());
            assert!(date_time.is_none());
            assert!(message.is_literal());
            assert_eq!(text(&parsed, message), "hello");
        }
        other => panic!("应为 APPEND：{other:?}"),
    }

    let parsed =
        parse(b"A1 APPEND INBOX (\\Seen \\Draft) \"01-Feb-1994 12:34:56 -0800\" {5}\r\nhello\r\n");
    match parsed.command() {
        Command::Append {
            flags, date_time, ..
        } => {
            assert_eq!(flags.as_deref(), Some([Flag::Seen, Flag::Draft].as_slice()));
            let date_time = date_time.expect("应有 INTERNALDATE");
            assert_eq!(date_time.date().day(), 1);
            assert_eq!(date_time.date().month(), 2);
            assert_eq!(date_time.hour(), 12);
            assert_eq!(date_time.minute(), 34);
            assert_eq!(date_time.second(), 56);
            assert_eq!(date_time.zone_minutes(), -480);
        }
        other => panic!("应为 APPEND：{other:?}"),
    }

    // `{0}` 空字面量（合法）。
    let parsed = parse(b"A1 APPEND INBOX {0}\r\n\r\n");
    match parsed.command() {
        Command::Append { message, .. } => assert_eq!(text(&parsed, message), ""),
        other => panic!("应为 APPEND：{other:?}"),
    }
}

#[test]
fn fetch_data_items() {
    // 宏必须单独使用；`FETCH 1 FAST` 合法。
    let parsed = parse(b"A1 FETCH 1 FAST\r\n");
    match parsed.command() {
        Command::Fetch {
            uid, set, items, ..
        } => {
            assert!(!uid);
            assert_eq!(set.len(), 1);
            assert_eq!(items, &[FetchItem::Fast]);
        }
        other => panic!("应为 FETCH：{other:?}"),
    }

    // 空数据项列表合法（RFC 3501 §9 `fetch-att`）。
    let parsed = parse(b"A1 FETCH 1 ()\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => assert!(items.is_empty()),
        other => panic!("应为 FETCH：{other:?}"),
    }

    let parsed =
        parse(b"A1 FETCH 1 (FLAGS UID RFC822.SIZE INTERNALDATE ENVELOPE BODYSTRUCTURE)\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => assert_eq!(
            items,
            &[
                FetchItem::Flags,
                FetchItem::Uid,
                FetchItem::Rfc822Size,
                FetchItem::InternalDate,
                FetchItem::Envelope,
                FetchItem::BodyStructure,
            ]
        ),
        other => panic!("应为 FETCH：{other:?}"),
    }

    // BODY[] vs BODY[HEADER] 的 section 区分（A2）。
    let parsed = parse(b"A1 FETCH 1 BODY[]\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => match &items[0] {
            FetchItem::BodySection(item) => {
                assert!(!item.peek());
                assert_eq!(item.section().spec(), &SectionSpec::Full);
                assert!(item.section().partial().is_none());
            }
            other => panic!("应为 BODY[]：{other:?}"),
        },
        other => panic!("应为 FETCH：{other:?}"),
    }

    let parsed = parse(b"A1 FETCH 1 BODY[HEADER]\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => match &items[0] {
            FetchItem::BodySection(item) => {
                assert_eq!(item.section().spec(), &SectionSpec::Header)
            }
            other => panic!("应为 BODY[HEADER]：{other:?}"),
        },
        other => panic!("应为 FETCH：{other:?}"),
    }

    // BODY[HEADER.FIELDS (...)] + BODY.PEEK + partial（A3）。
    let parsed = parse(b"A1 FETCH 1 (BODY.PEEK[HEADER.FIELDS (From Subject)]<0.1024>)\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => match &items[0] {
            FetchItem::BodySection(item) => {
                assert!(item.peek());
                match item.section().spec() {
                    SectionSpec::HeaderFields { not, fields } => {
                        assert!(!not);
                        assert_eq!(fields.len(), 2);
                        assert_eq!(text(&parsed, &fields[0]), "From");
                        assert_eq!(text(&parsed, &fields[1]), "Subject");
                    }
                    other => panic!("应为 HEADER.FIELDS：{other:?}"),
                }
                let partial = item.section().partial().expect("应有 partial");
                assert_eq!((partial.origin(), partial.octets()), (0, 1024));
            }
            other => panic!("应为 BODY.PEEK[...]：{other:?}"),
        },
        other => panic!("应为 FETCH：{other:?}"),
    }

    // MIME part 路径与 MIME 头。
    let parsed = parse(b"A1 FETCH 1 (BODY[2.1] BODY[2.1.MIME])\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => {
            assert_eq!(items.len(), 2);
            match &items[0] {
                FetchItem::BodySection(item) => match item.section().spec() {
                    SectionSpec::Part { path, tail } => {
                        assert_eq!(path, &[2, 1]);
                        assert_eq!(tail, &PartTail::Content);
                    }
                    other => panic!("应为 part：{other:?}"),
                },
                other => panic!("应为 BODY[...]：{other:?}"),
            }
            match &items[1] {
                FetchItem::BodySection(item) => match item.section().spec() {
                    SectionSpec::Part { tail, .. } => assert_eq!(tail, &PartTail::Mime),
                    other => panic!("应为 part：{other:?}"),
                },
                other => panic!("应为 BODY[...]：{other:?}"),
            }
        }
        other => panic!("应为 FETCH：{other:?}"),
    }

    // `BODY`（不带 section）是合法数据项（非扩展 MIME 结构）。
    let parsed = parse(b"A1 FETCH 1 BODY\r\n");
    match parsed.command() {
        Command::Fetch { items, .. } => assert_eq!(items, &[FetchItem::Body]),
        other => panic!("应为 FETCH：{other:?}"),
    }
}

#[test]
fn store_modes_and_silent() {
    let cases: [(&[u8], StoreMode, bool, usize); 6] = [
        (
            b"A1 STORE 1 FLAGS (\\Seen)\r\n",
            StoreMode::Replace,
            false,
            1,
        ),
        (
            b"A1 STORE 1 +FLAGS (\\Seen \\Flagged)\r\n",
            StoreMode::Add,
            false,
            2,
        ),
        (
            b"A1 STORE 1 -FLAGS (\\Deleted)\r\n",
            StoreMode::Remove,
            false,
            1,
        ),
        (
            b"A1 STORE 1 +FLAGS.SILENT (\\Seen)\r\n",
            StoreMode::Add,
            true,
            1,
        ),
        (
            b"A1 STORE 1 -flags.silent (\\Seen)\r\n",
            StoreMode::Remove,
            true,
            1,
        ),
        // A5：不带括号的 flag 列表也合法。
        (
            b"A1 STORE 1 +FLAGS \\Seen \\Flagged\r\n",
            StoreMode::Add,
            false,
            2,
        ),
    ];
    for (input, mode, silent, count) in cases {
        let parsed = parse(input);
        match parsed.command() {
            Command::Store { uid, flags, .. } => {
                assert!(!uid);
                assert_eq!(flags.mode(), mode);
                assert_eq!(flags.silent(), silent);
                assert_eq!(flags.flags().len(), count);
            }
            other => panic!("应为 STORE：{other:?}"),
        }
    }

    let parsed = parse(b"A1 UID STORE 1:* +FLAGS.SILENT (\\Seen)\r\n");
    match parsed.command() {
        Command::Store { uid, flags, .. } => {
            assert!(uid);
            assert!(flags.silent());
        }
        other => panic!("应为 UID STORE：{other:?}"),
    }
    assert_eq!(
        parse(b"A1 UID STORE 1:* +FLAGS (\\Seen)\r\n")
            .command()
            .name(),
        "UID STORE"
    );
}

#[test]
fn search_keys_and_charset() {
    let parsed = parse(b"A1 SEARCH ALL\r\n");
    match parsed.command() {
        Command::Search(search) => {
            assert!(!search.uid());
            assert!(search.charset().is_none());
            assert_eq!(search.keys(), &[SearchKey::All]);
        }
        other => panic!("应为 SEARCH：{other:?}"),
    }

    let parsed = parse(b"A1 SEARCH UNSEEN UNDELETED\r\n");
    match parsed.command() {
        Command::Search(search) => {
            assert_eq!(search.keys(), &[SearchKey::Unseen, SearchKey::Undeleted])
        }
        other => panic!("应为 SEARCH：{other:?}"),
    }

    // OR / NOT / 括号分组。
    let parsed = parse(b"A1 SEARCH OR (SEEN) (NOT DELETED)\r\n");
    match parsed.command() {
        Command::Search(search) => match &search.keys()[0] {
            SearchKey::Or(left, right) => {
                assert_eq!(**left, SearchKey::And(vec![SearchKey::Seen]));
                assert_eq!(
                    **right,
                    SearchKey::And(vec![SearchKey::Not(Box::new(SearchKey::Deleted))])
                );
            }
            other => panic!("应为 OR：{other:?}"),
        },
        other => panic!("应为 SEARCH：{other:?}"),
    }

    let parsed = parse(b"A1 SEARCH FROM \"x@example.com\" HEADER Subject {3}\r\nabc\r\n");
    match parsed.command() {
        Command::Search(search) => {
            assert_eq!(search.keys().len(), 2);
            match &search.keys()[0] {
                SearchKey::From(value) => assert_eq!(text(&parsed, value), "x@example.com"),
                other => panic!("应为 FROM：{other:?}"),
            }
            match &search.keys()[1] {
                SearchKey::Header { field, value } => {
                    assert_eq!(text(&parsed, field), "Subject");
                    assert_eq!(text(&parsed, value), "abc");
                }
                other => panic!("应为 HEADER：{other:?}"),
            }
        }
        other => panic!("应为 SEARCH：{other:?}"),
    }

    // 日期键（裸写与加引号两种形式）。
    let parsed = parse(b"A1 SEARCH SINCE 1-Feb-1994 BEFORE \"31-Dec-1999\"\r\n");
    match parsed.command() {
        Command::Search(search) => {
            assert_eq!(
                search.keys()[0],
                SearchKey::Since(ImapDate::new(1, 2, 1994).expect("日期合法"))
            );
            assert_eq!(
                search.keys()[1],
                SearchKey::Before(ImapDate::new(31, 12, 1999).expect("日期合法"))
            );
        }
        other => panic!("应为 SEARCH：{other:?}"),
    }

    // LARGER/SMALLER、KEYWORD、裸 sequence set、UID set。
    let parsed = parse(b"A1 SEARCH LARGER 1024 SMALLER 4096 KEYWORD mylabel 1:3 UID 5:*\r\n");
    match parsed.command() {
        Command::Search(search) => {
            assert_eq!(search.keys().len(), 5);
            assert_eq!(search.keys()[0], SearchKey::Larger(1024));
            assert_eq!(search.keys()[1], SearchKey::Smaller(4096));
            assert!(matches!(
                search.keys()[2],
                SearchKey::Keyword(Flag::Keyword(_))
            ));
            assert!(matches!(search.keys()[3], SearchKey::Sequence(_)));
            assert!(matches!(search.keys()[4], SearchKey::Uid(_)));
        }
        other => panic!("应为 SEARCH：{other:?}"),
    }

    // CHARSET 必须在首位（A13）。
    let parsed = parse(b"A1 SEARCH CHARSET UTF-8 TEXT {6}\r\n\xE6\xB5\x8B\xE8\xAF\x95\r\n");
    match parsed.command() {
        Command::Search(search) => {
            let charset = search.charset().expect("应有 CHARSET");
            assert_eq!(text(&parsed, &charset), "UTF-8");
            match &search.keys()[0] {
                SearchKey::Text(value) => assert_eq!(text(&parsed, value), "测试"),
                other => panic!("应为 TEXT：{other:?}"),
            }
        }
        other => panic!("应为 SEARCH：{other:?}"),
    }

    let parsed = parse(b"A1 UID SEARCH ALL\r\n");
    match parsed.command() {
        Command::Search(search) => assert!(search.uid()),
        other => panic!("应为 UID SEARCH：{other:?}"),
    }
    assert_eq!(
        parse(b"A1 UID SEARCH ALL\r\n").command().name(),
        "UID SEARCH"
    );
}

#[test]
fn copy_move_uid_variants() {
    let parsed = parse(b"A1 COPY 1:3 Archive\r\n");
    match parsed.command() {
        Command::Copy { uid, set, mailbox } => {
            assert!(!uid);
            assert_eq!(set.len(), 1);
            assert_eq!(text(&parsed, mailbox), "Archive");
        }
        other => panic!("应为 COPY：{other:?}"),
    }

    let parsed = parse(b"A1 UID COPY 1:* Archive\r\n");
    match parsed.command() {
        Command::Copy { uid, .. } => assert!(uid),
        other => panic!("应为 UID COPY：{other:?}"),
    }

    let parsed = parse(b"A1 MOVE 1 Archive\r\n");
    match parsed.command() {
        Command::Move { uid, mailbox, .. } => {
            assert!(!uid);
            assert_eq!(text(&parsed, mailbox), "Archive");
        }
        other => panic!("应为 MOVE：{other:?}"),
    }

    let parsed = parse(b"A1 UID MOVE 1:* Archive\r\n");
    match parsed.command() {
        Command::Move { uid, .. } => assert!(uid),
        other => panic!("应为 UID MOVE：{other:?}"),
    }

    let parsed = parse(b"A1 UID FETCH 1:* FLAGS\r\n");
    match parsed.command() {
        Command::Fetch { uid, items, .. } => {
            assert!(uid);
            assert_eq!(items, &[FetchItem::Flags]);
        }
        other => panic!("应为 UID FETCH：{other:?}"),
    }
    assert_eq!(
        parse(b"A1 UID FETCH 1 FLAGS\r\n").command().name(),
        "UID FETCH"
    );

    // UIDPLUS 的 `UID EXPUNGE`（RFC 4315 §2.1）。
    let parsed = parse(b"A1 UID EXPUNGE 1:5\r\n");
    match parsed.command() {
        Command::UidExpunge { set } => assert_eq!(set.len(), 1),
        other => panic!("应为 UID EXPUNGE：{other:?}"),
    }
    assert_eq!(
        parse(b"A1 UID EXPUNGE 1:5\r\n").command().name(),
        "UID EXPUNGE"
    );
}

#[test]
fn extension_commands() {
    let parsed = parse(b"A1 ENABLE QRESYNC CONDSTORE\r\n");
    match parsed.command() {
        Command::Enable { extensions } => {
            assert_eq!(extensions.len(), 2);
            assert_eq!(text(&parsed, &extensions[0]), "QRESYNC");
        }
        other => panic!("应为 ENABLE：{other:?}"),
    }

    // ID NIL / ID () / ID (键 值 ...)（RFC 2971 §3）。
    assert!(matches!(
        parse(b"A1 ID NIL\r\n").command(),
        Command::Id { fields: None }
    ));
    let parsed = parse(b"A1 ID ()\r\n");
    match parsed.command() {
        Command::Id {
            fields: Some(fields),
        } => assert!(fields.is_empty()),
        other => panic!("应为 ID：{other:?}"),
    }
    let parsed = parse(b"A1 ID (\"name\" \"rustmail\" \"version\" \"0.1\")\r\n");
    match parsed.command() {
        Command::Id {
            fields: Some(fields),
        } => {
            assert_eq!(fields.len(), 2);
            assert_eq!(text(&parsed, &fields[0].0), "name");
            assert_eq!(text(&parsed, &fields[0].1), "rustmail");
        }
        other => panic!("应为 ID：{other:?}"),
    }

    let parsed = parse(b"A1 COMPRESS DEFLATE\r\n");
    match parsed.command() {
        Command::Compress { algorithm } => assert_eq!(text(&parsed, algorithm), "DEFLATE"),
        other => panic!("应为 COMPRESS：{other:?}"),
    }
}

#[test]
fn literal_plus_is_accepted_when_negotiated() {
    let parsed = parse_with(b"A1 APPEND INBOX {5+}\r\nhello\r\n", &config_literal_plus());
    match parsed.command() {
        Command::Append { message, .. } => assert_eq!(text(&parsed, message), "hello"),
        other => panic!("应为 APPEND：{other:?}"),
    }

    // 多个 `{n+}` 字面量共存。
    let parsed = parse_with(
        b"A1 LOGIN {5+}\r\nadmin {6+}\r\npasswd\r\n",
        &config_literal_plus(),
    );
    match parsed.command() {
        Command::Login { user, password } => {
            assert_eq!(text(&parsed, user), "admin");
            assert_eq!(text(&parsed, password), "passwd");
        }
        other => panic!("应为 LOGIN：{other:?}"),
    }

    // 未协商时必须 BAD（见 limits 测试的错误断言）。
    assert_eq!(
        parse_err(b"A1 APPEND INBOX {5+}\r\nhello\r\n"),
        rustmail_imap::ParseError::LiteralPlusNotAllowed
    );
}

#[test]
fn mailbox_bytes_are_preserved_verbatim() {
    // A8/A9：INBOX 大小写与 modified UTF-7 原样保留，AString 不做任何解码。
    let parsed = parse(b"A1 SELECT iNbOx\r\n");
    match parsed.command() {
        Command::Select { mailbox, .. } => {
            assert_eq!(span_bytes(&parsed, mailbox), b"iNbOx".to_vec());
        }
        other => panic!("应为 SELECT：{other:?}"),
    }

    let parsed = parse(b"A1 SELECT &AOk-t&AOk-\r\n");
    match parsed.command() {
        Command::Select { mailbox, .. } => {
            assert_eq!(span_bytes(&parsed, mailbox), b"&AOk-t&AOk-".to_vec());
        }
        other => panic!("应为 SELECT：{other:?}"),
    }

    // 引号字符串内的转义在语义读取时展开，但原始 span 保真。
    let parsed = parse(b"A1 LOGIN \"a\\\"b\" \"c\\\\d\"\r\n");
    match parsed.command() {
        Command::Login { user, password } => {
            assert_eq!(text(&parsed, user), "a\"b");
            assert_eq!(text(&parsed, password), "c\\d");
            assert_eq!(span_bytes(&parsed, user), b"a\\\"b".to_vec());
            assert_eq!(span_bytes(&parsed, password), b"c\\\\d".to_vec());
        }
        other => panic!("应为 LOGIN：{other:?}"),
    }
}

#[test]
fn idle_is_a_command_but_done_is_not() {
    // IDLE 本体是合法命令，且不接受参数。
    assert!(matches!(parse(b"A1 IDLE\r\n").command(), Command::Idle));
    assert_eq!(
        parse_err(b"A1 IDLE extra\r\n"),
        rustmail_imap::ParseError::UnexpectedArguments
    );

    // `DONE` 是 IDLE 子协议里的裸行，不是命令：解析层必须拒绝，
    // 由会话层在 IDLE 状态下单独识别（RFC 2177 §3、imap-extensions.md §2.4.4）。
    // 单独一行 `DONE` 会被当成"只有 tag、没有命令名"的行 → MissingCommand。
    assert_eq!(
        parse_err(b"DONE\r\n"),
        rustmail_imap::ParseError::MissingCommand
    );
    assert_eq!(
        parse_err(b"done\r\n"),
        rustmail_imap::ParseError::MissingCommand
    );

    // 空行也不是 DONE 的替代品（A17）。
    assert_eq!(parse_err(b"\r\n"), rustmail_imap::ParseError::EmptyLine);

    // IDLE 之后紧跟 DONE：单命令解析必须拒绝多余字节，由会话层切到子协议解析。
    assert_eq!(
        parse_err(b"A1 IDLE\r\nDONE\r\n"),
        rustmail_imap::ParseError::TrailingData { len: 6 }
    );
}
