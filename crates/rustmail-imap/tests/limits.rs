//! 资源上限、错误分类与内存预算用例（`imap-core.md` §13 / §4.5 A17）。
//!
//! 这些测试同时是"超限输入不 panic、先校验后分配"的证据：超限用例只喂**头部**
//! 或者构造刚好越界的输入，并断言类型化错误与应答类别。

mod common;

use bytes::Bytes;
use common::*;
use rustmail_imap::ast::{Command, StrView};
use rustmail_imap::limits::{
    INLINE_LITERAL_PREALLOC, Limits, MAX_MESSAGE_SIZE, PRE_AUTH_LITERAL_MAX, READ_BUFFER_INITIAL,
    READ_BUFFER_MAX,
};
use rustmail_imap::parser::{
    CommandParser, Frame, Framing, FramingEvent, LiteralFragment, ParserConfig,
};
use rustmail_imap::{ErrorClass, ParseError};

fn limits_with(mut mutate: impl FnMut(&mut Limits)) -> Limits {
    let mut limits = Limits::default();
    mutate(&mut limits);
    limits
}

#[test]
fn error_class_mapping_is_protocol_ready() {
    assert_eq!(parse_err(b"A1 NOOP extra\r\n").class(), ErrorClass::Bad);
    assert!(parse_err(b"A1 NOOP extra\r\n").requires_disconnect());

    let tag_too_long = parse_err(&tag_too_long_input(65));
    assert_eq!(tag_too_long.class(), ErrorClass::BadKeepAlive);
    assert!(!tag_too_long.requires_disconnect());

    let too_big = parse_err(b"A1 APPEND INBOX {52432897}\r\n");
    assert_eq!(too_big.class(), ErrorClass::NoTooBig);
    assert_eq!(too_big.response_code(), Some("TOOBIG"));
    assert!(too_big.requires_disconnect());
}

#[test]
fn line_length_limit_is_8192() {
    // 命令行文本（不含 CRLF）8192 字节仍合法。
    let mut exact = b"A1 CREATE ".to_vec();
    exact.extend(std::iter::repeat_n(b'a', 8192 - 10));
    exact.extend_from_slice(b"\r\n");
    assert!(parse(&exact).command().name() == "CREATE");

    // 8193 字节 → BAD + 断开（不静默截断）。
    let mut oversized = b"A1 CREATE ".to_vec();
    oversized.extend(std::iter::repeat_n(b'a', 8193 - 10));
    oversized.extend_from_slice(b"\r\n");
    assert_eq!(
        parse_err(&oversized),
        ParseError::LineTooLong {
            len: 8193,
            limit: 8192,
        }
    );
}

#[test]
fn tag_length_limit_is_64() {
    parse(&tag_too_long_input(64));
    assert_eq!(
        parse_err(&tag_too_long_input(65)),
        ParseError::TagTooLong { len: 65, limit: 64 }
    );
}

fn tag_too_long_input(tag_len: usize) -> Vec<u8> {
    let mut input = vec![b'a'; tag_len];
    input.extend_from_slice(b" NOOP\r\n");
    input
}

#[test]
fn sequence_set_entry_limit_is_1024() {
    let mut ok = b"A1 FETCH ".to_vec();
    for index in 0..1024 {
        if index > 0 {
            ok.push(b',');
        }
        ok.push(b'1');
    }
    ok.extend_from_slice(b" FLAGS\r\n");
    assert!(matches!(parse(&ok).command(), Command::Fetch { .. }));

    let mut too_many = b"A1 FETCH ".to_vec();
    for index in 0..1025 {
        if index > 0 {
            too_many.push(b',');
        }
        too_many.push(b'1');
    }
    too_many.extend_from_slice(b" FLAGS\r\n");
    assert_eq!(
        parse_err(&too_many),
        ParseError::SequenceSetTooManyEntries { limit: 1024 }
    );
}

#[test]
fn search_key_limit_is_512() {
    let mut input = b"A1 SEARCH ".to_vec();
    for _ in 0..512 {
        input.extend_from_slice(b"ALL ");
    }
    input.truncate(input.len() - 1);
    input.extend_from_slice(b"\r\n");
    assert!(matches!(parse(&input).command(), Command::Search(_)));

    let mut too_many = b"A1 SEARCH ".to_vec();
    for _ in 0..513 {
        too_many.extend_from_slice(b"ALL ");
    }
    too_many.truncate(too_many.len() - 1);
    too_many.extend_from_slice(b"\r\n");
    assert_eq!(
        parse_err(&too_many),
        ParseError::TooManySearchKeys { limit: 512 }
    );
}

#[test]
fn bracket_depth_limit_is_8() {
    let mut nested = b"A1 SEARCH ".to_vec();
    nested.extend(std::iter::repeat_n(b'(', 9));
    nested.extend_from_slice(b"ALL");
    nested.extend(std::iter::repeat_n(b')', 9));
    nested.extend_from_slice(b"\r\n");
    assert_eq!(
        parse_err(&nested),
        ParseError::BracketDepthExceeded { limit: 8 }
    );

    let mut ok = b"A1 SEARCH ".to_vec();
    ok.extend(std::iter::repeat_n(b'(', 8));
    ok.extend_from_slice(b"ALL");
    ok.extend(std::iter::repeat_n(b')', 8));
    ok.extend_from_slice(b"\r\n");
    assert!(matches!(parse(&ok).command(), Command::Search(_)));
}

#[test]
fn search_recursion_limit_is_16() {
    let mut input = b"A1 SEARCH ".to_vec();
    for _ in 0..17 {
        input.extend_from_slice(b"NOT ");
    }
    input.extend_from_slice(b"ALL\r\n");
    assert_eq!(
        parse_err(&input),
        ParseError::SearchRecursionExceeded { limit: 16 }
    );

    let mut ok = b"A1 SEARCH ".to_vec();
    for _ in 0..16 {
        ok.extend_from_slice(b"NOT ");
    }
    ok.extend_from_slice(b"ALL\r\n");
    assert!(matches!(parse(&ok).command(), Command::Search(_)));
}

#[test]
fn list_pattern_limit_is_1024() {
    let mut pattern = b"A1 LIST \"\" \"".to_vec();
    pattern.extend(std::iter::repeat_n(b'a', 1024));
    pattern.extend_from_slice(b"\"\r\n");
    assert!(matches!(parse(&pattern).command(), Command::List { .. }));

    let mut too_long = b"A1 LIST \"\" \"".to_vec();
    too_long.extend(std::iter::repeat_n(b'a', 1025));
    too_long.extend_from_slice(b"\"\r\n");
    assert_eq!(
        parse_err(&too_long),
        ParseError::PatternTooLong { limit: 1024 }
    );
}

#[test]
fn literal_size_is_checked_before_reading_data() {
    // 只给字面量头、不给数据：还在"比较上限"阶段就必须失败，且不分配内存。
    let input = b"A1 APPEND INBOX {52432897}\r\n";
    assert_eq!(
        parse_err(input),
        ParseError::LiteralTooBig {
            len: 52432897,
            limit: MAX_MESSAGE_SIZE + 4096,
        }
    );

    // 巨长数字（100 位）同样不能触发分配/溢出，而是 LiteralTooBig。
    let mut huge = b"A1 APPEND INBOX {".to_vec();
    huge.extend(std::iter::repeat_n(b'9', 100));
    huge.extend_from_slice(b"}\r\n");
    assert!(matches!(parse_err(&huge), ParseError::LiteralTooBig { .. }));

    // 上层网络层同样应该在分帧阶段就拒绝，并且缓冲区没有膨胀。
    let mut framing = Framing::new(Limits::default());
    let mut buffer = bytes::BytesMut::from(input.as_slice());
    let error = framing.advance(&mut buffer).expect_err("应超限");
    assert!(matches!(error, ParseError::LiteralTooBig { .. }));
    assert!(framing.buffered_bytes() < 128);
}

#[test]
fn literal_plus_requires_negotiation() {
    assert_eq!(
        parse_err(b"A1 APPEND INBOX {5+}\r\nhello\r\n"),
        ParseError::LiteralPlusNotAllowed
    );
    let parsed = parse_with(b"A1 APPEND INBOX {5+}\r\nhello\r\n", &config_literal_plus());
    assert!(matches!(parsed.command(), Command::Append { .. }));
}

#[test]
fn literal8_is_rejected_without_binary_extension() {
    assert_eq!(
        parse_err(b"A1 APPEND INBOX ~{5}\r\nhello\r\n"),
        ParseError::Literal8NotAllowed
    );
}

#[test]
fn inline_literal_budget_is_enforced() {
    let limits = limits_with(|limits| {
        limits.max_inline_literal_len = 8;
        limits.max_inline_literal_total = 8;
    });
    let config = ParserConfig::new(limits);

    // 9 字节 > 单字面量内联阈值，且没有外置 sink → 类型化 BAD。
    assert_eq!(
        parse_err_with(b"A1 APPEND INBOX {9}\r\n123456789\r\n", &config),
        ParseError::InlineLiteralBudgetExceeded { limit: 8 }
    );

    // 8 字节刚好内联成功。
    let parsed = parse_with(b"A1 APPEND INBOX {8}\r\n12345678\r\n", &config);
    assert!(matches!(parsed.command(), Command::Append { .. }));
}

/// B-1：未认证阶段的大字面量必须在**分配缓冲之前**被拒绝，且预分配有界。
#[test]
fn pre_auth_literal_is_rejected_before_allocation() {
    // 声明 1 MiB、一个字节都不发：旧实现会先发 continuation 再 with_capacity(1 MiB)。
    let mut framing = Framing::new(Limits::default());
    framing.set_literal_plus(true);
    let mut buffer = bytes::BytesMut::from(&b"A1 LOGIN {1048576+}\r\n"[..]);
    let error = framing
        .advance(&mut buffer)
        .expect_err("未认证大字面量必须被拒绝");
    assert_eq!(
        error,
        ParseError::LiteralRejected {
            len: 1048576,
            limit: PRE_AUTH_LITERAL_MAX as u64,
        }
    );
    // 拒绝发生在分配之前：只留了很小的命令行缓冲。
    assert!(
        framing.buffered_capacity() <= INLINE_LITERAL_PREALLOC,
        "未认证拒绝不得预分配字面量缓冲: {}",
        framing.buffered_capacity()
    );

    // 认证后同样的声明长度允许进入字面量状态，但预分配仍只有 4 KiB。
    let mut framing = Framing::new(Limits::default());
    framing.set_literal_plus(true);
    framing.set_authenticated(true);
    let mut buffer = bytes::BytesMut::from(&b"A1 APPEND INBOX {65536}\r\n"[..]);
    match framing.advance(&mut buffer).expect("认证后应进入字面量") {
        FramingEvent::Continuation { len } => assert_eq!(len, 65536),
        other => panic!("期望 continuation，实际 {other:?}"),
    }
    assert!(
        framing.buffered_capacity() < 8192,
        "预分配必须按 INLINE_LITERAL_PREALLOC 起步而不是按声明长度: {}",
        framing.buffered_capacity()
    );
}

/// 未认证阶段只放行 8 KiB 以内的小字面量（LOGIN 用），刚好 8 KiB 仍可用。
#[test]
fn pre_auth_literal_cap_is_8_kib() {
    let mut framing = Framing::new(Limits::default());
    framing.set_literal_plus(true);
    let mut buffer = bytes::BytesMut::from(&b"A1 LOGIN {8193+}\r\n"[..]);
    assert!(matches!(
        framing.advance(&mut buffer),
        Err(ParseError::LiteralRejected { .. })
    ));

    let mut framing = Framing::new(Limits::default());
    framing.set_literal_plus(true);
    let mut buffer = bytes::BytesMut::from(&b"A1 LOGIN {8192+}\r\n"[..]);
    assert!(matches!(
        framing.advance(&mut buffer).expect("8 KiB 应放行"),
        FramingEvent::NeedMore { want: 8192 }
    ));
}

/// 审计 PoC 的 64 连接形态：每条连接都声明 1 MiB 但一个字节都不发，
/// 总分配必须仍然可以忽略（旧实现 ≈64 MiB）。
#[test]
fn sixty_four_pre_auth_large_literals_allocate_nothing() {
    let mut total_capacity = 0usize;
    for _ in 0..64 {
        let mut framing = Framing::new(Limits::default());
        framing.set_literal_plus(true);
        let mut buffer = bytes::BytesMut::from(&b"A1 LOGIN {1048576+}\r\n"[..]);
        assert!(matches!(
            framing.advance(&mut buffer),
            Err(ParseError::LiteralRejected { .. })
        ));
        total_capacity += framing.buffered_capacity();
    }
    assert!(
        total_capacity < 64 * 1024,
        "64 条未认证连接不得为字面量预分配内存（审计 PoC 旧值 ≈64 MiB）: {total_capacity} 字节"
    );
}

/// B-2：外置 sink 的预检拒绝必须发生在写入任何字节之前。
#[test]
fn spill_sink_check_rejects_before_any_write() {
    let limits = limits_with(|limits| {
        limits.max_inline_literal_len = 8;
        limits.max_inline_literal_total = 8;
    });
    let mut framing = Framing::new(limits);
    framing.set_literal_plus(true);
    framing.set_authenticated(true);
    let (sink, writes) = RejectingSink::new(1234);
    framing.set_spill_sink(Box::new(sink));

    let mut buffer = bytes::BytesMut::from(&b"A1 APPEND INBOX {1000+}\r\n"[..]);
    assert_eq!(
        framing.advance(&mut buffer).err(),
        Some(ParseError::LiteralRejected {
            len: 1000,
            limit: 1234,
        })
    );
    assert_eq!(
        *writes.lock().expect("测试锁不中毒"),
        0,
        "预检拒绝必须发生在写入/落盘之前"
    );
}

#[test]
fn literal_length_mismatch_between_frame_and_parser_is_detected() {
    // 手工构造不一致的 Frame（真实分帧不会产生）：解析器必须拒绝而不是 panic。
    let frame = Frame {
        line: Bytes::from_static(b"A1 LOGIN {6}"),
        literals: vec![LiteralFragment::Inline(Bytes::from_static(b"admin"))],
    };
    let parser = CommandParser::new(ParserConfig::default());
    assert_eq!(
        parser.parse_frame(frame).unwrap_err(),
        ParseError::LiteralMismatch
    );
}

#[test]
fn malformed_inputs_are_typed_errors() {
    // 行结束符（RFC 3501 §2.1）。
    assert_eq!(parse_err(b"A1 NOOP\n"), ParseError::BareLf);
    assert_eq!(parse_err(b"A1 NOOP\rX"), ParseError::BareCr);

    // tag / 命令名。
    assert_eq!(parse_err(b" NOOP\r\n"), ParseError::MissingTag);
    assert_eq!(parse_err(b"A1\r\n"), ParseError::MissingCommand);
    assert!(matches!(
        parse_err(b"a(b NOOP\r\n"),
        ParseError::InvalidTag { .. }
    ));

    // 参数数量。
    assert_eq!(
        parse_err(b"A1 NOOP extra\r\n"),
        ParseError::UnexpectedArguments
    );
    assert_eq!(parse_err(b"A1 LOGIN user\r\n"), ParseError::MissingArgument);
    assert_eq!(parse_err(b"A1 SEARCH\r\n"), ParseError::MissingArgument);
    assert_eq!(
        parse_err(b"A1 SEARCH CHARSET UTF-8\r\n"),
        ParseError::MissingArgument
    );
    assert_eq!(
        parse_err(b"A1 APPEND INBOX\r\n"),
        ParseError::MissingArgument
    );
    assert_eq!(parse_err(b"A1 ENABLE\r\n"), ParseError::MissingArgument);
    assert_eq!(
        parse_err(b"A1 COMPRESS DEFLATE EXTRA\r\n"),
        ParseError::UnexpectedArguments
    );

    // 输入不完整 / 有多余命令。
    assert_eq!(parse_err(b"A1 NOOP"), ParseError::UnexpectedEndOfInput);
    assert_eq!(
        parse_err(b"A1 APPEND INBOX {5}\r\n"),
        ParseError::UnexpectedEndOfInput
    );
    assert_eq!(
        parse_err(b"A1 NOOP\r\nA2 NOOP\r\n"),
        ParseError::TrailingData { len: 9 }
    );

    // MULTIAPPEND 未实现：第二个 literal 成为尾部参数（P1 扩展，M1 明确拒绝）。
    assert_eq!(
        parse_err(b"A1 APPEND INBOX {5}\r\nhello {5}\r\nworld\r\n"),
        ParseError::TrailingArguments
    );

    // 引号字符串。
    assert_eq!(
        parse_err(b"A1 CREATE \"abc\r\n"),
        ParseError::UnterminatedQuoted
    );

    // FETCH / STATUS / STORE 语义项。
    assert_eq!(
        parse_err(b"A1 FETCH 1 FOO\r\n"),
        ParseError::InvalidFetchItem
    );
    assert_eq!(
        parse_err(b"A1 FETCH 1 (ALL FLAGS)\r\n"),
        ParseError::MacroMixedWithItems
    );
    assert_eq!(
        parse_err(b"A1 FETCH 1 FLAGS[]\r\n"),
        ParseError::InvalidFetchItem
    );
    assert_eq!(
        parse_err(b"A1 FETCH 1 BODY[HEADER.FIELDS ()]\r\n"),
        ParseError::InvalidSection
    );
    assert!(matches!(
        parse_err(b"A1 FETCH 1 BODY[HEADER.FIELDS NIL]\r\n"),
        ParseError::UnexpectedToken { .. }
    ));
    assert_eq!(
        parse_err(b"A1 STATUS INBOX (FOO)\r\n"),
        ParseError::InvalidStatusItem
    );
    assert_eq!(
        parse_err(b"A1 STORE 1 FOO (\\Seen)\r\n"),
        ParseError::InvalidStoreMode
    );

    // 数字与 sequence set。
    assert_eq!(
        parse_err(b"A1 FETCH 0 FLAGS\r\n"),
        ParseError::InvalidNumber
    );
    assert_eq!(
        parse_err(b"A1 FETCH 4294967296 FLAGS\r\n"),
        ParseError::NumberOverflow
    );
    assert_eq!(
        parse_err(b"A1 FETCH 1: FLAGS\r\n"),
        ParseError::InvalidSequenceSet
    );
    assert_eq!(
        parse_err(b"A1 FETCH , FLAGS\r\n"),
        ParseError::InvalidSequenceSet
    );

    // 日期 / INTERNALDATE。
    assert_eq!(
        parse_err(b"A1 SEARCH SINCE 32-Feb-1994\r\n"),
        ParseError::InvalidDate
    );
    assert_eq!(
        parse_err(b"A1 SEARCH SINCE 1-Foo-1994\r\n"),
        ParseError::InvalidDate
    );
    assert_eq!(
        parse_err(b"A1 APPEND INBOX \"32-Foo-1994 99:99:99 +9999\" {1}\r\nx\r\n"),
        ParseError::InvalidDateTime
    );

    // ID / UID。
    assert_eq!(parse_err(b"A1 ID FOO\r\n"), ParseError::InvalidIdParams);
    assert_eq!(
        parse_err(b"A1 UID IDLE\r\n"),
        ParseError::InvalidUidSubcommand
    );

    // 未加 tag 的 `*` 行 / continuation 行。
    assert_eq!(parse_err(b"* NOOP\r\n"), ParseError::UntaggedResponse);
    assert_eq!(parse_err(b"+ NOOP\r\n"), ParseError::UnexpectedContinuation);
}

#[test]
fn arena_holds_input_once_and_spans_are_zero_copy() {
    // 普通命令：arena 只有段 0（命令行），长度与命令行字节数一致。
    let parsed = parse(b"A1 SELECT INBOX\r\n");
    assert_eq!(parsed.arena().len(), 1);
    assert_eq!(parsed.arena().segment(0).map(|s| s.len()), Some(15));
    match parsed.command() {
        Command::Select { mailbox, .. } => {
            assert_eq!(parsed.str_bytes(mailbox), Some(&b"INBOX"[..]));
        }
        other => panic!("应为 SELECT：{other:?}"),
    }

    // 带内联字面量：arena = 命令行 + 字面量，各段长度精确等于原始字节。
    let mut input = b"A1 APPEND INBOX {100}\r\n".to_vec();
    let payload = vec![b'x'; 100];
    input.extend_from_slice(&payload);
    input.extend_from_slice(b"\r\n");
    let parsed = parse(&input);
    let line_len = b"A1 APPEND INBOX {100}".len() as u64;
    assert_eq!(parsed.arena().len(), 2);
    assert_eq!(parsed.arena().segment(0).map(|s| s.len()), Some(line_len));
    assert_eq!(parsed.arena().segment(1).map(|s| s.len()), Some(100));
    match parsed.command() {
        Command::Append { message, .. } => {
            assert_eq!(parsed.str_bytes(message), Some(payload.as_slice()));
        }
        other => panic!("应为 APPEND：{other:?}"),
    }

    // 外置字面量：AST 只保留 (sink, len) 占位，不持有内容。
    let limits = limits_with(|limits| {
        limits.max_inline_literal_len = 8;
        limits.max_inline_literal_total = 8;
    });
    let mut framing = Framing::new(limits.clone());
    framing.set_authenticated(true);
    let (sink, written) = VecSink::new(7);
    framing.set_spill_sink(Box::new(sink));
    let mut buffer = bytes::BytesMut::from(&b"A1 APPEND INBOX {1000}\r\n"[..]);
    match framing.advance(&mut buffer).expect("分帧") {
        FramingEvent::Continuation { len } => assert_eq!(len, 1000),
        other => panic!("同步字面量应要求 continuation：{other:?}"),
    }
    buffer.extend_from_slice(&vec![b'y'; 1000]);
    buffer.extend_from_slice(b"\r\n");
    let frame = loop {
        match framing.advance(&mut buffer).expect("分帧") {
            FramingEvent::NeedMore { .. } => panic!("数据已齐，不应再要字节"),
            FramingEvent::Continuation { .. } => continue,
            FramingEvent::Complete(frame) => break frame,
        }
    };
    assert_eq!(written.lock().expect("锁").len(), 1000);
    let parsed = CommandParser::new(ParserConfig::new(limits))
        .parse_frame(frame)
        .expect("解析");
    match parsed.command() {
        Command::Append { message, .. } => match message.resolve(parsed.arena()) {
            StrView::External { sink, len } => {
                assert_eq!(sink.get(), 7);
                assert_eq!(len, 1000);
            }
            other => panic!("应为外置占位：{other:?}"),
        },
        other => panic!("应为 APPEND：{other:?}"),
    }
}

#[test]
fn read_buffer_budget_constants_match_memory_plan() {
    // 解析器不分配读缓冲；这里固定契约，防止后续改动破坏 4 KiB → 64 KiB 的预算。
    assert_eq!(READ_BUFFER_INITIAL, 4096);
    assert_eq!(READ_BUFFER_MAX, 65536);

    // 分帧缓冲在命令完成后复位，不留整包缓冲。
    let mut framing = Framing::new(Limits::default());
    let mut buffer = bytes::BytesMut::from(&b"A1 NOOP\r\n"[..]);
    assert!(matches!(
        framing.advance(&mut buffer).expect("分帧"),
        FramingEvent::Complete(_)
    ));
    assert_eq!(framing.buffered_bytes(), 0);
}
