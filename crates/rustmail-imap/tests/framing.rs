//! 分帧状态机用例：跨字面量、跨批次、LITERAL+、外置 sink 与错误处置。
//!
//! 契约见 [`rustmail_imap::parser::Framing`] 文档：`Want` 表示"还差多少字节"，
//! 同步字面量先回 `Continuation`，字面量内容不参与行扫描。

mod common;

use bytes::{Bytes, BytesMut};
use common::*;
use rustmail_imap::ParseError;
use rustmail_imap::ast::StrView;
use rustmail_imap::limits::Limits;
use rustmail_imap::parser::{
    CommandParser, Frame, Framing, FramingEvent, LiteralFragment, ParserConfig,
};

fn feeding(input: &[u8]) -> (Framing, BytesMut) {
    (Framing::new(Limits::default()), BytesMut::from(input))
}

fn limits_with(mut mutate: impl FnMut(&mut Limits)) -> Limits {
    let mut limits = Limits::default();
    mutate(&mut limits);
    limits
}

fn expect_complete(framing: &mut Framing, buffer: &mut BytesMut) -> Frame {
    match framing.advance(buffer).expect("分帧应成功") {
        FramingEvent::Complete(frame) => frame,
        other => panic!("期望 Complete，实际 {other:?}"),
    }
}

#[test]
fn completes_a_simple_command() {
    let (mut framing, mut buffer) = feeding(b"A1 NOOP\r\n");
    let frame = expect_complete(&mut framing, &mut buffer);
    assert_eq!(frame.line, Bytes::from_static(b"A1 NOOP"));
    assert!(frame.literals.is_empty());
    assert!(buffer.is_empty());
    assert_eq!(frame.inline_bytes(), 0);
}

#[test]
fn byte_by_byte_feeding_produces_the_same_frame() {
    let input = b"A1 NOOP\r\n";
    let mut framing = Framing::new(Limits::default());
    let mut buffer = BytesMut::new();
    let mut completed = None;
    for (index, byte) in input.iter().enumerate() {
        buffer.extend_from_slice(&[*byte]);
        if let FramingEvent::Complete(frame) = framing.advance(&mut buffer).expect("分帧") {
            assert_eq!(index, input.len() - 1, "只应在最后一个字节完成");
            completed = Some(frame);
        }
    }
    assert_eq!(completed.expect("应有 Complete").line, &b"A1 NOOP"[..]);
}

#[test]
fn crlf_split_across_feeds_is_handled() {
    let mut framing = Framing::new(Limits::default());
    let mut buffer = BytesMut::from(&b"A1 NOOP\r"[..]);
    assert!(matches!(
        framing.advance(&mut buffer).expect("分帧"),
        FramingEvent::NeedMore { .. }
    ));
    buffer.extend_from_slice(b"\n");
    let frame = expect_complete(&mut framing, &mut buffer);
    assert_eq!(frame.line, &b"A1 NOOP"[..]);
}

#[test]
fn bare_lf_and_bare_cr_are_rejected() {
    let (mut framing, mut buffer) = feeding(b"A1 NOOP\n");
    assert_eq!(
        framing.advance(&mut buffer).erase_type(),
        Err(ParseError::BareLf)
    );

    let (mut framing, mut buffer) = feeding(b"A1 NOOP\rX");
    assert_eq!(
        framing.advance(&mut buffer).erase_type(),
        Err(ParseError::BareCr)
    );
}

#[test]
fn empty_line_is_still_a_frame() {
    let (mut framing, mut buffer) = feeding(b"\r\n");
    let frame = expect_complete(&mut framing, &mut buffer);
    assert!(frame.line.is_empty());
}

#[test]
fn sync_literal_requires_continuation_then_data() {
    let (mut framing, mut buffer) = feeding(b"A1 APPEND INBOX {5}\r\n");
    match framing.advance(&mut buffer).expect("分帧") {
        FramingEvent::Continuation { len } => assert_eq!(len, 5),
        other => panic!("期望 Continuation，实际 {other:?}"),
    }
    // 只给 3 字节：还需要 2 字节字面量数据。
    buffer.extend_from_slice(b"hel");
    match framing.advance(&mut buffer).expect("分帧") {
        FramingEvent::NeedMore { want } => assert_eq!(want, 2),
        other => panic!("期望 NeedMore，实际 {other:?}"),
    }
    buffer.extend_from_slice(b"lo\r\n");
    let frame = expect_complete(&mut framing, &mut buffer);
    assert_eq!(frame.line, &b"A1 APPEND INBOX {5}"[..]);
    assert_eq!(
        frame.literals,
        vec![LiteralFragment::Inline(Bytes::from_static(b"hello"))]
    );
}

#[test]
fn byte_by_byte_literal_feeding() {
    let input = b"A1 APPEND INBOX {5}\r\nhello\r\n";
    let mut framing = Framing::new(Limits::default());
    let mut buffer = BytesMut::new();
    let mut continuations = 0;
    let mut completed = None;
    for byte in input {
        buffer.extend_from_slice(&[*byte]);
        match framing.advance(&mut buffer).expect("分帧") {
            FramingEvent::Continuation { len } => {
                continuations += 1;
                assert_eq!(len, 5);
            }
            FramingEvent::Complete(frame) => completed = Some(frame),
            FramingEvent::NeedMore { .. } => {}
        }
    }
    assert_eq!(continuations, 1);
    let frame = completed.expect("应有 Complete");
    assert_eq!(
        frame.literals,
        vec![LiteralFragment::Inline(Bytes::from_static(b"hello"))]
    );
}

#[test]
fn literal_plus_skips_continuation() {
    let mut framing = Framing::new(Limits::default());
    framing.set_literal_plus(true);
    let mut buffer = BytesMut::from(&b"A1 APPEND INBOX {5+}\r\nhello\r\n"[..]);
    let frame = expect_complete(&mut framing, &mut buffer);
    assert_eq!(
        frame.literals,
        vec![LiteralFragment::Inline(Bytes::from_static(b"hello"))]
    );

    // 未协商时 `{n+}` 必须拒绝（RFC 2088 §3）。
    let (mut framing, mut buffer) = feeding(b"A1 APPEND INBOX {5+}\r\nhello\r\n");
    assert_eq!(
        framing.advance(&mut buffer).erase_type(),
        Err(ParseError::LiteralPlusNotAllowed)
    );
}

#[test]
fn multiple_literals_share_one_command_line() {
    let input = b"A1 LOGIN {5}\r\nadmin {6}\r\npasswd\r\n";
    let mut framing = Framing::new(Limits::default());
    let mut buffer = BytesMut::from(&input[..]);
    let mut continuations = Vec::new();
    let frame = loop {
        match framing.advance(&mut buffer).expect("分帧") {
            FramingEvent::Continuation { len } => continuations.push(len),
            FramingEvent::NeedMore { .. } => panic!("输入已给全，不应再要字节"),
            FramingEvent::Complete(frame) => break frame,
        }
    };
    assert_eq!(continuations, vec![5, 6]);
    assert_eq!(
        frame.literals,
        vec![
            LiteralFragment::Inline(Bytes::from_static(b"admin")),
            LiteralFragment::Inline(Bytes::from_static(b"passwd")),
        ]
    );
    assert_eq!(frame.literal_count(), 2);
    assert_eq!(frame.inline_bytes(), 11);
}

#[test]
fn literal_content_is_not_scanned_for_headers() {
    // 字面量内容 "{5}\r\n" 里的 `{` 与 CRLF 必须原样保留。
    let input = b"A1 SEARCH TEXT {5}\r\n{5}\r\n\r\n";
    let (mut framing, mut buffer) = feeding(input);
    let frame = loop {
        match framing.advance(&mut buffer).expect("分帧") {
            FramingEvent::Continuation { .. } => continue,
            FramingEvent::NeedMore { .. } => panic!("输入已给全"),
            FramingEvent::Complete(frame) => break frame,
        }
    };
    assert_eq!(frame.line, &b"A1 SEARCH TEXT {5}"[..]);
    assert_eq!(
        frame.literals,
        vec![LiteralFragment::Inline(Bytes::from_static(b"{5}\r\n"))]
    );
}

#[test]
fn zero_length_literal_completes_immediately_after_continuation() {
    let (mut framing, mut buffer) = feeding(b"A1 SEARCH TEXT {0}\r\n\r\n");
    match framing.advance(&mut buffer).expect("分帧") {
        FramingEvent::Continuation { len } => assert_eq!(len, 0),
        other => panic!("期望 Continuation，实际 {other:?}"),
    }
    let frame = expect_complete(&mut framing, &mut buffer);
    assert_eq!(frame.literals, vec![LiteralFragment::Inline(Bytes::new())]);
}

#[test]
fn partial_literal_header_across_feeds() {
    let mut framing = Framing::new(Limits::default());
    let mut buffer = BytesMut::from(&b"A1 APPEND INBOX {1"[..]);
    assert!(matches!(
        framing.advance(&mut buffer).expect("分帧"),
        FramingEvent::NeedMore { .. }
    ));
    buffer.extend_from_slice(b"0}\r\n0123456789\r\n");
    let frame = loop {
        match framing.advance(&mut buffer).expect("分帧") {
            FramingEvent::Continuation { len } => assert_eq!(len, 10),
            FramingEvent::NeedMore { .. } => panic!("输入已给全"),
            FramingEvent::Complete(frame) => break frame,
        }
    };
    assert_eq!(
        frame.literals,
        vec![LiteralFragment::Inline(Bytes::from_static(b"0123456789"))]
    );
}

#[test]
fn pipelined_commands_leave_the_next_command_in_buffer() {
    let mut framing = Framing::new(Limits::default());
    let mut buffer = BytesMut::from(&b"A1 NOOP\r\nA2 NOOP\r\n"[..]);
    let first = expect_complete(&mut framing, &mut buffer);
    assert_eq!(first.line, &b"A1 NOOP"[..]);
    assert_eq!(&buffer[..], &b"A2 NOOP\r\n"[..]);
    let second = expect_complete(&mut framing, &mut buffer);
    assert_eq!(second.line, &b"A2 NOOP"[..]);
    assert!(buffer.is_empty());
    assert!(matches!(
        framing.advance(&mut buffer).expect("分帧"),
        FramingEvent::NeedMore { .. }
    ));
}

#[test]
fn line_limit_is_enforced_while_buffering() {
    let mut framing = Framing::new(Limits::default());
    let mut buffer = BytesMut::new();
    buffer.resize(9000, b'a');
    assert_eq!(
        framing.advance(&mut buffer).erase_type(),
        Err(ParseError::LineTooLong {
            len: 9000,
            limit: 8192,
        })
    );
    // 超限不静默截断：缓冲仍在增长的那批数据没有被"吃掉"成合法命令。
    assert!(framing.buffered_bytes() <= 8192);
}

#[test]
fn oversized_literal_header_is_rejected_before_data() {
    let (mut framing, mut buffer) = feeding(b"A1 APPEND INBOX {52432897}\r\n");
    assert!(matches!(
        framing.advance(&mut buffer).erase_type(),
        Err(ParseError::LiteralTooBig { .. })
    ));
    assert!(framing.buffered_bytes() <= 64);
}

#[test]
fn spill_sink_streams_large_literal_without_buffering_it() {
    let limits = limits_with(|limits| {
        limits.max_inline_literal_len = 8;
        limits.max_inline_literal_total = 8;
    });
    let mut framing = Framing::new(limits.clone());
    // 外置 sink 只在认证后注册（审计 B-2）：这里模拟已认证的 APPEND。
    framing.set_authenticated(true);
    let (sink, written) = VecSink::new(7);
    framing.set_spill_sink(Box::new(sink));

    let line = b"A1 APPEND INBOX {1000}";
    let mut buffer = BytesMut::from(&b"A1 APPEND INBOX {1000}\r\n"[..]);
    match framing.advance(&mut buffer).expect("分帧") {
        FramingEvent::Continuation { len } => assert_eq!(len, 1000),
        other => panic!("期望 Continuation，实际 {other:?}"),
    }

    // 分块喂入 1000 字节：任何时刻缓冲都只有命令行长度，不攒整封邮件。
    let payload = vec![b'z'; 1000];
    for chunk in payload.chunks(64) {
        buffer.extend_from_slice(chunk);
        match framing.advance(&mut buffer).expect("分帧") {
            FramingEvent::NeedMore { .. } => {}
            other => panic!("流式阶段应为 NeedMore，实际 {other:?}"),
        }
        assert!(
            framing.buffered_bytes() <= line.len(),
            "外置字面量不得在内存里累积：{} > {}",
            framing.buffered_bytes(),
            line.len()
        );
    }
    buffer.extend_from_slice(b"\r\n");
    let frame = expect_complete(&mut framing, &mut buffer);
    assert_eq!(
        frame.literals,
        vec![LiteralFragment::External {
            sink: rustmail_imap::ast::SinkId::new(7),
            len: 1000,
        }]
    );
    assert_eq!(written.lock().expect("锁").len(), 1000);
    assert_eq!(&written.lock().expect("锁")[..], payload.as_slice());

    // 解析器把外置字面量当占位，不复制内容。
    let parsed = CommandParser::new(ParserConfig::new(limits))
        .parse_frame(frame)
        .expect("解析");
    match parsed.command() {
        rustmail_imap::ast::Command::Append { message, .. } => {
            assert!(matches!(
                message.resolve(parsed.arena()),
                StrView::External { len: 1000, .. }
            ));
        }
        other => panic!("应为 APPEND：{other:?}"),
    }
}

#[test]
fn sink_write_failure_is_typed() {
    let limits = limits_with(|limits| {
        limits.max_inline_literal_len = 0;
        limits.max_inline_literal_total = 0;
    });
    let mut framing = Framing::new(limits);
    framing.set_authenticated(true);
    framing.set_spill_sink(Box::new(FailingSink));
    let mut buffer = BytesMut::from(&b"A1 APPEND INBOX {5}\r\nhello\r\n"[..]);
    match framing.advance(&mut buffer).expect("应先要求 continuation") {
        FramingEvent::Continuation { len } => assert_eq!(len, 5),
        other => panic!("期望 Continuation，实际 {other:?}"),
    }
    assert!(matches!(
        framing.advance(&mut buffer).erase_type(),
        Err(ParseError::SinkWrite { .. })
    ));
}

#[test]
fn literal_header_at_eof_waits_instead_of_completing() {
    let (mut framing, mut buffer) = feeding(b"A1 APPEND INBOX {5}\r\n");
    assert!(matches!(
        framing.advance(&mut buffer).expect("分帧"),
        FramingEvent::Continuation { .. }
    ));
    // 客户端还没发字面量数据：需要 5 字节。
    assert!(matches!(
        framing.advance(&mut buffer).expect("分帧"),
        FramingEvent::NeedMore { want: 5 }
    ));
}

#[test]
fn framing_state_resets_between_commands() {
    let mut framing = Framing::new(Limits::default());
    let mut buffer = BytesMut::from(&b"A1 APPEND INBOX {2}\r\nhi\r\nA2 NOOP\r\n"[..]);
    let first = loop {
        match framing.advance(&mut buffer).expect("分帧") {
            FramingEvent::Continuation { .. } => continue,
            FramingEvent::NeedMore { .. } => panic!("输入已给全"),
            FramingEvent::Complete(frame) => break frame,
        }
    };
    assert_eq!(first.line, &b"A1 APPEND INBOX {2}"[..]);
    let second = expect_complete(&mut framing, &mut buffer);
    assert_eq!(second.line, &b"A2 NOOP"[..]);
    assert!(second.literals.is_empty());
    assert_eq!(framing.buffered_bytes(), 0);
}

/// 测试辅助：把 `ParseError` 从 `Result<FramingEvent, _>` 里取出，忽略成功值。
trait EraseType<T> {
    fn erase_type(self) -> Result<(), ParseError>;
}

impl<T> EraseType<T> for Result<T, ParseError> {
    fn erase_type(self) -> Result<(), ParseError> {
        self.map(|_| ())
    }
}

#[test]
fn pending_line_is_exposed_and_abandon_line_resets_it() {
    let mut framing = Framing::new(Limits::default());
    let mut buffer = BytesMut::from(&b"a1 NOOP"[..]);
    assert!(matches!(
        framing.advance(&mut buffer).expect("分帧"),
        FramingEvent::NeedMore { .. }
    ));
    // 网络层靠它回显 tag（`RFC 3501 §4.1`）。
    assert_eq!(framing.pending_line(), &b"a1 NOOP"[..]);
    // 放弃半行（会话层超长行丢弃后调用）→ 状态归零、不留残行。
    assert!(!framing.abandon_line(), "没有出现 `{{`，不应视为字面量风险");
    assert!(framing.pending_line().is_empty());
    // 重同步后从下一条命令重新开始（会话层已丢弃到 CRLF）。
    buffer.clear();
    buffer.extend_from_slice(b"a2 NOOP\r\n");
    let frame = expect_complete(&mut framing, &mut buffer);
    assert_eq!(frame.line, &b"a2 NOOP"[..]);
}

#[test]
fn abandoned_overlong_batch_still_reports_literal_risk() {
    // 超限批次整块被丢弃，但批次里的 `{` 必须被记下：否则会话层会把它
    // 丢弃到 CRLF 后继续，把可能跟随的字面量字节当成命令执行。
    let mut framing = Framing::new(Limits::default());
    let mut buffer = BytesMut::new();
    buffer.extend_from_slice(b"a1 APPEND INBOX ");
    buffer.resize(9000, b'a');
    buffer.extend_from_slice(b" {5}");
    assert!(matches!(
        framing.advance(&mut buffer).erase_type(),
        Err(ParseError::LineTooLong { .. })
    ));
    assert!(framing.abandon_line(), "丢弃的批次含 `{{`，必须报告风险");

    // 没有 `{` 的超长行：可以安全重同步。
    let mut framing = Framing::new(Limits::default());
    let mut buffer = BytesMut::new();
    buffer.resize(9000, b'a');
    assert!(matches!(
        framing.advance(&mut buffer).erase_type(),
        Err(ParseError::LineTooLong { .. })
    ));
    assert!(!framing.abandon_line());
}
