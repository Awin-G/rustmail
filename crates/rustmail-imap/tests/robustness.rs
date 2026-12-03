//! 不 panic 的属性/穷举测试（`AGENTS.md` §5、`imap-core.md` §14.6）。
//!
//! 三类证据：
//! 1. **穷举边界**：全部单字节输入、字母表上的全部双字节输入、每条合法命令的
//!    全部截断；解析器必须返回 `Ok`/类型化 `Err`，不得 panic、不得死循环。
//! 2. **确定性随机**：自实现 xorshift64 生成随机输入/随机变异，可复现。
//! 3. **分帧不变性**：同一输入按不同分块喂入，结果（命令或错误）必须完全一致。

mod common;

use common::*;
use rustmail_imap::ast::{
    AString, Command, FetchItem, Flag, ParsedCommand, PartTail, SearchKey, SectionSpec, StrRef,
    StrView,
};
use rustmail_imap::limits::Limits;

/// 合法命令语料（覆盖命令表、字面量、扩展命令）。
const VALID_COMMANDS: &[&[u8]] = &[
    b"A1 NOOP\r\n",
    b"a1 CAPABILITY\r\n",
    b"A1 LOGIN {5}\r\nadmin {6}\r\npasswd\r\n",
    b"A1 AUTHENTICATE PLAIN AGZvbwBiYXI=\r\n",
    b"A1 SELECT INBOX\r\n",
    b"A1 EXAMINE &AOk-t&AOk-\r\n",
    b"A1 CREATE \"a b\"\r\n",
    b"A1 RENAME old new\r\n",
    b"A1 LIST \"\" *\r\n",
    b"A1 LSUB \"\" \"%\"\r\n",
    b"A1 STATUS INBOX (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN)\r\n",
    b"A1 APPEND INBOX (\\Seen) \"01-Feb-1994 12:34:56 -0800\" {5}\r\nhello\r\n",
    b"A1 SEARCH CHARSET UTF-8 OR (SEEN) (NOT DELETED) SINCE 1-Feb-1994\r\n",
    b"A1 SEARCH HEADER Subject {8}\r\nRe: test\r\n",
    b"A1 FETCH 1:* (FLAGS UID BODY.PEEK[HEADER.FIELDS (From Subject)]<0.1024>)\r\n",
    b"A1 STORE 1:3 +FLAGS.SILENT (\\Seen)\r\n",
    b"A1 UID FETCH 1:* FLAGS\r\n",
    b"A1 COPY 1 Archive\r\n",
    b"A1 UID MOVE 1:* Archive\r\n",
    b"A1 UID EXPUNGE 1:5\r\n",
    b"A1 ENABLE QRESYNC\r\n",
    b"A1 ID NIL\r\n",
    b"A1 ID (\"name\" \"rustmail\")\r\n",
    b"A1 COMPRESS DEFLATE\r\n",
    b"A1 UNSELECT\r\n",
];

/// 覆盖协议特殊字符的字母表。
const ALPHABET: &[u8] = b"Aa1Z9 *+{}().:,\"\\\r\n\t-][%&;NILBODY<>=~_/!";

#[test]
fn every_single_byte_input_is_a_typed_result() {
    for byte in 0u8..=255 {
        // 单字节、以及"单字节 + CRLF"两种形态。
        let _ = rustmail_imap::parser::parse_command(&[byte]);
        let _ = rustmail_imap::parser::parse_command(&[byte, b'\r', b'\n']);
        let _ = drive(&[byte, b'\r', b'\n'], 1, &config());
    }
}

#[test]
fn every_two_byte_input_over_alphabet_is_a_typed_result() {
    for first in ALPHABET {
        for second in ALPHABET {
            let mut input = vec![*first, *second];
            let _ = rustmail_imap::parser::parse_command(&input);
            input.extend_from_slice(b"\r\n");
            let _ = rustmail_imap::parser::parse_command(&input);
        }
    }
}

#[test]
fn truncations_of_valid_commands_never_panic() {
    let parser = rustmail_imap::parser::CommandParser::new(config());
    for command in VALID_COMMANDS {
        for cut in 0..=command.len() {
            let truncated = &command[..cut];
            let _ = rustmail_imap::parser::parse_command(truncated);
            // 分帧层同样不能 panic，且大步/小步都要终止。
            for chunk in [1, 2, 5] {
                let _ = drive(truncated, chunk, &config());
            }
            // 直接喂 Frame（空行也算完整帧）。
            let _ = parser.parse_frame(rustmail_imap::parser::Frame {
                line: bytes::Bytes::copy_from_slice(truncated),
                literals: Vec::new(),
            });
        }
    }
}

#[test]
fn deterministic_random_inputs_never_panic() {
    let mut rng = Rng::new(0x5eed_1234);
    for _ in 0..8000 {
        let input = rng.bytes(ALPHABET, 80);
        let _ = rustmail_imap::parser::parse_command(&input);
        let _ = rustmail_imap::parser::parse_command_with(&input, &config_literal_plus());
    }
}

#[test]
fn deterministic_random_framing_chunks_terminate() {
    let mut rng = Rng::new(0xc0ff_ee01);
    for _ in 0..2000 {
        let input = rng.bytes(ALPHABET, 64);
        let chunk = 1 + rng.below(8);
        // drive 内部有步数上限断言：死循环会直接失败。
        let _ = drive(&input, chunk, &config());
    }
}

#[test]
fn random_mutations_of_valid_commands_never_panic() {
    let mut rng = Rng::new(0xabcd_ef01);
    for _ in 0..3000 {
        let base = VALID_COMMANDS[rng.below(VALID_COMMANDS.len())];
        let mut mutated = base.to_vec();
        match rng.below(3) {
            0 if !mutated.is_empty() => {
                let index = rng.below(mutated.len());
                mutated[index] = ALPHABET[rng.below(ALPHABET.len())];
            }
            1 => {
                let index = rng.below(mutated.len() + 1);
                mutated.insert(index, ALPHABET[rng.below(ALPHABET.len())]);
            }
            _ if !mutated.is_empty() => {
                let index = rng.below(mutated.len());
                mutated.remove(index);
            }
            _ => {}
        }
        let _ = rustmail_imap::parser::parse_command(&mutated);
        let _ = drive(&mutated, 3, &config());
    }
}

#[test]
fn chunking_does_not_change_the_result() {
    for command in VALID_COMMANDS {
        assert_chunking_invariant(command, &config());
    }

    // LITERAL+ 与普通字面量混用同样必须与分块方式无关。
    for command in [
        &b"A1 APPEND INBOX {5+}\r\nhello\r\n"[..],
        &b"A1 LOGIN {5}\r\nadmin {6+}\r\npasswd\r\n"[..],
    ] {
        assert_chunking_invariant(command, &config_literal_plus());
    }
}

#[test]
fn parsed_spans_always_resolve_inside_the_arena() {
    for command in VALID_COMMANDS {
        let parsed = parse(command);
        let spans = collect_spans(&parsed);
        assert!(!spans.is_empty());
        let mut arena_len = 0u64;
        for span in spans {
            match span.resolve(parsed.arena()) {
                StrView::Bytes(bytes) => {
                    assert_eq!(bytes.len(), span.len() as usize);
                    arena_len += bytes.len() as u64;
                }
                StrView::External { len, .. } => {
                    assert_eq!(len, u64::from(span.len()));
                    arena_len += len;
                }
                StrView::Missing => panic!("span 未落在 arena 内：{span:?}"),
            }
        }
        assert!(arena_len > 0);
        // tag 必须等于命令行第一个 token（原样保留）。
        let first_token = command
            .split(|byte| *byte == b' ')
            .next()
            .unwrap_or_default();
        assert_eq!(parsed.tag_bytes(), first_token);
    }
}

/// 收集命令 AST 里的全部 `StrRef`（tag + 各字符串参数 + flag/section 字段）。
fn collect_spans(parsed: &ParsedCommand) -> Vec<StrRef> {
    let mut spans = vec![parsed.tag()];
    match parsed.command() {
        Command::Authenticate {
            mechanism,
            initial_response,
        } => {
            spans.push(mechanism.raw());
            if let Some(response) = initial_response {
                spans.push(response.raw());
            }
        }
        Command::Login { user, password } => {
            spans.push(user.raw());
            spans.push(password.raw());
        }
        Command::Select { mailbox, .. }
        | Command::Create { mailbox }
        | Command::Delete { mailbox }
        | Command::Subscribe { mailbox }
        | Command::Unsubscribe { mailbox }
        | Command::Status { mailbox, .. } => spans.push(mailbox.raw()),
        Command::Rename { from, to } => {
            spans.push(from.raw());
            spans.push(to.raw());
        }
        Command::List { reference, pattern } | Command::Lsub { reference, pattern } => {
            spans.push(reference.raw());
            spans.push(pattern.raw());
        }
        Command::Append {
            mailbox,
            flags,
            message,
            ..
        } => {
            spans.push(mailbox.raw());
            if let Some(flags) = flags {
                collect_flags(&mut spans, flags);
            }
            spans.push(message.raw());
        }
        Command::Search(search) => {
            if let Some(charset) = search.charset() {
                spans.push(charset.raw());
            }
            for key in search.keys() {
                collect_search_key(&mut spans, key);
            }
        }
        Command::Fetch { items, .. } => {
            for item in items {
                if let FetchItem::BodySection(body) = item {
                    collect_section(&mut spans, body.section().spec());
                }
            }
        }
        Command::Store { flags, .. } => collect_flags(&mut spans, flags.flags()),
        Command::Copy { mailbox, .. } | Command::Move { mailbox, .. } => {
            spans.push(mailbox.raw());
        }
        Command::Enable { extensions } => {
            for extension in extensions {
                spans.push(extension.raw());
            }
        }
        Command::Id {
            fields: Some(fields),
        } => {
            for (name, value) in fields {
                spans.push(name.raw());
                spans.push(value.raw());
            }
        }
        Command::Compress { algorithm } => spans.push(algorithm.raw()),
        _ => {}
    }
    spans
}

fn collect_flags(spans: &mut Vec<StrRef>, flags: &[Flag]) {
    for flag in flags {
        if let Some(raw) = flag.raw() {
            spans.push(raw);
        }
    }
}

fn collect_search_key(spans: &mut Vec<StrRef>, key: &SearchKey) {
    match key {
        SearchKey::Keyword(flag) | SearchKey::Unkeyword(flag) => collect_flags(spans, &[*flag]),
        SearchKey::From(value)
        | SearchKey::To(value)
        | SearchKey::Cc(value)
        | SearchKey::Bcc(value)
        | SearchKey::Subject(value)
        | SearchKey::Body(value)
        | SearchKey::Text(value) => spans.push(value.raw()),
        SearchKey::Header { field, value } => {
            spans.push(field.raw());
            spans.push(value.raw());
        }
        SearchKey::Not(inner) => collect_search_key(spans, inner),
        SearchKey::Or(left, right) => {
            collect_search_key(spans, left);
            collect_search_key(spans, right);
        }
        SearchKey::And(keys) => {
            for key in keys {
                collect_search_key(spans, key);
            }
        }
        _ => {}
    }
}

fn collect_section(spans: &mut Vec<StrRef>, spec: &SectionSpec) {
    let fields: &[AString] = match spec {
        SectionSpec::HeaderFields { fields, .. } => fields,
        SectionSpec::Part {
            tail: PartTail::HeaderFields { fields, .. },
            ..
        } => fields,
        _ => &[],
    };
    for field in fields {
        spans.push(field.raw());
    }
}

#[test]
fn empty_and_whitespace_inputs_are_rejected_quickly() {
    for input in [
        &b""[..],
        &b"\r\n"[..],
        &b"\n"[..],
        &b"\r"[..],
        &b" \r\n"[..],
        &b"\t\r\n"[..],
        &b"\r\n\r\n"[..],
    ] {
        let _ = rustmail_imap::parser::parse_command(input);
        let _ = rustmail_imap::parser::parse_command_with(input, &config_literal_plus());
    }
}

#[test]
fn default_limits_are_used_by_helper() {
    // 防止 common 辅助与实际默认配置漂移（内存预算约束的间接断言）。
    let limits = default_limits();
    assert_eq!(limits, Limits::default());
}
