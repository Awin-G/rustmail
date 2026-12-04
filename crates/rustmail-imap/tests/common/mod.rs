//! 集成测试公共辅助：解析入口、字符串读取、分帧驱动、确定性伪随机数。
//!
//! 只做断言辅助，不隐藏被测逻辑：所有断言仍直接对着公开解析 API。

#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use bytes::BytesMut;
use rustmail_imap::ast::{AString, ParsedCommand, SinkId};
use rustmail_imap::error::ParseError;
use rustmail_imap::limits::Limits;
use rustmail_imap::parser::{
    CommandParser, Framing, FramingEvent, LiteralSink, ParserConfig, parse_command_with,
};

/// 默认配置（`LITERAL+` 未协商）。
pub fn config() -> ParserConfig {
    ParserConfig::default()
}

/// 已协商 `LITERAL+` 的配置。
pub fn config_literal_plus() -> ParserConfig {
    ParserConfig::default().with_literal_plus(true)
}

/// 解析成功，失败即 panic（测试里用）。
pub fn parse(input: &[u8]) -> ParsedCommand {
    parse_with(input, &config())
}

pub fn parse_with(input: &[u8], config: &ParserConfig) -> ParsedCommand {
    match parse_command_with(input, config) {
        Ok(parsed) => parsed,
        Err(error) => panic!(
            "期望解析成功，实际错误 {error:?}；输入 = {:?}",
            String::from_utf8_lossy(input)
        ),
    }
}

/// 期望解析失败，返回具体错误。
pub fn parse_err(input: &[u8]) -> ParseError {
    parse_err_with(input, &config())
}

pub fn parse_err_with(input: &[u8], config: &ParserConfig) -> ParseError {
    match parse_command_with(input, config) {
        Ok(parsed) => panic!(
            "期望解析失败，实际成功 {:?}；输入 = {:?}",
            parsed.command(),
            String::from_utf8_lossy(input)
        ),
        Err(error) => error,
    }
}

/// 取 astring 的语义字节（展开引号转义）。
pub fn raw(parsed: &ParsedCommand, string: &AString) -> Vec<u8> {
    parsed.str_cow(string).into_owned()
}

/// 取 astring 的 UTF-8 文本（测试数据都是 UTF-8）。
pub fn text(parsed: &ParsedCommand, string: &AString) -> String {
    String::from_utf8(raw(parsed, string)).expect("测试输入应为 UTF-8")
}

/// 取 astring 的**原始 span 内容**（引号字符串仍带内部反斜杠）。
pub fn span_bytes(parsed: &ParsedCommand, string: &AString) -> Vec<u8> {
    string.as_bytes(parsed.arena()).unwrap_or_default().to_vec()
}

/// 按固定块大小喂字节（经过真实的 Framing），验证"分帧 + 解析"整体契约。
///
/// 同步字面量的 continuation 在离线路径里视为已发送（没有真实网络）。
pub fn drive(
    input: &[u8],
    chunk: usize,
    config: &ParserConfig,
) -> Result<ParsedCommand, ParseError> {
    let chunk = chunk.max(1);
    let mut framing = Framing::new(config.limits.clone());
    framing.set_literal_plus(config.literal_plus);
    let parser = CommandParser::new(config.clone());
    let mut buffer = BytesMut::new();
    let mut offset = 0usize;
    let mut steps = 0usize;
    loop {
        steps += 1;
        assert!(
            steps <= input.len() + 16,
            "分帧未能在有限步内完成（疑似死循环）"
        );
        if buffer.is_empty() && offset < input.len() {
            let end = (offset + chunk).min(input.len());
            buffer.extend_from_slice(&input[offset..end]);
            offset = end;
        }
        match framing.advance(&mut buffer)? {
            FramingEvent::NeedMore { .. } => {
                if offset >= input.len() {
                    return Err(ParseError::UnexpectedEndOfInput);
                }
            }
            FramingEvent::Continuation { .. } => {}
            FramingEvent::Complete(frame) => {
                if !buffer.is_empty() {
                    return Err(ParseError::TrailingData { len: buffer.len() });
                }
                return parser.parse_frame(frame);
            }
        }
    }
}

/// 用多个块大小驱动，断言结果与一次性解析一致（分帧必须与切分方式无关）。
pub fn assert_chunking_invariant(input: &[u8], config: &ParserConfig) {
    let expected = parse_command_with(input, config);
    for chunk in [1, 2, 3, 5, 7, 13, 64] {
        let actual = drive(input, chunk, config);
        match (&expected, &actual) {
            (Ok(expected), Ok(actual)) => {
                assert_eq!(expected, actual, "块大小 {chunk} 解析结果不一致");
            }
            (Err(expected), Err(actual)) => {
                assert_eq!(expected, actual, "块大小 {chunk} 错误不一致");
            }
            _ => panic!(
                "块大小 {chunk} 的结果与一次性解析不一致：expected={expected:?} actual={actual:?}"
            ),
        }
    }
}

/// 确定性 xorshift64 伪随机数（不引 proptest，保证可复现）。
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }

    pub fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() % bound as u64) as usize
    }

    /// 从给定字母表生成随机字节串。
    pub fn bytes(&mut self, alphabet: &[u8], max_len: usize) -> Vec<u8> {
        let len = self.below(max_len.saturating_add(1));
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            let index = self.below(alphabet.len());
            out.push(alphabet[index]);
        }
        out
    }
}

/// 默认实测上限（测试里构造超限输入用）。
pub fn default_limits() -> Limits {
    Limits::default()
}

/// 把字面量写进内存的测试 sink（验证 `Segment::External` 占位与流式写入）。
pub struct VecSink {
    id: SinkId,
    data: Arc<Mutex<Vec<u8>>>,
}

impl VecSink {
    pub fn new(raw_id: u32) -> (Self, Arc<Mutex<Vec<u8>>>) {
        let data = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                id: SinkId::new(raw_id),
                data: Arc::clone(&data),
            },
            data,
        )
    }
}

impl LiteralSink for VecSink {
    fn sink_id(&self) -> SinkId {
        self.id
    }

    fn write(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        self.data
            .lock()
            .expect("测试锁不中毒")
            .extend_from_slice(chunk);
        Ok(())
    }
}

/// 预检必拒绝的 sink：验证"拒绝发生在写入/落盘之前"（审计 B-2）。
pub struct RejectingSink {
    limit: u64,
    writes: Arc<Mutex<usize>>,
}

impl RejectingSink {
    pub fn new(limit: u64) -> (Self, Arc<Mutex<usize>>) {
        let writes = Arc::new(Mutex::new(0));
        (
            Self {
                limit,
                writes: Arc::clone(&writes),
            },
            writes,
        )
    }
}

impl LiteralSink for RejectingSink {
    fn sink_id(&self) -> SinkId {
        SinkId::new(11)
    }

    fn write(&mut self, _chunk: &[u8]) -> std::io::Result<()> {
        *self.writes.lock().expect("测试锁不中毒") += 1;
        Ok(())
    }

    fn check(&mut self, _line: &[u8], _len: u64) -> Result<(), u64> {
        Err(self.limit)
    }
}

/// 写入必失败的 sink：验证错误映射。
pub struct FailingSink;

impl LiteralSink for FailingSink {
    fn sink_id(&self) -> SinkId {
        SinkId::new(9)
    }

    fn write(&mut self, _chunk: &[u8]) -> std::io::Result<()> {
        Err(std::io::Error::other("sink boom"))
    }
}
