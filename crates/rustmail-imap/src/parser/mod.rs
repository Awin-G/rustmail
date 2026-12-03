//! 零拷贝 IMAP 命令解析器（`imap-core.md` §14 解析器架构）。
//!
//! 分层：
//! ```text
//! 网络层 BytesMut ──split_to──▶ Framing（行 / literal 片段）
//!                                   │
//!                                   ▼
//!                            CommandArena（段 0 = 命令行，段 1..n = 字面量）
//!                                   │
//!                                   ▼
//!                            Cursor（语法原语）──▶ Command（AST，只含 StrRef）
//! ```
//!
//! 使用方式（网络层）：
//! ```no_run
//! use bytes::BytesMut;
//! use rustmail_imap::limits::Limits;
//! use rustmail_imap::parser::{CommandParser, Framing, FramingEvent, ParserConfig};
//!
//! let mut framing = Framing::new(Limits::default());
//! let mut buffer = BytesMut::new();
//! // ... 从 socket 读入字节到 buffer ...
//! match framing.advance(&mut buffer).expect("协议错误") {
//!     FramingEvent::NeedMore { .. } => { /* 继续读 */ }
//!     FramingEvent::Continuation { .. } => { /* 回 `+ Ready for literal data` */ }
//!     FramingEvent::Complete(frame) => {
//!         let parser = CommandParser::new(ParserConfig::default());
//!         let command = parser.parse_frame(frame).expect("语法错误");
//!         let _ = command.command().name();
//!     }
//! }
//! ```

mod args;
mod cursor;
mod datetime;
mod fetch;
mod framing;
mod search;
mod seqset;

pub use framing::{Frame, Framing, FramingEvent, LiteralFragment, LiteralSink};

use bytes::BytesMut;

use crate::ast::{CommandArena, ParsedCommand};
use crate::error::ParseError;
use crate::limits::Limits;

use cursor::{Cursor, LiteralMeta};

/// 解析器配置：资源上限 + 会话级协商状态（`LITERAL+`）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParserConfig {
    pub limits: Limits,
    /// 会话是否已协商 `LITERAL+`（RFC 2088 §3）；未协商时 `{n+}` 回 `BAD`。
    pub literal_plus: bool,
}

impl ParserConfig {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            literal_plus: false,
        }
    }

    pub fn with_literal_plus(mut self, enabled: bool) -> Self {
        self.literal_plus = enabled;
        self
    }
}

/// 解析器：无状态（配置之外），可跨连接/命令复用同一实例。
#[derive(Debug, Clone, Default)]
pub struct CommandParser {
    config: ParserConfig,
}

impl CommandParser {
    pub fn new(config: ParserConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &ParserConfig {
        &self.config
    }

    /// 解析一个已分帧的命令。
    ///
    /// `Frame` 被消费进 [`CommandArena`]（`Bytes` 引用计数，不复制内容），
    /// 返回的 [`ParsedCommand`] 通过 `StrRef` 访问字符串。
    pub fn parse_frame(&self, frame: Frame) -> Result<ParsedCommand, ParseError> {
        let (arena, literals) = build_arena(frame, &self.config)?;
        let line = arena.inline_bytes(0).ok_or(ParseError::MissingLiteral)?;
        // A17：空行（只有 CRLF）必须回 BAD，不能当 NOOP（RFC 3501 §2.2.1）。
        if line.is_empty() {
            return Err(ParseError::EmptyLine);
        }
        let mut cursor = Cursor::new(
            line,
            &literals,
            &self.config.limits,
            self.config.literal_plus,
        );
        let tag = cursor.parse_tag()?;
        if cursor.at_end() {
            return Err(ParseError::MissingCommand);
        }
        cursor.arg_start()?;
        let command = args::parse(&mut cursor)?;
        cursor.finish()?;
        tracing::trace!(
            tag_len = tag.len(),
            command = command.name(),
            "IMAP 命令解析完成"
        );
        Ok(ParsedCommand::new(tag, command, arena))
    }
}

/// 从一段完整字节解析单条命令（测试/离线工具用）。
///
/// 便捷函数会把输入复制进 `BytesMut`（一次）；网络层应走 [`Framing`] +
/// [`CommandParser::parse_frame`] 以保持零拷贝。
pub fn parse_command(input: &[u8]) -> Result<ParsedCommand, ParseError> {
    parse_command_with(input, &ParserConfig::default())
}

/// 带配置的 [`parse_command`]。
pub fn parse_command_with(
    input: &[u8],
    config: &ParserConfig,
) -> Result<ParsedCommand, ParseError> {
    let mut framing = Framing::new(config.limits.clone());
    framing.set_literal_plus(config.literal_plus);
    // 离线解析入口与连接阶段无关：未认证阶段的字面量准入由 `Session` 负责
    // （`Framing::set_authenticated`），这里只验证解析层资源上限。
    framing.set_authenticated(true);
    let mut buffer = BytesMut::from(input);
    let frame = loop {
        match framing.advance(&mut buffer)? {
            // 输入已给全，仍要更多字节说明命令不完整。
            FramingEvent::NeedMore { .. } => return Err(ParseError::UnexpectedEndOfInput),
            // 离线路径没有真实网络：同步字面量的 continuation 视为已发送。
            FramingEvent::Continuation { .. } => continue,
            FramingEvent::Complete(frame) => break frame,
        }
    };
    if !buffer.is_empty() {
        return Err(ParseError::TrailingData { len: buffer.len() });
    }
    CommandParser::new(config.clone()).parse_frame(frame)
}

/// 把分帧结果搬进 arena：段 0 是命令行，段 1..n 是按顺序的字面量。
fn build_arena(
    frame: Frame,
    config: &ParserConfig,
) -> Result<(CommandArena, Vec<LiteralMeta>), ParseError> {
    if frame.literals.len() > config.limits.max_literals_per_command {
        return Err(ParseError::TooManyLiterals {
            limit: config.limits.max_literals_per_command,
        });
    }
    let mut arena = CommandArena::new();
    arena.push_inline(frame.line).ok_or(ParseError::ArenaFull)?;
    let mut metas = Vec::with_capacity(frame.literals.len());
    for fragment in frame.literals {
        let (seg, len) = match fragment {
            LiteralFragment::Inline(bytes) => {
                let len = u32::try_from(bytes.len()).map_err(|_| ParseError::LiteralTooBig {
                    len: bytes.len() as u64,
                    limit: u64::from(u32::MAX),
                })?;
                let seg = arena.push_inline(bytes).ok_or(ParseError::ArenaFull)?;
                (seg, len)
            }
            LiteralFragment::External { sink, len } => {
                let meta_len = u32::try_from(len).map_err(|_| ParseError::LiteralTooBig {
                    len,
                    limit: u64::from(u32::MAX),
                })?;
                let seg = arena
                    .push_external(sink, len)
                    .ok_or(ParseError::ArenaFull)?;
                (seg, meta_len)
            }
        };
        metas.push(LiteralMeta { seg, len });
    }
    Ok((arena, metas))
}
