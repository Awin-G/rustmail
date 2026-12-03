//! 类型化解析错误。
//!
//! 协议错误必须是**有类型的**（`AGENTS.md` §3）：每个变体都通过 [`ParseError::class`]
//! 映射到固定应答（`BAD` / `NO [TOOBIG]`）与连接处置，不允许上层拼字符串当协议错误。
//! 语法错误默认 `BAD` 后断开（`imap-core.md` §14.4：含字面量时字节流无法可靠重同步），
//! 例外是能重新对齐的 `tag` 超长（§4.1）与超长命令行（`LineTooLong`：整行不含 `{`
//! 时丢弃到 CRLF 后连接继续，见 `session::framing_error`）。

/// 解析错误对应的应答类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorClass {
    /// `tag BAD <text>`，随后断开连接（`imap-core.md` §14.4）。
    Bad,
    /// `tag BAD <text>`，保持连接（仅 `tag` 超长，`imap-core.md` §4.1）。
    BadKeepAlive,
    /// `tag NO [TOOBIG] <text>`，随后断开（`imap-core.md` §13 单字面量超限）。
    NoTooBig,
}

/// 命令行解析错误。
///
/// 所有变体都可 `Clone + PartialEq`，便于测试直接断言具体错误类型。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("空命令行：客户端不得发送空行（RFC 3501 §2.2.1）")]
    EmptyLine,

    #[error("命令行缺少 tag（RFC 3501 §4.1）")]
    MissingTag,

    #[error("tag 长度 {len} 超过上限 {limit} 字节（imap-core.md §4.1）")]
    TagTooLong { len: usize, limit: usize },

    #[error("tag 含非法字符（偏移 {pos}）")]
    InvalidTag { pos: usize },

    #[error("以 `+` 开头的行是 continuation，不是客户端命令（RFC 3501 §4.1）")]
    UnexpectedContinuation,

    #[error("以 `*` 开头的行是 untagged 应答，不是客户端命令（RFC 3501 §4.1）")]
    UntaggedResponse,

    #[error("缺少命令名")]
    MissingCommand,

    #[error("未知命令（RFC 3501 §4.1、§4.5 A15）")]
    UnknownCommand,

    #[error("`UID` 子命令非法：仅 COPY/FETCH/SEARCH/STORE（+EXPUNGE）")]
    InvalidUidSubcommand,

    #[error("命令行长度 {len} 超过上限 {limit}（RFC 3501 §2.2；RFC 7162 §4）")]
    LineTooLong { len: usize, limit: usize },

    #[error("行结束符不是 CRLF：收到裸 LF（RFC 3501 §2.1）")]
    BareLf,

    #[error("行结束符不是 CRLF：收到裸 CR（RFC 3501 §2.1）")]
    BareCr,

    #[error("字面量长度 {len} 超过上限 {limit}（imap-core.md §13）")]
    LiteralTooBig { len: u64, limit: u64 },

    /// 当前连接阶段/命令不接受该字面量（审计 B-1/B-2）。
    ///
    /// 触发场景：未认证阶段超过 [`crate::limits::PRE_AUTH_LITERAL_MAX`]；认证后
    /// 非 `APPEND` 命令要求外置落盘；`APPEND` 声明长度超过 `append_limit` 或全局
    /// spill 磁盘预算。**在读取任何字面量字节、创建临时文件之前**返回。
    #[error("字面量长度 {len} 超过当前阶段/命令允许的上限 {limit}（imap-core.md §13）")]
    LiteralRejected { len: u64, limit: u64 },

    #[error("未协商 LITERAL+ 却使用 `{{n+}}`（RFC 2088 §3）")]
    LiteralPlusNotAllowed,

    #[error("`~{{n}}` 是 literal8，需要 BINARY 扩展（RFC 3516）；MVP 未声明")]
    Literal8NotAllowed,

    #[error("内联字面量累计超过上限 {limit}，且未注册外置 sink（imap-core.md §13）")]
    InlineLiteralBudgetExceeded { limit: usize },

    #[error("单条命令字面量数量超过上限 {limit}")]
    TooManyLiterals { limit: usize },

    #[error("字面量头声明的长度与框架层已收长度不一致")]
    LiteralMismatch,

    #[error("解析到字面量头，但框架层没有对应字面量数据")]
    MissingLiteral,

    #[error("字面量头语法非法：应为 `{{n}}` 或 `{{n+}}`（RFC 3501 §4.3）")]
    InvalidLiteralHeader,

    #[error("引号字符串缺少结束引号（RFC 3501 §4.3）")]
    UnterminatedQuoted,

    #[error("引号字符串含 CR/LF/NUL 或非法转义（RFC 3501 §4.3、§4.5 A12）")]
    InvalidQuotedChar,

    #[error("atom 为空或不含合法字符（RFC 3501 §9）")]
    InvalidAtom,

    #[error("此处不接受 NIL（NIL 是 atom 的保留值，`imap-core.md` §4.5 A1）")]
    NilNotAllowed,

    #[error("未预期的输入（偏移 {pos}）")]
    UnexpectedToken { pos: usize },

    #[error("参数不足")]
    MissingArgument,

    #[error("命令不接受该参数")]
    UnexpectedArguments,

    #[error("存在未解析的尾部参数")]
    TrailingArguments,

    #[error("命令之后还有 {len} 字节未消费的输入")]
    TrailingData { len: usize },

    #[error("括号嵌套深度超过上限 {limit}（imap-core.md §4.4）")]
    BracketDepthExceeded { limit: u8 },

    #[error("SEARCH 递归深度超过上限 {limit}（imap-core.md §4.4）")]
    SearchRecursionExceeded { limit: u8 },

    #[error("nz-number 非法（RFC 3501 §9：非零无符号 32-bit）")]
    InvalidNumber,

    #[error("数字超过 u32 上限（RFC 3501 §9）")]
    NumberOverflow,

    #[error("sequence set 为空（RFC 3501 §9）")]
    EmptySequenceSet,

    #[error("sequence set 条目数超过上限 {limit}（imap-core.md §4.3）")]
    SequenceSetTooManyEntries { limit: usize },

    #[error("sequence set 语法非法（RFC 3501 §9）")]
    InvalidSequenceSet,

    #[error("FETCH 数据项非法（RFC 3501 §6.4.5）")]
    InvalidFetchItem,

    #[error("FETCH section 语法非法（RFC 3501 §6.4.5、§9）")]
    InvalidSection,

    #[error("部分取 `<origin.octets>` 非法（RFC 3501 §6.4.5）")]
    InvalidPartial,

    #[error("宏（ALL/FAST/FULL）必须单独使用（RFC 3501 §6.4.5）")]
    MacroMixedWithItems,

    #[error("SEARCH 键非法（RFC 3501 §6.4.4、§9）")]
    InvalidSearchKey,

    #[error("SEARCH CHARSET 必须是首个关键字（RFC 3501 §6.4.4、§4.5 A13）")]
    CharsetNotFirst,

    #[error("SEARCH 键数量超过上限 {limit}（imap-core.md §13）")]
    TooManySearchKeys { limit: usize },

    #[error("LIST 通配 pattern 长度超过上限 {limit}（imap-core.md §13）")]
    PatternTooLong { limit: usize },

    #[error("flag 语法非法（RFC 3501 §9）")]
    InvalidFlag,

    #[error("STORE 模式非法：仅 FLAGS / +FLAGS / -FLAGS（RFC 3501 §6.4.6）")]
    InvalidStoreMode,

    #[error("STATUS 数据项非法（RFC 3501 §6.3.10）")]
    InvalidStatusItem,

    #[error("SORT 排序键非法（RFC 5256 §4）")]
    InvalidSortKey,

    #[error("THREAD 算法非法：仅 REFERENCES / ORDEREDSUBJECT（RFC 5256 §3）")]
    InvalidThreadAlgorithm,

    #[error("日期格式非法（RFC 3501 §9：date-text）")]
    InvalidDate,

    #[error("INTERNALDATE 格式非法（RFC 3501 §9：date-time）")]
    InvalidDateTime,

    #[error("`ID` 参数非法：必须是 NIL 或成对字符串列表（RFC 2971 §3）")]
    InvalidIdParams,

    #[error("命令 arena 段落数超过 u16 表示上限")]
    ArenaFull,

    #[error("外置字面量写入失败：{message}")]
    SinkWrite { message: String },

    #[error("输入意外结束：命令或字面量不完整")]
    UnexpectedEndOfInput,
}

impl ParseError {
    /// 应答类别：决定上层回 `BAD`/`NO [TOOBIG]` 以及是否断开。
    pub fn class(&self) -> ErrorClass {
        match self {
            // 资源超限：`NO [TOOBIG]` + 断开（imap-core.md §13）。
            Self::LiteralTooBig { .. } | Self::LiteralRejected { .. } => ErrorClass::NoTooBig,
            // tag 超长：回 BAD 但保持连接（imap-core.md §4.1）。
            Self::TagTooLong { .. } => ErrorClass::BadKeepAlive,
            _ => ErrorClass::Bad,
        }
    }

    /// 应答码（`OK [CODE ...]` / `NO [CODE ...]` 中的 `CODE`）。
    pub fn response_code(&self) -> Option<&'static str> {
        match self {
            Self::LiteralTooBig { .. } | Self::LiteralRejected { .. } => Some("TOOBIG"),
            _ => None,
        }
    }

    /// 解析错误是否**必须**断开连接（`imap-core.md` §14.4）。
    ///
    /// `tag` 超长与超长命令行都能在不丢字节的前提下重新对齐（前者保留连接，
    /// 后者丢弃到 CRLF 后继续）；其余解析错误按最坏情况报告"需要断开"。
    pub fn requires_disconnect(&self) -> bool {
        !matches!(self.class(), ErrorClass::BadKeepAlive)
            && !matches!(self, Self::LineTooLong { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_classes_map_to_imap_responses() {
        assert_eq!(
            ParseError::LiteralTooBig { len: 99, limit: 10 }.class(),
            ErrorClass::NoTooBig
        );
        assert_eq!(
            ParseError::LiteralTooBig { len: 99, limit: 10 }.response_code(),
            Some("TOOBIG")
        );
        // 分阶段拒绝（未认证大字面量 / APPEND 超限 / spill 预算）同样是 `NO [TOOBIG]`。
        assert_eq!(
            ParseError::LiteralRejected {
                len: 1024 * 1024,
                limit: 8192,
            }
            .class(),
            ErrorClass::NoTooBig
        );
        assert_eq!(
            ParseError::LiteralRejected {
                len: 1024 * 1024,
                limit: 8192,
            }
            .response_code(),
            Some("TOOBIG")
        );
        assert!(
            ParseError::LiteralRejected {
                len: 1024 * 1024,
                limit: 8192,
            }
            .requires_disconnect()
        );
        assert!(!ParseError::TagTooLong { len: 65, limit: 64 }.requires_disconnect());
        // 超长命令行可丢弃到 CRLF 后继续（会话层按是否出现 `{` 决定）。
        assert!(
            !ParseError::LineTooLong {
                len: 8193,
                limit: 8192
            }
            .requires_disconnect()
        );
        assert!(ParseError::BareLf.requires_disconnect());
        assert!(ParseError::LiteralPlusNotAllowed.requires_disconnect());
        assert_eq!(ParseError::EmptyLine.response_code(), None);
    }
}
