//! 类型化 IMAP 应答错误（`AGENTS.md` §3：协议错误必须有类型，不允许字符串拼接）。
//!
//! 三分法（`imap-core.md` §14.4）：
//! - 语法/状态/未声明扩展 → [`BadReason`] → `tag BAD ...`；
//! - 语义拒绝（不存在 / 只读 / 认证失败 / 超限）→ [`NoReason`] → `tag NO [CODE] ...`；
//! - 协议失步 / 超限 / 内存红线 → [`FatalReason`] → `tag BAD ...` 或 `* BYE ...` 后断开。
//!
//! 每个变体映射固定的应答码与固定文本，禁止上层自由拼字符串。

/// 会话层协议错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImapError {
    #[error("BAD: {}", .0.text())]
    Bad(BadReason),
    #[error("NO: {}", .0.text())]
    No(NoReason),
    #[error("fatal: {}", .0.text())]
    Fatal(FatalReason),
}

impl ImapError {
    pub fn bad(reason: BadReason) -> Self {
        Self::Bad(reason)
    }

    pub fn no(reason: NoReason) -> Self {
        Self::No(reason)
    }

    /// 关闭连接前是否需要发 `* BYE`（致命错误）而不是 `BAD` 后静默关闭。
    pub fn is_fatal(&self) -> bool {
        matches!(self, Self::Fatal(_))
    }
}

impl From<BadReason> for ImapError {
    fn from(reason: BadReason) -> Self {
        Self::Bad(reason)
    }
}

impl From<NoReason> for ImapError {
    fn from(reason: NoReason) -> Self {
        Self::No(reason)
    }
}

/// `BAD` 的原因：语法错误、状态错误、未声明扩展。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadReason {
    /// 命令在当前状态不可用（`RFC 3501 §3`）。
    WrongState(&'static str),
    /// 命令参数非法（解析器已覆盖大部分，这里是语义层补充）。
    Syntax(&'static str),
    /// 未声明/未实现的扩展命令（`imap-extensions.md` §0.3 第 2 条）。
    Unsupported(&'static str),
    /// 数值越界（例如 `FETCH` 宏混用）。
    Value(&'static str),
    /// 协议失步（例如未协商 `LITERAL+`、未知 `UID` 子命令）。
    Protocol(&'static str),
    /// 资源上限（`imap-core.md` §13：命令行长度、`sequence set` 条目数等）。
    ///
    /// 🔴 与 `BAD` 的其它原因一样**不**断开连接（能重新同步时）：客户端需要
    /// 知道"命令被拒"而不是看到 `BYE` 后失去整条连接（`RFC 3501 §7.1.3`）。
    Limit(&'static str),
}

impl BadReason {
    pub fn text(self) -> String {
        match self {
            Self::WrongState(command) => format!("{command} not valid in this state"),
            Self::Syntax(detail) => format!("invalid arguments: {detail}"),
            Self::Unsupported(feature) => format!("unsupported: {feature}"),
            Self::Value(detail) => detail.to_string(),
            Self::Protocol(detail) => detail.to_string(),
            Self::Limit(detail) => detail.to_string(),
        }
    }
}

/// `NO` 的原因 + 可选应答码。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoReason {
    /// `NO [AUTHENTICATIONFAILED]`（`RFC 3501 §6.2.3`、§11.2：不区分用户不存在/密码错误）。
    AuthenticationFailed,
    /// `NO [NONEXISTENT]`（`RFC 5530`）。
    MailboxNotFound,
    /// `NO [ALREADYEXISTS]`（`RFC 5530`）。
    AlreadyExists,
    /// `NO [TRYCREATE]`（`RFC 3501 §6.3.11`、§6.4.7）。
    TryCreate,
    /// `NO [READ-ONLY]`（`RFC 3501 §6.3.2` 的只读 mailbox 写操作）。
    ReadOnly,
    /// `NO [NONEXISTENT] MESSAGE`（FETCH 不存在的 part 等）。
    MessageNotFound,
    /// `NO [OVERQUOTA]`。
    OverQuota,
    /// `NO [TOOBIG]`。
    TooBig,
    /// `NO [BADCHARSET (US-ASCII UTF-8)]`（`RFC 3501 §6.4.4`）。
    BadCharset,
    /// `NO [LIMIT]`：SEARCH 扫描预算等资源护栏。
    Limit(&'static str),
    /// `NO [CANNOT]`：存储层暂不支持的操作（DELETE/RENAME 等）。
    Cannot(&'static str),
    /// `NO [SERVERBUG]`：存储层内部错误。
    ServerBug(&'static str),
}

impl NoReason {
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::AuthenticationFailed => Some("AUTHENTICATIONFAILED"),
            Self::MailboxNotFound | Self::MessageNotFound => Some("NONEXISTENT"),
            Self::AlreadyExists => Some("ALREADYEXISTS"),
            Self::TryCreate => Some("TRYCREATE"),
            Self::ReadOnly => Some("READ-ONLY"),
            Self::OverQuota => Some("OVERQUOTA"),
            Self::TooBig => Some("TOOBIG"),
            Self::BadCharset => Some("BADCHARSET (US-ASCII UTF-8)"),
            Self::Limit(_) => Some("LIMIT"),
            Self::Cannot(_) => Some("CANNOT"),
            Self::ServerBug(_) => Some("SERVERBUG"),
        }
    }

    pub fn text(&self) -> String {
        match self {
            Self::AuthenticationFailed => "authentication failed".to_string(),
            Self::MailboxNotFound => "mailbox does not exist".to_string(),
            Self::AlreadyExists => "mailbox already exists".to_string(),
            Self::TryCreate => "no such mailbox; create it first".to_string(),
            Self::ReadOnly => "mailbox is read-only".to_string(),
            Self::MessageNotFound => "message not found".to_string(),
            Self::OverQuota => "quota exceeded".to_string(),
            Self::TooBig => "message exceeds configured limit".to_string(),
            Self::BadCharset => "unsupported charset; use US-ASCII or UTF-8".to_string(),
            Self::Limit(detail) => (*detail).to_string(),
            Self::Cannot(detail) => (*detail).to_string(),
            Self::ServerBug(detail) => format!("internal storage error: {detail}"),
        }
    }
}

/// 致命错误：`BAD`/`BYE` 之后断开连接。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatalReason {
    /// 命令行/字面量超过硬上限（`imap-core.md` §13）。
    TooLarge(&'static str),
    /// 协议失步（含 literal 时无法重新同步，`imap-core.md` §14.4）。
    Protocol(&'static str),
    /// 空闲超时（`RFC 3501 §5.4`：`* BYE` 后断开）。
    Timeout,
    /// 连接被服务器主动关闭（优雅退出 / 连接数超限）。
    Shutdown(&'static str),
}

impl FatalReason {
    pub fn text(self) -> String {
        match self {
            Self::TooLarge(detail) => format!("{detail}: too large"),
            Self::Protocol(detail) => detail.to_string(),
            Self::Timeout => "autologout; idle for too long".to_string(),
            Self::Shutdown(detail) => detail.to_string(),
        }
    }

    /// `BYE` 的文本；`None` 表示回 `BAD` 而不是 `BYE`。
    pub fn bye_text(self) -> Option<String> {
        match self {
            Self::Timeout => Some("autologout; idle for too long".to_string()),
            Self::Shutdown(detail) => Some(detail.to_string()),
            Self::TooLarge(_) | Self::Protocol(_) => None,
        }
    }
}

impl From<crate::error::ParseError> for ImapError {
    fn from(error: crate::error::ParseError) -> Self {
        match error.class() {
            crate::error::ErrorClass::Bad => Self::Bad(BadReason::Syntax("command line")),
            crate::error::ErrorClass::BadKeepAlive => Self::Bad(BadReason::Syntax("tag too long")),
            // 与 `session::map_parse_error` 保持一致：单字面量超限是 `NO [TOOBIG]`。
            crate::error::ErrorClass::NoTooBig => Self::No(NoReason::TooBig),
        }
    }
}
