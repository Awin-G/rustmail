//! 有类型的 POP3 错误（`AGENTS.md` §3：协议错误不许字符串拼接）。
//!
//! 分两层：
//! - [`ParseError`]：命令语法错误（`RFC 1939 §3`），永远映射为 `-ERR` 且**保持连接**
//!   （POP3 无失步风险，`docs/protocol/pop3.md` §10）；
//! - [`SessionError`]：状态机/存储/网络错误，由 [`crate::protocol::ResponseCode`]
//!   映射到 `-ERR [CODE] text` 或直接关闭连接。

use crate::protocol::ResponseCode;

/// 命令行语法错误（`RFC 1939 §3`、`RFC 2449 §4`）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// 空行。
    #[error("empty command line")]
    Empty,
    /// 命令行超过 512 octets（含 CRLF，`docs/protocol/pop3.md` §10）。
    #[error("command line too long (limit {limit} octets, got {actual})")]
    LineTooLong { actual: usize, limit: usize },
    /// 裸 `\n` 行结束（`RFC 1939 §3` 只认 `CRLF`）。
    #[error("commands must end with CRLF")]
    BareLf,
    /// 参数中出现控制字符（NUL 等）。
    #[error("invalid control character in command line")]
    InvalidCharacter,
    /// 缺少参数。
    #[error("missing argument for {command}")]
    MissingArgument { command: &'static str },
    /// 参数过多。
    #[error("too many arguments for {command}")]
    TooManyArguments { command: &'static str },
    /// 数字参数非法（非十进制 / 0 / 溢出）。
    #[error("invalid message number or line count for {command}")]
    InvalidNumber { command: &'static str },
    /// `USER` 名过长或含不可打印字符。
    #[error("invalid user name")]
    InvalidUsername,
    /// `PASS` 参数过长。
    #[error("PASS argument too long (limit {limit} bytes)")]
    PasswordTooLong { limit: usize },
    /// `AUTH` 的 base64 数据非法。
    #[error("invalid base64 SASL data")]
    InvalidBase64,
    /// `AUTH PLAIN` 的凭据结构非法（必须 `authzid NUL authcid NUL passwd`）。
    #[error("malformed SASL PLAIN credentials")]
    MalformedPlainCredentials,
    /// 未实现/未知命令。
    #[error("unknown command")]
    UnknownCommand,
}

impl ParseError {
    /// 语法错误一律回裸 `-ERR`（不带 RESP-CODE）。
    pub fn code(&self) -> Option<ResponseCode> {
        None
    }
}

/// 会话层错误。
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// 命令语法错误 → `-ERR`，连接保持。
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// 命令在当前状态不可用 → `-ERR`。
    #[error("命令 {0} 在当前状态不可用")]
    WrongState(&'static str),
    /// 邮件编号不存在 / 已被外部删除 → `-ERR no such message`。
    #[error("邮件不存在或已被删除")]
    NoSuchMessage,
    /// `DELE` 重复标记 → `-ERR message {0} already deleted`。
    #[error("邮件已标记删除")]
    AlreadyDeleted,
    /// 凭据错误（含用户不存在，`docs/protocol/pop3.md` §5.1：同文本同耗时）。
    #[error("认证失败")]
    AuthFailed,
    /// 凭据命中了**历史密码**（管理员改密后客户端仍用旧密码）。
    ///
    /// 线上应答与 [`SessionError::AuthFailed`] 完全一致（`-ERR [AUTH]`）；
    /// 会话层据此换一条日志 message，fail2ban 的 `POP3 认证失败` 规则不会命中。
    #[error("认证使用历史密码")]
    StalePassword,
    /// 连续失败超限 → `-ERR [AUTH]` 后断开。
    #[error("认证失败次数过多")]
    TooManyFailures,
    /// 认证后端不可用 → `-ERR [SYS/TEMP]`。
    #[error("认证后端不可用: {0}")]
    AuthUnavailable(String),
    /// 不支持的 SASL 机制 → `-ERR`。
    #[error("不支持的 SASL 机制")]
    UnsupportedMechanism,
    /// 客户端取消 SASL（`*`）→ `-ERR`。
    #[error("SASL 认证被客户端取消")]
    AuthCancelled,
    /// `PASS` 之前没有 `USER` → `-ERR`。
    #[error("PASS 之前必须先发送 USER")]
    NoPendingUser,
    /// 同一 maildrop 已有 POP3 会话（`RFC 2449 §8.1.2`）→ `-ERR [IN-USE]`。
    #[error("maildrop 已被其他 POP3 会话锁定")]
    InUse,
    /// maildrop 快照超限 → `-ERR [SYS/PERM]`。
    #[error("maildrop 邮件数量超过会话上限")]
    SnapshotTooLarge,
    /// 明文连接上未配置 TLS 却收到 `STLS` → `-ERR`。
    #[error("STLS 不可用")]
    TlsUnavailable,
    /// 存储后端错误。
    #[error(transparent)]
    Store(#[from] rustmail_store::StoreError),
    /// 连接级 I/O 错误（写失败 / 对端断开），只能关闭。
    #[error("连接 I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    /// 空闲超时（`RFC 1939 §3`：不得进入 UPDATE）。
    #[error("连接空闲超时")]
    IdleTimeout,
    /// 服务器关闭。
    #[error("服务器正在关闭")]
    ShuttingDown,
}

impl SessionError {
    /// 是否需要直接关闭连接（不回 `-ERR` 或回完即关）。
    pub fn is_fatal(&self) -> bool {
        matches!(self, Self::Io(_) | Self::IdleTimeout | Self::ShuttingDown)
    }

    /// 映射到 `-ERR [CODE] text`；`None` 表示"关连接，不回应答"。
    pub fn response(&self) -> Option<(Option<ResponseCode>, String)> {
        let (code, text) = match self {
            Self::Parse(error) => (error.code(), error.to_string()),
            Self::WrongState(command) => (
                None,
                format!("command {command} is not valid in this state"),
            ),
            Self::NoSuchMessage => (None, "no such message".to_string()),
            Self::AlreadyDeleted => (None, "message already deleted".to_string()),
            Self::AuthFailed | Self::StalePassword => (
                Some(ResponseCode::Auth),
                "authentication failed".to_string(),
            ),
            Self::TooManyFailures => (
                Some(ResponseCode::Auth),
                "too many failed authentication attempts".to_string(),
            ),
            Self::AuthUnavailable(reason) => (
                Some(ResponseCode::SysTemp),
                format!("authentication temporarily unavailable: {reason}"),
            ),
            Self::UnsupportedMechanism => (
                Some(ResponseCode::Auth),
                "unsupported SASL mechanism; only PLAIN is available".to_string(),
            ),
            Self::AuthCancelled => (
                Some(ResponseCode::Auth),
                "authentication cancelled".to_string(),
            ),
            Self::NoPendingUser => (Some(ResponseCode::Auth), "no USER given".to_string()),
            Self::InUse => (
                Some(ResponseCode::InUse),
                "Do you have another POP session running?".to_string(),
            ),
            Self::SnapshotTooLarge => (
                Some(ResponseCode::SysPerm),
                "maildrop too large for this server".to_string(),
            ),
            Self::TlsUnavailable => (None, "STLS not available".to_string()),
            Self::Store(error) => (
                Some(ResponseCode::SysTemp),
                format!("maildrop error: {error}"),
            ),
            Self::Io(_) | Self::IdleTimeout | Self::ShuttingDown => return None,
        };
        Some((code, text))
    }
}
