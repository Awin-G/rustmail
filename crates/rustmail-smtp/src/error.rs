//! 有类型的 SMTP 协议错误。
//!
//! 协议错误必须能映射到明确的应答码（`docs/protocol/smtp-core.md` §4.2），
//! 因此这里不使用字符串拼接错误：每个变体都有固定的应答码 + 增强码，
//! 映射关系集中在 [`SmtpError::reply`] 一处，禁止在 handler 里手写应答文本。

use crate::reply::{EnhancedStatus, Reply};
use crate::wire::{TlsUpgradeError, WireError};

/// SMTP 协议层与业务层共用的错误类型。
///
/// 解析器（[`crate::protocol`]）产生的语法错误和 [`SmtpHandler`] 返回的业务错误
/// 共用该类型，保证"一个错误 → 一个应答码"的唯一映射。
///
/// [`SmtpHandler`]: crate::handler::SmtpHandler
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SmtpError {
    // ---- 语法 / 行长（RFC 5321 §4.5.3.1.4、§4.5.3.1.6） ----
    #[error("命令行超过 512 octets（含 CRLF）")]
    LineTooLong,
    #[error("命令行超过 AUTH 阶段行长上限")]
    AuthLineTooLong,
    #[error("命令行为空")]
    EmptyCommand,
    #[error("命令行包含非法控制字符")]
    InvalidCharacter,

    // ---- 命令识别（RFC 5321 §4.1.5、§4.2.4） ----
    #[error("命令无法识别")]
    UnknownCommand,
    #[error("命令已识别但未实现: {0}")]
    UnsupportedCommand(&'static str),

    // ---- 参数语法（RFC 5321 §4.1.1.11） ----
    #[error("缺少必需参数")]
    MissingArgument,
    #[error("参数语法错误: {0}")]
    InvalidParameter(&'static str),
    #[error("命令参数不支持: {0}")]
    UnsupportedParameter(String),
    #[error("参数重复: {0}")]
    DuplicateParameter(String),

    // ---- 信封路径（RFC 5321 §4.1.2、§4.5.3.1.1–§4.5.3.1.3） ----
    #[error("路径超过 256 octets")]
    PathTooLong,
    #[error("路径语法错误: {0}")]
    InvalidPath(&'static str),
    #[error("SMTPUTF8 未协商，信封含非 ASCII 地址（MAIL）")]
    SmtpUtf8RequiredMail,
    #[error("SMTPUTF8 未协商，信封含非 ASCII 地址（RCPT）")]
    SmtpUtf8RequiredRcpt,

    // ---- AUTH（RFC 4954 §4、§6） ----
    #[error("AUTH 机制不支持: {0}")]
    UnsupportedAuthMechanism(String),
    #[error("AUTH 应答不是合法 Base64")]
    InvalidBase64,
    #[error("AUTH 凭据格式错误")]
    InvalidCredentials,

    // ---- 状态机（RFC 5321 §4.1.4、RFC 2920 §3.2） ----
    #[error("命令顺序错误")]
    BadSequence,
    #[error("收件人数量超过上限（RFC 5321 §4.5.3.1.8）")]
    TooManyRecipients,
    #[error("没有有效收件人（RFC 5321 §4.3.2）")]
    NoValidRecipients,
    #[error("邮件超过站点 SIZE 上限（RFC 1870 §6.1）")]
    MessageTooBig,
    #[error("内容不可接受")]
    ContentRejected,

    // ---- 认证 / TLS 策略（RFC 4954 §6、RFC 3207 §4） ----
    #[error("提交端口要求先认证")]
    AuthRequired,
    #[error("当前连接未加密，AUTH 机制不可用（RFC 4954 §4）")]
    AuthMechanismUnavailable,
    #[error("认证后端暂时不可用")]
    AuthTemporaryFailure,
    #[error("认证失败")]
    AuthenticationFailed,
    #[error("STARTTLS 暂不可用")]
    StartTlsUnavailable,

    // ---- 业务层（M2 投递/队列使用） ----
    #[error("收件人不存在")]
    MailboxUnavailable,
    #[error("收件信箱已满（配额不足）")]
    MailboxFull,
    #[error("无中继权限")]
    RelayDenied,
    /// 自有域名（BYOD）尚未生效：`RCPT` 阶段回 `550 5.7.1`
    /// （`docs/architecture/byod.md` §3.3：`pending_*` / `rejected` 一律不收信）。
    #[error("自有域名尚未生效（{0}）")]
    DomainNotActive(&'static str),
    /// 未知本地收件人探测次数超限（安全审计 M-3）：窗口内该 IP 的 RCPT 临时拒绝
    /// `450 4.7.1`，让枚举变慢；窗口滚动后自动恢复。
    #[error("未知收件人探测次数超限，请稍后重试")]
    RcptProbeLimited,
    /// spool 磁盘占用达到 `limits.max_spool_mib` 上限（安全审计 M-8）：`452 4.3.1`
    /// 临时失败，让对端稍后重试。
    #[error("spool 磁盘占用达到上限")]
    SpoolFull,
    /// 认证提交的 `From` 头地址不属于该账号（安全审计 M-9）：`550 5.7.1`。
    #[error("From 头地址不属于当前账号")]
    FromNotPermitted,
    /// 认证提交的 `From` 头缺失、重复或格式非法（安全审计 M-9）：`550 5.6.0`。
    #[error("From 头缺失、重复或格式非法")]
    FromHeaderInvalid,

    // ---- 邮件认证政策（mail-security.md §0.3 / §9.2） ----
    #[error("SPF MAIL FROM 校验失败")]
    SpfRejected,
    #[error("SPF 校验临时失败（DNS 故障，必须重试）")]
    SpfTemporaryFailure,
    #[error("DMARC 策略拒绝（{0}）")]
    DmarcRejected(String),

    // ---- 资源 / 关闭（RFC 5321 §4.5.3.2、§4.3.0） ----
    #[error("同一连接协议错误过多")]
    TooManyErrors,
    #[error("服务暂时不可用")]
    ServiceUnavailable,
    /// 单来源 IP 同时连接数达到 `limits.max_connections_per_ip`（安全审计 M-2）：
    /// `421 4.7.0` 后干净关闭。
    #[error("该来源 IP 连接数超限")]
    TooManyConnections,
    #[error("服务正在关闭")]
    ShuttingDown,
    #[error("内部处理错误")]
    Internal,
    #[error("BDAT 块超过 100 MiB 硬上限，无法安全同步")]
    BdatChunkTooBig,
}

impl SmtpError {
    /// 该错误对应的线上应答（含 RFC 2034 增强码）。
    ///
    /// 注意：`3xx`（334/354）按 RFC 2034 §4 不带增强码；初始问候与
    /// HELO/EHLO 应答也不走这里。
    pub fn reply(&self) -> Reply {
        self.syntax_reply()
            .or_else(|| self.sequence_reply())
            .or_else(|| self.auth_reply())
            .or_else(|| self.mailauth_reply())
            .unwrap_or_else(|| self.server_reply())
    }

    fn syntax_reply(&self) -> Option<Reply> {
        use EnhancedStatus as E;
        Some(match self {
            Self::LineTooLong => Reply::single(500, Some(E::SYNTAX), "Line too long"),
            Self::AuthLineTooLong => {
                Reply::single(500, Some(E::AUTH_LINE_TOO_LONG), "Line too long")
            }
            Self::EmptyCommand => Reply::single(500, Some(E::SYNTAX), "Empty command"),
            Self::InvalidCharacter => {
                Reply::single(500, Some(E::SYNTAX), "Invalid character in command")
            }
            Self::UnknownCommand => {
                Reply::single(500, Some(E::SYNTAX), "Syntax error, command unrecognized")
            }
            Self::UnsupportedCommand(name) => Reply::single(
                502,
                Some(E::NOT_IMPLEMENTED),
                format!("Command not implemented: {name}"),
            ),
            Self::MissingArgument => {
                Reply::single(501, Some(E::INVALID_PARAMETER), "Missing argument")
            }
            Self::InvalidParameter(msg) => Reply::single(501, Some(E::INVALID_PARAMETER), *msg),
            Self::UnsupportedParameter(name) => Reply::single(
                555,
                Some(E::INVALID_PARAMETER),
                format!("Parameter not recognized: {name}"),
            ),
            Self::DuplicateParameter(name) => Reply::single(
                501,
                Some(E::INVALID_PARAMETER),
                format!("Duplicate parameter: {name}"),
            ),
            Self::PathTooLong => Reply::single(501, Some(E::SYNTAX), "Path too long"),
            Self::InvalidPath(msg) => {
                Reply::single(501, Some(E::SYNTAX), format!("Invalid path: {msg}"))
            }
            Self::SmtpUtf8RequiredMail => Reply::single(
                550,
                Some(E::SMTPUTF8_MAIL),
                "SMTPUTF8 is required for this envelope address",
            ),
            Self::SmtpUtf8RequiredRcpt => Reply::single(
                553,
                Some(E::SMTPUTF8_RCPT),
                "SMTPUTF8 is required for this envelope address",
            ),
            Self::UnsupportedAuthMechanism(name) => Reply::single(
                504,
                Some(E::INVALID_PARAMETER),
                format!("Authentication mechanism not supported: {name}"),
            ),
            Self::InvalidBase64 => {
                Reply::single(501, Some(E::SYNTAX), "Invalid base64-encoded response")
            }
            Self::InvalidCredentials => {
                Reply::single(501, Some(E::SYNTAX), "Invalid authentication credentials")
            }
            _ => return None,
        })
    }

    fn sequence_reply(&self) -> Option<Reply> {
        use EnhancedStatus as E;
        Some(match self {
            Self::BadSequence => {
                Reply::single(503, Some(E::BAD_SEQUENCE), "Bad sequence of commands")
            }
            Self::TooManyRecipients => {
                Reply::single(452, Some(E::TOO_MANY_RECIPIENTS), "Too many recipients")
            }
            Self::NoValidRecipients => {
                Reply::single(554, Some(E::BAD_SEQUENCE), "No valid recipients")
            }
            Self::MailboxFull => Reply::single(
                452,
                Some(E::MAILBOX_FULL),
                "Mailbox full: insufficient storage quota",
            ),
            Self::MessageTooBig => Reply::single(552, Some(E::MESSAGE_TOO_BIG), "Message too big"),
            Self::ContentRejected => {
                Reply::single(554, Some(E::CONTENT_REJECTED), "Message content rejected")
            }
            Self::BdatChunkTooBig => {
                Reply::single(500, Some(E::SYNTAX), "BDAT chunk size exceeds hard limit")
            }
            _ => return None,
        })
    }

    fn auth_reply(&self) -> Option<Reply> {
        use EnhancedStatus as E;
        Some(match self {
            Self::AuthRequired => Reply::single(
                530,
                Some(E::AUTH_REQUIRED),
                "Authentication required (RFC 4954 §6)",
            ),
            Self::AuthMechanismUnavailable => Reply::single(
                504,
                Some(E::INVALID_PARAMETER),
                "Authentication mechanism not available on this connection",
            ),
            Self::AuthTemporaryFailure => Reply::single(
                454,
                Some(E::AUTH_TEMP),
                "Authentication temporarily unavailable",
            ),
            Self::AuthenticationFailed => {
                Reply::single(535, Some(E::AUTH_FAILED), "Authentication failed")
            }
            Self::StartTlsUnavailable => {
                Reply::single(454, Some(E::TLS_UNAVAILABLE), "TLS not available")
            }
            _ => return None,
        })
    }

    /// SPF / DMARC 政策拒绝（`docs/protocol/mail-security.md` §0.3 的应答码矩阵）。
    ///
    /// 应答文本模板见 `mail-security.md` §9.2：多行时每行都必须带同一个码，这里用单行，
    /// detail 里保留 `SPF` / `DMARC` 关键字，便于对端机器识别（RFC 7489 §10.3）。
    fn mailauth_reply(&self) -> Option<Reply> {
        use EnhancedStatus as E;
        Some(match self {
            Self::SpfRejected => {
                Reply::single(550, Some(E::SPF_REJECT), "SPF MAIL FROM check failed")
            }
            Self::SpfTemporaryFailure => {
                Reply::single(451, Some(E::SPF_TEMP), "SPF validation error")
            }
            Self::DmarcRejected(from_domain) if from_domain.is_empty() => Reply::single(
                550,
                Some(E::POLICY_REJECTION),
                "Email rejected per DMARC policy",
            ),
            Self::DmarcRejected(from_domain) => Reply::single(
                550,
                Some(E::POLICY_REJECTION),
                format!("Email rejected per DMARC policy for {from_domain}"),
            ),
            _ => return None,
        })
    }

    fn server_reply(&self) -> Reply {
        use EnhancedStatus as E;
        match self {
            Self::MailboxUnavailable => {
                Reply::single(550, Some(E::MAILBOX_UNAVAILABLE), "Mailbox unavailable")
            }
            Self::RelayDenied => Reply::single(550, Some(E::RELAY_DENIED), "Relay access denied"),
            Self::DomainNotActive(status) => Reply::single(
                550,
                Some(E::POLICY_REJECTION),
                format!("Domain not active ({status})"),
            ),
            Self::RcptProbeLimited => Reply::single(
                450,
                Some(E::TEMP_POLICY),
                "Too many unknown recipients, please try again later",
            ),
            Self::SpoolFull => Reply::single(
                452,
                Some(E::MAIL_SYSTEM_FULL),
                "Mail system full: spool storage limit reached",
            ),
            Self::FromNotPermitted => Reply::single(
                550,
                Some(E::POLICY_REJECTION),
                "From header address not permitted for this account",
            ),
            Self::FromHeaderInvalid => Reply::single(
                550,
                Some(E::CONTENT_REJECTED),
                "Missing or invalid From header",
            ),
            Self::TooManyErrors => Reply::single(421, Some(E::TOO_MANY_ERRORS), "Too many errors"),
            Self::ServiceUnavailable => Reply::single(
                421,
                Some(E::SERVICE_UNAVAILABLE),
                "Service temporarily unavailable",
            ),
            Self::TooManyConnections => Reply::single(
                421,
                Some(E::CONNECTION_LIMIT),
                "Too many connections from this IP",
            ),
            Self::ShuttingDown => {
                Reply::single(421, Some(E::SERVICE_SHUTDOWN), "Service shutting down")
            }
            Self::Internal => Reply::single(451, Some(E::LOCAL_ERROR), "Internal server error"),
            // 其余变体已在上面三组处理；这里兜底为内部错误，避免 panic。
            _ => Reply::single(451, Some(E::LOCAL_ERROR), "Internal server error"),
        }
    }

    /// 是否属于"协议错误"（计入 §2.6 的每连接错误上限）。
    pub fn is_protocol_error(&self) -> bool {
        matches!(
            self,
            Self::LineTooLong
                | Self::AuthLineTooLong
                | Self::EmptyCommand
                | Self::InvalidCharacter
                | Self::UnknownCommand
                | Self::UnsupportedCommand(_)
                | Self::MissingArgument
                | Self::InvalidParameter(_)
                | Self::UnsupportedParameter(_)
                | Self::DuplicateParameter(_)
                | Self::PathTooLong
                | Self::InvalidPath(_)
                | Self::UnsupportedAuthMechanism(_)
                | Self::InvalidBase64
                | Self::InvalidCredentials
                | Self::BadSequence
        )
    }
}

/// 会话以何种方式结束。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOutcome {
    /// QUIT 正常关闭。
    Quit,
    /// 对端在行边界关闭（不告而别）。
    PeerClosed,
    /// 协议错误超限，已发 421。
    TooManyErrors,
    /// 读超时，已发 421。
    Timeout,
    /// 服务端收到关停信号，已发 `421 4.3.1`。
    Shutdown,
    /// 无法安全同步的致命协议错误，服务端已主动关闭。
    Closed,
}

/// 会话级致命错误（协议错误不会走到这里，它们已转成应答）。
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Tls(#[from] TlsUpgradeError),
}
