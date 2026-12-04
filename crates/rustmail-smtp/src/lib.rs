//! rustmail-smtp：SMTP 协议层 + 投递管线 + 连接服务循环。
//!
//! 分层：
//! - **协议层**（M1）：命令解析、会话状态机、应答生成；
//! - **投递层**（M2，[`delivery`]）：`SmtpHandler` 实现，本地投递（Maildir + SQLite）
//!   与出站 spool 入队；
//! - **服务层**（M2，[`mod@serve`]）：accept 循环、连接上限、平滑关停、task 隔离。
//!
//! TLS 握手、账号库、AUTH 校验通过 [`wire::TlsUpgrader`]、[`delivery::UserLookup`]、
//! [`delivery::AuthVerifier`] 注入，二进制层只需提供实现（阻塞语义见 trait 文档）。
//!
//! 协议依据：`docs/protocol/smtp-core.md`、`docs/protocol/smtp-extensions.md`；
//! TLS 终结位置见 ADR-0001。

#![forbid(unsafe_code)]

pub mod config;
pub mod delivery;
pub mod error;
pub mod handler;
pub mod mailauth;
pub mod outbound;
pub mod protocol;
pub mod reply;
pub mod serve;
pub mod session;
pub mod wire;

pub use config::{PortRole, SessionConfig, TlsStatus};
pub use delivery::{
    AuthError, AuthVerifier, DeliveryConfig, DeliveryError, DeliveryHandler,
    DeliveryMetricsSnapshot, DeliveryService, DomainLookup, DomainRecord, DomainStatus,
    FiltersConfig, LookupError, NotifyConfig, NotifyMetricsSnapshot, RuleCache, UserLookup,
    UserRecord,
};
pub use error::{SessionError, SessionOutcome, SmtpError};
pub use handler::{
    AuthCredentials, AuthIdentity, Envelope, Recipient, SessionContext, SmtpHandler,
};
pub use mailauth::{AuthReport, DkimKeySetting, MailAuth, MailAuthError, MailAuthSettings};
pub use outbound::{
    BounceConfig, BounceMessage, BounceRecipient, BounceSuppressed, Capabilities, ClientConfig,
    ClientError, Clock, DeliveryPolicy, DeliveryRequest, DnsError, DnsResolver, HickoryDnsResolver,
    LocalDelivery, LocalDeliveryError, MtaStsMode, MtaStsPolicy, MtaStsPolicyProvider, MxError,
    MxRecord, NoLocalDelivery, NoMtaSts, OutboundConfig, OutboundDeps, OutboundError,
    OutboundMetricsSnapshot, OutboundWorker, QueueEntry, QueueState, QueueStore, SmtpClient,
    StoreLocalDelivery, StoredItem, SystemClock, TickReport, Timeouts, TlsOutcome,
};
pub use protocol::{
    AuthMechanism, BodyType, Command, MailParams, MailPath, Mailbox, Notify, Orcpt, RcptParams,
    RetType, parse_command,
};
pub use reply::{EnhancedStatus, Reply, dot_stuff_line, dot_unstuff_line};
pub use serve::{
    ConnectionAcceptor, ServeLimits, ServeReport, ServeStats, ServeStatsSnapshot, Shutdown, serve,
    serve_connection,
};
pub use session::{Session, SessionState};
pub use wire::{BoxStream, NoTlsUpgrader, TlsUpgradeError, TlsUpgrader};
