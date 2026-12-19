//! rustmail-pop3：POP3 协议实现（三状态机 + `CAPA`/`STLS`/`TOP`/`UIDL`/`AUTH PLAIN`）。
//!
//! 分层（`docs/protocol/pop3.md` §13）：
//! - `protocol`：命令解析 + 应答格式化（`+OK`/`-ERR`、RESP-CODES、dot-stuffing），纯函数；
//! - `transport`：连接级读写缓冲（4 KiB 起步，按行丢弃超长命令）与 TLS 注入点；
//! - `maildrop`：INBOX 会话快照、`STAT`/`LIST`/`UIDL` 计数、`RETR`/`TOP` 流式读取；
//! - `session`：AUTHORIZATION / TRANSACTION / UPDATE 三状态机与全部命令；
//! - `serve`：连接循环、有界并发、隐式 TLS、优雅关闭。
//!
//! 与 IMAP 的边界：**不复用**会话机制（POP3 无 flag/无推送/单信箱），只复用
//! `rustmail-store`（Maildir + 索引）与 `rustmail-auth`（认证接口）。
//!
//! 硬约束：
//! - `#![forbid(unsafe_code)]`；
//! - 协议错误全部有类型（[`ParseError`] / [`SessionError`]），应答码集中映射；
//! - 单连接内存有预算：读缓冲 4 KiB、写缓冲 8 KiB、`RETR`/`TOP` 按 64 KiB 块流式写，
//!   正文永不整封进内存；`TOP` 命中行数后立刻停止读文件。
//!
//! 快速开始（离线解析）：
//! ```
//! use rustmail_pop3::protocol::{Command, parse_line};
//!
//! let command = parse_line(b"TOP 1 0").expect("合法命令");
//! assert_eq!(command, Command::Top { message: 1, lines: 0 });
//! ```
//!
//! 真实会话（duplex 流 + 临时 store）的用法见 `tests/common/mod.rs`。

#![forbid(unsafe_code)]

pub mod error;
pub mod maildrop;
pub mod protocol;
pub mod serve;
pub mod session;
pub mod transport;

pub use error::{ParseError, SessionError};
pub use maildrop::{Maildrop, MaildropStats, SnapshotEntry, StreamMode};
pub use protocol::{Command, DotStuffer, ResponseCode, parse_line};
pub use serve::{
    ConnectionContext, PerIpLimiter, PerIpPermit, SHUTDOWN_GRACE, Server, serve_connection,
    serve_secure_connection,
};
pub use session::{ServerConfig, Session, SessionLocks, Shutdown, State};
pub use transport::{
    Io, LineRead, PlainStream, TlsAcceptFuture, TlsAcceptor, TlsError, TlsUpgradeFuture,
    TlsUpgrader,
};
