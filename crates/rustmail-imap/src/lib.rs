//! rustmail-imap：IMAP4rev1 协议实现（解析层 M1 + 会话执行层 M3）。
//!
//! 分层（`docs/protocol/imap-core.md` §14）：
//! - 解析层：`parser` / `ast` / `limits`（零拷贝、可重入分帧状态机）；
//! - 执行层：`session`（四状态机 + 命令执行）、`serve`（连接循环）；
//! - 数据层接入：`rustmail-store`（Maildir + SQLite 索引），阻塞调用一律
//!   `tokio::task::spawn_blocking`；
//! - MIME：`mime`（`ENVELOPE` / `BODYSTRUCTURE` / `BODY[...]`）；
//! - 边界转换：`utf7`（modified UTF-7，只在协议边界做一次）。
//!
//! 硬约束：
//! - `#![forbid(unsafe_code)]`；
//! - 协议文本一律 `&[u8]` / [`ast::StrRef`]，不假设 UTF-8（`imap-core.md` §2.1）；
//! - 所有长度/深度上限集中在 [`limits::Limits`]，超限返回**类型化错误**；
//! - 单连接内存有预算：读缓冲 4 KiB→64 KiB，FETCH 按 64 KiB 块流式写，
//!   禁止把整封邮件或整个邮箱列表拼进内存。
//!
//! 快速开始（离线解析）：
//! ```
//! use rustmail_imap::ast::Command;
//! use rustmail_imap::parser::parse_command;
//!
//! let parsed = parse_command(b"a1 NOOP\r\n").expect("合法命令");
//! assert_eq!(parsed.tag_bytes(), b"a1");
//! assert!(matches!(parsed.command(), Command::Noop));
//! ```
//!
//! 真实会话（duplex 流 + 临时 store）的用法见 `tests/support/mod.rs`。

#![forbid(unsafe_code)]

pub mod ast;
pub mod auth;
pub mod datetime;
pub mod error;
pub mod limits;
pub mod mime;
pub mod parser;
pub mod response;
pub mod serve;
pub mod session;
pub mod transport;
pub mod utf7;

pub use ast::{Command, CommandArena, ParsedCommand, StrRef};
pub use auth::{AuthError, AuthIdentity, AuthMechanism, Authenticator, Credentials, TlsUpgrader};
pub use error::{ErrorClass, ParseError};
pub use limits::Limits;
pub use parser::{CommandParser, Frame, Framing, FramingEvent, ParserConfig, parse_command};
pub use response::{BadReason, FatalReason, ImapError, NoReason};
pub use serve::{
    ConnectionContext, PerIpLimiter, PerIpPermit, Server, serve_connection, serve_secure_connection,
};
pub use session::{EventBus, MailboxEvent, MailboxEventKind, ServerConfig, Session, Shutdown};
pub use transport::PlainStream;
