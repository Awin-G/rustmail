//! 存储层错误。
//!
//! 协议层需要把每种错误映射到 SMTP / IMAP 应答码，因此这里保持**有类型**，
//! 不用字符串拼接错误（`AGENTS.md` §3）。

use std::path::PathBuf;

/// 存储操作结果。
pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("I/O 错误（{path}）: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("SQLite 错误: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("读取邮件流失败: {0}")]
    Stream(#[source] std::io::Error),

    #[error("非法用户名: {0}")]
    InvalidUser(String),

    #[error("非法邮箱名: {0}")]
    InvalidMailboxName(String),

    #[error("邮箱不存在: {0}")]
    MailboxNotFound(String),

    #[error("邮箱已存在: {0}")]
    MailboxExists(String),

    #[error("INBOX 不能被删除（RFC 3501 §6.3.4）")]
    CannotDeleteInbox,

    #[error("邮箱 {0} 含子邮箱，必须先删除子邮箱（RFC 3501 §6.3.4）")]
    MailboxHasChildren(String),

    #[error("非法改名: {0}")]
    InvalidRename(String),

    #[error("非法 keyword: {0}")]
    InvalidKeyword(String),

    #[error("消息不存在: mailbox#{mailbox_id} UID {uid}")]
    MessageNotFound { mailbox_id: i64, uid: u32 },

    #[error("超出配额: 已用 {usage} + 本次 {requested} > 上限 {limit}")]
    OverQuota {
        usage: u64,
        limit: u64,
        requested: u64,
    },

    #[error("单封邮件超过上限: {actual} > {limit}")]
    MessageTooLarge { limit: u64, actual: u64 },

    #[error("邮箱 {mailbox} 的 UID 已耗尽，必须递增 UIDVALIDITY")]
    UidExhausted { mailbox: String },

    #[error("索引损坏: {0}")]
    CorruptIndex(String),

    #[error("后台任务失败: {0}")]
    Task(String),
}

impl StoreError {
    /// 包装带路径的 I/O 错误。
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// SMTP 的 452 / IMAP 的 `NO [OVERQUOTA]` 判据。
    pub fn is_over_quota(&self) -> bool {
        matches!(self, Self::OverQuota { .. } | Self::MessageTooLarge { .. })
    }

    /// 是否属于"重试可能成功"的瞬时错误（协议层据此回 4xx / `NO`）。
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Io { .. } | Self::Sqlite(_) | Self::Stream(_) | Self::Task(_)
        )
    }
}

impl From<tokio::task::JoinError> for StoreError {
    fn from(err: tokio::task::JoinError) -> Self {
        Self::Task(err.to_string())
    }
}
