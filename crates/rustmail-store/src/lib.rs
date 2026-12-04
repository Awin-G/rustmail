//! rustmail-store：Maildir 落盘 + 每用户 SQLite 索引（M1 存储底座）。
//!
//! 本 crate 是 IMAP / SMTP / POP3 的共同底座，只负责"把信安全地放到磁盘上"和
//! "用索引回答 UID / flags / modseq / 配额 / `\Recent` 问题"，不解析协议。
//!
//! # 目录布局（见 `docs/architecture/storage.md` §2）
//!
//! ```text
//! <base>/<user>/
//! ├── Maildir/                  INBOX 根（cur/ new/ tmp/，0700）
//! │   └── .Sent/ .Drafts/ ...    Maildir++ 子邮箱（0700）
//! └── .rustmail/
//!     ├── index.db              SQLite（WAL / synchronous=NORMAL / busy_timeout=5000）
//!     └── uidvalidity           <mailbox>\t<uidvalidity>\t<uidnext>（原子替换写）
//! ```
//!
//! # 不变量
//!
//! 1. **内容永不重写**：flag 变更只 rename 文件名（`:2,<letters>`），正文字节与
//!    `RFC822.SIZE` 不变（与旧系统"标已读改写正文"事故结构性隔离）。
//! 2. **先落盘再 ack**：`tmp/` 流式写（无锁）→ `fsync(file)`（无锁）→ 持有写锁做
//!    `rename(new/)` + 索引事务 → 锁外 `fsync(dir)` / 组提交 → ack。任一步失败完整回滚；
//!    崩溃窗口由 [`Store::recover`] 校准补录或清理。
//! 3. **索引可丢弃**：文件名以 UID 为前缀，索引丢失后按文件名恢复 UID 映射。
//! 4. **UID 只增不复用**：`mailboxes.uidnext` 事务内自增；UIDVALIDITY 另外持久化到
//!    `.rustmail/uidvalidity`，索引重建时递增。
//! 5. **keyword 与摘要缓存**：自定义 keyword 存 `keywords` 表；`ENVELOPE` /
//!    `BODYSTRUCTURE` 的渲染结果缓存在 `messages.*_summary` 列（JSON 无关的纯字节缓存，
//!    内容不可变所以永不失效）。
//! 6. **内存纪律**：每用户 [`Store`] 由调用方按需创建/丢弃（Drop 关闭 SQLite），
//!    crate 内无全局连接池；Maildir 扫描按 [`maildir::SCAN_BATCH`] 分批流式处理；
//!    流式写盘固定 64 KiB 缓冲；SQLite `cache_size` 写连接 1 MiB / 读连接 2 MiB。
//!
//! # 阻塞 IO
//!
//! 本 crate 的同步 API 全部是阻塞的（文件、`fsync`、SQLite），**不得**直接在
//! tokio async 上下文调用；协议层用 [`AsyncStore`]（内部 `spawn_blocking`），
//! 或自行把 [`Store`] 放进 `spawn_blocking` / 专用阻塞线程池。

#![forbid(unsafe_code)]

mod append;
pub mod async_store;
mod commit;
pub mod error;
pub mod flags;
pub mod fsync;
pub mod index;
mod index_flags;
mod index_mailbox;
mod index_summary;
mod index_support;
mod mailbox_admin;
pub mod maildir;
pub mod quota;
pub mod recent;
mod reconcile;
pub mod registry;
mod sql;
pub mod store;
mod store_flags;

use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

pub use async_store::AsyncStore;
pub use error::{Result, StoreError};
pub use flags::{Flags, Keywords, MAX_KEYWORD_LEN, MAX_KEYWORDS, MessageFlags, validate_keyword};
pub use fsync::{
    DEFAULT_MAX_BATCH, DEFAULT_MAX_DELAY, FsyncOps, FsyncPolicy, MAX_BATCH_LIMIT, MAX_DELAY_LIMIT,
    SystemFsync,
};
pub use index::{
    Index, MailboxMeta, MailboxStats, MessageFilter, MessageMeta, NewMessage, QuotaRow, RecentClaim,
};
pub use index_summary::{MessageSummary, SummaryKind};
pub use maildir::{
    DEFAULT_MAILBOXES, DiskEntry, FilenameContext, INBOX, MailboxPaths, MaildirDir, MaildirLayout,
    MaildirWriter, PendingFile, SCAN_BATCH, canonical_filename, ensure_mailbox,
    normalize_mailbox_name, parse_filename, tmp_filename, with_flags,
};
pub use quota::{Quota, QuotaSnapshot};
pub use recent::{claim as claim_recent, is_recent, peek as peek_recent};
pub use registry::StoreRegistry;
pub use store::{
    AppendRequest, DefaultMailboxOutcome, DefaultMailboxReport, DefaultMailboxStatus,
    ReconcileReport, STREAM_CHUNK_BYTES, SelectedMailbox, Store, StoreMetrics, StoreOptions,
    StoredMessage,
};

/// UID 上限（`RFC 3501 §2.3.1.1`：32 位无符号）。
pub const MAX_UID: u32 = u32::MAX;

/// 当前 Unix 秒（UTC）。时间一律 UTC 存储。
pub(crate) fn now_unix() -> i64 {
    unix_secs(SystemTime::now())
}

/// 把 [`SystemTime`] 转成 Unix 秒；早于 epoch 或溢出时回退 0。
pub(crate) fn unix_secs(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

/// 取锁并忽略 poison：存储层不依赖"持锁 panic 后状态一定损坏"的假设，
/// 真正的数据一致性由 SQLite 事务与磁盘原子 rename 保证。
pub(crate) fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
