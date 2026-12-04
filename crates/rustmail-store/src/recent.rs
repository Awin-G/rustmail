//! `\Recent` 语义（`RFC 3501 §2.3.2`）。
//!
//! `\Recent` 不是持久 flag，而是"**自上次某个会话 SELECT/EXAMINE 以来新到达**"的
//! 一次性标记：同一封邮件只能被一个会话看到 `\Recent`。
//!
//! 工程实现（见 `docs/architecture/storage.md` §8）：
//!
//! - `mailboxes.last_seen_uid` 记录上次被会话看到的最大 UID；
//! - `uid > last_seen_uid` 的邮件就是 `\Recent` 候选；
//! - [`claim`] 在一个事务里推进 `last_seen_uid`（索引是真相源），调用方再把文件从
//!   `new/` rename 到 `cur/`；若 rename 与索引更新之间崩溃，校准会以目录位置为准修复，
//!   且不会把同一封再次判成 `\Recent`。
//!
//! 注意：`EXAMINE` 与 `SELECT` 行为相同，**也**消耗 `\Recent`（`RFC 3501 §6.3.2`）。

pub use crate::index::RecentClaim;

use crate::error::Result;
use crate::index::Index;

/// 认领当前所有 `\Recent` 邮件（推进 `last_seen_uid`）。
pub fn claim(index: &Index, mailbox_id: i64) -> Result<RecentClaim> {
    index.claim_recent(mailbox_id)
}

/// 只读查看尚未认领的 `\Recent` UID，不推进 `last_seen_uid`。
pub fn peek(index: &Index, mailbox_id: i64) -> Result<Vec<u32>> {
    index.peek_recent(mailbox_id)
}

/// 某 UID 在给定 `last_seen_uid` 下是否为 `\Recent`。
pub fn is_recent(uid: u32, last_seen_uid: u32) -> bool {
    uid > last_seen_uid
}

/// `STATUS ... RECENT` 用的计数（不认领）。
pub fn count(index: &Index, mailbox_id: i64) -> Result<u32> {
    Ok(index.stats(mailbox_id)?.recent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_boundary_is_strictly_greater() {
        assert!(is_recent(1, 0));
        assert!(!is_recent(1, 1));
        assert!(is_recent(u32::MAX, u32::MAX - 1));
    }
}
