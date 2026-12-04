//! `Index` 的配额 / 订阅 / `\Recent` 支撑查询。
//!
//! 拆出本文件只为满足"单文件 ≤ 900 行"；这些方法仍是 [`Index`] 的公开 API。

use rusqlite::{OptionalExtension, params};

use crate::error::{Result, StoreError};
use crate::index::{Index, QuotaRow, RecentClaim};
use crate::sql::*;

impl Index {
    // ------------------------------------------------------------- 配额

    pub fn quota_snapshot(&self) -> Result<QuotaRow> {
        self.query_one(SELECT_QUOTA, [], |row| {
            Ok(QuotaRow {
                usage: u64_col(row, 0)?,
                limit: u64_col(row, 1)?,
            })
        })
    }

    /// 从 `SUM(size)` 重算用量（每秒最多一次，供配额缓存校准）。
    pub fn recalc_quota(&self) -> Result<QuotaRow> {
        self.tx(|tx| {
            tx.execute(RECALC_USAGE, [])?;
            let (usage, limit): (i64, i64) =
                tx.query_row(SELECT_QUOTA, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
            Ok(QuotaRow {
                usage: usage.max(0) as u64,
                limit: limit.max(0) as u64,
            })
        })
    }

    pub fn set_quota_limit(&self, limit: u64) -> Result<()> {
        self.with_write(|conn| {
            let changed = conn.execute(
                UPDATE_QUOTA_LIMIT,
                params![i64::try_from(limit).unwrap_or(i64::MAX)],
            )?;
            if changed == 0 {
                return Err(StoreError::CorruptIndex("quota 行缺失".to_string()));
            }
            Ok(())
        })
    }

    // ------------------------------------------------------------- 订阅

    pub fn subscribe(&self, mailbox: &str) -> Result<()> {
        self.with_write(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO subscriptions (mailbox) VALUES (?1)",
                [mailbox],
            )?;
            Ok(())
        })
    }

    pub fn unsubscribe(&self, mailbox: &str) -> Result<()> {
        self.with_write(|conn| {
            conn.execute("DELETE FROM subscriptions WHERE mailbox = ?1", [mailbox])?;
            Ok(())
        })
    }

    pub fn subscriptions(&self) -> Result<Vec<String>> {
        self.query_all(
            "SELECT mailbox FROM subscriptions ORDER BY mailbox",
            [],
            |row| row.get(0),
        )
    }

    // ------------------------------------------------------- \Recent 认领

    /// 认领 `uid > last_seen_uid` 的邮件（单事务），并把 `last_seen_uid` 推进到当前最大 UID。
    ///
    /// 调用方随后负责把对应文件从 `new/` 移到 `cur/`；崩溃由校准修复
    /// （索引已是真相源，不会把同一封再判成 `\Recent`）。
    pub fn claim_recent(&self, mailbox_id: i64) -> Result<RecentClaim> {
        self.tx(|tx| {
            let previous: i64 = tx
                .query_row(SELECT_LAST_SEEN, [mailbox_id], |row| row.get(0))
                .optional()?
                .ok_or_else(|| StoreError::MailboxNotFound(format!("mailbox#{mailbox_id}")))?;
            let uids = {
                let mut stmt = tx.prepare(SELECT_RECENT_UIDS)?;
                let rows = stmt.query_map(params![mailbox_id, previous], |row| u32_col(row, 0))?;
                rows.collect::<rusqlite::Result<Vec<u32>>>()?
            };
            let max_uid: Option<i64> = tx
                .query_row(SELECT_MAX_UID, [mailbox_id], |row| row.get(0))
                .optional()?
                .flatten();
            let new_last_seen = max_uid
                .and_then(|uid| u32::try_from(uid).ok())
                .unwrap_or(previous as u32)
                .max(previous as u32);
            tx.execute(
                UPDATE_LAST_SEEN,
                params![mailbox_id, i64::from(new_last_seen)],
            )?;
            Ok(RecentClaim {
                uids,
                previous_last_seen: u32::try_from(previous).unwrap_or(0),
                new_last_seen,
            })
        })
    }

    /// 只读查看尚未被认领的 `\Recent` UID（`STATUS ... RECENT`）。
    pub fn peek_recent(&self, mailbox_id: i64) -> Result<Vec<u32>> {
        self.query_all(SELECT_PEEK_RECENT, [mailbox_id], |row| u32_col(row, 0))
    }
}
