//! 邮箱级的索引事务：删除、改名、整箱搬移（`RENAME INBOX` 特例）。
//!
//! 与 [`crate::maildir`] 的目录操作配合使用：调用方（[`crate::Store`]）保证
//! **先做文件系统 rename（原子）再提交这里的索引事务**，崩溃窗口由
//! [`crate::Store::recover`] 校准（`docs/architecture/storage.md` §5）。

use rusqlite::params;

use crate::error::{Result, StoreError};
use crate::index::{Index, MailboxMeta};
use crate::sql::*;

impl Index {
    /// 只补写为空的 `special_use`（`NULL → Some`），返回是否真的写入。
    ///
    /// 用于导入账号的默认邮箱修复（[`crate::Store::ensure_default_mailboxes`]）：
    /// 用户手工建过同名邮箱时，目录、UID、UIDVALIDITY、邮件都不能动，只把
    /// `RFC 6154` 的 SPECIAL-USE 属性补上，客户端才能识别 `\Junk` / `\Sent` 等；
    /// **已有属性不会被覆盖**（`WHERE special_use IS NULL`）。
    pub fn fill_special_use(&self, name: &str, special_use: &str) -> Result<bool> {
        self.with_write(|conn| {
            let changed = conn.execute(
                "UPDATE mailboxes SET special_use = ?1 WHERE name = ?2 AND special_use IS NULL",
                params![special_use, name],
            )?;
            Ok(changed > 0)
        })
    }

    /// 直接子邮箱数量（`DELETE` 前判定"有子级不许删"，`RFC 3501 §6.3.4`）。
    pub fn child_count(&self, mailbox_id: i64, name: &str) -> Result<u32> {
        let count: i64 = self.query_one(SELECT_CHILD_COUNT, params![mailbox_id, name], |row| {
            row.get(0)
        })?;
        u32::try_from(count).map_err(|_| StoreError::CorruptIndex(format!("子邮箱数越界: {count}")))
    }

    /// 全部后代邮箱（按名字升序）。
    pub fn descendants(&self, mailbox_id: i64, name: &str) -> Result<Vec<MailboxMeta>> {
        self.query_all(SELECT_DESCENDANTS, params![mailbox_id, name], map_mailbox)
    }

    /// 删除邮箱索引行：返回释放的字节数（调用方据此扣减配额缓存）。
    ///
    /// 事务内同时清理 `messages`（外键级联）、`keywords`、`vanish`、`subscriptions`，
    /// 并刷新 `child_count`。`uidvalidity` 记录**不**清理：保留历史值让
    /// "DELETE 后重建" 必然拿到更大的 UIDVALIDITY（`RFC 3501 §2.3.1.1`）。
    pub fn delete_mailbox_row(&self, mailbox_id: i64, name: &str) -> Result<u64> {
        self.tx(|tx| {
            let total: i64 = tx.query_row(SUM_SIZE_FOR_MAILBOX, [mailbox_id], |row| row.get(0))?;
            tx.execute(DELETE_MAILBOX_KEYWORDS, [mailbox_id])?;
            tx.execute(DELETE_MAILBOX_VANISH, [mailbox_id])?;
            tx.execute(DELETE_SUBSCRIPTION, [name])?;
            tx.execute(DELETE_MAILBOX_ROW, [mailbox_id])?;
            sub_usage(tx, u64::try_from(total.max(0)).unwrap_or(0))?;
            tx.execute(REFRESH_CHILD_COUNTS, [])?;
            Ok(u64::try_from(total.max(0)).unwrap_or(0))
        })
    }

    /// 单事务把一批邮箱改名（`RENAME` 的索引侧），同步订阅表与 `child_count`。
    ///
    /// `pairs` 是 `(mailbox_id, 新名字)`；UIDVALIDITY / uidnext / modseq / flags 全部保留。
    pub fn rename_mailbox_rows(&self, pairs: &[(i64, String)]) -> Result<()> {
        if pairs.is_empty() {
            return Ok(());
        }
        self.tx(|tx| {
            for (id, new_name) in pairs {
                let old_name: String = tx
                    .query_row("SELECT name FROM mailboxes WHERE id = ?1", [id], |row| {
                        row.get(0)
                    })
                    .map_err(|_| StoreError::CorruptIndex(format!("邮箱 #{id} 不存在")))?;
                tx.execute(UPDATE_MAILBOX_NAME, params![id, new_name])?;
                tx.execute(UPDATE_SUBSCRIPTION_NAME, params![old_name, new_name])?;
            }
            tx.execute(REFRESH_CHILD_COUNTS, [])?;
            Ok(())
        })
    }

    /// 把 `from_id` 的全部邮件搬到 `to_id`（`RENAME INBOX` 专用）。
    ///
    /// - UID / flags / keyword / 文件名 / INTERNALDATE 原样保留（UID 跨邮箱搬移后
    ///   `UIDVALIDITY` 已变化，客户端会重新同步，这里保留 UID 只为让磁盘文件名与
    ///   索引一致、并让校准可以复用 UID 前缀）；
    /// - 源邮箱逐封写 `vanish` 墓碑并推进一次 modseq（QRESYNC 客户端会看到
    ///   `VANISHED (EARLIER)`）；
    /// - 目标邮箱 `uidnext` 抬到 `max_uid + 1`，`highest_modseq` 保持默认值 1
    ///   （搬入的消息 modseq 统一记 1，避免出现"客户端从未见过的 modseq"）。
    pub fn move_messages_between(&self, from_id: i64, to_id: i64) -> Result<()> {
        if from_id == to_id {
            return Ok(());
        }
        self.tx(|tx| {
            let source_modseq = bump_modseq(tx, from_id)?;
            let expunged_at = crate::now_unix();
            let messages = {
                let mut stmt = tx.prepare(SELECT_MESSAGES)?;
                let rows = stmt.query_map([from_id], map_message)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut max_uid = 0u32;
            for message in &messages {
                tx.execute(
                    INSERT_MOVED_MESSAGE,
                    params![
                        to_id,
                        i64::from(message.uid),
                        1i64,
                        message.internaldate,
                        i64::try_from(message.size).unwrap_or(i64::MAX),
                        i64::from(message.flags.db_bits()),
                        message.filename,
                        message.msgid,
                        message.subject_collapsed,
                    ],
                )?;
                let keywords = {
                    let mut stmt = tx.prepare(SELECT_MESSAGE_KEYWORDS)?;
                    let rows = stmt.query_map(params![from_id, i64::from(message.uid)], |row| {
                        row.get::<_, String>(0)
                    })?;
                    rows.collect::<rusqlite::Result<Vec<String>>>()?
                };
                for keyword in &keywords {
                    tx.execute(
                        INSERT_KEYWORD,
                        params![to_id, i64::from(message.uid), keyword],
                    )?;
                }
                tx.execute(
                    DELETE_MESSAGE_KEYWORDS,
                    params![from_id, i64::from(message.uid)],
                )?;
                tx.execute(DELETE_MESSAGE, params![from_id, i64::from(message.uid)])?;
                tx.execute(
                    INSERT_VANISH,
                    params![
                        from_id,
                        i64::from(message.uid),
                        i64::try_from(source_modseq).unwrap_or(i64::MAX),
                        expunged_at
                    ],
                )?;
                max_uid = max_uid.max(message.uid);
            }
            tx.execute(SET_UIDNEXT_FLOOR, params![to_id, i64::from(max_uid) + 1])?;
            tx.execute(REFRESH_CHILD_COUNTS, [])?;
            Ok(())
        })
    }

    /// `mailboxes.highest_modseq`（CONDSTORE `HIGHESTMODSEQ` 应答）。
    pub fn highest_modseq(&self, mailbox_id: i64) -> Result<u64> {
        self.query_one(
            "SELECT highest_modseq FROM mailboxes WHERE id = ?1",
            [mailbox_id],
            |row| u64_col(row, 0),
        )
    }
}
