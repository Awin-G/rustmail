//! keyword 持久化与"系统 flag + keyword"同事务更新。
//!
//! CONDSTORE 的关键要求：**flag/keyword 变更必须与 `modseq` 递增在同一事务**
//! （`docs/protocol/imap-extensions.md` §2.4.1）。因此这里只有一条写路径：
//! [`Index::update_flags_and_keywords`]，`update_flags` 也委托给它。

use std::collections::HashMap;

use rusqlite::params;

use crate::error::{Result, StoreError};
use crate::flags::{Flags, Keywords};
use crate::index::Index;
use crate::sql::*;

impl Index {
    /// 同时更新系统 flag、文件名与 keyword 集合，返回新 modseq。
    ///
    /// 三者同事务：任一失败整条回滚，`highest_modseq` 不会留下"空跳"。
    pub fn update_flags_and_keywords(
        &self,
        mailbox_id: i64,
        uid: u32,
        flags: Flags,
        filename: &str,
        keywords: &[String],
    ) -> Result<u64> {
        self.tx(|tx| {
            let modseq = bump_modseq(tx, mailbox_id)?;
            let changed = tx.execute(
                UPDATE_MESSAGE_FLAGS,
                params![
                    mailbox_id,
                    i64::from(uid),
                    i64::from(flags.db_bits()),
                    filename,
                    i64::try_from(modseq).unwrap_or(i64::MAX)
                ],
            )?;
            if changed == 0 {
                return Err(StoreError::MessageNotFound { mailbox_id, uid });
            }
            replace_keywords(tx, mailbox_id, uid, keywords)?;
            Ok(modseq)
        })
    }

    /// 只替换 keyword 集合（系统 flag 与文件名不变），返回新 modseq。
    ///
    /// 只用于内部迁移/测试；协议层 `STORE` 应走
    /// [`Index::update_flags_and_keywords`]，保证一次 STORE 只推进一次 modseq。
    pub fn set_keywords(&self, mailbox_id: i64, uid: u32, keywords: &[String]) -> Result<u64> {
        self.tx(|tx| {
            let modseq = bump_modseq(tx, mailbox_id)?;
            let changed = tx.execute(
                "UPDATE messages SET modseq = ?3 WHERE mailbox_id = ?1 AND uid = ?2",
                params![
                    mailbox_id,
                    i64::from(uid),
                    i64::try_from(modseq).unwrap_or(i64::MAX)
                ],
            )?;
            if changed == 0 {
                return Err(StoreError::MessageNotFound { mailbox_id, uid });
            }
            replace_keywords(tx, mailbox_id, uid, keywords)?;
            Ok(modseq)
        })
    }

    /// 某封邮件的 keyword 列表（按名字排序）。
    pub fn keywords(&self, mailbox_id: i64, uid: u32) -> Result<Vec<String>> {
        self.query_all(
            SELECT_MESSAGE_KEYWORDS,
            params![mailbox_id, i64::from(uid)],
            |row| row.get(0),
        )
    }

    /// 批量取 keyword（`FETCH`/`SEARCH` 每批一次查询，避免 N+1 往返）。
    pub fn keywords_for(&self, mailbox_id: i64, uids: &[u32]) -> Result<HashMap<u32, Vec<String>>> {
        let mut map: HashMap<u32, Vec<String>> = HashMap::new();
        if uids.is_empty() {
            return Ok(map);
        }
        let guard = self.read()?;
        let mut stmt = guard.prepare(SELECT_MESSAGE_KEYWORDS)?;
        for uid in uids {
            let rows = stmt.query_map(params![mailbox_id, i64::from(*uid)], |row| row.get(0))?;
            let keywords: Vec<String> = rows.collect::<rusqlite::Result<_>>()?;
            if !keywords.is_empty() {
                map.insert(*uid, keywords);
            }
        }
        Ok(map)
    }

    /// 整个邮箱的 keyword 映射（`SEARCH KEYWORD/UNKEYWORD` 用；只返回有 keyword 的邮件）。
    pub fn all_keywords(&self, mailbox_id: i64) -> Result<HashMap<u32, Vec<String>>> {
        let rows = self.query_all(SELECT_MAILBOX_KEYWORDS, params![mailbox_id], |row| {
            Ok((u32_col(row, 0)?, row.get::<_, String>(1)?))
        })?;
        let mut map: HashMap<u32, Vec<String>> = HashMap::new();
        for (uid, keyword) in rows {
            map.entry(uid).or_default().push(keyword);
        }
        Ok(map)
    }

    /// [`Keywords`] 形式的读取（协议层回显 `FLAGS (...)` 用）。
    pub fn keyword_set(&self, mailbox_id: i64, uid: u32) -> Result<Keywords> {
        let mut set = Keywords::new();
        for keyword in self.keywords(mailbox_id, uid)? {
            // 索引里的名字已经过校验；万一历史数据非法，忽略而不是让整条命令失败。
            let _ = set.insert(&keyword);
        }
        Ok(set)
    }
}
