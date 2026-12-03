//! 索引 schema、SQL 语句常量与行映射（`index` 的私有支撑模块）。
//!
//! 所有 SQL 都是**静态字符串 + 参数绑定**：动态条件用 `?N IS NULL OR ...` 表达，
//! 不做任何值拼接。

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};

use crate::error::{Result, StoreError};
use crate::flags::Flags;
use crate::index::{MailboxMeta, MessageMeta, NewMessage};

/// 索引 schema 版本（`PRAGMA user_version`）。
pub(crate) const SCHEMA_VERSION: i64 = 2;
pub(crate) const BUSY_TIMEOUT_MS: u64 = 5000;

pub(crate) const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS mailboxes (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  uidvalidity INTEGER NOT NULL,
  uidnext INTEGER NOT NULL,
  highest_modseq INTEGER NOT NULL DEFAULT 1,
  last_seen_uid INTEGER NOT NULL DEFAULT 0,
  special_use TEXT,
  child_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS messages (
  mailbox_id INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  uid INTEGER NOT NULL,
  modseq INTEGER NOT NULL,
  internaldate INTEGER NOT NULL,
  size INTEGER NOT NULL,
  flags INTEGER NOT NULL,
  filename TEXT NOT NULL,
  msgid TEXT,
  subject_collapsed TEXT,
  -- ENVELOPE / BODYSTRUCTURE 摘要缓存（渲染结果是纯函数：内容不可变，缓存永不失效）。
  envelope_summary TEXT,
  body_summary TEXT,
  bodystructure_summary TEXT,
  PRIMARY KEY (mailbox_id, uid)
);
CREATE INDEX IF NOT EXISTS idx_messages_msgid ON messages(msgid);
CREATE INDEX IF NOT EXISTS idx_messages_modseq ON messages(mailbox_id, modseq);
CREATE INDEX IF NOT EXISTS idx_messages_filename ON messages(mailbox_id, filename);

CREATE TABLE IF NOT EXISTS vanish (
  mailbox_id INTEGER NOT NULL,
  uid INTEGER NOT NULL,
  modseq INTEGER NOT NULL,
  expunged_at INTEGER NOT NULL,
  PRIMARY KEY (mailbox_id, uid)
);
CREATE INDEX IF NOT EXISTS idx_vanish_modseq ON vanish(mailbox_id, modseq);

CREATE TABLE IF NOT EXISTS conv (
  msgid TEXT PRIMARY KEY,
  thread_id TEXT
);

-- 自定义 keyword（RFC 3501 §2.3.2）：与 messages.flags 位掩码分开存，
-- 主键保证同一邮件同一 keyword 只有一行；删除消息/邮箱时必须手动清理（无外键）。
CREATE TABLE IF NOT EXISTS keywords (
  mailbox_id INTEGER NOT NULL,
  uid INTEGER NOT NULL,
  keyword TEXT NOT NULL,
  PRIMARY KEY (mailbox_id, uid, keyword)
);
CREATE INDEX IF NOT EXISTS idx_keywords_keyword ON keywords(keyword);

-- 总账要求 M1 建表：QUOTA 用量与写路径同事务更新。
CREATE TABLE IF NOT EXISTS quota (
  resource TEXT PRIMARY KEY,
  usage INTEGER NOT NULL DEFAULT 0,
  "limit" INTEGER NOT NULL
);

-- 总账要求 M1 建表：SUBSCRIBE / LSUB。
CREATE TABLE IF NOT EXISTS subscriptions (
  mailbox TEXT PRIMARY KEY
);
"#;

pub(crate) const SELECT_MAILBOX_BY_NAME: &str = "SELECT id, name, uidvalidity, uidnext, highest_modseq, last_seen_uid, special_use, child_count FROM mailboxes WHERE name = ?1";
pub(crate) const SELECT_MAILBOX_BY_ID: &str = "SELECT id, name, uidvalidity, uidnext, highest_modseq, last_seen_uid, special_use, child_count FROM mailboxes WHERE id = ?1";
pub(crate) const SELECT_ALL_MAILBOXES: &str = "SELECT id, name, uidvalidity, uidnext, highest_modseq, last_seen_uid, special_use, child_count FROM mailboxes ORDER BY name";
pub(crate) const SELECT_MESSAGE: &str = "SELECT uid, modseq, internaldate, size, flags, filename, msgid, subject_collapsed FROM messages WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const SELECT_MESSAGE_BY_FILENAME: &str = "SELECT uid, modseq, internaldate, size, flags, filename, msgid, subject_collapsed FROM messages WHERE mailbox_id = ?1 AND filename = ?2 LIMIT 1";
pub(crate) const SELECT_MESSAGES: &str = "SELECT uid, modseq, internaldate, size, flags, filename, msgid, subject_collapsed FROM messages WHERE mailbox_id = ?1 ORDER BY uid";
pub(crate) const SELECT_UIDS: &str = "SELECT uid FROM messages WHERE mailbox_id = ?1 ORDER BY uid";
pub(crate) const SELECT_MESSAGES_RANGE: &str = "SELECT uid, modseq, internaldate, size, flags, filename, msgid, subject_collapsed FROM messages WHERE mailbox_id = ?1 AND uid >= ?2 AND uid <= ?3 ORDER BY uid";
pub(crate) const SELECT_MESSAGES_CHANGED: &str = "SELECT uid, modseq, internaldate, size, flags, filename, msgid, subject_collapsed FROM messages WHERE mailbox_id = ?1 AND modseq > ?2 ORDER BY uid";
pub(crate) const SELECT_MESSAGES_FILTERED: &str = "SELECT uid, modseq, internaldate, size, flags, filename, msgid, subject_collapsed FROM messages WHERE mailbox_id = ?1 AND (?2 IS NULL OR uid >= ?2) AND (?3 IS NULL OR uid <= ?3) AND (flags & ?4) = ?4 AND (flags & ?5) = 0 AND (?6 IS NULL OR modseq > ?6) ORDER BY uid LIMIT ?7 OFFSET ?8";
pub(crate) const INSERT_MESSAGE: &str = "INSERT INTO messages (mailbox_id, uid, modseq, internaldate, size, flags, filename, msgid, subject_collapsed) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";
pub(crate) const DELETE_MESSAGE: &str = "DELETE FROM messages WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const SELECT_MESSAGE_SIZE: &str =
    "SELECT size FROM messages WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const UPDATE_MESSAGE_FLAGS: &str =
    "UPDATE messages SET flags = ?3, filename = ?4, modseq = ?5 WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const UPDATE_MESSAGE_FILENAME: &str =
    "UPDATE messages SET filename = ?3 WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const UPDATE_MESSAGE_SIZE: &str =
    "UPDATE messages SET size = ?3 WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const INSERT_VANISH: &str =
    "INSERT OR REPLACE INTO vanish (mailbox_id, uid, modseq, expunged_at) VALUES (?1, ?2, ?3, ?4)";
pub(crate) const SELECT_VANISHED: &str =
    "SELECT uid FROM vanish WHERE mailbox_id = ?1 AND modseq > ?2 ORDER BY uid";
pub(crate) const BUMP_MODSEQ: &str = "UPDATE mailboxes SET highest_modseq = highest_modseq + 1 WHERE id = ?1 RETURNING highest_modseq";
pub(crate) const ADVANCE_UIDNEXT: &str = "UPDATE mailboxes SET uidnext = CASE WHEN uidnext <= ?2 THEN ?2 + 1 ELSE uidnext END WHERE id = ?1";
pub(crate) const ALLOCATE_UID: &str =
    "UPDATE mailboxes SET uidnext = uidnext + 1 WHERE id = ?1 AND uidnext <= ?2 RETURNING uidnext";
pub(crate) const ALLOCATE_UID_RANGE: &str = "UPDATE mailboxes SET uidnext = uidnext + ?2 WHERE id = ?1 AND uidnext + ?2 <= ?3 RETURNING uidnext - ?2";
pub(crate) const ADD_USAGE: &str = "UPDATE quota SET usage = usage + ?1 WHERE resource = 'STORAGE'";
pub(crate) const SUB_USAGE: &str =
    "UPDATE quota SET usage = MAX(0, usage - ?1) WHERE resource = 'STORAGE'";
pub(crate) const SELECT_QUOTA: &str =
    "SELECT usage, \"limit\" FROM quota WHERE resource = 'STORAGE'";
pub(crate) const UPSERT_QUOTA: &str = "INSERT INTO quota (resource, usage, \"limit\") VALUES ('STORAGE', ?1, ?2) ON CONFLICT(resource) DO UPDATE SET usage = excluded.usage, \"limit\" = excluded.\"limit\"";
pub(crate) const UPDATE_QUOTA_LIMIT: &str =
    "UPDATE quota SET \"limit\" = ?1 WHERE resource = 'STORAGE'";
pub(crate) const RECALC_USAGE: &str = "UPDATE quota SET usage = (SELECT COALESCE(SUM(size), 0) FROM messages) WHERE resource = 'STORAGE'";
pub(crate) const SUM_SIZE: &str = "SELECT COALESCE(SUM(size), 0) FROM messages";
pub(crate) const SUM_SIZE_FOR_MAILBOX: &str =
    "SELECT COALESCE(SUM(size), 0) FROM messages WHERE mailbox_id = ?1";
pub(crate) const SELECT_LAST_SEEN: &str = "SELECT last_seen_uid FROM mailboxes WHERE id = ?1";
pub(crate) const SELECT_MAX_UID: &str = "SELECT MAX(uid) FROM messages WHERE mailbox_id = ?1";
pub(crate) const SELECT_RECENT_UIDS: &str =
    "SELECT uid FROM messages WHERE mailbox_id = ?1 AND uid > ?2 ORDER BY uid";
pub(crate) const SELECT_PEEK_RECENT: &str = "SELECT uid FROM messages WHERE mailbox_id = ?1 AND uid > (SELECT last_seen_uid FROM mailboxes WHERE id = ?1) ORDER BY uid";
pub(crate) const UPDATE_LAST_SEEN: &str = "UPDATE mailboxes SET last_seen_uid = ?2 WHERE id = ?1";
pub(crate) const REFRESH_CHILD_COUNTS: &str = "UPDATE mailboxes SET child_count = (SELECT COUNT(*) FROM mailboxes AS c WHERE c.id <> mailboxes.id AND substr(c.name, 1, length(mailboxes.name) + 1) = mailboxes.name || '/')";
pub(crate) const UPDATE_UIDVALIDITY: &str =
    "UPDATE mailboxes SET uidvalidity = ?2, uidnext = ?3 WHERE id = ?1";
pub(crate) const SELECT_MESSAGE_SUMMARY: &str = "SELECT envelope_summary, body_summary, bodystructure_summary FROM messages WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const UPDATE_ENVELOPE_SUMMARY: &str =
    "UPDATE messages SET envelope_summary = ?3 WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const UPDATE_BODY_SUMMARY: &str =
    "UPDATE messages SET body_summary = ?3 WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const UPDATE_BODYSTRUCTURE_SUMMARY: &str =
    "UPDATE messages SET bodystructure_summary = ?3 WHERE mailbox_id = ?1 AND uid = ?2";

pub(crate) const SELECT_MESSAGES_COUNT: &str =
    "SELECT COUNT(*) FROM messages WHERE mailbox_id = ?1";

// ---------------------------------------------------------------- keyword

pub(crate) const INSERT_KEYWORD: &str =
    "INSERT OR IGNORE INTO keywords (mailbox_id, uid, keyword) VALUES (?1, ?2, ?3)";
pub(crate) const DELETE_MESSAGE_KEYWORDS: &str =
    "DELETE FROM keywords WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const DELETE_MAILBOX_KEYWORDS: &str = "DELETE FROM keywords WHERE mailbox_id = ?1";
pub(crate) const SELECT_MESSAGE_KEYWORDS: &str =
    "SELECT keyword FROM keywords WHERE mailbox_id = ?1 AND uid = ?2 ORDER BY keyword";
pub(crate) const SELECT_MAILBOX_KEYWORDS: &str =
    "SELECT uid, keyword FROM keywords WHERE mailbox_id = ?1 ORDER BY uid, keyword";

// --------------------------------------------------------------- 邮箱管理

pub(crate) const DELETE_MAILBOX_ROW: &str = "DELETE FROM mailboxes WHERE id = ?1";
pub(crate) const UPDATE_MAILBOX_NAME: &str = "UPDATE mailboxes SET name = ?2 WHERE id = ?1";
pub(crate) const UPDATE_SUBSCRIPTION_NAME: &str =
    "UPDATE subscriptions SET mailbox = ?2 WHERE mailbox = ?1";
pub(crate) const DELETE_SUBSCRIPTION: &str = "DELETE FROM subscriptions WHERE mailbox = ?1";
pub(crate) const DELETE_MAILBOX_VANISH: &str = "DELETE FROM vanish WHERE mailbox_id = ?1";
pub(crate) const SELECT_CHILD_COUNT: &str =
    "SELECT COUNT(*) FROM mailboxes WHERE id <> ?1 AND substr(name, 1, length(?2) + 1) = ?2 || '/'";
pub(crate) const SELECT_DESCENDANTS: &str = "SELECT id, name, uidvalidity, uidnext, highest_modseq, last_seen_uid, special_use, child_count FROM mailboxes WHERE id <> ?1 AND substr(name, 1, length(?2) + 1) = ?2 || '/' ORDER BY name";
pub(crate) const SET_UIDNEXT_FLOOR: &str =
    "UPDATE mailboxes SET uidnext = ?2 WHERE id = ?1 AND uidnext < ?2";
pub(crate) const INSERT_MOVED_MESSAGE: &str = "INSERT OR REPLACE INTO messages (mailbox_id, uid, modseq, internaldate, size, flags, filename, msgid, subject_collapsed) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";

#[derive(Debug, Clone, Copy)]
pub(crate) struct UidValidityRecord {
    pub(crate) uidvalidity: u32,
    pub(crate) uidnext: u32,
}

pub(crate) type UidValidityMap = BTreeMap<String, UidValidityRecord>;

pub(crate) fn open_connection(path: &Path, cache_kib: i64, enable_wal: bool) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;
    if enable_wal {
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") && !mode.eq_ignore_ascii_case("memory") {
            return Err(StoreError::CorruptIndex(format!(
                "无法启用 WAL（journal_mode={mode}），拒绝以不安全模式运行"
            )));
        }
    }
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "cache_size", cache_kib)?;
    Ok(conn)
}

pub(crate) fn migrate(conn: &Connection) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(StoreError::CorruptIndex(format!(
            "索引 schema 版本 {version} 高于本程序支持的 {SCHEMA_VERSION}，拒绝降级打开"
        )));
    }
    conn.execute_batch(SCHEMA_SQL)?;
    // v1 → v2：老库的 messages 表没有 summary 缓存列，ALTER 补上（幂等）。
    for (column, ddl) in [
        (
            "envelope_summary",
            "ALTER TABLE messages ADD COLUMN envelope_summary TEXT",
        ),
        (
            "body_summary",
            "ALTER TABLE messages ADD COLUMN body_summary TEXT",
        ),
        (
            "bodystructure_summary",
            "ALTER TABLE messages ADD COLUMN bodystructure_summary TEXT",
        ),
    ] {
        if !has_column(conn, "messages", column)? {
            conn.execute(ddl, [])?;
        }
    }
    if version < SCHEMA_VERSION {
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    }
    Ok(())
}

/// `PRAGMA table_info` 里是否存在该列（用于安全 ALTER TABLE）。
fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut has = false;
    {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            if name == column {
                has = true;
                break;
            }
        }
    }
    Ok(has)
}

pub(crate) fn load_uidvalidity(path: &Path) -> Result<UidValidityMap> {
    let mut map = UidValidityMap::new();
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(map),
        Err(err) => return Err(StoreError::io(path, err)),
    };
    for line in text.lines() {
        let mut fields = line.split('\t');
        let (Some(name), Some(uidvalidity), Some(uidnext)) =
            (fields.next(), fields.next(), fields.next())
        else {
            tracing::warn!(line, "uidvalidity 文件存在损坏行，已跳过");
            continue;
        };
        let (Ok(uidvalidity), Ok(uidnext)) = (uidvalidity.parse::<u32>(), uidnext.parse::<u32>())
        else {
            tracing::warn!(line, "uidvalidity 文件数字字段损坏，已跳过");
            continue;
        };
        if uidvalidity == 0 {
            tracing::warn!(name, "UIDVALIDITY 为 0 的记录已跳过");
            continue;
        }
        map.insert(
            name.to_string(),
            UidValidityRecord {
                uidvalidity,
                uidnext,
            },
        );
    }
    Ok(map)
}

pub(crate) fn map_mailbox(row: &Row<'_>) -> rusqlite::Result<MailboxMeta> {
    Ok(MailboxMeta {
        id: row.get(0)?,
        name: row.get(1)?,
        uidvalidity: u32_col(row, 2)?,
        uidnext: u32_col(row, 3)?,
        highest_modseq: u64_col(row, 4)?,
        last_seen_uid: u32_col(row, 5)?,
        special_use: row.get(6)?,
        child_count: u32_col(row, 7)?,
    })
}

pub(crate) fn map_message(row: &Row<'_>) -> rusqlite::Result<MessageMeta> {
    Ok(MessageMeta {
        uid: u32_col(row, 0)?,
        modseq: u64_col(row, 1)?,
        internaldate: row.get(2)?,
        size: u64_col(row, 3)?,
        flags: Flags::from_db(row.get::<_, i64>(4)? as u32),
        filename: row.get(5)?,
        msgid: row.get(6)?,
        subject_collapsed: row.get(7)?,
    })
}

pub(crate) fn meta_from_new(uid: u32, modseq: u64, message: &NewMessage<'_>) -> MessageMeta {
    MessageMeta {
        uid,
        modseq,
        internaldate: message.internaldate,
        size: message.size,
        flags: message.flags.persistent(),
        filename: message.filename.to_string(),
        msgid: message.msgid.map(str::to_string),
        subject_collapsed: message.subject_collapsed.map(str::to_string),
    }
}

pub(crate) fn u32_col(row: &Row<'_>, index: usize) -> rusqlite::Result<u32> {
    let value: i64 = row.get(index)?;
    u32::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

pub(crate) fn u64_col(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

pub(crate) fn bump_modseq(tx: &Transaction<'_>, mailbox_id: i64) -> Result<u64> {
    let modseq: i64 = tx.query_row(BUMP_MODSEQ, [mailbox_id], |row| row.get(0))?;
    Ok(modseq.max(0) as u64)
}

pub(crate) fn highest_modseq_in(tx: &Transaction<'_>, mailbox_id: i64) -> Result<u64> {
    let modseq: i64 = tx.query_row(
        "SELECT highest_modseq FROM mailboxes WHERE id = ?1",
        [mailbox_id],
        |row| row.get(0),
    )?;
    Ok(modseq.max(0) as u64)
}

/// 事务内分配单个 UID（`uidnext` 自增，只增不回退）。
///
/// 只改 `mailboxes` 一行，不产生任何消息行；调用方必须在**同一个事务**里插入该 UID
/// 的索引行（APPEND 路径），否则会重新出现「`uidnext` 前进、行还不可见」的窗口。
pub(crate) fn allocate_uid_in(tx: &Transaction<'_>, mailbox_id: i64, mailbox: &str) -> Result<u32> {
    let next: Option<i64> = tx
        .query_row(
            ALLOCATE_UID,
            params![mailbox_id, i64::from(crate::MAX_UID)],
            |row| row.get(0),
        )
        .optional()?;
    match next {
        Some(next) => u32::try_from(next - 1)
            .map_err(|_| StoreError::CorruptIndex(format!("UID 越界: {next}"))),
        None => Err(StoreError::UidExhausted {
            mailbox: mailbox.to_string(),
        }),
    }
}

/// 事务内一次分配 `count` 个连续 UID（MULTIAPPEND），返回起始 UID。
///
/// 与 [`allocate_uid_in`] 相同：必须与索引行插入在同一事务内提交。
pub(crate) fn allocate_uid_range_in(
    tx: &Transaction<'_>,
    mailbox_id: i64,
    mailbox: &str,
    count: u32,
) -> Result<u32> {
    if count == 0 {
        return Err(StoreError::CorruptIndex("UID 区间长度为 0".to_string()));
    }
    let start: Option<i64> = tx
        .query_row(
            ALLOCATE_UID_RANGE,
            params![mailbox_id, i64::from(count), i64::from(crate::MAX_UID) + 1],
            |row| row.get(0),
        )
        .optional()?;
    match start {
        Some(start) => u32::try_from(start)
            .map_err(|_| StoreError::CorruptIndex(format!("UID 区间起点越界: {start}"))),
        None => Err(StoreError::UidExhausted {
            mailbox: mailbox.to_string(),
        }),
    }
}

/// 写入一条**已分配 UID** 的邮件行：modseq 自增 + 配额记账。
///
/// 配额校验由调用方在分配 UID 之前用 [`check_quota`] 完成（避免先 `rename` 再发现超限）。
pub(crate) fn insert_message_row(
    tx: &Transaction<'_>,
    mailbox_id: i64,
    uid: u32,
    message: &NewMessage<'_>,
) -> Result<MessageMeta> {
    let modseq = bump_modseq(tx, mailbox_id)?;
    insert_row(tx, mailbox_id, uid, message, modseq)?;
    add_usage(tx, message.size)?;
    Ok(meta_from_new(uid, modseq, message))
}

/// 批量写入**已分配 UID** 的邮件行（同一事务、同一 modseq、一次配额记账）。
pub(crate) fn insert_message_rows(
    tx: &Transaction<'_>,
    mailbox_id: i64,
    messages: &[(u32, NewMessage<'_>)],
) -> Result<Option<u64>> {
    if messages.is_empty() {
        return Ok(None);
    }
    let total_size = messages.iter().try_fold(0u64, |acc, (_, message)| {
        acc.checked_add(message.size)
            .ok_or_else(|| StoreError::CorruptIndex("批量邮件总大小溢出".to_string()))
    })?;
    let modseq = bump_modseq(tx, mailbox_id)?;
    for (uid, message) in messages {
        insert_row(tx, mailbox_id, *uid, message, modseq)?;
    }
    add_usage(tx, total_size)?;
    Ok(Some(modseq))
}

pub(crate) fn insert_row(
    tx: &Transaction<'_>,
    mailbox_id: i64,
    uid: u32,
    message: &NewMessage<'_>,
    modseq: u64,
) -> Result<()> {
    tx.execute(
        INSERT_MESSAGE,
        params![
            mailbox_id,
            i64::from(uid),
            i64::try_from(modseq).unwrap_or(i64::MAX),
            message.internaldate,
            i64::try_from(message.size)
                .map_err(|_| StoreError::CorruptIndex("邮件大小超过 i64".to_string()))?,
            i64::from(message.flags.db_bits()),
            message.filename,
            message.msgid,
            message.subject_collapsed,
        ],
    )?;
    insert_keywords(tx, mailbox_id, uid, message.keywords)?;
    tx.execute(ADVANCE_UIDNEXT, params![mailbox_id, i64::from(uid)])?;
    Ok(())
}

/// 写入 keyword 行（幂等；空列表是空操作）。
pub(crate) fn insert_keywords(
    tx: &Transaction<'_>,
    mailbox_id: i64,
    uid: u32,
    keywords: &[String],
) -> Result<()> {
    for keyword in keywords {
        tx.execute(INSERT_KEYWORD, params![mailbox_id, i64::from(uid), keyword])?;
    }
    Ok(())
}

/// 用给定集合**替换**某封邮件的 keyword 行（单事务内先删后插）。
pub(crate) fn replace_keywords(
    tx: &Transaction<'_>,
    mailbox_id: i64,
    uid: u32,
    keywords: &[String],
) -> Result<()> {
    tx.execute(DELETE_MESSAGE_KEYWORDS, params![mailbox_id, i64::from(uid)])?;
    insert_keywords(tx, mailbox_id, uid, keywords)
}

pub(crate) fn check_quota(tx: &Transaction<'_>, additional: u64) -> Result<()> {
    let (usage, limit): (i64, i64) =
        tx.query_row(SELECT_QUOTA, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
    let usage = usage.max(0) as u64;
    let limit = limit.max(0) as u64;
    if usage.saturating_add(additional) > limit {
        return Err(StoreError::OverQuota {
            usage,
            limit,
            requested: additional,
        });
    }
    Ok(())
}

pub(crate) fn add_usage(tx: &Transaction<'_>, bytes: u64) -> Result<()> {
    tx.execute(ADD_USAGE, params![i64::try_from(bytes).unwrap_or(i64::MAX)])?;
    Ok(())
}

pub(crate) fn sub_usage(tx: &Transaction<'_>, bytes: u64) -> Result<()> {
    tx.execute(SUB_USAGE, params![i64::try_from(bytes).unwrap_or(i64::MAX)])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_use_memory_budgeted_pragmas() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("index.db");
        let write = open_connection(&db, -1024, true).unwrap();
        let cache: i64 = write
            .query_row("PRAGMA cache_size", [], |row| row.get(0))
            .unwrap();
        assert_eq!(cache, -1024, "写连接页缓存必须为 1MiB");
        let mode: String = write
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        let synchronous: i64 = write
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 1, "synchronous=NORMAL");
        let busy: i64 = write
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();
        assert_eq!(busy, 5000);

        let read = open_connection(&db, -2048, false).unwrap();
        let read_cache: i64 = read
            .query_row("PRAGMA cache_size", [], |row| row.get(0))
            .unwrap();
        assert_eq!(read_cache, -2048, "读连接页缓存必须为 2MiB");
    }
}
