//! 每用户 SQLite 索引（`<user>/.rustmail/index.db`）。
//!
//! schema 与 `docs/architecture/storage.md` §4 一致，并按
//! `docs/protocol/imap-extensions.md`「架构影响总账」一次性预留 M1 必需项：
//! `highest_modseq`、`vanish` 墓碑、`special_use`、`child_count`、`quota`、`subscriptions`。
//!
//! # 连接与内存
//!
//! - 写连接 1 个（`cache_size=-1024`，即 1 MiB），由 [`Mutex`] 串行化；
//! - 读连接池上限 `READ_POOL_MAX` 个（`cache_size=-2048`，即 2 MiB/连接），
//!   与 `docs/architecture/memory-budget.md` 的 2 MiB/活跃用户页缓存预算对齐；
//! - 连接全部惰性创建、随 [`crate::Store`] 的 Drop 关闭，不做跨用户常驻。
//!
//! # UID / UIDVALIDITY
//!
//! - `uidnext` 在事务内 `UPDATE ... RETURNING` 自增，崩溃不会回退，UID 只增不复用；
//! - APPEND 的「分配 UID + 插入消息行 + 配额记账」在**同一个 `BEGIN IMMEDIATE` 事务**
//!   里提交（`Index::tx_immediate`，见 `docs/architecture/storage.md` §5）。读者要么
//!   看不到该 UID，要么看到完整行，不存在「`uidnext` 已前进、行还不可见」的中间态；
//! - 失败回滚后 `uidnext` 会随事务回退，调用方用 `Index::reserve_uidnext_floor` 把
//!   已分发过的 UID 烧掉（该 UID 成为合法空洞，永不复用）；
//! - `uidvalidity` 同时写入 `.rustmail/uidvalidity`（原子替换写）。索引丢失后
//!   重新建库时按该文件递增 UIDVALIDITY（`RFC 3501 §2.3.1.1`）。

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};

use crate::MAX_UID;
use crate::error::{Result, StoreError};
use crate::flags::Flags;
use crate::lock_unpoison;
use crate::maildir::{create_dir_mode, set_file_mode};
use crate::sql::*;

/// 写连接页缓存 1 MiB。
const WRITE_CACHE_KIB: i64 = -1024;
/// 读连接页缓存 2 MiB（`docs/architecture/memory-budget.md` §2）。
const READ_CACHE_KIB: i64 = -2048;
/// 每用户读连接池上限（2 × 2 MiB = 4 MiB，防止多用户时超页缓存预算）。
const READ_POOL_MAX: usize = 2;

/// 邮箱元数据（`mailboxes` 行）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxMeta {
    pub id: i64,
    pub name: String,
    pub uidvalidity: u32,
    pub uidnext: u32,
    pub highest_modseq: u64,
    pub last_seen_uid: u32,
    pub special_use: Option<String>,
    pub child_count: u32,
}

/// 邮件索引元数据（不含正文）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageMeta {
    pub uid: u32,
    pub modseq: u64,
    pub internaldate: i64,
    /// 物理字节数（CRLF 原样，与 `RFC822.SIZE` 同口径）。
    pub size: u64,
    pub flags: Flags,
    pub filename: String,
    pub msgid: Option<String>,
    pub subject_collapsed: Option<String>,
}

/// 新邮件写入参数（正文由 [`crate::maildir`] 负责，这里只有元数据）。
#[derive(Debug, Clone, Copy)]
pub struct NewMessage<'a> {
    pub internaldate: i64,
    pub size: u64,
    pub flags: Flags,
    pub filename: &'a str,
    pub msgid: Option<&'a str>,
    pub subject_collapsed: Option<&'a str>,
    /// 自定义 keyword（空切片表示无 keyword）。
    pub keywords: &'a [String],
}

/// 邮箱聚合统计（`SELECT` / `STATUS` 用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MailboxStats {
    pub messages: u32,
    pub total_size: u64,
    /// `uid > last_seen_uid` 的未认领 `\Recent` 数量。
    pub recent: u32,
    pub unseen: u32,
    pub first_unseen_uid: Option<u32>,
}

/// 配额行（`quota` 表）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaRow {
    pub usage: u64,
    pub limit: u64,
}

/// `\Recent` 认领结果（`RFC 3501 §2.3.2` 的会话独占语义）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentClaim {
    pub uids: Vec<u32>,
    pub previous_last_seen: u32,
    pub new_last_seen: u32,
}

/// 索引查询过滤条件（动态 SQL 用静态语句 + 可选绑定参数表达）。
#[derive(Debug, Clone, Default)]
pub struct MessageFilter {
    pub min_uid: Option<u32>,
    pub max_uid: Option<u32>,
    pub must_have: Flags,
    pub must_not_have: Flags,
    pub changed_since: Option<u64>,
    pub limit: Option<u32>,
    pub offset: u32,
}

impl MessageFilter {
    /// 默认上限，防止一次查询把 10 万行元数据全拉进内存。
    pub const DEFAULT_LIMIT: u32 = 10_000;
}

/// 每用户索引。线程安全：写串行化，读走独立连接池。
pub struct Index {
    db_path: PathBuf,
    meta_dir: PathBuf,
    write: Mutex<Connection>,
    reads: Mutex<Vec<Connection>>,
    uidvalidity: Mutex<UidValidityMap>,
    quota_limit: u64,
}

impl Index {
    /// 打开（必要时创建）索引库，并做 UIDVALIDITY / 配额对账。
    pub fn open(db_path: impl Into<PathBuf>, quota_limit: u64) -> Result<Self> {
        let db_path = db_path.into();
        let meta_dir = db_path
            .parent()
            .ok_or_else(|| {
                StoreError::CorruptIndex(format!("索引路径无父目录: {}", db_path.display()))
            })?
            .to_path_buf();
        create_dir_mode(&meta_dir, 0o700)?;
        let existed = db_path.exists();
        let conn = open_connection(&db_path, WRITE_CACHE_KIB, true)?;
        migrate(&conn)?;
        if !existed {
            set_file_mode(&db_path, 0o600)?;
        }
        let uidvalidity = load_uidvalidity(&meta_dir.join("uidvalidity"))?;
        let index = Self {
            db_path,
            meta_dir,
            write: Mutex::new(conn),
            reads: Mutex::new(Vec::new()),
            uidvalidity: Mutex::new(uidvalidity),
            quota_limit,
        };
        index.init_quota()?;
        index.reconcile_uidvalidity()?;
        index.persist_uidvalidity()?;
        Ok(index)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn meta_dir(&self) -> &Path {
        &self.meta_dir
    }

    pub fn quota_limit(&self) -> u64 {
        self.quota_limit
    }

    /// 关闭时合并 WAL（进程优雅退出；非必需，SQLite 崩溃自恢复）。
    pub fn checkpoint(&self) -> Result<()> {
        self.with_write(|conn| {
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_row| Ok(()))?;
            Ok(())
        })
    }

    // ---------------------------------------------------------------- 邮箱

    /// 幂等创建邮箱索引行；返回最新元数据。
    pub fn ensure_mailbox(&self, name: &str, special_use: Option<&str>) -> Result<MailboxMeta> {
        if let Some(meta) = self.mailbox_by_name(name)? {
            return Ok(meta);
        }
        let conn = lock_unpoison(&self.write);
        let exists: Option<i64> = conn
            .query_row("SELECT id FROM mailboxes WHERE name = ?1", [name], |row| {
                row.get(0)
            })
            .optional()?;
        if exists.is_none() {
            let uidvalidity = self.next_uidvalidity(name)?;
            conn.execute(
                "INSERT OR IGNORE INTO mailboxes (name, uidvalidity, uidnext, highest_modseq, last_seen_uid, special_use) VALUES (?1, ?2, 1, 1, 0, ?3)",
                params![name, i64::from(uidvalidity), special_use],
            )?;
            conn.execute(REFRESH_CHILD_COUNTS, [])?;
        }
        drop(conn);
        self.persist_uidvalidity()?;
        self.mailbox_by_name(name)?
            .ok_or_else(|| StoreError::CorruptIndex(format!("邮箱创建后仍查不到: {name}")))
    }

    pub fn mailbox_by_name(&self, name: &str) -> Result<Option<MailboxMeta>> {
        self.query_opt(SELECT_MAILBOX_BY_NAME, [name], map_mailbox)
    }

    pub fn mailbox_by_id(&self, mailbox_id: i64) -> Result<Option<MailboxMeta>> {
        self.query_opt(SELECT_MAILBOX_BY_ID, [mailbox_id], map_mailbox)
    }

    pub fn mailboxes(&self) -> Result<Vec<MailboxMeta>> {
        self.query_all(SELECT_ALL_MAILBOXES, [], map_mailbox)
    }

    /// 事务内分配一个 UID（`uidnext` 自增后不可回退）。
    ///
    /// 仅用于「文件已存在、只需给它一个 UID」的校准路径（重复项重分配）。
    /// APPEND 路径**不能**分两步（先分配再插入），必须走
    /// `Index::tx_immediate` 里的 `allocate_uid_in` + `insert_message_row`。
    pub fn allocate_uid(&self, mailbox_id: i64, mailbox: &str) -> Result<u32> {
        self.tx(|tx| allocate_uid_in(tx, mailbox_id, mailbox))
    }

    /// 失败回滚后把 `uidnext` 抬回「已分发过的最大 UID + 1」，保持「UID 分配后不复用」。
    ///
    /// 事务回滚会把 `uidnext` 一起退回；若不补这一步，同一个 UID 会被下一次 APPEND
    /// 复用。这里只前进不后退、只改 `mailboxes` 一行，不会让读者看到「有 UID 无行」的
    /// 可观察消息——被烧掉的 UID 成为合法空洞（`RFC 3501 §2.3.1.1` 允许 UID 不连续）。
    pub(crate) fn reserve_uidnext_floor(&self, mailbox_id: i64, next: u32) -> Result<()> {
        self.tx(|tx| {
            tx.execute(SET_UIDNEXT_FLOOR, params![mailbox_id, i64::from(next)])?;
            Ok(())
        })
    }

    // ------------------------------------------------------------- 写消息

    /// 校准补录：**不**因配额拒绝（磁盘是真相源），但仍计入用量。
    pub fn adopt_message(
        &self,
        mailbox_id: i64,
        uid: u32,
        message: &NewMessage<'_>,
    ) -> Result<MessageMeta> {
        self.tx(|tx| {
            let modseq = bump_modseq(tx, mailbox_id)?;
            insert_row(tx, mailbox_id, uid, message, modseq)?;
            add_usage(tx, message.size)?;
            Ok(meta_from_new(uid, modseq, message))
        })
    }

    /// 更新 flags 与文件名，返回新 modseq（`CONDSTORE` 的唯一变更入口）。
    ///
    /// keyword 不受影响（外部工具只能看到 Maildir 系统 flag，keyword 以索引为准）。
    pub fn update_flags(
        &self,
        mailbox_id: i64,
        uid: u32,
        flags: Flags,
        filename: &str,
    ) -> Result<u64> {
        let keywords = self.keywords(mailbox_id, uid)?;
        self.update_flags_and_keywords(mailbox_id, uid, flags, filename, &keywords)
    }

    /// 只更新文件名（`new/ → cur/` 的 `\Recent` 认领），不改变 modseq。
    pub fn update_filename(&self, mailbox_id: i64, uid: u32, filename: &str) -> Result<()> {
        self.tx(|tx| {
            let changed = tx.execute(
                UPDATE_MESSAGE_FILENAME,
                params![mailbox_id, i64::from(uid), filename],
            )?;
            if changed == 0 {
                return Err(StoreError::MessageNotFound { mailbox_id, uid });
            }
            Ok(())
        })
    }

    /// 校准探测到文件大小变化时更新（返回有符号增量，用于配额校正）。
    pub fn update_size(&self, mailbox_id: i64, uid: u32, size: u64) -> Result<i64> {
        self.tx(|tx| {
            let old: Option<i64> = tx
                .query_row(
                    SELECT_MESSAGE_SIZE,
                    params![mailbox_id, i64::from(uid)],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(old) = old else {
                return Err(StoreError::MessageNotFound { mailbox_id, uid });
            };
            let new_size = i64::try_from(size)
                .map_err(|_| StoreError::CorruptIndex("size 超过 i64".to_string()))?;
            if old == new_size {
                return Ok(0);
            }
            tx.execute(
                UPDATE_MESSAGE_SIZE,
                params![mailbox_id, i64::from(uid), new_size],
            )?;
            if new_size > old {
                add_usage(tx, (new_size - old) as u64)?;
            } else {
                sub_usage(tx, (old - new_size) as u64)?;
            }
            Ok(new_size - old)
        })
    }

    /// 删除消息并写 QRESYNC 墓碑；幂等（不存在则跳过）。返回新 modseq。
    pub fn remove_messages(&self, mailbox_id: i64, uids: &[u32]) -> Result<u64> {
        if uids.is_empty() {
            return self.highest_modseq(mailbox_id);
        }
        self.tx(|tx| {
            let mut total_size = 0u64;
            let mut existing = Vec::new();
            for uid in uids {
                let size: Option<i64> = tx
                    .query_row(
                        SELECT_MESSAGE_SIZE,
                        params![mailbox_id, i64::from(*uid)],
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(size) = size {
                    total_size = total_size.saturating_add(size.max(0) as u64);
                    existing.push(*uid);
                }
            }
            if existing.is_empty() {
                return highest_modseq_in(tx, mailbox_id);
            }
            let modseq = bump_modseq(tx, mailbox_id)?;
            let expunged_at = crate::now_unix();
            for uid in &existing {
                tx.execute(DELETE_MESSAGE, params![mailbox_id, i64::from(*uid)])?;
                tx.execute(
                    DELETE_MESSAGE_KEYWORDS,
                    params![mailbox_id, i64::from(*uid)],
                )?;
                tx.execute(
                    INSERT_VANISH,
                    params![
                        mailbox_id,
                        i64::from(*uid),
                        i64::try_from(modseq).unwrap_or(i64::MAX),
                        expunged_at
                    ],
                )?;
            }
            sub_usage(tx, total_size)?;
            Ok(modseq)
        })
    }

    // ------------------------------------------------------------- 查询

    pub fn message(&self, mailbox_id: i64, uid: u32) -> Result<Option<MessageMeta>> {
        self.query_opt(
            SELECT_MESSAGE,
            params![mailbox_id, i64::from(uid)],
            map_message,
        )
    }

    pub fn message_by_filename(
        &self,
        mailbox_id: i64,
        filename: &str,
    ) -> Result<Option<MessageMeta>> {
        self.query_opt(
            SELECT_MESSAGE_BY_FILENAME,
            params![mailbox_id, filename],
            map_message,
        )
    }

    pub fn messages(&self, mailbox_id: i64) -> Result<Vec<MessageMeta>> {
        self.query_all(SELECT_MESSAGES, [mailbox_id], map_message)
    }

    pub fn uids(&self, mailbox_id: i64) -> Result<Vec<u32>> {
        self.query_all(SELECT_UIDS, [mailbox_id], |row| u32_col(row, 0))
    }

    pub fn messages_in_range(
        &self,
        mailbox_id: i64,
        from_uid: u32,
        to_uid: u32,
    ) -> Result<Vec<MessageMeta>> {
        self.query_all(
            SELECT_MESSAGES_RANGE,
            params![mailbox_id, i64::from(from_uid), i64::from(to_uid)],
            map_message,
        )
    }

    /// CONDSTORE：只返回 `modseq > since` 的邮件。
    pub fn messages_changed_since(&self, mailbox_id: i64, since: u64) -> Result<Vec<MessageMeta>> {
        self.query_all(
            SELECT_MESSAGES_CHANGED,
            params![mailbox_id, i64::try_from(since).unwrap_or(i64::MAX)],
            map_message,
        )
    }

    /// flags / UID / modseq 过滤（SEARCH 元数据键与 FETCH 复用）。
    pub fn messages_filtered(
        &self,
        mailbox_id: i64,
        filter: &MessageFilter,
    ) -> Result<Vec<MessageMeta>> {
        let limit = filter.limit.unwrap_or(MessageFilter::DEFAULT_LIMIT);
        self.query_all(
            SELECT_MESSAGES_FILTERED,
            params![
                mailbox_id,
                filter.min_uid.map(i64::from),
                filter.max_uid.map(i64::from),
                i64::from(filter.must_have.db_bits()),
                i64::from(filter.must_not_have.db_bits()),
                filter
                    .changed_since
                    .map(|since| i64::try_from(since).unwrap_or(i64::MAX)),
                i64::from(limit),
                i64::from(filter.offset),
            ],
            map_message,
        )
    }

    pub fn message_count(&self, mailbox_id: i64) -> Result<u32> {
        let count: i64 = self.query_one(SELECT_MESSAGES_COUNT, [mailbox_id], |row| row.get(0))?;
        u32::try_from(count).map_err(|_| StoreError::CorruptIndex(format!("邮件数越界: {count}")))
    }

    pub fn total_size(&self, mailbox_id: i64) -> Result<u64> {
        let total: i64 = self.query_one(SUM_SIZE_FOR_MAILBOX, [mailbox_id], |row| row.get(0))?;
        u64::try_from(total.max(0))
            .map_err(|_| StoreError::CorruptIndex(format!("总大小越界: {total}")))
    }

    /// `SELECT` / `STATUS` 的聚合读（单条 SQL，避免 N 次查询）。
    pub fn stats(&self, mailbox_id: i64) -> Result<MailboxStats> {
        let guard = self.read()?;
        let last_seen: Option<i64> = guard
            .query_row(SELECT_LAST_SEEN, [mailbox_id], |row| row.get(0))
            .optional()?;
        let last_seen = last_seen
            .ok_or_else(|| StoreError::MailboxNotFound(format!("mailbox#{mailbox_id}")))?;
        let stats = guard.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0), COALESCE(SUM(CASE WHEN uid > ?2 THEN 1 ELSE 0 END), 0), COALESCE(SUM(CASE WHEN (flags & 1) = 0 THEN 1 ELSE 0 END), 0), MIN(CASE WHEN (flags & 1) = 0 THEN uid END) FROM messages WHERE mailbox_id = ?1",
            params![mailbox_id, last_seen],
            |row| {
                Ok(MailboxStats {
                    messages: u32_col(row, 0)?,
                    total_size: u64_col(row, 1)?,
                    recent: u32_col(row, 2)?,
                    unseen: u32_col(row, 3)?,
                    first_unseen_uid: row
                        .get::<_, Option<i64>>(4)?
                        .and_then(|uid| u32::try_from(uid).ok()),
                })
            },
        )?;
        Ok(stats)
    }

    /// 墓碑中 `modseq > since` 的已消失 UID（QRESYNC `VANISHED (EARLIER)`）。
    pub fn vanished_since(&self, mailbox_id: i64, since: u64) -> Result<Vec<u32>> {
        self.query_all(
            SELECT_VANISHED,
            params![mailbox_id, i64::try_from(since).unwrap_or(i64::MAX)],
            |row| u32_col(row, 0),
        )
    }

    /// 该 UID 是否已被 EXPUNGE（墓碑存在）。
    ///
    /// 校准用它判断「索引里没有行」的原因：没有墓碑 = UID 从未分配过，残留文件可以
    /// 复用文件名里的 UID；有墓碑 = 这个 UID 已经分配给过其它邮件并对外宣布消失，
    /// **绝不能**复活（`RFC 3501 §2.3.1.1`：UID 在同一 UIDVALIDITY 内不得复用）。
    pub fn is_vanished(&self, mailbox_id: i64, uid: u32) -> Result<bool> {
        self.query_opt(
            "SELECT 1 FROM vanish WHERE mailbox_id = ?1 AND uid = ?2 LIMIT 1",
            params![mailbox_id, i64::from(uid)],
            |row| row.get::<_, i64>(0),
        )
        .map(|row| row.is_some())
    }

    /// 墓碑保留策略：按天数或总行数裁剪（超限客户端退化为全量同步）。
    ///
    /// `retention_days == 0` 表示立刻清空（运维/测试用途）。
    pub fn gc_vanish(&self, retention_days: u32, max_rows: u64) -> Result<usize> {
        self.tx(|tx| {
            let mut removed = if retention_days == 0 {
                tx.execute("DELETE FROM vanish", [])?
            } else {
                let cutoff = crate::now_unix() - i64::from(retention_days) * 86_400;
                tx.execute("DELETE FROM vanish WHERE expunged_at < ?1", params![cutoff])?
            };
            let count: i64 = tx.query_row("SELECT COUNT(*) FROM vanish", [], |row| row.get(0))?;
            let excess = count.saturating_sub(i64::try_from(max_rows).unwrap_or(i64::MAX));
            if excess > 0 {
                removed += tx.execute(
                    "DELETE FROM vanish WHERE rowid IN (SELECT rowid FROM vanish ORDER BY expunged_at ASC, mailbox_id ASC, uid ASC LIMIT ?1)",
                    params![excess],
                )?;
            }
            Ok(removed)
        })
    }

    // ------------------------------------------------------------- 内部

    fn init_quota(&self) -> Result<()> {
        self.with_write(|conn| {
            let usage: i64 = conn.query_row(SUM_SIZE, [], |row| row.get(0))?;
            conn.execute(
                UPSERT_QUOTA,
                params![usage, i64::try_from(self.quota_limit).unwrap_or(i64::MAX)],
            )?;
            Ok(())
        })
    }

    fn next_uidvalidity(&self, name: &str) -> Result<u32> {
        let mut map = lock_unpoison(&self.uidvalidity);
        // 新值必须严格大于"任何已知 UIDVALIDITY"，保证同一用户的任意两个邮箱
        // （含 DELETE 后重建、RENAME INBOX 的新邮箱）不会拿到同一个值。
        let floor = map
            .values()
            .map(|record| record.uidvalidity)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(u32::try_from(crate::now_unix().max(1)).unwrap_or(MAX_UID));
        let next = match map.get(name) {
            Some(record) if record.uidvalidity >= floor => record
                .uidvalidity
                .checked_add(1)
                .ok_or_else(|| StoreError::CorruptIndex(format!("UIDVALIDITY 溢出: {name}")))?,
            _ => floor,
        };
        map.insert(
            name.to_string(),
            UidValidityRecord {
                uidvalidity: next,
                uidnext: 1,
            },
        );
        Ok(next)
    }

    fn reconcile_uidvalidity(&self) -> Result<()> {
        let mailboxes = self.mailboxes()?;
        let mut updates = Vec::new();
        {
            let mut map = lock_unpoison(&self.uidvalidity);
            for meta in &mailboxes {
                match map.get_mut(&meta.name) {
                    Some(record) => {
                        let uidvalidity = meta.uidvalidity.max(record.uidvalidity);
                        let uidnext = meta.uidnext.max(record.uidnext);
                        record.uidvalidity = uidvalidity;
                        record.uidnext = uidnext;
                        if uidvalidity != meta.uidvalidity || uidnext != meta.uidnext {
                            updates.push((meta.id, uidvalidity, uidnext));
                        }
                    }
                    None => {
                        map.insert(
                            meta.name.clone(),
                            UidValidityRecord {
                                uidvalidity: meta.uidvalidity,
                                uidnext: meta.uidnext,
                            },
                        );
                    }
                }
            }
        }
        for (id, uidvalidity, uidnext) in updates {
            self.with_write(|conn| {
                conn.execute(
                    UPDATE_UIDVALIDITY,
                    params![id, i64::from(uidvalidity), i64::from(uidnext)],
                )?;
                Ok(())
            })?;
        }
        Ok(())
    }

    fn persist_uidvalidity(&self) -> Result<()> {
        let snapshot = lock_unpoison(&self.uidvalidity).clone();
        let mut text = String::with_capacity(snapshot.len() * 32);
        for (name, record) in &snapshot {
            text.push_str(name);
            text.push('\t');
            text.push_str(&record.uidvalidity.to_string());
            text.push('\t');
            text.push_str(&record.uidnext.to_string());
            text.push('\n');
        }
        crate::maildir::atomic_write(&self.meta_dir.join("uidvalidity"), text.as_bytes())
    }

    /// `RENAME` 后把 UIDVALIDITY 历史记录改挂到新名字（保留原值）。
    pub(crate) fn rekey_uidvalidity(&self, pairs: &[(String, String)]) -> Result<()> {
        if pairs.is_empty() {
            return Ok(());
        }
        {
            let mut map = lock_unpoison(&self.uidvalidity);
            for (old_name, new_name) in pairs {
                if let Some(record) = map.remove(old_name) {
                    map.insert(new_name.clone(), record);
                }
            }
        }
        self.persist_uidvalidity()
    }

    pub(crate) fn read(&self) -> Result<ReadGuard<'_>> {
        let pooled = {
            let mut pool = lock_unpoison(&self.reads);
            pool.pop()
        };
        let conn = match pooled {
            Some(conn) => conn,
            None => open_connection(&self.db_path, READ_CACHE_KIB, false)?,
        };
        Ok(ReadGuard {
            index: self,
            conn: Some(conn),
        })
    }

    pub(crate) fn query_all<T>(
        &self,
        sql: &'static str,
        params: impl rusqlite::Params,
        mapper: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>> {
        let guard = self.read()?;
        let mut stmt = guard.prepare(sql)?;
        let rows = stmt.query_map(params, mapper)?;
        Ok(rows.collect::<rusqlite::Result<Vec<T>>>()?)
    }

    pub(crate) fn query_opt<T>(
        &self,
        sql: &'static str,
        params: impl rusqlite::Params,
        mapper: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>> {
        let guard = self.read()?;
        Ok(guard.query_row(sql, params, mapper).optional()?)
    }

    pub(crate) fn query_one<T>(
        &self,
        sql: &'static str,
        params: impl rusqlite::Params,
        mapper: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<T> {
        let guard = self.read()?;
        Ok(guard.query_row(sql, params, mapper)?)
    }

    pub(crate) fn with_write<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        let mut guard = lock_unpoison(&self.write);
        f(&mut guard)
    }

    pub(crate) fn tx<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        self.with_write(|conn| {
            let tx = conn.transaction()?;
            let value = f(&tx)?;
            tx.commit()?;
            Ok(value)
        })
    }

    /// 在 **`BEGIN IMMEDIATE`** 事务里执行写操作并原子提交。
    ///
    /// 用 IMMEDIATE 而不是默认的 DEFERRED：事务一开始就拿到 SQLite 写锁，避免"先读后写"
    /// 时在事务中途升级锁失败；进程内写连接本身由 [`Mutex`] 串行化，所以这只是把
    /// "拿锁"提前到 `BEGIN`（代价可忽略），收益是「分配 UID + 插入索引行 + 配额记账」
    /// 成为**一个**原子提交：任何读者要么看不到该 UID，要么看到完整行。
    ///
    /// APPEND 路径（`crates/rustmail-store/src/commit.rs`）用它完成 B 段。
    pub(crate) fn tx_immediate<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        self.with_write(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let value = f(&tx)?;
            tx.commit()?;
            Ok(value)
        })
    }
}

impl std::fmt::Debug for Index {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Index")
            .field("db_path", &self.db_path)
            .field("quota_limit", &self.quota_limit)
            .finish_non_exhaustive()
    }
}

/// 读连接池的 RAII 守卫：Drop 时归还连接（池满则关闭）。
pub(crate) struct ReadGuard<'a> {
    index: &'a Index,
    conn: Option<Connection>,
}

impl Deref for ReadGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("ReadGuard 的 Connection 在 Drop 前始终存在")
    }
}

impl Drop for ReadGuard<'_> {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        let mut pool = lock_unpoison(&self.index.reads);
        if pool.len() < READ_POOL_MAX {
            pool.push(conn);
        }
    }
}
