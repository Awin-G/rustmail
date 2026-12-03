//! APPEND / MULTIAPPEND 的提交段（B）与持久化段（C）。
//!
//! A 段（建 `tmp/` 文件、写内容、`fsync(file)`）在 [`crate::append`] 里**不持写锁**完成；
//! 本模块只处理必须串行化的部分：
//!
//! - **B 段（持写锁）**：配额校验 → 分配 UID → `rename(tmp → new/)` → 索引事务
//!   （SQLite 单写者，微秒级）。A 段产物 [`Staged`] 在这里移交；
//! - **C 段（锁外）**：目录持久化 —— `Always` 由本线程 `fsync(new/)`；`Batched` 交给
//!   组提交协调器，一次目录 fsync 覆盖整批。只有 C 段完成才向客户端 ack
//!   （`docs/architecture/storage.md` §5.2 的「ack 即持久化」红线）。
//!
//! # 与邮箱 `RENAME` 的交互
//!
//! B 段按 A 段记下的 `mailbox_id` 重新解析邮箱，**不按名字**：`RENAME` 保留
//! `mailbox_id`（只改名字与目录），因此 A→B 之间邮箱被改名时，APPEND 落到**同一个
//! 邮箱**（新名字）而不是失败；只有邮箱被 `DELETE`（`mailbox_id` 不存在）才报
//! `MailboxNotFound` 并丢弃 A 段产物。改名会把整个邮箱目录（含 `tmp/`）原子搬走，
//! 所以暂存文件可能换了路径，[`Staged::rebind`] 按当前名字的 `tmp/` 重新定位。
//! 语义见 `docs/architecture/storage.md` §6.1。
//!
//! 失败回滚必须完整覆盖 A/B 的产物：`tmp/` 残文件、已 `rename` 到 `new/`（等待期间
//! 可能被 `SELECT` 认领到 `cur/`）的文件、索引行（`remove_messages` 同事务扣减配额并写
//! QRESYNC 墓碑）。崩溃窗口仍由 [`crate::Store::recover`] 校准兜底。
//!
//! 拆出本文件只为满足「单文件 ≤ 900 行」（`AGENTS.md` §5）。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use crate::error::{Result, StoreError};
use crate::flags::Flags;
use crate::fsync::FsyncPolicy;
use crate::index::{MailboxMeta, NewMessage};
use crate::lock_unpoison;
use crate::maildir::{FilenameContext, PendingFile, canonical_filename};
use crate::sql::{
    allocate_uid_in, allocate_uid_range_in, check_quota, insert_message_row, insert_message_rows,
};
use crate::store::{AppendRequest, Store, StoredMessage};

/// A 段产物：`tmp/` 中已完整写入并 `fsync(file)`、等待 B 段 `rename` 的文件。
#[derive(Debug)]
pub(crate) struct Staged {
    pub(crate) pending: PendingFile,
    /// 纯文件名：A→B 之间邮箱被并发 `RENAME` 后用于兜底清理 / 重新定位
    /// （见 [`Staged::rebind`] 与 [`Store::discard_staged`]）。
    pub(crate) filename: String,
    /// A 段解析出的邮箱 id：`RENAME` 保留 id，B 段据此重新解析当前名字。
    pub(crate) mailbox_id: i64,
}

impl Staged {
    pub(crate) fn new(pending: PendingFile, mailbox_id: i64) -> Self {
        let filename = pending
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_string();
        Self {
            pending,
            filename,
            mailbox_id,
        }
    }

    /// A→B 之间邮箱被 `RENAME` 后重新定位暂存文件。
    ///
    /// `RENAME` 搬的是整个邮箱目录，`tmp/` 里的暂存文件跟着换路径（内容不变），因此
    /// 按**当前**邮箱名的 `tmp/` 用文件名找回即可；`rename(tmp → new/)` 仍在同一个
    /// 文件系统内，不会退化成跨目录拷贝。
    ///
    /// 找不到时返回可重试的 `Io(NotFound)`：邮箱还在索引里却找不到刚写好的暂存文件
    /// 属于异常路径（例如外部工具动了 `tmp/`），交给 [`Store::discard_staged`] 清理。
    fn rebind(&mut self, paths: &crate::maildir::MailboxPaths) -> Result<()> {
        if self.pending.path.exists() {
            return Ok(());
        }
        let candidate = paths.tmp.join(&self.filename);
        if candidate.exists() {
            self.pending.path = candidate;
            return Ok(());
        }
        Err(StoreError::io(
            &self.pending.path,
            std::io::Error::from(std::io::ErrorKind::NotFound),
        ))
    }
}

/// [`Store::commit_pending`] 的输入（减少参数个数，避免 clippy 拦截）。
pub(crate) struct PendingCommit<'a> {
    pub(crate) staged: Staged,
    pub(crate) flags: Flags,
    pub(crate) keywords: &'a [String],
    pub(crate) internaldate: i64,
    pub(crate) msgid: Option<&'a str>,
}

/// 提交段完成后的持久化状态（C 段怎么走）。
pub(crate) enum Durability {
    /// `Always`：锁外同步 `fsync(new/)`。
    Sync(PathBuf),
    /// `Batched`：交给组提交协调器，等覆盖本请求的批次完成。
    Batched(PathBuf),
}

/// C 段目录 fsync 失败后的重试结论（B→C 之间邮箱可能被 `RENAME` / `DELETE`）。
enum DirSyncRetry {
    /// 已按邮箱**当前**名字重新 `fsync` 成功（改名不改变内容持久化语义）。
    Synced,
    /// B→C 之间邮箱被 `DELETE`：索引行已随级联删除消失、文件随目录进了 `.rustmail/trash`，
    /// 没有可回滚的东西，按可重试的明确错误 `MailboxNotFound` 返回。
    MailboxGone,
    /// 真实 I/O 错误（或重试耗尽），调用方回滚文件 + 索引行。
    Failed,
}

/// 单封 APPEND 的提交结果（写锁仍由调用方持有）。
pub(crate) struct Committed {
    message: StoredMessage,
    size: u64,
    durability: Durability,
}

/// MULTIAPPEND 一次提交的整批结果（同一事务、同一 `modseq`）。
pub(crate) struct CommittedBatch {
    messages: Vec<StoredMessage>,
    total_size: u64,
    dir: PathBuf,
}

impl Store {
    /// 当前生效策略（`StoreOptions` + 环境变量覆盖后的值）。
    pub fn fsync_policy(&self) -> FsyncPolicy {
        self.sync.policy()
    }

    /// **B 段（调用方持写锁）**：配额校验 → 分配 UID → `rename(new/)` → 索引事务。
    ///
    /// 这四步在**同一个 `BEGIN IMMEDIATE` 事务**里完成：SQLite 的提交是原子点，
    /// 因此任何并发读者（WAL 读连接）要么看不到这个 UID，要么看到「`uidnext` 已前进 +
    /// 索引行 + 配额记账」的完整状态，不存在「`uidnext` 已前进、行还不可见」的窗口。
    ///
    /// 不做目录 fsync：`Always` 与 `Batched` 都在 [`Self::finalize_append`] 里锁外完成。
    /// 任一步失败都清理 A 段产物；事务回滚后还会把已分配的 UID 烧成空洞
    /// （[`crate::index::Index::reserve_uidnext_floor`]），保证 UID 永不复用。
    pub(crate) fn commit_pending(
        &self,
        mailbox: &str,
        meta: &MailboxMeta,
        request: PendingCommit<'_>,
    ) -> Result<Committed> {
        let PendingCommit {
            staged,
            flags,
            keywords,
            internaldate,
            msgid,
        } = request;
        let mut staged = staged;
        let flags = flags.persistent();
        let paths = match self.layout.mailbox_paths(mailbox) {
            Ok(paths) => paths,
            Err(error) => {
                self.discard_staged(staged);
                return Err(error);
            }
        };
        // A→B 之间邮箱被 RENAME：目录（含 tmp/）已整体搬走，按新名字重新定位暂存文件。
        if let Err(error) = staged.rebind(&paths) {
            self.discard_staged(staged);
            return Err(error);
        }
        let size = staged.pending.size;
        // A 段前置软校验（只读）：超配额时不必先把文件 rename 进 new/。
        // 权威校验与 UID 分配、索引行、配额记账在同一事务里（`check_quota` 见下）。
        if let Err(error) = self.ensure_quota(size) {
            let _ = fs::remove_file(&staged.pending.path);
            return Err(error);
        }
        let mut allocated: Option<u32> = None;
        let mut renamed: Option<PathBuf> = None;
        let outcome = self.index.tx_immediate(|tx| {
            check_quota(tx, size)?;
            let uid = allocate_uid_in(tx, meta.id, mailbox)?;
            allocated = Some(uid);
            let filename = canonical_filename(
                uid,
                size,
                flags,
                &FilenameContext::new(self.options.host.clone(), self.next_seq()),
                true,
            );
            let dest = paths.new.join(&filename);
            if let Err(error) = fs::rename(&staged.pending.path, &dest) {
                return Err(StoreError::io(&dest, error));
            }
            renamed = Some(dest);
            // `MaildirWriter::finish` 已经 `fsync(file)`；这里只计数。
            self.metrics.file_syncs.fetch_add(1, Ordering::Relaxed);
            let new_message = NewMessage {
                internaldate,
                size,
                flags,
                filename: &filename,
                msgid,
                subject_collapsed: None,
                keywords,
            };
            let stored = insert_message_row(tx, meta.id, uid, &new_message)?;
            Ok((uid, filename, stored.modseq))
        });
        match outcome {
            Ok((uid, filename, modseq)) => {
                let durability = if self.sync.is_batched() {
                    Durability::Batched(paths.new.clone())
                } else {
                    Durability::Sync(paths.new.clone())
                };
                Ok(Committed {
                    message: StoredMessage {
                        uid,
                        filename,
                        size,
                        internaldate,
                        flags,
                        modseq,
                    },
                    size,
                    durability,
                })
            }
            Err(error) => {
                // 事务已回滚（`uidnext`、索引行、配额一起退回）；清理磁盘上的 A/B 段产物。
                self.rollback_staged(mailbox, meta.id, &staged, renamed.as_deref(), allocated);
                Err(error)
            }
        }
    }

    /// **C 段（调用方已释放写锁）**：等持久化完成并记账；失败回滚文件 + 索引行 + 配额。
    pub(crate) fn finalize_append(
        &self,
        mailbox: &str,
        meta: &MailboxMeta,
        committed: Committed,
    ) -> Result<StoredMessage> {
        let Committed {
            message,
            size,
            durability,
        } = committed;
        match durability {
            Durability::Sync(dir) => match self.sync.sync_dir(&dir) {
                Ok(()) => {
                    self.metrics.dir_syncs.fetch_add(1, Ordering::Relaxed);
                    self.record_append(size);
                    Ok(message)
                }
                Err(error) => self.finalize_sync_error(mailbox, meta, &message, size, error),
            },
            Durability::Batched(dir) => {
                match self.sync.submit_checked(dir, self.append_inflight()) {
                    Ok(outcome) => {
                        self.record_covered(outcome.leader, outcome.dir_syncs);
                        self.record_append(size);
                        Ok(message)
                    }
                    Err(error) => self.finalize_sync_error(mailbox, meta, &message, size, error),
                }
            }
        }
    }

    /// C 段目录 fsync 失败后的处理：只有「B→C 之间邮箱被并发 `RENAME`」造成的 `ENOENT`
    /// 可以按当前目录重试；其余是真实 I/O 失败，必须回滚。
    fn finalize_sync_error(
        &self,
        mailbox: &str,
        meta: &MailboxMeta,
        message: &StoredMessage,
        size: u64,
        error: StoreError,
    ) -> Result<StoredMessage> {
        if is_not_found(&error) {
            match self.retry_dir_fsync_after_rename(meta.id) {
                DirSyncRetry::Synced => {
                    self.metrics.dir_syncs.fetch_add(1, Ordering::Relaxed);
                    if self.sync.is_batched() {
                        self.metrics.group_commits.fetch_add(1, Ordering::Relaxed);
                    }
                    self.record_append(size);
                    return Ok(message.clone());
                }
                DirSyncRetry::MailboxGone => {
                    // 邮箱在 B→C 之间被 DELETE：B 段提交的索引行已随删邮箱的级联事务消失，
                    // 文件随目录进了 trash（启动清理）。无需回滚，报可重试的明确错误。
                    return Err(StoreError::MailboxNotFound(mailbox.to_string()));
                }
                DirSyncRetry::Failed => {}
            }
        }
        self.rollback_messages(mailbox, meta.id, std::slice::from_ref(message));
        Err(error)
    }

    /// 目录已被并发 `RENAME` 搬走时，按 `mailbox_id`（`RENAME` 不变）解析当前名字，
    /// 对新的 `new/` 目录重试 `fsync`。
    ///
    /// **重试期间持写锁**：`RENAME` 是「先改磁盘目录、再改索引」两步，两步之间有
    /// 「索引还是旧名字、目录已经搬走」的窗口——只在锁外重试时，连续改名会把 4 次
    /// 重试全部撞进撕裂窗口（压力用例实测：`fsync(.Archived/new)` 连续 `ENOENT` 后
    /// APPEND 被误回滚）。持锁后名字与目录不可能再变，一次 `fsync` 必然命中。
    ///
    /// 只在 C 段 `ENOENT` 这个罕见分支上取锁（正常路径 C 段仍完全在锁外），
    /// 不会与 B 段形成锁序环：C 段在调用本函数前已释放写锁，且组提交等待者也不持锁。
    fn retry_dir_fsync_after_rename(&self, mailbox_id: i64) -> DirSyncRetry {
        for _ in 0..4 {
            let _guard = lock_unpoison(&self.write_lock);
            let Ok(meta) = self.index.mailbox_by_id(mailbox_id) else {
                return DirSyncRetry::Failed;
            };
            let Some(meta) = meta else {
                return DirSyncRetry::MailboxGone;
            };
            let Ok(paths) = self.layout.mailbox_paths(&meta.name) else {
                return DirSyncRetry::Failed;
            };
            match self.sync.sync_dir(&paths.new) {
                Ok(()) => return DirSyncRetry::Synced,
                Err(error) if is_not_found(&error) => continue,
                Err(_) => return DirSyncRetry::Failed,
            }
        }
        DirSyncRetry::Failed
    }

    /// **B 段（调用方持写锁）**：MULTIAPPEND 整批 = 一次 UID 区间分配 + 全部 `rename`
    /// + 一次索引事务，**同一个 `BEGIN IMMEDIATE` 事务**。
    ///
    /// 与单封语义一致：失败时删除已 `rename` 的文件与剩余 `tmp/`，并把整段 UID 烧成空洞；
    /// 事务回滚不会留下「区间已占用但行不可见」的中间态。
    pub(crate) fn commit_batch(
        &self,
        mailbox: &str,
        meta: &MailboxMeta,
        staged: Vec<Staged>,
        requests: &[AppendRequest],
        keywords: &[Vec<String>],
        total_size: u64,
    ) -> Result<CommittedBatch> {
        let mut staged = staged;
        let paths = match self.layout.mailbox_paths(mailbox) {
            Ok(paths) => paths,
            Err(error) => {
                remove_staged(&staged);
                return Err(error);
            }
        };
        // A→B 之间邮箱被 RENAME：整批暂存文件随目录搬走，逐个按新名字重新定位。
        for item in &mut staged {
            if let Err(error) = item.rebind(&paths) {
                remove_staged(&staged);
                return Err(error);
            }
        }
        let count = staged.len() as u32;
        // 软校验（只读），权威校验在同一事务里。
        if let Err(error) = self.ensure_quota(total_size) {
            remove_staged(&staged);
            return Err(error);
        }
        let mut allocated: Option<u32> = None;
        let mut renamed: Vec<PathBuf> = Vec::with_capacity(staged.len());
        let outcome = self.index.tx_immediate(|tx| {
            check_quota(tx, total_size)?;
            let start_uid = allocate_uid_range_in(tx, meta.id, mailbox, count)?;
            allocated = Some(start_uid);
            let mut filenames: Vec<String> = Vec::with_capacity(staged.len());
            for (offset, item) in staged.iter().enumerate() {
                let uid = start_uid + offset as u32;
                let filename = canonical_filename(
                    uid,
                    item.pending.size,
                    requests[offset].flags.persistent(),
                    &FilenameContext::new(self.options.host.clone(), self.next_seq()),
                    true,
                );
                let dest = paths.new.join(&filename);
                if let Err(error) = fs::rename(&item.pending.path, &dest) {
                    return Err(StoreError::io(&dest, error));
                }
                renamed.push(dest);
                self.metrics.file_syncs.fetch_add(1, Ordering::Relaxed);
                filenames.push(filename);
            }
            let modseq = {
                let new_messages: Vec<(u32, NewMessage<'_>)> = filenames
                    .iter()
                    .zip(requests)
                    .enumerate()
                    .map(|(offset, (filename, request))| {
                        (
                            start_uid + offset as u32,
                            NewMessage {
                                internaldate: request.internaldate,
                                size: staged[offset].pending.size,
                                flags: request.flags.persistent(),
                                filename,
                                msgid: None,
                                subject_collapsed: None,
                                keywords: keywords[offset].as_slice(),
                            },
                        )
                    })
                    .collect();
                insert_message_rows(tx, meta.id, &new_messages)?
                    .unwrap_or_else(|| crate::now_unix() as u64)
            };
            Ok((start_uid, filenames, modseq))
        });
        match outcome {
            Ok((start_uid, filenames, modseq)) => {
                let messages: Vec<StoredMessage> = requests
                    .iter()
                    .enumerate()
                    .map(|(offset, request)| StoredMessage {
                        uid: start_uid + offset as u32,
                        filename: filenames[offset].clone(),
                        size: staged[offset].pending.size,
                        internaldate: request.internaldate,
                        flags: request.flags.persistent(),
                        modseq,
                    })
                    .collect();
                Ok(CommittedBatch {
                    messages,
                    total_size,
                    dir: paths.new,
                })
            }
            Err(error) => {
                // 事务已回滚；清理磁盘产物并烧掉整段 UID。
                for path in &renamed {
                    if let Err(remove_error) = fs::remove_file(path)
                        && remove_error.kind() != std::io::ErrorKind::NotFound
                    {
                        tracing::warn!(path = %path.display(), error = %remove_error, "回滚删除已落盘文件失败，等待校准清理");
                    }
                }
                remove_staged(&staged);
                if let Some(start_uid) = allocated {
                    self.reserve_uid_floor(mailbox, meta.id, start_uid.saturating_add(count));
                }
                Err(error)
            }
        }
    }

    /// 失败回滚后把已分配的 UID 烧成空洞（只前进不后退，见
    /// [`crate::index::Index::reserve_uidnext_floor`]）。失败只记日志：该 UID 从未对外
    /// 可见，被复用也不会违反 IMAP 语义，属于可降级的兜底。
    fn reserve_uid_floor(&self, mailbox: &str, mailbox_id: i64, next: u32) {
        if let Err(error) = self.index.reserve_uidnext_floor(mailbox_id, next) {
            tracing::error!(
                mailbox,
                next,
                error = %error,
                "回滚后保留 UID 空洞失败（该 UID 从未对外可见，不影响一致性）"
            );
        }
    }

    /// **C 段（调用方已释放写锁）**：MULTIAPPEND 整批一次目录持久化（组提交时与其它批共享）。
    pub(crate) fn finalize_batch(
        &self,
        mailbox: &str,
        meta: &MailboxMeta,
        committed: CommittedBatch,
    ) -> Result<Vec<StoredMessage>> {
        let CommittedBatch {
            messages,
            total_size,
            dir,
        } = committed;
        let batched = self.sync.is_batched();
        let durable = if batched {
            self.sync
                .submit_checked(dir, self.append_inflight())
                .map(|outcome| (outcome.leader, outcome.dir_syncs))
        } else {
            self.sync.sync_dir(&dir).map(|()| (true, 1))
        };
        match durable {
            Ok((leader, dir_syncs)) => {
                if batched {
                    self.record_covered(leader, dir_syncs);
                } else {
                    self.metrics
                        .dir_syncs
                        .fetch_add(dir_syncs, Ordering::Relaxed);
                }
                self.record_batch(messages.len() as u64, total_size);
                Ok(messages)
            }
            Err(error) => {
                if is_not_found(&error) {
                    match self.retry_dir_fsync_after_rename(meta.id) {
                        DirSyncRetry::Synced => {
                            self.metrics.dir_syncs.fetch_add(1, Ordering::Relaxed);
                            if batched {
                                self.metrics.group_commits.fetch_add(1, Ordering::Relaxed);
                            }
                            self.record_batch(messages.len() as u64, total_size);
                            return Ok(messages);
                        }
                        DirSyncRetry::MailboxGone => {
                            return Err(StoreError::MailboxNotFound(mailbox.to_string()));
                        }
                        DirSyncRetry::Failed => {}
                    }
                }
                self.rollback_messages(mailbox, meta.id, &messages);
                Err(error)
            }
        }
    }

    /// 一次成功 ack 的记账（索引事务已成功、持久化已确认）。
    fn record_append(&self, size: u64) {
        self.metrics.appends.fetch_add(1, Ordering::Relaxed);
        self.quota.record(i64::try_from(size).unwrap_or(i64::MAX));
        self.quota.mark_recalc();
    }

    fn record_batch(&self, count: u64, total_size: u64) {
        self.metrics.appends.fetch_add(count, Ordering::Relaxed);
        self.quota
            .record(i64::try_from(total_size).unwrap_or(i64::MAX));
        self.quota.mark_recalc();
    }

    /// 只有批次 leader 的目录 fsync 计入计数器（等待者被同一次 fsync 覆盖）。
    fn record_covered(&self, leader: bool, dir_syncs: u64) {
        if leader {
            self.metrics
                .dir_syncs
                .fetch_add(dir_syncs, Ordering::Relaxed);
            self.metrics.group_commits.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// 失败回滚：删文件（可能在 `cur/`）+ 删索引行（扣配额、写墓碑）。
    fn rollback_messages(&self, mailbox: &str, mailbox_id: i64, messages: &[StoredMessage]) {
        if messages.is_empty() {
            return;
        }
        let _guard = lock_unpoison(&self.write_lock);
        // B→C 之间邮箱可能被并发 RENAME：优先按 `mailbox_id` 的**当前**名字定位文件，
        // 原名可能已被别的邮箱复用，只能作为兜底。
        let mut names = Vec::with_capacity(2);
        if let Ok(Some(meta)) = self.index.mailbox_by_id(mailbox_id)
            && !meta.name.eq_ignore_ascii_case(mailbox)
        {
            names.push(meta.name);
        }
        names.push(mailbox.to_string());
        let paths = self.layout.mailbox_paths(mailbox).ok();
        for message in messages {
            // 等待持久化期间可能被 SELECT 认领并搬到 cur/（文件名带 flags），按 UID 兜底定位。
            let mut located = None;
            for name in &names {
                located = self
                    .layout
                    .find_message_file(name, &message.filename, message.uid)
                    .ok()
                    .flatten()
                    .map(|(_, path)| path);
                if located.is_some() {
                    break;
                }
            }
            let path = located.or_else(|| {
                paths
                    .as_ref()
                    .map(|paths| paths.new.join(&message.filename))
            });
            if let Some(path) = path
                && let Err(error) = fs::remove_file(&path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(path = %path.display(), error = %error, "回滚删除文件失败，等待校准清理");
            }
        }
        let uids: Vec<u32> = messages.iter().map(|message| message.uid).collect();
        if let Err(error) = self.index.remove_messages(mailbox_id, &uids) {
            tracing::error!(mailbox, count = uids.len(), error = %error, "fsync 失败回滚索引失败，等待校准清理");
        }
    }

    /// 单封 APPEND 的事务失败回滚：删除 A 段 `tmp/` 残文件或已 `rename` 进 `new/` 的文件，
    /// 并把已分配的 UID 烧成空洞（事务回滚已把 `uidnext` / 索引行 / 配额退回）。
    fn rollback_staged(
        &self,
        mailbox: &str,
        mailbox_id: i64,
        staged: &Staged,
        renamed: Option<&Path>,
        allocated: Option<u32>,
    ) {
        if let Some(path) = renamed
            && let Err(error) = fs::remove_file(path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %path.display(), error = %error, "回滚删除已落盘文件失败，等待校准清理");
        }
        if let Err(error) = fs::remove_file(&staged.pending.path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %staged.pending.path.display(), error = %error, "回滚删除 tmp 残文件失败，等待 reaper 清理");
        }
        if let Some(uid) = allocated {
            self.reserve_uid_floor(mailbox, mailbox_id, uid.saturating_add(1));
        }
    }

    /// 丢弃 A 段产物（锁外调用）。
    ///
    /// A→B 之间邮箱可能被并发 `RENAME`（整目录原子搬走，tmp 文件跟着走）或 `DELETE`
    /// （先搬进 `.rustmail/trash` 再删）；此时原路径已不存在，按文件名在各邮箱 `tmp/` 与
    /// trash 里兜底找回。找不到也不影响一致性：`tmp/` 残文件由 reaper 按年龄清理，
    /// 绝不会被校准当成邮件补录。
    pub(crate) fn discard_staged(&self, staged: Staged) {
        if fs::remove_file(&staged.pending.path).is_ok() || staged.filename.is_empty() {
            return;
        }
        if let Ok(names) = self.layout.list_names() {
            for name in names {
                let Ok(paths) = self.layout.mailbox_paths(&name) else {
                    continue;
                };
                if fs::remove_file(paths.tmp.join(&staged.filename)).is_ok() {
                    return;
                }
            }
        }
        if let Ok(entries) = fs::read_dir(self.layout.trash_dir()) {
            for entry in entries.flatten() {
                let candidate = entry.path().join("tmp").join(&staged.filename);
                if fs::remove_file(&candidate).is_ok() {
                    return;
                }
            }
        }
        tracing::warn!(
            path = %staged.pending.path.display(),
            "丢弃 A 段 tmp 文件失败，等待 tmp reaper 清理"
        );
    }

    /// 批量丢弃 A 段产物（邮箱在 A→B 之间被并发改名/删除时使用）。
    pub(crate) fn discard_staged_batch(&self, staged: Vec<Staged>) {
        for item in staged {
            self.discard_staged(item);
        }
    }
}

/// 判断错误是否为「路径已不存在」（并发 `RENAME` 搬走目录时会出现）。
fn is_not_found(error: &StoreError) -> bool {
    matches!(error, StoreError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
}

/// 删除一批 `tmp/` 暂存文件（`paths` 仍有效时使用；失败只记日志）。
pub(crate) fn remove_staged(staged: &[Staged]) {
    for item in staged {
        if let Err(error) = fs::remove_file(&item.pending.path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %item.pending.path.display(), error = %error, "清理 tmp 残文件失败");
        }
    }
}
