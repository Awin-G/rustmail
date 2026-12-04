//! Maildir ↔ 索引校准（崩溃自愈 / 外部工具改动对账）。
//!
//! 校准规则（`docs/architecture/storage.md` §5）：
//!
//! - **文件有 UID 前缀但 DB 无记录** → 补录，复用文件名里的 UID（索引丢失也不换 UID）；
//! - **DB 有但文件不存在** → 删除索引行并写 `vanish` 墓碑（`modseq` 递增）；
//! - **文件名 flags 与 DB 不一致** → 以文件为准（外部工具可能改过），`modseq` 递增；
//! - **索引已认领（`uid <= last_seen_uid`）但文件仍在 `new/`** → 搬到 `cur/` 修复 `\Recent`；
//! - **外部文件名（无本系统 `,S=`）** → 分配新 UID 并保留原文件名；
//! - **同一 UID 多个文件** → 保留一个，其余分配新 UID 并改名。
//!
//! 扫描走 [`crate::maildir::MaildirLayout::scan_batched`]（每批 ≤512 项），
//! 不在 readdir 期间改目录：需要 rename 的动作先入队，扫描结束后统一执行。

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use crate::error::Result;
use crate::flags::Flags;
use crate::index::{Index, MailboxMeta, MessageMeta, NewMessage};
use crate::lock_unpoison;
use crate::maildir::{
    DiskEntry, FilenameContext, INBOX, MailboxPaths, MaildirDir, canonical_filename, fsync_dir,
    normalize_mailbox_name, with_flags,
};
use crate::store::{ReconcileReport, Store, new_message_from_disk};

/// 扫描后统一执行的 `new/ → cur/` 搬移（认领修复）。
struct MoveAction {
    from: PathBuf,
    to: PathBuf,
    mailbox_id: i64,
    uid: u32,
    filename: String,
}

/// 扫描后统一执行的重复 UID 改名 + 补录。
struct DuplicateAction {
    from: PathBuf,
    to: PathBuf,
    mailbox_id: i64,
    uid: u32,
    filename: String,
    entry: DiskEntry,
}

impl Store {
    /// 启动/定期恢复：确保磁盘上每个邮箱都有索引行，逐邮箱校准，并清理 `tmp/`。
    ///
    /// 返回每个邮箱的差异报告；有差异的邮箱应记录日志（>1000 条差异告警）。
    pub fn recover(&self) -> Result<Vec<(String, ReconcileReport)>> {
        let _guard = lock_unpoison(&self.write_lock);
        self.layout.ensure_user()?;
        self.layout.ensure_mailbox(INBOX)?;
        let mut names = self.layout.list_names()?;
        if !names.iter().any(|name| name == INBOX) {
            names.push(INBOX.to_string());
            names.sort();
            names.dedup();
        }
        let mut reports = Vec::with_capacity(names.len());
        for name in &names {
            let meta = self.index.ensure_mailbox(name, None)?;
            let report = self.calibrate_locked(name, &meta)?;
            if report.is_dirty() {
                tracing::info!(mailbox = %name, report = ?report, "Maildir 校准修复差异");
            }
            reports.push((name.clone(), report));
        }
        // 中断的 DELETE / RENAME：索引里有、磁盘上已没有的邮箱 = 删除未完成，
        // 这里补完索引侧（消息行、keyword、墓碑、配额一并清理）。
        let disk: HashSet<&str> = names.iter().map(String::as_str).collect();
        for meta in self.index.mailboxes()? {
            if meta.name == INBOX || disk.contains(meta.name.as_str()) {
                continue;
            }
            tracing::warn!(mailbox = %meta.name, "磁盘上已不存在该邮箱，完成未提交的删除");
            let freed = self.index.delete_mailbox_row(meta.id, &meta.name)?;
            self.quota.record(-i64::try_from(freed).unwrap_or(i64::MAX));
            self.quota.mark_recalc();
            reports.retain(|(name, _)| name != &meta.name);
        }
        let trash = self.purge_trash_locked()?;
        if trash > 0 {
            tracing::info!(trash, "清理隐藏的暂存目录");
        }
        let reaped = self.reap_tmp_locked(&names)?;
        if reaped > 0 {
            tracing::info!(reaped, "清理 tmp/ 残文件");
        }
        Ok(reports)
    }

    /// 单邮箱校准（前台 CHECK / NOOP / 定时任务用）。
    pub fn calibrate(&self, mailbox: &str) -> Result<ReconcileReport> {
        let mailbox = normalize_mailbox_name(mailbox)?;
        let _guard = lock_unpoison(&self.write_lock);
        let meta = self.require_mailbox(&mailbox)?;
        self.calibrate_locked(&mailbox, &meta)
    }

    /// 调用方已持有写锁时使用。[`Store::recover`] 循环里避免重复加锁。
    pub(crate) fn calibrate_locked(
        &self,
        mailbox: &str,
        meta: &MailboxMeta,
    ) -> Result<ReconcileReport> {
        let paths = self.layout.mailbox_paths(mailbox)?;
        let index = &self.index;
        let host = self.options.host.clone();
        let mut report = ReconcileReport::default();
        let mut seen: HashSet<u32> = HashSet::new();
        let mut moves: Vec<MoveAction> = Vec::new();
        let mut duplicates: Vec<DuplicateAction> = Vec::new();

        let scanned = self.layout.scan_batched(mailbox, |batch| {
            for entry in batch {
                let Some(uid) = entry.uid else {
                    // 外部文件名（无本系统 `,S=`）：**按文件名**做幂等匹配，
                    // 命中则只对账；否则分配新 UID 并保留原文件名。
                    if let Some(existing) = index.message_by_filename(meta.id, &entry.filename)? {
                        seen.insert(existing.uid);
                        if existing.size != entry.size {
                            index.update_size(meta.id, existing.uid, entry.size)?;
                            report.resized += 1;
                        }
                        continue;
                    }
                    let new_uid = index.allocate_uid(meta.id, mailbox)?;
                    seen.insert(new_uid);
                    let flags = if entry.has_flags_info {
                        entry.flags
                    } else {
                        Flags::empty()
                    };
                    let message = new_message_from_disk(entry, &entry.filename, flags);
                    index.adopt_message(meta.id, new_uid, &message)?;
                    report.added += 1;
                    continue;
                };
                if !seen.insert(uid) {
                    // 同一 UID 再次出现：readdir 重复返回（DB 已有同名行）→ 忽略；
                    // 真实重复文件 → 重新分配 UID，扫描结束后改名并补录。
                    if index
                        .message_by_filename(meta.id, &entry.filename)?
                        .is_some()
                    {
                        continue;
                    }
                    let new_uid = queue_uid_reassign(
                        index,
                        &paths,
                        meta,
                        &host,
                        self.next_seq(),
                        entry,
                        &mut duplicates,
                    )?;
                    report.duplicates += 1;
                    seen.insert(new_uid);
                    continue;
                }
                match index.message(meta.id, uid)? {
                    Some(existing)
                        if existing.filename != entry.filename
                            && file_still_present(&paths, &existing.filename) =>
                    {
                        // 同一 UID 前缀对应两个不同文件，而索引行指向的文件仍在盘上：
                        // 当前 entry 是崩溃残留（合并事务里 `rename` 已完成、`COMMIT`
                        // 未完成，事务回滚把 `uidnext` 也退回了，于是新 APPEND 复用了这个
                        // UID）。必须给残留文件分配新 UID——绝不能按"文件名修复"把它顶替
                        // 进索引行，否则已 ack 邮件的 UID 会被无声改掉。
                        let new_uid = queue_uid_reassign(
                            index,
                            &paths,
                            meta,
                            &host,
                            self.next_seq(),
                            entry,
                            &mut duplicates,
                        )?;
                        report.duplicates += 1;
                        seen.insert(new_uid);
                    }
                    Some(existing) => reconcile_existing(
                        index,
                        &paths,
                        meta,
                        entry,
                        &existing,
                        &mut moves,
                        &mut report,
                    )?,
                    None if index.is_vanished(meta.id, uid)? => {
                        // 该 UID 已分配给过其它邮件并 EXPUNGE（墓碑仍在）：残留文件**不能**
                        // 复活这个 UID（`RFC 3501 §2.3.1.1`：同一 UIDVALIDITY 内 UID 不复用）。
                        // 典型来源：合并事务 `rename` 后、`COMMIT` 前崩溃 → `uidnext` 回退 →
                        // 新 APPEND 复用该 UID 并 ack → 那封被 EXPUNGE → 残留文件才被校准看到。
                        let new_uid = queue_uid_reassign(
                            index,
                            &paths,
                            meta,
                            &host,
                            self.next_seq(),
                            entry,
                            &mut duplicates,
                        )?;
                        report.added += 1;
                        seen.insert(new_uid);
                    }
                    None => {
                        // 崩溃窗口：文件已落 new/ 但索引无记录、UID 也从未分配过
                        // → 复用文件名中的 UID（索引重建后 UID 仍与旧系统一致）。
                        let flags = if entry.has_flags_info {
                            entry.flags
                        } else {
                            Flags::empty()
                        };
                        let message = new_message_from_disk(entry, &entry.filename, flags);
                        index.adopt_message(meta.id, uid, &message)?;
                        report.added += 1;
                        if entry.dir == MaildirDir::New && uid <= meta.last_seen_uid {
                            // 索引认为已认领，文件却还在 new/：本轮先补录，下轮校准搬移。
                            tracing::warn!(mailbox, uid, "补录的邮件位于 new/ 但 UID 已认领");
                        }
                    }
                }
            }
            Ok(())
        })?;
        report.scanned = scanned;

        self.apply_moves(mailbox, index, moves, &mut report)?;
        self.apply_duplicates(index, duplicates, &mut report)?;

        // 磁盘已消失：删除索引行 + 写墓碑（分批，避免一次大事务）。
        let mut missing: Vec<u32> = Vec::new();
        for uid in index.uids(meta.id)? {
            if !seen.contains(&uid) {
                missing.push(uid);
            }
        }
        for chunk in missing.chunks(256) {
            index.remove_messages(meta.id, chunk)?;
            report.removed += chunk.len();
        }

        if report.is_dirty() {
            self.refresh_quota()?;
        }
        Ok(report)
    }

    fn apply_moves(
        &self,
        mailbox: &str,
        index: &Index,
        moves: Vec<MoveAction>,
        report: &mut ReconcileReport,
    ) -> Result<()> {
        for action in moves {
            if !action.from.exists() {
                continue;
            }
            match fs::rename(&action.from, &action.to) {
                Ok(()) => {
                    if let Some(parent) = action.to.parent() {
                        fsync_dir(parent)?;
                    }
                    self.metrics.dir_syncs.fetch_add(1, Ordering::Relaxed);
                    index.update_filename(action.mailbox_id, action.uid, &action.filename)?;
                    report.claimed += 1;
                }
                Err(err) => {
                    tracing::warn!(mailbox, uid = action.uid, error = %err, "校准搬移 new→cur 失败，下轮重试");
                }
            }
        }
        Ok(())
    }

    fn apply_duplicates(
        &self,
        index: &Index,
        duplicates: Vec<DuplicateAction>,
        report: &mut ReconcileReport,
    ) -> Result<()> {
        for action in duplicates {
            if !action.from.exists() {
                report.duplicates = report.duplicates.saturating_sub(1);
                continue;
            }
            if let Err(err) = fs::rename(&action.from, &action.to) {
                tracing::warn!(uid = action.uid, error = %err, "重复 UID 文件改名失败，跳过");
                report.duplicates = report.duplicates.saturating_sub(1);
                continue;
            }
            if let Some(parent) = action.to.parent() {
                fsync_dir(parent)?;
            }
            self.metrics.dir_syncs.fetch_add(1, Ordering::Relaxed);
            let flags = if action.entry.has_flags_info {
                action.entry.flags
            } else {
                Flags::empty()
            };
            let message = NewMessage {
                internaldate: crate::unix_secs(action.entry.modified),
                size: action.entry.size,
                flags,
                filename: &action.filename,
                msgid: None,
                subject_collapsed: None,
                keywords: &[],
            };
            index.adopt_message(action.mailbox_id, action.uid, &message)?;
        }
        Ok(())
    }
}

/// 索引里记录的文件名是否仍在 `cur/` 或 `new/`（用于区分"外部改名"与"同 UID 残留文件"）。
fn file_still_present(paths: &MailboxPaths, filename: &str) -> bool {
    paths.cur.join(filename).is_file() || paths.new.join(filename).is_file()
}

/// 给一个「UID 已被占用/不得复用」的磁盘文件重新分配 UID，排队等扫描结束后改名 + 补录。
///
/// 返回新 UID（调用方负责写进 `seen` 并累加对应的报告计数）。三处调用：
/// readdir 重复返回、同 UID 两个文件（索引行指向的文件仍在盘上）、残留文件的 UID
/// 已进 `vanish` 墓碑（不能复活）。
#[allow(clippy::too_many_arguments)] // 扫描上下文参数较多，拆结构体反而更啰嗦
fn queue_uid_reassign(
    index: &Index,
    paths: &MailboxPaths,
    meta: &MailboxMeta,
    host: &str,
    seq: u64,
    entry: &DiskEntry,
    duplicates: &mut Vec<DuplicateAction>,
) -> Result<u32> {
    let new_uid = index.allocate_uid(meta.id, &meta.name)?;
    let filename = canonical_filename(
        new_uid,
        entry.size,
        entry.flags,
        &FilenameContext::new(host.to_string(), seq),
        entry.dir == MaildirDir::New,
    );
    let to = match entry.dir {
        MaildirDir::Cur => paths.cur.join(&filename),
        MaildirDir::New => paths.new.join(&filename),
    };
    duplicates.push(DuplicateAction {
        from: entry.path.clone(),
        to,
        mailbox_id: meta.id,
        uid: new_uid,
        filename,
        entry: entry.clone(),
    });
    Ok(new_uid)
}

fn reconcile_existing(
    index: &Index,
    paths: &MailboxPaths,
    meta: &MailboxMeta,
    entry: &DiskEntry,
    existing: &MessageMeta,
    moves: &mut Vec<MoveAction>,
    report: &mut ReconcileReport,
) -> Result<()> {
    // 认领崩溃修复：索引已推进 last_seen_uid，但文件还在 new/。
    if entry.dir == MaildirDir::New && existing.uid <= meta.last_seen_uid {
        let filename = with_flags(&entry.filename, existing.flags, false);
        moves.push(MoveAction {
            from: entry.path.clone(),
            to: paths.cur.join(&filename),
            mailbox_id: meta.id,
            uid: existing.uid,
            filename,
        });
        return Ok(());
    }

    // 外部工具改过 flags（只可能在 cur/ 的 `:2,` 里）：以文件为准。
    if entry.has_flags_info && entry.flags != existing.flags {
        index.update_flags(meta.id, existing.uid, entry.flags, &entry.filename)?;
        report.flags_changed += 1;
    } else if existing.filename != entry.filename {
        index.update_filename(meta.id, existing.uid, &entry.filename)?;
        report.filename_repaired += 1;
    }

    // 外部改写 / 迁移导致大小变化：修正并同步配额。
    if existing.size != entry.size {
        index.update_size(meta.id, existing.uid, entry.size)?;
        report.resized += 1;
    }
    Ok(())
}
