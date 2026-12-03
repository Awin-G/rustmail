//! 邮箱生命周期：`DELETE` / `RENAME`（`RFC 3501 §6.3.4`、§6.3.5）。
//!
//! # 崩溃安全
//!
//! | 操作 | 文件系统 | 索引 |
//! |---|---|---|
//! | `DELETE` | 先 `rename` 到 `.rustmail/trash/<name>-<pid>`（原子） | 单事务删行（级联 messages/keywords/vanish） |
//! | `RENAME` | 逐个 `rename` 目录（每个原子） | 单事务改全部名字 + 订阅表 |
//! | `RENAME INBOX` | 逐封 `rename` 到新邮箱的 `cur/`/`new/` | 单事务搬移行 + 源侧写墓碑 |
//!
//! 中途崩溃时：目录已迁走但索引未改的邮箱，会被 [`Store::recover`] 识别为
//! "索引有、磁盘无" 并完成删除；反过来的目录（磁盘有、索引无）会被校准补录，
//! 文件名里的 UID 前缀保证 UID 不丢（`docs/architecture/storage.md` §5）。
//!
//! # UIDVALIDITY 规则
//!
//! - `RENAME`：保留原 `UIDVALIDITY`（`RFC 3501 §6.3.5`：名字变了但邮件没变）；
//! - `DELETE` 后同名重建：`UIDVALIDITY` 换新（`index.rs` 的 `uidvalidity` 历史记录
//!   故意不清，保证重建值严格大于旧值）；
//! - `RENAME INBOX`：目标邮箱是**新**邮箱，`UIDVALIDITY` 全新；源 INBOX 不变。

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Result, StoreError};
use crate::index::MailboxMeta;
use crate::lock_unpoison;
use crate::maildir::{INBOX, MaildirDir, normalize_mailbox_name};
use crate::store::Store;

impl Store {
    /// 删除邮箱（`DELETE`）。
    ///
    /// 语义（`RFC 3501 §6.3.4`）：
    /// - `INBOX` 不可删除 → [`StoreError::CannotDeleteInbox`]；
    /// - 不存在的邮箱 → [`StoreError::MailboxNotFound`]（`NO [NONEXISTENT]`）；
    /// - 含子邮箱 → [`StoreError::MailboxHasChildren`]（`NO [CANNOT]`，本实现不做子级提升）；
    /// - 删除后同名重建 → 新 `UIDVALIDITY`。
    pub fn delete_mailbox(&self, mailbox: &str) -> Result<()> {
        let mailbox = normalize_mailbox_name(mailbox)?;
        let _guard = lock_unpoison(&self.write_lock);
        self.delete_mailbox_locked(&mailbox)
    }

    pub(crate) fn delete_mailbox_locked(&self, mailbox: &str) -> Result<()> {
        if mailbox == INBOX {
            return Err(StoreError::CannotDeleteInbox);
        }
        let meta = self.require_mailbox(mailbox)?;
        let children = self.index.child_count(meta.id, &meta.name)?;
        if children > 0 {
            return Err(StoreError::MailboxHasChildren(meta.name.clone()));
        }
        let root = self.layout.mailbox_root(mailbox)?;
        let staged = self.stage_trash(&root, &meta.name)?;
        let freed = self.index.delete_mailbox_row(meta.id, &meta.name)?;
        self.quota.record(-i64::try_from(freed).unwrap_or(i64::MAX));
        self.quota.mark_recalc();
        if let Some(path) = staged {
            remove_dir_all_logged(&path);
        }
        Ok(())
    }

    /// 改名邮箱（`RENAME`），返回目标邮箱的最新元数据。
    ///
    /// 语义（`RFC 3501 §6.3.5`）：
    /// - 源不存在 → `MailboxNotFound`；目标已存在 → `MailboxExists`（不做合并）；
    /// - 源有子邮箱时，**整棵子树**一起改名（`a/b` → `to/b`）；
    /// - `RENAME INBOX x`：把 INBOX 全部邮件搬到 `x`，INBOX 保留为空；
    /// - `UIDVALIDITY` 保留（INBOX 特例的目标邮箱除外，它是新邮箱）。
    pub fn rename_mailbox(&self, from: &str, to: &str) -> Result<MailboxMeta> {
        let from = normalize_mailbox_name(from)?;
        let to = normalize_mailbox_name(to)?;
        let _guard = lock_unpoison(&self.write_lock);
        if from == to {
            return Err(StoreError::InvalidRename(
                "source and destination are the same".to_string(),
            ));
        }
        if from == INBOX {
            return self.rename_inbox_locked(&to);
        }
        let source = self.require_mailbox(&from)?;
        if self.index.mailbox_by_name(&to)?.is_some() {
            return Err(StoreError::MailboxExists(to));
        }
        if to.starts_with(&format!("{from}/")) {
            return Err(StoreError::InvalidRename(
                "cannot move a mailbox into its own subtree".to_string(),
            ));
        }

        let descendants = self.index.descendants(source.id, &from)?;
        let mut plan: Vec<(i64, String, String)> = Vec::with_capacity(descendants.len() + 1);
        plan.push((source.id, from.clone(), to.clone()));
        for child in &descendants {
            let suffix = child.name.strip_prefix(&from).ok_or_else(|| {
                StoreError::CorruptIndex(format!("子邮箱名字异常: {}", child.name))
            })?;
            let target = format!("{to}{suffix}");
            if self.index.mailbox_by_name(&target)?.is_some() {
                return Err(StoreError::MailboxExists(target));
            }
            plan.push((child.id, child.name.clone(), target));
        }
        // 磁盘上已存在同名目录（外部工具建的）也算冲突，避免 rename 覆盖。
        for (_, _, target) in &plan {
            if self.layout.mailbox_root(target)?.exists() {
                return Err(StoreError::MailboxExists(target.clone()));
            }
        }

        // 先目录（原子），再索引；中途崩溃由 recover 校准补齐。
        for (_, old_name, new_name) in &plan {
            let old_root = self.layout.mailbox_root(old_name)?;
            let new_root = self.layout.mailbox_root(new_name)?;
            if !old_root.exists() {
                continue;
            }
            if let Some(parent) = new_root.parent() {
                crate::maildir::create_dir_mode(parent, 0o700)?;
            }
            fs::rename(&old_root, &new_root).map_err(|error| StoreError::io(&new_root, error))?;
        }
        self.sync.sync_dir(self.layout.root())?;

        let rows: Vec<(i64, String)> = plan
            .iter()
            .map(|(id, _, new_name)| (*id, new_name.clone()))
            .collect();
        self.index.rename_mailbox_rows(&rows)?;
        let rekey: Vec<(String, String)> = plan
            .iter()
            .map(|(_, old_name, new_name)| (old_name.clone(), new_name.clone()))
            .collect();
        self.index.rekey_uidvalidity(&rekey)?;
        self.require_mailbox(&to)
    }

    /// `RENAME INBOX x`：搬空 INBOX，INBOX 本身保留。
    fn rename_inbox_locked(&self, to: &str) -> Result<MailboxMeta> {
        if self.index.mailbox_by_name(to)?.is_some() {
            return Err(StoreError::MailboxExists(to.to_string()));
        }
        if self.layout.mailbox_root(to)?.exists() {
            return Err(StoreError::MailboxExists(to.to_string()));
        }
        let source = self.require_mailbox(INBOX)?;
        let target = self.create_mailbox_locked(to, None)?;
        let source_paths = self.layout.mailbox_paths(INBOX)?;
        let target_paths = self.layout.mailbox_paths(to)?;
        let messages = self.index.messages(source.id)?;
        for message in &messages {
            let Some((dir, path)) =
                self.layout
                    .find_message_file(INBOX, &message.filename, message.uid)?
            else {
                // 文件已丢失：索引行随搬移事务一起走，校准会把目标侧的空记录清掉。
                continue;
            };
            let destination = match dir {
                MaildirDir::Cur => target_paths.cur.join(&message.filename),
                MaildirDir::New => target_paths.new.join(&message.filename),
            };
            fs::rename(&path, &destination).map_err(|error| StoreError::io(&destination, error))?;
        }
        for dir in [
            &source_paths.cur,
            &source_paths.new,
            &target_paths.cur,
            &target_paths.new,
        ] {
            if dir.exists() {
                self.sync.sync_dir(dir)?;
            }
        }
        self.index.move_messages_between(source.id, target.id)?;
        self.index
            .mailbox_by_name(to)?
            .ok_or_else(|| StoreError::CorruptIndex(format!("改名后仍查不到: {to}")))
    }

    /// 把邮箱根目录原子移入 `.rustmail/trash`；目录不存在（索引孤儿）返回 `None`。
    fn stage_trash(&self, root: &Path, name: &str) -> Result<Option<PathBuf>> {
        if !root.exists() {
            return Ok(None);
        }
        let trash = self.layout.trash_dir();
        crate::maildir::create_dir_mode(&trash, 0o700)?;
        let encoded: String = name
            .chars()
            .map(|ch| if ch == '/' { '_' } else { ch })
            .collect();
        let mut destination = trash.join(format!(
            "{}-{}-{}",
            encoded,
            std::process::id(),
            self.next_seq()
        ));
        let mut suffix = 0u32;
        while destination.exists() {
            suffix += 1;
            destination = trash.join(format!(
                "{}-{}-{}-{suffix}",
                encoded,
                std::process::id(),
                self.next_seq()
            ));
        }
        fs::rename(root, &destination).map_err(|error| StoreError::io(&destination, error))?;
        self.sync.sync_dir(&trash)?;
        self.sync.sync_dir(self.layout.root())?;
        Ok(Some(destination))
    }

    /// 清理 `.rustmail/trash` 残目录（启动时调用；返回清理数量）。
    pub(crate) fn purge_trash_locked(&self) -> Result<usize> {
        let trash = self.layout.trash_dir();
        let entries = match fs::read_dir(&trash) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(StoreError::io(&trash, error)),
        };
        let mut removed = 0usize;
        for entry in entries {
            let entry = entry.map_err(|error| StoreError::io(&trash, error))?;
            let path = entry.path();
            if path.is_dir() {
                if fs::remove_dir_all(&path).is_ok() {
                    removed += 1;
                }
            } else if fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

fn remove_dir_all_logged(path: &Path) {
    if let Err(error) = fs::remove_dir_all(path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), error = %error, "DELETE 清理暂存目录失败，等待启动时重试");
    }
}
