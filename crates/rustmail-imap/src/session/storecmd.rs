//! 写路径命令：`STORE`/`EXPUNGE`/`UID EXPUNGE`/`CLOSE`/`UNSELECT`/`COPY`/`MOVE`
//! （`imap-core.md` §7.14–§7.20）。
//!
//! 关键规则：
//! - `EXPUNGE` 的 `* n EXPUNGE` 按**删除时刻**的 seqno 从后往前发（§6.2）；
//! - 只读 mailbox 的写命令 → `NO [READ-ONLY]`（§3.2 S4）；
//! - `MOVE` = `COPY` + 源侧删除，移动后的邮件**不得**带 `\Deleted`（`RFC 6851 §3.1`）；
//! - 复制/移动全程流式（`append_from_reader`），不把整封邮件读进内存。

use rustmail_store::{Flags, Keywords, MailboxPaths, StoreError};

use crate::ast::{Command, ParsedCommand, SequenceSet, StoreFlags, StoreMode};
use crate::response::{BadReason, ImapError, NoReason};
use crate::session::{
    Outcome, Selected, Session, map_ast_flag, map_ast_keyword, map_store_error, render_flags,
};

/// STORE 单封邮件的更新结果：`(uid, 新 flags, 新 keyword, 新 modseq)`。
type StoreUpdate = (u32, Flags, Keywords, u64);

impl Session {
    /// `STORE`（`RFC 3501 §6.4.6`）。
    pub(crate) async fn cmd_store(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
        uid_mode: bool,
        set: &SequenceSet,
        store_flags: &StoreFlags,
        unchangedsince: Option<u64>,
    ) -> Result<Outcome, ImapError> {
        if self.is_read_only() {
            return Err(ImapError::No(NoReason::ReadOnly));
        }
        let mut selected = self.take_selected()?;
        let result = self
            .store_apply(
                &mut selected,
                command,
                uid_mode,
                set,
                store_flags,
                unchangedsince,
            )
            .await;
        self.restore_selected(selected);
        let modified = result?;
        if modified.is_empty() {
            self.finish_ok(tag, None, "STORE completed").await
        } else {
            let code = format!("MODIFIED {}", render_uid_set(&modified));
            self.finish_ok(tag, Some(&code), "STORE completed").await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn store_apply(
        &mut self,
        selected: &mut Selected,
        command: &ParsedCommand,
        uid_mode: bool,
        set: &SequenceSet,
        store_flags: &StoreFlags,
        unchangedsince: Option<u64>,
    ) -> Result<Vec<u32>, ImapError> {
        let targets: Vec<(u32, u32)> = Self::resolve_uids(selected, set, uid_mode);
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let mode = store_flags.mode();
        let silent = store_flags.silent();
        let mut mask = Flags::empty();
        let mut keyword_operand = Keywords::new();
        for flag in store_flags.flags() {
            match map_ast_flag(flag) {
                Some(system) => mask |= system,
                None => match flag {
                    // `\Recent` 与未知 `\Foo`：RFC 3501 §2.3.2/§6.4.6 允许静默忽略。
                    crate::ast::Flag::Recent | crate::ast::Flag::OtherSystem(_) => {}
                    crate::ast::Flag::Keyword(_) => {
                        let Some(name) = map_ast_keyword(flag, command.arena()) else {
                            return Err(ImapError::No(NoReason::Cannot("invalid keyword")));
                        };
                        keyword_operand
                            .insert(&name)
                            .map_err(|_| ImapError::No(NoReason::Cannot("invalid keyword")))?;
                    }
                    _ => {}
                },
            }
        }
        let mask = mask.persistent();
        let mailbox = selected.mailbox.clone();
        let mailbox_id = selected.meta.id;
        let uids: Vec<u32> = targets.iter().map(|(_, uid)| *uid).collect();
        let store = self.store()?;
        let mailbox_for_flags = mailbox.clone();
        let (updates, modified) = tokio::task::spawn_blocking(
            move || -> Result<(Vec<StoreUpdate>, Vec<u32>), StoreError> {
                let index = store.index();
                let keyword_map = index.keywords_for(mailbox_id, &uids)?;
                let mut updates = Vec::with_capacity(uids.len());
                let mut modified = Vec::new();
                for uid in uids {
                    let Some(meta) = index.message(mailbox_id, uid)? else {
                        continue;
                    };
                    // CONDSTORE：modseq 超过条件 → 不改该封，记入 MODIFIED（RFC 7162 §3.1.3）。
                    if let Some(limit) = unchangedsince
                        && meta.modseq > limit
                    {
                        modified.push(uid);
                        continue;
                    }
                    let mut current = Keywords::new();
                    if let Some(names) = keyword_map.get(&uid) {
                        for name in names {
                            let _ = current.insert(name);
                        }
                    }
                    let next_flags = match mode {
                        StoreMode::Replace => mask,
                        StoreMode::Add => meta.flags | mask,
                        StoreMode::Remove => meta.flags & !mask,
                    }
                    .persistent();
                    let next_keywords = match mode {
                        StoreMode::Replace => keyword_operand.clone(),
                        StoreMode::Add => current.union(&keyword_operand),
                        StoreMode::Remove => current.difference(&keyword_operand),
                    };
                    let same = next_flags == meta.flags
                        && next_keywords.difference(&current).is_empty()
                        && current.difference(&next_keywords).is_empty();
                    if same {
                        updates.push((uid, meta.flags, current, meta.modseq));
                        continue;
                    }
                    let stored = store.set_flags_keywords(
                        &mailbox_for_flags,
                        uid,
                        next_flags,
                        next_keywords.as_slice(),
                    )?;
                    let fresh = index.keyword_set(mailbox_id, uid)?;
                    updates.push((uid, stored.flags, fresh, stored.modseq));
                }
                Ok((updates, modified))
            },
        )
        .await
        .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
        .map_err(map_store_error)?;

        // RFC 7162 §3.1.3：带 UNCHANGEDSINCE 的 STORE 必须逐封回 FETCH（含 MODSEQ），
        // 即便客户端用了 `.SILENT`；否则客户端无法确认哪些邮件被条件更新处理过。
        let condstore_set = unchangedsince.is_some();
        if !silent || condstore_set {
            for (uid, flags, keywords, modseq) in &updates {
                let Some(seq) = selected.seq_of(*uid) else {
                    continue;
                };
                self.io.put_str("* ");
                self.io.put_u32(seq);
                self.io.put_str(" FETCH (");
                let mut wrote = false;
                if uid_mode {
                    self.io.put_str("UID ");
                    self.io.put_u32(*uid);
                    wrote = true;
                }
                if wrote {
                    self.io.put_str(" ");
                }
                render_flags(
                    &mut self.io,
                    *flags,
                    keywords,
                    selected.recent.contains(uid),
                );
                if condstore_set {
                    self.io.put_str(" MODSEQ (");
                    self.io.put_u64(*modseq);
                    self.io.put_str(")");
                }
                self.io.put_str(")\r\n");
            }
        }
        for (uid, _, _, _) in &updates {
            self.publish_event(
                &mailbox,
                crate::session::MailboxEventKind::FlagsChanged { uid: *uid },
            );
        }
        Ok(modified)
    }

    /// `EXPUNGE` / `UID EXPUNGE`（`RFC 3501 §6.4.3`、`RFC 4315 §2.1`）。
    pub(crate) async fn cmd_expunge(
        &mut self,
        set: Option<&SequenceSet>,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        if self.is_read_only() {
            return Err(ImapError::No(NoReason::ReadOnly));
        }
        let mut selected = self.take_selected()?;
        let result = self.expunge_selected(&mut selected, set).await;
        self.restore_selected(selected);
        result?;
        self.io
            .flush()
            .await
            .map_err(|error| crate::session::fatal_io(error, "flush EXPUNGE"))?;
        self.finish_ok(tag, None, "EXPUNGE completed").await
    }

    async fn expunge_selected(
        &mut self,
        selected: &mut Selected,
        set: Option<&SequenceSet>,
    ) -> Result<(), ImapError> {
        let candidates: Vec<u32> = match set {
            Some(set) => Self::resolve_uids(selected, set, true)
                .iter()
                .map(|(_, uid)| *uid)
                .collect(),
            None => selected.uids.clone(),
        };
        let mailbox = selected.mailbox.clone();
        let mailbox_id = selected.meta.id;
        let store = self.store()?;
        let deleted = tokio::task::spawn_blocking(move || -> Result<Vec<u32>, StoreError> {
            let index = store.index();
            let mut deleted = Vec::new();
            for uid in candidates {
                if let Some(meta) = index.message(mailbox_id, uid)?
                    && meta.flags.contains(Flags::DELETED)
                {
                    deleted.push(uid);
                }
            }
            Ok(deleted)
        })
        .await
        .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
        .map_err(map_store_error)?;
        if deleted.is_empty() {
            return Ok(());
        }
        let expunge_mailbox = mailbox.clone();
        let expunge_uids = deleted.clone();
        self.store_call(move |store| store.expunge(&expunge_mailbox, &expunge_uids))
            .await?;

        if self.qresync_enabled() {
            // QRESYNC：用 `* VANISHED <uid set>` 替代逐条 `* n EXPUNGE`（RFC 7162 §3.2.10）。
            self.emit_vanished(&deleted, false);
        } else {
            // 从后往前：每条 `* n EXPUNGE` 都是删除时刻的真实 seqno（§6.2）。
            let mut positions: Vec<u32> = deleted
                .iter()
                .filter_map(|uid| selected.seq_of(*uid))
                .collect();
            positions.sort_unstable_by(|left, right| right.cmp(left));
            for position in positions {
                self.emit_expunge(position);
                if let Some(index) = usize::try_from(position.saturating_sub(1))
                    .ok()
                    .filter(|index| *index < selected.uids.len())
                {
                    selected.uids.remove(index);
                }
            }
        }
        selected.uids.retain(|uid| !deleted.contains(uid));
        for uid in &deleted {
            selected.recent.remove(uid);
        }
        self.publish_event(
            &mailbox,
            crate::session::MailboxEventKind::Expunged { uids: deleted },
        );
        Ok(())
    }

    /// `CLOSE`（`RFC 3501 §6.4.2`）：删除 `\Deleted` 但**不**发任何 `EXPUNGE`。
    pub(crate) async fn cmd_close(&mut self, tag: &[u8]) -> Result<Outcome, ImapError> {
        if !self.is_read_only() {
            let mut selected = self.take_selected()?;
            let result = self.expunge_quiet(&mut selected).await;
            self.leave_selected();
            result?;
        } else {
            self.leave_selected();
        }
        self.finish_ok(tag, None, "CLOSE completed").await
    }

    /// 静默删除当前 mailbox 的全部 `\Deleted` 邮件（`CLOSE` 用）。
    async fn expunge_quiet(&mut self, selected: &mut Selected) -> Result<(), ImapError> {
        let mailbox = selected.mailbox.clone();
        let mailbox_id = selected.meta.id;
        let store = self.store()?;
        let deleted = tokio::task::spawn_blocking(move || -> Result<Vec<u32>, StoreError> {
            let index = store.index();
            let mut deleted = Vec::new();
            for uid in index.uids(mailbox_id)? {
                if let Some(meta) = index.message(mailbox_id, uid)?
                    && meta.flags.contains(Flags::DELETED)
                {
                    deleted.push(uid);
                }
            }
            Ok(deleted)
        })
        .await
        .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
        .map_err(map_store_error)?;
        if deleted.is_empty() {
            return Ok(());
        }
        let expunge_mailbox = mailbox.clone();
        let expunge_uids = deleted.clone();
        self.store_call(move |store| store.expunge(&expunge_mailbox, &expunge_uids))
            .await?;
        selected.uids.retain(|uid| !deleted.contains(uid));
        self.publish_event(
            &mailbox,
            crate::session::MailboxEventKind::Expunged { uids: deleted },
        );
        Ok(())
    }

    /// `UNSELECT`（`RFC 3691 §2`）：只回 Authenticated，不删除任何邮件。
    pub(crate) async fn cmd_unselect(&mut self, tag: &[u8]) -> Result<Outcome, ImapError> {
        self.leave_selected();
        self.finish_ok(tag, None, "UNSELECT completed").await
    }

    /// `COPY` / `MOVE`（`RFC 3501 §6.4.7`、`RFC 6851 §3`）。
    pub(crate) async fn cmd_copy(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
        uid_mode: bool,
        set: &SequenceSet,
        mailbox: &crate::ast::AString,
        move_mode: bool,
    ) -> Result<Outcome, ImapError> {
        let (Command::Copy { .. } | Command::Move { .. }) = command.command() else {
            return Err(ImapError::Bad(BadReason::Protocol("not COPY")));
        };
        let target = self.decode_mailbox(command, mailbox)?;
        let lookup = target.clone();
        let target_meta = self
            .store_call(move |store| store.index().mailbox_by_name(&lookup))
            .await?;
        let Some(target_meta) = target_meta else {
            return Err(ImapError::No(NoReason::TryCreate));
        };
        if move_mode && self.is_read_only() {
            return Err(ImapError::No(NoReason::ReadOnly));
        }

        let mut selected = self.take_selected()?;
        let source_uids: Vec<u32> = Self::resolve_uids(&selected, set, uid_mode)
            .iter()
            .map(|(_, uid)| *uid)
            .collect();
        if source_uids.is_empty() {
            self.restore_selected(selected);
            let text = if move_mode {
                "MOVE completed"
            } else {
                "COPY completed"
            };
            return self.finish_ok(tag, None, text).await;
        }
        let source_mailbox = selected.mailbox.clone();
        let source_id = selected.meta.id;
        let store = self.store()?;
        let target_name = target.clone();
        let uids_for_copy = source_uids.clone();
        let source_for_copy = source_mailbox.clone();
        let copy_result =
            tokio::task::spawn_blocking(move || -> Result<Vec<(u32, u32)>, StoreError> {
                let paths: MailboxPaths = store.layout().mailbox_paths(&source_for_copy)?;
                let index = store.index();
                let keyword_map = index.keywords_for(source_id, &uids_for_copy)?;
                let mut copied: Vec<(u32, u32)> = Vec::with_capacity(uids_for_copy.len());
                for uid in uids_for_copy {
                    let Some(meta) = index.message(source_id, uid)? else {
                        continue;
                    };
                    let path = Session::message_path(&paths, &meta.filename);
                    let Ok(file) = std::fs::File::open(&path) else {
                        continue;
                    };
                    let mut flags = meta.flags.persistent();
                    if move_mode {
                        // RFC 6851 §3.1：MOVE 的目标邮件不得带 `\Deleted`。
                        flags.remove(Flags::DELETED);
                    }
                    let keywords = keyword_map.get(&uid).cloned().unwrap_or_default();
                    match store.append_from_reader_keywords(
                        &target_name,
                        file,
                        flags,
                        &keywords,
                        meta.internaldate,
                    ) {
                        Ok(stored) => copied.push((uid, stored.uid)),
                        Err(error) => {
                            // 全有或全无：回滚已写入的目标邮件。
                            let rollback: Vec<u32> = copied.iter().map(|(_, new)| *new).collect();
                            let _ = store.expunge(&target_name, &rollback);
                            return Err(error);
                        }
                    }
                }
                Ok(copied)
            })
            .await
            .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
            .map_err(map_store_error)?;

        if move_mode {
            let expunge_mailbox = source_mailbox.clone();
            let expunge_uids = source_uids.clone();
            self.store_call(move |store| store.expunge(&expunge_mailbox, &expunge_uids))
                .await?;
            if self.qresync_enabled() {
                self.emit_vanished(&source_uids, false);
            } else {
                let mut positions: Vec<u32> = source_uids
                    .iter()
                    .filter_map(|uid| selected.seq_of(*uid))
                    .collect();
                positions.sort_unstable_by(|left, right| right.cmp(left));
                for position in positions {
                    self.emit_expunge(position);
                    if let Some(index) = usize::try_from(position.saturating_sub(1))
                        .ok()
                        .filter(|index| *index < selected.uids.len())
                    {
                        selected.uids.remove(index);
                    }
                }
            }
            selected.uids.retain(|uid| !source_uids.contains(uid));
            for uid in &source_uids {
                selected.recent.remove(uid);
            }
            self.publish_event(
                &source_mailbox,
                crate::session::MailboxEventKind::Expunged {
                    uids: source_uids.clone(),
                },
            );
        }
        self.restore_selected(selected);
        self.publish_event(
            &target,
            crate::session::MailboxEventKind::Appended {
                count: u32::try_from(copy_result.len()).unwrap_or(u32::MAX),
            },
        );

        let source_set: Vec<u32> = copy_result.iter().map(|(source, _)| *source).collect();
        let target_set: Vec<u32> = copy_result.iter().map(|(_, target)| *target).collect();
        let code = format!(
            "COPYUID {} {} {}",
            target_meta.uidvalidity,
            render_uid_set(&source_set),
            render_uid_set(&target_set)
        );
        let text = if move_mode {
            "MOVE completed"
        } else {
            "COPY completed"
        };
        self.finish_ok(tag, Some(&code), text).await
    }
}

pub(crate) fn render_uid_set(uids: &[u32]) -> String {
    let mut sorted: Vec<u32> = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts = Vec::new();
    let mut index = 0;
    while index < sorted.len() {
        let start = sorted[index];
        let mut end = start;
        while index + 1 < sorted.len() && sorted[index + 1] == end.saturating_add(1) {
            index += 1;
            end = sorted[index];
        }
        if end == start {
            parts.push(start.to_string());
        } else {
            parts.push(format!("{start}:{end}"));
        }
        index += 1;
    }
    parts.join(",")
}
