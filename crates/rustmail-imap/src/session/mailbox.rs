//! 邮箱管理命令：`SELECT`/`EXAMINE`/`STATUS`/`LIST`/`LSUB`/`CREATE`/`DELETE`/`RENAME`/
//! `SUBSCRIBE`/`UNSUBSCRIBE`（`imap-core.md` §7.7–§7.11）。
//!
//! 存储层当前只提供 `create_mailbox` / 订阅表，没有 mailbox `DELETE`/`RENAME` API；
//! 这两个命令按 `NO [CANNOT]` 实现并在汇报里列为已知缺口（不改其它 crate）。

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use rustmail_store::{Keywords, StoreError};

use crate::ast::{Command, ParsedCommand, StatusItem};
use crate::response::{BadReason, ImapError, NoReason};
use crate::session::{Outcome, Selected, Session, State, render_flags};
use crate::utf7;

/// QRESYNC 重同步查询的返回：`(消失 UID, 变化邮件, 变化邮件的 keyword)`。
type ResyncBatch = (
    Vec<u32>,
    Vec<rustmail_store::MessageMeta>,
    HashMap<u32, Vec<String>>,
);

impl Session {
    /// `SELECT` / `EXAMINE`（`RFC 3501 §6.3.1`、§6.3.2、`RFC 7162 §3.1.8`/§3.2.5.1）。
    pub(crate) async fn cmd_select(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::Select {
            mailbox,
            read_only,
            params,
        } = command.command()
        else {
            return Err(ImapError::Bad(BadReason::Protocol("not SELECT")));
        };
        if params.qresync.is_some() && !self.qresync_enabled() {
            return Err(ImapError::No(NoReason::Cannot(
                "QRESYNC is not enabled; send ENABLE QRESYNC first",
            )));
        }
        let mailbox = self.decode_mailbox(command, mailbox)?;
        let store = self.store()?;
        let name = mailbox.clone();
        let opened = tokio::task::spawn_blocking(move || store.open_selected(&name))
            .await
            .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?;
        let opened = match opened {
            Ok(opened) => opened,
            Err(error) => {
                // S3：SELECT/EXAMINE 失败后必须回到 Authenticated，不能停在同一/半选中状态。
                self.leave_selected();
                return Err(crate::session::map_store_error(error));
            }
        };

        let first_unseen_seq = opened
            .stats
            .first_unseen_uid
            .and_then(|uid| opened.uids.iter().position(|candidate| *candidate == uid))
            .map(|index| index as u32 + 1)
            .unwrap_or(0);
        let exists = opened.uids.len() as u32;
        let recent_count = opened.recent_uids.len() as u32;
        let recent: HashSet<u32> = opened.recent_uids.iter().copied().collect();
        let meta = opened.meta.clone();
        let uids = opened.uids;
        let max_uid = uids.last().copied().unwrap_or(0);
        let highest_modseq = meta.highest_modseq;

        // ---- QRESYNC：先算 VANISHED (EARLIER) 与 CHANGEDSINCE 的 FETCH 集合 ----
        let qresync = params
            .qresync
            .clone()
            .filter(|qresync| qresync.uidvalidity == meta.uidvalidity);
        let (vanished, changed, changed_keywords) = match qresync {
            Some(qresync) => {
                let known: Option<Vec<(u32, u32)>> =
                    qresync.known_uids.as_ref().map(|set| set.resolve(max_uid));
                let mailbox_id = meta.id;
                let since = qresync.modseq;
                let store = self.store()?;
                tokio::task::spawn_blocking(move || -> Result<ResyncBatch, StoreError> {
                    let index = store.index();
                    let in_known = |uid: u32| match &known {
                        Some(ranges) => {
                            ranges.iter().any(|(low, high)| uid >= *low && uid <= *high)
                        }
                        None => true,
                    };
                    let vanished: Vec<u32> = index
                        .vanished_since(mailbox_id, since)?
                        .into_iter()
                        .filter(|uid| in_known(*uid))
                        .collect();
                    let changed: Vec<rustmail_store::MessageMeta> = index
                        .messages_changed_since(mailbox_id, since)?
                        .into_iter()
                        .filter(|message| in_known(message.uid))
                        .collect();
                    let changed_uids: Vec<u32> =
                        changed.iter().map(|message| message.uid).collect();
                    let keywords = index.keywords_for(mailbox_id, &changed_uids)?;
                    Ok((vanished, changed, keywords))
                })
                .await
                .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
                .map_err(crate::session::map_store_error)?
            }
            None => (Vec::new(), Vec::new(), HashMap::new()),
        };

        // RFC 7162 §3.2.11：重新 SELECT/EXAMINE 时，旧邮箱以 `OK [CLOSED]` 结束。
        if self.state == State::Selected {
            self.io.put_str("* OK [CLOSED] Previous mailbox closed\r\n");
        }
        // 固定顺序：FLAGS → VANISHED(EARLIER) → EXISTS → RECENT → OK[UNSEEN]
        //           → OK[PERMANENTFLAGS] → OK[UIDNEXT] → OK[UIDVALIDITY] → OK[HIGHESTMODSEQ]
        self.io
            .put_str("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n");
        self.emit_vanished(&vanished, true);
        self.io.put_str("* ");
        self.io.put_u32(exists);
        self.io.put_str(" EXISTS\r\n");
        self.io.put_str("* ");
        self.io.put_u32(recent_count);
        self.io.put_str(" RECENT\r\n");
        self.io.put_str("* OK [UNSEEN ");
        self.io.put_u32(first_unseen_seq);
        self.io.put_str("] Message ");
        self.io.put_u32(first_unseen_seq);
        self.io.put_str(" is first unseen\r\n");
        if *read_only {
            self.io
                .put_str("* OK [PERMANENTFLAGS ()] No permanent flags permitted\r\n");
        } else {
            // 支持自定义 keyword → `PERMANENTFLAGS` 必须含 `\*`（RFC 3501 §6.3.1）。
            self.io.put_str(
                "* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] Flags permitted\r\n",
            );
        }
        self.io.put_str("* OK [UIDNEXT ");
        self.io.put_u32(meta.uidnext);
        self.io.put_str("] Predicted next UID\r\n");
        self.io.put_str("* OK [UIDVALIDITY ");
        self.io.put_u32(meta.uidvalidity);
        self.io.put_str("] UIDs valid\r\n");
        self.io.put_str("* OK [HIGHESTMODSEQ ");
        self.io.put_u64(highest_modseq);
        self.io.put_str("] Highest mod-sequence\r\n");

        // QRESYNC：把客户端缓存的那些邮件的当前状态直接推回去（只读，不改 modseq）。
        for message in &changed {
            let Ok(position) = uids.binary_search(&message.uid) else {
                continue;
            };
            let seq = position as u32 + 1;
            let mut keywords = Keywords::new();
            if let Some(names) = changed_keywords.get(&message.uid) {
                for name in names {
                    let _ = keywords.insert(name);
                }
            }
            self.io.put_str("* ");
            self.io.put_u32(seq);
            self.io.put_str(" FETCH (UID ");
            self.io.put_u32(message.uid);
            self.io.put_str(" ");
            render_flags(
                &mut self.io,
                message.flags,
                &keywords,
                recent.contains(&message.uid),
            );
            self.io.put_str(" MODSEQ (");
            self.io.put_u64(message.modseq);
            self.io.put_str("))\r\n");
        }

        let mailbox_name = mailbox.clone();
        self.enter_selected(Selected {
            mailbox: mailbox_name,
            read_only: *read_only,
            meta,
            uids,
            recent,
            pending_expunge: Vec::new(),
            needs_full_resync: false,
            last_full_sync: Instant::now(),
        });
        let code = if *read_only {
            "READ-ONLY"
        } else {
            "READ-WRITE"
        };
        let text = if *read_only {
            "EXAMINE completed"
        } else {
            "SELECT completed"
        };
        self.finish_ok(tag, Some(code), text).await
    }

    /// `STATUS`（`RFC 3501 §6.3.10`）。
    pub(crate) async fn cmd_status(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::Status { mailbox, items } = command.command() else {
            return Err(ImapError::Bad(BadReason::Protocol("not STATUS")));
        };
        let name = self.decode_mailbox(command, mailbox)?;
        let query = name.clone();
        let result = self
            .store_call(move |store| store.status(&query))
            .await
            .map_err(|error| match error {
                ImapError::No(NoReason::MailboxNotFound) => {
                    ImapError::No(NoReason::MailboxNotFound)
                }
                other => other,
            })?;
        let (meta, stats) = result;
        let encoded = utf7::encode(&name);
        self.io.put_str("* STATUS ");
        self.io.put_quoted(&encoded);
        self.io.put_str(" (");
        let mut first = true;
        for item in items {
            if !first {
                self.io.put_str(" ");
            }
            first = false;
            match item {
                StatusItem::Messages => {
                    self.io.put_str("MESSAGES ");
                    self.io.put_u32(stats.messages);
                }
                StatusItem::Recent => {
                    self.io.put_str("RECENT ");
                    self.io.put_u32(stats.recent);
                }
                StatusItem::UidNext => {
                    self.io.put_str("UIDNEXT ");
                    self.io.put_u32(meta.uidnext);
                }
                StatusItem::UidValidity => {
                    self.io.put_str("UIDVALIDITY ");
                    self.io.put_u32(meta.uidvalidity);
                }
                StatusItem::Unseen => {
                    self.io.put_str("UNSEEN ");
                    self.io.put_u32(stats.unseen);
                }
                StatusItem::HighestModSeq => {
                    self.io.put_str("HIGHESTMODSEQ ");
                    self.io.put_u64(meta.highest_modseq);
                }
            }
        }
        self.io.put_str(")\r\n");
        self.finish_ok(tag, None, "STATUS completed").await
    }

    /// `LIST` / `LSUB`（`RFC 3501 §6.3.8`、§6.3.9）。
    pub(crate) async fn cmd_list(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
        subscribed_only: bool,
    ) -> Result<Outcome, ImapError> {
        let (reference, pattern) = match command.command() {
            Command::List {
                reference, pattern, ..
            }
            | Command::Lsub {
                reference, pattern, ..
            } => (reference, pattern),
            _ => return Err(ImapError::Bad(BadReason::Protocol("not LIST"))),
        };
        let reference = self.decode_wire_name(command, reference)?;
        let pattern = self.decode_wire_name(command, pattern)?;
        let full_pattern = if reference.is_empty() {
            pattern
        } else {
            format!("{reference}{pattern}")
        };
        let delimiter = char::from(self.config().delimiter);

        if full_pattern.is_empty() {
            // `LIST "" ""` 是客户端探测分隔符的必备路径（`imap-core.md` §7.10）。
            if subscribed_only {
                self.io.put_str("* LSUB () \"");
                self.io.put_str(&delimiter.to_string());
                self.io.put_str("\" \"\"\r\n");
            } else {
                self.io.put_str("* LIST (\\Noselect) \"");
                self.io.put_str(&delimiter.to_string());
                self.io.put_str("\" \"\"\r\n");
            }
            return self.finish_ok(tag, None, "LIST completed").await;
        }

        let mailboxes = self.store_call(|store| store.index().mailboxes()).await?;
        // LSUB 必须能列出"订阅了但尚不存在"的 mailbox（RFC 3501 §6.3.9）。
        let entries: Vec<String> = if subscribed_only {
            self.store_call(|store| store.index().subscriptions())
                .await?
        } else {
            mailboxes.iter().map(|meta| meta.name.clone()).collect()
        };
        let by_name: std::collections::HashMap<&str, &rustmail_store::MailboxMeta> = mailboxes
            .iter()
            .map(|meta| (meta.name.as_str(), meta))
            .collect();
        let mut written = 0usize;
        for name in &entries {
            if !matches_pattern(&full_pattern, name) {
                continue;
            }
            let keyword = if subscribed_only { "LSUB" } else { "LIST" };
            self.io.put_str("* ");
            self.io.put_str(keyword);
            self.io.put_str(" (");
            let mut attributes: Vec<String> = Vec::new();
            match by_name.get(name.as_str()) {
                Some(meta) => {
                    if let Some(special_use) = &meta.special_use {
                        attributes.push(special_use.clone());
                    }
                    attributes.push(
                        if meta.child_count > 0 {
                            "\\HasChildren"
                        } else {
                            "\\HasNoChildren"
                        }
                        .to_string(),
                    );
                }
                None => attributes.push("\\Noselect".to_string()),
            }
            self.io.put_str(&attributes.join(" "));
            self.io.put_str(") ");
            self.io.put_quoted(delimiter.to_string().as_bytes());
            self.io.put_str(" ");
            self.io.put_quoted(&utf7::encode(name));
            self.io.put_crlf();
            written += 1;
            if written.is_multiple_of(64) {
                self.io
                    .flush()
                    .await
                    .map_err(|error| crate::session::fatal_io(error, "write LIST"))?;
            }
        }
        self.finish_ok(
            tag,
            None,
            if subscribed_only {
                "LSUB completed"
            } else {
                "LIST completed"
            },
        )
        .await
    }

    /// `CREATE`（`RFC 3501 §6.3.3`）。
    pub(crate) async fn cmd_create(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::Create { mailbox } = command.command() else {
            return Err(ImapError::Bad(BadReason::Protocol("not CREATE")));
        };
        let mut name = self.decode_mailbox(command, mailbox)?;
        // `CREATE a/` 的语义是"建父级"（`RFC 3501 §6.3.3`）；本实现落到同名 mailbox。
        if name.ends_with('/') {
            name = name.trim_end_matches('/').to_string();
        }
        if name.is_empty() {
            return Err(ImapError::No(NoReason::Cannot("empty mailbox name")));
        }
        let existing = name.clone();
        let exists = self
            .store_call(move |store| store.index().mailbox_by_name(&existing))
            .await?;
        if exists.is_some() {
            return Err(ImapError::No(NoReason::AlreadyExists));
        }
        let create = name.clone();
        self.store_call(move |store| store.create_mailbox(&create, None))
            .await?;
        self.finish_ok(tag, None, "CREATE completed").await
    }

    /// `DELETE`（`RFC 3501 §6.3.4`）。
    ///
    /// 语义要点：
    /// - 当前选中的邮箱**不能**删（RFC 3501 §6.3.4 的 MUST NOT）；
    /// - `INBOX` 不能删 → `NO [CANNOT]`；
    /// - 有子邮箱 → `NO [CANNOT]`（本实现不做子级提升）；
    /// - 不存在 → `NO [NONEXISTENT]`。
    pub(crate) async fn cmd_delete(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::Delete { mailbox } = command.command() else {
            return Err(ImapError::Bad(BadReason::Protocol("not DELETE")));
        };
        let name = self.decode_mailbox(command, mailbox)?;
        if self
            .selection
            .as_ref()
            .is_some_and(|selected| selected.mailbox.eq_ignore_ascii_case(&name))
        {
            return Err(ImapError::No(NoReason::Cannot(
                "cannot delete the currently selected mailbox",
            )));
        }
        let target = name.clone();
        self.store_call(move |store| store.delete_mailbox(&target))
            .await?;
        self.finish_ok(tag, None, "DELETE completed").await
    }

    /// `RENAME`（`RFC 3501 §6.3.5`）。
    ///
    /// `RENAME INBOX x` 是特例：INBOX 的邮件搬到 `x`，INBOX 继续存在（空的）。
    /// 若被改名的邮箱（或 INBOX）正是当前选中邮箱，命令结束前先把
    /// `EXPUNGE`/`VANISHED` 推给客户端，保证 seqno 映射一致。
    pub(crate) async fn cmd_rename(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::Rename { from, to } = command.command() else {
            return Err(ImapError::Bad(BadReason::Protocol("not RENAME")));
        };
        let from = self.decode_mailbox(command, from)?;
        let to = self.decode_mailbox(command, to)?;
        let (source, target) = (from.clone(), to.clone());
        let renamed = self
            .store_call(move |store| store.rename_mailbox(&source, &target))
            .await?;

        let touched = self.selection.as_ref().is_some_and(|selected| {
            selected.mailbox.eq_ignore_ascii_case(&from)
                || from.eq_ignore_ascii_case("INBOX")
                || selected
                    .mailbox
                    .get(..from.len() + 1)
                    .is_some_and(|prefix| {
                        prefix.eq_ignore_ascii_case(&format!("{from}/"))
                            && selected.mailbox.len() > from.len()
                    })
        });
        if touched {
            if let Some(selected) = self.selection.as_mut() {
                // `RENAME INBOX x` 时选中邮箱仍是 INBOX（邮件被搬走，名字不变）。
                if !from.eq_ignore_ascii_case("INBOX")
                    && selected.mailbox.eq_ignore_ascii_case(&from)
                {
                    selected.mailbox = renamed.name.clone();
                    selected.meta = renamed.clone();
                }
            }
            // RENAME 会让整组 UID 换位置，增量水位不再可信 → 全量重算，
            // 并在 tagged OK 之前把旧映射的 EXPUNGE/VANISHED 推完（§12.2 安全点）。
            self.mark_full_resync();
            self.sync_selected(true).await?;
        }
        self.finish_ok(tag, None, "RENAME completed").await
    }

    /// `SUBSCRIBE` / `UNSUBSCRIBE`（`RFC 3501 §6.3.6`、§6.3.7）。
    pub(crate) async fn cmd_subscribe(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
        subscribe: bool,
    ) -> Result<Outcome, ImapError> {
        let (Command::Subscribe { mailbox } | Command::Unsubscribe { mailbox }) = command.command()
        else {
            return Err(ImapError::Bad(BadReason::Protocol("not SUBSCRIBE")));
        };
        let name = self.decode_mailbox(command, mailbox)?;
        let action_name = name.clone();
        self.store_call(move |store| {
            if subscribe {
                store.index().subscribe(&action_name)
            } else {
                store.index().unsubscribe(&action_name)
            }
        })
        .await?;
        let text = if subscribe {
            "SUBSCRIBE completed"
        } else {
            "UNSUBSCRIBE completed"
        };
        self.finish_ok(tag, None, text).await
    }

    /// 线上邮箱名（modified UTF-7）→ 内部 UTF-8，**不做** mailbox 名校验（`LIST` 通配用）。
    fn decode_wire_name(
        &self,
        command: &ParsedCommand,
        string: &crate::ast::AString,
    ) -> Result<String, ImapError> {
        let raw = self.astring_bytes(command, string);
        utf7::decode(&raw).ok_or(ImapError::Bad(BadReason::Syntax(
            "mailbox name is not valid modified UTF-7",
        )))
    }
}

/// `LIST` 通配匹配：`*` 任意层、`%` 恰好一层（`imap-core.md` §7.10）。
fn matches_pattern(pattern: &str, name: &str) -> bool {
    let pattern_segments: Vec<&str> = if pattern.is_empty() {
        Vec::new()
    } else {
        pattern.split('/').collect()
    };
    let name_segments: Vec<&str> = if name.is_empty() {
        Vec::new()
    } else {
        name.split('/').collect()
    };
    match_segments(&pattern_segments, &name_segments)
}

fn match_segments(pattern: &[&str], name: &[&str]) -> bool {
    let Some((first, rest)) = pattern.split_first() else {
        return name.is_empty();
    };
    if *first == "*" {
        for skip in 0..=name.len() {
            if match_segments(rest, &name[skip..]) {
                return true;
            }
        }
        return false;
    }
    let Some((segment, remaining)) = name.split_first() else {
        return false;
    };
    let matched = *first == "%" || first.eq_ignore_ascii_case(segment);
    matched && match_segments(rest, remaining)
}
