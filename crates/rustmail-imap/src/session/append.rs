//! `APPEND`（`RFC 3501 §6.3.11`）：字面量流式落盘（> 内联阈值走外置 spill 文件）。
//!
//! 🔴 内存纪律：内联字面量 ≤ 64 KiB（解析器 `max_inline_literal_len`，可随
//! `limits.per_connection_memory_kib` 收紧）；更大的字面量由 framing 边收边写临时文件
//! （仅在认证后注册的 `SpillSink`，且声明长度先过 `append_limit`/全局磁盘预算预检），这里再用
//! `Store::append_from_reader` 以 64 KiB 块搬进 Maildir `tmp/` → `new/`，全程不整封进内存。
//!
//! 声明长度 `len > append_limit` 的外置字面量在 framing 预检阶段就 `NO [TOOBIG]`
//! （审计 B-2：不再"先落盘、后检查"），下面的 `len > append_limit` 检查保留为兜底。

use rustmail_store::{Flags, Keywords, StoreError};

use crate::ast::{Command, ParsedCommand, StrView};
use crate::datetime;
use crate::response::{BadReason, ImapError, NoReason};
use crate::session::{ExistsPolicy, Outcome, Session, map_ast_flag, map_ast_keyword};

impl Session {
    pub(crate) async fn cmd_append(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::Append {
            mailbox,
            flags,
            date_time,
            message,
        } = command.command()
        else {
            return Err(ImapError::Bad(BadReason::Protocol("not APPEND")));
        };
        let mailbox = self.decode_mailbox(command, mailbox)?;
        let lookup = mailbox.clone();
        let meta = self
            .store_call(move |store| store.index().mailbox_by_name(&lookup))
            .await?;
        let Some(meta) = meta else {
            // `RFC 3501 §6.3.11`：目标不存在 → `NO [TRYCREATE]`（字面量已被 framing 收干净）。
            return Err(ImapError::No(NoReason::TryCreate));
        };

        let mut store_flags = Flags::empty();
        let mut keywords = Keywords::new();
        if let Some(flags) = flags {
            for flag in flags {
                if let Some(mapped) = map_ast_flag(flag) {
                    store_flags |= mapped;
                } else if matches!(flag, crate::ast::Flag::Keyword(_)) {
                    let Some(name) = map_ast_keyword(flag, command.arena()) else {
                        return Err(ImapError::No(NoReason::Cannot("invalid keyword")));
                    };
                    keywords
                        .insert(&name)
                        .map_err(|_| ImapError::No(NoReason::Cannot("invalid keyword")))?;
                }
                // 其余（`\Recent` / 未知 `\Foo`）静默忽略（RFC 3501 §2.3.2）。
            }
        }
        let internaldate = date_time
            .map(|date_time| {
                datetime::unix_from_parts(
                    i64::from(date_time.date().year()),
                    u32::from(date_time.date().month()),
                    u32::from(date_time.date().day()),
                    u32::from(date_time.hour()),
                    u32::from(date_time.minute()),
                    u32::from(date_time.second()),
                    date_time.zone_minutes(),
                )
            })
            .unwrap_or_else(datetime::now_unix);

        let view = message.resolve(command.arena());
        let store = self.store()?;
        let target = mailbox.clone();
        // 目标 mailbox 正被本会话选中时，APPEND 完成后要按 `RFC 3501 §6.3.11` 立即回
        // `* n EXISTS`。这里先把增量水位取出，在**同一个阻塞任务**里跟着 APPEND 一起
        // 算好新增 UID 区间与墓碑 expunge，避免"APPEND 后一次全量重同步"。
        let oracle = self
            .selection
            .as_ref()
            .filter(|selected| selected.mailbox.eq_ignore_ascii_case(&mailbox))
            .map(|selected| {
                (
                    selected.meta.id,
                    crate::session::SyncWatermark::of(selected),
                )
            });
        let stored =
            match view {
                StrView::External { len, .. } => {
                    if len > self.config().append_limit {
                        return Err(ImapError::No(NoReason::TooBig));
                    }
                    let path = self.spill_path().map(std::path::Path::to_path_buf).ok_or(
                        ImapError::Bad(BadReason::Protocol("literal was not spilled")),
                    )?;
                    let target = target.clone();
                    let keywords = keywords.clone();
                    tokio::task::spawn_blocking(move || {
                        let file = std::fs::File::open(&path)
                            .map_err(|error| StoreError::io(&path, error))?;
                        let stored = store.append_from_reader_keywords(
                            &target,
                            file,
                            store_flags,
                            keywords.as_slice(),
                            internaldate,
                        )?;
                        let plan = append_sync_plan(&store, oracle, stored.uid)?;
                        Ok((stored, plan))
                    })
                    .await
                    .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
                }
                StrView::Bytes(bytes) => {
                    if bytes.len() as u64 > self.config().append_limit {
                        return Err(ImapError::No(NoReason::TooBig));
                    }
                    let payload = bytes.to_vec();
                    let target = target.clone();
                    let keywords = keywords.clone();
                    tokio::task::spawn_blocking(move || {
                        let stored = store.append_with_keywords(
                            &target,
                            &payload,
                            store_flags,
                            keywords.as_slice(),
                            internaldate,
                            None,
                        )?;
                        let plan = append_sync_plan(&store, oracle, stored.uid)?;
                        Ok((stored, plan))
                    })
                    .await
                    .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
                }
                StrView::Missing => {
                    return Err(ImapError::Bad(BadReason::Protocol(
                        "missing APPEND literal",
                    )));
                }
            };
        let (stored, plan) = stored.map_err(crate::session::map_store_error)?;

        // 目标 mailbox 正被本会话选中时 SHOULD 立即发送 `* n EXISTS`（`RFC 3501 §6.3.11`）：
        // 增量计划里带上新增 UID 与 expunge，先发 `EXPUNGE`/`VANISHED` 再发**准确的**
        // `EXISTS`（并发删除时条数不会虚高）。
        if let Some(plan) = plan {
            if plan.needs_full_resync() {
                // UIDVALIDITY 变化等：本次无法安全给出 EXISTS，留到下一个安全点全量重算。
                self.mark_full_resync();
            } else if self.selection.is_some() {
                let mut selected = self.take_selected()?;
                let result = self
                    .apply_sync_plan(&mut selected, plan, ExistsPolicy::Always, false)
                    .await;
                self.restore_selected(selected);
                result?;
            }
        }
        self.publish_event(
            &mailbox,
            crate::session::MailboxEventKind::Appended { count: 1 },
        );
        tracing::debug!(
            peer = %self.peer,
            mailbox = %mailbox,
            uid = stored.uid,
            size = stored.size,
            "APPEND 完成"
        );
        let code = format!("APPENDUID {} {}", meta.uidvalidity, stored.uid);
        self.finish_ok(tag, Some(&code), "APPEND completed").await
    }
}

/// APPEND 之后的增量追赶计划（只读 + 可选 `\Recent` 认领）。
///
/// `oracle` 是 APPEND 之前抓的 `(mailbox_id, 水位)`；目标 mailbox 未被本会话选中时为
/// `None`（不需要 `EXISTS`）。
fn append_sync_plan(
    store: &rustmail_store::Store,
    oracle: Option<(i64, crate::session::SyncWatermark)>,
    appended_uid: u32,
) -> Result<Option<crate::session::SyncPlan>, StoreError> {
    let Some((mailbox_id, watermark)) = oracle else {
        return Ok(None);
    };
    // `claim_recent = false`：APPEND 路径不再做 `\Recent` 写事务（认领留给
    // `FETCH`/`NOOP`/`IDLE` 等安全点），避免每封 APPEND 多一次索引写事务。
    // `appended_uid` 让 `plan_sync` 走"只有我刚插入的这封"快速路径（省掉区间与墓碑查询）。
    crate::session::sync::plan_sync(
        store,
        mailbox_id,
        watermark,
        false,
        false,
        Some(appended_uid),
    )
    .map(Some)
}
