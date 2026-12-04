//! 把 [`FilterOutcome`] 的动作落到 `rustmail-store`：`move` / `copy` / 标记已读 /
//! 加 flag / keyword，以及失败时的回滚策略。
//!
//! # 执行顺序（保证可恢复）
//!
//! 1. 先把 flag/keyword 变更写回**源邮件**（之后复制出来的邮件继承同一组 flag）；
//! 2. 为每个 `copy` 目标打开源文件、流式 `APPEND` 到目标邮箱（`File` 读取，内存恒定）；
//! 3. `move` = 复制到目标（若还没复制过）→ `EXPUNGE` 源 UID。
//!
//! # 回滚策略（明确取舍，不做分布式事务）
//!
//! | 失败点 | 处理 |
//! |---|---|
//! | 目标邮箱创建失败 | 该动作失败，源邮件不动 |
//! | 复制（APPEND）失败 | 该动作失败，源邮件不动；**不** expunge |
//! | 复制成功、`EXPUNGE` 失败 | **保留副本**，源邮件保留，记一条 warning + 失败项 |
//! | flag/keyword 写入失败 | 记失败项，继续用原 flag 复制（不阻断投递） |
//!
//! 结果都是"源邮件至少还在"，符合 `docs/architecture/overview.md` §4 的
//! 「失败必须可归因、不能丢信」。
//!
//! # discard
//!
//! `discard` 命中时本模块**不落盘、不复制、不改 flag**，只把 `discard` 置进报告；
//! 是否转发（`forward_targets`）由投递管线按策略决定。
//!
//! # 阻塞
//!
//! 本模块全部是同步阻塞 IO（文件 + SQLite）。协议层必须放在
//! `tokio::task::spawn_blocking` 里调用，禁止直接在 async 上下文执行。

use std::fs::File;

use rustmail_store::{Flags, Store, validate_keyword};

use crate::engine::FilterOutcome;
use crate::rule::Action;

/// 默认单封邮件最多处理的复制目标数（防动作爆炸）。
pub const DEFAULT_MAX_COPY_TARGETS: usize = 8;

/// 动作落地参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOptions {
    /// 目标邮箱不存在时是否自动创建（Sieve 语义：默认创建）。
    pub create_missing_mailboxes: bool,
    /// 单封邮件最多执行的复制目标数。
    pub max_copy_targets: usize,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            create_missing_mailboxes: true,
            max_copy_targets: DEFAULT_MAX_COPY_TARGETS,
        }
    }
}

/// 一条邮件在某个邮箱里的引用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageRef {
    /// 邮箱名。
    pub mailbox: String,
    /// UID。
    pub uid: u32,
}

/// 单个动作的失败记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionFailure {
    /// 动作（`move:Junk` / `copy:Archive` / `mark-read` …）。
    pub action: String,
    /// 失败原因（来自存储层错误，已转成文本；细节同时进日志）。
    pub error: String,
}

/// 动作落地报告（投递管线据此写日志/指标）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyReport {
    /// 命中 `discard`（未做任何本地落盘）。
    pub discard: bool,
    /// 命中 `redirect`（管线默认不投递本地）。
    pub redirect: bool,
    /// 外部投递目标（由管线入队发信）。
    pub forward_targets: Vec<String>,
    /// 成功 move 后的新位置。
    pub moved: Option<MessageRef>,
    /// 成功 copy 出来的副本。
    pub copies: Vec<MessageRef>,
    /// 最终写回源邮件的系统 flag。
    pub flags: Flags,
    /// 最终写回源邮件的 keyword。
    pub keywords: Vec<String>,
    /// 成功执行的动作（顺序与原规则一致）。
    pub applied: Vec<String>,
    /// 失败的动作。
    pub failures: Vec<ActionFailure>,
    /// 回滚/降级相关说明（例如"复制成功但 move 失败，保留副本"）。
    pub warnings: Vec<String>,
}

/// 由 [`FilterOutcome`] 归一化出的可执行计划（同类动作去重/冲突消解）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionPlan {
    /// 目标邮箱（多条 `move` 只取优先级最高的第一条）。
    pub move_to: Option<String>,
    /// 复制目标（去重）。
    pub copies: Vec<String>,
    /// 是否标记已读。
    pub mark_read: bool,
    /// 需要添加的 flag / keyword（去重）。
    pub add_flags: Vec<String>,
    /// 是否 discard。
    pub discard: bool,
    /// 外部投递目标。
    pub forward_targets: Vec<String>,
    /// 是否出现 `keep`（显式保留，无本地副作用）。
    pub keep: bool,
    /// 被冲突消解忽略的动作（诊断用）。
    pub ignored: Vec<String>,
}

impl ActionPlan {
    /// 从引擎结果生成计划。
    pub fn from_outcome(outcome: &FilterOutcome) -> Self {
        let mut plan = Self {
            discard: outcome.discard,
            forward_targets: outcome.forward_targets.clone(),
            ..Self::default()
        };
        for entry in &outcome.actions_applied {
            match &entry.action {
                Action::Move(mailbox) => match &plan.move_to {
                    None => plan.move_to = Some(mailbox.clone()),
                    Some(existing) => {
                        plan.ignored
                            .push(format!("move:{mailbox}（已有目标 {existing}）"));
                    }
                },
                Action::Copy(mailbox) => {
                    if !plan.copies.iter().any(|target| target == mailbox) {
                        plan.copies.push(mailbox.clone());
                    }
                }
                Action::MarkRead => plan.mark_read = true,
                Action::AddFlag(flag) => {
                    if !plan
                        .add_flags
                        .iter()
                        .any(|existing| existing.eq_ignore_ascii_case(flag))
                    {
                        plan.add_flags.push(flag.clone());
                    }
                }
                Action::Discard => plan.discard = true,
                Action::Forward(address) | Action::Redirect(address) => {
                    plan.forward_targets.push(address.clone());
                }
                Action::Keep => plan.keep = true,
            }
        }
        plan
    }

    /// 是否有本地副作用（copy/move/flag）。
    pub fn has_local_effects(&self) -> bool {
        self.move_to.is_some()
            || !self.copies.is_empty()
            || self.mark_read
            || !self.add_flags.is_empty()
    }
}

/// 计算计划（供投递管线在落盘前打印/审计）。
pub fn plan(outcome: &FilterOutcome) -> ActionPlan {
    ActionPlan::from_outcome(outcome)
}

/// 执行计划里的本地动作。
///
/// `source_mailbox` / `uid` 是本次刚投递到存储的源邮件；`store` 必须是该用户的
/// [`Store`]（同一实例持有写锁，调用方不要跨线程共享）。
pub fn apply(
    store: &Store,
    source_mailbox: &str,
    uid: u32,
    outcome: &FilterOutcome,
    options: &ApplyOptions,
) -> ApplyReport {
    let mut report = ApplyReport {
        discard: outcome.discard,
        redirect: outcome.redirected,
        forward_targets: outcome.forward_targets.clone(),
        ..ApplyReport::default()
    };
    if outcome.discard {
        report
            .warnings
            .push("discard 命中：不做本地落盘/复制/改 flag".to_string());
        return report;
    }
    let mut action_plan = ActionPlan::from_outcome(outcome);
    if !action_plan.ignored.is_empty() {
        report.warnings.extend(action_plan.ignored.iter().cloned());
    }
    if action_plan.copies.len() > options.max_copy_targets {
        report.warnings.push(format!(
            "复制目标 {} 个超过上限 {}，多余目标被丢弃",
            action_plan.copies.len(),
            options.max_copy_targets
        ));
        action_plan.copies.truncate(options.max_copy_targets);
    }
    if !action_plan.has_local_effects() {
        return report;
    }
    let Some((mailbox_meta, meta)) = lookup_source(store, source_mailbox, uid, &mut report) else {
        return report;
    };
    let original_flags = meta.flags;
    let mut flags = meta.flags;
    let mut keywords = match store.index().keyword_set(mailbox_meta.id, uid) {
        Ok(keywords) => keywords.as_slice().to_vec(),
        Err(err) => {
            tracing::warn!(mailbox = source_mailbox, uid, error = %err, "读取邮件 keyword 失败，按无 keyword 处理");
            report.failures.push(ActionFailure {
                action: "read-keywords".to_string(),
                error: err.to_string(),
            });
            Vec::new()
        }
    };
    let original_keywords = keywords.clone();
    if action_plan.mark_read {
        flags |= Flags::SEEN;
    }
    for raw in &action_plan.add_flags {
        match Flags::from_imap_name(raw) {
            Some(flag) => flags |= flag,
            None => match validate_keyword(raw) {
                Ok(()) => {
                    if !keywords
                        .iter()
                        .any(|existing| existing.eq_ignore_ascii_case(raw))
                    {
                        keywords.push(raw.clone());
                    }
                }
                Err(err) => {
                    tracing::warn!(flag = raw, error = %err, "过滤器 add-flag 的 flag 非法，忽略");
                    report.failures.push(ActionFailure {
                        action: format!("add-flag:{raw}"),
                        error: err,
                    });
                }
            },
        }
    }
    let flags_changed = flags != original_flags;
    let keywords_changed = keywords != original_keywords;
    if flags_changed || keywords_changed {
        match store.set_flags_keywords(source_mailbox, uid, flags, &keywords) {
            Ok(_) => {
                report
                    .applied
                    .push(describe_flags_change(&action_plan, flags));
            }
            Err(err) => {
                tracing::error!(mailbox = source_mailbox, uid, error = %err, "过滤器写回 flag 失败，继续用原 flag 复制");
                report.failures.push(ActionFailure {
                    action: "flags".to_string(),
                    error: err.to_string(),
                });
                flags = original_flags;
                keywords = original_keywords;
            }
        }
    }

    // 复制：按计划顺序逐个执行；任何一步失败都只影响该目标。
    let mut copied: Vec<MessageRef> = report.copies.clone();
    for target in &action_plan.copies {
        if target == source_mailbox {
            report
                .warnings
                .push(format!("复制目标与源邮箱相同（{target}），跳过"));
            continue;
        }
        let source = CopySource {
            store,
            source_mailbox,
            uid,
            flags,
            keywords: &keywords,
            internaldate: meta.internaldate,
        };
        if let Some(reference) = source.copy_to(target, options, &mut report) {
            copied.push(reference.clone());
            report.copies.push(reference);
        }
    }

    // move = copy（若尚未复制）+ expunge 源。
    if let Some(target) = action_plan.move_to.clone() {
        if target == source_mailbox {
            report
                .warnings
                .push(format!("move 目标与源邮箱相同（{target}），视为 no-op"));
        } else if let Some(existing) = copied.iter().find(|entry| entry.mailbox == target) {
            let existing = existing.clone();
            report.warnings.push(format!(
                "move 目标 {target} 已有副本（uid {}），直接 expunge 源邮件",
                existing.uid
            ));
            finalize_move(store, source_mailbox, uid, &existing, &mut report);
        } else {
            let source = CopySource {
                store,
                source_mailbox,
                uid,
                flags,
                keywords: &keywords,
                internaldate: meta.internaldate,
            };
            if let Some(reference) = source.copy_to(&target, options, &mut report) {
                finalize_move(store, source_mailbox, uid, &reference, &mut report);
            }
        }
    }
    report.flags = flags;
    report.keywords = keywords;
    report
}

fn lookup_source(
    store: &Store,
    mailbox: &str,
    uid: u32,
    report: &mut ApplyReport,
) -> Option<(rustmail_store::MailboxMeta, rustmail_store::MessageMeta)> {
    let meta = match store.index().mailbox_by_name(mailbox) {
        Ok(Some(meta)) => meta,
        Ok(None) => {
            report.failures.push(ActionFailure {
                action: "lookup".to_string(),
                error: format!("邮箱不存在：{mailbox}"),
            });
            return None;
        }
        Err(err) => {
            report.failures.push(ActionFailure {
                action: "lookup".to_string(),
                error: err.to_string(),
            });
            return None;
        }
    };
    match store.index().message(meta.id, uid) {
        Ok(Some(message)) => Some((meta, message)),
        Ok(None) => {
            report.failures.push(ActionFailure {
                action: "lookup".to_string(),
                error: format!("邮件不存在：{mailbox} uid={uid}"),
            });
            None
        }
        Err(err) => {
            report.failures.push(ActionFailure {
                action: "lookup".to_string(),
                error: err.to_string(),
            });
            None
        }
    }
}

fn describe_flags_change(plan: &ActionPlan, flags: Flags) -> String {
    if plan.mark_read {
        "mark-read".to_string()
    } else if !plan.add_flags.is_empty() {
        format!("add-flag:{}", plan.add_flags.join(","))
    } else {
        format!("flags:{flags:?}")
    }
}

fn ensure_target(store: &Store, mailbox: &str, options: &ApplyOptions) -> Result<(), String> {
    if options.create_missing_mailboxes {
        store
            .create_mailbox(mailbox, None)
            .map(|_| ())
            .map_err(|err| err.to_string())
    } else {
        match store.index().mailbox_by_name(mailbox) {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(format!("目标邮箱不存在：{mailbox}")),
            Err(err) => Err(err.to_string()),
        }
    }
}

/// 复制操作的源信息（打包参数，避免超长参数表）。
struct CopySource<'a> {
    store: &'a Store,
    source_mailbox: &'a str,
    uid: u32,
    flags: Flags,
    keywords: &'a [String],
    internaldate: i64,
}

impl CopySource<'_> {
    /// 把源邮件复制到目标邮箱；失败时记录并返回 `None`。
    fn copy_to(
        &self,
        target: &str,
        options: &ApplyOptions,
        report: &mut ApplyReport,
    ) -> Option<MessageRef> {
        let action = format!("copy:{target}");
        if let Err(err) = ensure_target(self.store, target, options) {
            tracing::warn!(target, error = %err, "过滤器复制目标准备失败");
            report.failures.push(ActionFailure { action, error: err });
            return None;
        }
        let path = match self.store.message_path(self.source_mailbox, self.uid) {
            Ok(Some(path)) => path,
            Ok(None) => {
                report.failures.push(ActionFailure {
                    action,
                    error: format!("源邮件文件不存在：{} uid={}", self.source_mailbox, self.uid),
                });
                return None;
            }
            Err(err) => {
                report.failures.push(ActionFailure {
                    action,
                    error: err.to_string(),
                });
                return None;
            }
        };
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(err) => {
                report.failures.push(ActionFailure {
                    action,
                    error: format!("打开源邮件失败（{}）：{err}", path.display()),
                });
                return None;
            }
        };
        match self.store.append_from_reader_keywords(
            target,
            file,
            self.flags,
            self.keywords,
            self.internaldate,
        ) {
            Ok(stored) => Some(MessageRef {
                mailbox: target.to_string(),
                uid: stored.uid,
            }),
            Err(err) => {
                tracing::error!(target, error = %err, "过滤器复制失败，源邮件保持不动");
                report.failures.push(ActionFailure {
                    action,
                    error: err.to_string(),
                });
                None
            }
        }
    }
}

/// 复制成功后删除源邮件；失败时保留副本并记日志（回滚策略的核心）。
fn finalize_move(
    store: &Store,
    source_mailbox: &str,
    uid: u32,
    target: &MessageRef,
    report: &mut ApplyReport,
) {
    match store.expunge(source_mailbox, &[uid]) {
        Ok(_) => {
            report.moved = Some(target.clone());
            report.applied.push(format!("move:{}", target.mailbox));
            report
                .warnings
                .retain(|warning| !warning.starts_with("move 目标"));
        }
        Err(err) => {
            tracing::error!(
                source_mailbox,
                uid,
                target = target.mailbox.as_str(),
                error = %err,
                "move 的 expunge 失败：保留目标副本，源邮件未删除"
            );
            report.warnings.push(format!(
                "move:{} 的 expunge 失败，已保留目标副本且源邮件未删除（可能重复）",
                target.mailbox
            ));
            report.failures.push(ActionFailure {
                action: format!("move:{}", target.mailbox),
                error: err.to_string(),
            });
        }
    }
}
