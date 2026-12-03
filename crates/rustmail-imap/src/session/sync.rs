//! 跨会话通知与 untagged 应答安全点（`imap-core.md` §12.2、`RFC 3501 §5.2`）。
//!
//! 每个连接订阅一个**有界** `broadcast` 通道；其他会话的 `APPEND`/`EXPUNGE`/`STORE`
//! 事件到达后只做 O(事件数) 的**合并**：`Expunged` 的 UID 收进
//! [`Selected::pending_expunge`]（墓碑被 GC 时的兜底），`Appended`/`FlagsChanged`
//! 不落任何逐事件状态。变化检测统一推迟到安全点，用一次 O(1) 的水位比较完成——
//! 等价于"整批事件合并成一次脏检查"，但不需要每条事件碰索引。
//!
//! 真正的重同步只发生在协议允许发送 untagged 应答的时机：
//!
//! 1. **需要一致视图的命令之前**（`FETCH`/`STORE`/`SEARCH`/`SORT`/`THREAD`/`COPY`/
//!    `MOVE`/`EXPUNGE`/`UID EXPUNGE`/`CLOSE`）。`RFC 3501 §5.2` 允许服务器在命令
//!    应答期间发送 untagged 应答，因此这些更新统一放在命令自身的应答**之前**，
//!    既满足 `§7.4.1`（`FETCH`/`STORE`/`SEARCH` 执行期间不插 `EXPUNGE`），又保证
//!    seqno 映射与客户端认知一致。
//! 2. 客户端显式 `NOOP`/`CHECK`（`§6.1.2`/`§6.4.1`）或 `IDLE` 唤醒（`RFC 2177 §3`）。
//!
//! 重同步默认**增量**：以 [`Selected::meta`] 的 `uidnext` / `highest_modseq` 为水位，
//! 只查新增 UID 区间（`messages_in_range`）和墓碑里的 expunge（`vanished_since`），
//! 取代昂贵的全量 `uids()` + `stats()`。水位不可信时（事件通道 `Lagged`、`RENAME`、
//! `UIDVALIDITY` 变化、安全阀超时）退回全量重算。
//!
//! 通道容量有限：`Lagged` 时把会话标记为 `needs_full_resync`，在安全点用索引全量
//! 重算差集（`* n EXPUNGE` + `* n EXISTS`），保证客户端 seqno 不会永久错位。

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rustmail_store::{MailboxMeta, Store, StoreError};
use tokio::sync::{broadcast, watch};

use super::{Selected, Session, State};
use crate::response::ImapError;

/// 事件通道容量（有界；`AGENTS.md` §4 禁止无界 channel）。
pub const EVENT_CHANNEL_CAPACITY: usize = 256;

/// 全量重算安全阀：超过该间隔强制与索引做一次全量核对。
///
/// 增量 expunge 依赖 `vanish` 墓碑（默认保留 `storage.uidvalidity_keep_days = 30` 天），
/// 安全阀保证活跃会话的水位远早于墓碑淘汰边界即可自愈（最坏 1 小时 ≪ 30 天）。
pub(crate) const FULL_RESYNC_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// `IDLE` 事件合并窗口：一次重同步覆盖一批事件，而不是每条事件一次。
///
/// 5ms 远小于人类可感延迟，也小于常见客户端的 `IDLE` 处理粒度。
pub(crate) const IDLE_COALESCE_WINDOW: Duration = Duration::from_millis(5);

/// 服务器关闭信号（`SIGTERM` 时由 `serve::Server` 触发）。
pub struct Shutdown {
    sender: watch::Sender<bool>,
    receiver: watch::Receiver<bool>,
}

impl Shutdown {
    pub fn new() -> Self {
        let (sender, receiver) = watch::channel(false);
        Self { sender, receiver }
    }

    /// 触发关闭：所有 `wait()` 立即返回。
    pub fn trigger(&self) {
        let _ = self.sender.send(true);
    }

    pub fn is_shutdown(&self) -> bool {
        *self.receiver.borrow()
    }

    pub async fn wait(&self) {
        if self.is_shutdown() {
            return;
        }
        let mut receiver = self.receiver.clone();
        let _ = receiver.changed().await;
    }
}

impl Default for Shutdown {
    fn default() -> Self {
        Self::new()
    }
}

/// 邮箱变化类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailboxEventKind {
    /// 新邮件（`APPEND`/`COPY`/外部投递）。
    Appended { count: u32 },
    /// 永久删除（`EXPUNGE`/`CLOSE`/`MOVE` 的源侧）。
    Expunged { uids: Vec<u32> },
    /// flag 变化（`STORE`）。
    FlagsChanged { uid: u32 },
}

/// 一条跨会话事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxEvent {
    pub origin: u64,
    pub mailbox: String,
    pub kind: MailboxEventKind,
}

/// 进程内事件总线（每个 IMAP 服务实例一个）。
pub struct EventBus {
    sender: broadcast::Sender<MailboxEvent>,
    next_session: AtomicU64,
}

impl EventBus {
    pub fn new() -> Self {
        Self::with_capacity(EVENT_CHANNEL_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(1));
        Self {
            sender,
            next_session: AtomicU64::new(1),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<MailboxEvent> {
        self.sender.subscribe()
    }

    pub fn next_session_id(&self) -> u64 {
        self.next_session.fetch_add(1, Ordering::Relaxed)
    }

    pub fn publish(&self, event: MailboxEvent) {
        // 无订阅者时 send 返回 Err，属正常情况（没有其他连接）。
        let _ = self.sender.send(event);
    }

    /// 当前订阅者数量（测试/指标）。
    pub fn receiver_count(&self) -> usize {
        self.sender.receiver_count()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

/// `* n EXISTS` 的发送策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExistsPolicy {
    /// 只在消息数变化时发送（一般安全点）。
    IfChanged,
    /// 无条件发送（`RFC 3501 §6.3.11`：`APPEND` 到当前选中邮箱 SHOULD 立即回 `EXISTS`）。
    Always,
}

/// 重同步的增量水位（来自上一次成功重同步后的 `Selected::meta`）。
#[derive(Debug, Clone, Copy)]
pub(crate) struct SyncWatermark {
    pub(crate) uidvalidity: u32,
    /// **已观察水位**：所有已并入会话的 UID 都 `< uidnext`，`[uidnext, ...)` 是待查区间。
    ///
    /// 注意它**不一定等于**索引里的 `mailboxes.uidnext`：`Store` 的 B 段先提交
    /// UID 区间分配（`allocate_uid_range` 独立事务）再提交索引行（`insert_messages`），
    /// 两个事务之间存在"`uidnext` 已前进、行还不可见"的窗口。若直接采纳索引的
    /// `uidnext`，正在写入的那封会被永久跳过（`session_resync.rs` 的 10 会话并发
    /// APPEND 用例曾复现）。因此水位只推进到"已看到的最大 UID + 1"。
    pub(crate) uidnext: u32,
    /// `highest_modseq`：墓碑里 `modseq > highest_modseq` 的才是"上次同步后消失的 UID"。
    /// modseq 与索引行/墓碑在同一事务里提交，可以直接采纳索引值。
    pub(crate) highest_modseq: u64,
}

impl SyncWatermark {
    pub(crate) fn of(selected: &Selected) -> Self {
        Self {
            uidvalidity: selected.meta.uidvalidity,
            uidnext: selected.meta.uidnext,
            highest_modseq: selected.meta.highest_modseq,
        }
    }
}

/// 在阻塞池里算出的重同步计划（回到 async 侧按 seqno 顺序发应答）。
pub(crate) enum SyncPlan {
    /// 索引无结构变化（可能顺手认领了 `\Recent`）。
    Unchanged {
        meta: MailboxMeta,
        claimed: Vec<u32>,
    },
    /// 增量：新增 UID 区间 + 墓碑 expunge。
    Incremental {
        meta: MailboxMeta,
        fresh: Vec<u32>,
        vanished: Vec<u32>,
        claimed: Vec<u32>,
        /// 新的"已观察水位"（见 [`SyncWatermark::uidnext`]），必须由计划显式给出。
        next_uidnext: u32,
    },
    /// 全量重算（水位不可信）：`uids()` 全量差集。
    Full {
        meta: MailboxMeta,
        uids: Vec<u32>,
        claimed: Vec<u32>,
        next_uidnext: u32,
    },
}

impl SyncPlan {
    /// `APPEND` 路径不能应用全量计划（需要先补 `needs_full_resync`，在安全点处理）。
    pub(crate) fn needs_full_resync(&self) -> bool {
        matches!(self, Self::Full { .. })
    }
}

/// 决定"这次到底要不要动索引"，并只取增量数据。
///
/// 调用点在 `spawn_blocking` 里（`AGENTS.md` §3：async 上下文禁止阻塞 IO）。
pub(crate) fn plan_sync(
    store: &Store,
    mailbox_id: i64,
    watermark: SyncWatermark,
    force_full: bool,
    claim_recent: bool,
    appended_uid: Option<u32>,
) -> Result<SyncPlan, StoreError> {
    let index = store.index();
    let meta = index
        .mailbox_by_id(mailbox_id)?
        .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

    // UIDVALIDITY 变化或 uidnext 回退：旧映射整体失效，只能全量重算。
    let structural = meta.uidvalidity != watermark.uidvalidity || meta.uidnext < watermark.uidnext;
    if force_full || structural {
        let claim = index.claim_recent(mailbox_id)?;
        let uids = index.uids(mailbox_id)?;
        // 与增量路径同理：水位只能推进到"可见的最大 UID + 1"，避免跳过仍在提交中的 UID。
        let next_uidnext = advance_uidnext(watermark.uidnext, uids.last().copied(), None);
        return Ok(SyncPlan::Full {
            meta,
            uids,
            claimed: claim.uids,
            next_uidnext,
        });
    }

    // APPEND 快速路径：`uidnext` 与 `highest_modseq` 都恰好只前进 1，说明自上次水位以来
    // 索引里唯一的变更就是"我刚插入的这封"（每次插入/改 flag/删除各推进 1 次 modseq），
    // 不可能有并发 expunge 或他人新增。此时不需要再查区间与墓碑，直接用 `stored.uid`。
    if let Some(uid) = appended_uid
        && uid == watermark.uidnext
        && meta.uidnext == watermark.uidnext.saturating_add(1)
        && meta.highest_modseq == watermark.highest_modseq.saturating_add(1)
    {
        return Ok(SyncPlan::Incremental {
            meta,
            fresh: vec![uid],
            vanished: Vec::new(),
            claimed: Vec::new(),
            next_uidnext: watermark.uidnext.saturating_add(1),
        });
    }

    // `\Recent` 认领：只在确实存在未认领邮件时开写事务（每次重同步一个写事务的旧实现
    // 是 APPEND 并发的主要成本之一）。
    let want_claim = claim_recent && meta.last_seen_uid < meta.uidnext.saturating_sub(1);

    if meta.uidnext == watermark.uidnext && meta.highest_modseq == watermark.highest_modseq {
        let claimed = if want_claim {
            index.claim_recent(mailbox_id)?.uids
        } else {
            Vec::new()
        };
        return Ok(SyncPlan::Unchanged { meta, claimed });
    }

    let mut fresh = Vec::new();
    if meta.uidnext > watermark.uidnext {
        let upper = meta.uidnext.saturating_sub(1);
        fresh = index
            .messages_in_range(mailbox_id, watermark.uidnext, upper)?
            .into_iter()
            .map(|message| message.uid)
            .collect();
    }
    let vanished = if meta.highest_modseq > watermark.highest_modseq {
        index.vanished_since(mailbox_id, watermark.highest_modseq)?
    } else {
        Vec::new()
    };
    let claimed = if want_claim {
        index.claim_recent(mailbox_id)?.uids
    } else {
        Vec::new()
    };
    let next_uidnext = advance_uidnext(
        watermark.uidnext,
        fresh.last().copied(),
        vanished.iter().copied().max(),
    );
    Ok(SyncPlan::Incremental {
        meta,
        fresh,
        vanished,
        claimed,
        next_uidnext,
    })
}

/// 计算新的"已观察 UID 水位"：只推进到**已看见过的最大 UID + 1**。
///
/// `visible_max` 是本轮查询到的最大现存 UID，`vanished_max` 是本轮墓碑里最大的已删 UID；
/// 两者都是"已经确定结果的 UID"，可以安全越过。仍未提交的 UID 不在其中，于是下一轮
/// 还会落在待查区间里。
fn advance_uidnext(current: u32, visible_max: Option<u32>, vanished_max: Option<u32>) -> u32 {
    let mut next = current;
    if let Some(uid) = visible_max {
        next = next.max(uid.saturating_add(1));
    }
    if let Some(uid) = vanished_max {
        next = next.max(uid.saturating_add(1));
    }
    next
}

impl Session {
    /// 命令边界：把已到达的事件折叠成脏标记（**不访问索引**）。
    pub(crate) fn drain_events(&mut self) {
        loop {
            match self.events.try_recv() {
                Ok(event) => self.apply_event(event),
                Err(broadcast::error::TryRecvError::Empty)
                | Err(broadcast::error::TryRecvError::Closed) => break,
                Err(broadcast::error::TryRecvError::Lagged(skipped)) => {
                    tracing::warn!(skipped, "IMAP 事件通道积压，标记会话全量重同步");
                    self.mark_full_resync();
                    break;
                }
            }
        }
    }

    /// 事件合并：`Expunged` 的 UID 记进待推送列表，其余事件不落逐事件状态
    /// （新增/flag 变化由安全点的水位比较统一发现）。
    pub(crate) fn apply_event(&mut self, event: MailboxEvent) {
        if event.origin == self.session_id() {
            return;
        }
        let Some(selected) = self.selection.as_mut() else {
            return;
        };
        if !selected.mailbox.eq_ignore_ascii_case(&event.mailbox) {
            return;
        }
        match event.kind {
            MailboxEventKind::Expunged { uids } => selected.pending_expunge.extend(uids),
            MailboxEventKind::Appended { .. } | MailboxEventKind::FlagsChanged { .. } => {}
        }
    }

    /// 标记"水位不可信"，下次安全点做全量重算。
    pub(crate) fn mark_full_resync(&mut self) {
        if let Some(selected) = self.selection.as_mut() {
            selected.needs_full_resync = true;
        }
    }

    /// 安全点重同步入口（只在协议允许发送 untagged 应答的时机调用）。
    ///
    /// 先读一次 `mailboxes` 行（O(1)）确认是否有变化；没有变化时立即返回，不会扫全表。
    /// 外部投递（SMTP/外部工具）也走这里被发现，不依赖事件总线。
    pub(crate) async fn sync_selected(&mut self, claim_recent: bool) -> Result<(), ImapError> {
        if self.state != State::Selected {
            return Ok(());
        }
        let Some(selected) = self.selection.as_ref() else {
            return Ok(());
        };
        let force_full =
            selected.needs_full_resync || selected.last_full_sync.elapsed() >= FULL_RESYNC_INTERVAL;
        let mailbox_id = selected.meta.id;
        let watermark = SyncWatermark::of(selected);
        let Ok(mut selected) = self.take_selected() else {
            return Ok(());
        };
        let plan = match self
            .store_call(move |store| {
                plan_sync(store, mailbox_id, watermark, force_full, claim_recent, None)
            })
            .await
        {
            Ok(plan) => plan,
            Err(error) => {
                self.restore_selected(selected);
                return Err(error);
            }
        };
        let result = self
            .apply_sync_plan(&mut selected, plan, ExistsPolicy::IfChanged, true)
            .await;
        self.restore_selected(selected);
        result
    }

    /// 把重同步计划落到会话状态并发送 untagged 应答。
    ///
    /// 顺序固定为 `EXPUNGE`/`VANISHED` → `EXISTS` → `RECENT`：删除必须先按**当前**
    /// 映射算 seqno，`EXISTS` 才是删除后的条数（`RFC 3501 §7.3.1`/§7.4.1）。
    pub(crate) async fn apply_sync_plan(
        &mut self,
        selected: &mut Selected,
        plan: SyncPlan,
        exists: ExistsPolicy,
        announce_recent: bool,
    ) -> Result<(), ImapError> {
        match plan {
            SyncPlan::Unchanged { meta, claimed } => {
                // 事件里已知、但索引水位未变的删除（墓碑被 GC 等兜底场景）。
                let pending: HashSet<u32> = std::mem::take(&mut selected.pending_expunge)
                    .into_iter()
                    .collect();
                let removed = self.drop_uids(selected, &pending);
                selected.meta = meta;
                selected.recent.extend(claimed.iter().copied());
                // 只要真的删过就必须把新的条数告诉客户端，否则 seqno 会静默错位；
                // `APPEND` 路径还要求无条件回 `EXISTS`（`RFC 3501 §6.3.11`）。
                if !removed.is_empty() || exists == ExistsPolicy::Always {
                    let count = selected.uids.len() as u32;
                    self.emit_exists(count);
                }
                if announce_recent && (!claimed.is_empty() || !removed.is_empty()) {
                    self.emit_recent(selected);
                }
            }
            SyncPlan::Incremental {
                meta,
                fresh,
                vanished,
                claimed,
                next_uidnext,
            } => {
                // 1. 先按当前映射应用删除（事件里的待删 UID 与墓碑取并集，互为兜底）。
                let mut remove: HashSet<u32> = vanished.into_iter().collect();
                remove.extend(std::mem::take(&mut selected.pending_expunge));
                let removed = self.drop_uids(selected, &remove);
                // 2. 追加上次同步后新增的 UID（区间查询结果升序）。
                let before = selected.uids.len();
                merge_uids(&mut selected.uids, &fresh);
                let appended = selected.uids.len() - before;
                selected
                    .recent
                    .retain(|uid| selected.uids.binary_search(uid).is_ok());
                selected.recent.extend(claimed.iter().copied());
                selected.meta = meta;
                selected.meta.uidnext = next_uidnext;
                if appended > 0 || !removed.is_empty() || exists == ExistsPolicy::Always {
                    let count = selected.uids.len() as u32;
                    self.emit_exists(count);
                }
                if announce_recent && (!claimed.is_empty() || appended > 0 || !removed.is_empty()) {
                    self.emit_recent(selected);
                }
            }
            SyncPlan::Full {
                meta,
                uids,
                claimed,
                next_uidnext,
            } => {
                let latest: HashSet<u32> = uids.iter().copied().collect();
                let mut remove: HashSet<u32> = selected
                    .uids
                    .iter()
                    .copied()
                    .filter(|uid| !latest.contains(uid))
                    .collect();
                remove.extend(std::mem::take(&mut selected.pending_expunge));
                let removed = self.drop_uids(selected, &remove);
                let known: HashSet<u32> = selected.uids.iter().copied().collect();
                let mut appended = 0usize;
                for uid in uids {
                    if !known.contains(&uid) {
                        selected.uids.push(uid);
                        appended += 1;
                    }
                }
                selected.meta = meta;
                selected.meta.uidnext = next_uidnext;
                selected.recent = claimed
                    .into_iter()
                    .filter(|uid| selected.uids.binary_search(uid).is_ok())
                    .collect();
                selected.last_full_sync = Instant::now();
                if appended > 0 || exists == ExistsPolicy::Always {
                    let count = selected.uids.len() as u32;
                    self.emit_exists(count);
                }
                if announce_recent && (!removed.is_empty() || appended > 0) {
                    self.emit_recent(selected);
                }
            }
        }
        selected.needs_full_resync = false;
        // 注意：**不在这里 flush**。untagged 应答留在写缓冲里，由命令自身的 tagged
        // 应答（或 `IDLE` 的显式 flush）一次性发出：拆成两次小 write 会触发
        // 服务器侧 Nagle + 客户端 delayed ACK 的 ~40ms 停顿（见 benchmark §5.7.5）。
        Ok(())
    }

    /// 从 `selected.uids` 删除一批 UID：QRESYNC 会话发 `* VANISHED`，其余发
    /// `* n EXPUNGE`（seqno 按当前映射逐条重算，`RFC 3501 §7.4.1`）。
    fn drop_uids(&mut self, selected: &mut Selected, remove: &HashSet<u32>) -> Vec<u32> {
        if remove.is_empty() {
            return Vec::new();
        }
        let mut removed: Vec<u32> = Vec::new();
        let mut position = 0usize;
        while position < selected.uids.len() {
            let uid = selected.uids[position];
            if !remove.contains(&uid) {
                position += 1;
                continue;
            }
            if !self.qresync_enabled() {
                self.emit_expunge(position as u32 + 1);
            }
            selected.uids.remove(position);
            selected.recent.remove(&uid);
            removed.push(uid);
        }
        if self.qresync_enabled() {
            self.emit_vanished(&removed, false);
        }
        removed
    }

    /// 用 `claimed` 更新本会话的 `\Recent` 集合并补一条 `* n RECENT`。
    fn emit_recent(&mut self, selected: &Selected) {
        let recent = selected.recent.len().min(selected.uids.len());
        self.io.put_str("* ");
        self.io.put_u32(recent as u32);
        self.io.put_str(" RECENT\r\n");
    }

    /// 事件合并窗口：把窗口内到达的整批事件折叠进脏标记（`IDLE` 用）。
    pub(crate) async fn coalesce_events(&mut self, window: Duration) {
        let deadline = tokio::time::Instant::now() + window;
        loop {
            self.drain_events();
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return;
            }
            match tokio::time::timeout(remaining, self.events.recv()).await {
                Ok(Ok(event)) => self.apply_event(event),
                // 通道关闭 / 超时：本批事件已折叠完毕。
                Ok(Err(_)) | Err(_) => return,
            }
        }
    }

    /// 发出 `* VANISHED [ (EARLIER) ] <uid set>`（QRESYNC 下替代 `* n EXPUNGE`）。
    pub(crate) fn emit_vanished(&mut self, uids: &[u32], earlier: bool) {
        if uids.is_empty() {
            return;
        }
        self.io.put_str("* VANISHED ");
        if earlier {
            self.io.put_str("(EARLIER) ");
        }
        self.io
            .put_str(&crate::session::storecmd::render_uid_set(uids));
        self.io.put_crlf();
    }

    /// 发出 `* <seq> EXPUNGE`（调用方保证 seqno 是**当前**映射下的编号）。
    pub(crate) fn emit_expunge(&mut self, seq: u32) {
        self.io.put_str("* ");
        self.io.put_u32(seq);
        self.io.put_str(" EXPUNGE\r\n");
    }

    /// 发出 `* <count> EXISTS`。
    pub(crate) fn emit_exists(&mut self, count: u32) {
        self.io.put_str("* ");
        self.io.put_u32(count);
        self.io.put_str(" EXISTS\r\n");
    }

    /// 广播本会话造成的 mailbox 变化（其他会话在安全点消费）。
    pub(crate) fn publish_event(&self, mailbox: &str, kind: MailboxEventKind) {
        self.bus().publish(MailboxEvent {
            origin: self.session_id(),
            mailbox: mailbox.to_string(),
            kind,
        });
    }

    /// `(session_id, 空 mailbox 名称)` 给测试用。
    pub fn id(&self) -> u64 {
        self.session_id()
    }
}

/// 把升序的 `fresh` 合入升序的 `existing`。
///
/// 正常情况下新增 UID 全部大于已知最大 UID（UID 单调递增、水位保证区间不重叠），
/// 走 O(k) 的 `extend`；只有水位出现空洞（安全阀之外）才退化为有序合并。
fn merge_uids(existing: &mut Vec<u32>, fresh: &[u32]) {
    if fresh.is_empty() {
        return;
    }
    if existing.last().is_none_or(|last| *last < fresh[0]) {
        existing.extend_from_slice(fresh);
        return;
    }
    let mut merged = Vec::with_capacity(existing.len() + fresh.len());
    let (mut left, mut right) = (0usize, 0usize);
    while left < existing.len() && right < fresh.len() {
        match existing[left].cmp(&fresh[right]) {
            std::cmp::Ordering::Less => {
                merged.push(existing[left]);
                left += 1;
            }
            std::cmp::Ordering::Greater => {
                merged.push(fresh[right]);
                right += 1;
            }
            std::cmp::Ordering::Equal => {
                merged.push(existing[left]);
                left += 1;
                right += 1;
            }
        }
    }
    merged.extend_from_slice(&existing[left..]);
    merged.extend_from_slice(&fresh[right..]);
    *existing = merged;
}
