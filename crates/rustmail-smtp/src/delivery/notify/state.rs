//! 通知的决策（限流/去重/目标解析）与后台投递。
//!
//! 两条执行路径严格分离（`docs/architecture/notifications.md` §4）：
//!
//! - [`NotifyState::plan`]：**纯内存**决策（读配置 + 两张有界表），在 SMTP 应答之前同步执行，
//!   微秒级、不碰 IO；被抑制时只记指标。
//! - [`NotifyState::deliver`]：在 `spawn_blocking` 里渲染并写 Maildir，失败只记日志与
//!   `notify_total{result="failed"}`，**不产生二次通知**（防环）。
//!
//! 两张表都有硬上限，超限整表淘汰：宁可多通知一封，也不让内存随攻击流量无界增长
//! （`AGENTS.md` §4 内存预算纪律）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rustmail_store::{Flags, INBOX, StoreRegistry};

use crate::delivery::{UserLookup, received};

use super::message::{self, MessageInput};
use super::{NotifyConfig, NotifyReason, RejectionNotice, tz};

/// 每收件人的限流窗口（一小时）。
const RATE_WINDOW: Duration = Duration::from_secs(3600);
/// 限流表上限（超限先清过期项，仍超限则整表清空）。
const MAX_RATE_ENTRIES: usize = 8192;
/// 去重表上限。
const MAX_DEDUP_ENTRIES: usize = 4096;
/// 通知被抑制的原因（进 `notify_suppressed_total{reason}` 指标）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SuppressReason {
    /// 4xx 临时失败且 `notify_temp_failures = false`。
    TempFailure,
    /// 空反向路径 / 被拒邮件本身是 DSN、通知或自动回复（防环）。
    Loop,
    /// 没有可投递的收件人，且 `notify_admin = false`。
    NoRecipient,
    /// 同一 `(peer, MAIL FROM, 原因)` 仍在冷却窗口内。
    Cooldown,
    /// 收件人（或管理员）每小时配额已满。
    RateLimit,
}

impl SuppressReason {
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::TempFailure => "temp_failure",
            Self::Loop => "loop",
            Self::NoRecipient => "no_recipient",
            Self::Cooldown => "cooldown",
            Self::RateLimit => "rate_limit",
        }
    }
}

/// 一次已获准的通知投递计划。
#[derive(Debug, Clone)]
pub(super) struct NotifyPlan {
    pub(super) notice: RejectionNotice,
    /// 本地收件人（账号名, 规范化地址）；为空表示走管理员兜底。
    pub(super) targets: Vec<(String, String)>,
    pub(super) admin: bool,
}

/// 通知子系统状态（进程内单例，`Arc` 共享）。
pub(crate) struct NotifyState {
    config: NotifyConfig,
    hostname: String,
    dedup: Mutex<DedupCache>,
    limits: Mutex<RateLimits>,
    metrics: NotifyMetrics,
    /// 通知自身 `Message-ID` 的序号（与投递用的消息序号独立，避免互相干扰）。
    seq: AtomicU64,
}

impl NotifyState {
    pub(crate) fn new(config: NotifyConfig, hostname: String) -> Arc<Self> {
        Arc::new(Self {
            config,
            hostname,
            dedup: Mutex::new(DedupCache::default()),
            limits: Mutex::new(RateLimits::default()),
            metrics: NotifyMetrics::default(),
            seq: AtomicU64::new(1),
        })
    }

    pub(super) fn metrics_snapshot(&self) -> NotifyMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// 决定“这封拒收要不要通知、通知给谁”。
    ///
    /// 全部是内存操作：`Mutex` 只在微秒级持有，绝不在这里做 IO（不阻塞 SMTP 应答）。
    pub(super) fn plan(
        &self,
        notice: &RejectionNotice,
        now: Instant,
    ) -> Result<NotifyPlan, SuppressReason> {
        if notice.reason.is_temporary() && !self.config.notify_temp_failures {
            return Err(self.suppress(SuppressReason::TempFailure));
        }
        // 防环：空反向路径（RFC 5321 §4.5.5），或被拒邮件本身是自动生成物。
        if notice.reverse_path.is_empty() || notice.auto_generated {
            return Err(self.suppress(SuppressReason::Loop));
        }
        let mut targets: Vec<(String, String)> = Vec::new();
        for (user, address) in &notice.recipients {
            if !targets.iter().any(|(known, _)| known == user) {
                targets.push((user.clone(), address.clone()));
            }
        }
        // “收件人不存在”说明收件箱本身不可用：不往里写（否则会凭空创建 Maildir），
        // 统一按“无法确定收件人”走管理员兜底。
        if notice.reason == NotifyReason::UnknownRecipient {
            targets.clear();
        }
        let admin = targets.is_empty();
        if admin && !self.config.notify_admin {
            return Err(self.suppress(SuppressReason::NoRecipient));
        }
        // 限流键用真实账号名：管理员兜底也占该账号自己的小时配额（不会绕开上限）。
        let keys: Vec<String> = if admin {
            vec![self.config.admin_account.clone()]
        } else {
            targets.iter().map(|(user, _)| user.clone()).collect()
        };

        // 冷却去重：同一 (对端 IP, 信封发件人, 原因类别) 在窗口内只发一封。
        let dedup_key = DedupKey {
            peer: notice
                .peer
                .map(|peer| peer.ip().to_string())
                .unwrap_or_default(),
            from: notice.reverse_path.clone(),
            reason: notice.reason.key(),
        };
        if !lock(&self.dedup).admit(
            dedup_key,
            Duration::from_secs(self.config.cooldown_secs),
            now,
        ) {
            return Err(self.suppress(SuppressReason::Cooldown));
        }
        if !lock(&self.limits).admit(&keys, self.config.max_per_hour, now) {
            return Err(self.suppress(SuppressReason::RateLimit));
        }
        Ok(NotifyPlan {
            notice: notice.clone(),
            targets,
            admin,
        })
    }

    fn suppress(&self, reason: SuppressReason) -> SuppressReason {
        self.metrics.suppressed(reason);
        reason
    }

    /// 渲染并投递（必须在 `spawn_blocking` 里调用：Maildir 写入是阻塞 IO）。
    ///
    /// 单个收件人失败不影响其他收件人；任何失败都**不再产生通知**（防环）。
    pub(super) fn deliver(
        &self,
        stores: &Arc<StoreRegistry>,
        users: &Arc<dyn UserLookup>,
        plan: NotifyPlan,
    ) {
        let now = received::now_utc();
        let unix = now.unix_timestamp();
        let local_offset = tz::local_utc_offset_secs();
        if plan.admin {
            // 兜底账号来自 `notify.admin_account`（默认 postmaster；生产可指向已有的 admin）。
            match users.lookup(&self.config.admin_account) {
                Ok(Some(record)) => {
                    let address = format!("{}@{}", self.config.admin_account, self.hostname);
                    self.deliver_one(
                        stores,
                        &record.user,
                        &address,
                        &plan,
                        now,
                        unix,
                        local_offset,
                    );
                }
                Ok(None) => {
                    self.metrics.failed();
                    tracing::warn!(
                        event = "notify_admin_missing",
                        id = %plan.notice.conversation_id,
                        account = %self.config.admin_account,
                        "notify_admin 已开启，但本地没有配置的兜底账号，通知静默丢弃"
                    );
                }
                Err(err) => {
                    self.metrics.failed();
                    tracing::warn!(
                        event = "notify_admin_lookup_failed",
                        id = %plan.notice.conversation_id,
                        account = %self.config.admin_account,
                        error = %err,
                        "查询兜底账号失败，通知丢弃"
                    );
                }
            }
            return;
        }
        for (user, address) in &plan.targets {
            self.deliver_one(stores, user, address, &plan, now, unix, local_offset);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_one(
        &self,
        stores: &Arc<StoreRegistry>,
        user: &str,
        address: &str,
        plan: &NotifyPlan,
        now: time::OffsetDateTime,
        unix: i64,
        local_offset: Option<i32>,
    ) {
        let id = super::notification_id(now, self.seq.fetch_add(1, Ordering::Relaxed));
        let bytes = message::render(&MessageInput {
            hostname: &self.hostname,
            to: address,
            id: &id,
            notice: &plan.notice,
            now,
            local_offset_secs: local_offset,
            admin: plan.admin,
        });
        let stored = stores.get(user).and_then(|store| {
            store.append_from_reader(INBOX, std::io::Cursor::new(bytes), Flags::empty(), unix)
        });
        match stored {
            Ok(message) => {
                self.metrics.sent();
                tracing::info!(
                    event = "inbound_reject_notify_delivered",
                    id = %plan.notice.conversation_id,
                    notify_id = %id,
                    user = %user,
                    uid = message.uid,
                    reason = plan.notice.reason.key(),
                    "入站拒收通知已投递到收件箱"
                );
            }
            Err(err) => {
                self.metrics.failed();
                tracing::warn!(
                    event = "inbound_reject_notify_failed",
                    id = %plan.notice.conversation_id,
                    notify_id = %id,
                    user = %user,
                    error = %err,
                    "入站拒收通知投递失败（只记日志，不再发通知）"
                );
            }
        }
    }
}

/// 冷却去重表（键 = 对端 IP + 信封发件人 + 原因类别）。
#[derive(Debug, Default)]
struct DedupCache {
    last: HashMap<DedupKey, Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DedupKey {
    peer: String,
    from: String,
    reason: &'static str,
}

impl DedupCache {
    fn admit(&mut self, key: DedupKey, cooldown: Duration, now: Instant) -> bool {
        if cooldown.is_zero() {
            return true;
        }
        if let Some(seen) = self.last.get(&key)
            && now.saturating_duration_since(*seen) < cooldown
        {
            return false;
        }
        if self.last.len() >= MAX_DEDUP_ENTRIES {
            self.last
                .retain(|_, seen| now.saturating_duration_since(*seen) < cooldown);
            if self.last.len() >= MAX_DEDUP_ENTRIES {
                self.last.clear();
            }
        }
        self.last.insert(key, now);
        true
    }
}

/// 每收件人小时限流表。
#[derive(Debug, Default)]
struct RateLimits {
    windows: HashMap<String, Window>,
}

#[derive(Debug, Clone, Copy)]
struct Window {
    started: Instant,
    count: u32,
}

impl RateLimits {
    /// 检查（并在通过时扣减）本小时配额；`max_per_hour = 0` 表示不限。
    fn admit(&mut self, keys: &[String], max_per_hour: u32, now: Instant) -> bool {
        if max_per_hour == 0 {
            return true;
        }
        self.prune(now);
        let full = keys.iter().any(|key| {
            self.windows.get(key).is_some_and(|window| {
                now.saturating_duration_since(window.started) < RATE_WINDOW
                    && window.count >= max_per_hour
            })
        });
        if full {
            return false;
        }
        for key in keys {
            match self.windows.get_mut(key) {
                Some(window) if now.saturating_duration_since(window.started) < RATE_WINDOW => {
                    window.count = window.count.saturating_add(1);
                }
                Some(window) => {
                    *window = Window {
                        started: now,
                        count: 1,
                    };
                }
                None => {
                    self.windows.insert(
                        key.clone(),
                        Window {
                            started: now,
                            count: 1,
                        },
                    );
                }
            }
        }
        true
    }

    fn prune(&mut self, now: Instant) {
        if self.windows.len() < MAX_RATE_ENTRIES {
            return;
        }
        self.windows
            .retain(|_, window| now.saturating_duration_since(window.started) < RATE_WINDOW);
        if self.windows.len() >= MAX_RATE_ENTRIES {
            self.windows.clear();
        }
    }
}

/// 通知指标（`/metrics` 与测试断言）。
#[derive(Debug, Default)]
struct NotifyMetrics {
    sent: AtomicU64,
    failed: AtomicU64,
    suppressed_temp_failure: AtomicU64,
    suppressed_loop: AtomicU64,
    suppressed_no_recipient: AtomicU64,
    suppressed_cooldown: AtomicU64,
    suppressed_rate_limit: AtomicU64,
}

impl NotifyMetrics {
    fn sent(&self) {
        self.sent.fetch_add(1, Ordering::Relaxed);
    }

    fn failed(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
    }

    fn suppressed(&self, reason: SuppressReason) {
        let counter = match reason {
            SuppressReason::TempFailure => &self.suppressed_temp_failure,
            SuppressReason::Loop => &self.suppressed_loop,
            SuppressReason::NoRecipient => &self.suppressed_no_recipient,
            SuppressReason::Cooldown => &self.suppressed_cooldown,
            SuppressReason::RateLimit => &self.suppressed_rate_limit,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> NotifyMetricsSnapshot {
        NotifyMetricsSnapshot {
            sent: self.sent.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            suppressed_temp_failure: self.suppressed_temp_failure.load(Ordering::Relaxed),
            suppressed_loop: self.suppressed_loop.load(Ordering::Relaxed),
            suppressed_no_recipient: self.suppressed_no_recipient.load(Ordering::Relaxed),
            suppressed_cooldown: self.suppressed_cooldown.load(Ordering::Relaxed),
            suppressed_rate_limit: self.suppressed_rate_limit.load(Ordering::Relaxed),
        }
    }
}

/// 通知指标快照（`/metrics` 渲染 / 测试断言）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NotifyMetricsSnapshot {
    /// 成功写入收件箱的通知数。
    pub sent: u64,
    /// 渲染成功但投递失败的通知数（不再产生二次通知）。
    pub failed: u64,
    pub suppressed_temp_failure: u64,
    pub suppressed_loop: u64,
    pub suppressed_no_recipient: u64,
    pub suppressed_cooldown: u64,
    pub suppressed_rate_limit: u64,
}

impl NotifyMetricsSnapshot {
    /// 被抑制的通知总数。
    pub fn suppressed_total(&self) -> u64 {
        self.suppressed_temp_failure
            .saturating_add(self.suppressed_loop)
            .saturating_add(self.suppressed_no_recipient)
            .saturating_add(self.suppressed_cooldown)
            .saturating_add(self.suppressed_rate_limit)
    }

    /// Prometheus 文本格式（`docs/architecture/notifications.md` §4.2）。
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP notify_total 入站拒收通知的投递结果\n");
        out.push_str("# TYPE notify_total counter\n");
        out.push_str(&format!("notify_total{{result=\"sent\"}} {}\n", self.sent));
        out.push_str(&format!(
            "notify_total{{result=\"failed\"}} {}\n",
            self.failed
        ));
        out.push_str("# HELP notify_suppressed_total 入站拒收通知被抑制的计数（按原因）\n");
        out.push_str("# TYPE notify_suppressed_total counter\n");
        for (reason, value) in [
            ("temp_failure", self.suppressed_temp_failure),
            ("loop", self.suppressed_loop),
            ("no_recipient", self.suppressed_no_recipient),
            ("cooldown", self.suppressed_cooldown),
            ("rate_limit", self.suppressed_rate_limit),
        ] {
            out.push_str(&format!(
                "notify_suppressed_total{{reason=\"{reason}\"}} {value}\n"
            ));
        }
        out
    }
}

/// 取锁：中毒（别的线程 panic）时继续用内部数据，**不在通知路径上 panic**。
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn rate_limit_counts_within_window() {
        let mut limits = RateLimits::default();
        let now = Instant::now();
        for _ in 0..2 {
            assert!(limits.admit(&keys(&["alice"]), 2, now));
        }
        assert!(
            !limits.admit(&keys(&["alice"]), 2, now + Duration::from_secs(1)),
            "第 3 封必须被限流"
        );
    }

    #[test]
    fn rate_limit_window_expires_after_an_hour() {
        let mut limits = RateLimits::default();
        let now = Instant::now();
        assert!(limits.admit(&keys(&["alice"]), 1, now));
        assert!(!limits.admit(&keys(&["alice"]), 1, now + Duration::from_secs(3599)));
        assert!(
            limits.admit(&keys(&["alice"]), 1, now + Duration::from_secs(3600)),
            "窗口过后应重新放行"
        );
    }

    #[test]
    fn rate_limit_zero_means_unlimited() {
        let mut limits = RateLimits::default();
        let now = Instant::now();
        for _ in 0..100 {
            assert!(limits.admit(&keys(&["alice"]), 0, now));
        }
        assert!(limits.windows.is_empty(), "不限时不应维护计数表");
    }

    #[test]
    fn rate_limit_is_per_recipient() {
        let mut limits = RateLimits::default();
        let now = Instant::now();
        assert!(limits.admit(&keys(&["alice"]), 1, now));
        assert!(limits.admit(&keys(&["bob"]), 1, now), "bob 的配额独立");
        assert!(!limits.admit(&keys(&["alice"]), 1, now));
    }

    #[test]
    fn dedup_blocks_same_key_within_cooldown() {
        let mut dedup = DedupCache::default();
        let now = Instant::now();
        let key = DedupKey {
            peer: "192.0.2.10".into(),
            from: "sender@example.org".into(),
            reason: "spf_rejected",
        };
        assert!(dedup.admit(key.clone(), Duration::from_secs(60), now));
        assert!(!dedup.admit(
            key.clone(),
            Duration::from_secs(60),
            now + Duration::from_secs(30)
        ));
        assert!(dedup.admit(key, Duration::from_secs(60), now + Duration::from_secs(60)));
    }

    #[test]
    fn dedup_is_scoped_by_reason() {
        let mut dedup = DedupCache::default();
        let now = Instant::now();
        let base = DedupKey {
            peer: "192.0.2.10".into(),
            from: "sender@example.org".into(),
            reason: "spf_rejected",
        };
        assert!(dedup.admit(base.clone(), Duration::from_secs(60), now));
        assert!(
            dedup.admit(
                DedupKey {
                    reason: "over_quota",
                    ..base
                },
                Duration::from_secs(60),
                now
            ),
            "不同原因类别不共享冷却窗口"
        );
    }

    #[test]
    fn dedup_zero_cooldown_disables_dedup() {
        let mut dedup = DedupCache::default();
        let now = Instant::now();
        let key = DedupKey {
            peer: String::new(),
            from: "s@example.org".into(),
            reason: "over_quota",
        };
        assert!(dedup.admit(key.clone(), Duration::ZERO, now));
        assert!(dedup.admit(key, Duration::ZERO, now));
        assert!(dedup.last.is_empty());
    }

    #[test]
    fn metrics_render_has_expected_labels() {
        let metrics = NotifyMetrics::default();
        metrics.sent();
        metrics.failed();
        metrics.suppressed(SuppressReason::RateLimit);
        metrics.suppressed(SuppressReason::Cooldown);
        let rendered = metrics.snapshot().render_prometheus();
        assert!(rendered.contains("notify_total{result=\"sent\"} 1"));
        assert!(rendered.contains("notify_total{result=\"failed\"} 1"));
        assert!(rendered.contains("notify_suppressed_total{reason=\"rate_limit\"} 1"));
        assert!(rendered.contains("notify_suppressed_total{reason=\"cooldown\"} 1"));
        assert!(rendered.contains("notify_suppressed_total{reason=\"loop\"} 0"));
        assert_eq!(metrics.snapshot().suppressed_total(), 2);
    }
}
