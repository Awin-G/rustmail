//! 出站队列 worker（`docs/architecture/queue.md`、`docs/protocol/smtp-extensions.md` §8.4）。
//!
//! # 主循环
//!
//! ```text
//! 启动：recover active/ 崩溃残留（attempts += 1 后重新入调度）
//! 每轮 tick：
//!   1. 清理 failed/（TTL 7 天 + 10000 上限）与 tmp/ 残留
//!   2. 扫描 queue/ + deferred/，取 next_attempt_at <= now 的条目
//!   3. 按目标域轮转交错排布（避免单一热门域占满并发窗口）
//!   4. 逐条：取全局令牌 → rename 到 active/ 独占认领 → JoinSet 并发投递
//!      （全局 ≤ global_concurrency，同域 ≤ per_destination_concurrency）
//!   5. 本域收件人短路 → store 投递；外部收件人 → MX 排序 → SMTP 投递
//!   6. 全成功 unlink；仅 4xx → deferred（更新 meta/退避）；永久失败 → failed + 退信
//! ```
//!
//! # 并发模型
//!
//! `rename` 认领本身是多消费者安全的；并发只发生在**投递**阶段：主循环先拿全局令牌
//! （`global_concurrency`）再 `JoinSet::spawn`，因此同时存在的任务数恒定有上界；
//! 任务内部再取目标域槽位（`per_destination_concurrency`），同一 MX 不会被粗暴并发。
//! 详见 `concurrency` 模块注释（含每在飞单元 64 KiB 缓冲预算）。
//!
//! # 重试与放弃
//!
//! 退避计划 `[300, 900, 2700, 7200, 86400]` 秒，±10% 抖动（`queue.md` §3）；
//! 第 6 次失败（`attempts > 计划长度`）视为过期放弃，状态码 `4.4.7`（RFC 3463 §3.5）。
//! 所有 IO 都是阻塞调用，统一放进 `spawn_blocking`（`AGENTS.md` §3）。
//!
//! # 注入点
//!
//! [`DnsResolver`]（MX/A/AAAA）、[`MtaStsPolicyProvider`]（策略缓存）、
//! [`LocalDelivery`]（本域短路）、[`Clock`]（可测时间）、rustls 配置（系统根证书）。
//! 二进制层只需装配 [`OutboundDeps`] 并 `tokio::spawn(worker.run(shutdown))`。

pub mod client;
mod concurrency;
mod config;
mod dispatch;
pub mod dsn;
mod dsn_delayed;
pub mod local;
mod metrics;
pub mod mta_sts;
pub mod mx;
pub mod queue;
mod smtp_wire;
pub mod tls;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::serve::Shutdown;

use concurrency::DestinationLimiter;
use metrics::OutboundMetrics;

pub use client::{
    Capabilities, ClientConfig, ClientError, DeliveryPolicy, DeliveryReport, DeliveryRequest,
    RecipientFailure, SmtpClient, Timeouts, TlsOutcome,
};
pub use concurrency::MAX_IN_FLIGHT_BUFFER;
pub use config::{
    Clock, DEFAULT_ATTEMPT_OFFSETS, DEFAULT_DELAYED_NOTIFY_AFTER_SECS,
    DEFAULT_DELAYED_NOTIFY_MAX_PER_MESSAGE, DEFAULT_FAILED_MAX_ITEMS, DEFAULT_FAILED_TTL_SECS,
    DEFAULT_GLOBAL_CONCURRENCY, DEFAULT_MAX_QUEUE_ITEMS, DEFAULT_PER_DESTINATION_CONCURRENCY,
    DEFAULT_SCAN_INTERVAL, LocalDelivery, LocalDeliveryError, MtaStsMode, MtaStsPolicy,
    MtaStsPolicyProvider, NoLocalDelivery, NoMtaSts, OutboundConfig, OutboundDeps, OutboundError,
    SystemClock,
};
pub use dsn::{
    BounceConfig, BounceMessage, BounceRecipient, BounceSuppressed, DEFAULT_MAX_BOUNCE_DEPTH,
};
pub use local::StoreLocalDelivery;
pub use metrics::{DeliveryOutcome, OutboundMetricsSnapshot, TickReport};
pub use mta_sts::{
    CachedPolicy, HttpsFetcher, RefreshOutcome, RefreshSummary, ResolvedSts, StsCache, StsError,
    StsFetchError, StsFetcher, StsMetrics, StsMetricsSnapshot, StsPolicyError, StsPolicyFile,
    StsResolver,
};
pub use mx::{DnsError, DnsResolver, HickoryDnsResolver, MxCandidate, MxError, MxRecord};
pub use queue::{
    DsnParams, FailureKind, PolicySnapshot, QueueEntry, QueueError, QueueState, QueueStore,
    StoredItem,
};

/// 出站队列 worker。
pub struct OutboundWorker {
    config: OutboundConfig,
    store: QueueStore,
    deps: OutboundDeps,
    client: SmtpClient,
    metrics: OutboundMetrics,
    /// 全局在飞令牌（`global_concurrency` 个）：拿到才认领并 spawn，
    /// 因此并发任务数恒定有上界（**禁止无界 spawn**，`AGENTS.md` §4）。
    global: Arc<Semaphore>,
    /// 目标域级限流（同域在飞 ≤ `per_destination_concurrency`）。
    limiter: DestinationLimiter,
    seq: AtomicU64,
}

impl OutboundWorker {
    /// 打开 spool 目录并校验配置（启动期同步调用）。
    pub fn open(config: OutboundConfig, mut deps: OutboundDeps) -> Result<Self, OutboundError> {
        config.validate()?;
        // 每在飞单元的缓冲预算：BDAT 分块必须整块驻留内存，超预算时钳制（见 `concurrency`）。
        let configured_bdat_chunk = deps.client.bdat_chunk_size;
        if concurrency::clamp_in_flight_buffer(&mut deps.client.bdat_chunk_size) {
            tracing::warn!(
                configured = configured_bdat_chunk,
                clamped = MAX_IN_FLIGHT_BUFFER,
                "bdat_chunk_size 超过在飞单元缓冲预算，已钳制（BDAT 分块整块驻留内存）"
            );
        }
        let store = QueueStore::open(&config.spool_dir)?;
        let global = Arc::new(Semaphore::new(config.global_concurrency));
        let limiter = DestinationLimiter::new(config.per_destination_concurrency);
        tracing::debug!(
            global = config.global_concurrency,
            per_destination = limiter.per_destination(),
            "出站并发上限：全局 / 同目标域"
        );
        let client = SmtpClient::new(Arc::new(deps.client.clone()));
        Ok(Self {
            config,
            store,
            deps,
            client,
            metrics: OutboundMetrics::default(),
            global,
            limiter,
            seq: AtomicU64::new(1),
        })
    }

    pub fn config(&self) -> &OutboundConfig {
        &self.config
    }

    pub fn store(&self) -> &QueueStore {
        &self.store
    }

    /// 出站客户端配置（BDAT 分块可能已被钳制到在飞缓冲预算内）。
    pub fn client_config(&self) -> &ClientConfig {
        self.client.config()
    }

    pub fn metrics(&self) -> OutboundMetricsSnapshot {
        OutboundMetricsSnapshot {
            queue_depth_queue: self.metrics.queue_queue.load(Ordering::Relaxed),
            queue_depth_active: self.metrics.queue_active.load(Ordering::Relaxed),
            queue_depth_deferred: self.metrics.queue_deferred.load(Ordering::Relaxed),
            queue_depth_failed: self.metrics.queue_failed.load(Ordering::Relaxed),
            delivery_success: self.metrics.delivery_success.load(Ordering::Relaxed),
            delivery_deferred: self.metrics.delivery_deferred.load(Ordering::Relaxed),
            delivery_failed: self.metrics.delivery_failed.load(Ordering::Relaxed),
            delivery_duration_micros: self
                .metrics
                .delivery_duration_micros_sum
                .load(Ordering::Relaxed),
            delivery_duration_count: self.metrics.delivery_duration_count.load(Ordering::Relaxed),
            bounce_generated: self.metrics.bounce_generated.load(Ordering::Relaxed),
            bounce_suppressed_null_sender: self
                .metrics
                .bounce_suppressed_null_sender
                .load(Ordering::Relaxed),
            bounce_suppressed_max_depth: self
                .metrics
                .bounce_suppressed_max_depth
                .load(Ordering::Relaxed),
            bounce_suppressed_no_failures: self
                .metrics
                .bounce_suppressed_no_failures
                .load(Ordering::Relaxed),
            bounce_local_delivery_failed: self
                .metrics
                .bounce_local_delivery_failed
                .load(Ordering::Relaxed),
            dsn_delayed_generated: self.metrics.dsn_delayed_generated.load(Ordering::Relaxed),
            dsn_delayed_suppressed: self.metrics.dsn_delayed_suppressed.load(Ordering::Relaxed),
            recoveries: self.metrics.recoveries.load(Ordering::Relaxed),
            outbound_in_flight: (self.config.global_concurrency - self.global.available_permits())
                as u64,
            outbound_destination_slots_used: self.limiter.used_slots(),
            outbound_claim_total: self.metrics.claim_total.load(Ordering::Relaxed),
            mtasts_enforced_ok: self.metrics.mtasts_enforced_ok.load(Ordering::Relaxed),
            mtasts_enforced_blocked: self.metrics.mtasts_enforced_blocked.load(Ordering::Relaxed),
            mtasts_testing_allowed: self.metrics.mtasts_testing_allowed.load(Ordering::Relaxed),
            mtasts_testing_tls_failure: self
                .metrics
                .mtasts_testing_tls_failure
                .load(Ordering::Relaxed),
        }
    }

    /// 启动时恢复 `active/` 崩溃残留（`attempts += 1` 后重新入调度）。
    pub async fn recover(&self) -> Result<usize, OutboundError> {
        let store = self.store.clone();
        let now = self.deps.clock.now_unix();
        let recovered = tokio::task::spawn_blocking(move || store.recover_active(now))
            .await
            .map_err(|_| OutboundError::Task)??;
        if recovered > 0 {
            self.metrics
                .recoveries
                .fetch_add(recovered as u64, Ordering::Relaxed);
            tracing::warn!(recovered, "出站 worker 恢复了 active/ 崩溃残留");
        }
        Ok(recovered)
    }

    /// 主循环（`tokio::spawn` 它）。启动时先做一次崩溃恢复，之后每 `scan_interval` tick。
    pub async fn run(self: Arc<Self>, shutdown: Shutdown) {
        if let Err(err) = self.recover().await {
            tracing::error!(error = %err, "出站队列崩溃恢复失败");
        }
        let mut rx = shutdown.subscribe();
        loop {
            if shutdown.is_triggered() {
                break;
            }
            if let Err(err) = self.tick().await {
                tracing::error!(error = %err, "出站队列 tick 失败");
            }
            tokio::select! {
                _ = tokio::time::sleep(self.config.scan_interval) => {}
                _ = rx.changed() => {}
            }
        }
        tracing::info!("出站队列 worker 已停止");
    }

    /// 单轮调度（测试与 `run` 共用）。
    ///
    /// 认领（`rename` 到 `active/`，多消费者安全）与投递**解耦**：先按目标域轮转交错排布，
    /// 逐条取全局令牌后 `JoinSet::spawn`，任务内部再取目标域槽位。
    /// 只 spawn 拿到令牌的条目，因此并发任务数恒 ≤ `global_concurrency`（有界 spawn）。
    pub async fn tick(self: &Arc<Self>) -> Result<TickReport, OutboundError> {
        let now = self.deps.clock.now_unix();
        let mut report = TickReport::default();

        let store = self.store.clone();
        let config = self.config.clone();
        let cleaned = tokio::task::spawn_blocking(move || {
            let failed =
                store.cleanup_failed(now, config.failed_ttl_secs, config.failed_max_items)?;
            let tmp = store.cleanup_tmp(now, 86_400)?;
            Ok::<usize, std::io::Error>(failed + tmp)
        })
        .await
        .map_err(|_| OutboundError::Task)??;
        report.cleaned_failed = cleaned;

        let store = self.store.clone();
        let due = tokio::task::spawn_blocking(move || store.list_due(now))
            .await
            .map_err(|_| OutboundError::Task)??;
        report.due = due.len();
        let mut due = due;
        if due.len() > self.config.max_queue_items {
            tracing::warn!(
                due = due.len(),
                max = self.config.max_queue_items,
                "到期条目超过 max_queue_items，本轮只调度上限内条目"
            );
            due.truncate(self.config.max_queue_items);
        }
        // 按目标域轮转交错：一次 tick 的并发窗口覆盖多个域，避免热门域把窗口占满。
        let due = interleave_by_destination(due, &self.config.local_domains);

        let mut tasks: JoinSet<Result<DeliveryOutcome, OutboundError>> = JoinSet::new();
        for item in due {
            // 全局令牌：拿不到说明在飞已满，等任一在飞投递结束（滚动窗口）。
            let permit = Arc::clone(&self.global)
                .acquire_owned()
                .await
                .map_err(|_| OutboundError::Task)?;
            let store = self.store.clone();
            let claimed = tokio::task::spawn_blocking(move || store.claim(&item))
                .await
                .map_err(|_| OutboundError::Task)??;
            let Some(claimed) = claimed else {
                // 另一个 worker 已认领；令牌随 `permit` 释放。
                drop(permit);
                continue;
            };
            report.claimed += 1;
            self.metrics.claim_total.fetch_add(1, Ordering::Relaxed);
            let expired = claimed.entry.attempts as usize > self.config.attempt_offsets.len();
            let domains = destination_domains(&claimed.entry, &self.config.local_domains);
            let worker = Arc::clone(self);
            tasks.spawn(async move {
                let _permit = permit;
                // 目标域槽位按域名字典序获取，全部任务同一顺序 ⇒ 无环等待。
                let _slots = worker.limiter.acquire_all(&domains).await;
                if expired {
                    worker.expire(claimed, now).await
                } else {
                    worker.deliver_claimed(claimed, now).await
                }
            });
        }

        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(outcome)) => outcome.merge_into(&mut report),
                Ok(Err(err)) => tracing::error!(error = %err, "出站投递处理失败"),
                Err(err) => tracing::error!(error = %err, "出站投递任务异常退出"),
            }
        }
        // 本轮已无在飞投递，丢弃空闲域槽位（内存有界）。
        self.limiter.prune_idle();

        self.refresh_queue_depth().await?;
        Ok(report)
    }

    async fn refresh_queue_depth(&self) -> Result<(), OutboundError> {
        let store = self.store.clone();
        let counts = tokio::task::spawn_blocking(move || {
            let mut counts = [0usize; 4];
            for (index, state) in [
                QueueState::Queue,
                QueueState::Active,
                QueueState::Deferred,
                QueueState::Failed,
            ]
            .into_iter()
            .enumerate()
            {
                counts[index] = count_meta_files(&store.dir(state))?;
            }
            Ok::<_, std::io::Error>(counts)
        })
        .await
        .map_err(|_| OutboundError::Task)??;
        self.metrics
            .queue_queue
            .store(counts[0] as u64, Ordering::Relaxed);
        self.metrics
            .queue_active
            .store(counts[1] as u64, Ordering::Relaxed);
        self.metrics
            .queue_deferred
            .store(counts[2] as u64, Ordering::Relaxed);
        self.metrics
            .queue_failed
            .store(counts[3] as u64, Ordering::Relaxed);
        Ok(())
    }
}

fn count_meta_files(dir: &Path) -> std::io::Result<usize> {
    let mut count = 0;
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".meta.json"))
        {
            count += 1;
        }
    }
    Ok(count)
}

/// 计算下一次重试时间（`None` = 重试窗口耗尽）。
///
/// `attempts_after` 是**本次失败后**的 attempts 值；计划表下标为 `attempts_after - 1`。
pub fn next_retry_at(
    attempts_after: u32,
    now: i64,
    config: &OutboundConfig,
    entropy: u64,
) -> Option<i64> {
    let index = attempts_after.checked_sub(1)? as usize;
    let base = *config.attempt_offsets.get(index)?;
    Some(now + jitter(base, config.jitter_percent, entropy))
}

/// ±`percent`% 抖动（默认 ±10%），用确定性熵避免依赖 `rand` crate。
fn jitter(base: i64, percent: u32, entropy: u64) -> i64 {
    if base <= 0 {
        return 0;
    }
    let percent = i64::from(percent.min(50));
    let mut rng = entropy | 1;
    rng = rng
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    let unit = ((rng >> 33) % 1_000_000) as i64; // 0..=999999
    let spread = base * percent / 100;
    // unit ∈ [0, 1e6) 映射到 [-spread, +spread]。
    let offset = (spread * 2 * unit) / 1_000_000 - spread;
    (base + offset).max(0)
}

/// 稳定的熵源：队列 ID + 时间 + 域，保证同一轮内各域名得到不同顺序但可复现。
fn entropy(id: &[u8], now: i64, salt: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64; // FNV-1a offset basis
    for byte in id.iter().chain(salt.iter()).chain(now.to_le_bytes().iter()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// 收件人路由：本域（含 `Postmaster` 无域名形式）走本地短路。
pub fn partition_recipients(
    recipients: &[String],
    local_domains: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut local = Vec::new();
    let mut external = Vec::new();
    for recipient in recipients {
        let is_local = match recipient.rsplit_once('@') {
            Some((_, domain)) => local_domains
                .iter()
                .any(|local| local.eq_ignore_ascii_case(domain)),
            None => recipient.eq_ignore_ascii_case("postmaster"),
        };
        if is_local {
            local.push(recipient.clone());
        } else {
            external.push(recipient.clone());
        }
    }
    (local, external)
}

/// 外部收件人按域分组（同一目标域合并成一封，`smtp-extensions.md` §8.4）。
fn group_by_domain(recipients: Vec<String>) -> Vec<(String, Vec<String>)> {
    let mut groups: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for recipient in recipients {
        let domain = recipient
            .rsplit_once('@')
            .map(|(_, domain)| domain.to_ascii_lowercase())
            .unwrap_or_default();
        groups.entry(domain).or_default().push(recipient);
    }
    groups.into_iter().collect()
}

fn local_part(address: &str) -> String {
    address
        .split_once('@')
        .map(|(local, _)| local)
        .unwrap_or(address)
        .to_ascii_lowercase()
}

/// 条目的目标域集合：外部收件人按域去重（小写、字典序）。
///
/// 目标域限流以它为键；字典序保证 `concurrency::DestinationLimiter::acquire_all`
/// 在跨条目的多域场景下始终按同一顺序取槽位（无死锁）。
pub fn destination_domains(entry: &QueueEntry, local_domains: &[String]) -> Vec<String> {
    let (_, external) = partition_recipients(&entry.rcpt_to, local_domains);
    group_by_domain(external)
        .into_iter()
        .map(|(domain, _)| domain)
        .collect()
}

/// 到期条目按“首个目标域”分组后轮转交错（保持组内原有顺序）。
///
/// 目的：一次 tick 的并发窗口覆盖多个域，而不是被某个热门域的前 N 条占满；
/// 同域在飞仍由 `per_destination_concurrency` 独立限制。
fn interleave_by_destination(items: Vec<StoredItem>, local_domains: &[String]) -> Vec<StoredItem> {
    let mut buckets: std::collections::BTreeMap<String, std::collections::VecDeque<StoredItem>> =
        std::collections::BTreeMap::new();
    for item in items {
        let key = destination_domains(&item.entry, local_domains)
            .into_iter()
            .next()
            .unwrap_or_default();
        buckets.entry(key).or_default().push_back(item);
    }
    let mut buckets: Vec<std::collections::VecDeque<StoredItem>> = buckets.into_values().collect();
    let total: usize = buckets.iter().map(std::collections::VecDeque::len).sum();
    let mut out = Vec::with_capacity(total);
    while out.len() < total {
        for bucket in buckets.iter_mut() {
            if let Some(item) = bucket.pop_front() {
                out.push(item);
            }
        }
    }
    out
}

fn failure_to_queue_error(failure: &RecipientFailure) -> QueueError {
    let kind = if failure.code < 500 {
        FailureKind::Deferred
    } else {
        FailureKind::Permanent
    };
    QueueError::with_reply(
        kind,
        failure.code,
        failure.status.clone(),
        failure.text.clone(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 本域、本域 MX 主机、外部域（RFC 2606 占位）。外部域必须与本域不同，
    /// 否则收件人会被判成本域投递，测不到出站路径。
    const LOCAL_DOMAIN: &str = "example.com";
    const MAIL_HOST: &str = "mail.example.com";
    const REMOTE_DOMAIN: &str = "example.net";

    fn base_config() -> OutboundConfig {
        OutboundConfig::new("mail.example.test", "/tmp/unused-spool")
    }

    #[test]
    fn retry_schedule_follows_attempt_offsets_with_jitter() {
        let config = base_config();
        let now = 1_000_000;
        for (attempts, base) in [(1u32, 300i64), (2, 900), (3, 2700), (4, 7200), (5, 86_400)] {
            let at = next_retry_at(attempts, now, &config, 42).expect("仍在窗口内");
            let delay = at - now;
            let low = base - base / 10;
            let high = base + base / 10;
            assert!(
                (low..=high).contains(&delay),
                "attempts={attempts} delay={delay} 不在 [{low},{high}]"
            );
        }
        assert_eq!(
            next_retry_at(6, now, &config, 42),
            None,
            "第 6 次失败应放弃"
        );
        assert_eq!(next_retry_at(0, now, &config, 42), None);
    }

    #[test]
    fn jitter_stays_within_ten_percent_and_is_deterministic() {
        for entropy in [1u64, 99, 123_456_789] {
            let delay = jitter(1000, 10, entropy);
            assert!((900..=1100).contains(&delay), "delay={delay}");
            assert_eq!(delay, jitter(1000, 10, entropy));
        }
        assert_eq!(jitter(0, 10, 7), 0);
    }

    #[test]
    fn partition_routes_local_domains_and_postmaster_short_circuit() {
        let local = vec![LOCAL_DOMAIN.to_string(), MAIL_HOST.to_string()];
        let recipients = vec![
            format!("alice@{LOCAL_DOMAIN}"),
            format!("bob@{REMOTE_DOMAIN}"),
            "postmaster".to_string(),
            format!("carol@{MAIL_HOST}"),
        ];
        let (local_part_list, external) = partition_recipients(&recipients, &local);
        assert_eq!(local_part_list.len(), 3);
        assert_eq!(external, vec![format!("bob@{REMOTE_DOMAIN}")]);
    }

    #[test]
    fn grouping_merges_same_domain_and_keeps_domains_ordered() {
        let groups = group_by_domain(vec![
            "a@example.com".to_string(),
            "b@example.org".to_string(),
            "c@Example.COM".to_string(),
        ]);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].0, "example.com");
        assert_eq!(groups[0].1.len(), 2);
        assert_eq!(groups[1].0, "example.org");
    }

    #[test]
    fn config_defaults_expose_concurrency_limits() {
        let config = base_config();
        assert_eq!(config.per_destination_concurrency, 4);
        assert_eq!(config.global_concurrency, 16);
        let custom = config.with_concurrency(2, 5);
        assert_eq!(custom.per_destination_concurrency, 2);
        assert_eq!(custom.global_concurrency, 5);
    }

    #[test]
    fn config_rejects_zero_concurrency() {
        let dir = tempfile::tempdir().unwrap();
        let deps = || OutboundDeps::new(Arc::new(NoDns), ClientConfig::new("h", unreachable_tls()));
        let mut config = OutboundConfig::new("mail.example.test", dir.path());
        config.global_concurrency = 0;
        assert!(matches!(
            OutboundWorker::open(config, deps()),
            Err(OutboundError::Config(_))
        ));
        let mut config = OutboundConfig::new("mail.example.test", dir.path());
        config.per_destination_concurrency = 0;
        assert!(matches!(
            OutboundWorker::open(config, deps()),
            Err(OutboundError::Config(_))
        ));
    }

    #[test]
    fn destination_domains_dedup_sorts_and_skips_local() {
        let config = base_config().with_local_domains([LOCAL_DOMAIN]);
        let entry = QueueEntry::new(
            "d1",
            format!("<alice@{LOCAL_DOMAIN}>"),
            [
                "bob@Example.NET".to_string(),
                "carol@example.org".to_string(),
                "dave@example.net".to_string(),
                format!("eve@{LOCAL_DOMAIN}"),
            ],
            10,
            1,
        );
        let domains = destination_domains(&entry, &config.local_domains);
        assert_eq!(
            domains,
            vec!["example.net".to_string(), "example.org".to_string()],
            "外部域去重、小写、字典序；本域不参与域限流"
        );
    }

    #[test]
    fn interleave_by_destination_spreads_hot_domain() {
        let config = base_config();
        let items = vec![
            stored("a1", "x@a.example"),
            stored("a2", "x@a.example"),
            stored("a3", "x@a.example"),
            stored("b1", "x@b.example"),
        ];
        let interleaved = interleave_by_destination(items, &config.local_domains);
        let ids: Vec<&str> = interleaved
            .iter()
            .map(|item| item.entry.id.as_str())
            .collect();
        assert_eq!(ids, vec!["a1", "b1", "a2", "a3"]);
        assert_eq!(interleaved.len(), 4, "交错不能丢条目");
    }

    fn stored(id: &str, rcpt: &str) -> StoredItem {
        let entry = QueueEntry::new(id, "<alice@example.com>", [rcpt], 4, 1);
        StoredItem {
            eml_path: Path::new("/tmp").join(format!("{id}.eml")),
            meta_path: Path::new("/tmp").join(format!("{id}.meta.json")),
            entry,
            state: QueueState::Queue,
        }
    }

    #[test]
    fn metrics_render_prometheus_labels() {
        let snapshot = OutboundMetricsSnapshot {
            queue_depth_queue: 3,
            queue_depth_active: 1,
            queue_depth_deferred: 2,
            queue_depth_failed: 4,
            delivery_success: 10,
            delivery_deferred: 5,
            delivery_failed: 1,
            delivery_duration_micros: 2_500_000,
            delivery_duration_count: 3,
            bounce_generated: 2,
            bounce_suppressed_null_sender: 1,
            bounce_suppressed_max_depth: 1,
            bounce_suppressed_no_failures: 0,
            bounce_local_delivery_failed: 0,
            dsn_delayed_generated: 4,
            dsn_delayed_suppressed: 1,
            recoveries: 2,
            outbound_in_flight: 3,
            outbound_destination_slots_used: 2,
            outbound_claim_total: 77,
            ..Default::default()
        };
        let text = snapshot.render_prometheus();
        assert!(text.contains("smtp_queue_depth{state=\"queue\"} 3"));
        assert!(text.contains("smtp_queue_depth{state=\"failed\"} 4"));
        assert!(text.contains("smtp_delivery_total{result=\"success\"} 10"));
        assert!(text.contains("smtp_delivery_total{result=\"deferred\"} 5"));
        assert!(text.contains("smtp_delivery_duration_seconds_count 3"));
        assert!(text.contains("smtp_delivery_duration_seconds_sum 2.500000"));
        assert!(text.contains("smtp_bounce_total{reason=\"generated\"} 2"));
        assert!(text.contains("smtp_bounce_total{reason=\"max_depth\"} 1"));
        assert!(text.contains("smtp_dsn_delayed_total{result=\"generated\"} 4"));
        assert!(text.contains("smtp_dsn_delayed_total{result=\"suppressed\"} 1"));
        assert!(text.contains("outbound_in_flight 3"));
        assert!(text.contains("outbound_destination_slots_used 2"));
        assert!(text.contains("outbound_claim_total 77"));
    }

    #[test]
    fn config_rejects_invalid_values() {
        let mut config = base_config();
        config.hostname.clear();
        assert!(matches!(
            OutboundWorker::open(
                config.clone(),
                OutboundDeps::new(Arc::new(NoDns), ClientConfig::new("h", unreachable_tls()))
            ),
            Err(OutboundError::Config(_))
        ));
        let mut config = base_config();
        config.attempt_offsets.clear();
        assert!(matches!(
            OutboundWorker::open(
                config,
                OutboundDeps::new(Arc::new(NoDns), ClientConfig::new("h", unreachable_tls()))
            ),
            Err(OutboundError::Config(_))
        ));
    }

    struct NoDns;

    #[async_trait::async_trait]
    impl DnsResolver for NoDns {
        async fn lookup_mx(&self, _domain: &str) -> Result<Vec<MxRecord>, mx::DnsError> {
            Err(mx::DnsError::NoRecords)
        }
        async fn lookup_ipv4(&self, _host: &str) -> Result<Vec<std::net::Ipv4Addr>, mx::DnsError> {
            Err(mx::DnsError::NoRecords)
        }
        async fn lookup_ipv6(&self, _host: &str) -> Result<Vec<std::net::Ipv6Addr>, mx::DnsError> {
            Err(mx::DnsError::NoRecords)
        }
    }

    /// 测试只需一个能构造 ClientConfig 的 rustls 配置（不会真的联网）。
    fn unreachable_tls() -> Arc<rustls::ClientConfig> {
        tls::client_config(tls::TlsTrust::Only(vec![
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
                .unwrap()
                .cert
                .der()
                .clone(),
        ]))
        .unwrap()
    }
}
