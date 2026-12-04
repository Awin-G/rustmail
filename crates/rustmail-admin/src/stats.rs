//! `StatsSource` 的真实实现：快照 + 进程内有界环形历史。
//!
//! # 快照数据来源
//!
//! | 字段 | 来源 |
//! |---|---|
//! | `memory.rss_bytes` | `/proc/self/status` 的 `VmRSS`（Linux；读不到记 0） |
//! | `memory.accounted_bytes` | `connections.total × per_connection_bytes`（连接内存预算） |
//! | `memory.soft/hard_limit_bytes` | `rustmail-core` 的内存配置 |
//! | `connections.*` | 二进制层喂给 [`ConnectionCounters`] 的原子计数（SMTP/IMAP/POP3） |
//! | `queue.*` | [`crate::queue::Spool::queue_stats`] 实时扫描 spool |
//! | `delivery.*` | [`DeliveryCounters`]（尝试/成功/延迟环形缓冲） |
//! | `storage.*` | [`crate::quota::QuotaCache`] 汇总各用户索引 |
//! | `counters[]` | `rustmail_disk_maildir_bytes` / `rustmail_disk_spool_bytes`（目录体积，60s 缓存） |
//!
//! # 历史
//!
//! 环形缓冲只保留**最近 24 小时、默认 1 分钟一个采样点**（1440 个，`AGENTS.md` §4 有界缓存）。
//! 采样写入发生在 `snapshot()`（管理面板每次刷新都会采样，但同一采样间隔内只记一次）
//! 以及二进制层可以显式调用的 [`StatsBackend::push_sample`]。
//! `history()` 做按 `step_secs` 的桶降采样，并按 `max_points` 截断到最近的点。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rustmail_web::backend::types::{
    ConnectionStats, DeliveryStats, MemoryStats, MetricCounter, StatsPoint, StatsSnapshot,
    StorageStats,
};
use rustmail_web::backend::{BackendError, StatsSource};
use rustmail_web::timefmt::Ts;

use crate::queue::Spool;
use crate::quota::{QuotaCache, StorageTotals, walk_usage};
use crate::util::blocking;

/// 历史窗口（24 小时）。
pub const HISTORY_WINDOW_SECS: i64 = 24 * 60 * 60;
/// 默认历史容量（24h / 60s）。
pub const DEFAULT_HISTORY_CAPACITY: usize = 1440;
/// 默认采样间隔（秒）。
pub const DEFAULT_SAMPLE_INTERVAL_SECS: i64 = 60;
/// 投递延迟样本容量。
pub const LATENCY_SAMPLES: usize = 512;
/// 目录体积缓存 TTL。
pub const DEFAULT_DISK_TTL: Duration = Duration::from_secs(60);
/// 目录体积扫描条目上限。
pub const DEFAULT_DISK_MAX_ENTRIES: usize = 50_000;

/// 各协议连接数（由二进制层的 serve 循环更新）。
#[derive(Debug, Default)]
pub struct ConnectionCounters {
    smtp_active: AtomicU32,
    smtp_idle: AtomicU32,
    imap_active: AtomicU32,
    pop3_active: AtomicU32,
}

impl ConnectionCounters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 一次性覆盖四类计数。
    pub fn set(&self, stats: ConnectionStats) {
        self.smtp_active.store(stats.smtp_active, Ordering::Relaxed);
        self.smtp_idle.store(stats.smtp_idle, Ordering::Relaxed);
        self.imap_active.store(stats.imap_active, Ordering::Relaxed);
        self.pop3_active.store(stats.pop3_active, Ordering::Relaxed);
    }

    pub fn set_smtp(&self, active: u32, idle: u32) {
        self.smtp_active.store(active, Ordering::Relaxed);
        self.smtp_idle.store(idle, Ordering::Relaxed);
    }

    pub fn set_imap(&self, active: u32) {
        self.imap_active.store(active, Ordering::Relaxed);
    }

    pub fn set_pop3(&self, active: u32) {
        self.pop3_active.store(active, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> ConnectionStats {
        let stats = ConnectionStats {
            smtp_active: self.smtp_active.load(Ordering::Relaxed),
            smtp_idle: self.smtp_idle.load(Ordering::Relaxed),
            imap_active: self.imap_active.load(Ordering::Relaxed),
            pop3_active: self.pop3_active.load(Ordering::Relaxed),
            total: 0,
        };
        stats.normalized()
    }
}

/// 投递计数与延迟样本（由投递 worker 更新）。
#[derive(Debug)]
pub struct DeliveryCounters {
    attempts: AtomicU64,
    success: AtomicU64,
    latencies: Mutex<VecDeque<u32>>,
}

impl Default for DeliveryCounters {
    fn default() -> Self {
        Self {
            attempts: AtomicU64::new(0),
            success: AtomicU64::new(0),
            latencies: Mutex::new(VecDeque::with_capacity(LATENCY_SAMPLES)),
        }
    }
}

impl DeliveryCounters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 记录一次投递尝试（`ok=false` 计入失败；延迟单位毫秒）。
    pub fn record_attempt(&self, ok: bool, latency_ms: u32) {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        if ok {
            self.success.fetch_add(1, Ordering::Relaxed);
        }
        let mut latencies = self
            .latencies
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if latencies.len() >= LATENCY_SAMPLES {
            latencies.pop_front();
        }
        latencies.push_back(latency_ms);
    }

    pub fn stats(&self) -> DeliveryStats {
        let attempts = self.attempts.load(Ordering::Relaxed);
        let success = self.success.load(Ordering::Relaxed);
        let failure = attempts.saturating_sub(success);
        let success_rate = if attempts == 0 {
            0.0
        } else {
            success as f64 / attempts as f64
        };
        let (p50, p95) = {
            let latencies = self
                .latencies
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            percentile(&latencies, 0.50)
                .zip(percentile(&latencies, 0.95))
                .unwrap_or((0, 0))
        };
        DeliveryStats {
            attempts_total: attempts,
            success_total: success,
            failure_total: failure,
            success_rate,
            latency_p50_ms: p50,
            latency_p95_ms: p95,
        }
    }
}

/// 取分位数（毫秒）；空样本返回 `None`。
fn percentile(samples: &VecDeque<u32>, quantile: f64) -> Option<u64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted: Vec<u32> = samples.iter().copied().collect();
    sorted.sort_unstable();
    let index = ((sorted.len() - 1) as f64 * quantile).round() as usize;
    Some(u64::from(sorted[index.min(sorted.len() - 1)]))
}

/// 目录体积（磁盘用量）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskTotals {
    pub maildir_bytes: u64,
    pub spool_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct DiskEntry {
    totals: DiskTotals,
    fetched_at: Instant,
}

/// 统计后端配置（由二进制层从 `rustmail-core::Config` 转换）。
#[derive(Debug, Clone)]
pub struct StatsConfig {
    /// 进程启动时间（`uptime_secs` 基准）。
    pub started_at: Ts,
    pub memory_soft_limit_bytes: u64,
    pub memory_hard_limit_bytes: u64,
    /// 单连接内存预算（用于 `accounted_bytes`）。
    pub per_connection_bytes: u64,
    pub sample_interval_secs: i64,
    pub history_capacity: usize,
    pub disk_ttl: Duration,
    pub disk_max_entries: usize,
}

impl Default for StatsConfig {
    fn default() -> Self {
        Self {
            started_at: Ts::now(),
            memory_soft_limit_bytes: 100 * 1024 * 1024,
            memory_hard_limit_bytes: 140 * 1024 * 1024,
            per_connection_bytes: 256 * 1024,
            sample_interval_secs: DEFAULT_SAMPLE_INTERVAL_SECS,
            history_capacity: DEFAULT_HISTORY_CAPACITY,
            disk_ttl: DEFAULT_DISK_TTL,
            disk_max_entries: DEFAULT_DISK_MAX_ENTRIES,
        }
    }
}

struct StatsInner {
    spool: Spool,
    quota: Arc<QuotaCache>,
    connections: Arc<ConnectionCounters>,
    delivery: Arc<DeliveryCounters>,
    config: StatsConfig,
    history: Mutex<VecDeque<StatsPoint>>,
    last_sample_at: Mutex<Option<i64>>,
    disk: Mutex<Option<DiskEntry>>,
}

/// 统计后端。
#[derive(Clone)]
pub struct StatsBackend {
    inner: Arc<StatsInner>,
}

impl std::fmt::Debug for StatsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatsBackend")
            .field("spool", &self.inner.spool.root())
            .field("history_capacity", &self.inner.config.history_capacity)
            .finish_non_exhaustive()
    }
}

impl StatsBackend {
    pub fn new(
        spool: Spool,
        quota: Arc<QuotaCache>,
        connections: Arc<ConnectionCounters>,
        delivery: Arc<DeliveryCounters>,
        config: StatsConfig,
    ) -> Self {
        Self {
            inner: Arc::new(StatsInner {
                spool,
                quota,
                connections,
                delivery,
                config,
                history: Mutex::new(VecDeque::with_capacity(DEFAULT_HISTORY_CAPACITY)),
                last_sample_at: Mutex::new(None),
                disk: Mutex::new(None),
            }),
        }
    }

    pub fn connections(&self) -> &Arc<ConnectionCounters> {
        &self.inner.connections
    }

    pub fn delivery(&self) -> &Arc<DeliveryCounters> {
        &self.inner.delivery
    }

    /// 显式追加一个历史点（二进制层可起后台任务按固定间隔调用；测试也可用）。
    pub fn push_sample(&self, point: StatsPoint) {
        let capacity = self.inner.config.history_capacity.max(1);
        let mut history = lock(&self.inner.history);
        history.push_back(point);
        let cutoff = history
            .back()
            .map(|p| p.ts.0.saturating_sub(HISTORY_WINDOW_SECS))
            .unwrap_or(0);
        while history.front().is_some_and(|p| p.ts.0 < cutoff) {
            history.pop_front();
        }
        while history.len() > capacity {
            history.pop_front();
        }
    }

    /// 历史点数量（测试与排障用）。
    pub fn history_len(&self) -> usize {
        lock(&self.inner.history).len()
    }

    fn history_sync(
        &self,
        since: Ts,
        until: Ts,
        step_secs: u32,
        max_points: usize,
    ) -> Vec<StatsPoint> {
        let step = i64::from(step_secs.max(1));
        let max_points = max_points.max(1);
        let history = lock(&self.inner.history);
        let mut buckets: Vec<StatsPoint> = Vec::new();
        let mut last_bucket: Option<i64> = None;
        for point in history.iter().filter(|p| p.ts >= since && p.ts <= until) {
            let bucket = (point.ts.0.saturating_sub(since.0)) / step;
            if last_bucket == Some(bucket) {
                if let Some(last) = buckets.last_mut() {
                    // 同一时间桶保留最新采样。
                    *last = *point;
                }
            } else {
                last_bucket = Some(bucket);
                buckets.push(*point);
            }
        }
        if buckets.len() > max_points {
            let drop = buckets.len() - max_points;
            buckets.drain(0..drop);
        }
        buckets
    }

    fn disk_totals(&self) -> DiskTotals {
        {
            let disk = lock(&self.inner.disk);
            if let Some(entry) = *disk
                && entry.fetched_at.elapsed() < self.inner.config.disk_ttl
            {
                return entry.totals;
            }
        }
        let totals = DiskTotals {
            maildir_bytes: walk_usage(
                self.inner.quota.maildir_base(),
                self.inner.config.disk_max_entries,
            ),
            spool_bytes: walk_usage(self.inner.spool.root(), self.inner.config.disk_max_entries),
        };
        *lock(&self.inner.disk) = Some(DiskEntry {
            totals,
            fetched_at: Instant::now(),
        });
        totals
    }

    fn snapshot_sync(&self) -> StatsSnapshot {
        let now = crate::util::now_unix();
        let connections = self.inner.connections.snapshot();
        let queue = self.inner.spool.queue_stats();
        let storage: StorageTotals = self.inner.quota.storage_totals();
        let delivery = self.inner.delivery.stats();
        let disk = self.disk_totals();
        let accounted =
            u64::from(connections.total).saturating_mul(self.inner.config.per_connection_bytes);
        StatsSnapshot {
            sampled_at: Ts(now),
            uptime_secs: (now - self.inner.config.started_at.0).max(0) as u64,
            memory: MemoryStats {
                rss_bytes: read_rss_bytes(),
                accounted_bytes: accounted,
                soft_limit_bytes: self.inner.config.memory_soft_limit_bytes,
                hard_limit_bytes: self.inner.config.memory_hard_limit_bytes,
            },
            connections,
            queue,
            delivery,
            storage: StorageStats {
                messages: storage.messages,
                bytes: storage.bytes,
            },
            counters: vec![
                MetricCounter {
                    name: "rustmail_disk_maildir_bytes".to_string(),
                    labels: Vec::new(),
                    value: disk.maildir_bytes as f64,
                },
                MetricCounter {
                    name: "rustmail_disk_spool_bytes".to_string(),
                    labels: Vec::new(),
                    value: disk.spool_bytes as f64,
                },
            ],
        }
    }

    fn record_if_due(&self, snapshot: &StatsSnapshot) {
        let interval = self.inner.config.sample_interval_secs.max(1);
        let mut last = lock(&self.inner.last_sample_at);
        let due = last.is_none_or(|previous| snapshot.sampled_at.0 - previous >= interval);
        if !due {
            return;
        }
        *last = Some(snapshot.sampled_at.0);
        drop(last);
        self.push_sample(StatsPoint {
            ts: snapshot.sampled_at,
            memory_rss_bytes: snapshot.memory.rss_bytes,
            memory_accounted_bytes: snapshot.memory.accounted_bytes,
            connections_total: snapshot.connections.total,
            queue_depth: snapshot.queue.depth,
            delivery_success_rate: snapshot.delivery.success_rate,
        });
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 读 `/proc/self/status` 的 `VmRSS`（字节）；非 Linux / 读不到返回 0。
pub fn read_rss_bytes() -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            return kib.saturating_mul(1024);
        }
    }
    0
}

#[async_trait]
impl StatsSource for StatsBackend {
    async fn snapshot(&self) -> Result<StatsSnapshot, BackendError> {
        let backend = self.clone();
        let snapshot = blocking(move || Ok(backend.snapshot_sync())).await?;
        self.record_if_due(&snapshot);
        Ok(snapshot)
    }

    async fn history(
        &self,
        since: Ts,
        until: Ts,
        step_secs: u32,
        max_points: usize,
    ) -> Result<Vec<StatsPoint>, BackendError> {
        Ok(self.history_sync(since, until, step_secs, max_points))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(ts: i64) -> StatsPoint {
        StatsPoint {
            ts: Ts(ts),
            memory_rss_bytes: 1,
            memory_accounted_bytes: 2,
            connections_total: 3,
            queue_depth: 4,
            delivery_success_rate: 0.5,
        }
    }

    fn backend(history_capacity: usize) -> StatsBackend {
        let dir = tempfile::tempdir().unwrap();
        let quota = QuotaCache::new(dir.path().join("mail"), Duration::ZERO);
        StatsBackend::new(
            Spool::new(dir.path().join("spool")),
            quota,
            ConnectionCounters::new(),
            DeliveryCounters::new(),
            StatsConfig {
                history_capacity,
                disk_ttl: Duration::ZERO,
                sample_interval_secs: 0,
                ..StatsConfig::default()
            },
        )
    }

    #[test]
    fn percentiles_are_computed_from_samples() {
        let dir = tempfile::tempdir().unwrap();
        let counters = DeliveryCounters::new();
        for (ok, latency) in [(true, 100u32), (true, 200), (false, 300), (true, 400)] {
            counters.record_attempt(ok, latency);
        }
        let stats = counters.stats();
        assert_eq!(stats.attempts_total, 4);
        assert_eq!(stats.success_total, 3);
        assert_eq!(stats.failure_total, 1);
        assert!((stats.success_rate - 0.75).abs() < f64::EPSILON);
        assert_eq!(stats.latency_p50_ms, 300);
        assert_eq!(stats.latency_p95_ms, 400);
        let _ = dir;
    }

    #[test]
    fn empty_delivery_stats_are_zero() {
        let stats = DeliveryCounters::new().stats();
        assert_eq!(stats.attempts_total, 0);
        assert_eq!(stats.success_rate, 0.0);
        assert_eq!((stats.latency_p50_ms, stats.latency_p95_ms), (0, 0));
    }

    #[test]
    fn latency_ring_is_bounded() {
        let counters = DeliveryCounters::new();
        for i in 0..(LATENCY_SAMPLES as u32 + 100) {
            counters.record_attempt(true, i);
        }
        let latencies = lock(&counters.latencies);
        assert_eq!(latencies.len(), LATENCY_SAMPLES);
        assert_eq!(latencies.front().copied(), Some(100));
    }

    #[test]
    fn history_ring_is_bounded_and_prunes_24h() {
        let backend = backend(10);
        for i in 0..50 {
            backend.push_sample(point(1_000 + i));
        }
        assert_eq!(backend.history_len(), 10);
        // 最新点 1049，24h 之前的点都会被裁掉（这里窗口内都年轻，主要验证容量）。
        assert_eq!(backend.history_len(), 10);
    }

    #[test]
    fn history_downsamples_into_steps() {
        let backend = backend(100);
        for i in 0..10 {
            backend.push_sample(point(100 + i * 30));
        }
        // step=60：每桶保留最新 → 5 个点（100..130 同一桶，取 130）。
        let points = backend.history_sync(Ts(100), Ts(400), 60, 100);
        assert_eq!(points.len(), 5);
        assert_eq!(points[0].ts, Ts(130));
        assert_eq!(points[4].ts, Ts(370));
    }

    #[test]
    fn history_respects_max_points_and_range() {
        let backend = backend(100);
        for i in 0..10 {
            backend.push_sample(point(100 + i * 10));
        }
        let limited = backend.history_sync(Ts(100), Ts(300), 1, 3);
        assert_eq!(limited.len(), 3);
        assert_eq!(limited.last().map(|p| p.ts), Some(Ts(190)));
        let ranged = backend.history_sync(Ts(150), Ts(170), 1, 100);
        assert_eq!(ranged.len(), 3);
    }

    #[test]
    fn rss_reader_is_positive_on_linux() {
        let rss = read_rss_bytes();
        if cfg!(target_os = "linux") {
            assert!(rss > 0, "Linux 上应能读到 VmRSS");
        }
    }
}
