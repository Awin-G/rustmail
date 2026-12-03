//! 出站 MTA-STS 消费侧（RFC 8461 §3 / §4 / §5）。
//!
//! # 职责
//!
//! | 步骤 | 实现 | 依据 |
//! |---|---|---|
//! | TXT 发现 `_mta-sts.<domain>` | [`StsResolver::query_txt_id`] → [`parse_sts_txt`] | RFC 8461 §3.1 |
//! | HTTPS 取策略 | [`HttpsFetcher`]（rustls + 系统根证书，**强制**校验链与主机名） | RFC 8461 §3.3 |
//! | 策略解析 | [`StsPolicyFile::parse`] | RFC 8461 §3.2 |
//! | 缓存与刷新 | [`StsCache`]（`id` + `max_age`，RFC 8461 §5.1） | RFC 8461 §3.3 / §5.1 |
//! | 应用策略 | `dispatch` 的 MX 匹配 + `client` 的强制 TLS | RFC 8461 §4.1 / §4.2 / §5 |
//!
//! # 关键约束（协议组要求）
//!
//! - **不得回退明文**：`enforce` 下 MX 不匹配 / 不支持 STARTTLS / 证书不合法都只是
//!   “该候选不可达”，最终按临时失败延迟重试（RFC 8461 §5），**不**发退信、**不**发明文。
//! - **3xx 不跟随**（RFC 8461 §3.3）：[`HttpsFetcher`] 只接受 `200`，其它状态一律
//!   [`StsFetchError::Status`]，因此不会因为重定向取到非策略内容。
//! - **缓存语义**（RFC 8461 §3.3 / §5.1）：缓存项有效条件 `now - fetched_at < max_age`；
//!   `id` 未变且未过期时跳过 HTTPS；取策略失败时缓存未过期就继续用旧策略，
//!   无缓存（或已过期）则按“该域没有 MTA-STS”处理。TXT 消失**不**清除缓存。
//! - **失败限流**（RFC 8461 §3.3）：同一 `id` 的 HTTPS 失败后至少 5 分钟内不再重试。
//! - **不得在 async 上下文阻塞**：`StsFetcher::fetch` 是同步阻塞接口，调用点统一包
//!   `tokio::task::spawn_blocking`；[`StsCache::policy`] 只读内存缓存。
//! - **有界**：缓存 ≤ [`MAX_CACHE_ENTRIES`] 条、每条 ≤ [`MAX_POLICY_BYTES`]；后台刷新每轮
//!   最多 [`DEFAULT_MAX_REFRESH_DOMAINS`] 个域。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::config::{Clock, MtaStsMode, MtaStsPolicy, MtaStsPolicyProvider};
use super::mx::DnsResolver;
use crate::serve::Shutdown;

mod fetch;
mod policy;

pub use fetch::{
    DEFAULT_FETCH_TIMEOUT, HttpsFetcher, MAX_RESPONSE_HEADER_BYTES, StsFetchError, StsFetcher,
};
pub use policy::{
    MAX_AGE_MAX_SECS, MAX_AGE_MIN_SECS, MAX_MX_PATTERNS, MAX_POLICY_ID_LEN, POLICY_PATH,
    STS_TXT_PREFIX, StsPolicyError, StsPolicyFile, mx_matches_policy, parse_sts_txt, policy_url,
};

/// 策略文件响应体上限：64 KiB（RFC 8461 §3.3 建议值）。
pub const MAX_POLICY_BYTES: usize = 64 * 1024;
/// 策略缓存条数上限（`mail-security.md` §5.4：≤256 条）。
pub const MAX_CACHE_ENTRIES: usize = 256;
/// 后台刷新间隔（RFC 8461 §3.3 建议每天一次；这里取更保守的 1 小时）。
pub const DEFAULT_REFRESH_INTERVAL: Duration = Duration::from_secs(3600);
/// 每轮后台刷新的域数上限（有界，防一次性打满 DNS/HTTPS）。
pub const DEFAULT_MAX_REFRESH_DOMAINS: usize = 64;
/// 同一 `id` 取策略失败后的重试间隔（RFC 8461 §3.3：≥ 5 分钟）。
pub const FETCH_RETRY_INTERVAL_SECS: i64 = 300;

/// 取策略全流程错误（TXT 之外的网络/内容问题）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StsError {
    #[error(transparent)]
    Fetch(#[from] StsFetchError),
    #[error(transparent)]
    Invalid(#[from] StsPolicyError),
}

/// 一次成功解析出的策略（`id` 来自 TXT，其余来自策略文件）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSts {
    pub id: String,
    pub file: StsPolicyFile,
}

/// TXT 发现 + HTTPS 取策略 + 解析（无缓存；缓存语义见 [`StsCache`]）。
pub struct StsResolver {
    dns: Arc<dyn DnsResolver>,
    fetcher: Arc<dyn StsFetcher>,
    max_policy_bytes: usize,
}

impl std::fmt::Debug for StsResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StsResolver")
            .field("max_policy_bytes", &self.max_policy_bytes)
            .finish_non_exhaustive()
    }
}

impl StsResolver {
    pub fn new(dns: Arc<dyn DnsResolver>, fetcher: Arc<dyn StsFetcher>) -> Self {
        Self {
            dns,
            fetcher,
            max_policy_bytes: MAX_POLICY_BYTES,
        }
    }

    /// 生产构造：HTTPS 用系统根证书。**启动期**调用（读系统信任库）。
    pub fn with_system_roots(dns: Arc<dyn DnsResolver>) -> Result<Self, StsFetchError> {
        let fetcher = Arc::new(HttpsFetcher::from_system_roots()?);
        Ok(Self::new(dns, fetcher))
    }

    pub fn with_max_policy_bytes(mut self, max_policy_bytes: usize) -> Self {
        self.max_policy_bytes = max_policy_bytes;
        self
    }

    pub fn max_policy_bytes(&self) -> usize {
        self.max_policy_bytes
    }

    /// 查 `_mta-sts.<domain>` TXT 并解析 `id`（`domain` 需已规范化）。
    ///
    /// `NoRecords`/`NXDOMAIN` 视为“没有 MTA-STS”（`Ok(None)`）；其它 DNS 失败是
    /// 临时错误，调用方应保留旧缓存（RFC 8461 §5.1）。
    pub async fn query_txt_id(&self, domain: &str) -> Result<Option<String>, super::mx::DnsError> {
        policy::query_txt_id(self.dns.as_ref(), domain).await
    }

    /// 取策略并解析（同步 fetch 包在 `spawn_blocking` 里，不阻塞 runtime）。
    pub async fn fetch_policy(&self, domain: &str) -> Result<StsPolicyFile, StsError> {
        let domain = policy::normalize_domain(domain).map_err(StsError::Invalid)?;
        let url = policy_url(&domain)
            .ok_or_else(|| StsError::Fetch(StsFetchError::InvalidUrl(domain.clone())))?;
        let fetcher = Arc::clone(&self.fetcher);
        let max_bytes = self.max_policy_bytes;
        let joined = tokio::task::spawn_blocking(move || fetcher.fetch(&url, max_bytes)).await;
        match joined {
            Ok(Ok(body)) => StsPolicyFile::parse(&body).map_err(StsError::Invalid),
            Ok(Err(err)) => Err(StsError::Fetch(err)),
            Err(err) => Err(StsError::Fetch(StsFetchError::Io(format!(
                "取策略任务失败: {err}"
            )))),
        }
    }

    /// 一次性完成 TXT + HTTPS + 解析（测试与“投递前补缓存”场景用）。
    pub async fn resolve(&self, domain: &str) -> Result<Option<ResolvedSts>, StsError> {
        let domain = policy::normalize_domain(domain).map_err(StsError::Invalid)?;
        let Some(id) = self
            .query_txt_id(&domain)
            .await
            .map_err(|err| StsError::Fetch(StsFetchError::Connect(err.to_string())))?
        else {
            return Ok(None);
        };
        let file = self.fetch_policy(&domain).await?;
        Ok(Some(ResolvedSts { id, file }))
    }
}

// ---------------------------------------------------------------------------
// 指标
// ---------------------------------------------------------------------------

/// 一次策略刷新的结果分类（`mtasts_policy_fetch_total{result}` 的标签值）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchResult {
    Ok,
    FetchError,
    InvalidPolicy,
    NoPolicy,
    NotModified,
    RateLimited,
}

/// MTA-STS 消费侧指标（进程内共享，`/metrics` 拼接 [`StsMetricsSnapshot::render_prometheus`]）。
#[derive(Debug, Default)]
pub struct StsMetrics {
    fetch_ok: AtomicU64,
    fetch_error: AtomicU64,
    fetch_invalid: AtomicU64,
    no_policy: AtomicU64,
    not_modified: AtomicU64,
    rate_limited: AtomicU64,
    max_age_clamped: AtomicU64,
    cache_evicted: AtomicU64,
}

impl StsMetrics {
    fn bump(&self, result: FetchResult) {
        let counter = match result {
            FetchResult::Ok => &self.fetch_ok,
            FetchResult::FetchError => &self.fetch_error,
            FetchResult::InvalidPolicy => &self.fetch_invalid,
            FetchResult::NoPolicy => &self.no_policy,
            FetchResult::NotModified => &self.not_modified,
            FetchResult::RateLimited => &self.rate_limited,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> StsMetricsSnapshot {
        StsMetricsSnapshot {
            fetch_ok: self.fetch_ok.load(Ordering::Relaxed),
            fetch_error: self.fetch_error.load(Ordering::Relaxed),
            fetch_invalid_policy: self.fetch_invalid.load(Ordering::Relaxed),
            fetch_no_policy: self.no_policy.load(Ordering::Relaxed),
            fetch_not_modified: self.not_modified.load(Ordering::Relaxed),
            fetch_rate_limited: self.rate_limited.load(Ordering::Relaxed),
            max_age_clamped: self.max_age_clamped.load(Ordering::Relaxed),
            cache_evicted: self.cache_evicted.load(Ordering::Relaxed),
        }
    }
}

/// MTA-STS 指标快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StsMetricsSnapshot {
    pub fetch_ok: u64,
    pub fetch_error: u64,
    pub fetch_invalid_policy: u64,
    pub fetch_no_policy: u64,
    pub fetch_not_modified: u64,
    pub fetch_rate_limited: u64,
    pub max_age_clamped: u64,
    pub cache_evicted: u64,
}

impl StsMetricsSnapshot {
    /// Prometheus 文本（`docs/architecture/queue.md` §8 的 `/metrics` 拼接方式）。
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP mtasts_policy_fetch_total MTA-STS 策略刷新次数（按结果）\n");
        out.push_str("# TYPE mtasts_policy_fetch_total counter\n");
        for (result, value) in [
            ("ok", self.fetch_ok),
            ("fetch_error", self.fetch_error),
            ("invalid_policy", self.fetch_invalid_policy),
            ("no_policy", self.fetch_no_policy),
            ("not_modified", self.fetch_not_modified),
            ("rate_limited", self.fetch_rate_limited),
        ] {
            out.push_str(&format!(
                "mtasts_policy_fetch_total{{result=\"{result}\"}} {value}\n"
            ));
        }
        out.push_str("# HELP mtasts_max_age_clamped_total max_age 低于本地下限被 clamp 的次数\n");
        out.push_str("# TYPE mtasts_max_age_clamped_total counter\n");
        out.push_str(&format!(
            "mtasts_max_age_clamped_total {}\n",
            self.max_age_clamped
        ));
        out.push_str("# HELP mtasts_cache_evicted_total 策略缓存 LRU 淘汰条数\n");
        out.push_str("# TYPE mtasts_cache_evicted_total counter\n");
        out.push_str(&format!(
            "mtasts_cache_evicted_total {}\n",
            self.cache_evicted
        ));
        out
    }
}

// ---------------------------------------------------------------------------
// 缓存
// ---------------------------------------------------------------------------

/// 缓存条目：策略 + 取回时间 + `max_age` + TXT `id`（RFC 8461 §5.1 的 `(policy, id, fetch_time)`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedPolicy {
    /// 已解析的策略（`policy.id` 与 [`Self::id`] 一致）。
    pub policy: MtaStsPolicy,
    /// 取回时间（Unix 秒，UTC）。
    pub fetched_at: i64,
    /// 该策略的 `max_age`（已 clamp）。
    pub max_age: u64,
    /// 取回时 `_mta-sts` TXT 里的 `id`。
    pub id: String,
    /// LRU 访问计数（内部簿记）。
    last_used: u64,
}

impl CachedPolicy {
    /// RFC 8461 §5.1：`now - fetched_at < max_age` 才算有效。
    pub fn is_fresh(&self, now: i64) -> bool {
        now.saturating_sub(self.fetched_at) < self.max_age as i64
    }
}

/// 取策略失败标记（同一 `id` 5 分钟内不再重试，RFC 8461 §3.3）。
#[derive(Debug, Clone)]
struct FailureMark {
    at: i64,
    id: String,
}

#[derive(Debug, Default)]
struct CacheInner {
    entries: HashMap<String, CachedPolicy>,
    failures: HashMap<String, FailureMark>,
    /// `policy()` 未命中（或已过期）的域：交给后台刷新任务发现策略。
    pending: VecDeque<String>,
    tick: u64,
}

/// 一次刷新的结果（测试与日志用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// 拉取到新策略（`id` 或内容变化）。
    Fetched { id: String, mode: MtaStsMode },
    /// `id` 未变且缓存未过期，跳过 HTTPS（RFC 8461 §5.1）。
    Unchanged,
    /// 同一 `id` 5 分钟内失败过，本次不再尝试（RFC 8461 §3.3）。
    RateLimited,
    /// 没有可用的 `_mta-sts` TXT（视作该域没有 MTA-STS；缓存按 `max_age` 自然过期）。
    NoPolicy,
    /// 取策略失败；`kept_policy` 为真表示缓存未过期、旧策略继续生效（RFC 8461 §5.1）。
    FetchFailed { kept_policy: bool },
    /// 策略文件格式非法；`kept_policy` 同上。
    InvalidPolicy { kept_policy: bool },
    /// 输入域名不合法。
    InvalidDomain,
}

/// 一轮刷新的统计（有界性测试用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefreshSummary {
    pub attempted: usize,
    pub fetched: usize,
    pub unchanged: usize,
    pub failed: usize,
    pub no_policy: usize,
    pub rate_limited: usize,
}

impl RefreshSummary {
    fn record(&mut self, outcome: &RefreshOutcome) {
        self.attempted += 1;
        match outcome {
            RefreshOutcome::Fetched { .. } => self.fetched += 1,
            RefreshOutcome::Unchanged => self.unchanged += 1,
            RefreshOutcome::RateLimited => self.rate_limited += 1,
            RefreshOutcome::NoPolicy => self.no_policy += 1,
            RefreshOutcome::FetchFailed { .. } | RefreshOutcome::InvalidPolicy { .. } => {
                self.failed += 1;
            }
            RefreshOutcome::InvalidDomain => {}
        }
    }
}

/// 策略缓存：实现 [`MtaStsPolicyProvider`]（同步读缓存）+ 后台刷新 [`StsCache::run_refresh`]。
pub struct StsCache {
    resolver: Arc<StsResolver>,
    clock: Arc<dyn Clock>,
    metrics: Arc<StsMetrics>,
    inner: Mutex<CacheInner>,
    capacity: usize,
    refresh_interval: Duration,
    max_refresh_domains: usize,
}

impl std::fmt::Debug for StsCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StsCache")
            .field("capacity", &self.capacity)
            .field("refresh_interval", &self.refresh_interval)
            .field("max_refresh_domains", &self.max_refresh_domains)
            .finish_non_exhaustive()
    }
}

impl StsCache {
    pub fn new(resolver: Arc<StsResolver>, clock: Arc<dyn Clock>) -> Self {
        Self {
            resolver,
            clock,
            metrics: Arc::new(StsMetrics::default()),
            inner: Mutex::new(CacheInner::default()),
            capacity: MAX_CACHE_ENTRIES,
            refresh_interval: DEFAULT_REFRESH_INTERVAL,
            max_refresh_domains: DEFAULT_MAX_REFRESH_DOMAINS,
        }
    }

    pub fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity.max(1);
        self
    }

    pub fn with_refresh_interval(mut self, refresh_interval: Duration) -> Self {
        self.refresh_interval = refresh_interval;
        self
    }

    pub fn with_max_refresh_domains(mut self, max_refresh_domains: usize) -> Self {
        self.max_refresh_domains = max_refresh_domains.max(1);
        self
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn metrics(&self) -> StsMetricsSnapshot {
        self.metrics.snapshot()
    }

    pub fn metrics_handle(&self) -> Arc<StsMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 读缓存（同步、无 IO；`MtaStsPolicyProvider` 的实现体）。
    ///
    /// 过期或 `mode: none` 的策略返回 `None`（RFC 8461 §5：`none` 等同无策略；
    /// 过期后必须重新取，见 §5.1）。TXT 消失**不**清除缓存（§5.1）。
    pub fn policy_for(&self, domain: &str) -> Option<MtaStsPolicy> {
        let domain = policy::normalize_domain(domain).ok()?;
        let now = self.clock.now_unix();
        let mut inner = self.lock();
        inner.tick += 1;
        let tick = inner.tick;
        let Some(entry) = inner.entries.get_mut(&domain) else {
            // 首次投递到该域：进待刷新队列，由后台任务异步取策略（不阻塞投递）。
            Self::queue_pending(&mut inner, &domain, self.capacity);
            return None;
        };
        entry.last_used = tick;
        if !entry.is_fresh(now) {
            Self::queue_pending(&mut inner, &domain, self.capacity);
            return None;
        }
        if entry.policy.mode == MtaStsMode::None {
            return None;
        }
        Some(entry.policy.clone())
    }

    /// 待刷新域数量（测试与运维观测用）。
    pub fn pending_len(&self) -> usize {
        self.lock().pending.len()
    }

    fn queue_pending(inner: &mut CacheInner, domain: &str, capacity: usize) {
        if inner.pending.len() >= capacity || inner.pending.iter().any(|queued| queued == domain) {
            return;
        }
        inner.pending.push_back(domain.to_string());
    }

    fn take_pending(&self, limit: usize) -> Vec<String> {
        let mut inner = self.lock();
        let mut domains = Vec::new();
        while domains.len() < limit {
            let Some(domain) = inner.pending.pop_front() else {
                break;
            };
            domains.push(domain);
        }
        domains
    }

    /// 读缓存条目（测试与审计用；含已过期的条目）。
    pub fn cached(&self, domain: &str) -> Option<CachedPolicy> {
        let domain = policy::normalize_domain(domain).ok()?;
        self.lock().entries.get(&domain).cloned()
    }

    /// 最近使用过的域（按 LRU 访问计数降序，最多 `limit` 个）。
    pub fn active_domains(&self, limit: usize) -> Vec<String> {
        let mut entries: Vec<(String, u64)> = {
            let inner = self.lock();
            inner
                .entries
                .iter()
                .map(|(domain, entry)| (domain.clone(), entry.last_used))
                .collect()
        };
        entries.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
        entries
            .into_iter()
            .take(limit)
            .map(|(domain, _)| domain)
            .collect()
    }

    /// 刷新一个域（TXT → 必要时 HTTPS → 更新缓存）。**不阻塞**：fetch 在 `spawn_blocking`。
    pub async fn refresh_domain(&self, domain: &str) -> RefreshOutcome {
        let Ok(domain) = policy::normalize_domain(domain) else {
            return RefreshOutcome::InvalidDomain;
        };
        let now = self.clock.now_unix();
        let cached = self.cached(&domain);
        let txt_id = match self.resolver.query_txt_id(&domain).await {
            Ok(Some(id)) => id,
            Ok(None) => {
                self.metrics.bump(FetchResult::NoPolicy);
                return RefreshOutcome::NoPolicy;
            }
            Err(err) => {
                tracing::debug!(domain = %domain, error = %err, "MTA-STS TXT 查询失败，保留旧缓存");
                self.metrics.bump(FetchResult::FetchError);
                return RefreshOutcome::FetchFailed {
                    kept_policy: cached.as_ref().is_some_and(|entry| entry.is_fresh(now)),
                };
            }
        };
        if let Some(entry) = &cached
            && entry.id == txt_id
            && entry.is_fresh(now)
        {
            self.metrics.bump(FetchResult::NotModified);
            return RefreshOutcome::Unchanged;
        }
        if self.rate_limited(&domain, &txt_id, now) {
            self.metrics.bump(FetchResult::RateLimited);
            return RefreshOutcome::RateLimited;
        }
        match self.resolver.fetch_policy(&domain).await {
            Ok(file) => {
                if file.max_age_clamped {
                    self.metrics.max_age_clamped.fetch_add(1, Ordering::Relaxed);
                }
                let policy = MtaStsPolicy {
                    id: txt_id.clone(),
                    mode: file.mode,
                    max_age_secs: file.max_age_secs,
                    mx: file.mx,
                };
                self.insert(
                    domain.clone(),
                    CachedPolicy {
                        policy,
                        fetched_at: now,
                        max_age: file.max_age_secs,
                        id: txt_id.clone(),
                        last_used: 0,
                    },
                );
                self.clear_failure(&domain);
                self.metrics.bump(FetchResult::Ok);
                tracing::debug!(
                    domain = %domain,
                    id = %txt_id,
                    mode = %file.mode.as_str(),
                    "MTA-STS 策略已更新"
                );
                RefreshOutcome::Fetched {
                    id: txt_id,
                    mode: file.mode,
                }
            }
            Err(StsError::Fetch(err)) => {
                tracing::warn!(domain = %domain, error = %err, "MTA-STS 策略取回失败（保留旧缓存）");
                self.metrics.bump(FetchResult::FetchError);
                self.mark_failure(&domain, txt_id, now);
                RefreshOutcome::FetchFailed {
                    kept_policy: cached.as_ref().is_some_and(|entry| entry.is_fresh(now)),
                }
            }
            Err(StsError::Invalid(err)) => {
                tracing::warn!(domain = %domain, error = %err, "MTA-STS 策略格式非法（保留旧缓存）");
                self.metrics.bump(FetchResult::InvalidPolicy);
                self.mark_failure(&domain, txt_id, now);
                RefreshOutcome::InvalidPolicy {
                    kept_policy: cached.as_ref().is_some_and(|entry| entry.is_fresh(now)),
                }
            }
        }
    }

    /// 刷新一轮域（有界，最多 `max_refresh_domains` 个）。
    ///
    /// 先处理 [`Self::policy_for`] 记下的“首次/过期未取到策略”的域，再用最近使用的域补足上限。
    pub async fn refresh_once(&self) -> RefreshSummary {
        let mut summary = RefreshSummary::default();
        let mut domains = self.take_pending(self.max_refresh_domains);
        let remaining = self.max_refresh_domains.saturating_sub(domains.len());
        if remaining > 0 {
            for domain in self.active_domains(remaining) {
                if !domains.iter().any(|queued| queued == &domain) {
                    domains.push(domain);
                }
            }
        }
        for domain in domains {
            let outcome = self.refresh_domain(&domain).await;
            summary.record(&outcome);
        }
        summary
    }

    /// 后台刷新任务（`tokio::spawn` 它）：定期刷新活跃域，有界、可平滑关停。
    pub async fn run_refresh(self: Arc<Self>, shutdown: Shutdown) {
        let mut receiver = shutdown.subscribe();
        loop {
            if shutdown.is_triggered() {
                break;
            }
            let summary = self.refresh_once().await;
            tracing::debug!(
                attempted = summary.attempted,
                fetched = summary.fetched,
                failed = summary.failed,
                "MTA-STS 后台刷新完成"
            );
            tokio::select! {
                _ = tokio::time::sleep(self.refresh_interval) => {}
                _ = receiver.changed() => {
                    if *receiver.borrow() {
                        break;
                    }
                }
            }
        }
        tracing::info!("MTA-STS 后台刷新已停止");
    }

    fn rate_limited(&self, domain: &str, txt_id: &str, now: i64) -> bool {
        let inner = self.lock();
        inner.failures.get(domain).is_some_and(|mark| {
            mark.id == txt_id && now.saturating_sub(mark.at) < FETCH_RETRY_INTERVAL_SECS
        })
    }

    fn mark_failure(&self, domain: &str, txt_id: String, now: i64) {
        let mut inner = self.lock();
        if !inner.failures.contains_key(domain) && inner.failures.len() >= self.capacity {
            // 失败标记与缓存共享容量上限，超出时淘汰最旧的一条。
            if let Some(oldest) = inner
                .failures
                .iter()
                .min_by_key(|(_, mark)| mark.at)
                .map(|(domain, _)| domain.clone())
            {
                inner.failures.remove(&oldest);
            }
        }
        inner.failures.insert(
            domain.to_string(),
            FailureMark {
                at: now,
                id: txt_id,
            },
        );
    }

    fn clear_failure(&self, domain: &str) {
        self.lock().failures.remove(domain);
    }

    fn insert(&self, domain: String, mut entry: CachedPolicy) {
        let mut inner = self.lock();
        let evicted =
            if !inner.entries.contains_key(&domain) && inner.entries.len() >= self.capacity {
                inner
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(domain, _)| domain.clone())
                    .map(|oldest| inner.entries.remove(&oldest).is_some())
                    .unwrap_or(false)
            } else {
                false
            };
        inner.tick += 1;
        entry.last_used = inner.tick;
        inner.entries.insert(domain, entry);
        if evicted {
            self.metrics.cache_evicted.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn lock(&self) -> MutexGuard<'_, CacheInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl MtaStsPolicyProvider for StsCache {
    fn policy(&self, domain: &str) -> Option<MtaStsPolicy> {
        self.policy_for(domain)
    }
}

#[cfg(test)]
#[path = "mta_sts_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "mta_sts_worker_tests.rs"]
mod worker_tests;
