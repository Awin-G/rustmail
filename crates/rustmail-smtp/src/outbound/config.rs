//! 出站 worker 的配置、注入点与错误类型。
//!
//! 这里只放“可配置/可注入”的纯数据与 trait；调度逻辑在 [`super`]，
//! 指标在 [`super::metrics`]。

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::outbound::client::ClientConfig;
use crate::outbound::dsn::BounceConfig;
use crate::outbound::mx::DnsResolver;

/// 默认退避计划（秒）：5 天窗口，符合 RFC 5321 §4.5.4.1 的“至少 4–5 天”。
pub const DEFAULT_ATTEMPT_OFFSETS: [i64; 5] = [300, 900, 2700, 7200, 86_400];
/// `failed/` 保留 TTL：7 天。
pub const DEFAULT_FAILED_TTL_SECS: i64 = 7 * 24 * 3600;
/// `failed/` 条目上限。
pub const DEFAULT_FAILED_MAX_ITEMS: usize = 10_000;
/// `queue/`+`deferred/`+`active/` 的调度上限（`queue_max_entries`）。
pub const DEFAULT_MAX_QUEUE_ITEMS: usize = 10_000;
/// 默认扫描间隔。
pub const DEFAULT_SCAN_INTERVAL: Duration = Duration::from_secs(2);
/// 单个目标域默认在飞投递上限（避免对同一 MX 粗暴并发被对端限流）。
pub const DEFAULT_PER_DESTINATION_CONCURRENCY: usize = 4;
/// 全局默认在飞投递上限（同时决定 worker 内并发任务数与内存上限）。
pub const DEFAULT_GLOBAL_CONCURRENCY: usize = 16;
/// 默认延迟警告阈值：临时失败持续 4 小时后发一次 `Action: delayed` 通知。
/// 对应 `[queue] delayed_notify_after_secs`（0 = 关闭）。
pub const DEFAULT_DELAYED_NOTIFY_AFTER_SECS: i64 = 4 * 3600;
/// 每封原邮件默认最多发 1 次 delayed 通知。
/// 对应 `[queue] delayed_notify_max_per_message`。
pub const DEFAULT_DELAYED_NOTIFY_MAX_PER_MESSAGE: u32 = 1;

/// 时钟注入点（退避/过期/TTL 判定用；测试可固定时间）。
pub trait Clock: Send + Sync + 'static {
    fn now_unix(&self) -> i64;
}

/// 系统时钟。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0)
    }
}

/// MTA-STS 策略模式（RFC 8461 §3.1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtaStsMode {
    None,
    Testing,
    Enforce,
}

impl MtaStsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Testing => "testing",
            Self::Enforce => "enforce",
        }
    }

    pub fn parse(text: &str) -> Self {
        match text.trim().to_ascii_lowercase().as_str() {
            "enforce" => Self::Enforce,
            "testing" => Self::Testing,
            _ => Self::None,
        }
    }
}

/// MTA-STS 策略快照（缓存由实现负责；`docs/protocol/mail-security.md` §5）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtaStsPolicy {
    /// 策略 `id`（RFC 8461 §3.1 `id=`）。
    pub id: String,
    pub mode: MtaStsMode,
    /// `max_age`（上限 31557600，由实现负责截断）。
    pub max_age_secs: u64,
    /// 策略里列出的 MX（用于强制匹配，RFC 8461 §4.1）。
    pub mx: Vec<String>,
}

/// MTA-STS 策略注入点。
///
/// **阻塞语义**：实现读缓存/本地 SQLite 即可；worker 在 `spawn_blocking` 里调用。
/// 网络 fetch（HTTPS）必须由实现在自己的有界任务里完成，**不得**在这里阻塞。
pub trait MtaStsPolicyProvider: Send + Sync + 'static {
    fn policy(&self, domain: &str) -> Option<MtaStsPolicy>;
}

/// 未配置 MTA-STS 时的占位实现（机会式 TLS）。
#[derive(Debug, Default, Clone, Copy)]
pub struct NoMtaSts;

impl MtaStsPolicyProvider for NoMtaSts {
    fn policy(&self, _domain: &str) -> Option<MtaStsPolicy> {
        None
    }
}

/// 本域收件人短路投递（不走出站 SMTP）。
///
/// **阻塞语义**：实现可直接调用 `rustmail_store`；worker 在 `spawn_blocking` 里调用。
pub trait LocalDelivery: Send + Sync + 'static {
    fn deliver(
        &self,
        user: &str,
        envelope_from: &str,
        message_path: &Path,
        size: u64,
    ) -> Result<(), LocalDeliveryError>;
}

/// 本域投递失败。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LocalDeliveryError {
    #[error("本域投递临时失败: {0}")]
    Temporary(String),
    #[error("本域投递永久失败: {0}")]
    Permanent(String),
}

/// 未配置本域投递时的占位实现：本域收件人按临时失败重试（不误发退信）。
#[derive(Debug, Default, Clone, Copy)]
pub struct NoLocalDelivery;

impl LocalDelivery for NoLocalDelivery {
    fn deliver(
        &self,
        _user: &str,
        _envelope_from: &str,
        _message_path: &Path,
        _size: u64,
    ) -> Result<(), LocalDeliveryError> {
        Err(LocalDeliveryError::Temporary(
            "未配置本域投递后端".to_string(),
        ))
    }
}

/// worker 依赖（全部 trait 对象，便于测试注入假实现）。
pub struct OutboundDeps {
    pub dns: Arc<dyn DnsResolver>,
    pub mta_sts: Arc<dyn MtaStsPolicyProvider>,
    pub local: Arc<dyn LocalDelivery>,
    pub clock: Arc<dyn Clock>,
    pub client: ClientConfig,
}

impl OutboundDeps {
    pub fn new(dns: Arc<dyn DnsResolver>, client: ClientConfig) -> Self {
        Self {
            dns,
            mta_sts: Arc::new(NoMtaSts),
            local: Arc::new(NoLocalDelivery),
            clock: Arc::new(SystemClock),
            client,
        }
    }
}

/// worker 配置（默认值对齐 `smtp-extensions.md` §8.4 参数表）。
#[derive(Debug, Clone)]
pub struct OutboundConfig {
    /// 本机 canonical 主机名（`EHLO`、`Reporting-MTA`、退信 `From:`）。
    pub hostname: String,
    /// spool 根目录。
    pub spool_dir: PathBuf,
    /// 本地投递域（小写）：命中者短路进 store，不进出站连接。
    pub local_domains: Vec<String>,
    /// 本机地址集合：MX 解析结果命中时按自环处理（默认空 = 不检测）。
    pub self_addresses: Vec<IpAddr>,
    /// 单轮最多调度的到期条目数（防一次性把整个队列读进内存）。
    pub max_queue_items: usize,
    /// `failed/` TTL（秒）。
    pub failed_ttl_secs: i64,
    /// `failed/` 条目上限。
    pub failed_max_items: usize,
    /// 退避计划（秒）。
    pub attempt_offsets: Vec<i64>,
    /// 退避抖动百分比（默认 10）。
    pub jitter_percent: u32,
    /// 每次尝试的 MX 候选上限（`max_candidates_per_attempt`）。
    pub max_mx_candidates: usize,
    /// 队列扫描间隔。
    pub scan_interval: Duration,
    /// 同一目标域同时投递的条目上限（默认 4）：同域并发过高容易被对端 MX 限流。
    pub per_destination_concurrency: usize,
    /// 全局同时在飞投递条目上限（默认 16）：同时决定并发任务数与内存上限，
    /// worker 主循环每轮最多 spawn 这么多任务（有界 spawn，`AGENTS.md` §4）。
    pub global_concurrency: usize,
    /// `[queue] delayed_notify_after_secs`：临时失败持续多久后发延迟警告（秒，0 = 关闭）。
    ///
    /// 判定只用 spool meta 里的时间戳（`first_failure_at`），投递热路径不因此读盘。
    pub delayed_notify_after_secs: i64,
    /// `[queue] delayed_notify_max_per_message`：每封原邮件最多 delayed 通知数
    /// （0 等于关闭；默认 1，持久化在 meta 的 `delayed_notified_count`）。
    pub delayed_notify_max_per_message: u32,
    /// 退信生成配置。
    pub bounce: BounceConfig,
}

impl OutboundConfig {
    pub fn new(hostname: impl Into<String>, spool_dir: impl Into<PathBuf>) -> Self {
        let hostname = hostname.into();
        Self {
            bounce: BounceConfig::new(hostname.clone()),
            hostname,
            spool_dir: spool_dir.into(),
            local_domains: Vec::new(),
            self_addresses: Vec::new(),
            max_queue_items: DEFAULT_MAX_QUEUE_ITEMS,
            failed_ttl_secs: DEFAULT_FAILED_TTL_SECS,
            failed_max_items: DEFAULT_FAILED_MAX_ITEMS,
            attempt_offsets: DEFAULT_ATTEMPT_OFFSETS.to_vec(),
            jitter_percent: 10,
            max_mx_candidates: 8,
            scan_interval: DEFAULT_SCAN_INTERVAL,
            per_destination_concurrency: DEFAULT_PER_DESTINATION_CONCURRENCY,
            global_concurrency: DEFAULT_GLOBAL_CONCURRENCY,
            delayed_notify_after_secs: DEFAULT_DELAYED_NOTIFY_AFTER_SECS,
            delayed_notify_max_per_message: DEFAULT_DELAYED_NOTIFY_MAX_PER_MESSAGE,
        }
    }

    /// 设置两级并发上限（`per_destination` 为同域上限，`global` 为全局上限）。
    pub fn with_concurrency(mut self, per_destination: usize, global: usize) -> Self {
        self.per_destination_concurrency = per_destination;
        self.global_concurrency = global;
        self
    }

    pub fn with_local_domains(
        mut self,
        domains: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.local_domains = domains
            .into_iter()
            .map(|domain| domain.into().trim_end_matches('.').to_ascii_lowercase())
            .collect();
        self
    }

    pub(super) fn validate(&self) -> Result<(), OutboundError> {
        if self.hostname.trim().is_empty() {
            return Err(OutboundError::Config("hostname 不能为空".into()));
        }
        if self.attempt_offsets.is_empty() {
            return Err(OutboundError::Config("attempt_offsets 不能为空".into()));
        }
        if self.max_queue_items == 0 {
            return Err(OutboundError::Config("max_queue_items 不能为 0".into()));
        }
        if self.global_concurrency == 0 {
            return Err(OutboundError::Config("global_concurrency 不能为 0".into()));
        }
        if self.per_destination_concurrency == 0 {
            return Err(OutboundError::Config(
                "per_destination_concurrency 不能为 0".into(),
            ));
        }
        if self.delayed_notify_after_secs < 0 {
            return Err(OutboundError::Config(
                "delayed_notify_after_secs 不能为负（0 表示关闭）".into(),
            ));
        }
        Ok(())
    }
}

/// worker 初始化/运行错误。
#[derive(Debug, thiserror::Error)]
pub enum OutboundError {
    #[error("出站队列 IO 失败: {0}")]
    Io(#[from] std::io::Error),
    #[error("后台任务失败")]
    Task,
    #[error("出站配置不合法: {0}")]
    Config(String),
}
