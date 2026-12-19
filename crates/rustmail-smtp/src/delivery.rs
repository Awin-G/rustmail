//! 投递 handler（M2）：`SmtpHandler` 的业务实现，覆盖入站 MTA（25）与提交（587/465）。
//!
//! # 两个角色
//!
//! | 阶段 | inbound（25） | submission（587/465） |
//! |---|---|---|
//! | `MAIL` | 不要求认证 | 必须已 AUTH（否则 `530 5.7.0`）；发件人必须是该用户自己的地址/别名，否则 `550 5.7.1` |
//! | `RCPT` | 本地域判定 + 用户存在性（`550 5.1.1`）+ 配额预检（`452 4.2.2`）；外部域 `550 5.7.1` | 本地域同上；外部域进入出站 spool 队列 |
//! | `DATA` | 流式写 `<spool>/tmp/<id>.eml`（含 `Received:`），结束后本地走 `store::append_from_reader` | 同左，外部收件人 `tmp → fsync → rename → queue/` |
//!
//! # 关键不变量
//!
//! 1. **先落盘再 250**：`data_end` 只在 `fsync` 完成、本地投递或队列入队成功后才返回。
//! 2. **不整封入内存**：DATA 期间固定 64 KiB 写缓冲（`spool::WRITE_BUFFER`），大邮件（50 MiB）内存占用恒定。
//! 3. **错误有类型**：所有失败路径返回带应答码的 [`SmtpError`]，禁止字符串拼装。
//! 4. **阻塞不进城**：store（文件/SQLite）、账号查询、AUTH 校验全部走 `spawn_blocking`。
//!
//! 注入点见 [`UserLookup`] / [`AuthVerifier`] / [`crate::mailauth::MailAuth`]：
//! 前两者由二进制层提供同步实现（阻塞调度由本模块负责）；`MailAuth` 通过
//! [`DeliveryService::with_mailauth`] 可选注入，未注入时行为与接入前完全一致。
//!
//! # 邮件认证（可选）
//!
//! 注入 `MailAuth` 后（配置文件 `[mailauth]`，见 `rustmail-core` 的 `MailAuthConfig`）：
//!
//! - `MAIL FROM`：SPF 判定（fail → `550 5.7.23`，temperror → `451 4.7.24`，见 §0.3）；
//! - end-of-data：DKIM 验签 + DMARC 评估，前插 `Authentication-Results` / `Received-SPF`
//!   （§0.5 顺序），`dmarc_enforce` 时 `p=reject` 回 `550 5.7.1`；
//! - 出站（外部收件人）入队前：按信封发件域匹配 `mailauth.dkim_keys` 做 DKIM 签名。
//!
//! 头/应答码依据：`docs/protocol/mail-security.md` §0.1 / §0.3 / §0.5 / §1 / §2 / §3。

mod authenticate;
mod filters;
mod from_check;
mod handler;
mod notify;
mod probe;
mod received;
mod spool;
mod spool_budget;

pub use rustmail_filters::FiltersConfig;
pub use rustmail_filters::store::RuleCache;

pub use handler::DeliveryHandler;
pub use notify::{NotifyConfig, NotifyMetricsSnapshot};
pub use probe::RcptProbeTracker;
pub use spool_budget::SpoolBudget;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustmail_store::{StoreError, StoreOptions, StoreRegistry};

use crate::error::SmtpError;
use crate::handler::SessionContext;
use crate::mailauth::{MailAuth, SpfAction, SpfQuery, SpfResult};
use crate::protocol::Mailbox;

/// 每连接 AUTH 失败上限（smtp-core §10.6：超过后被限速，仍用它类型的 454）。
pub const MAX_AUTH_ATTEMPTS: usize = 3;

/// 本地账号查询。
///
/// **阻塞语义**：实现可直接读 SQLite / 文件；[`DeliveryHandler`] 会在
/// `tokio::task::spawn_blocking` 里调用，**实现方不需要也不允许**自己再切线程。
pub trait UserLookup: Send + Sync + 'static {
    /// 按 `local-part`（已小写）查账号；多域共享同一账号（D19），因此不传域名。
    fn lookup(&self, local_part: &str) -> Result<Option<UserRecord>, LookupError>;
}

/// 账号查询失败（与“查无此人”区分：前者可重试，回 `451`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LookupError {
    #[error("账号后端暂时不可用")]
    TemporarilyUnavailable,
    #[error("账号后端内部错误")]
    Internal,
}

impl LookupError {
    fn to_smtp(self) -> SmtpError {
        tracing::warn!(error = %self, "本地账号查询失败，按临时故障处理");
        SmtpError::Internal
    }
}

/// 自有域名（BYOD）路由查询（`docs/architecture/byod.md` §3）。
///
/// **阻塞语义**：与 [`UserLookup`] 一致——实现可直接读 SQLite；[`DeliveryHandler`] 会在
/// `spawn_blocking` 里调用，实现方不需要也不允许自己再切线程。
///
/// 只有注入后才启用：未注入（`[byod] enabled = false`）时非本地域的 `RCPT` 行为与
/// 接入前完全一致（`550 5.7.1` 无中继权限）。
///
/// [`DeliveryHandler`]: crate::delivery::DeliveryHandler
pub trait DomainLookup: Send + Sync + 'static {
    /// 按域名（小写、无末尾点）查自有域名；`None` = 不是自有域名（走原中继判定）。
    fn lookup(&self, domain: &str) -> Result<Option<DomainRecord>, LookupError>;
}

/// 自有域名状态（与 `admin.db.user_domains.status` 一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainStatus {
    /// 待用户配置 DNS 并校验。
    PendingVerify,
    /// 待管理员审批。
    PendingApproval,
    /// 已生效：可收信、可用该域发信。
    Active,
    /// 管理员驳回。
    Rejected,
}

impl DomainStatus {
    /// 是否已生效（唯一允许收信/发信的判据）。
    pub fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// 线路上/日志里的状态名（`550` 应答与审计用）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingVerify => "pending_verify",
            Self::PendingApproval => "pending_approval",
            Self::Active => "active",
            Self::Rejected => "rejected",
        }
    }
}

/// 自有域名路由记录：归属账号 + 当前状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRecord {
    /// 域名归属账号（Maildir 目录名）；只允许投递到该账号的 INBOX。
    pub user: String,
    /// 当前状态；非 `active` 一律 `550 5.7.1`。
    pub status: DomainStatus,
}

/// 本地账号记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    /// Maildir 目录名（`/var/mail/<user>/Maildir`）。
    pub user: String,
    /// 允许作为发件人的完整地址（小写）；空表示只允许 `user@<任一本地域>`。
    pub senders: Vec<String>,
    /// 该账号**已生效**的自有域地址（`<账号>@<自有域>`，小写）。
    ///
    /// 与 `senders` 分开是因为语义不同：`senders` 只表达"本地域内的别名身份"，
    /// 而自有域地址**不在** `config.domains` 里，`is_local_domain` 判定必然为假
    /// （`docs/architecture/byod.md` §3.4）。
    pub byod_senders: Vec<String>,
}

impl UserRecord {
    pub fn new(user: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            senders: Vec::new(),
            byod_senders: Vec::new(),
        }
    }

    /// 追加一个**已生效**的自有域发件地址（`MAIL FROM` 授权用）。
    pub fn with_byod_sender(mut self, address: impl Into<String>) -> Self {
        self.byod_senders
            .push(address.into().trim().to_ascii_lowercase());
        self
    }

    /// 追加一个允许的发件人地址（多域别名，D18/D19）。
    pub fn with_sender(mut self, address: impl Into<String>) -> Self {
        self.senders.push(address.into().to_ascii_lowercase());
        self
    }

    /// `MAIL FROM` 是否属于该账号（提交端口强制检查，smtp-extensions §2.2）。
    ///
    /// 自有域地址（`byod_senders`）按**完整地址精确匹配**放行：它们不属于
    /// `config.domains`，因此必须先于 `is_local_domain` 判定
    /// （`docs/architecture/byod.md` §3.4）。
    pub fn allows_sender(&self, address: &Mailbox, domains: &[String]) -> bool {
        let canonical = canonical_address(address);
        if self.byod_senders.iter().any(|sender| sender == &canonical) {
            return true;
        }
        if !is_local_domain(address, domains) {
            return false;
        }
        if self.senders.is_empty() {
            return address.local().eq_ignore_ascii_case(&self.user);
        }
        self.senders.iter().any(|sender| sender == &canonical)
    }
}

/// AUTH 凭据校验后端。
///
/// **阻塞语义**：argon2 是 CPU 密集操作（`auth.argon2_memory_kib = 19456`），
/// 实现必须是同步阻塞函数；`DeliveryHandler::authenticate` 用 `spawn_blocking`
/// 包住调用，**实现方不要自己 spawn**。
pub trait AuthVerifier: Send + Sync + 'static {
    fn verify(&self, user: &str, password: &str) -> Result<(), AuthError>;
}

/// AUTH 校验失败（映射到 `535 5.7.8` / `454 4.7.0`，见 `AuthError::to_smtp`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("凭据无效")]
    InvalidCredentials,
    /// 凭据命中了**历史密码**（管理员改密后客户端仍用旧密码）。
    ///
    /// 线上应答必须与 [`AuthError::InvalidCredentials`] **完全一致**（`535 5.7.8`）；
    /// 区别只在本 crate 内部：会话层打另一条日志（fail2ban 不匹配），
    /// 账号级不计数/不锁号由认证后端负责。
    #[error("凭据为历史密码")]
    StalePassword,
    #[error("认证后端暂时不可用")]
    TemporarilyUnavailable,
    #[error("认证后端内部错误")]
    Internal,
}

impl AuthError {
    fn to_smtp(self) -> SmtpError {
        match self {
            // 旧密码与普通凭据错误共享同一条线上应答（不泄漏"这是旧密码"）。
            Self::InvalidCredentials | Self::StalePassword => SmtpError::AuthenticationFailed,
            Self::TemporarilyUnavailable | Self::Internal => SmtpError::AuthTemporaryFailure,
        }
    }
}

/// 投递服务配置。
#[derive(Debug, Clone)]
pub struct DeliveryConfig {
    /// 本机 canonical 主机名（`Received:` 的 `BY` 子句）。
    pub hostname: String,
    /// 本地投递域（小写，含别名域）。
    pub domains: Vec<String>,
    /// Maildir 根（`/var/mail`）。
    pub maildir_base: PathBuf,
    /// spool 根（`/var/spool/rustmail`，内部建 `tmp/`、`queue/`）。
    pub spool_dir: PathBuf,
    /// 传给 `rustmail-store` 的选项（配额、单封上限、文件名 host、tmp 清理）。
    pub store_options: StoreOptions,
    /// DATA 正文上限（必须与 `SessionConfig::max_message_size` 一致；
    /// handler 用它做二次防御，权威限流仍在协议层）。
    pub max_message_size: u64,
    /// 25 端口认证后是否允许向外部域中继（对应 `SessionConfig.relay_auth`）。
    pub relay_authenticated: bool,
    /// spool 磁盘总预算（字节，对应 `[limits] max_spool_mib`；安全审计 M-8）。
    ///
    /// 覆盖 `spool_dir` 下 `tmp/`、`queue/`、`active/`、`deferred/`、`failed/` 的全部
    /// 普通文件；达到上限后 `DATA`/`RCPT` 返回 `452 4.3.1` 临时失败。默认 2048 MiB。
    pub max_spool_bytes: u64,
    /// 25 端口每来源 IP 每窗口允许的未知本地收件人数（`[limits] rcpt_probe_threshold`，
    /// 安全审计 M-3）；达到后窗口内该 IP 的 RCPT 一律 `450 4.7.1`。
    pub rcpt_probe_threshold: u32,
    /// 未知本地收件人探测计数窗口（`[limits] rcpt_probe_window_secs`）。
    pub rcpt_probe_window_secs: u64,
}

impl DeliveryConfig {
    pub fn new(
        hostname: impl Into<String>,
        domains: impl IntoIterator<Item = impl Into<String>>,
        maildir_base: impl Into<PathBuf>,
        spool_dir: impl Into<PathBuf>,
    ) -> Self {
        let hostname = hostname.into();
        let domains = domains
            .into_iter()
            .map(|domain| domain.into().trim_end_matches('.').to_ascii_lowercase())
            .collect();
        let store_options = StoreOptions {
            host: hostname.clone(),
            ..StoreOptions::default()
        };
        Self {
            max_message_size: store_options.max_message_size,
            store_options,
            hostname,
            domains,
            maildir_base: maildir_base.into(),
            spool_dir: spool_dir.into(),
            relay_authenticated: false,
            max_spool_bytes: spool_budget::DEFAULT_MAX_SPOOL_MIB * 1024 * 1024,
            rcpt_probe_threshold: rustmail_core::config::DEFAULT_RCPT_PROBE_THRESHOLD,
            rcpt_probe_window_secs: rustmail_core::config::DEFAULT_RCPT_PROBE_WINDOW_SECS,
        }
    }

    pub fn with_store_options(mut self, options: StoreOptions) -> Self {
        self.store_options = options;
        self
    }

    pub fn with_relay_authenticated(mut self, enabled: bool) -> Self {
        self.relay_authenticated = enabled;
        self
    }

    /// 设置 spool 磁盘预算（字节，`[limits] max_spool_mib * 1 MiB`；安全审计 M-8）。
    pub fn with_max_spool_bytes(mut self, max_spool_bytes: u64) -> Self {
        self.max_spool_bytes = max_spool_bytes.max(1);
        self
    }

    /// 设置 RCPT 探测限速阈值与窗口秒数（`[limits] rcpt_probe_*`；安全审计 M-3）。
    pub fn with_rcpt_probe(mut self, threshold: u32, window_secs: u64) -> Self {
        self.rcpt_probe_threshold = threshold.max(1);
        self.rcpt_probe_window_secs = window_secs.max(1);
        self
    }

    /// 同时设置会话层与存储层的单封上限（二进制层应从 `limits.max_message_size` 传入）。
    pub fn with_max_message_size(mut self, max_message_size: u64) -> Self {
        self.max_message_size = max_message_size;
        self.store_options.max_message_size = max_message_size;
        self
    }
}

/// 投递服务初始化失败（启动期错误，二进制层转 `anyhow`）。
#[derive(Debug, thiserror::Error)]
pub enum DeliveryError {
    #[error("创建 spool 目录失败（{path}）: {source}")]
    Spool {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("投递配置不合法: {0}")]
    Config(&'static str),
}

/// 投递计数器快照（审计 / `/metrics` 用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryMetricsSnapshot {
    /// 成功收下并完成落盘的邮件数（本地投递或入队成功）。
    pub messages: u64,
    /// 本地 Maildir 投递次数（多收件人时按用户计数）。
    pub local_delivered: u64,
    /// 写入出站 spool 队列的收件人数。
    pub queued: u64,
    /// spool 文件累计字节数（含 `Received:`，不含 `Return-Path:`）。
    pub bytes: u64,
    pub rejected_unknown_recipient: u64,
    pub rejected_over_quota: u64,
    pub rejected_relay: u64,
    /// 因未知本地收件人探测超阈值被 `450 4.7.1` 临时拒绝的 RCPT 次数（安全审计 M-3）。
    pub rejected_rcpt_probe: u64,
    /// 因 spool 磁盘达到 `max_spool_mib` 被 `452 4.3.1` 临时拒绝的次数（安全审计 M-8）。
    pub rejected_spool_full: u64,
    /// 自有域名未生效（`pending_*` / `rejected`）被 `RCPT` 拒绝的次数（`550 5.7.1`）。
    pub rejected_domain_pending: u64,
    pub rejected_sender: u64,
    pub aborted: u64,
    pub auth_success: u64,
    pub auth_failure: u64,
    /// SPF `fail` 拒绝次数（`550 5.7.23`）。
    pub rejected_spf: u64,
    /// SPF `temperror` 拒绝次数（`451 4.7.24`）。
    pub rejected_spf_temporary: u64,
    /// DMARC `p=reject` 拒绝次数（`550 5.7.1`）。
    pub rejected_dmarc: u64,
    /// 出站成功加上 DKIM 签名的邮件数。
    pub signed_outbound: u64,
    /// 过滤器实际求值的消息数（规则集非空时才会求值）。
    pub filtered: u64,
    /// 至少命中一条过滤器规则的消息数。
    pub filter_matched: u64,
    /// `discard` 命中、本地副本已删除的消息数。
    pub filter_discarded: u64,
    /// `redirect` 命中、本地副本已删除且转发入队的消息数。
    pub filter_redirected: u64,
    /// 过滤器转发目标成功入队的次数。
    pub filter_forwarded: u64,
    /// 过滤器失败次数（加载/求值/动作/入队）；失败绝不拒信（fail-open）。
    pub filter_errors: u64,
    /// 匹配预算耗尽的消息数（超时未判定的规则按不匹配处理）。
    pub filter_timed_out: u64,
}

#[derive(Debug, Default)]
struct DeliveryMetrics {
    messages: AtomicU64,
    local_delivered: AtomicU64,
    queued: AtomicU64,
    bytes: AtomicU64,
    rejected_unknown_recipient: AtomicU64,
    rejected_over_quota: AtomicU64,
    rejected_relay: AtomicU64,
    rejected_rcpt_probe: AtomicU64,
    rejected_spool_full: AtomicU64,
    rejected_domain_pending: AtomicU64,
    rejected_sender: AtomicU64,
    aborted: AtomicU64,
    auth_success: AtomicU64,
    auth_failure: AtomicU64,
    rejected_spf: AtomicU64,
    rejected_spf_temporary: AtomicU64,
    rejected_dmarc: AtomicU64,
    signed_outbound: AtomicU64,
    filtered: AtomicU64,
    filter_matched: AtomicU64,
    filter_discarded: AtomicU64,
    filter_redirected: AtomicU64,
    filter_forwarded: AtomicU64,
    filter_errors: AtomicU64,
    filter_timed_out: AtomicU64,
}

impl DeliveryMetrics {
    fn snapshot(&self) -> DeliveryMetricsSnapshot {
        DeliveryMetricsSnapshot {
            messages: self.messages.load(Ordering::Relaxed),
            local_delivered: self.local_delivered.load(Ordering::Relaxed),
            queued: self.queued.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            rejected_unknown_recipient: self.rejected_unknown_recipient.load(Ordering::Relaxed),
            rejected_over_quota: self.rejected_over_quota.load(Ordering::Relaxed),
            rejected_relay: self.rejected_relay.load(Ordering::Relaxed),
            rejected_rcpt_probe: self.rejected_rcpt_probe.load(Ordering::Relaxed),
            rejected_spool_full: self.rejected_spool_full.load(Ordering::Relaxed),
            rejected_domain_pending: self.rejected_domain_pending.load(Ordering::Relaxed),
            rejected_sender: self.rejected_sender.load(Ordering::Relaxed),
            aborted: self.aborted.load(Ordering::Relaxed),
            auth_success: self.auth_success.load(Ordering::Relaxed),
            auth_failure: self.auth_failure.load(Ordering::Relaxed),
            rejected_spf: self.rejected_spf.load(Ordering::Relaxed),
            rejected_spf_temporary: self.rejected_spf_temporary.load(Ordering::Relaxed),
            rejected_dmarc: self.rejected_dmarc.load(Ordering::Relaxed),
            signed_outbound: self.signed_outbound.load(Ordering::Relaxed),
            filtered: self.filtered.load(Ordering::Relaxed),
            filter_matched: self.filter_matched.load(Ordering::Relaxed),
            filter_discarded: self.filter_discarded.load(Ordering::Relaxed),
            filter_redirected: self.filter_redirected.load(Ordering::Relaxed),
            filter_forwarded: self.filter_forwarded.load(Ordering::Relaxed),
            filter_errors: self.filter_errors.load(Ordering::Relaxed),
            filter_timed_out: self.filter_timed_out.load(Ordering::Relaxed),
        }
    }
}

/// 投递服务（进程内单例，`Arc` 共享；每连接只 clone [`DeliveryHandler`]）。
pub struct DeliveryService {
    config: DeliveryConfig,
    users: Arc<dyn UserLookup>,
    auth: Arc<dyn AuthVerifier>,
    stores: Arc<StoreRegistry>,
    /// 可选邮件认证依赖（不注入 = 与接入前行为完全一致）。
    mailauth: Option<Arc<MailAuth>>,
    /// 可选投递期过滤器依赖（不注入 = 与接入前行为完全一致）。
    filters: Option<Arc<FiltersRuntime>>,
    /// 可选入站拒收通知（`[notify]`；不注入 = 不生成任何通知）。
    notify: Option<Arc<notify::NotifyState>>,
    /// 可选自有域名路由（`[byod] enabled = false` 时不注入，非本地域行为不变）。
    domains_byod: Option<Arc<dyn DomainLookup>>,
    metrics: DeliveryMetrics,
    /// spool 磁盘预算（安全审计 M-8）。
    spool_budget: Arc<SpoolBudget>,
    /// 25 端口未知收件人探测计数（安全审计 M-3）。
    probe: RcptProbeTracker,
    seq: AtomicU64,
    /// 连接（会话）标识序列：只用于日志关联，不影响投递语义。
    session_seq: AtomicU64,
}

/// 投递期过滤器的运行依赖：规则缓存 + 配置（不注入时投递管线完全不接触过滤器）。
#[derive(Debug, Clone)]
struct FiltersRuntime {
    cache: Arc<RuleCache>,
    config: FiltersConfig,
}

impl DeliveryService {
    /// 初始化 spool 目录与存储注册表。
    ///
    /// 同步阻塞（建目录 + `StoreRegistry` 构造），只在启动期调用一次。
    pub fn open(
        config: DeliveryConfig,
        users: Arc<dyn UserLookup>,
        auth: Arc<dyn AuthVerifier>,
    ) -> Result<Self, DeliveryError> {
        if config.domains.is_empty() {
            return Err(DeliveryError::Config("本地域列表不能为空"));
        }
        if config.hostname.trim().is_empty() {
            return Err(DeliveryError::Config("hostname 不能为空"));
        }
        spool::ensure_spool_dirs(&config.spool_dir).map_err(|source| DeliveryError::Spool {
            path: config.spool_dir.clone(),
            source,
        })?;
        let spool_budget = Arc::new(SpoolBudget::new(
            config.spool_dir.clone(),
            config.max_spool_bytes,
        ));
        let probe = RcptProbeTracker::new(
            config.rcpt_probe_threshold,
            std::time::Duration::from_secs(config.rcpt_probe_window_secs),
        );
        let stores = StoreRegistry::new(config.maildir_base.clone(), config.store_options.clone());
        Ok(Self {
            config,
            users,
            auth,
            stores: Arc::new(stores),
            mailauth: None,
            filters: None,
            notify: None,
            domains_byod: None,
            metrics: DeliveryMetrics::default(),
            spool_budget,
            probe,
            seq: AtomicU64::new(1),
            session_seq: AtomicU64::new(1),
        })
    }

    /// 注入进程内共享的存储注册表（安全审计 C-1）。
    ///
    /// `open()` 默认自建一个 `StoreRegistry`；二进制层在构造后立刻用 `app.rs` 建好的
    /// **同一个** `Arc` 覆盖，让入站投递与 IMAP/POP3、出站本域投递共用同一把 per-user
    /// 写锁（否则 `RENAME INBOX` 与投递 APPEND 会跨实例交错，已 ack 的邮件不可读）。
    /// 不调用时行为与接入前完全一致（既有测试全部走这条路径）。
    pub fn with_stores(mut self, stores: Arc<StoreRegistry>) -> Self {
        self.stores = stores;
        self
    }

    /// 当前存储注册表（装配自检 / 测试用）。
    pub fn stores(&self) -> &Arc<StoreRegistry> {
        &self.stores
    }

    /// 注入邮件认证依赖（SPF / DKIM / DMARC / 出站签名）。
    ///
    /// 可选：不调用时没有任何认证检查，行为与接入前一致（既有测试全部走这条路径）。
    /// `MailAuth::open` 在启动期读取并校验私钥，失败属于启动错误，因此这里只接收已构造好的实例。
    pub fn with_mailauth(mut self, mailauth: Arc<MailAuth>) -> Self {
        self.mailauth = Some(mailauth);
        self
    }

    /// 当前注入的认证依赖（未注入为 `None`）。
    pub fn mailauth(&self) -> Option<&Arc<MailAuth>> {
        self.mailauth.as_ref()
    }

    /// 注入投递期过滤器：规则缓存 + 运行配置。
    ///
    /// 可选：不调用时投递管线与接入前完全一致（既有测试全部走这条路径）。
    /// `config.enabled = false` 时等同于不注入。规则加载与动作落地都在
    /// `spawn_blocking` 里执行；失败只记日志/指标，**绝不影响 SMTP 应答**（fail-open）。
    pub fn with_filters(mut self, cache: Arc<RuleCache>, config: FiltersConfig) -> Self {
        if config.enabled {
            self.filters = Some(Arc::new(FiltersRuntime { cache, config }));
        }
        self
    }

    /// 注入入站拒收通知（`docs/architecture/notifications.md`）。
    ///
    /// 可选：不调用或 `config.enabled = false` 时不建任何状态，投递管线与接入前完全一致。
    /// 通知只在**入站**拒收路径上生成，且永远在后台执行，不改变 SMTP 应答。
    pub fn with_notify(mut self, config: NotifyConfig) -> Self {
        if config.enabled {
            self.notify = Some(notify::NotifyState::new(
                config,
                self.config.hostname.clone(),
            ));
        }
        self
    }

    /// 注入自有域名（BYOD）路由（`docs/architecture/byod.md` §3.2）。
    ///
    /// 可选：不调用或 `[byod] enabled = false` 时不注入，非本地域的 `RCPT` 与
    /// `MAIL FROM` 行为与接入前完全一致。注入后：
    /// - `RCPT`：`<账号>@<已生效自有域>` 投递到该账号 INBOX；`pending_*`/`rejected`
    ///   一律 `550 5.7.1`；同域的其它 local-part `550 5.1.1`；
    /// - `MAIL FROM`（提交端口）由 [`UserRecord::byod_senders`] 决定是否放行。
    pub fn with_domains(mut self, lookup: Arc<dyn DomainLookup>) -> Self {
        self.domains_byod = Some(lookup);
        self
    }

    /// 当前注入的自有域名路由（未注入为 `None`）。
    pub fn domain_lookup(&self) -> Option<&Arc<dyn DomainLookup>> {
        self.domains_byod.as_ref()
    }

    /// 是否注入了入站拒收通知。
    pub fn has_notify(&self) -> bool {
        self.notify.is_some()
    }

    /// 是否注入了投递期过滤器。
    pub fn has_filters(&self) -> bool {
        self.filters.is_some()
    }

    /// 当前过滤器配置（未注入为 `None`）。
    pub fn filters_config(&self) -> Option<&FiltersConfig> {
        self.filters.as_deref().map(|runtime| &runtime.config)
    }

    pub fn config(&self) -> &DeliveryConfig {
        &self.config
    }

    pub fn metrics(&self) -> DeliveryMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// spool 磁盘预算（handler / 过滤器转发共用；安全审计 M-8）。
    pub(super) fn spool_budget(&self) -> &Arc<SpoolBudget> {
        &self.spool_budget
    }

    /// RCPT 探测限速器（安全审计 M-3）。
    pub(super) fn probe(&self) -> &RcptProbeTracker {
        &self.probe
    }

    /// 为一条连接创建 handler（廉价：只持有 `Arc`）。
    pub fn handler(self: &Arc<Self>) -> DeliveryHandler {
        DeliveryHandler::new(Arc::clone(self), self.next_session_id())
    }

    pub(super) fn next_message_id(&self) -> String {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        received::message_id(received::now_utc(), std::process::id(), seq)
    }

    /// 为一条连接分配会话标识（`s-<pid>-<seq>`，仅用于日志关联）。
    ///
    /// 与消息 ID 分开计数：同一连接的多次 AUTH 失败共享同一个 `session` 字段，
    /// 便于在 journald 里把一次会话的失败串起来（区别于 IMAP/POP3 只有 `peer`）。
    pub(super) fn next_session_id(&self) -> String {
        let seq = self.session_seq.fetch_add(1, Ordering::Relaxed);
        format!("s-{:06}-{:06}", std::process::id(), seq)
    }

    /// 查询用户剩余配额（阻塞存储调用放进 `spawn_blocking`）。
    async fn quota_remaining(&self, user: &str) -> Result<u64, SmtpError> {
        let stores = Arc::clone(&self.stores);
        let user = user.to_string();
        let remaining = tokio::task::spawn_blocking(move || -> Result<u64, StoreError> {
            let store = stores.get(&user)?;
            Ok(store.quota_snapshot().remaining)
        })
        .await
        .map_err(|_| SmtpError::Internal)?;
        remaining.map_err(map_store_error)
    }

    /// `MAIL FROM` 阶段的 SPF 判定（RFC 7208 §2.5：判定点就在这条命令的应答里）。
    ///
    /// - 未注入/未启用 [`MailAuth`]、非 25 入站角色、拿不到对端地址时一律跳过（返回 `Ok(None)`）；
    /// - `fail` → `550 5.7.23`，`temperror` → `451 4.7.24`，其余继续（§0.3 矩阵）；
    /// - 空反向路径（退信/MDN）**永不**因 SPF 被拒（RFC 7208 §2.5、§4.5.5；
    ///   `docs/protocol/mail-security.md` §0.1），只记录；
    /// - `spf_enforce = false` 时两种拒绝都降级为"只记录"。
    async fn check_spf(
        &self,
        ctx: &SessionContext,
        reverse_path: Option<&Mailbox>,
    ) -> Result<Option<SpfResult>, SmtpError> {
        let Some(mailauth) = self.mailauth.as_deref().filter(|auth| auth.enabled()) else {
            return Ok(None);
        };
        if !ctx.role.is_inbound() {
            return Ok(None);
        }
        let Some(peer) = ctx.peer else {
            tracing::debug!(
                event = "spf_skipped",
                reason = "no_peer",
                "SPF 跳过：无对端地址"
            );
            return Ok(None);
        };
        let sender = reverse_path.map(canonical_address);
        let helo = ctx.helo.clone().unwrap_or_else(|| "unknown".to_string());
        let query = SpfQuery::mail_from(peer.ip(), sender.as_deref(), &helo, &self.config.hostname);
        let Some(result) = mailauth.check_spf(&query).await else {
            return Ok(None);
        };
        match result.action() {
            SpfAction::Reject if reverse_path.is_some() && mailauth.spf_enforce() => {
                self.metrics.rejected_spf.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    event = "spf_rejected",
                    peer = %peer.ip(),
                    domain = %result.domain,
                    sender = ?sender,
                    "SPF fail，MAIL FROM 阶段拒绝（550 5.7.23）"
                );
                Err(SmtpError::SpfRejected)
            }
            SpfAction::TemporaryFailure if reverse_path.is_some() && mailauth.spf_enforce() => {
                self.metrics
                    .rejected_spf_temporary
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    event = "spf_temporary",
                    peer = %peer.ip(),
                    domain = %result.domain,
                    "SPF temperror，MAIL FROM 阶段临时拒绝（451 4.7.24）"
                );
                Err(SmtpError::SpfTemporaryFailure)
            }
            SpfAction::Reject | SpfAction::TemporaryFailure => {
                // 空反向路径或 spf_enforce = false：只写头/日志，不拒绝。
                tracing::warn!(
                    event = "spf_record_only",
                    peer = %peer.ip(),
                    domain = %result.domain,
                    result = result.result.as_str(),
                    null_sender = reverse_path.is_none(),
                    "SPF 未通过但按策略只记录"
                );
                Ok(Some(result))
            }
            SpfAction::Continue => Ok(Some(result)),
        }
    }

    /// 是否允许该会话向外部域转发（中继权限，smtp-core §6.2）。
    fn may_relay(&self, ctx: &SessionContext) -> bool {
        ctx.authenticated.is_some()
            && (ctx.role.requires_auth_for_mail() || self.config.relay_authenticated)
    }
}

/// `StoreError` → SMTP 应答码（集中映射，禁止在调用点拼字符串）。
fn map_store_error(err: StoreError) -> SmtpError {
    match err {
        StoreError::OverQuota { .. } => SmtpError::MailboxFull,
        StoreError::MessageTooLarge { .. } => SmtpError::MessageTooBig,
        StoreError::InvalidUser(_) | StoreError::InvalidMailboxName(_) => {
            SmtpError::MailboxUnavailable
        }
        other => {
            tracing::error!(error = %other, "存储层错误，按 451 临时失败处理");
            SmtpError::Internal
        }
    }
}

/// 本地域判定：`domains` 已小写；无域名的 `Postmaster` 按本地处理（RFC 5321 §4.1.1.3）。
fn is_local_domain(mailbox: &Mailbox, domains: &[String]) -> bool {
    match mailbox.domain() {
        Some(domain) => domains
            .iter()
            .any(|local| local.eq_ignore_ascii_case(domain)),
        None => mailbox.local().eq_ignore_ascii_case("postmaster"),
    }
}

/// 规范化地址串（小写 local + 小写 domain），用于比较与审计。
fn canonical_address(mailbox: &Mailbox) -> String {
    match mailbox.domain() {
        Some(domain) => format!(
            "{}@{}",
            mailbox.local().to_ascii_lowercase(),
            domain.to_ascii_lowercase()
        ),
        None => mailbox.local().to_ascii_lowercase(),
    }
}
