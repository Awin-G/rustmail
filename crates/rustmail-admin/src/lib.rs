//! rustmail 管理 API 的**真实数据源**：把 `rustmail-web` 的 6 个后端 trait 接到
//! auth 库、Maildir 索引、spool 队列、审计文件与管理库上。
//!
//! `crates/rustmail-web` 只定义契约（[`rustmail_web::backend`] 的 trait + 类型），
//! 不依赖任何协议/存储实现；二进制层用本 crate 装配：
//!
//! ```no_run
//! use std::sync::Arc;
//! use rustmail_admin::{AdminConfig, AdminBackends, ConnectionCounters};
//! use rustmail_web::{AppState, WebConfig};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let core_cfg: rustmail_core::Config = todo!();
//! let counters = ConnectionCounters::new(); // 由 SMTP/IMAP serve 循环更新
//! let cfg = AdminConfig::from_core(&core_cfg, counters);
//! let admin = AdminBackends::open(cfg)?;
//! let state = AppState::new(
//!     WebConfig { hostname: core_cfg.server.hostname.clone(), cookie_secure: true, ..WebConfig::default() },
//!     admin.into_backends(),
//! );
//! # Ok(()) }
//! ```
//!
//! # 模块与 trait 对应
//!
//! | 模块 | trait | 数据源 |
//! |---|---|---|
//! | [`users`] | `UserAdmin` | `rustmail-auth::UserStore`（argon2id 哈希在 auth 内） |
//! | [`routing`] | `RoutingAdmin` | 配置内置域（只读）+ auth `aliases` 表 |
//! | [`queue`] | `QueueAdmin` | spool `<spool>/{queue,active,deferred,failed}` 的 `*.meta.json` |
//! | [`stats`] | `StatsSource` | `/proc/self/status` + 连接/投递计数 + spool + 索引汇总 |
//! | [`audit`] | `AuditSource` | append-only JSON Lines（默认 `/var/log/rustmail/audit.jsonl`） |
//! | [`filters`] | `FilterAdmin` | 管理库 `admin.db.filters`（schema v2，含归属账号） |
//! | [`rule_source`] | ——（`rustmail_filters::RuleSource`） | 投递期按账号读规则 + 有界 `RuleCache` |
//!
//! # 数据落点
//!
//! ```text
//! <data_dir>/rustmail.db     auth（users / aliases）——只经 UserStore 读写
//! <data_dir>/admin.db        管理面板：user_profiles / alias_state / filters
//! <maildir_base>/<user>/.rustmail/index.db   配额与邮件数（只读打开，不产生副作用）
//! <spool_dir>/...           出站队列（只读扫描 + 谨慎 rename）
//! /var/log/rustmail/audit.jsonl             审计（logrotate 负责轮转）
//! ```
//!
//! # 阻塞纪律
//!
//! 6 个 trait 的全部方法都把 SQLite / 文件 / argon2 放进 `spawn_blocking`
//! （`util::blocking`），async 上下文里不做任何阻塞 IO（`AGENTS.md` §3）。
//!
//! # 已知缺口（本 crate 边界，见各模块文档）
//!
//! 1. **展示名**：auth 库没有 `display_name` 列，展示名存 `admin.db.user_profiles`；
//!    它不参与认证，删除用户时同步清理。
//! 2. **别名 `enabled`**：auth `aliases` 表没有启停列，状态存 `admin.db.alias_state`；
//!    SMTP 投递层目前只读 auth 表，`enabled=false` 要等投递管线接入管理库后才生效。
//!    另外 `target` 写成完整地址时，本地部分必须是已存在账号（auth 的
//!    `target_user` 外键），`forward_to` 只存不投（`queue.md` §4 的转发预留列）。
//! 3. **密码长度**：契约允许 8..=256 字节，但 `rustmail-auth` 的校验上限是 128；
//!    129..=256 字节的密码会得到 400（需 auth crate 放宽上限后才能全量支持）。
//! 4. **别名 ID 长度**：`id == address`，超过 64 字节的地址能列出却不能经
//!    `/api/aliases/{id}` 删除（web 层 ID 入参上限 64 字节）。
//! 5. **BYOD / 队列 delivering**：`create_domain` 保持 501、`delete_domain` 保持 403；
//!    `active/` 里的项按 `delivering` 只读展示。
//! 6. **DKIM 展示**：`dkim_selector` / `dkim_present` 由 [`RoutingConfig`] 注入，
//!    DKIM 私钥加载尚未接入（M5）。
//! 7. **过滤器归属**：web 层已把登录身份（`AdminSession.user.username`）透传到
//!    `FilterAdmin`，面板规则按账号隔离（列表/读/改/删都只看 actor 自己的规则）；
//!    `AdminConfig::filters_owner` 与 `FilterStore::owner()` 只为兼容旧装配与日志保留，
//!    不再决定面板写入的归属。

#![forbid(unsafe_code)]

pub mod audit;
pub mod byod;
mod db;
pub mod error;
pub mod filters;
pub mod queue;
pub mod quota;
pub mod routing;
pub mod rule_source;
pub mod stats;
pub mod users;
mod util;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustmail_auth::UserStore;
use rustmail_filters::FiltersConfig;
use rustmail_filters::store::RuleCache;
use rustmail_web::backend::Backends;
use rustmail_web::timefmt::Ts;

pub use audit::{AuditLog, DEFAULT_AUDIT_PATH};
pub use byod::{BYOD_DKIM_SELECTOR, ByodSettings, ByodStore, DomainRoute, StoredDomain};
pub use db::{AdminDb, DEFAULT_FILTER_OWNER, SCHEMA_VERSION};
pub use error::{AdminError, AdminResult};
pub use filters::FilterStore;
pub use queue::{QueueBackend, Spool};
pub use quota::{QuotaCache, StorageTotals};
pub use routing::{RoutingBackend, RoutingConfig};
pub use rule_source::{AdminRuleSource, build_rule_cache};
pub use stats::{
    ConnectionCounters, DEFAULT_DISK_MAX_ENTRIES, DEFAULT_DISK_TTL, DEFAULT_HISTORY_CAPACITY,
    DEFAULT_SAMPLE_INTERVAL_SECS, DeliveryCounters, DiskTotals, StatsBackend, StatsConfig,
};
pub use users::UsersBackend;

/// 装配 6 个后端所需的全部外部事实（由二进制层从 `rustmail-core::Config` 转换）。
#[derive(Debug, Clone)]
pub struct AdminConfig {
    /// auth 库文件（`<data_dir>/rustmail.db`）。
    pub auth_db: PathBuf,
    /// argon2 参数（生产默认 19MiB/t=2/p=1）。
    pub auth: rustmail_core::AuthConfig,
    /// 管理库文件（`<data_dir>/admin.db`）。
    pub admin_db: PathBuf,
    /// Maildir 根（`server.maildir_base`）。
    pub maildir_base: PathBuf,
    /// spool 根（`server.spool_dir`）。
    pub spool_dir: PathBuf,
    /// 审计 JSONL 路径。
    pub audit_path: PathBuf,
    /// 配置内置域（`server.domains`），按配置顺序。
    pub domains: Vec<String>,
    /// 显式主域；`None` 取 `domains[0]`。
    pub primary_domain: Option<String>,
    pub dkim_selector: Option<String>,
    pub dkim_present: bool,
    /// 新建用户默认配额（MiB）。
    pub default_quota_mib: u64,
    /// 存储用量缓存 TTL（秒）；0 表示每次实时读索引。
    pub quota_ttl_secs: u64,
    pub memory_soft_limit_bytes: u64,
    pub memory_hard_limit_bytes: u64,
    /// 单连接内存预算（`limits.per_connection_memory_kib`）。
    pub per_connection_bytes: u64,
    /// 连接数来源（二进制层持有同一 `Arc` 并更新）。
    pub connections: Arc<ConnectionCounters>,
    /// 投递计数来源（投递 worker 持有同一 `Arc` 并更新）。
    pub delivery: Arc<DeliveryCounters>,
    /// 投递期过滤器运行配置；`enabled = false` 时不构造规则缓存，投递行为与接入前一致。
    pub filters: FiltersConfig,
    /// 自带域名（BYOD）配置；`enabled = false` 时所有 BYOD 端点返回 501。
    pub byod: ByodSettings,
    /// 启动期解析的默认过滤器归属账号；`None` 时从 auth 库解析：
    /// 取第一个未禁用的管理员账号，没有则回退 [`DEFAULT_FILTER_OWNER`]。
    ///
    /// **仅兼容旧装配与日志**：面板写入的规则归属由 web 层把登录身份透传给
    /// `FilterAdmin` 决定，见 [`filters`] 模块文档。
    pub filters_owner: Option<String>,
    /// 进程启动时间（`uptime_secs` 基准）。
    pub started_at: Ts,
}

impl AdminConfig {
    /// 从 `rustmail-core` 配置生成；审计路径使用生产默认值。
    pub fn from_core(cfg: &rustmail_core::Config, connections: Arc<ConnectionCounters>) -> Self {
        Self {
            auth_db: cfg.server.data_dir.join("rustmail.db"),
            auth: cfg.auth.clone(),
            admin_db: cfg.server.data_dir.join("admin.db"),
            maildir_base: cfg.server.maildir_base.clone(),
            spool_dir: cfg.server.spool_dir.clone(),
            audit_path: PathBuf::from(DEFAULT_AUDIT_PATH),
            domains: cfg.server.domains.clone(),
            primary_domain: None,
            dkim_selector: None,
            dkim_present: false,
            default_quota_mib: cfg.storage.quota_default_mib,
            quota_ttl_secs: 30,
            memory_soft_limit_bytes: cfg.memory.soft_limit_mib * 1024 * 1024,
            memory_hard_limit_bytes: cfg.memory.hard_limit_mib * 1024 * 1024,
            per_connection_bytes: cfg.limits.per_connection_memory_kib * 1024,
            connections,
            delivery: DeliveryCounters::new(),
            filters: FiltersConfig::default(),
            byod: byod_settings_from_core(cfg),
            filters_owner: None,
            started_at: Ts::now(),
        }
    }

    /// 所有组件打开成功后的装配结果。
    pub fn open(self) -> AdminResult<AdminBackends> {
        AdminBackends::open(self)
    }
}

/// `rustmail-core::config::ByodSection` + 内置域 → [`ByodSettings`]。
///
/// 内置域（`server.domains` 与 `server.hostname`）不允许用户认领；其余字段一一对应。
fn byod_settings_from_core(cfg: &rustmail_core::Config) -> ByodSettings {
    let mut reserved: Vec<String> = cfg.server.domains.clone();
    let hostname = cfg
        .server
        .hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !hostname.is_empty() && !reserved.iter().any(|domain| domain == &hostname) {
        reserved.push(hostname);
    }
    ByodSettings {
        enabled: cfg.byod.enabled,
        max_domains_per_user: cfg.byod.max_domains_per_user,
        verify_txt_prefix: cfg.byod.verify_txt_prefix.clone(),
        reserved_domains: reserved,
        ..ByodSettings::default()
    }
}

/// 启动期默认归属账号：显式配置优先；否则取 auth 库第一个启用的管理员账号，
/// 都没有时回退 [`DEFAULT_FILTER_OWNER`]。仅兼容旧装配/日志，不决定面板写入归属。
fn resolve_filters_owner(store: &UserStore, explicit: Option<&str>) -> String {
    if let Some(owner) = explicit.map(str::trim).filter(|owner| !owner.is_empty()) {
        return owner.to_string();
    }
    match store.list() {
        Ok(users) => users
            .into_iter()
            .find(|user| user.is_admin && !user.disabled)
            .map(|user| user.username)
            .unwrap_or_else(|| DEFAULT_FILTER_OWNER.to_string()),
        Err(err) => {
            tracing::warn!(error = %err, "读取账号列表失败，过滤器归属账号回退默认值");
            DEFAULT_FILTER_OWNER.to_string()
        }
    }
}

/// 6 个后端 + 二进制层可继续写入的计数器句柄。
#[derive(Clone)]
pub struct AdminBackends {
    users: Arc<UsersBackend>,
    routing: Arc<RoutingBackend>,
    queue: Arc<QueueBackend>,
    stats: Arc<StatsBackend>,
    audit: Arc<AuditLog>,
    filters: Arc<FilterStore>,
    /// 自带域名存储（`[byod] enabled = false` 时存在但所有操作返回 `Disabled`）。
    byod: Arc<ByodStore>,
    /// 投递期规则缓存（`filters.enabled = false` 时为 `None`）。
    filter_cache: Option<Arc<RuleCache>>,
    connections: Arc<ConnectionCounters>,
    delivery: Arc<DeliveryCounters>,
}

impl std::fmt::Debug for AdminBackends {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "AdminBackends { users, routing, queue, stats, audit, filters, byod, filter_cache }",
        )
    }
}

impl AdminBackends {
    /// 打开（必要时创建）全部数据源。
    ///
    /// # 阻塞
    ///
    /// 本函数是**启动期**的同步构造（打开 SQLite、建目录、初始化 schema），与
    /// `crate::App::build` 同层；运行期热路径（6 个 trait 方法）全部经
    /// `spawn_blocking`。不要在请求处理内调用它。
    pub fn open(config: AdminConfig) -> AdminResult<Self> {
        let store = UserStore::open_with(config.auth_db.clone(), &config.auth)?;
        let admin_db = AdminDb::open(config.admin_db.clone())?;
        let filters_owner = resolve_filters_owner(&store, config.filters_owner.as_deref());
        let quota = QuotaCache::new(
            config.maildir_base.clone(),
            Duration::from_secs(config.quota_ttl_secs),
        );
        let spool = Spool::new(config.spool_dir.clone());

        let routing = RoutingBackend::new(
            store.clone(),
            Arc::clone(&admin_db),
            RoutingConfig {
                domains: config.domains.clone(),
                primary: config.primary_domain.clone(),
                dkim_selector: config.dkim_selector.clone(),
                dkim_present: config.dkim_present,
            },
        );
        let byod = ByodStore::new(Arc::clone(&admin_db), config.byod.clone());
        let users = UsersBackend::new(
            store,
            Arc::clone(&admin_db),
            Arc::clone(&quota),
            config.default_quota_mib,
        )
        .with_byod(Arc::clone(&byod));
        let queue = QueueBackend::new(spool.clone());
        let stats = StatsBackend::new(
            spool,
            Arc::clone(&quota),
            Arc::clone(&config.connections),
            Arc::clone(&config.delivery),
            StatsConfig {
                started_at: config.started_at,
                memory_soft_limit_bytes: config.memory_soft_limit_bytes,
                memory_hard_limit_bytes: config.memory_hard_limit_bytes,
                per_connection_bytes: config.per_connection_bytes,
                sample_interval_secs: DEFAULT_SAMPLE_INTERVAL_SECS,
                history_capacity: DEFAULT_HISTORY_CAPACITY,
                disk_ttl: DEFAULT_DISK_TTL,
                disk_max_entries: DEFAULT_DISK_MAX_ENTRIES,
            },
        );
        let audit = AuditLog::new(config.audit_path.clone());
        // 过滤器规则缓存：关闭时完全不构造（投递管线不会拿到缓存）。
        let filter_cache = if config.filters.enabled {
            Some(build_rule_cache(Arc::clone(&admin_db), &config.filters))
        } else {
            None
        };
        let mut filters = FilterStore::new(admin_db).with_owner(filters_owner);
        if let Some(cache) = &filter_cache {
            filters = filters.with_cache(Arc::clone(cache));
        }

        Ok(Self {
            users: Arc::new(users),
            routing: Arc::new(routing),
            queue: Arc::new(queue),
            stats: Arc::new(stats),
            audit: Arc::new(audit),
            filters: Arc::new(filters),
            byod,
            filter_cache,
            connections: config.connections,
            delivery: config.delivery,
        })
    }

    /// 连接计数句柄（SMTP/IMAP/POP3 serve 循环共享）。
    pub fn connections(&self) -> &Arc<ConnectionCounters> {
        &self.connections
    }

    /// 投递计数句柄（投递 worker 共享）。
    pub fn delivery(&self) -> &Arc<DeliveryCounters> {
        &self.delivery
    }

    pub fn users(&self) -> &Arc<UsersBackend> {
        &self.users
    }

    pub fn routing(&self) -> &Arc<RoutingBackend> {
        &self.routing
    }

    pub fn queue(&self) -> &Arc<QueueBackend> {
        &self.queue
    }

    pub fn stats(&self) -> &Arc<StatsBackend> {
        &self.stats
    }

    pub fn audit(&self) -> &Arc<AuditLog> {
        &self.audit
    }

    pub fn filters(&self) -> &Arc<FilterStore> {
        &self.filters
    }

    /// 自带域名存储（BYOD 路由 / 签名 / web 自助共用同一个实例与缓存）。
    pub fn byod(&self) -> &Arc<ByodStore> {
        &self.byod
    }

    /// 投递期规则缓存（供 `DeliveryService::with_filters` 注入；关闭过滤器时为 `None`）。
    pub fn rule_cache(&self) -> Option<&Arc<RuleCache>> {
        self.filter_cache.as_ref()
    }

    /// 转成 web 层注入结构（各 `Arc<dyn Trait>`）。
    pub fn into_backends(self) -> Backends {
        Backends {
            users: self.users,
            routing: self.routing,
            queue: self.queue,
            stats: self.stats,
            audit: self.audit,
            filters: self.filters,
        }
    }

    /// 不消费 self 的 [`AdminBackends::into_backends`]。
    pub fn backends(&self) -> Backends {
        self.clone().into_backends()
    }
}

/// 一行装配：`AdminConfig → Backends`。
pub fn build(config: AdminConfig) -> AdminResult<Backends> {
    Ok(AdminBackends::open(config)?.into_backends())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustmail_core::AuthConfig;

    fn test_config(dir: &std::path::Path) -> AdminConfig {
        AdminConfig {
            auth_db: dir.join("rustmail.db"),
            auth: AuthConfig {
                argon2_memory_kib: 1024,
                argon2_iterations: 1,
                argon2_parallelism: 1,
                legacy_bcrypt: true,
                ..AuthConfig::default()
            },
            admin_db: dir.join("admin.db"),
            maildir_base: dir.join("mail"),
            spool_dir: dir.join("spool"),
            audit_path: dir.join("audit.jsonl"),
            domains: vec!["example.org".to_string()],
            primary_domain: None,
            dkim_selector: Some("default".to_string()),
            dkim_present: false,
            default_quota_mib: 512,
            quota_ttl_secs: 0,
            memory_soft_limit_bytes: 100 * 1024 * 1024,
            memory_hard_limit_bytes: 140 * 1024 * 1024,
            per_connection_bytes: 256 * 1024,
            connections: ConnectionCounters::new(),
            delivery: DeliveryCounters::new(),
            filters: FiltersConfig::default(),
            byod: ByodSettings::default(),
            filters_owner: None,
            started_at: Ts::now(),
        }
    }

    #[test]
    fn open_creates_all_data_sources() {
        let dir = tempfile::tempdir().unwrap();
        let admin = AdminBackends::open(test_config(dir.path())).unwrap();
        let backends = admin.clone().into_backends();
        assert!(dir.path().join("rustmail.db").exists());
        assert!(dir.path().join("admin.db").exists());
        // Backends 只需能构造；各 trait 的行为在集成测试里覆盖。
        let _ = backends;
        assert_eq!(admin.connections().snapshot().total, 0);
        assert_eq!(admin.delivery().stats().attempts_total, 0);
    }

    #[test]
    fn filters_owner_prefers_explicit_then_admin_user() {
        let dir = tempfile::tempdir().unwrap();
        let auth = AuthConfig {
            argon2_memory_kib: 1024,
            argon2_iterations: 1,
            argon2_parallelism: 1,
            legacy_bcrypt: true,
            ..AuthConfig::default()
        };
        let store = UserStore::open_with(dir.path().join("rustmail.db"), &auth).unwrap();
        assert_eq!(resolve_filters_owner(&store, Some("ops")), "ops");
        assert_eq!(
            resolve_filters_owner(&store, None),
            DEFAULT_FILTER_OWNER,
            "没有管理员账号时回退默认值"
        );
        store.create_user("root", "password-123").unwrap();
        store.set_admin("root", true).unwrap();
        assert_eq!(
            resolve_filters_owner(&store, None),
            "root",
            "默认取启用的管理员账号"
        );
        assert_eq!(
            resolve_filters_owner(&store, Some("  ")),
            "root",
            "显式空白值视为未配置"
        );
    }

    #[test]
    fn build_returns_backends_and_shares_counters() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path());
        let counters = Arc::clone(&config.connections);
        let backends = build(config).unwrap();
        counters.set_smtp(2, 3);
        // backends 内的 stats 使用的是同一个 Arc，这里通过 AdminBackends 拿不到，
        // 直接验证计数器的共享语义。
        assert_eq!(counters.snapshot().total, 5);
        let _ = backends;
    }
}
