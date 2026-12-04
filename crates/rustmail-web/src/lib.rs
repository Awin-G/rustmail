//! rustmail 管理 API 与内嵌前端（M4）。
//!
//! 本 crate 提供三样东西：
//!
//! 1. **REST 管理 API**（`/api/*`）：认证、用户、域名/别名、队列、统计、审计、
//!    过滤器、Prometheus 指标。契约见 `docs/architecture/web-api.md`（与本 crate 的
//!    [`backend::types`] 一一对应）。
//! 2. **内嵌前端**：`web/dist`（Svelte + Vite 构建产物）由 `build.rs` 复制到
//!    `$OUT_DIR`，再经 `include_dir!` 编译进二进制，运行时零外部文件、零 CDN
//!    （`docs/architecture/security.md` §4 的 CSP 要求）。
//! 3. **数据源抽象**：[`backend::Backends`] 注入 `UserAdmin` / `RoutingAdmin` /
//!    `QueueAdmin` / `StatsSource` / `AuditSource` / `FilterAdmin`，二进制层负责把各子系统
//!    适配成这些 trait；本 crate **不依赖** `rustmail-store` / `rustmail-smtp` 的内部实现。
//!
//! # 安全基线
//!
//! - 只应由二进制绑定到 `listen.admin`（`127.0.0.1`，`rustmail-core` 已强制校验回环）；
//! - 会话内存存储 + 滑动过期 + 上限淘汰；Cookie `HttpOnly; SameSite=Strict`，生产加 `Secure`；
//! - 状态变更必须带 `X-CSRF-Token`，并校验 `Origin` / `Sec-Fetch-Site`；
//! - 登录失败按 `(用户名, 客户端 IP)` 限速（默认 5 次/10 分钟 → 锁 15 分钟）；
//! - 严格 CSP（无 `unsafe-inline`、无外部源）+ `nosniff` + `DENY` 防嵌套；
//! - 请求体上限 64 KiB，所有列表分页有上限（默认 50 / 最大 200）。
//!
//! # 嵌入示例
//!
//! ```no_run
//! use std::sync::Arc;
//! use rustmail_web::{AppState, WebConfig, backend::mem::MemoryBackend, router};
//!
//! # async fn run() -> std::io::Result<()> {
//! let backend = Arc::new(MemoryBackend::demo());
//! let state = AppState::new(
//!     WebConfig {
//!         hostname: "mail.example.org".to_string(),
//!         cookie_secure: true,
//!         ..WebConfig::default()
//!     },
//!     rustmail_web::backend::Backends {
//!         users: backend.clone(),
//!         routing: backend.clone(),
//!         queue: backend.clone(),
//!         stats: backend.clone(),
//!         audit: backend.clone(),
//!         filters: backend,
//!     },
//! );
//! let app = router(state);
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:8443").await?;
//! axum::serve(
//!     listener,
//!     app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
//! )
//! .await
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod api;
pub mod backend;
pub mod error;
pub mod extract;
pub mod metrics;
pub mod middleware;
pub mod ratelimit;
pub mod reqctx;
pub mod session;
pub mod static_site;
pub mod timefmt;
pub mod util;

mod guard;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::get;
use tokio::net::TcpListener;

use crate::backend::{Backends, ByodAdmin, GlobalFilterAdmin, LoginNameAdmin, LoginResolver};
use crate::ratelimit::{AuthGate, IpAuthBucket, UnlimitedGate};
use crate::session::{LoginLimiter, SessionStore};

/// 版本号（编译期注入），用于 `/api/me`、`/api/health` 与 `rustmail_build_info` 指标。
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 对外邮件客户端参数（`/api/me/client-config` 与 `/api/me/dns-guide` 的数据源）。
///
/// 由二进制层从 `rustmail-core::Config` 转换：主机名取 `server.hostname`，端口取
/// `listen.{imaps,submission,submissions}`，域名取 `server.domains`，SPF 的服务器
/// IP 与 DKIM 公钥由二进制层在启动期解析/加载（**只放公钥**，私钥永不进本结构）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailClientConfig {
    /// 本机可用的收件域（配置顺序；`client-config.domains.selected` 取第一个）。
    pub domains: Vec<String>,
    /// IMAPS 端口（隐式 TLS）。
    pub imap_port: u16,
    /// Submission 端口（STARTTLS）。
    pub smtp_port: u16,
    /// Submissions 端口（隐式 TLS）。
    pub smtps_port: u16,
    /// 服务器公网 IPv4（SPF 记录用）；取不到时为 `None`（前端隐藏该行）。
    pub server_ip: Option<String>,
    /// DKIM selector（DNS 名 `<selector>._domainkey`）。
    pub dkim_selector: String,
    /// DKIM DNS TXT 里的公钥值（`v=DKIM1; k=rsa; p=...`）；未配置时为 `None`。
    pub dkim_public_key: Option<String>,
}

impl Default for MailClientConfig {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            imap_port: 993,
            smtp_port: 587,
            smtps_port: 465,
            server_ip: None,
            dkim_selector: "default".to_string(),
            dkim_public_key: None,
        }
    }
}

/// 管理面板运行参数（由二进制从 `rustmail-core` 配置转换）。
#[derive(Debug, Clone)]
pub struct WebConfig {
    /// 对外主机名（配置 `server.hostname`），显示在面板标题。
    pub hostname: String,
    /// 是否给会话 Cookie 加 `Secure`（生产经 TLS 反代时必须为 true）。
    pub cookie_secure: bool,
    /// 会话滑动过期时间。
    pub session_ttl: Duration,
    /// 会话数上限（超出先清过期、再淘汰最久未用）。
    pub max_sessions: usize,
    /// 登录失败阈值。
    pub login_max_failures: u32,
    /// 失败计数窗口。
    pub login_window: Duration,
    /// 触发阈值后的锁定时间。
    pub login_lockout: Duration,
    /// per-IP 认证令牌桶容量：单个来源 IP 在窗口内可以发起的认证尝试数上限
    /// （与用户名无关；桶空直接 429，见 [`ratelimit::IpAuthBucket`]）。
    pub login_ip_burst: u32,
    /// per-IP 令牌桶补充速率（每秒 token 数）；默认 0.5/s = 30 次/分钟。
    pub login_ip_refill_per_sec: f64,
    /// 认证并发闸门的排队上限：拿不到槽位时最多等这么久，超时返回 503
    /// `service_unavailable`（安全审计 A-1 / B-8）。
    pub auth_wait_timeout: Duration,
    /// 列表默认每页条数。
    pub default_per_page: u32,
    /// 列表最大每页条数。
    pub max_per_page: u32,
    /// 新建用户默认配额（MiB）。
    pub default_quota_mib: u64,
    /// 请求体上限（字节）。
    pub max_body_bytes: usize,
    /// 是否发送 HSTS 响应头（反代已做 TLS 时开启）。
    pub hsts: bool,
    /// 邮件客户端参数（`/api/me/client-config`、`/api/me/dns-guide`）。
    pub mail_client: MailClientConfig,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            hostname: "localhost".to_string(),
            cookie_secure: true,
            session_ttl: Duration::from_secs(12 * 60 * 60),
            max_sessions: 1024,
            login_max_failures: 5,
            login_window: Duration::from_secs(10 * 60),
            login_lockout: Duration::from_secs(15 * 60),
            // 20 次突发 + 30 次/分钟补充：正常登录（含多设备同时重试旧密码）足够用，
            // 而未知用户名的洪水在 20 次之后必须排队等 token，不再进入 argon2id。
            login_ip_burst: 20,
            login_ip_refill_per_sec: 0.5,
            auth_wait_timeout: Duration::from_secs(5),
            default_per_page: 50,
            max_per_page: 200,
            default_quota_mib: 1024,
            max_body_bytes: 64 * 1024,
            hsts: true,
            mail_client: MailClientConfig::default(),
        }
    }
}

/// axum 共享状态：配置 + 后端 + 会话 + 限速器。
#[derive(Clone)]
pub struct AppState {
    config: Arc<WebConfig>,
    backends: Backends,
    sessions: Arc<SessionStore>,
    limiter: Arc<LoginLimiter>,
    started_at: Instant,
    /// 额外 Prometheus 文本（由二进制层注入：SMTP/出站/MTA-STS 等非 web 指标）。
    extra_metrics: Option<Arc<dyn Fn() -> String + Send + Sync>>,
    /// 账号自助服务（附加登录名）。`None` = 未接线：`/api/me` 退回只显示主名，
    /// `/api/me/login-names*` 返回 `501 not_implemented`。
    login_names: Option<Arc<dyn LoginNameAdmin>>,
    /// 管理侧全局过滤器（`scope='global'`）。`None` = 未接线：
    /// `/api/admin/filters/global*` 返回 `501 not_implemented`。
    global_filters: Option<Arc<dyn GlobalFilterAdmin>>,
    /// 自带域名（BYOD）自助与审批。`None` = 未接线或 `[byod] enabled = false`：
    /// `/api/me/domains*` 与 `/api/admin/domains*` 返回 `501 not_implemented`。
    byod: Option<Arc<dyn ByodAdmin>>,
    /// 认证并发闸门（安全审计 A-1）：面板登录/改密的密码校验必须排队通过它。
    /// 默认 [`UnlimitedGate`]（嵌入式/单测）；生产由二进制层注入共享 `AuthLimiter`。
    auth_gate: Arc<dyn AuthGate>,
    /// per-IP 认证令牌桶（安全审计 A-1 / A-3）：与用户名无关，未知用户不能更便宜。
    ip_auth: Arc<IpAuthBucket>,
    /// 登录名 → 主名归一（安全审计 A-4）：限速键用归一后的主名，`@域` 变体不分裂。
    /// `None` = 未接线：退回"小写 + 去 `@域`"的本地部分。
    login_resolver: Option<Arc<dyn LoginResolver>>,
}

impl AppState {
    pub fn new(config: WebConfig, backends: Backends) -> Self {
        let sessions = Arc::new(SessionStore::new(config.session_ttl, config.max_sessions));
        let limiter = Arc::new(LoginLimiter::new(
            config.login_max_failures,
            config.login_window,
            config.login_lockout,
        ));
        let ip_auth = Arc::new(IpAuthBucket::new(
            config.login_ip_burst,
            config.login_ip_refill_per_sec,
        ));
        Self {
            config: Arc::new(config),
            backends,
            sessions,
            limiter,
            started_at: Instant::now(),
            extra_metrics: None,
            login_names: None,
            global_filters: None,
            byod: None,
            auth_gate: Arc::new(UnlimitedGate),
            ip_auth,
            login_resolver: None,
        }
    }

    /// 注入附加登录名后端（`/api/me/login-names`、`/api/me` 的 `login_names`）。
    pub fn with_login_names(mut self, backend: Arc<dyn LoginNameAdmin>) -> Self {
        self.login_names = Some(backend);
        self
    }

    /// 注入管理侧全局规则后端（`/api/admin/filters/global`）。
    pub fn with_global_filters(mut self, backend: Arc<dyn GlobalFilterAdmin>) -> Self {
        self.global_filters = Some(backend);
        self
    }

    /// 注入自带域名（BYOD）后端（`/api/me/domains*`、`/api/admin/domains*`）。
    pub fn with_byod(mut self, backend: Arc<dyn ByodAdmin>) -> Self {
        self.byod = Some(backend);
        self
    }

    /// 注入认证并发闸门（安全审计 A-1）。
    ///
    /// 生产必须注入（`crates/rustmail/src/app.rs` 用共享 `AuthLimiter` 构造）；不注入时
    /// 面板登录等于审计前的裸 `spawn_blocking`，只能用在小流量/嵌入式场景。
    pub fn with_auth_gate(mut self, gate: Arc<dyn AuthGate>) -> Self {
        self.auth_gate = gate;
        self
    }

    /// 注入登录名归一器（安全审计 A-4）。
    pub fn with_login_resolver(mut self, resolver: Arc<dyn LoginResolver>) -> Self {
        self.login_resolver = Some(resolver);
        self
    }

    /// 认证并发闸门。
    pub fn auth_gate(&self) -> &dyn AuthGate {
        self.auth_gate.as_ref()
    }

    /// per-IP 认证令牌桶。
    pub fn ip_auth(&self) -> &IpAuthBucket {
        &self.ip_auth
    }

    /// 把提交的用户名归一成限速键（A-4）。
    ///
    /// 顺序与认证层一致：主名 → 附加登录名 → `@` 前本地部分；全部未命中时用
    /// **本地部分**（`ghost@任意域` 与 `ghost` 同键），返回小写。
    pub async fn login_rate_key(&self, submitted: &str) -> String {
        let lowered = submitted.trim().to_ascii_lowercase();
        let local = local_part(&lowered);
        if let Some(resolver) = &self.login_resolver {
            for candidate in [lowered.as_str(), local] {
                if let Ok(Some(primary)) = resolver.resolve_primary(candidate).await {
                    return primary;
                }
            }
        }
        local.to_string()
    }

    /// 附加登录名后端（未接线时为 `None`）。
    pub fn login_names_backend(&self) -> Option<&dyn LoginNameAdmin> {
        self.login_names.as_deref()
    }

    /// 全局规则后端（未接线时为 `None`）。
    pub fn global_filters_backend(&self) -> Option<&dyn GlobalFilterAdmin> {
        self.global_filters.as_deref()
    }

    /// 自带域名后端（未接线或未启用时为 `None`）。
    pub fn byod_backend(&self) -> Option<&dyn ByodAdmin> {
        self.byod.as_deref()
    }

    /// 注入额外 Prometheus 文本（在 `/metrics` 末尾追加）。
    pub fn with_extra_metrics(mut self, provider: Arc<dyn Fn() -> String + Send + Sync>) -> Self {
        self.extra_metrics = Some(provider);
        self
    }

    /// 额外指标文本（无则为空串）。
    pub fn extra_metrics(&self) -> Option<&(dyn Fn() -> String + Send + Sync)> {
        self.extra_metrics.as_deref()
    }

    pub fn config(&self) -> &WebConfig {
        &self.config
    }

    pub fn backends(&self) -> &Backends {
        &self.backends
    }

    pub fn sessions(&self) -> &SessionStore {
        &self.sessions
    }

    pub fn limiter(&self) -> &LoginLimiter {
        &self.limiter
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// 当前时间范围对应的分页参数。
    pub fn paging(&self, page: Option<u32>, per_page: Option<u32>) -> backend::Paging {
        backend::resolve_paging(
            page,
            per_page,
            self.config.default_per_page,
            self.config.max_per_page,
        )
    }
}

/// 小写登录名里 `@` 之前的本地部分（与认证层 `authenticate` 的候选顺序一致）。
fn local_part(lowered: &str) -> &str {
    match lowered.split_once('@') {
        Some((local, _)) if !local.is_empty() => local,
        _ => lowered,
    }
}

/// 构造完整应用：`/api/*` + `/metrics` + 内嵌静态前端（SPA fallback）。
pub fn router(state: AppState) -> Router {
    let hsts = state.config.hsts;
    let max_body_bytes = state.config.max_body_bytes;
    Router::new()
        .nest("/api", api::router(&state))
        .route("/metrics", get(api::stats::metrics))
        .fallback(get(static_site::serve))
        .layer(axum::middleware::from_fn(move |req, next| {
            middleware::security_headers(hsts, req, next)
        }))
        .layer(axum::middleware::from_fn(reqctx::attach))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .with_state(state)
}

/// 绑定地址并启动管理 API（带 ConnectInfo，用于真实客户端 IP）。
pub async fn serve(state: AppState, addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_listener(state, listener, std::future::pending::<()>()).await
}

/// 在已绑定的监听器上服务；`shutdown` 完成后优雅退出（等待在途请求结束）。
pub async fn serve_listener<F>(
    state: AppState,
    listener: TcpListener,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let app = router(state);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
