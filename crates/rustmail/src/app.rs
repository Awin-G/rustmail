//! 应用装配：把各 crate 的协议实现接到真实监听器上。
//!
//! 端口与 TLS 归属见 `docs/architecture/adr/0001-tls-termination-in-process.md`：
//! - 25/587：明文 + STARTTLS（rustls 就地升级）
//! - 465/993：隐式 TLS（accept 后先握手）
//! - 管理 API：`127.0.0.1:8443`，由 nginx 反代

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use tokio::net::TcpListener;
use tokio::sync::watch;

use rustmail_auth::{AuthOutcome, UserStore};
use rustmail_imap::session::{ServerConfig as ImapConfig, Shutdown as ImapShutdown, SpillBudget};
use rustmail_smtp::config::{PortRole, SessionConfig as SmtpSessionConfig, TlsStatus};
use rustmail_smtp::delivery::{
    AuthVerifier, DeliveryConfig, DeliveryService, DomainLookup, DomainRecord, DomainStatus,
    UserLookup, UserRecord,
};
use rustmail_smtp::mailauth::{ByodDkimKey, ByodDkimKeys};
use rustmail_smtp::serve::{self as smtp_serve, ServeLimits, ServeStats, Shutdown as SmtpShutdown};
use rustmail_web::backend::{ByodAdmin, ByodDnsContext, ByodDomain, ByodError, ByodStatus};

use crate::tls::Tls;

#[path = "auth_limiter.rs"]
mod auth_limiter;
#[cfg(test)]
#[path = "byod_tests.rs"]
mod byod_tests;
#[cfg(test)]
#[path = "identity_tests.rs"]
mod identity_tests;
#[path = "tls_adapters.rs"]
mod tls_adapters;

use auth_limiter::{AuthLimiter, PanelAuthGate};
use tls_adapters::{ImapUpgrader, ImplicitTlsListener, Pop3TlsAcceptor, SmtpUpgrader};

/// 全局装配结果（监听器句柄，测试与优雅退出共用）。
pub struct App {
    tls: Arc<Tls>,
    pub accounts: Arc<Accounts>,
    pub delivery: Arc<DeliveryService>,
    pub registry: Arc<rustmail_store::StoreRegistry>,
    pub admin: rustmail_admin::AdminBackends,
    mta_sts_cfg: rustmail_mailauth::mta_sts::MtaStsConfig,
    mta_sts_path: std::path::PathBuf,
    pub outbound: Arc<rustmail_smtp::outbound::OutboundWorker>,
    pub sts: Arc<rustmail_smtp::outbound::mta_sts::StsCache>,
    admin_connections: Arc<rustmail_admin::ConnectionCounters>,
    /// 邮件认证 DNS 解析器（BYOD 域名验证复用同一实例，带缓存）。
    mailauth_dns: Arc<dyn rustmail_smtp::mailauth::DnsResolver>,
    pub smtp_shutdown: SmtpShutdown,
    pub stop_tx: watch::Sender<bool>,
    /// `/api/me/client-config` 与 `/api/me/dns-guide` 的静态部分（端口/域名/DKIM 公钥）。
    /// 服务器公网 IP 在 [`App::run`] 里异步解析后补齐。
    mail_client: rustmail_web::MailClientConfig,
}

impl App {
    /// 构造全部依赖（不做绑定端口，便于测试先构造后监听）。
    pub fn build(cfg: &rustmail_core::Config) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&cfg.server.data_dir)
            .with_context(|| format!("创建数据目录失败: {}", cfg.server.data_dir.display()))?;
        std::fs::create_dir_all(&cfg.server.spool_dir)
            .with_context(|| format!("创建 spool 目录失败: {}", cfg.server.spool_dir.display()))?;
        // IMAP 外置字面量的专用落盘目录（安全审计 B-2 接线）：默认 `<data_dir>/spill`，
        // 不与系统 `/tmp` 抢空间；全局字节预算由 `limits.spill_budget_mib` 控制。
        let spill_dir = cfg.spill_dir();
        std::fs::create_dir_all(&spill_dir)
            .with_context(|| format!("创建 spill 目录失败: {}", spill_dir.display()))?;
        std::fs::create_dir_all(&cfg.server.maildir_base).with_context(|| {
            format!(
                "创建 Maildir 根目录失败: {}",
                cfg.server.maildir_base.display()
            )
        })?;

        let tls = Arc::new(
            Tls::load(&cfg.tls.cert, &cfg.tls.key, Vec::new()).context("加载 TLS 证书失败")?,
        );

        // 管理后端**先于**投递服务构造：BYOD（自带域名）的域名存储同时喂给
        // SMTP 路由（RCPT / MAIL FROM）、出站 DKIM 动态密钥与 web 自助接口。
        let admin_connections = rustmail_admin::ConnectionCounters::new();
        let filters_cfg = filters_config(&cfg.filters);
        let mut admin_cfg =
            rustmail_admin::AdminConfig::from_core(cfg, Arc::clone(&admin_connections));
        admin_cfg.filters = filters_cfg.clone();
        let admin = rustmail_admin::AdminBackends::open(admin_cfg).context("初始化管理后端失败")?;
        let byod_store = Arc::clone(admin.byod());
        // 只有配置显式打开时才接线：关闭时 SMTP 路由/签名/web 端点行为与接入前一致。
        let byod_enabled = cfg.byod.enabled && byod_store.enabled();
        tracing::info!(
            enabled = byod_enabled,
            max_domains_per_user = byod_store.max_domains_per_user(),
            verify_txt_prefix = byod_store.verify_txt_prefix(),
            "自带域名（BYOD）初始化完成"
        );
        if byod_enabled && !cfg.mailauth.enabled {
            // 没有 MailAuth 就没有出站签名：自有域邮件会以未签名状态发出，
            // 对端 DMARC 可能判 fail（功能可用，但可投递性差）。
            tracing::warn!(
                "[byod] 已启用但 [mailauth] 未启用：自有域名出站邮件不会做 DKIM 签名，建议同时打开 [mailauth]"
            );
        }

        let mut accounts = Accounts::new(
            cfg.server.data_dir.join("rustmail.db"),
            &cfg.auth,
            cfg.server.domains.clone(),
        )?;
        if byod_enabled {
            accounts = accounts.with_byod(Arc::clone(&byod_store));
        }
        let accounts = Arc::new(accounts);

        // 进程内**唯一**的存储注册表（安全审计 C-1）：IMAP/POP3 会话、入站投递、
        // 出站本域投递必须共用这一个实例。修复前三个组件各自 `StoreRegistry::new`，
        // 每把 `write_lock` 互不相干 → `RENAME INBOX` 与投递 APPEND 的竞态跨实例仍然
        // 存在（已 ack 的邮件对 IMAP 不可读，6h 后 `recover()` 换新 UID 补录）。
        let store_options = build_store_options(cfg);
        let registry = Arc::new(rustmail_store::StoreRegistry::new(
            cfg.server.maildir_base.clone(),
            store_options.clone(),
        ));

        let delivery_cfg = DeliveryConfig::new(
            cfg.server.hostname.clone(),
            cfg.server.domains.clone(),
            cfg.server.maildir_base.clone(),
            cfg.server.spool_dir.clone(),
        )
        .with_max_message_size(cfg.limits.max_message_size)
        .with_store_options(build_store_options(cfg))
        .with_relay_authenticated(false)
        // 安全审计 M-8：spool（出站队列 + DATA 临时文件）磁盘上限（MiB → 字节）。
        .with_max_spool_bytes(cfg.limits.max_spool_mib.saturating_mul(1024 * 1024))
        // 安全审计 M-3：25 端口每 IP 未知收件人探测窗口/阈值。
        .with_rcpt_probe(
            cfg.limits.rcpt_probe_threshold,
            cfg.limits.rcpt_probe_window_secs,
        );

        // 邮件认证（SPF/DKIM/DMARC + 出站签名）：配置未启用时不读密钥、不查 DNS
        let mailauth_resolver: Arc<dyn rustmail_smtp::mailauth::DnsResolver> = Arc::new(
            rustmail_smtp::mailauth::HickoryResolver::system(
                rustmail_smtp::mailauth::ResolverSettings {
                    timeout: std::time::Duration::from_millis(cfg.mailauth.dns_timeout_ms),
                    ..Default::default()
                },
            )
            .context("初始化邮件认证 DNS 解析器失败")?,
        );
        let mut mailauth = rustmail_smtp::mailauth::MailAuth::open(
            rustmail_smtp::mailauth::MailAuthSettings::from(&cfg.mailauth),
            Arc::clone(&mailauth_resolver),
        )
        .context("初始化邮件认证失败")?;
        if byod_enabled {
            // 自有域名：出站签名按 `d=` 域从 `admin.db` 动态取该域独立私钥
            // （`docs/architecture/byod.md` §5；静态 `[mailauth.dkim_keys]` 仍优先）。
            mailauth = mailauth.with_dynamic_keys(Arc::new(ByodDkimSource {
                store: Arc::clone(&byod_store),
            }));
        }
        let mailauth = Arc::new(mailauth);
        let mut delivery = DeliveryService::open(delivery_cfg, accounts.clone(), accounts.clone())
            .context("初始化投递服务失败")?
            // 入站投递与 IMAP/POP3 共用同一个注册表 → 同一把 per-user 写锁（C-1）。
            .with_stores(Arc::clone(&registry))
            .with_mailauth(Arc::clone(&mailauth));
        if byod_enabled {
            delivery = delivery.with_domains(Arc::new(ByodRouting {
                store: Arc::clone(&byod_store),
            }));
        }

        // 出站队列 worker（MX 投递 + 重试 + 退信）
        let dns: Arc<dyn rustmail_smtp::outbound::DnsResolver> = Arc::new(
            rustmail_smtp::outbound::HickoryDnsResolver::system()
                .context("初始化 DNS 解析器失败")?,
        );
        let outbound_tls = rustmail_smtp::outbound::tls::client_config(
            rustmail_smtp::outbound::tls::TlsTrust::System,
        )
        .context("初始化出站 TLS 失败")?;
        let client_cfg =
            rustmail_smtp::outbound::ClientConfig::new(cfg.server.hostname.clone(), outbound_tls);
        // 出站 MTA-STS：TXT + HTTPS 拉策略，enforce 下不降级明文（RFC 8461）
        let sts_resolver = Arc::new(
            rustmail_smtp::outbound::mta_sts::StsResolver::with_system_roots(Arc::clone(&dns))
                .context("初始化 MTA-STS 解析器失败")?,
        );
        let sts = Arc::new(rustmail_smtp::outbound::mta_sts::StsCache::new(
            sts_resolver,
            Arc::new(rustmail_smtp::outbound::SystemClock),
        ));
        let mut deps = rustmail_smtp::outbound::OutboundDeps::new(dns, client_cfg);
        deps.mta_sts = sts.clone();
        // 出站本域短路同样用进程级单例（C-1：否则又是一把独立的写锁）。
        deps.local = Arc::new(rustmail_smtp::outbound::StoreLocalDelivery::with_stores(
            Arc::clone(&registry),
        ));
        let mut outbound_cfg = rustmail_smtp::outbound::OutboundConfig::new(
            cfg.server.hostname.clone(),
            cfg.server.spool_dir.clone(),
        )
        .with_local_domains(cfg.server.domains.clone());
        outbound_cfg.max_queue_items = cfg.queue.max_queue_items;
        outbound_cfg.delayed_notify_after_secs =
            i64::try_from(cfg.queue.delayed_notify_after_secs).unwrap_or(i64::MAX);
        outbound_cfg.delayed_notify_max_per_message = cfg.queue.delayed_notify_max_per_message;
        outbound_cfg.attempt_offsets = cfg
            .queue
            .retry_intervals_secs
            .iter()
            .map(|s| *s as i64)
            .collect();
        let outbound = Arc::new(
            rustmail_smtp::outbound::OutboundWorker::open(outbound_cfg, deps)
                .context("初始化出站队列失败")?,
        );

        // MTA-STS 策略发布：写白名单路径：写白名单路径，nginx 在 https://mta-sts.<domain>/.well-known/ 提供
        let mta_sts_cfg = rustmail_mailauth::mta_sts::MtaStsConfig {
            enabled: cfg.mta_sts.enabled,
            mode: cfg.mta_sts.mode.clone(),
            max_age: cfg.mta_sts.max_age,
            rua: cfg.mta_sts.rua.clone(),
            mx: cfg.mta_sts.mx.clone(),
        };
        let mta_sts_path = cfg.server.data_dir.join("mta-sts").join("mta-sts.txt");
        if let Some(published) = crate::mtasts::publish(&mta_sts_cfg, &mta_sts_path)? {
            tracing::info!(
                id = %published.id,
                path = %published.path.display(),
                "MTA-STS 策略已生成（_mta-sts TXT 的 id 用此值）"
            );
        }

        if let Some(cache) = admin.rule_cache() {
            tracing::info!(
                owner = admin.filters().owner(),
                timeout_ms = filters_cfg.timeout_ms,
                max_body_scan_bytes = filters_cfg.max_body_scan_bytes,
                "投递期过滤器已启用（规则来自 admin.db.filters）"
            );
            delivery = delivery.with_filters(Arc::clone(cache), filters_cfg);
        } else {
            tracing::info!("投递期过滤器未启用（filters.enabled = false）");
        }
        // 入站拒收通知（`docs/architecture/notifications.md`）：`enabled = false` 时零成本。
        delivery = delivery.with_notify(notify_config(&cfg.notify));
        tracing::info!(
            enabled = delivery.has_notify(),
            hostname = %cfg.server.hostname,
            max_per_hour = cfg.notify.max_per_hour,
            cooldown_secs = cfg.notify.cooldown_secs,
            notify_admin = cfg.notify.notify_admin,
            "入站拒收通知初始化完成（绕过过滤器直投 INBOX，失败不影响 SMTP 应答）"
        );
        let delivery = Arc::new(delivery);

        let (stop_tx, _) = watch::channel(false);
        Ok(Self {
            tls,
            accounts,
            delivery,
            registry,
            admin,
            mta_sts_cfg,
            mta_sts_path,
            outbound,
            sts,
            admin_connections,
            mailauth_dns: mailauth_resolver,
            smtp_shutdown: SmtpShutdown::new(),
            stop_tx,
            mail_client: build_mail_client_config(cfg),
        })
    }

    /// 重新生成 MTA-STS 策略文件（SIGHUP）；内容不变时字节与 id 不变。
    pub fn republish_mta_sts(&self) -> anyhow::Result<Option<String>> {
        let published = crate::mtasts::publish(&self.mta_sts_cfg, &self.mta_sts_path)?;
        Ok(published.map(|p| p.id))
    }

    /// SIGHUP 时重载证书（ADR-0001）。
    pub fn reload_tls(&self) -> anyhow::Result<()> {
        self.tls.reload()
    }

    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.stop_tx.subscribe()
    }

    /// 触发全站优雅关闭。
    pub fn shutdown(&self) {
        self.smtp_shutdown.trigger();
        let _ = self.stop_tx.send(true);
    }

    /// 启动全部监听器，直到收到关闭信号。
    pub async fn run(self: Arc<Self>, cfg: &rustmail_core::Config) -> anyhow::Result<()> {
        let limits = ServeLimits {
            max_connections: cfg.limits.max_connections,
            max_connections_per_ip: cfg.limits.max_connections_per_ip,
            shutdown_grace: Duration::from_secs(30),
        };
        let stats = Arc::new(ServeStats::default());

        let mut tasks: Vec<tokio::task::JoinHandle<anyhow::Result<()>>> = Vec::new();

        // ---- 25 入站 ----
        for (role, addr, tls_status, starttls) in [
            (PortRole::Mta, cfg.listen.smtp, TlsStatus::Plaintext, true),
            (
                PortRole::Submission,
                cfg.listen.submission,
                TlsStatus::Plaintext,
                true,
            ),
        ] {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("绑定 {addr} 失败"))?;
            let session_cfg = Arc::new(smtp_session_config(cfg, role, tls_status, starttls));
            let delivery = Arc::clone(&self.delivery);
            let acceptor = tokio_rustls::TlsAcceptor::from(self.tls.server_config());
            let shutdown = self.smtp_shutdown.clone();
            let stats = Arc::clone(&stats);
            let limits = limits.clone();
            tasks.push(tokio::spawn(async move {
                let report = smtp_serve::serve(
                    listener,
                    session_cfg,
                    limits,
                    move || {
                        (
                            delivery.handler(),
                            SmtpUpgrader {
                                acceptor: acceptor.clone(),
                            },
                        )
                    },
                    shutdown,
                    stats,
                )
                .await;
                tracing::info!(
                    ?role,
                    ?addr,
                    accepted = report.stats.accepted,
                    "SMTP 监听器退出"
                );
                Ok(())
            }));
        }

        // ---- 465 隐式 TLS ----
        {
            let listener = TcpListener::bind(cfg.listen.submissions)
                .await
                .with_context(|| format!("绑定 {} 失败", cfg.listen.submissions))?;
            let session_cfg = Arc::new(smtp_session_config(
                cfg,
                PortRole::Submissions,
                TlsStatus::TerminatedUpstream,
                false,
            ));
            let delivery = Arc::clone(&self.delivery);
            let acceptor = tokio_rustls::TlsAcceptor::from(self.tls.server_config());
            let shutdown = self.smtp_shutdown.clone();
            let stats = Arc::clone(&stats);
            let limits = limits.clone();
            tasks.push(tokio::spawn(async move {
                let report = smtp_serve::serve(
                    ImplicitTlsListener {
                        listener,
                        acceptor: acceptor.clone(),
                    },
                    session_cfg,
                    limits,
                    move || {
                        (
                            delivery.handler(),
                            SmtpUpgrader {
                                acceptor: acceptor.clone(),
                            },
                        )
                    },
                    shutdown,
                    stats,
                )
                .await;
                tracing::info!(
                    port = 465,
                    accepted = report.stats.accepted,
                    "SMTP 隐式 TLS 监听器退出"
                );
                Ok(())
            }));
        }

        // ---- 993 IMAPS ----
        {
            let listener = TcpListener::bind(cfg.listen.imaps)
                .await
                .with_context(|| format!("绑定 {} 失败", cfg.listen.imaps))?;
            let acceptor = tokio_rustls::TlsAcceptor::from(self.tls.server_config());
            let ctx = self.imap_context(cfg);
            let shutdown = Arc::new(ImapShutdown::new());
            let stop = self.subscribe();
            let max_conns = cfg.limits.max_connections;
            let max_conns_per_ip = cfg.limits.max_connections_per_ip;
            tasks.push(tokio::spawn(async move {
                serve_imaps(
                    listener,
                    acceptor,
                    ctx,
                    shutdown,
                    stop,
                    max_conns,
                    max_conns_per_ip,
                )
                .await
            }));
        }

        // ---- 995 POP3S（隐式 TLS） ----
        {
            let listener = TcpListener::bind(cfg.listen.pop3s)
                .await
                .with_context(|| format!("绑定 {} 失败", cfg.listen.pop3s))?;
            let pop3_cfg = Arc::new(rustmail_pop3::ServerConfig {
                server_name: cfg.server.hostname.clone(),
                max_connections: cfg.limits.max_connections,
                max_connections_per_ip: cfg.limits.max_connections_per_ip,
                idle_timeout: Duration::from_secs(cfg.limits.idle_timeout_secs),
                auth_delay: Duration::from_millis(250),
                ..Default::default()
            });
            let ctx = rustmail_pop3::ConnectionContext::new(
                pop3_cfg,
                Arc::clone(&self.registry),
                self.accounts.clone(),
            );
            let acceptor = Arc::new(Pop3TlsAcceptor {
                acceptor: tokio_rustls::TlsAcceptor::from(self.tls.server_config()),
            });
            let stop = self.subscribe();
            tasks.push(tokio::spawn(async move {
                let server = rustmail_pop3::Server::new(ctx);
                server
                    .run_implicit_tls(listener, stop, acceptor)
                    .await
                    .context("POP3S 服务异常退出")?;
                tracing::info!(port = 995, "POP3S 监听器退出");
                Ok(())
            }));
        }

        // ---- 管理 API（nginx 反代；仅回环） ----
        {
            // /metrics 追加非 web 指标：出站队列/MTA-STS（二进制层注入）
            let extra_metrics: Arc<dyn Fn() -> String + Send + Sync> = {
                let outbound = Arc::clone(&self.outbound);
                let sts = Arc::clone(&self.sts);
                let delivery = Arc::clone(&self.delivery);
                Arc::new(move || {
                    let mut text = String::new();
                    text.push_str(&outbound.metrics().render_prometheus());
                    text.push_str(&sts.metrics().render_prometheus());
                    // 入站拒收通知（`notify_total` / `notify_suppressed_total`）
                    text.push_str(&delivery.notify_metrics().render_prometheus());
                    text
                })
            };
            // 服务器公网 IP：SPF 记录（`/api/me/dns-guide` 与 BYOD 的 DNS 记录模板共用）。
            let server_ip = resolve_server_ip(cfg).await;
            let mut state = rustmail_web::AppState::new(
                rustmail_web::WebConfig {
                    hostname: cfg.server.hostname.clone(),
                    cookie_secure: true,
                    default_quota_mib: cfg.storage.quota_default_mib,
                    mail_client: rustmail_web::MailClientConfig {
                        server_ip: server_ip.clone(),
                        ..self.mail_client.clone()
                    },
                    ..Default::default()
                },
                self.admin.backends(),
            )
            .with_extra_metrics(extra_metrics)
            // 面板认证并发闸门（安全审计 A-1）：容量与协议侧 `AuthLimiter` 一致（2），
            // 队列超时 5 s，超出返回 503。协议 2 + 面板 2 = 最多 4 个并发 argon2id
            // （≈76 MiB 工作集），在 `MemoryMax=200M` 下留足余量。
            .with_auth_gate(Arc::new(PanelAuthGate::new(PANEL_AUTH_CONCURRENCY)))
            // 账号自助：附加登录名（与 SMTP/IMAP 认证共用 auth 库的 login_names 表）。
            .with_login_names(Arc::new(LoginNamesService {
                store: self.accounts.user_store(),
            }))
            // 登录名归一（安全审计 A-4）：面板限速键用主名，`@域`/附加登录名不分裂。
            .with_login_resolver(Arc::new(LoginNamesService {
                store: self.accounts.user_store(),
            }))
            // 管理侧全局规则：直接复用管理后端的 FilterStore 固有全局方法。
            .with_global_filters(Arc::new(GlobalFiltersService(Arc::clone(
                self.admin.filters(),
            ))));
            // 自带域名（BYOD）：用户自助 + 管理员审批；`[byod] enabled = false` 时不接线，
            // 端点统一 501（`docs/architecture/byod.md` §4）。
            if let Some(byod) = self.byod_backend(cfg, server_ip) {
                state = state.with_byod(byod);
            }
            let app = rustmail_web::router(state);
            let listener = TcpListener::bind(cfg.listen.admin)
                .await
                .with_context(|| format!("绑定管理 API {} 失败", cfg.listen.admin))?;
            let mut stop = self.subscribe();
            tasks.push(tokio::spawn(async move {
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move {
                    let _ = stop.changed().await;
                })
                .await
                .context("管理 API 服务异常退出")?;
                Ok(())
            }));
        }

        // 出站队列 worker
        {
            let worker = Arc::clone(&self.outbound);
            let shutdown = self.smtp_shutdown.clone();
            tasks.push(tokio::spawn(async move {
                worker.run(shutdown).await;
                tracing::info!("出站队列 worker 退出");
                Ok(())
            }));
        }

        // 崩溃恢复 + 周期校准：后台执行（大邮箱在 HDD 上校准可能数秒到数分钟，不能阻塞监听器启动；
        // Store 的 write_lock 保证与投递并发安全）。首轮 = 启动恢复，之后每 6h。
        //
        // **首轮 recover 之前**先做一次默认邮箱补建：从旧库导入的账号只搬了邮件，没走
        // `create_user` 的初始化路径，因此可能缺 Sent/Drafts/Trash/Junk/Archive（客户端据此
        // 识别"已发送/垃圾箱"，缺 `\Junk` 时垃圾邮件分类也会失效）。先补目录再 recover，
        // 补出来的邮箱在同一轮里就被纳入索引校准，一次启动内收敛；补建幂等，已存在的邮箱
        // 只读不写，绝不改动已有邮件/UID/UIDVALIDITY。补建是阻塞 IO（mkdir + SQLite），
        // 走 spawn_blocking，不占 tokio worker。
        {
            let registry = Arc::clone(&self.registry);
            let accounts = Arc::clone(&self.accounts);
            let mut stop = self.subscribe();
            tasks.push(tokio::spawn(async move {
                let bootstrap_registry = Arc::clone(&registry);
                let bootstrap_accounts = Arc::clone(&accounts);
                let bootstrap = tokio::task::spawn_blocking(move || {
                    let users = bootstrap_accounts.usernames()?;
                    Ok::<_, anyhow::Error>(bootstrap_registry.ensure_default_mailboxes(&users))
                })
                .await;
                match bootstrap {
                    Ok(Ok(reports)) => {
                        for (user, result) in reports {
                            match result {
                                Ok(report) if report.is_noop() => {
                                    tracing::debug!(user = %user, "默认邮箱已齐全，无需补建");
                                }
                                Ok(report) => tracing::info!(
                                    user = %user,
                                    created = ?report.created().collect::<Vec<_>>(),
                                    special_use_filled = ?report.special_use_filled().collect::<Vec<_>>(),
                                    "已补建默认邮箱"
                                ),
                                Err(error) => {
                                    tracing::warn!(user = %user, error = %error, "补建默认邮箱失败")
                                }
                            }
                        }
                    }
                    Ok(Err(error)) => {
                        tracing::warn!(error = %error, "枚举账号失败，跳过默认邮箱补建")
                    }
                    Err(error) => tracing::warn!(error = %error, "默认邮箱补建任务异常退出"),
                }
                let mut ticker = tokio::time::interval(Duration::from_secs(6 * 3600));
                // 首轮立即执行 = 启动期崩溃恢复；随后每 6h 一次（外部改动也能收敛）
                loop {
                    tokio::select! {
                        _ = stop.changed() => break,
                        _ = ticker.tick() => {
                            let Ok(names) = accounts.usernames() else { continue };
                            for name in names {
                                let Ok(store) = registry.get(&name) else { continue };
                                let started = std::time::Instant::now();
                                match store.recover() {
                                    Ok(reports) => {
                                        let dirty: usize = reports
                                            .iter()
                                            .filter(|(_, report)| report.is_dirty())
                                            .count();
                                        if dirty > 0 {
                                            tracing::info!(
                                                user = %name, mailboxes = dirty,
                                                elapsed_ms = started.elapsed().as_millis() as u64,
                                                "校准：已修复索引与磁盘差异"
                                            );
                                        }
                                    }
                                    Err(e) => tracing::warn!(user = %name, error = %e, "校准失败"),
                                }
                            }
                        }
                    }
                }
                Ok(())
            }));
        }

        // 出站 MTA-STS 后台刷新（默认 1h，有界）
        {
            let sts = Arc::clone(&self.sts);
            let shutdown = self.smtp_shutdown.clone();
            tasks.push(tokio::spawn(async move {
                sts.run_refresh(shutdown).await;
                tracing::info!("MTA-STS 策略刷新任务退出");
                Ok(())
            }));
        }

        // 统计采样：把进程内连接数写进管理后端（面板图表用）
        {
            let connections = Arc::clone(&self.admin_connections);
            let mut stop = self.subscribe();
            tasks.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(5));
                loop {
                    tokio::select! {
                        _ = stop.changed() => break,
                        _ = ticker.tick() => {
                            let imap = crate::metrics::conn_gauge().get().max(0) as u32;
                            connections.set_smtp(0, 0);
                            connections.set_imap(imap);
                            connections.set_pop3(0);
                        }
                    }
                }
                Ok(())
            }));
        }

        tracing::info!(
            smtp = %cfg.listen.smtp,
            submission = %cfg.listen.submission,
            submissions = %cfg.listen.submissions,
            imaps = %cfg.listen.imaps,
            admin = %cfg.listen.admin,
            "全部监听器已启动"
        );

        for task in tasks {
            match task.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(e) => bail!("监听器任务异常: {e}"),
            }
        }
        Ok(())
    }

    fn imap_context(&self, cfg: &rustmail_core::Config) -> rustmail_imap::serve::ConnectionContext {
        let registry = Arc::clone(&self.registry);
        let imap_cfg = Arc::new(imap_server_config(cfg));
        let acceptor = tokio_rustls::TlsAcceptor::from(self.tls.server_config());
        rustmail_imap::serve::ConnectionContext::new(imap_cfg, registry, self.accounts.clone())
            .with_tls(Arc::new(ImapUpgrader { acceptor }))
    }
}

/// `[limits]` / `[server]` → IMAP 会话配置（安全审计接线：批次一遗留两项）。
///
/// - `limits.per_connection_memory_kib`：单连接解析内存预算的执行点。IMAP 会话用
///   [`rustmail_imap::limits::Limits::for_connection`] 推导内联字面量上限
///   （`ServerConfig::parser_config`），并在读命令时做一次硬预算检查。
/// - `limits.spill_budget_mib` / `limits.spill_dir`：跨连接共享的外置字面量磁盘租约池
///   （默认 512 MiB / `<data_dir>/spill`，安全审计 B-2）。之前只有结构体默认值，
///   配置改了也不生效。
fn imap_server_config(cfg: &rustmail_core::Config) -> ImapConfig {
    ImapConfig {
        server_name: cfg.server.hostname.clone(),
        // 应用只监听 993 隐式 TLS（`serve_imaps` 用 `serve_secure_connection`，会话初始
        // `tls_active=true`，`LOGIN`/`AUTHENTICATE` 不受本开关限制，CAPABILITY 也不含
        // `STARTTLS`/`LOGINDISABLED`）；把明文登录关掉，防止未来误接明文监听器时默认
        // 允许明文口令（安全审计 M-1）。
        allow_plaintext_login: false,
        max_connections: cfg.limits.max_connections,
        max_connections_per_ip: cfg.limits.max_connections_per_ip,
        idle_timeout: Duration::from_secs(cfg.limits.idle_timeout_secs),
        append_limit: cfg.limits.max_message_size,
        per_connection_memory_kib: cfg.limits.per_connection_memory_kib,
        spill_budget: Arc::new(SpillBudget::new(cfg.spill_budget_bytes())),
        spill_dir: Some(cfg.spill_dir()),
        ..Default::default()
    }
}

fn smtp_session_config(
    cfg: &rustmail_core::Config,
    role: PortRole,
    tls: TlsStatus,
    starttls: bool,
) -> SmtpSessionConfig {
    let mut sc = SmtpSessionConfig::new(cfg.server.hostname.clone(), role)
        .with_tls(tls)
        .with_starttls(starttls)
        .with_total_timeout(Duration::from_secs(3600));
    sc.max_message_size = cfg.limits.max_message_size;
    sc.max_recipients = cfg.limits.max_recipients;
    sc.read_timeout = Duration::from_secs(cfg.limits.read_timeout_secs);
    sc
}

/// `rustmail-core` 的 `[filters]` 段 → 投递期过滤器运行配置（字段同名一一对应）。
///
/// 不在 `rustmail-filters` 里实现 `From<&rustmail_core::config::FiltersSection>`，因为该 crate
/// 刻意不依赖 `rustmail-core`（引擎可独立测试/复用）。
fn filters_config(section: &rustmail_core::config::FiltersSection) -> rustmail_smtp::FiltersConfig {
    rustmail_smtp::FiltersConfig {
        enabled: section.enabled,
        max_body_scan_bytes: section.max_body_scan_bytes,
        timeout_ms: section.timeout_ms,
        max_cached_users: section.max_cached_users,
        max_rules: section.max_rules,
        max_regex_programs: section.max_regex_programs,
    }
}

/// `rustmail-core` 的 `[notify]` 段 → 投递管线运行配置（字段同名一一对应）。
///
/// 与 [`filters_config`] 同理：`rustmail-smtp` 不依赖 `rustmail-core` 的配置形态，
/// 由二进制层做一次显式映射。
fn notify_config(section: &rustmail_core::config::NotifyConfig) -> rustmail_smtp::NotifyConfig {
    rustmail_smtp::NotifyConfig {
        enabled: section.enabled,
        max_per_hour: section.max_per_hour,
        cooldown_secs: section.cooldown_secs,
        notify_admin: section.notify_admin,
        notify_temp_failures: section.notify_temp_failures,
        admin_account: section.admin_account.clone(),
    }
}

/// 由 core 配置构造存储选项（含 fsync 策略）。
///
/// 进程内单例注册表（IMAP/POP3 + 入站投递 + 出站本域投递共用）与
/// `rustmail user repair-mailboxes` CLI 共用同一套映射，避免参数漂移。
/// 把配置映射成存储层参数（服务装配与 `rustmail user repair-mailboxes` 共用）。
pub(crate) fn build_store_options(cfg: &rustmail_core::Config) -> rustmail_store::StoreOptions {
    let policy = if cfg.storage.fsync_policy.eq_ignore_ascii_case("batched") {
        rustmail_store::FsyncPolicy::Batched {
            max_batch: cfg.storage.fsync_max_batch.max(1),
            max_delay: std::time::Duration::from_millis(cfg.storage.fsync_max_delay_ms.max(1)),
        }
    } else {
        rustmail_store::FsyncPolicy::Always
    };
    rustmail_store::StoreOptions {
        quota_limit: cfg.storage.quota_default_mib * 1024 * 1024,
        max_message_size: cfg.limits.max_message_size,
        host: cfg.server.hostname.clone(),
        fsync_policy: policy,
        ..Default::default()
    }
}

/// 面板认证并发槽位数（`/api/login`、`/api/me/password`）。
///
/// 与 [`Accounts`] 的 `AuthLimiter::new(2)` 保持一致：两套闸门各自最多 2 个并发
/// argon2id，合计 4 × 19 MiB ≈ 76 MiB 工作集（安全审计 A-1 建议 1–2）。
pub(crate) const PANEL_AUTH_CONCURRENCY: usize = 2;

/// 账号后端：同时实现 SMTP 与 IMAP 的认证注入点。
///
/// 阻塞语义：SMTP/IMAP 层已在 `spawn_blocking` 中调用；argon2（每 19MiB）必须限流，
/// 因此这里用信号量把并发校验压到 ≤4（见 memory-budget.md）。
pub struct Accounts {
    store: Arc<UserStore>,
    limiter: Arc<AuthLimiter>,
    /// 本地域列表：别名/catch-all 需要「完整地址」才能解析（同一账号多域共用）。
    domains: Vec<String>,
    /// 自带域名存储（`[byod] enabled = false` 时为 `None`）：给 `MAIL FROM` 授权提供
    /// 该账号**已生效**的自有域地址（`docs/architecture/byod.md` §3.4）。
    byod: Option<Arc<rustmail_admin::ByodStore>>,
}

impl Accounts {
    pub fn new(
        db_path: impl Into<std::path::PathBuf>,
        auth: &rustmail_core::AuthConfig,
        domains: Vec<String>,
    ) -> anyhow::Result<Self> {
        let store = UserStore::open_with(db_path, auth).context("打开用户库失败")?;
        Ok(Self {
            store: Arc::new(store),
            limiter: Arc::new(AuthLimiter::new(2)),
            domains,
            byod: None,
        })
    }

    /// 接线自带域名存储（只影响 `MAIL FROM` 授权，不影响认证）。
    pub fn with_byod(mut self, store: Arc<rustmail_admin::ByodStore>) -> Self {
        self.byod = Some(store);
        self
    }

    /// 账号记录（含该账号**已生效**的自有域发件地址）。
    ///
    /// 自有域名读失败按 `451` 处理（`LookupError::Internal`）：宁可临时拒绝，也不要把
    /// "有自有域"的账号静默降级成只能从内置域发信。
    fn user_record(&self, username: &str) -> Result<UserRecord, rustmail_smtp::LookupError> {
        let mut record = UserRecord::new(username);
        let Some(byod) = &self.byod else {
            return Ok(record);
        };
        match byod.active_domains_for(username) {
            Ok(domains) => {
                for domain in domains {
                    record = record.with_byod_sender(format!("{username}@{domain}"));
                }
                Ok(record)
            }
            Err(err) => {
                tracing::warn!(user = %username, error = %err, "读取账号自有域名失败");
                Err(rustmail_smtp::LookupError::Internal)
            }
        }
    }

    /// 所有账号名（启动期崩溃恢复用）。
    pub fn usernames(&self) -> anyhow::Result<Vec<String>> {
        let users = self.store.list().context("枚举账号失败")?;
        Ok(users.into_iter().map(|u| u.username).collect())
    }

    /// 阻塞；供 SMTP `AuthVerifier` 使用。
    fn check(&self, user: &str, password: &str) -> Result<(), rustmail_smtp::AuthError> {
        // 安全审计 B-8：排队超时/队列满按**临时失败**（454 5.7.0）返回，
        // 不再无条件 `Condvar::wait` 挂死阻塞线程。
        let _lease = self
            .limiter
            .acquire()
            .map_err(|_| rustmail_smtp::AuthError::TemporarilyUnavailable)?;
        match self.store.authenticate(user, password) {
            Ok(AuthOutcome::Ok { .. }) => Ok(()),
            // 旧密码：账号级已按"不计失败、不锁号"处理；这里把结论单独透传，
            // 让 SMTP 会话层打另一条日志（fail2ban 不匹配），线上应答仍是 535。
            Ok(AuthOutcome::StalePassword) => Err(rustmail_smtp::AuthError::StalePassword),
            Ok(
                AuthOutcome::BadCredentials | AuthOutcome::Locked { .. } | AuthOutcome::Disabled,
            ) => Err(rustmail_smtp::AuthError::InvalidCredentials),
            Err(e) => {
                tracing::warn!(error = %e, "认证后端错误");
                Err(rustmail_smtp::AuthError::TemporarilyUnavailable)
            }
        }
    }
}

impl rustmail_auth::Authenticator for Accounts {
    fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> rustmail_auth::Result<rustmail_auth::AuthOutcome> {
        // 安全审计 B-8：POP3 的注入接口没有"临时不可用"结论，用可重试的后端错误
        // （会话层回 `-ERR`，客户端稍后重试）而不是无限等待。
        let _lease = self.limiter.acquire().map_err(|_| {
            rustmail_auth::AuthError::Database("认证限流排队超时（认证繁忙，请稍后重试）".into())
        })?;
        self.store.authenticate(username, password)
    }
}

impl UserLookup for Accounts {
    fn lookup(&self, local_part: &str) -> Result<Option<UserRecord>, rustmail_smtp::LookupError> {
        // 1. 直投：local_part 就是账号名（多域共用同一账号，D19）
        match self.store.find(local_part) {
            Ok(Some(user)) if !user.disabled => return self.user_record(&user.username).map(Some),
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "用户查询失败");
                return Err(rustmail_smtp::LookupError::Internal);
            }
        }
        // 2. 附加登录名：`新名@域` 也投递到主名 INBOX（不建独立 Maildir、不改邮箱路径）
        match self.store.resolve_login(local_part) {
            Ok(Some(primary)) => match self.store.find(&primary) {
                Ok(Some(user)) if !user.disabled => {
                    tracing::debug!(
                        login = local_part,
                        user = %user.username,
                        "登录名命中，投递到主名 INBOX"
                    );
                    return self.user_record(&user.username).map(Some);
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "登录名对应账号查询失败");
                    return Err(rustmail_smtp::LookupError::Internal);
                }
            },
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e, "登录名解析失败");
                return Err(rustmail_smtp::LookupError::Internal);
            }
        }
        // 3. 别名 / 域级 catch-all：需要完整地址，按配置域逐个解析
        use rustmail_auth::AddressResolution;
        for domain in &self.domains {
            let address = format!("{local_part}@{domain}");
            match self.store.resolve(&address) {
                Ok(
                    AddressResolution::Alias {
                        target_user,
                        forward_to,
                    }
                    | AddressResolution::CatchAll {
                        target_user,
                        forward_to,
                    },
                ) => {
                    if forward_to.is_some() {
                        // 外转目标由队列 worker 处理；本层先保证本地投递到 target_user
                        tracing::debug!(address = %address, "别名带外转目标，按本地投递处理");
                    }
                    match self.store.find(&target_user) {
                        Ok(Some(user)) if !user.disabled => {
                            return self.user_record(&user.username).map(Some);
                        }
                        Ok(_) => continue,
                        Err(e) => {
                            tracing::warn!(error = %e, "别名目标查询失败");
                            return Err(rustmail_smtp::LookupError::Internal);
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "别名解析失败");
                    return Err(rustmail_smtp::LookupError::Internal);
                }
            }
        }
        Ok(None)
    }
}

impl AuthVerifier for Accounts {
    fn verify(&self, user: &str, password: &str) -> Result<(), rustmail_smtp::AuthError> {
        self.check(user, password)
    }
}

impl rustmail_imap::Authenticator for Accounts {
    fn authenticate(
        &self,
        credentials: rustmail_imap::auth::Credentials<'_>,
    ) -> Result<rustmail_imap::AuthIdentity, rustmail_imap::auth::AuthError> {
        let user = std::str::from_utf8(credentials.user)
            .map_err(|_| rustmail_imap::auth::AuthError::Rejected)?;
        let password = std::str::from_utf8(credentials.password)
            .map_err(|_| rustmail_imap::auth::AuthError::Rejected)?;
        // 安全审计 B-8：排队超时 → `NO [UNAVAILABLE]`（可重试），不挂死。
        let _lease = self.limiter.acquire().map_err(|_| {
            rustmail_imap::auth::AuthError::Unavailable("认证限流排队超时".to_string())
        })?;
        match self.store.authenticate(user, password) {
            // 身份必须用库里的规范用户名：客户端可能用 `user@domain` 登录，
            // 直接拿原始输入去 `registry.get()` 会创建 `user@domain` 错位目录
            // （收件箱看起来是空的，真实邮件在 `user` 下）。
            Ok(AuthOutcome::Ok { username, .. }) => Ok(rustmail_imap::AuthIdentity { username }),
            // 旧密码：线上应答与普通失败逐字节一致（NO [AUTHENTICATIONFAILED]），
            // 只在会话层换成另一条日志 message，避免 fail2ban 封客户端 IP。
            Ok(AuthOutcome::StalePassword) => Err(rustmail_imap::auth::AuthError::StalePassword),
            Ok(
                AuthOutcome::BadCredentials | AuthOutcome::Locked { .. } | AuthOutcome::Disabled,
            ) => Err(rustmail_imap::auth::AuthError::Rejected),
            Err(e) => {
                tracing::warn!(error = %e, "IMAP 认证后端错误");
                Err(rustmail_imap::auth::AuthError::Unavailable(
                    "认证后端错误".to_string(),
                ))
            }
        }
    }
}

/// 993 IMAPS：隐式 TLS 后进入 IMAP 会话循环。
async fn serve_imaps(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    ctx: rustmail_imap::serve::ConnectionContext,
    shutdown: Arc<ImapShutdown>,
    mut stop: watch::Receiver<bool>,
    max_connections: usize,
    max_connections_per_ip: usize,
) -> anyhow::Result<()> {
    let sem = Arc::new(tokio::sync::Semaphore::new(max_connections.max(1)));
    // 安全审计 M-2：每来源 IP 连接上限（在 TLS 握手前计数；permit 随连接 task
    // 生命周期释放，握手失败/panic/abort 都会归还）。隐式 TLS 端口在握手前不能
    // 明文发送 `* BYE`，超限时直接干净关闭 TCP。
    let per_ip = Arc::new(rustmail_imap::serve::PerIpLimiter::new(
        max_connections_per_ip,
    ));
    let mut tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            accepted = listener.accept() => {
                let (stream, peer) = accepted.context("IMAP accept 失败")?;
                let Some(ip_permit) = per_ip.try_acquire(peer.ip()) else {
                    tracing::warn!(
                        ?peer,
                        ip = %peer.ip(),
                        limit = per_ip.limit(),
                        "IMAP 单 IP 连接数达上限，拒绝（993 隐式 TLS 握手前关闭）"
                    );
                    drop(stream);
                    continue;
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    tracing::warn!(?peer, "IMAP 连接数达上限，拒绝");
                    drop(ip_permit);
                    drop(stream);
                    continue;
                };
                let acceptor = acceptor.clone();
                let ctx = ctx.clone();
                let shutdown = Arc::clone(&shutdown);
                let conns = crate::metrics::conn_gauge();
                conns.inc();
                tasks.spawn(async move {
                    // 先声明 per-IP、后声明全局：Drop 逆序，先还全局名额、再还 per-IP，
                    // 避免"已占 per-IP 却因全局名额未还而被全局拒绝"的极短窗口。
                    let _ip_permit = ip_permit;
                    let _permit = permit;
                    match acceptor.accept(stream).await {
                        Ok(tls) => {
                            let peer_label = peer.ip().to_string();
                            // 993 隐式 TLS：会话初始即 `tls_active=true`（安全审计 M-1：
                            // 不宣告/不接受 STARTTLS，也不进入二层 TLS）。
                            if let Err(e) = rustmail_imap::serve::serve_secure_connection(
                                Box::new(tls),
                                ctx,
                                peer_label,
                                shutdown,
                            )
                            .await
                            {
                                tracing::debug!(?peer, error = %e, "IMAP 连接结束");
                            }
                        }
                        Err(e) => tracing::debug!(?peer, error = %e, "IMAPS 握手失败"),
                    }
                    conns.dec();
                });
            }
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(e)) = joined {
                    tracing::warn!(error = %e, "IMAP 连接任务 panic");
                }
            }
        }
    }
    shutdown.trigger();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !tasks.is_empty() {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            tasks.abort_all();
            break;
        }
        if tokio::time::timeout(remain, tasks.join_next())
            .await
            .is_err()
        {
            tasks.abort_all();
            break;
        }
    }
    tracing::info!("IMAPS 监听器退出");
    Ok(())
}

// ---------------------------------------------------------------------------
// 管理面板「管理员控制台 + 用户自助」的二进制接线
// ---------------------------------------------------------------------------

impl Accounts {
    /// 认证库句柄（与 SMTP/IMAP 认证共用同一份 `rustmail.db`）。
    ///
    /// `/api/me/login-names` 直接操作 `login_names` 表：与登录/投递看到的是同一份数据，
    /// 新增/删除立即对 SMTP/IMAP/POP3 生效。
    pub fn user_store(&self) -> Arc<UserStore> {
        Arc::clone(&self.store)
    }
}

#[async_trait::async_trait]
impl rustmail_web::backend::LoginResolver for LoginNamesService {
    async fn resolve_primary(
        &self,
        login: &str,
    ) -> Result<Option<String>, rustmail_web::backend::BackendError> {
        let store = Arc::clone(&self.store);
        let login = login.to_string();
        tokio::task::spawn_blocking(move || store.resolve_login(&login))
            .await
            .map_err(|e| {
                rustmail_web::backend::BackendError::Internal(format!("登录名归一任务异常: {e}"))
            })?
            .map_err(|e| {
                rustmail_web::backend::BackendError::Internal(format!("登录名归一失败: {e}"))
            })
    }
}

/// 从配置汇总 `/api/me/client-config` 的静态部分（端口/域名/DKIM 公钥）。
///
/// 私钥只在启动期读一次并立刻导出 DNS TXT 公钥；[`rustmail_web::MailClientConfig`]
/// 里只有公钥，**没有**私钥材料（`docs/architecture/security.md` §1）。
fn build_mail_client_config(cfg: &rustmail_core::Config) -> rustmail_web::MailClientConfig {
    let (dkim_selector, dkim_public_key) = dkim_dns_public_key(&cfg.mailauth);
    rustmail_web::MailClientConfig {
        domains: cfg.server.domains.clone(),
        imap_port: cfg.listen.imaps.port(),
        smtp_port: cfg.listen.submission.port(),
        smtps_port: cfg.listen.submissions.port(),
        // 由 `run()` 在异步上下文里解析后补齐（监听地址通常是 0.0.0.0）。
        server_ip: None,
        dkim_selector,
        dkim_public_key,
    }
}

/// 第一把 DKIM 私钥 → DNS TXT 公钥（`v=DKIM1; k=rsa; p=...`）。
///
/// 失败只记 warn 并返回 `None`：`/api/me/dns-guide` 的 DKIM 行 value 变 null，前端
/// 隐藏该行；不能让面板启动或请求因为一把坏密钥而失败。
fn dkim_dns_public_key(
    mailauth: &rustmail_core::config::MailAuthConfig,
) -> (String, Option<String>) {
    let selector = mailauth
        .dkim_keys
        .first()
        .map(|key| key.selector.clone())
        .unwrap_or_else(|| "default".to_string());
    if !mailauth.enabled {
        return (selector, None);
    }
    let Some(key) = mailauth.dkim_keys.first() else {
        return (selector, None);
    };
    match rustmail_mailauth::dkim_keys::load_private_key(&key.private_key_path) {
        Ok(private) => match private.dns_txt_record() {
            Ok(public) => (selector, Some(public)),
            Err(err) => {
                tracing::warn!(
                    domain = %key.domain,
                    selector = %key.selector,
                    error = %err,
                    "DKIM 公钥导出失败，dns-guide 的 DKIM 行返回 null"
                );
                (selector, None)
            }
        },
        Err(err) => {
            tracing::warn!(
                path = %key.private_key_path.display(),
                error = %err,
                "DKIM 私钥加载失败，dns-guide 的 DKIM 行返回 null"
            );
            (selector, None)
        }
    }
}

/// 服务器公网 IP（SPF 的 `ip4:`）：优先取绑定的具体监听地址，否则解析 `server.hostname`。
///
/// 生产 `listen.*` 都是 `0.0.0.0`，因此实际走 DNS；2 秒超时，取不到返回 `None`
/// （SPF 行 value 为 null，前端隐藏）。只接受非回环/非未指定/非组播的 IPv4。
async fn resolve_server_ip(cfg: &rustmail_core::Config) -> Option<String> {
    for addr in [
        cfg.listen.smtp,
        cfg.listen.submission,
        cfg.listen.submissions,
        cfg.listen.imaps,
        cfg.listen.pop3s,
    ] {
        let ip = addr.ip();
        if is_public_ip(ip) {
            return Some(ip.to_string());
        }
    }
    let host = cfg.server.hostname.clone();
    let lookup = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((host.as_str(), 0)),
    )
    .await;
    match lookup {
        Ok(Ok(addrs)) => addrs
            .map(|addr| addr.ip())
            .find(|ip| matches!(ip, std::net::IpAddr::V4(_)) && is_public_ip(*ip))
            .map(|ip| ip.to_string()),
        Ok(Err(err)) => {
            tracing::debug!(host = %host, error = %err, "解析主机名失败，SPF 记录返回 null");
            None
        }
        Err(_) => {
            tracing::debug!(host = %host, "解析主机名超时（2s），SPF 记录返回 null");
            None
        }
    }
}

fn is_public_ip(ip: std::net::IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()
}

/// `/api/me/login-names` 的后端适配：直接调用认证库的登录名表。
struct LoginNamesService {
    store: Arc<UserStore>,
}

#[async_trait::async_trait]
impl rustmail_web::backend::LoginNameAdmin for LoginNamesService {
    async fn list_login_names(
        &self,
        primary_username: &str,
    ) -> Result<Vec<String>, rustmail_web::backend::LoginNameError> {
        let store = Arc::clone(&self.store);
        let primary = primary_username.to_string();
        tokio::task::spawn_blocking(move || store.list_login_names(&primary))
            .await
            .map_err(|err| {
                rustmail_web::backend::LoginNameError::Internal(format!("任务异常: {err}"))
            })?
            .map_err(|err| map_auth_error(&err))
    }

    async fn add_login_name(
        &self,
        primary_username: &str,
        name: &str,
    ) -> Result<(), rustmail_web::backend::LoginNameError> {
        let store = Arc::clone(&self.store);
        let primary = primary_username.to_string();
        let name = name.to_string();
        tokio::task::spawn_blocking(move || store.add_login_name(&primary, &name))
            .await
            .map_err(|err| {
                rustmail_web::backend::LoginNameError::Internal(format!("任务异常: {err}"))
            })?
            .map_err(map_login_name_error)
    }

    async fn remove_login_name(
        &self,
        primary_username: &str,
        name: &str,
    ) -> Result<(), rustmail_web::backend::LoginNameError> {
        let store = Arc::clone(&self.store);
        let primary = primary_username.to_string();
        let name = name.to_string();
        tokio::task::spawn_blocking(move || store.remove_login_name(&primary, &name))
            .await
            .map_err(|err| {
                rustmail_web::backend::LoginNameError::Internal(format!("任务异常: {err}"))
            })?
            .map_err(map_login_name_error)
    }

    fn max_login_names(&self) -> u32 {
        self.store.max_login_names()
    }
}

/// 认证库错误 → web 层登录名错误。
fn map_login_name_error(
    err: rustmail_auth::LoginNameError,
) -> rustmail_web::backend::LoginNameError {
    use rustmail_auth::LoginNameError as Auth;
    use rustmail_web::backend::LoginNameError as Web;
    match err {
        Auth::Exists(name) => Web::Exists(name),
        Auth::Limit { max } => Web::Limit { max },
        Auth::PrimaryNotRemovable(name) => Web::PrimaryNotRemovable(name),
        Auth::NotFound(name) => Web::NotFound(name),
        Auth::UserNotFound(name) => Web::UserNotFound(name),
        Auth::Invalid(err) => Web::Invalid(err.to_string()),
        Auth::Auth(err) => map_auth_error(&err),
    }
}

/// `rustmail_auth::AuthError` → web 层登录名错误（只暴露语义，不泄露内部细节）。
fn map_auth_error(err: &rustmail_auth::AuthError) -> rustmail_web::backend::LoginNameError {
    use rustmail_auth::AuthError as Auth;
    use rustmail_web::backend::LoginNameError as Web;
    match err {
        Auth::UserNotFound(name) => Web::UserNotFound(name.clone()),
        Auth::Username(err) => Web::Invalid(err.to_string()),
        other => Web::Internal(other.to_string()),
    }
}

/// `/api/admin/filters/global` 的后端适配：复用管理库 `FilterStore` 的全局方法。
struct GlobalFiltersService(Arc<rustmail_admin::FilterStore>);

#[async_trait::async_trait]
impl rustmail_web::backend::GlobalFilterAdmin for GlobalFiltersService {
    async fn list_global_filters(
        &self,
        paging: rustmail_web::backend::Paging,
    ) -> Result<
        rustmail_web::backend::Page<rustmail_web::backend::Filter>,
        rustmail_web::backend::BackendError,
    > {
        self.0.list_global_filters(paging).await
    }

    async fn create_global_filter(
        &self,
        req: rustmail_web::backend::NewFilter,
    ) -> Result<rustmail_web::backend::Filter, rustmail_web::backend::BackendError> {
        self.0.create_global_filter(req).await
    }

    async fn update_global_filter(
        &self,
        id: &str,
        patch: rustmail_web::backend::FilterPatch,
    ) -> Result<rustmail_web::backend::Filter, rustmail_web::backend::BackendError> {
        self.0.update_global_filter(id, patch).await
    }

    async fn delete_global_filter(
        &self,
        id: &str,
    ) -> Result<(), rustmail_web::backend::BackendError> {
        self.0.delete_global_filter(id).await
    }
}

// ---------------------------------------------------------------------------
// 自带域名（BYOD）：web 自助 / 管理员审批 / SMTP 路由 / 出站 DKIM
// ---------------------------------------------------------------------------

impl App {
    /// 构造 `/api/me/domains*`、`/api/admin/domains*` 的后端。
    ///
    /// `[byod] enabled = false`（或存储自身关闭）时返回 `None`，端点统一 `501`
    /// （`docs/architecture/byod.md` §4.1）。
    fn byod_backend(
        &self,
        cfg: &rustmail_core::Config,
        server_ip: Option<String>,
    ) -> Option<Arc<dyn ByodAdmin>> {
        let store = self.admin.byod();
        if !cfg.byod.enabled || !store.enabled() {
            return None;
        }
        Some(Arc::new(ByodApi {
            dns: ByodDnsContext {
                mx_host: cfg.server.hostname.clone(),
                spf_ip: server_ip,
                selector: rustmail_admin::BYOD_DKIM_SELECTOR.to_string(),
                verify_prefix: store.verify_txt_prefix().to_string(),
            },
            resolver: Arc::clone(&self.mailauth_dns),
            mailauth: self.delivery.mailauth().cloned(),
            store: Arc::clone(store),
        }))
    }
}

/// BYOD 后端的阻塞桥：SQLite / RSA 密钥生成一律进 `spawn_blocking`（`AGENTS.md` §3）。
async fn byod_blocking<T, F>(job: F) -> Result<T, ByodError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ByodError> + Send + 'static,
{
    tokio::task::spawn_blocking(job)
        .await
        .map_err(|join| ByodError::Internal(format!("阻塞任务失败: {join}")))?
}

/// `/api/me/domains*` 与 `/api/admin/domains*` 的实现。
///
/// - 数据来自 [`rustmail_admin::ByodStore`]（管理库 `user_domains`）；
/// - TXT 校验走与 SPF/DKIM 同一个 [`rustmail_smtp::mailauth::DnsResolver`]（异步、带缓存）；
/// - 返回给前端的只有公钥与 DNS 记录，**私钥不出这个进程**
///   （`docs/architecture/byod.md` §5）。
struct ByodApi {
    store: Arc<rustmail_admin::ByodStore>,
    resolver: Arc<dyn rustmail_smtp::mailauth::DnsResolver>,
    dns: ByodDnsContext,
    /// 删除/重新提交域名后清掉旧的动态签名器缓存，避免用旧私钥签名。
    mailauth: Option<Arc<rustmail_smtp::mailauth::MailAuth>>,
}

impl ByodApi {
    /// 存储行 → HTTP 契约（补上 DNS 记录模板与验证记录名）。
    fn payload(&self, row: rustmail_admin::StoredDomain) -> ByodDomain {
        let created_at = row.created_ts();
        let updated_at = row.updated_ts();
        let verify_name = format!("{}.{}", self.dns.verify_prefix, row.domain);
        let dns = rustmail_web::backend::byod_dns_records(
            &row.domain,
            &row.verify_token,
            &row.dkim_public_b64,
            &self.dns,
        );
        ByodDomain {
            id: row.id,
            domain: row.domain,
            username: row.user,
            status: row.status,
            reject_reason: row.reject_reason,
            verify_name,
            verify_token: row.verify_token,
            verified: ByodDomain::verified_for(row.status),
            dns,
            created_at,
            updated_at,
        }
    }

    fn invalidate_signer(&self, domain: &str) {
        if let Some(mailauth) = &self.mailauth {
            mailauth.invalidate_dynamic(domain);
        }
    }
}

#[async_trait::async_trait]
impl ByodAdmin for ByodApi {
    async fn list_domains(&self, actor: &str) -> Result<Vec<ByodDomain>, ByodError> {
        let store = Arc::clone(&self.store);
        let actor = actor.to_string();
        let rows = byod_blocking(move || store.list_for_user(&actor)).await?;
        Ok(rows.into_iter().map(|row| self.payload(row)).collect())
    }

    async fn add_domain(&self, actor: &str, domain: &str) -> Result<ByodDomain, ByodError> {
        let store = Arc::clone(&self.store);
        let actor = actor.to_string();
        let raw = domain.to_string();
        let row = byod_blocking(move || store.add(&actor, &raw)).await?;
        // 同名域可能刚被删除又重提：旧私钥缓存必须作废。
        self.invalidate_signer(&row.domain);
        Ok(self.payload(row))
    }

    async fn verify_domain(&self, actor: &str, id: &str) -> Result<ByodDomain, ByodError> {
        let store = Arc::clone(&self.store);
        let actor_owned = actor.to_string();
        let id_owned = id.to_string();
        let record =
            byod_blocking(move || store.pending_verify_record(&actor_owned, &id_owned)).await?;
        let name = format!("{}.{}", self.dns.verify_prefix, record.domain);
        let expected = record.verify_token.trim().to_string();

        let txts = match self.resolver.lookup_txt(&name).await {
            Ok(txts) => txts,
            Err(err) if err.is_temporary() => {
                return Err(ByodError::VerifyFailed(format!(
                    "DNS 查询临时失败（{err}），请稍后重试"
                )));
            }
            Err(err) => {
                return Err(ByodError::VerifyFailed(format!(
                    "{name} 查询失败（{err}）：请确认已添加 TXT 记录且 DNS 已生效"
                )));
            }
        };
        if txts.is_empty() {
            return Err(ByodError::VerifyFailed(format!(
                "{name} 没有 TXT 记录：请先添加值为 {expected} 的 TXT 记录"
            )));
        }
        let matched = txts.iter().any(|txt| {
            let value = txt.to_lossy_string();
            value.trim().trim_matches('"').trim() == expected
        });
        if !matched {
            let actual: Vec<String> = txts
                .iter()
                .take(3)
                .map(|txt| summarize_dns_value(&txt.to_lossy_string(), 120))
                .collect();
            return Err(ByodError::VerifyFailed(format!(
                "TXT 值不匹配：{name} 期望 {expected}，实际 {actual:?}（DNS 缓存最长 300 秒，可稍后重试）"
            )));
        }

        let store = Arc::clone(&self.store);
        let actor_owned = actor.to_string();
        let id_owned = id.to_string();
        let row = byod_blocking(move || store.mark_verified(&actor_owned, &id_owned)).await?;
        tracing::info!(
            event = "byod_domain_verified",
            domain = %row.domain,
            user = %row.user,
            "自有域名 TXT 校验通过，等待管理员审批"
        );
        Ok(self.payload(row))
    }

    async fn delete_domain(&self, actor: &str, id: &str) -> Result<(), ByodError> {
        let store = Arc::clone(&self.store);
        let actor_owned = actor.to_string();
        let id_owned = id.to_string();
        let row = byod_blocking(move || store.get_for_user(&actor_owned, &id_owned)).await?;
        let store = Arc::clone(&self.store);
        let actor_owned = actor.to_string();
        let id_owned = id.to_string();
        byod_blocking(move || store.delete_for_user(&actor_owned, &id_owned)).await?;
        self.invalidate_signer(&row.domain);
        Ok(())
    }

    async fn list_pending_approval(&self) -> Result<Vec<ByodDomain>, ByodError> {
        let store = Arc::clone(&self.store);
        let rows = byod_blocking(move || store.list_pending_approval()).await?;
        Ok(rows.into_iter().map(|row| self.payload(row)).collect())
    }

    async fn approve_domain(&self, _admin: &str, id: &str) -> Result<ByodDomain, ByodError> {
        let store = Arc::clone(&self.store);
        let id_owned = id.to_string();
        let row = byod_blocking(move || store.approve(&id_owned)).await?;
        tracing::info!(
            event = "byod_domain_approved",
            domain = %row.domain,
            user = %row.user,
            "自有域名已生效（可收信/发信）"
        );
        Ok(self.payload(row))
    }

    async fn reject_domain(
        &self,
        _admin: &str,
        id: &str,
        reason: &str,
    ) -> Result<ByodDomain, ByodError> {
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(ByodError::InvalidDomain("驳回原因不能为空".to_string()));
        }
        let store = Arc::clone(&self.store);
        let id_owned = id.to_string();
        let reason_owned = reason.to_string();
        let row = byod_blocking(move || store.reject(&id_owned, &reason_owned)).await?;
        tracing::info!(
            event = "byod_domain_rejected",
            domain = %row.domain,
            user = %row.user,
            "自有域名被驳回"
        );
        Ok(self.payload(row))
    }

    fn max_domains_per_user(&self) -> u32 {
        self.store.max_domains_per_user()
    }

    fn verify_txt_prefix(&self) -> &str {
        self.store.verify_txt_prefix()
    }
}

/// SMTP `RCPT` 的自有域名路由（[`rustmail_smtp::DomainLookup`] 适配）。
struct ByodRouting {
    store: Arc<rustmail_admin::ByodStore>,
}

impl DomainLookup for ByodRouting {
    fn lookup(&self, domain: &str) -> Result<Option<DomainRecord>, rustmail_smtp::LookupError> {
        match self.store.routing(domain) {
            Ok(Some(route)) => Ok(Some(DomainRecord {
                user: route.user,
                status: smtp_domain_status(route.status),
            })),
            Ok(None) => Ok(None),
            Err(err) => {
                tracing::warn!(domain = %domain, error = %err, "自有域名路由查询失败");
                Err(rustmail_smtp::LookupError::Internal)
            }
        }
    }
}

fn smtp_domain_status(status: ByodStatus) -> DomainStatus {
    match status {
        ByodStatus::PendingVerify => DomainStatus::PendingVerify,
        ByodStatus::PendingApproval => DomainStatus::PendingApproval,
        ByodStatus::Active => DomainStatus::Active,
        ByodStatus::Rejected => DomainStatus::Rejected,
    }
}

/// 出站 DKIM 的动态密钥源（[`ByodDkimKeys`] 适配）。
///
/// `MailAuth::warm_signer` 在 `spawn_blocking` 里调用 [`ByodDkimKeys::load`]，因此这里
/// 直接读 SQLite 是安全的；私钥只交给签名器，不进入日志。
struct ByodDkimSource {
    store: Arc<rustmail_admin::ByodStore>,
}

impl ByodDkimKeys for ByodDkimSource {
    fn load(&self, domain: &str) -> Result<Option<ByodDkimKey>, String> {
        let pem = self
            .store
            .dkim_private_pem(domain)
            .map_err(|err| err.to_string())?;
        Ok(pem.map(|pem| ByodDkimKey {
            selector: rustmail_admin::BYOD_DKIM_SELECTOR.to_string(),
            pem,
        }))
    }
}

/// 把 DNS 返回值截断成日志/错误消息里的安全片段（去控制字符、限长）。
fn summarize_dns_value(value: &str, max: usize) -> String {
    let cleaned: String = value
        .chars()
        .filter(|ch| !ch.is_control())
        .take(max)
        .collect();
    if value.chars().count() > max {
        format!("{cleaned}…")
    } else {
        cleaned
    }
}

#[cfg(test)]
mod panel_self_service_tests {
    use super::*;
    use rustmail_web::backend::{LoginNameAdmin, LoginNameError as WebLoginNameError};

    fn fast_auth(max_login_names: u32) -> rustmail_core::AuthConfig {
        rustmail_core::AuthConfig {
            argon2_memory_kib: 1024,
            argon2_iterations: 1,
            argon2_parallelism: 1,
            max_login_names,
            ..Default::default()
        }
    }

    fn alice_service(dir: &std::path::Path, max_login_names: u32) -> LoginNamesService {
        let store = UserStore::open_with(dir.join("rustmail.db"), &fast_auth(max_login_names))
            .expect("打开认证库");
        store
            .create_user("alice", "alice-password-1")
            .expect("创建测试账号");
        LoginNamesService {
            store: Arc::new(store),
        }
    }

    /// 生产接线：`/api/me/login-names` 的适配器直接读写 auth 库，增删立即生效。
    #[tokio::test]
    async fn login_names_round_trip_through_auth_store() {
        let dir = tempfile::tempdir().unwrap();
        let service = alice_service(dir.path(), 3);
        assert_eq!(service.max_login_names(), 3);
        assert_eq!(
            service.list_login_names("alice").await.unwrap(),
            vec!["alice"]
        );
        service
            .add_login_name("alice", "alice-alt")
            .await
            .expect("新增登录名");
        assert_eq!(
            service.list_login_names("alice").await.unwrap(),
            vec!["alice", "alice-alt"]
        );
        service
            .remove_login_name("alice", "alice-alt")
            .await
            .expect("删除登录名");
        assert_eq!(
            service.list_login_names("alice").await.unwrap(),
            vec!["alice"]
        );
    }

    /// auth 库的语义错误必须原样映射成 web 层错误码（前端据此区分 409/403/404）。
    #[tokio::test]
    async fn login_name_errors_keep_web_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let service = alice_service(dir.path(), 2);
        service
            .add_login_name("alice", "alice-alt")
            .await
            .expect("新增登录名");
        assert!(matches!(
            service.add_login_name("alice", "alice-two").await,
            Err(WebLoginNameError::Limit { max: 2 })
        ));
        assert!(matches!(
            service.add_login_name("alice", "alice-alt").await,
            Err(WebLoginNameError::Exists(_))
        ));
        assert!(matches!(
            service.remove_login_name("alice", "alice").await,
            Err(WebLoginNameError::PrimaryNotRemovable(_))
        ));
        assert!(matches!(
            service.remove_login_name("alice", "nope").await,
            Err(WebLoginNameError::NotFound(_))
        ));
        assert!(matches!(
            service.add_login_name("alice", "bad name").await,
            Err(WebLoginNameError::Invalid(_))
        ));
    }

    /// DKIM 公钥从私钥导出：只出公钥（`v=DKIM1; ...; p=...`），绝不出现私钥材料。
    #[test]
    fn dkim_public_key_is_exported_without_private_material() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dkim.pem");
        let key = rustmail_mailauth::dkim_keys::PrivateKey::generate_ed25519().expect("生成密钥");
        let pem = key.to_pkcs8_pem().expect("导出 PEM");
        rustmail_mailauth::dkim_keys::store_private_key(&path, pem.as_bytes()).expect("写私钥");
        let mailauth = rustmail_core::config::MailAuthConfig {
            enabled: true,
            dkim_keys: vec![rustmail_core::config::DkimKeyConfig {
                domain: "example.test".to_string(),
                selector: "s1".to_string(),
                private_key_path: path,
            }],
            ..Default::default()
        };
        let (selector, public) = dkim_dns_public_key(&mailauth);
        assert_eq!(selector, "s1");
        let public = public.expect("应导出 DKIM 公钥");
        assert!(public.starts_with("v=DKIM1; k=ed25519; p="), "{public}");
        assert!(!public.contains("PRIVATE"));
        assert!(!public.contains("BEGIN"));
    }

    /// `mailauth.enabled = false` 完全不读密钥文件：返回 null，不阻止面板启动。
    #[test]
    fn dkim_disabled_returns_none() {
        let mailauth = rustmail_core::config::MailAuthConfig {
            enabled: false,
            dkim_keys: vec![rustmail_core::config::DkimKeyConfig {
                domain: "example.test".to_string(),
                selector: "s1".to_string(),
                private_key_path: std::path::PathBuf::from("/nonexistent/key.pem"),
            }],
            ..Default::default()
        };
        let (selector, public) = dkim_dns_public_key(&mailauth);
        assert_eq!(selector, "s1");
        assert!(public.is_none());
    }
}

/// 附加登录名（多登录名 → 同一收件箱）的投递面回归。
///
/// 用户需求（2026-12-02）：一个账号可以有多个登录名，都登录同一账号、都投递到主名
/// INBOX。本模块用真实 [`Accounts`] + 真实 `DeliveryService`（协议级 SMTP 会话，
/// 裸字节断言）验证：
/// - `UserLookup::lookup` 把 `新名` 归一成主名，主名直投不受影响；
/// - 投递到 `新名@域` 的邮件落在**主名** INBOX，不会生成 `新名` 的 Maildir；
/// - 删除登录名后该地址立刻不再被接受（RCPT 阶段拒绝）。
#[cfg(test)]
mod login_name_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

    use rustmail_smtp::{NoTlsUpgrader, serve_connection};

    use super::*;

    const HOST: &str = "mail.example.test";
    const DOMAIN: &str = "example.com";
    const READ_TIMEOUT: Duration = Duration::from_secs(10);

    /// 建一个主名 `alice` + 新增登录名 `alice-alt` 的账号后端（真实用户库）。
    fn test_accounts(dir: &std::path::Path) -> Arc<Accounts> {
        let config = rustmail_core::AuthConfig {
            argon2_memory_kib: 1024,
            argon2_iterations: 1,
            argon2_parallelism: 1,
            legacy_bcrypt: false,
            ..rustmail_core::AuthConfig::default()
        };
        let accounts = Accounts::new(dir.join("rustmail.db"), &config, vec![DOMAIN.to_string()])
            .expect("打开用户库");
        accounts
            .store
            .create_user("alice", "password 1234")
            .expect("建主账号");
        accounts
            .store
            .add_login_name("alice", "alice-alt")
            .expect("加登录名");
        Arc::new(accounts)
    }

    #[test]
    fn lookup_resolves_login_name_to_primary() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = test_accounts(dir.path());

        let record = <Accounts as UserLookup>::lookup(&accounts, "alice-alt")
            .unwrap()
            .expect("登录名必须能查到");
        assert_eq!(record.user, "alice", "登录名必须归一成主名");
        // 主名直投不受影响。
        let record = <Accounts as UserLookup>::lookup(&accounts, "alice")
            .unwrap()
            .expect("主名应能查到");
        assert_eq!(record.user, "alice");
        // 未知地址仍然查不到。
        assert!(
            <Accounts as UserLookup>::lookup(&accounts, "ghost")
                .unwrap()
                .is_none()
        );
        // 删除登录名后立即失效。
        accounts
            .store
            .remove_login_name("alice", "alice-alt")
            .expect("删除登录名");
        assert!(
            <Accounts as UserLookup>::lookup(&accounts, "alice-alt")
                .unwrap()
                .is_none()
        );
    }

    /// 读一个完整 SMTP 应答（多行读到 `<code> ` 终止行），返回 `(code, 原始文本)`。
    async fn read_reply(client: &mut BufReader<DuplexStream>) -> (u16, String) {
        let mut raw = Vec::new();
        loop {
            let mut line = Vec::new();
            let read = tokio::time::timeout(READ_TIMEOUT, client.read_until(b'\n', &mut line))
                .await
                .expect("等待 SMTP 应答超时")
                .expect("读 SMTP 应答失败");
            assert!(read > 0, "连接在应答中途关闭");
            assert!(line.len() >= 5, "应答行过短: {line:?}");
            let code: u16 = std::str::from_utf8(&line[..3])
                .expect("应答码必须是 ASCII")
                .parse()
                .expect("应答码必须是数字");
            raw.extend_from_slice(&line);
            if line[3] == b' ' {
                return (code, String::from_utf8(raw).expect("应答必须是 UTF-8"));
            }
        }
    }

    async fn send_line(client: &mut BufReader<DuplexStream>, line: &str) {
        client
            .get_mut()
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .expect("写客户端失败");
    }

    #[tokio::test]
    async fn delivery_to_login_name_lands_in_primary_inbox() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = test_accounts(dir.path());
        let lookup: Arc<dyn UserLookup> = accounts.clone();
        let verifier: Arc<dyn AuthVerifier> = accounts.clone();
        let service = Arc::new(
            DeliveryService::open(
                DeliveryConfig::new(
                    HOST,
                    vec![DOMAIN.to_string()],
                    dir.path().join("mail"),
                    dir.path().join("spool"),
                ),
                lookup,
                verifier,
            )
            .expect("初始化投递服务"),
        );

        let (client, server) = tokio::io::duplex(256 * 1024);
        let handler = service.handler();
        let session = Arc::new(SmtpSessionConfig::new(HOST, PortRole::Mta));
        let task = tokio::spawn(async move {
            serve_connection(server, None, session, handler, NoTlsUpgrader, None).await
        });
        let mut client = BufReader::new(client);

        assert_eq!(read_reply(&mut client).await.0, 220, "首包必须是 220");
        send_line(&mut client, "EHLO client.example").await;
        assert_eq!(read_reply(&mut client).await.0, 250);
        send_line(&mut client, "MAIL FROM:<sender@example.org>").await;
        assert_eq!(read_reply(&mut client).await.0, 250);
        // 关键：RCPT 用新增登录名的地址，必须被接受并落到主名。
        send_line(&mut client, "RCPT TO:<alice-alt@example.com>").await;
        let (code, reply) = read_reply(&mut client).await;
        assert_eq!(code, 250, "登录名地址必须被接受: {reply}");
        send_line(&mut client, "DATA").await;
        assert_eq!(read_reply(&mut client).await.0, 354);
        client
            .get_mut()
            .write_all(
                b"Subject: to login name\r\n\
                  From: sender@example.org\r\n\
                  To: alice-alt@example.com\r\n\
                  \r\n\
                  hello\r\n\
                  .\r\n",
            )
            .await
            .expect("写邮件正文失败");
        let (code, reply) = read_reply(&mut client).await;
        assert_eq!(code, 250, "本地投递必须成功: {reply}");
        send_line(&mut client, "QUIT").await;
        assert_eq!(read_reply(&mut client).await.0, 221);
        let outcome = task.await.expect("SMTP 会话任务 panic").expect("会话出错");
        assert_eq!(outcome, rustmail_smtp::SessionOutcome::Quit);

        // 邮件落在主名 alice 的 INBOX（Maildir new/），不生成 alice-alt 目录。
        let inbox_new = dir.path().join("mail/alice/Maildir/new");
        assert!(
            inbox_new.is_dir(),
            "主名 Maildir 应已创建: {}",
            inbox_new.display()
        );
        let files: Vec<_> = std::fs::read_dir(&inbox_new)
            .expect("读主名 INBOX 失败")
            .filter_map(|entry| entry.ok())
            .collect();
        assert_eq!(
            files.len(),
            1,
            "登录名收到的邮件必须落主名 INBOX 且只有 1 封"
        );
        let stray = dir.path().join("mail/alice-alt");
        assert!(
            !stray.exists(),
            "不得为登录名创建独立 Maildir: {}",
            stray.display()
        );
    }

    #[tokio::test]
    async fn removed_login_name_address_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = test_accounts(dir.path());
        let lookup: Arc<dyn UserLookup> = accounts.clone();
        let verifier: Arc<dyn AuthVerifier> = accounts.clone();
        let service = Arc::new(
            DeliveryService::open(
                DeliveryConfig::new(
                    HOST,
                    vec![DOMAIN.to_string()],
                    dir.path().join("mail"),
                    dir.path().join("spool"),
                ),
                lookup,
                verifier,
            )
            .expect("初始化投递服务"),
        );
        accounts
            .store
            .remove_login_name("alice", "alice-alt")
            .expect("删除登录名");

        let (client, server) = tokio::io::duplex(64 * 1024);
        let handler = service.handler();
        let session = Arc::new(SmtpSessionConfig::new(HOST, PortRole::Mta));
        let task = tokio::spawn(async move {
            serve_connection(server, None, session, handler, NoTlsUpgrader, None).await
        });
        let mut client = BufReader::new(client);

        assert_eq!(read_reply(&mut client).await.0, 220);
        send_line(&mut client, "EHLO client.example").await;
        assert_eq!(read_reply(&mut client).await.0, 250);
        send_line(&mut client, "MAIL FROM:<sender@example.org>").await;
        assert_eq!(read_reply(&mut client).await.0, 250);
        send_line(&mut client, "RCPT TO:<alice-alt@example.com>").await;
        let (code, reply) = read_reply(&mut client).await;
        assert_eq!(code, 550, "删除后的登录名地址必须被拒绝: {reply}");
        send_line(&mut client, "QUIT").await;
        assert_eq!(read_reply(&mut client).await.0, 221);
        task.await.expect("SMTP 会话任务 panic").expect("会话出错");
    }
}

/// 二进制层装配回归（安全审计批次三）：
/// - 进程内只有一个 `StoreRegistry`（IMAP/POP3 + 入站投递 + 出站本域投递共用）；
/// - `[limits] per_connection_memory_kib` / `spill_budget_mib` / `spill_dir` 真正接到 IMAP。
#[cfg(test)]
mod store_wiring_tests {
    use super::*;

    /// 最小可用的真实配置（TLS 证书由 [`write_test_cert`] 生成）。
    fn config_toml(root: &std::path::Path, limits_extra: &str) -> String {
        format!(
            r#"[server]
hostname = "mail.example.test"
domains = ["example.test"]
data_dir = "{root}/data"
maildir_base = "{root}/mail"
spool_dir = "{root}/spool"

[listen]
smtp = "127.0.0.1:0"
submission = "127.0.0.1:0"
submissions = "127.0.0.1:0"
imaps = "127.0.0.1:0"
pop3s = "127.0.0.1:0"
admin = "127.0.0.1:0"

[tls]
cert = "{root}/tls/cert.pem"
key = "{root}/tls/key.pem"

[limits]
{limits_extra}
"#,
            root = root.display(),
        )
    }

    /// 写一张自签证书 + 私钥（`Tls::load` 只要求可解析的证书链与私钥）。
    fn write_test_cert(root: &std::path::Path) {
        let dir = root.join("tls");
        std::fs::create_dir_all(&dir).expect("建 TLS 目录");
        let certified = rcgen::generate_simple_self_signed(vec!["mail.example.test".to_string()])
            .expect("生成自签证书");
        std::fs::write(dir.join("cert.pem"), certified.cert.pem()).expect("写证书");
        std::fs::write(dir.join("key.pem"), certified.signing_key.serialize_pem()).expect("写私钥");
        // 让读代码的人一眼看出这是测试夹具（不参与部署）。
        let _ = std::any::type_name::<rustmail_store::StoreRegistry>();
    }

    fn config(root: &std::path::Path, limits_extra: &str) -> rustmail_core::Config {
        rustmail_core::Config::from_toml(&config_toml(root, limits_extra)).expect("解析配置")
    }

    /// 改 `per_connection_memory_kib` 必须改变解析层内联字面量上限（不是一个死配置项）。
    #[test]
    fn per_connection_memory_kib_reaches_imap_parser_limits() {
        let cfg = config(
            std::path::Path::new("/nonexistent-rustmail-test"),
            "per_connection_memory_kib = 256",
        );
        let server = imap_server_config(&cfg);
        assert_eq!(server.per_connection_memory_kib, 256);
        let parser = server.parser_config();
        assert_eq!(
            parser.limits.max_inline_literal_len,
            64 * 1024,
            "256 KiB 预算：单字面量内联上限 64 KiB"
        );
        assert_eq!(
            parser.limits.max_inline_literal_total,
            128 * 1024,
            "256 KiB 预算：单命令累计内联上限 128 KiB"
        );

        // 预算调小 → 解析层上限必须跟着收缩（`Limits::for_connection` 推导）。
        let tight = config(
            std::path::Path::new("/nonexistent-rustmail-test"),
            "per_connection_memory_kib = 128",
        );
        let tight_server = imap_server_config(&tight);
        assert_eq!(tight_server.per_connection_memory_kib, 128);
        let tight_parser = tight_server.parser_config();
        assert!(
            tight_parser.limits.max_inline_literal_total < parser.limits.max_inline_literal_total,
            "预算从 256 KiB 调到 128 KiB 后内联上限必须收缩: {} vs {}",
            tight_parser.limits.max_inline_literal_total,
            parser.limits.max_inline_literal_total
        );
        assert_eq!(tight_parser.limits.max_inline_literal_total, 56 * 1024);
        assert_eq!(tight_parser.limits.max_inline_literal_len, 28 * 1024);
    }

    /// spill 全局磁盘预算与目录必须来自 `[limits]`（默认 512 MiB / `<data_dir>/spill`）。
    #[test]
    fn spill_budget_and_dir_reach_imap_session_config() {
        let root = std::path::Path::new("/nonexistent-rustmail-test");
        let defaults = imap_server_config(&config(root, ""));
        assert_eq!(defaults.spill_budget.limit(), 512 * 1024 * 1024);
        assert_eq!(
            defaults.spill_dir.as_deref(),
            Some(std::path::Path::new(
                "/nonexistent-rustmail-test/data/spill"
            )),
            "未配置 spill_dir 时用 <data_dir>/spill"
        );

        let custom = imap_server_config(&config(
            root,
            "spill_budget_mib = 2048\nspill_dir = \"/srv/rustmail/spill\"",
        ));
        assert_eq!(custom.spill_budget.limit(), 2048 * 1024 * 1024);
        assert_eq!(
            custom.spill_dir.as_deref(),
            Some(std::path::Path::new("/srv/rustmail/spill"))
        );
    }

    /// 生产装配：`App` 的 IMAP/POP3 与入站投递必须是**同一个**注册表实例。
    ///
    /// 修复前 `delivery.rs` / `outbound/local.rs` 各自 `StoreRegistry::new`，写锁互不相干
    /// （C-1）。这里用真实 `App::build`（自签证书、临时目录）断言装配结果。
    #[test]
    fn app_builds_a_single_shared_store_registry() {
        let dir = tempfile::tempdir().expect("临时目录");
        write_test_cert(dir.path());
        let cfg = config(dir.path(), "");
        let app = App::build(&cfg).expect("构建 App");

        assert!(
            Arc::ptr_eq(&app.registry, app.delivery.stores()),
            "入站投递必须使用 App 的同一个 StoreRegistry（否则写锁又是两把）"
        );
        let imap = app.imap_context(&cfg);
        assert!(
            Arc::ptr_eq(&app.registry, &imap.registry),
            "IMAP 会话必须使用 App 的同一个 StoreRegistry"
        );
        // 出站本域短路：`with_stores` 只接受共享实例，不再自建（回归 API 语义）。
        let local =
            rustmail_smtp::outbound::StoreLocalDelivery::with_stores(Arc::clone(&app.registry));
        assert!(Arc::ptr_eq(&app.registry, local.stores()));
    }
}
