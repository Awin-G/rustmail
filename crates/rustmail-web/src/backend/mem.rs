//! 内存后端：路由层单测与集成占位用。
//!
//! ⚠️ **仅测试/占位**：密码以明文保存在内存中，进程重启即丢。生产实现必须把
//! `authenticate` 委托给 argon2id 校验（`docs/architecture/security.md` §2），
//! 本类型刻意保持零依赖、可确定性构造，便于 axum 路由层单测。
//!
//! 数据全部有界：审计最多保留 [`AUDIT_CAP`] 条，超出丢弃最旧的。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;

use super::BackendError;
use super::types::{
    Alias, AliasListQuery, AuditEntry, AuditEvent, AuditListQuery, AuditResult, ConnectionStats,
    DeliveryStats, Domain, DomainKind, DomainStatus, Filter, FilterDraft, FilterPatch, MemoryStats,
    NewAlias, NewFilter, NewUser, Page, Paging, QueueItem, QueueListQuery, QueueState, QueueStats,
    StatsPoint, StatsSnapshot, StorageStats, User, UserListQuery, UserPatch,
};
use crate::backend::{
    AuditSource, AuthDecision, FilterAdmin, GlobalFilterAdmin, LoginNameAdmin, LoginNameError,
    LoginResolver, QueueAdmin, RoutingAdmin, StatsSource, UserAdmin,
};
use crate::timefmt::Ts;
use crate::util::ct_eq;

/// 审计保留上限。
pub const AUDIT_CAP: usize = 1000;

/// 演示账号（仅 `demo()` 构造时存在）。
pub const DEMO_ADMIN: &str = "admin";
pub const DEMO_PASSWORD: &str = "admin12345";
/// 演示用的普通账号（用于身份隔离测试）。
pub const DEMO_ALICE: &str = "alice";
pub const DEMO_ALICE_PASSWORD: &str = "alice12345";

/// 内存后端默认的登录名总数上限（含主名），与 `[auth].max_login_names` 默认值一致。
pub const DEMO_MAX_LOGIN_NAMES: u32 = 2;

#[derive(Debug)]
struct Data {
    users: Vec<User>,
    /// user_id → 明文密码（仅演示后端）。
    passwords: HashMap<String, String>,
    /// 主账号名 → 附加登录名（创建顺序）。
    login_names: HashMap<String, Vec<String>>,
    /// 登录名总数上限（含主名）。
    max_login_names: u32,
    domains: Vec<Domain>,
    aliases: Vec<Alias>,
    queue: Vec<QueueItem>,
    audit: Vec<AuditEntry>,
    filters: Vec<Filter>,
    base: StatsSnapshot,
    history: Vec<StatsPoint>,
    started_at: Ts,
    next_seq: u64,
}

/// 内存实现（线程安全，可跨 handler 共享）。
#[derive(Debug, Clone)]
pub struct MemoryBackend {
    inner: Arc<Mutex<Data>>,
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::demo()
    }
}

impl MemoryBackend {
    /// 空后端（无用户、无域名）：用于校验"空系统"路径。
    pub fn empty() -> Self {
        let now = Ts::now();
        Self {
            inner: Arc::new(Mutex::new(Data {
                users: Vec::new(),
                passwords: HashMap::new(),
                login_names: HashMap::new(),
                max_login_names: DEMO_MAX_LOGIN_NAMES,
                domains: Vec::new(),
                aliases: Vec::new(),
                queue: Vec::new(),
                audit: Vec::new(),
                filters: Vec::new(),
                base: default_snapshot(now),
                history: seed_history(now),
                started_at: now,
                next_seq: 0,
            })),
        }
    }

    /// 带演示数据：admin 账号、两个内置域、一条别名、两条队列、若干审计。
    pub fn demo() -> Self {
        let backend = Self::empty();
        {
            let now = Ts::now();
            let mut data = backend.lock();
            let admin = make_user(
                &mut data,
                "admin",
                Some("Administrator"),
                true,
                4096,
                Some(8 * 1024 * 1024),
            );
            data.passwords
                .insert(admin.id.clone(), DEMO_PASSWORD.to_string());
            let alice = make_user(
                &mut data,
                "alice",
                Some("Alice Zhang"),
                false,
                1024,
                Some(4096),
            );
            data.passwords
                .insert(alice.id.clone(), DEMO_ALICE_PASSWORD.to_string());

            data.domains = vec![
                Domain {
                    name: "example.com".to_string(),
                    kind: DomainKind::Builtin,
                    status: DomainStatus::Active,
                    is_primary: true,
                    dkim_selector: Some("default".to_string()),
                    dkim_present: true,
                    created_at: now,
                    note: Some("内置域（配置 server.domains），只读".to_string()),
                },
                Domain {
                    name: "mail.example.com".to_string(),
                    kind: DomainKind::Builtin,
                    status: DomainStatus::Active,
                    is_primary: false,
                    dkim_selector: Some("default".to_string()),
                    dkim_present: true,
                    created_at: now,
                    note: None,
                },
            ];
            let alias_id = next_id(&mut data, "a");
            data.aliases.push(Alias {
                id: alias_id,
                address: "postmaster@example.com".to_string(),
                target: "admin@example.com".to_string(),
                enabled: true,
                created_at: now,
            });

            let qid = next_id(&mut data, "q");
            data.queue.push(QueueItem {
                id: qid,
                from: "admin@example.com".to_string(),
                to: "someone@example.net".to_string(),
                subject: Some("测试邮件".to_string()),
                size_bytes: 2048,
                attempts: 2,
                state: QueueState::Deferred,
                created_at: Ts(now.0 - 3600),
                next_attempt_at: Some(Ts(now.0 + 600)),
                last_error: Some("451 4.4.1 目标 MX 超时".to_string()),
            });
            let qid = next_id(&mut data, "q");
            data.queue.push(QueueItem {
                id: qid,
                from: "alice@example.com".to_string(),
                to: "bob@example.org".to_string(),
                subject: Some("周报".to_string()),
                size_bytes: 15_360,
                attempts: 0,
                state: QueueState::Queued,
                created_at: Ts(now.0 - 120),
                next_attempt_at: Some(Ts(now.0 + 60)),
                last_error: None,
            });

            let fid = next_id(&mut data, "f");
            data.filters.push(Filter {
                id: fid,
                name: "拦截明显垃圾".to_string(),
                user: DEMO_ADMIN.to_string(),
                enabled: true,
                priority: 10,
                field: super::types::FilterField::Subject,
                header_name: None,
                case_sensitive: false,
                op: super::types::FilterOp::Contains,
                value: "spam".to_string(),
                action: super::types::FilterAction::Move,
                target: Some("Junk".to_string()),
                hits: 3,
                created_at: now,
                updated_at: now,
            });

            for (actor, action, result, detail) in [
                ("admin", "login", AuditResult::Success, Some("面板登录")),
                (
                    "admin",
                    "user.create",
                    AuditResult::Success,
                    Some("创建 alice"),
                ),
                (
                    "unknown",
                    "login",
                    AuditResult::Failure,
                    Some("密码错误（限速计数 +1）"),
                ),
            ] {
                let id = next_id(&mut data, "e");
                data.audit.push(AuditEntry {
                    id,
                    ts: Ts(now.0 - 300),
                    actor: actor.to_string(),
                    action: action.to_string(),
                    target: Some("admin".to_string()),
                    peer_ip: Some("198.51.100.7".to_string()),
                    result,
                    detail: detail.map(str::to_string),
                });
            }

            data.base.storage = StorageStats {
                messages: 137,
                bytes: 8 * 1024 * 1024,
            };
        }
        backend
    }

    /// 覆盖统计快照基准（测试内存/连接数字用；队列深度仍由真实队列推导）。
    pub fn set_base_stats(&self, snapshot: StatsSnapshot) {
        self.lock().base = snapshot;
    }

    fn lock(&self) -> MutexGuard<'_, Data> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn default_snapshot(now: Ts) -> StatsSnapshot {
    StatsSnapshot {
        sampled_at: now,
        uptime_secs: 0,
        memory: MemoryStats {
            rss_bytes: 42 * 1024 * 1024,
            accounted_bytes: 18 * 1024 * 1024,
            soft_limit_bytes: 100 * 1024 * 1024,
            hard_limit_bytes: 140 * 1024 * 1024,
        },
        connections: ConnectionStats {
            smtp_active: 3,
            smtp_idle: 12,
            imap_active: 8,
            pop3_active: 2,
            total: 25,
        },
        queue: QueueStats::default(),
        delivery: DeliveryStats {
            attempts_total: 1200,
            success_total: 1150,
            failure_total: 50,
            success_rate: 0.958,
            latency_p50_ms: 420,
            latency_p95_ms: 2100,
        },
        storage: StorageStats {
            messages: 137,
            bytes: 8 * 1024 * 1024,
        },
        counters: vec![super::types::MetricCounter {
            name: "smtp_messages_total".to_string(),
            labels: vec![("result".to_string(), "delivered".to_string())],
            value: 1150.0,
        }],
    }
}

fn seed_history(now: Ts) -> Vec<StatsPoint> {
    // 6 小时、每 60 秒一个点：内存缓慢爬升、队列有小幅波动、成功率 0.93~0.99。
    let mut points = Vec::with_capacity(360);
    for i in 0..360u64 {
        let ts = Ts(now.0 - (359 - i) as i64 * 60);
        let wave = (i as f64 * 0.11).sin();
        points.push(StatsPoint {
            ts,
            memory_rss_bytes: (40.0 + wave * 2.0 + i as f64 * 0.004) as u64 * 1024 * 1024,
            memory_accounted_bytes: (16.0 + wave) as u64 * 1024 * 1024,
            connections_total: (20.0 + wave * 4.0) as u32,
            queue_depth: (2.0 + (i as f64 * 0.05).cos() * 2.0).max(0.0) as u64,
            delivery_success_rate: 0.93 + (wave + 1.0) / 2.0 * 0.06,
        });
    }
    points
}

fn make_user(
    data: &mut Data,
    username: &str,
    display_name: Option<&str>,
    is_admin: bool,
    quota_mib: u64,
    used: Option<u64>,
) -> User {
    let id = next_id(data, "u");
    let now = Ts::now();
    let user = User {
        id,
        username: username.to_string(),
        display_name: display_name.map(str::to_string),
        is_admin,
        enabled: true,
        quota_mib,
        quota_used_bytes: used.unwrap_or(0),
        created_at: now,
        updated_at: now,
        last_login_at: None,
    };
    data.users.push(user.clone());
    user
}

fn next_id(data: &mut Data, prefix: &str) -> String {
    data.next_seq += 1;
    format!("{prefix}_{}", data.next_seq)
}

fn paginate<T>(items: Vec<T>, paging: Option<Paging>) -> Page<T> {
    let total = items.len() as u64;
    let (page, per_page) = match paging {
        Some(p) => (p.page, p.per_page),
        None => (1, total.max(1) as u32),
    };
    let offset = ((page.saturating_sub(1)) as usize) * per_page as usize;
    let page_items: Vec<T> = items
        .into_iter()
        .skip(offset)
        .take(per_page as usize)
        .collect();
    Page::new(page_items, page, per_page, total)
}

fn matches(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

fn count_enabled_admins(data: &Data) -> usize {
    data.users
        .iter()
        .filter(|u| u.is_admin && u.enabled)
        .count()
}

#[async_trait]
impl UserAdmin for MemoryBackend {
    async fn list_users(&self, query: &UserListQuery) -> Result<Page<User>, BackendError> {
        let data = self.lock();
        let mut users: Vec<User> = data
            .users
            .iter()
            .filter(|u| query.enabled.is_none_or(|want| u.enabled == want))
            .filter(|u| {
                query.search.as_deref().is_none_or(|needle| {
                    matches(&u.username, needle)
                        || u.display_name
                            .as_deref()
                            .is_some_and(|d| matches(d, needle))
                })
            })
            .cloned()
            .collect();
        users.sort_by(|a, b| a.username.cmp(&b.username));
        Ok(paginate(users, query.paging))
    }

    async fn get_user(&self, id: &str) -> Result<Option<User>, BackendError> {
        let data = self.lock();
        Ok(data.users.iter().find(|u| u.id == id).cloned())
    }

    async fn create_user(&self, req: NewUser) -> Result<User, BackendError> {
        let mut data = self.lock();
        if data.users.iter().any(|u| u.username == req.username) {
            return Err(BackendError::Conflict(format!(
                "用户名已存在：{}",
                req.username
            )));
        }
        let user = make_user(
            &mut data,
            &req.username,
            req.display_name.as_deref(),
            req.is_admin.unwrap_or(false),
            req.quota_mib.unwrap_or(1024),
            None,
        );
        let mut user = user;
        user.enabled = req.enabled.unwrap_or(true);
        if let Some(stored) = data.users.iter_mut().find(|u| u.id == user.id) {
            stored.enabled = user.enabled;
        }
        data.passwords.insert(user.id.clone(), req.password);
        Ok(user)
    }

    async fn update_user(&self, id: &str, patch: UserPatch) -> Result<User, BackendError> {
        let mut data = self.lock();
        let is_last_admin = {
            let target = data
                .users
                .iter()
                .find(|u| u.id == id)
                .ok_or_else(|| BackendError::not_found("用户"))?;
            target.is_admin && target.enabled && count_enabled_admins(&data) <= 1
        };
        let now = Ts::now();
        let Some(user) = data.users.iter_mut().find(|u| u.id == id) else {
            return Err(BackendError::not_found("用户"));
        };
        if is_last_admin && (patch.enabled == Some(false) || patch.is_admin == Some(false)) {
            return Err(BackendError::Conflict(
                "不能禁用或降级最后一个启用中的管理员".to_string(),
            ));
        }
        if let Some(display_name) = patch.display_name {
            user.display_name = display_name;
        }
        if let Some(quota_mib) = patch.quota_mib {
            user.quota_mib = quota_mib;
        }
        if let Some(enabled) = patch.enabled {
            user.enabled = enabled;
        }
        if let Some(is_admin) = patch.is_admin {
            user.is_admin = is_admin;
        }
        user.updated_at = now;
        Ok(user.clone())
    }

    async fn delete_user(&self, id: &str) -> Result<(), BackendError> {
        let mut data = self.lock();
        let Some((is_admin, enabled)) = data
            .users
            .iter()
            .find(|u| u.id == id)
            .map(|u| (u.is_admin, u.enabled))
        else {
            return Err(BackendError::not_found("用户"));
        };
        if is_admin && enabled && count_enabled_admins(&data) <= 1 {
            return Err(BackendError::Conflict(
                "不能删除最后一个启用中的管理员".to_string(),
            ));
        }
        data.users.retain(|u| u.id != id);
        data.passwords.remove(id);
        Ok(())
    }

    async fn set_password(&self, id: &str, password: &str) -> Result<(), BackendError> {
        let mut data = self.lock();
        if !data.users.iter().any(|u| u.id == id) {
            return Err(BackendError::not_found("用户"));
        }
        data.passwords.insert(id.to_string(), password.to_string());
        Ok(())
    }

    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<AuthDecision, BackendError> {
        let data = self.lock();
        let Some(user) = data
            .users
            .iter()
            .find(|u| u.username == username.to_ascii_lowercase())
        else {
            return Ok(AuthDecision::Rejected);
        };
        if !user.enabled {
            return Ok(AuthDecision::Rejected);
        }
        let Some(stored) = data.passwords.get(&user.id) else {
            return Ok(AuthDecision::Rejected);
        };
        if ct_eq(stored, password) {
            Ok(AuthDecision::User(user.clone()))
        } else {
            // 内存后端只存当前密码，没有历史表。
            Ok(AuthDecision::Rejected)
        }
    }

    async fn touch_login(&self, user: &User) -> Result<(), BackendError> {
        let mut data = self.lock();
        let now = Ts::now();
        if let Some(stored) = data.users.iter_mut().find(|u| u.id == user.id) {
            stored.last_login_at = Some(now);
            stored.updated_at = now;
        }
        Ok(())
    }
}

#[async_trait]
impl RoutingAdmin for MemoryBackend {
    async fn list_domains(&self) -> Result<Vec<Domain>, BackendError> {
        Ok(self.lock().domains.clone())
    }

    async fn list_aliases(&self, query: &AliasListQuery) -> Result<Page<Alias>, BackendError> {
        let data = self.lock();
        let mut aliases: Vec<Alias> =
            data.aliases
                .iter()
                .filter(|a| {
                    query.search.as_deref().is_none_or(|needle| {
                        matches(&a.address, needle) || matches(&a.target, needle)
                    })
                })
                .cloned()
                .collect();
        aliases.sort_by(|a, b| a.address.cmp(&b.address));
        Ok(paginate(aliases, query.paging))
    }

    async fn create_alias(&self, req: NewAlias) -> Result<Alias, BackendError> {
        let mut data = self.lock();
        if data.aliases.iter().any(|a| a.address == req.address) {
            return Err(BackendError::Conflict(format!(
                "别名已存在：{}",
                req.address
            )));
        }
        let domain = req
            .address
            .split_once('@')
            .map(|(_, d)| d)
            .unwrap_or_default();
        if !data.domains.iter().any(|d| d.name == domain) {
            return Err(BackendError::Invalid(format!(
                "域名不在本机域列表：{domain}"
            )));
        }
        let id = next_id(&mut data, "a");
        let alias = Alias {
            id,
            address: req.address,
            target: req.target,
            enabled: req.enabled.unwrap_or(true),
            created_at: Ts::now(),
        };
        data.aliases.push(alias.clone());
        Ok(alias)
    }

    async fn delete_alias(&self, id: &str) -> Result<(), BackendError> {
        let mut data = self.lock();
        let before = data.aliases.len();
        data.aliases.retain(|a| a.id != id);
        if data.aliases.len() == before {
            return Err(BackendError::not_found("别名"));
        }
        Ok(())
    }
}

#[async_trait]
impl QueueAdmin for MemoryBackend {
    async fn list_queue(&self, query: &QueueListQuery) -> Result<Page<QueueItem>, BackendError> {
        let data = self.lock();
        let mut items: Vec<QueueItem> = data
            .queue
            .iter()
            .filter(|q| query.state.is_none_or(|want| q.state == want))
            .filter(|q| {
                query.search.as_deref().is_none_or(|needle| {
                    matches(&q.from, needle)
                        || matches(&q.to, needle)
                        || q.subject.as_deref().is_some_and(|s| matches(s, needle))
                })
            })
            .cloned()
            .collect();
        items.sort_by_key(|q| std::cmp::Reverse(q.created_at));
        Ok(paginate(items, query.paging))
    }

    async fn retry_queue_item(&self, id: &str) -> Result<(), BackendError> {
        let mut data = self.lock();
        let Some(item) = data.queue.iter_mut().find(|q| q.id == id) else {
            return Err(BackendError::not_found("队列项"));
        };
        item.state = QueueState::Queued;
        item.next_attempt_at = None;
        item.last_error = None;
        Ok(())
    }

    async fn delete_queue_item(&self, id: &str) -> Result<(), BackendError> {
        let mut data = self.lock();
        let before = data.queue.len();
        data.queue.retain(|q| q.id != id);
        if data.queue.len() == before {
            return Err(BackendError::not_found("队列项"));
        }
        Ok(())
    }
}

#[async_trait]
impl StatsSource for MemoryBackend {
    async fn snapshot(&self) -> Result<StatsSnapshot, BackendError> {
        let data = self.lock();
        let now = Ts::now();
        let depth = data
            .queue
            .iter()
            .filter(|q| matches!(q.state, QueueState::Queued | QueueState::Delivering))
            .count() as u64;
        let deferred = data
            .queue
            .iter()
            .filter(|q| q.state == QueueState::Deferred)
            .count() as u64;
        let failed = data
            .queue
            .iter()
            .filter(|q| q.state == QueueState::Failed)
            .count() as u64;
        let oldest = data
            .queue
            .iter()
            .map(|q| (now.0 - q.created_at.0).max(0) as u64)
            .max()
            .unwrap_or(0);
        let mut snapshot = data.base.clone();
        snapshot.sampled_at = now;
        snapshot.uptime_secs = (now.0 - data.started_at.0).max(0) as u64;
        snapshot.queue = QueueStats {
            depth,
            deferred,
            failed,
            oldest_secs: oldest,
        };
        snapshot.connections = snapshot.connections.normalized();
        Ok(snapshot)
    }

    async fn history(
        &self,
        since: Ts,
        until: Ts,
        step_secs: u32,
        max_points: usize,
    ) -> Result<Vec<StatsPoint>, BackendError> {
        let data = self.lock();
        let step = i64::from(step_secs.max(1));
        let max_points = max_points.max(1);
        let mut points: Vec<StatsPoint> = data
            .history
            .iter()
            .filter(|p| p.ts >= since && p.ts <= until)
            .filter(|p| (p.ts.0 - since.0) % step == 0)
            .copied()
            .collect();
        if points.len() > max_points {
            points.drain(0..points.len() - max_points);
        }
        Ok(points)
    }
}

#[async_trait]
impl AuditSource for MemoryBackend {
    async fn list_audit(&self, query: &AuditListQuery) -> Result<Page<AuditEntry>, BackendError> {
        let data = self.lock();
        let mut entries: Vec<AuditEntry> = data
            .audit
            .iter()
            .filter(|e| query.actor.as_deref().is_none_or(|a| e.actor == a))
            .filter(|e| query.action.as_deref().is_none_or(|a| e.action == a))
            .filter(|e| query.result.is_none_or(|r| e.result == r))
            .filter(|e| query.since.is_none_or(|s| e.ts >= s))
            .filter(|e| query.until.is_none_or(|u| e.ts <= u))
            .cloned()
            .collect();
        entries.sort_by_key(|e| std::cmp::Reverse(e.ts));
        Ok(paginate(entries, query.paging))
    }

    async fn record(&self, event: AuditEvent) -> Result<(), BackendError> {
        let mut data = self.lock();
        let id = next_id(&mut data, "e");
        data.audit.push(AuditEntry {
            id,
            ts: Ts::now(),
            actor: event.actor,
            action: event.action,
            target: event.target,
            peer_ip: event.peer_ip,
            result: event.result,
            detail: event.detail,
        });
        if data.audit.len() > AUDIT_CAP {
            let overflow = data.audit.len() - AUDIT_CAP;
            data.audit.drain(0..overflow);
        }
        Ok(())
    }
}

#[async_trait]
impl FilterAdmin for MemoryBackend {
    async fn list_filters(
        &self,
        actor: &str,
        paging: Paging,
    ) -> Result<Page<Filter>, BackendError> {
        ensure_actor(actor)?;
        let data = self.lock();
        let mut filters: Vec<Filter> = data
            .filters
            .iter()
            .filter(|filter| filter.user == actor)
            .cloned()
            .collect();
        filters.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.name.cmp(&b.name)));
        Ok(paginate(filters, Some(paging)))
    }

    async fn get_filter(&self, actor: &str, id: &str) -> Result<Option<Filter>, BackendError> {
        ensure_actor(actor)?;
        let data = self.lock();
        match data.filters.iter().find(|filter| filter.id == id) {
            None => Ok(None),
            Some(filter) if filter.user == actor => Ok(Some(filter.clone())),
            Some(_) => Err(BackendError::Forbidden(
                "无权访问其他账号的过滤器规则".to_string(),
            )),
        }
    }

    async fn create_filter(&self, actor: &str, req: NewFilter) -> Result<Filter, BackendError> {
        ensure_actor(actor)?;
        let mut draft = FilterDraft::from(&req);
        draft
            .validate()
            .map_err(|err| BackendError::Invalid(err.to_string()))?;
        let mut data = self.lock();
        let id = next_id(&mut data, "f");
        let now = Ts::now();
        let filter = Filter {
            id,
            name: draft.name,
            user: actor.to_string(),
            enabled: draft.enabled,
            priority: draft.priority,
            field: draft.field,
            header_name: draft.header_name,
            case_sensitive: draft.case_sensitive,
            op: draft.op,
            value: draft.value,
            action: draft.action,
            target: draft.target,
            hits: 0,
            created_at: now,
            updated_at: now,
        };
        data.filters.push(filter.clone());
        Ok(filter)
    }

    async fn update_filter(
        &self,
        actor: &str,
        id: &str,
        patch: FilterPatch,
    ) -> Result<Filter, BackendError> {
        ensure_actor(actor)?;
        if patch.is_empty() {
            return Err(BackendError::Invalid(
                "请求体为空：至少要修改一个字段".to_string(),
            ));
        }
        let mut data = self.lock();
        let index = data
            .filters
            .iter()
            .position(|filter| filter.id == id)
            .ok_or_else(|| BackendError::not_found("过滤器"))?;
        if data.filters[index].user != actor {
            return Err(BackendError::Forbidden(
                "无权修改其他账号的过滤器规则".to_string(),
            ));
        }
        let mut draft = FilterDraft::from(&data.filters[index]);
        draft.apply(&patch);
        draft
            .validate()
            .map_err(|err| BackendError::Invalid(err.to_string()))?;
        let now = Ts::now();
        let filter = &mut data.filters[index];
        filter.name = draft.name;
        filter.enabled = draft.enabled;
        filter.priority = draft.priority;
        filter.field = draft.field;
        filter.header_name = draft.header_name;
        filter.case_sensitive = draft.case_sensitive;
        filter.op = draft.op;
        filter.value = draft.value;
        filter.action = draft.action;
        filter.target = draft.target;
        filter.updated_at = now;
        Ok(filter.clone())
    }

    async fn delete_filter(&self, actor: &str, id: &str) -> Result<(), BackendError> {
        ensure_actor(actor)?;
        let mut data = self.lock();
        let index = data
            .filters
            .iter()
            .position(|filter| filter.id == id)
            .ok_or_else(|| BackendError::not_found("过滤器"))?;
        if data.filters[index].user != actor {
            return Err(BackendError::Forbidden(
                "无权删除其他账号的过滤器规则".to_string(),
            ));
        }
        data.filters.remove(index);
        Ok(())
    }
}

/// 归属账号必须由 web 层从会话注入，缺失即拒绝（不能退化成“无主规则”）。
fn ensure_actor(actor: &str) -> Result<(), BackendError> {
    if actor.trim().is_empty() {
        return Err(BackendError::Forbidden("缺少操作者身份".to_string()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 附加登录名（内存实现：与 rustmail-auth 的语义保持一致）
// ---------------------------------------------------------------------------

#[async_trait]
impl LoginNameAdmin for MemoryBackend {
    async fn list_login_names(
        &self,
        primary_username: &str,
    ) -> Result<Vec<String>, LoginNameError> {
        let primary = normalize_login_name(primary_username)?;
        let data = self.lock();
        if !data.users.iter().any(|u| u.username == primary) {
            return Err(LoginNameError::UserNotFound(primary));
        }
        let mut out = vec![primary.clone()];
        if let Some(extras) = data.login_names.get(&primary) {
            out.extend(extras.iter().cloned());
        }
        Ok(out)
    }

    async fn add_login_name(
        &self,
        primary_username: &str,
        name: &str,
    ) -> Result<(), LoginNameError> {
        let primary = normalize_login_name(primary_username)?;
        let new_name = normalize_login_name(name)?;
        let mut data = self.lock();
        if !data.users.iter().any(|u| u.username == primary) {
            return Err(LoginNameError::UserNotFound(primary));
        }
        if new_name == primary || data.users.iter().any(|u| u.username == new_name) {
            return Err(LoginNameError::Exists(new_name));
        }
        if data
            .login_names
            .values()
            .any(|extras| extras.contains(&new_name))
        {
            return Err(LoginNameError::Exists(new_name));
        }
        let extras = data.login_names.get(&primary).map(Vec::len).unwrap_or(0);
        // 总数 = 1（主名）+ 附加名；加完不能超过上限。
        if extras + 2 > data.max_login_names as usize {
            return Err(LoginNameError::Limit {
                max: data.max_login_names,
            });
        }
        data.login_names.entry(primary).or_default().push(new_name);
        Ok(())
    }

    async fn remove_login_name(
        &self,
        primary_username: &str,
        name: &str,
    ) -> Result<(), LoginNameError> {
        let primary = normalize_login_name(primary_username)?;
        let name = normalize_login_name(name)?;
        if name == primary {
            return Err(LoginNameError::PrimaryNotRemovable(name));
        }
        let mut data = self.lock();
        if !data.users.iter().any(|u| u.username == primary) {
            return Err(LoginNameError::UserNotFound(primary));
        }
        let Some(extras) = data.login_names.get_mut(&primary) else {
            return Err(LoginNameError::NotFound(name));
        };
        let Some(index) = extras.iter().position(|existing| *existing == name) else {
            return Err(LoginNameError::NotFound(name));
        };
        extras.remove(index);
        Ok(())
    }

    fn max_login_names(&self) -> u32 {
        self.lock().max_login_names
    }
}

/// 登录名归一化：与 `backend::types::validate_username` 同一套规则（小写、1..=64）。
fn normalize_login_name(raw: &str) -> Result<String, LoginNameError> {
    crate::backend::types::validate_username(raw)
        .map_err(|err| LoginNameError::Invalid(err.message))
}

// ---------------------------------------------------------------------------
// 全局过滤器（内存实现：`user == ""` 表示全局作用域）
// ---------------------------------------------------------------------------

#[async_trait]
impl GlobalFilterAdmin for MemoryBackend {
    async fn list_global_filters(&self, paging: Paging) -> Result<Page<Filter>, BackendError> {
        let data = self.lock();
        let mut filters: Vec<Filter> = data
            .filters
            .iter()
            .filter(|filter| filter.user.is_empty())
            .cloned()
            .collect();
        filters.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.name.cmp(&b.name)));
        Ok(paginate(filters, Some(paging)))
    }

    async fn create_global_filter(&self, req: NewFilter) -> Result<Filter, BackendError> {
        let mut draft = FilterDraft::from(&req);
        draft
            .validate()
            .map_err(|err| BackendError::Invalid(err.to_string()))?;
        let mut data = self.lock();
        let id = next_id(&mut data, "f");
        let now = Ts::now();
        let filter = Filter {
            id,
            name: draft.name,
            // 全局规则无归属账号；投递期按 scope 而不是 user 判断归属。
            user: String::new(),
            enabled: draft.enabled,
            priority: draft.priority,
            field: draft.field,
            header_name: draft.header_name,
            case_sensitive: draft.case_sensitive,
            op: draft.op,
            value: draft.value,
            action: draft.action,
            target: draft.target,
            hits: 0,
            created_at: now,
            updated_at: now,
        };
        data.filters.push(filter.clone());
        Ok(filter)
    }

    async fn update_global_filter(
        &self,
        id: &str,
        patch: FilterPatch,
    ) -> Result<Filter, BackendError> {
        if patch.is_empty() {
            return Err(BackendError::Invalid(
                "请求体为空：至少要修改一个字段".to_string(),
            ));
        }
        let mut data = self.lock();
        let index = data
            .filters
            .iter()
            .position(|filter| filter.id == id)
            .ok_or_else(|| BackendError::not_found("全局过滤器"))?;
        if !data.filters[index].user.is_empty() {
            // 管理接口传用户规则 ID → 404（不泄露用户规则是否存在）。
            return Err(BackendError::not_found("全局过滤器"));
        }
        let mut draft = FilterDraft::from(&data.filters[index]);
        draft.apply(&patch);
        draft
            .validate()
            .map_err(|err| BackendError::Invalid(err.to_string()))?;
        let now = Ts::now();
        let filter = &mut data.filters[index];
        filter.name = draft.name;
        filter.enabled = draft.enabled;
        filter.priority = draft.priority;
        filter.field = draft.field;
        filter.header_name = draft.header_name;
        filter.case_sensitive = draft.case_sensitive;
        filter.op = draft.op;
        filter.value = draft.value;
        filter.action = draft.action;
        filter.target = draft.target;
        filter.updated_at = now;
        Ok(filter.clone())
    }

    async fn delete_global_filter(&self, id: &str) -> Result<(), BackendError> {
        let mut data = self.lock();
        let index = data
            .filters
            .iter()
            .position(|filter| filter.id == id)
            .ok_or_else(|| BackendError::not_found("全局过滤器"))?;
        if !data.filters[index].user.is_empty() {
            return Err(BackendError::not_found("全局过滤器"));
        }
        data.filters.remove(index);
        Ok(())
    }
}

#[async_trait]
impl LoginResolver for MemoryBackend {
    async fn resolve_primary(&self, login: &str) -> Result<Option<String>, BackendError> {
        let name = login.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Ok(None);
        }
        // 与认证层同序：主名 → 附加登录名 → `@` 前本地部分（老客户端写法）。
        let local = name
            .split_once('@')
            .map(|(local, _)| local)
            .filter(|local| !local.is_empty() && *local != name);
        let data = self.lock();
        let canonical = |candidate: &str| -> Option<String> {
            if data.users.iter().any(|u| u.username == candidate) {
                return Some(candidate.to_string());
            }
            data.login_names
                .iter()
                .find(|(_, extras)| extras.iter().any(|extra| extra == candidate))
                .map(|(primary, _)| primary.clone())
        };
        for candidate in std::iter::once(name.as_str()).chain(local) {
            if let Some(primary) = canonical(candidate) {
                return Ok(Some(primary));
            }
        }
        Ok(None)
    }
}
