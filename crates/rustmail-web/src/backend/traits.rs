//! 数据源 trait 定义。字段语义见 [`super::types`] 与 `docs/architecture/web-api.md`。

use async_trait::async_trait;

use super::BackendError;
use super::types::{
    Alias, AliasListQuery, AuditEntry, AuditEvent, AuditListQuery, Domain, Filter, FilterPatch,
    NewAlias, NewFilter, NewUser, Page, Paging, QueueItem, QueueListQuery, StatsPoint,
    StatsSnapshot, User, UserListQuery, UserPatch,
};
use crate::timefmt::Ts;

/// 附加登录名管理的有类型错误。
///
/// 与 [`BackendError`] 分开是刻意的：`/api/me/login-names` 需要把"重名 / 超上限 /
/// 主名不可删"映射成**稳定且可区分**的 HTTP 错误码（409 `conflict`、
/// 409 `login_name_limit`、403 `primary_not_removable`），而这些语义在通用
/// `BackendError` 里会被压成 `Conflict`/`Invalid`，前端就无法区分。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginNameError {
    /// 名字已被本账号主名、其他账号主名或任意现有登录名占用。
    Exists(String),
    /// 该账号登录名总数（含主名）已达 `max_login_names` 上限。
    Limit { max: u32 },
    /// 主登录名（`users.username`）不可删除。
    PrimaryNotRemovable(String),
    /// 该账号下没有这个登录名。
    NotFound(String),
    /// 主账号不存在。
    UserNotFound(String),
    /// 名字格式不合法（字符集 / 长度 / 首字符等）。
    Invalid(String),
    /// 底层存储错误；细节只进日志。
    Internal(String),
}

impl std::fmt::Display for LoginNameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoginNameError::Exists(name) => write!(f, "登录名已存在: {name}"),
            LoginNameError::Limit { max } => write!(f, "登录名数量已达上限（{max} 个，含主名）"),
            LoginNameError::PrimaryNotRemovable(name) => write!(f, "主登录名不可删除: {name}"),
            LoginNameError::NotFound(name) => write!(f, "该账号下没有这个登录名: {name}"),
            LoginNameError::UserNotFound(name) => write!(f, "用户不存在: {name}"),
            LoginNameError::Invalid(message) => write!(f, "登录名不合法: {message}"),
            LoginNameError::Internal(message) => write!(f, "登录名服务内部错误: {message}"),
        }
    }
}

impl std::error::Error for LoginNameError {}

/// 自带域名（BYOD）操作的有类型错误。
///
/// 与 [`LoginNameError`] 同思路：`docs/architecture/byod.md` §4.1 的状态机需要把
/// 「域名已被占用 / 超上限 / 状态不合法 / TXT 校验失败 / 功能未启用」映射成**可区分**
/// 的 HTTP 错误码（409 `conflict` / 409 `domain_limit` / 409 `invalid_domain_state` /
/// 400 `verify_failed` / 501 `not_implemented`），压成通用 `BackendError` 就分不出来了。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ByodError {
    /// `[byod] enabled = false`：端点未启用（HTTP 501）。
    Disabled,
    /// 域名格式不合法（HTTP 400 `validation_error`，message 带原因）。
    InvalidDomain(String),
    /// 域名已被任意账号认领（HTTP 409 `conflict`）。
    DomainTaken(String),
    /// 该账号自有域名数量达上限（HTTP 409 `domain_limit`）。
    Limit { max: u32 },
    /// 资源不存在或不属于当前账号（HTTP 404，不泄露他人域名是否存在）。
    NotFound,
    /// 资源存在但不属于当前账号（仅管理面语义；用户面统一用 [`Self::NotFound`]）。
    Forbidden,
    /// 当前状态不允许该操作（HTTP 409 `invalid_domain_state`）。
    InvalidState {
        status: crate::backend::types::ByodStatus,
    },
    /// TXT 校验失败（HTTP 400 `verify_failed`，message 带明确原因）。
    VerifyFailed(String),
    /// 底层存储/DNS 错误；细节只进日志（HTTP 500）。
    Internal(String),
}

impl std::fmt::Display for ByodError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ByodError::Disabled => write!(f, "自带域名功能未启用"),
            ByodError::InvalidDomain(message) => write!(f, "域名不合法: {message}"),
            ByodError::DomainTaken(domain) => write!(f, "域名已被使用: {domain}"),
            ByodError::Limit { max } => write!(f, "自有域名数量已达上限（{max} 个）"),
            ByodError::NotFound => write!(f, "自有域名不存在"),
            ByodError::Forbidden => write!(f, "无权操作该域名"),
            ByodError::InvalidState { status } => {
                write!(f, "当前状态不允许该操作: {}", status.as_str())
            }
            ByodError::VerifyFailed(message) => write!(f, "域名验证失败: {message}"),
            ByodError::Internal(message) => write!(f, "自有域名服务内部错误: {message}"),
        }
    }
}

impl std::error::Error for ByodError {}

/// 账号自助服务：附加登录名的查看/新增/删除。
///
/// 语义由认证层保证（`docs/architecture/security.md` §2.2）：
/// - 主名 = `users.username`，不可改不可删；
/// - 新名可增可删，**认证到主名、投递到主名 INBOX**（不建独立 Maildir）；
/// - 每个账号登录名总数（含主名）不超过 `max_login_names`；
/// - 与所有账号的主名/登录名全局唯一。
///
/// 实现方负责阻塞 IO 的 `spawn_blocking`；web 层只做会话身份绑定与错误码映射。
#[async_trait]
pub trait LoginNameAdmin: Send + Sync {
    /// 全部登录名，**主名排第一**，其后按创建顺序。
    async fn list_login_names(&self, primary_username: &str)
    -> Result<Vec<String>, LoginNameError>;

    /// 新增登录名（归一化为小写）。
    async fn add_login_name(
        &self,
        primary_username: &str,
        name: &str,
    ) -> Result<(), LoginNameError>;

    /// 删除登录名；主名返回 [`LoginNameError::PrimaryNotRemovable`]。
    async fn remove_login_name(
        &self,
        primary_username: &str,
        name: &str,
    ) -> Result<(), LoginNameError>;

    /// 每账号登录名总数上限（含主名）。
    fn max_login_names(&self) -> u32 {
        1
    }
}

/// 面板登录的结论。
///
/// 和 [`crate::backend::types::User`] 一样属于 HTTP 契约的**内部**侧面：
/// HTTP 应答对三种结论完全一致（成功 200 / 失败 401），区别只在日志与限速，
/// 防止"客户端还在用旧密码"被 fail2ban 当成爆破封 IP。
#[derive(Debug, Clone)]
pub enum AuthDecision {
    /// 凭据正确。
    User(User),
    /// 凭据错误（用户不存在 / 密码错 / 账号禁用 / 锁定统一）。
    Rejected,
    /// 凭据命中**历史密码**（管理员改密后客户端没来得及更新）。
    ///
    /// 绝不能因此放行登录；web 层必须按 [`AuthDecision::Rejected`] 的 401 应答处理，
    /// 只是不写 `"管理面板登录失败"`（fail2ban 规则）也不累加登录限速。
    StalePassword,
}

/// 用户与认证。
#[async_trait]
pub trait UserAdmin: Send + Sync {
    async fn list_users(&self, query: &UserListQuery) -> Result<Page<User>, BackendError>;

    async fn get_user(&self, id: &str) -> Result<Option<User>, BackendError>;

    /// 创建用户；用户名冲突返回 [`BackendError::Conflict`]。
    async fn create_user(&self, req: NewUser) -> Result<User, BackendError>;

    async fn update_user(&self, id: &str, patch: UserPatch) -> Result<User, BackendError>;

    /// 删除用户；实现方负责拒绝删除最后一个管理员。
    async fn delete_user(&self, id: &str) -> Result<(), BackendError>;

    /// 改密；实现方负责让该用户已签发的会话失效（web 层也会撤销）。
    async fn set_password(&self, id: &str, password: &str) -> Result<(), BackendError>;

    /// 校验凭据：返回 [`AuthDecision`]（**不要**用错误表达凭据错误）。
    /// 密码哈希（argon2id）必须在实现方完成（`docs/architecture/security.md` §2）。
    ///
    /// 实现方必须把"命中历史密码"识别为 [`AuthDecision::StalePassword`]（而不是
    /// 普通 `Rejected`），否则客户端用旧密码重试会被 fail2ban 当成爆破。
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<AuthDecision, BackendError>;

    /// 记录最近登录时间（可选，默认 no-op）。
    async fn touch_login(&self, _user: &User) -> Result<(), BackendError> {
        Ok(())
    }
}

/// 域名与别名（邮件路由数据）。
#[async_trait]
pub trait RoutingAdmin: Send + Sync {
    async fn list_domains(&self) -> Result<Vec<Domain>, BackendError>;

    /// BYOD 占位：MVP 未启用，默认返回 `Unsupported`（HTTP 501）。
    async fn create_domain(&self, name: String) -> Result<Domain, BackendError> {
        Err(BackendError::Unsupported(format!(
            "自带域名（BYOD）尚未启用：{name}"
        )))
    }

    async fn delete_domain(&self, name: &str) -> Result<(), BackendError> {
        Err(BackendError::ReadOnly(format!(
            "内置域名只读，不能删除：{name}"
        )))
    }

    async fn list_aliases(&self, query: &AliasListQuery) -> Result<Page<Alias>, BackendError>;

    async fn create_alias(&self, req: NewAlias) -> Result<Alias, BackendError>;

    async fn delete_alias(&self, id: &str) -> Result<(), BackendError>;
}

/// 出站队列：查看 / 人工重投 / 删除。
#[async_trait]
pub trait QueueAdmin: Send + Sync {
    async fn list_queue(&self, query: &QueueListQuery) -> Result<Page<QueueItem>, BackendError>;

    /// 立即重投：状态回到 queued、清空 last_error（保持 attempts 计数以便追踪）。
    async fn retry_queue_item(&self, id: &str) -> Result<(), BackendError>;

    async fn delete_queue_item(&self, id: &str) -> Result<(), BackendError>;
}

/// 运行时统计（仪表盘 + Prometheus）。
#[async_trait]
pub trait StatsSource: Send + Sync {
    async fn snapshot(&self) -> Result<StatsSnapshot, BackendError>;

    /// 时间序列；实现方按 `step_secs` 采样，最多返回 `max_points` 个点，按时间升序。
    async fn history(
        &self,
        since: Ts,
        until: Ts,
        step_secs: u32,
        max_points: usize,
    ) -> Result<Vec<StatsPoint>, BackendError>;
}

/// 审计日志（append-only）。
#[async_trait]
pub trait AuditSource: Send + Sync {
    async fn list_audit(&self, query: &AuditListQuery) -> Result<Page<AuditEntry>, BackendError>;

    /// 记录管理动作。失败不影响业务结果（handler 只记 warn 日志）。
    async fn record(&self, _event: AuditEvent) -> Result<(), BackendError> {
        Ok(())
    }
}

/// 服务端邮件过滤器。
///
/// 所有方法都带 `actor`（登录用户名，小写规范化）：实现方**必须**把它写进规则的
/// `user` 归属列，并只在 actor 自己的规则空间内查询/修改/删除；操作他人规则返回
/// [`BackendError::Forbidden`]（HTTP 403），不存在返回 `NotFound`（HTTP 404）。
#[async_trait]
pub trait FilterAdmin: Send + Sync {
    /// 只列出 `actor` 自己的规则，按 `priority, name` 升序。
    async fn list_filters(&self, actor: &str, paging: Paging)
    -> Result<Page<Filter>, BackendError>;

    /// 读取单条规则（PATCH 需要基于现有值校验动作/target 组合）。
    /// 规则存在但不属于 `actor` → [`BackendError::Forbidden`]。
    async fn get_filter(&self, actor: &str, id: &str) -> Result<Option<Filter>, BackendError>;

    /// 新建规则，`user` 归属写入 `actor`（不是启动期固定账号）。
    async fn create_filter(&self, actor: &str, req: NewFilter) -> Result<Filter, BackendError>;

    async fn update_filter(
        &self,
        actor: &str,
        id: &str,
        patch: FilterPatch,
    ) -> Result<Filter, BackendError>;

    async fn delete_filter(&self, actor: &str, id: &str) -> Result<(), BackendError>;
}

/// 管理侧**全局**过滤器规则（`scope='global'`）。
///
/// 刻意不并入 [`FilterAdmin`]：那个 trait 表达的是"当前登录账号自己的规则空间"，
/// 用户角色永远看不到全局规则；全局规则只经 `/api/admin/filters/global` 暴露给
/// 管理员。语义（对所有账号生效、不能禁用、缓存整体失效）见
/// `docs/architecture/global-filters.md`。
///
/// 鉴权由 web 层负责（handler 取 `crate::guard::AdminSession`）；实现方只保证数据
/// 合法、作用域隔离（用户规则 ID → `NotFound`）与缓存失效。
#[async_trait]
pub trait GlobalFilterAdmin: Send + Sync {
    /// 全部全局规则，按 `priority, name` 升序。
    async fn list_global_filters(&self, paging: Paging) -> Result<Page<Filter>, BackendError>;

    /// 新建全局规则（`Filter::user` 固定为空串）。
    async fn create_global_filter(&self, req: NewFilter) -> Result<Filter, BackendError>;

    /// 合入语义 PATCH：实现方先读现有规则再整体校验；`{}` → `Invalid`。
    async fn update_global_filter(
        &self,
        id: &str,
        patch: FilterPatch,
    ) -> Result<Filter, BackendError>;

    async fn delete_global_filter(&self, id: &str) -> Result<(), BackendError>;
}

/// 自带域名（BYOD）自助与管理审批。
///
/// 语义（`docs/architecture/byod.md`）：
///
/// - **每账号最多** `max_domains_per_user` 个自有域名（含未生效记录）；
/// - 新建时由实现方生成验证 token 与**该域独立**的 DKIM 2048 位密钥；
/// - `pending_verify` → TXT 校验 → `pending_approval` → 管理员批准 → `active`；
/// - 用户只能看/操作**自己**的域名（他人域名一律 `NotFound`，不泄露存在性）；
/// - `active` 是终态：用户不能自行删除，只有未生效记录可删。
///
/// 鉴权由 web 层负责（用户取 `crate::guard::Session`，管理端点取
/// `crate::guard::AdminSession`）；实现方只保证状态机、归属隔离与错误语义。
/// 阻塞 IO（SQLite / RSA 生成 / 文件）由实现方放进 `spawn_blocking`。
#[async_trait]
pub trait ByodAdmin: Send + Sync {
    /// 当前账号的自有域名（按创建时间升序）。
    async fn list_domains(
        &self,
        actor: &str,
    ) -> Result<Vec<crate::backend::types::ByodDomain>, ByodError>;

    /// 新增自有域名（生成 token + 独立 DKIM 密钥，状态 `pending_verify`）。
    async fn add_domain(
        &self,
        actor: &str,
        domain: &str,
    ) -> Result<crate::backend::types::ByodDomain, ByodError>;

    /// TXT 校验：`<prefix>.<domain>` 的 TXT 必须等于 token；成功转 `pending_approval`。
    async fn verify_domain(
        &self,
        actor: &str,
        id: &str,
    ) -> Result<crate::backend::types::ByodDomain, ByodError>;

    /// 删除未生效记录；`active` 返回 [`ByodError::InvalidState`]。
    async fn delete_domain(&self, actor: &str, id: &str) -> Result<(), ByodError>;

    /// 管理员：待审批列表（`pending_approval`，含 TXT 校验记录）。
    async fn list_pending_approval(
        &self,
    ) -> Result<Vec<crate::backend::types::ByodDomain>, ByodError>;

    /// 管理员：批准（`pending_approval` → `active`）。
    async fn approve_domain(
        &self,
        admin: &str,
        id: &str,
    ) -> Result<crate::backend::types::ByodDomain, ByodError>;

    /// 管理员：驳回（`pending_*` → `rejected`，附原因）。
    async fn reject_domain(
        &self,
        admin: &str,
        id: &str,
        reason: &str,
    ) -> Result<crate::backend::types::ByodDomain, ByodError>;

    /// 每账号自有域名上限。
    fn max_domains_per_user(&self) -> u32;

    /// 验证 TXT 前缀（`<prefix>.<domain>`）。
    fn verify_txt_prefix(&self) -> &str;
}

/// 登录名 → 主账号名的归一化（安全审计 A-4）。
///
/// 面板登录限速键必须用**归一后的主名**，否则 `alice` / `alice@域` / `ALICE` /
/// 附加登录名各自成桶，把"5 次/10 分钟"的限速分裂成 N 个键（叠加账号锁阈值后
/// 爆破窗口被放大）。认证层 `UserStore::authenticate` 已经做了同样的归一
/// （`resolve_login`：主名 → 附加登录名 → `@` 前本地部分），这里只是把这个结论
/// 暴露给 web 层做限速键，**不参与鉴权判断**。
///
/// 实现方（二进制层）应把阻塞的 SQLite 查询放进 `spawn_blocking`。
#[async_trait]
pub trait LoginResolver: Send + Sync {
    /// 已存在的登录名（主名 / 附加登录名 / `name@domain`）返回主账号名；未知返回 `None`。
    async fn resolve_primary(&self, login: &str) -> Result<Option<String>, BackendError>;
}
