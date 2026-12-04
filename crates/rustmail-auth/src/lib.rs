//! rustmail-auth：用户库、密码哈希、锁定策略、别名解析与会话令牌。
//!
//! 本 crate 是 SMTP / IMAP / POP3 / Web 管理面的**共同认证底座**，只回答
//! "这是不是合法凭据 / 这个地址投给谁 / 这个会话令牌有效吗"，不解析协议。
//!
//! # 存储
//!
//! 单文件 SQLite：`<data_dir>/rustmail.db`（WAL / `synchronous=NORMAL` /
//! `busy_timeout=5000` / `foreign_keys=ON`）。表结构见 [`SCHEMA_SQL`]。
//!
//! ```text
//! data_dir/
//! └── rustmail.db      users / aliases / password_history / login_names
//! ```
//!
//! 与存储层的边界：邮箱内容在 `rustmail-store`，本 crate 只存**账号**。
//!
//! # 密码
//!
//! - 新密码一律 **argon2id**（参数来自 [`rustmail_core::AuthConfig`]，
//!   生产默认 m=19MiB / t=2 / p=1，OWASP 2024 推荐）；
//! - 每密码独立随机盐（`password-hash` 的 `SaltString`，16 字节）；
//! - 迁移期（[`rustmail_core::AuthConfig::legacy_bcrypt`]）可校验旧 bcrypt
//!   哈希，**验证成功后立即惰性重哈希**为 argon2id 并写回（决策 O3）；
//! - 日志与 `Debug` 输出**永不包含**密码或哈希（[`User`] 手写 `Debug` 脱敏）。
//!
//! # 失败保护
//!
//! 同一账号 10 分钟窗口内失败 [`MAX_FAILED_ATTEMPTS`] 次 → 锁定
//! [`LOCKOUT_SECS`] 秒（安全设计 §2）。窗口起点复用 `users.updated_at`
//! （记录最近一次失败时间，成功登录时清零），不额外加列。
//!
//! 这两个常量只是**默认值**：生产用 `[auth] max_failed_attempts` /
//! `[auth] lockout_secs` 覆盖（启动时固化为 [`LockoutPolicy`]）。
//!
//! # 改密后的旧密码（2026-12-02 用户痛点）
//!
//! 管理面板改密后，手机 / Thunderbird 会拿着旧密码在几秒内重试几十次，
//! 旧实现会把账号锁 15 分钟、并让 fail2ban 封掉客户端 IP。现在的语义：
//!
//! - **旧密码不能登录**（新密码立即生效，紧急改密仍然管用）；
//! - 改密时把被替换的哈希写进 `password_history`（保留最近
//!   `[auth] password_history_len` 条，默认 10，0 = 关闭）；
//! - 当前密码校验失败后，若命中历史密码 → [`AuthOutcome::StalePassword`]：
//!   对外应答与普通失败**完全一致**，但**不计失败次数、不写 `locked_until`**；
//! - 协议层把这一结论映射成**另一条日志 message**（`IMAP/POP3/SMTP 认证使用旧密码`、
//!   `面板登录使用旧密码`），fail2ban 的认证失败规则不会命中，因此不会封 IP；
//! - 历史表只存哈希，日志与 `Debug` 永不输出明文或哈希。
//!
//! # 附加登录名（2026-12-02 用户需求）
//!
//! 一个账号可以有多个登录名：主名（`users.username`）不可改不可删，新增名放在
//! `login_names` 表里，可增可删；全部认证到主名、投递到主名 INBOX。总数上限
//! `[auth] max_login_names`（默认 2，含主名）。见 [`UserStore::add_login_name`] /
//! [`UserStore::remove_login_name`] / [`UserStore::resolve_login`]。
//!
//! # 阻塞
//!
//! 本 crate 的同步 API 全部是**阻塞**的（SQLite 文件 IO + argon2 内存硬计算），
//! 每个公开 DB / 哈希方法在文档里标了 `# 阻塞` 段。调用方（tokio 上下文）
//! 必须放进 `spawn_blocking` 或专用阻塞线程池，禁止直接在 async 上下文调用。
//!
//! ```
//! use std::sync::Arc;
//! use rustmail_auth::{AuthOutcome, UserStore};
//!
//! // 阻塞 API：真实调用方应 `spawn_blocking(move || ...)`。
//! # let dir = tempfile::tempdir().unwrap();
//! let store = UserStore::open(dir.path().join("rustmail.db")).unwrap();
//! store.create_user("admin", "correct horse battery").unwrap();
//! assert!(matches!(
//!     store.authenticate("admin", "correct horse battery").unwrap(),
//!     AuthOutcome::Ok { needs_rehash: false, .. }
//! ));
//! ```
//!
//! # 注入接口（给 SMTP / IMAP / Web）
//!
//! 协议层只依赖下面的**同步 trait**（`Arc<dyn Authenticator>` 等），
//! 由调用方用 `spawn_blocking` 包一层；具体实现就是 [`UserStore`]。

#![forbid(unsafe_code)]

mod alias;
mod cli;
mod error;
mod password;
mod session;
mod store;
mod user;

pub use alias::{AddressResolution, Alias, normalize_alias_address};
pub use cli::{create_user_credentials, create_user_credentials_with};
pub use error::{AuthError, LoginNameError, LoginNameResult, Result};
pub use password::{PasswordHasher, VerifyOutcome, is_legacy_bcrypt_hash};
pub use session::{
    DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS, Session, SessionStore, SessionToken,
    TOKEN_BYTES,
};
pub use store::{
    AuthOutcome, DEFAULT_PASSWORD_HISTORY_LEN, DEFAULT_QUOTA_MIB, FAILURE_WINDOW_SECS,
    HISTORY_VERIFY_BUDGET, LOCKOUT_SECS, LockoutPolicy, MAX_FAILED_ATTEMPTS, SCHEMA_SQL,
    SCHEMA_VERSION, UserStore,
};
pub use user::{
    MAX_PASSWORD_LEN, MAX_USERNAME_LEN, MIN_PASSWORD_LEN, NewUser, User, UsernameError,
    validate_password, validate_username,
};

use std::time::{SystemTime, UNIX_EPOCH};

/// 当前 Unix 秒（UTC）。时间一律 UTC 存储（AGENTS.md §3）。
pub(crate) fn now_unix() -> i64 {
    unix_secs(SystemTime::now())
}

/// [`SystemTime`] → Unix 秒；早于 epoch 或溢出时回退 0。
pub(crate) fn unix_secs(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

/// 认证接口：SMTP / IMAP / POP3 的协议层只依赖本 trait。
///
/// 调用方负责把**同步**调用放进 `spawn_blocking`；实现见 [`UserStore`]。
pub trait Authenticator: Send + Sync {
    /// 校验凭据。**阻塞**：SQLite 读写 + argon2 计算。
    fn authenticate(&self, username: &str, password: &str) -> Result<AuthOutcome>;
}

impl Authenticator for UserStore {
    fn authenticate(&self, username: &str, password: &str) -> Result<AuthOutcome> {
        UserStore::authenticate(self, username, password)
    }
}

/// 别名接口：SMTP 收件人展开 / 投递目标查询。
///
/// 调用方负责 `spawn_blocking`；实现见 [`UserStore`]。
pub trait AliasResolver: Send + Sync {
    /// 解析收件地址到本地账号。**阻塞**：SQLite 读。
    fn resolve(&self, address: &str) -> Result<AddressResolution>;
}

impl AliasResolver for UserStore {
    fn resolve(&self, address: &str) -> Result<AddressResolution> {
        UserStore::resolve(self, address)
    }
}
