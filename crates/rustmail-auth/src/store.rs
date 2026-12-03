//! 用户库：SQLite 连接、schema、CRUD 与 `authenticate` 状态机。
//!
//! 所有 SQL 都是**静态字符串 + 参数绑定**，没有任何值拼接；用户名/地址在
//! 进入 SQL 前先过白名单校验（纵深防御，绑定本身已免疫注入）。
//!
//! # 并发模型
//!
//! [`UserStore`] 本身不持锁：每次操作开一个短连接（WAL 下读写并发安全，
//! `busy_timeout` 处理写冲突），因此可以 `Clone` 后跨线程共享。argon2 计算
//! 在事务外完成，避免长事务阻塞其他登录。

/// 旧库导入结果：`(导入的账号, [(跳过的账号, 原因)])`。
pub type ImportReport = (Vec<String>, Vec<(String, String)>);

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};
use rustmail_core::AuthConfig;

use crate::error::{
    AuthError, LoginNameError, LoginNameResult, Result, map_login_name_unique, map_unique,
};
use crate::now_unix;
use crate::password::{PasswordHasher, VerifyOutcome};
use crate::user::{NewUser, User, validate_password, validate_username};

/// 窗口内允许的最大失败次数，达到即锁定。
/// 账号级兜底锁定阈值（2026-12-02 由 5 提高到 20）。
///
/// 按 IP 的暴力破解由 fail2ban 在 3 次失败时封禁；账号级锁只做兜底，
/// 阈值过低会被"分布式 IP 各试几次"或客户端自动重试误伤（曾把 admin 锁 15 分钟）。
///
/// 这是**默认值**；生产可用 `[auth] max_failed_attempts` 覆盖（见 [`LockoutPolicy`]）。
pub const MAX_FAILED_ATTEMPTS: u32 = 20;
/// 失败计数窗口（秒）：超过窗口的第一次失败重新从 1 计数。
pub const FAILURE_WINDOW_SECS: i64 = 600;
/// 锁定时长（秒）。默认值；生产可用 `[auth] lockout_secs` 覆盖。
pub const LOCKOUT_SECS: i64 = 900;
/// 密码历史默认保留条数（`[auth] password_history_len` 的默认值）。
pub const DEFAULT_PASSWORD_HISTORY_LEN: u32 = 10;
/// 单次认证**最多比对**的历史密码条数（安全审计 A-2）。
///
/// 旧实现按 `password_history_len`（配置上限曾为 1000）逐条跑 argon2id：
/// 改过 10 次密码的账号，一次错密码 = 1（当前）+ 10（历史）= 11 次内存硬计算，
/// 实测 4.20 s vs 未知账号 0.38 s（**11 倍**），既是未认证 CPU 放大，也是可远程
/// 稳定测量的账号存在性时序侧信道。
///
/// 为什么是"有界 argon2 比对"而不是"HMAC 预筛"：
/// - HMAC 预筛需要额外保存密钥（pepper）才能避免"库泄露即可离线爆破历史密码"的
///   安全回退；pepper 又要引入新的运维配置面（密钥文件、轮换、缺失时降级），
///   对一个已经可用的修复来说收益/风险不成正比；
/// - 有界比对不改 schema、不新增密钥、不改变"历史只存 argon2id 哈希"的性质；
/// - 代价是**超过 2 次改密**之前的密码不再被识别为"旧密码"（按普通错误密码计数），
///   这恰好是产品语义里最不重要的部分：旧密码重试几乎都发生在改密后的几秒内。
///
/// 剩余风险：有历史的账号（1 + 2 次）仍比未知账号（1 次 dummy）慢约 3 倍，
/// 由 per-IP 令牌桶限制采样速率（面板 20 次突发 / 30 次每分钟）。
pub const HISTORY_VERIFY_BUDGET: u32 = 2;
/// 新用户默认配额（MiB），与 `StorageConfig::quota_default_mib` 默认值一致。
pub const DEFAULT_QUOTA_MIB: u64 = 1024;
/// schema 版本（`PRAGMA user_version`）。
///
/// 当前只有 1：`users` / `aliases` / `password_history` / `login_names`。
///
/// `password_history` 与 `login_names` 都是**同一版本内的幂等增量**
/// （`CREATE TABLE IF NOT EXISTS`），故意不升 `user_version`：这样回滚到旧二进制时
/// 旧版本仍能识别库（旧代码只读 users/aliases，多余的表被忽略），不需要任何手工 SQL；
/// 升版本号会让旧二进制以"schema 版本过高"拒绝启动，把一次简单回滚变成故障。
pub const SCHEMA_VERSION: i64 = 1;
/// SQLite 忙等超时（毫秒）。
const BUSY_TIMEOUT_MS: u64 = 5000;

/// 建表语句（幂等）。
///
/// `password_history` 通过 `CREATE TABLE IF NOT EXISTS` 在**新旧库**上都生效，
/// 因此老库升级不需要 `ALTER TABLE`（表是新增而不是加列），也不用升版本号。
pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE CHECK (length(username) BETWEEN 1 AND 64),
  password_hash TEXT NOT NULL CHECK (length(password_hash) > 0),
  quota_mib INTEGER NOT NULL DEFAULT 1024 CHECK (quota_mib >= 0),
  is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
  disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_login_at INTEGER,
  failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  locked_until INTEGER
);

CREATE TABLE IF NOT EXISTS aliases (
  address TEXT PRIMARY KEY,
  target_user TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
  is_catch_all INTEGER NOT NULL DEFAULT 0 CHECK (is_catch_all IN (0, 1)),
  forward_to TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_aliases_target ON aliases(target_user);

-- 历史密码（只存哈希）：用于把"客户端还在用旧密码"与"真的输错密码"区分开。
-- 旧密码**不能**登录，只是不计失败/不锁号、日志可区分（详见 security.md §2.1）。
CREATE TABLE IF NOT EXISTS password_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  password_hash TEXT NOT NULL CHECK (length(password_hash) > 0),
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_password_history_user ON password_history(user_id, id DESC);

-- 附加登录名：一个账号可以有多个登录名，都认证到同一主名（users.username）、
-- 都投递到主名的 INBOX。主名不在这张表里（不可改不可删），这里只放新增名。
-- 用户名在库内全局唯一（主键）；同时不能与 users.username 冲突（应用层校验）。
-- 主账号删除时级联清理（FK 在每条连接上都打开：PRAGMA foreign_keys=ON）。
CREATE TABLE IF NOT EXISTS login_names (
  username TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_login_names_user ON login_names(user_id, created_at);
"#;

const INSERT_USER: &str = "INSERT INTO users (username, password_hash, quota_mib, is_admin, disabled, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)";
const SELECT_USER_BY_NAME: &str = "SELECT id, username, password_hash, quota_mib, is_admin, disabled, created_at, updated_at, last_login_at, failed_attempts, locked_until FROM users WHERE username = ?1";
const SELECT_ALL_USERS: &str = "SELECT id, username, password_hash, quota_mib, is_admin, disabled, created_at, updated_at, last_login_at, failed_attempts, locked_until FROM users ORDER BY username";
const DELETE_USER: &str = "DELETE FROM users WHERE username = ?1";
const COUNT_USERS: &str = "SELECT COUNT(*) FROM users";
const UPDATE_PASSWORD: &str = "UPDATE users SET password_hash = ?2, updated_at = ?3, failed_attempts = 0, locked_until = NULL WHERE username = ?1";
const UPDATE_PASSWORD_IF_UNCHANGED: &str =
    "UPDATE users SET password_hash = ?2, updated_at = ?3 WHERE id = ?1 AND password_hash = ?4";
const UPDATE_LOGIN_SUCCESS: &str = "UPDATE users SET last_login_at = ?2, failed_attempts = 0, locked_until = NULL, updated_at = ?2 WHERE id = ?1";
/// 改密前把**当前**哈希追加进历史（同一条语句原子完成"读旧哈希 + 写历史"）。
const INSERT_PASSWORD_HISTORY: &str = "INSERT INTO password_history (user_id, password_hash, created_at) \
  SELECT id, password_hash, ?2 FROM users WHERE username = ?1";
/// 只保留最近 `?2` 条历史（`?2 = 0` 时清空，用于关闭历史或调小长度）。
const TRIM_PASSWORD_HISTORY: &str = "DELETE FROM password_history WHERE user_id = \
  (SELECT id FROM users WHERE username = ?1) AND id NOT IN \
  (SELECT id FROM password_history WHERE user_id = (SELECT id FROM users WHERE username = ?1) ORDER BY id DESC LIMIT ?2)";
/// 该用户的历史哈希（最新在前）；只在"当前密码校验失败"后才查，避免先查历史造成时序差。
const SELECT_PASSWORD_HISTORY: &str =
    "SELECT password_hash FROM password_history WHERE user_id = ?1 ORDER BY id DESC LIMIT ?2";
/// 单条原子语句完成"窗口内计数 + 达到阈值上锁"，避免 read-modify-write 竞态。
///
/// 参数：`?1` user_id、`?2` now、`?3` 窗口秒、`?4` 阈值、`?5` 锁定时长。
const RECORD_FAILURE: &str = "UPDATE users SET \
  failed_attempts = CASE WHEN ?2 - updated_at > ?3 THEN 1 ELSE failed_attempts + 1 END, \
  locked_until = CASE WHEN (CASE WHEN ?2 - updated_at > ?3 THEN 1 ELSE failed_attempts + 1 END) >= ?4 THEN ?2 + ?5 ELSE NULL END, \
  updated_at = ?2 \
  WHERE id = ?1";
const SELECT_LOCK_STATE: &str = "SELECT failed_attempts, locked_until FROM users WHERE id = ?1";
const SET_DISABLED: &str = "UPDATE users SET disabled = ?2, updated_at = ?3 WHERE username = ?1";
const UNLOCK_USER: &str = "UPDATE users SET failed_attempts = 0, locked_until = NULL, updated_at = ?2 WHERE username = ?1";
const SET_ADMIN: &str = "UPDATE users SET is_admin = ?2, updated_at = ?3 WHERE username = ?1";
const SET_QUOTA: &str = "UPDATE users SET quota_mib = ?2, updated_at = ?3 WHERE username = ?1";
/// 新增登录名（主键冲突 = 已被其他账号或本账号占用）。
const INSERT_LOGIN_NAME: &str =
    "INSERT INTO login_names (username, user_id, created_at) VALUES (?1, ?2, ?3)";
/// 登录名 → 主名（**只返回仍然存在的主账号**；账号删了就不会命中）。
const SELECT_LOGIN_PRIMARY: &str = "SELECT u.username FROM login_names l \
  JOIN users u ON u.id = l.user_id WHERE l.username = ?1";
/// 某主账号名下的附加登录名（主名本身不在这张表里）。
const SELECT_LOGIN_NAMES: &str =
    "SELECT username FROM login_names WHERE user_id = ?1 ORDER BY created_at, username";
const COUNT_LOGIN_NAMES: &str = "SELECT COUNT(*) FROM login_names WHERE user_id = ?1";
const LOGIN_NAME_EXISTS: &str = "SELECT EXISTS(SELECT 1 FROM login_names WHERE username = ?1)";
/// 删除限定在指定主账号名下：拿别人的主名删不掉，也不会误删其他账号的登录名。
const DELETE_LOGIN_NAME: &str = "DELETE FROM login_names WHERE username = ?1 \
  AND user_id = (SELECT id FROM users WHERE username = ?2)";

/// `authenticate` 的结论。协议层据此选择 SMTP/IMAP 应答。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    /// 凭据正确。
    ///
    /// `username` 是**库里的规范账号名**（小写）——客户端可能提交 `user@domain`
    /// 或混合大小写，协议层必须用它打开 Maildir，不能再用客户端原始输入，
    /// 否则会产生 `user@domain` 这类错位目录。
    /// `needs_rehash` 表示本次登录触发了惰性重哈希。
    Ok {
        user_id: i64,
        username: String,
        needs_rehash: bool,
    },
    /// 用户名或密码错误（不区分，防账号枚举）。
    BadCredentials,
    /// **命中了历史密码**（管理员改密后客户端仍在用旧密码）。
    ///
    /// 对外语义与 [`AuthOutcome::BadCredentials`] **完全一致**：协议层必须回同样的
    /// 认证失败应答（IMAP `NO [AUTHENTICATIONFAILED]`、SMTP `535`、POP3 `-ERR [AUTH]`），
    /// 不能把"这是旧密码"暴露给客户端。
    ///
    /// 与 `BadCredentials` 的唯一区别在**内部处理**：不计失败次数、不写
    /// `locked_until`（避免客户端自动重试把账号锁死），日志 message 也单独一条，
    /// 让 fail2ban 的认证失败规则不命中这类流量。
    StalePassword,
    /// 账号因失败次数被锁定到 `until`（Unix 秒，UTC）。
    Locked { until: i64 },
    /// 账号被管理员禁用。
    Disabled,
}

/// 锁定 / 密码历史策略（来自配置 `[auth]`，启动时固化，运行期只读）。
///
/// 常量 [`MAX_FAILED_ATTEMPTS`] / [`LOCKOUT_SECS`] / [`DEFAULT_PASSWORD_HISTORY_LEN`]
/// 是默认值；生产用 `[auth] max_failed_attempts`、`lockout_secs`、
/// `password_history_len` 覆盖（越界由 `rustmail_core::Config::validate` 拒绝）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutPolicy {
    /// 窗口内失败多少次上锁（≥1）。
    pub max_failed_attempts: u32,
    /// 锁定时长（秒，≥1）。
    pub lockout_secs: i64,
    /// 密码历史保留条数（0 = 不做旧密码识别）。
    pub password_history_len: u32,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            max_failed_attempts: MAX_FAILED_ATTEMPTS,
            lockout_secs: LOCKOUT_SECS,
            password_history_len: DEFAULT_PASSWORD_HISTORY_LEN,
        }
    }
}

impl LockoutPolicy {
    /// 由 `[auth]` 配置构造；对非法值做防御性下限（配置层已严格校验，
    /// 这里兜住直接调库构造的 `AuthConfig`，避免 0 阈值导致"第一次失败就永久锁"）。
    pub fn from_config(config: &AuthConfig) -> Self {
        Self {
            max_failed_attempts: config.max_failed_attempts.max(1),
            lockout_secs: i64::try_from(config.lockout_secs)
                .unwrap_or(i64::MAX)
                .max(1),
            password_history_len: config.password_history_len,
        }
    }
}

/// 用户库句柄。可 `Clone` 后跨线程共享（内部无锁，每次操作开短连接）。
#[derive(Clone)]
pub struct UserStore {
    pub(crate) db_path: Arc<PathBuf>,
    pub(crate) hasher: Arc<PasswordHasher>,
    pub(crate) default_quota_mib: u64,
    /// 锁定与密码历史策略（启动时从 `[auth]` 固化）。
    pub(crate) policy: LockoutPolicy,
    /// 每账号登录名总数上限（含主名，`[auth] max_login_names`，启动时固化）。
    pub(crate) max_login_names: u32,
}

impl std::fmt::Debug for UserStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserStore")
            .field("db_path", &self.db_path)
            .field("argon2_params", &self.hasher.params())
            .field("legacy_bcrypt", &self.hasher.legacy_bcrypt())
            .field("default_quota_mib", &self.default_quota_mib)
            .field("policy", &self.policy)
            .field("max_login_names", &self.max_login_names)
            .finish()
    }
}

impl UserStore {
    /// 打开（必要时创建）`<data_dir>/rustmail.db`。
    ///
    /// 使用 [`AuthConfig::default`]（生产参数 19MiB/t=2/p=1）。
    ///
    /// # 阻塞
    ///
    /// 创建目录与 SQLite 连接，必须 `spawn_blocking`。
    pub fn open_in_data_dir(data_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open(data_dir.as_ref().join("rustmail.db"))
    }

    /// 打开指定数据库文件，使用默认 [`AuthConfig`]。
    ///
    /// # 阻塞
    ///
    /// 同 [`UserStore::open_in_data_dir`]。
    pub fn open(db_path: impl Into<PathBuf>) -> Result<Self> {
        Self::open_with(db_path, &AuthConfig::default())
    }

    /// 打开指定数据库文件，用显式 [`AuthConfig`] 构造哈希器。
    ///
    /// # 阻塞
    ///
    /// 同 [`UserStore::open_in_data_dir`]。
    pub fn open_with(db_path: impl Into<PathBuf>, config: &AuthConfig) -> Result<Self> {
        Self::open_with_quota(db_path, config, DEFAULT_QUOTA_MIB)
    }

    /// 同 [`UserStore::open_with`]，额外指定新用户默认配额。
    ///
    /// # 阻塞
    ///
    /// 同 [`UserStore::open_in_data_dir`]。
    pub fn open_with_quota(
        db_path: impl Into<PathBuf>,
        config: &AuthConfig,
        default_quota_mib: u64,
    ) -> Result<Self> {
        let db_path = db_path.into();
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            create_dir_0700(parent)?;
        }
        let store = Self {
            db_path: Arc::new(db_path),
            hasher: Arc::new(PasswordHasher::from_config(config)?),
            default_quota_mib,
            policy: LockoutPolicy::from_config(config),
            // 配置层已校验 1..=10；直接构造 AuthConfig 时兜底成"至少 1"（只有主名）。
            max_login_names: config.max_login_names.max(1),
        };
        let conn = store.connect()?;
        store.init_schema(&conn)?;
        tracing::debug!(path = %store.db_path.display(), "users 库已就绪");
        Ok(store)
    }

    /// 数据库文件路径。
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// 哈希器（只读；测试与 CLI 诊断用）。
    pub fn hasher(&self) -> &PasswordHasher {
        &self.hasher
    }

    /// 当前生效的锁定 / 密码历史策略（只读；运维与测试诊断用）。
    pub fn policy(&self) -> LockoutPolicy {
        self.policy
    }

    /// 每账号登录名总数上限（含主名；只读，运维与测试诊断用）。
    pub fn max_login_names(&self) -> u32 {
        self.max_login_names
    }

    /// 新建用户（普通用户 + 默认配额）。
    ///
    /// # 阻塞
    ///
    /// argon2 计算 + SQLite 写入，必须 `spawn_blocking`。
    pub fn create_user(&self, username: &str, password: &str) -> Result<User> {
        self.create_user_full(&NewUser::new(username, password))
    }

    /// 新建用户（可指定配额 / 管理员 / 初始禁用）。
    ///
    /// # 阻塞
    ///
    /// argon2 计算 + SQLite 写入，必须 `spawn_blocking`。
    pub fn create_user_full(&self, new: &NewUser<'_>) -> Result<User> {
        let username = validate_username(new.username)?;
        validate_password(new.password)?;
        let quota = new.quota_mib.unwrap_or(self.default_quota_mib);
        let hash = self.hasher.hash(new.password)?;
        let now = now_unix();
        let conn = self.connect()?;
        // 安全审计 A-5：`users.username` 与 `login_names.username` 是两个独立命名空间，
        // 原实现只靠 `users.username UNIQUE`，新建账号可以静默抢占他人的附加登录名
        // （而 `add_login_name` 是双向检查的）。这里用 **IMMEDIATE 事务**把
        // "检查两表 → 插入"串行化：并发建号 / 并发加登录名最多只有一个赢。
        let tx =
            rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Immediate)?;
        if self.find_conn(&tx, username)?.is_some() || self.login_name_taken(&tx, username)? {
            return Err(AuthError::UserExists(username.to_owned()));
        }
        tx.execute(
            INSERT_USER,
            params![
                username,
                hash,
                i64::try_from(quota).unwrap_or(i64::MAX),
                new.is_admin,
                new.disabled,
                now
            ],
        )
        .map_err(|e| map_unique(e, username))?;
        let user = self
            .find_conn(&tx, username)?
            .ok_or_else(|| AuthError::Database("刚插入的用户读不回来".into()))?;
        tx.commit()?;
        tracing::info!(
            event = "user_created",
            user = username,
            admin = new.is_admin,
            quota_mib = quota,
            "用户已创建"
        );
        Ok(user)
    }

    /// 删除用户；别名通过外键级联删除。返回是否真的删掉了。
    ///
    /// # 阻塞
    ///
    /// SQLite 写入，必须 `spawn_blocking`。
    pub fn delete_user(&self, username: &str) -> Result<bool> {
        let username = validate_username(username)?;
        let conn = self.connect()?;
        let n = conn.execute(DELETE_USER, params![username])?;
        if n > 0 {
            tracing::info!(event = "user_deleted", user = username, "用户已删除");
        }
        Ok(n > 0)
    }

    /// 改密：重置失败计数与锁定状态。
    ///
    /// # 阻塞
    ///
    /// argon2 计算 + SQLite 写入，必须 `spawn_blocking`。
    /// 从旧系统（simplemail）SQLite 库导入账号：保留原 bcrypt 哈希，用户无需改密码。
    ///
    /// 读取旧库 `users(username, password_hash, quota_limit, is_admin)`：
    /// - 已存在的账号**跳过**（不覆盖密码）；
    /// - `quota_limit` 字节 → `quota_mib`（向上取整，最小 1）；
    /// - 只接受 bcrypt 哈希（`$2a/$2b/$2x/$2y`），其他格式跳过并记录警告。
    ///
    /// 返回 `(导入的账号名, 跳过的账号名及原因)`。
    pub fn import_legacy_users(&self, legacy_db: &std::path::Path) -> Result<ImportReport> {
        if !legacy_db.is_file() {
            return Err(AuthError::Database(format!(
                "旧账号库不存在: {}",
                legacy_db.display()
            )));
        }
        let legacy = rusqlite::Connection::open_with_flags(
            legacy_db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|e| AuthError::Database(format!("打开旧账号库失败: {e}")))?;
        let mut stmt = legacy
            .prepare("SELECT username, password_hash, quota_limit, is_admin FROM users")
            .map_err(|e| AuthError::Database(format!("读取旧账号表失败: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2).unwrap_or(0),
                    row.get::<_, i64>(3).unwrap_or(0),
                ))
            })
            .map_err(|e| AuthError::Database(format!("遍历旧账号失败: {e}")))?;

        let mut imported = Vec::new();
        let mut skipped = Vec::new();
        let conn = self.connect()?;
        for row in rows {
            let (username, hash, quota_bytes, is_admin) =
                row.map_err(|e| AuthError::Database(format!("读取旧账号行失败: {e}")))?;
            if !crate::password::is_legacy_bcrypt_hash(&hash) {
                skipped.push((username, "非 bcrypt 哈希".to_string()));
                continue;
            }
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE username = ?1)",
                    params![username],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            if exists {
                skipped.push((username, "已存在".to_string()));
                continue;
            }
            let quota_mib = (quota_bytes.max(0) as u64).div_ceil(1024 * 1024);
            let now = now_unix();
            conn.execute(
                "INSERT INTO users (username, password_hash, quota_mib, is_admin, disabled, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?5)",
                params![
                    username,
                    hash,
                    i64::try_from(quota_mib.max(1)).unwrap_or(i64::MAX),
                    is_admin != 0,
                    now
                ],
            )
            .map_err(|e| AuthError::Database(format!("导入 {username} 失败: {e}")))?;
            imported.push(username);
        }
        tracing::info!(
            imported = imported.len(),
            skipped = skipped.len(),
            "旧账号导入完成（保留 bcrypt 哈希，登录后惰性升级）"
        );
        let report: ImportReport = (imported, skipped);
        Ok(report)
    }

    /// 改密：新密码**立即生效**；旧密码不再能登录。
    ///
    /// 改密前把当前哈希写入 `password_history`（保留最近
    /// [`LockoutPolicy::password_history_len`] 条），这样 [`Self::authenticate`]
    /// 能把"客户端还在用旧密码"和"真的输错密码"区分开：前者不计失败、不锁号、
    /// 日志单独一条（见 [`AuthOutcome::StalePassword`]）。
    ///
    /// `password_history_len = 0` 时不做历史（行为与旧版本一致）。
    ///
    /// # 阻塞
    ///
    /// argon2 计算 + SQLite 写入，必须 `spawn_blocking`。
    pub fn set_password(&self, username: &str, password: &str) -> Result<()> {
        let username = validate_username(username)?;
        validate_password(password)?;
        let hash = self.hasher.hash(password)?;
        let now = now_unix();
        let history_len = self.policy.password_history_len;
        let conn = self.connect()?;
        // 写事务用 `IMMEDIATE`：先拿写锁再读旧哈希，避免并发改密时读到过期快照
        // （DEFERRED 在 WAL 下升级写锁可能直接报 SQLITE_BUSY_SNAPSHOT，busy_timeout 不重试）。
        let tx =
            rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Immediate)?;
        if history_len > 0 {
            tx.execute(INSERT_PASSWORD_HISTORY, params![username, now])?;
        }
        let n = tx.execute(UPDATE_PASSWORD, params![username, hash, now])?;
        if n == 0 {
            // 事务未提交，drop 即回滚（历史里不会留下"幽灵"哈希）。
            return Err(AuthError::UserNotFound(username.to_owned()));
        }
        tx.execute(
            TRIM_PASSWORD_HISTORY,
            params![username, i64::from(history_len)],
        )?;
        tx.commit()?;
        tracing::info!(
            event = "password_changed",
            user = username,
            history_len,
            "密码已更新（旧密码立即失效；历史密码仅用于区分客户端重试，不能登录）"
        );
        Ok(())
    }

    /// 按用户名查用户。
    ///
    /// # 阻塞
    ///
    /// SQLite 读，必须 `spawn_blocking`。
    pub fn find(&self, username: &str) -> Result<Option<User>> {
        let username = validate_username(username)?;
        let conn = self.connect()?;
        self.find_conn(&conn, username)
    }

    /// 列出全部用户（按用户名排序）。
    ///
    /// # 阻塞
    ///
    /// SQLite 读，必须 `spawn_blocking`。
    pub fn list(&self) -> Result<Vec<User>> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(SELECT_ALL_USERS)?;
        let rows = stmt.query_map([], user_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// 用户总数。
    ///
    /// # 阻塞
    ///
    /// SQLite 读，必须 `spawn_blocking`。
    pub fn count(&self) -> Result<u64> {
        let conn = self.connect()?;
        let n: i64 = conn.query_row(COUNT_USERS, [], |row| row.get(0))?;
        Ok(n.max(0) as u64)
    }

    /// 启用/禁用账号。
    ///
    /// # 阻塞
    ///
    /// SQLite 写入，必须 `spawn_blocking`。
    pub fn set_disabled(&self, username: &str, disabled: bool) -> Result<()> {
        self.update_flag(SET_DISABLED, username, disabled)
    }

    /// 解除锁定并清零失败计数（管理员操作；改密也会自动解除）。
    ///
    /// # 阻塞
    ///
    /// SQLite 写入，必须 `spawn_blocking`。
    pub fn unlock(&self, username: &str) -> Result<()> {
        let username = validate_username(username)?;
        let conn = self.connect()?;
        let n = conn.execute(UNLOCK_USER, params![username, now_unix()])?;
        if n == 0 {
            return Err(AuthError::UserNotFound(username.to_owned()));
        }
        tracing::info!(event = "user_unlocked", user = username, "账号已解锁");
        Ok(())
    }

    /// 设置管理员标志。
    ///
    /// # 阻塞
    ///
    /// SQLite 写入，必须 `spawn_blocking`。
    pub fn set_admin(&self, username: &str, is_admin: bool) -> Result<()> {
        self.update_flag(SET_ADMIN, username, is_admin)
    }

    /// 设置邮箱配额（MiB）。
    ///
    /// # 阻塞
    ///
    /// SQLite 写入，必须 `spawn_blocking`。
    pub fn set_quota(&self, username: &str, quota_mib: u64) -> Result<()> {
        let username = validate_username(username)?;
        let conn = self.connect()?;
        let quota = i64::try_from(quota_mib).unwrap_or(i64::MAX);
        let n = conn.execute(SET_QUOTA, params![username, quota, now_unix()])?;
        if n == 0 {
            return Err(AuthError::UserNotFound(username.to_owned()));
        }
        tracing::info!(
            event = "quota_changed",
            user = username,
            quota_mib,
            "配额已更新"
        );
        Ok(())
    }

    // ------------------------------------------------------------ 附加登录名
    //
    // 需求（2026-12-02 用户确认）：
    // - 主名 = `users.username`：**不可改、不可删**；
    // - 新增名只存在于 `login_names`：可增可删，认证到主名、投递到主名 `INBOX`；
    // - 每账号登录名总数（含主名）不超过 `[auth] max_login_names`（默认 2）；
    // - 登录名与 `users.username` 及其它 `login_names` **全局唯一**。

    /// 给 `primary_username` 新增一个登录名 `new_name`。
    ///
    /// 校验顺序：两个名字的字符集（[`validate_username`]）→ 主名存在 → 全局唯一
    /// （`users.username` / `login_names`）→ 总数上限。写事务用 `IMMEDIATE`：
    /// 并发添加被串行化，"查上限 + 插入"不会两个都成功。
    ///
    /// 新增名**不建** Maildir：投递与认证都归一成主名，邮件落主名 INBOX。
    ///
    /// # 阻塞
    ///
    /// SQLite 读写，必须 `spawn_blocking`。
    pub fn add_login_name(&self, primary_username: &str, new_name: &str) -> LoginNameResult {
        let primary = validate_username(primary_username)?;
        let new_name = validate_username(new_name)?;
        let max = self.max_login_names.max(1);
        let conn = self.connect()?;
        let tx =
            rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Immediate)?;
        let Some(user) = self.find_conn(&tx, primary)? else {
            return Err(LoginNameError::UserNotFound(primary.to_owned()));
        };
        // 主名本身、其它账号的主名都算"已存在"；登录名再查 `login_names`。
        if new_name == primary || self.find_conn(&tx, new_name)?.is_some() {
            return Err(LoginNameError::Exists(new_name.to_owned()));
        }
        if self.login_name_taken(&tx, new_name)? {
            return Err(LoginNameError::Exists(new_name.to_owned()));
        }
        let extras = self.login_name_count(&tx, user.id)?;
        // 总数 = 1（主名）+ 附加名；加完不能超过上限。
        if extras + 1 >= i64::from(max) {
            return Err(LoginNameError::Limit { max });
        }
        tx.execute(INSERT_LOGIN_NAME, params![new_name, user.id, now_unix()])
            .map_err(|e| map_login_name_unique(e, new_name))?;
        tx.commit()?;
        tracing::info!(
            event = "login_name_added",
            user = primary,
            login = new_name,
            total = extras + 2,
            "登录名已添加（认证到主名、投递到主名 INBOX）"
        );
        Ok(())
    }

    /// 删除 `primary_username` 名下的登录名 `name`；删除后该地址立即失效。
    ///
    /// 主名不可删（[`LoginNameError::PrimaryNotRemovable`]）。删除语句限定在
    /// 指定主账号名下：拿别人的主名当参数删不掉任何东西，也不会误删其他账号的登录名。
    ///
    /// # 阻塞
    ///
    /// SQLite 写，必须 `spawn_blocking`。
    pub fn remove_login_name(&self, primary_username: &str, name: &str) -> LoginNameResult {
        let primary = validate_username(primary_username)?;
        let name = validate_username(name)?;
        if name == primary {
            return Err(LoginNameError::PrimaryNotRemovable(name.to_owned()));
        }
        let conn = self.connect()?;
        if self.find_conn(&conn, primary)?.is_none() {
            return Err(LoginNameError::UserNotFound(primary.to_owned()));
        }
        let n = conn.execute(DELETE_LOGIN_NAME, params![name, primary])?;
        if n == 0 {
            return Err(LoginNameError::NotFound(name.to_owned()));
        }
        tracing::info!(
            event = "login_name_removed",
            user = primary,
            login = name,
            "登录名已删除"
        );
        Ok(())
    }

    /// 列出账号的全部登录名：**主名排第一**，其后是新增名（按创建顺序）。
    ///
    /// # 阻塞
    ///
    /// SQLite 读，必须 `spawn_blocking`。
    pub fn list_login_names(&self, primary_username: &str) -> Result<Vec<String>> {
        let primary = validate_username(primary_username)?;
        let conn = self.connect()?;
        let Some(user) = self.find_conn(&conn, primary)? else {
            return Err(AuthError::UserNotFound(primary.to_owned()));
        };
        let mut out = vec![user.username];
        let mut stmt = conn.prepare_cached(SELECT_LOGIN_NAMES)?;
        let rows = stmt.query_map(params![user.id], |row| row.get::<_, String>(0))?;
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// 登录名 → 主名；不是已知登录名时返回 `None`。
    ///
    /// `users.username` 直接命中（返回主名自身）；否则查 `login_names`，返回所属主名。
    /// 大小写不敏感；字符集不合法与未知登录名都返回 `None`——认证与投递都是不可信
    /// 输入，"格式不对"不是内部错误。
    ///
    /// # 阻塞
    ///
    /// SQLite 读，必须 `spawn_blocking`。
    pub fn resolve_login(&self, name: &str) -> Result<Option<String>> {
        let lowered = name.to_ascii_lowercase();
        let Ok(name) = validate_username(&lowered) else {
            return Ok(None);
        };
        let conn = self.connect()?;
        if self.find_conn(&conn, name)?.is_some() {
            return Ok(Some(name.to_owned()));
        }
        let mut stmt = conn.prepare_cached(SELECT_LOGIN_PRIMARY)?;
        let primary = stmt
            .query_row(params![name], |row| row.get::<_, String>(0))
            .optional()?;
        Ok(primary)
    }

    /// 附加登录名是否已被任意账号占用。
    fn login_name_taken(&self, conn: &Connection, name: &str) -> Result<bool> {
        let mut stmt = conn.prepare_cached(LOGIN_NAME_EXISTS)?;
        let exists: i64 = stmt.query_row(params![name], |row| row.get(0))?;
        Ok(exists != 0)
    }

    /// 某主账号名下的附加登录名数量（不含主名）。
    fn login_name_count(&self, conn: &Connection, user_id: i64) -> Result<i64> {
        let n: i64 = conn.query_row(COUNT_LOGIN_NAMES, params![user_id], |row| row.get(0))?;
        Ok(n)
    }

    /// 认证：argon2id 校验 + 失败计数/锁定 + 历史密码识别 + 惰性重哈希。
    ///
    /// 顺序：用户名格式（非法直接 `BadCredentials`）→ 查库（不存在跑等时校验）
    /// → 禁用 → 锁定 → 校验当前密码 → 当前密码失败后**才**比对历史密码
    /// （命中返回 [`AuthOutcome::StalePassword`]，不计失败、不锁号）→
    /// 都没命中才原子计数、达到 [`LockoutPolicy::max_failed_attempts`] 时上锁并返回
    /// [`AuthOutcome::Locked`]。
    ///
    /// # 阻塞
    ///
    /// argon2 计算 + 多次 SQLite 读写，必须 `spawn_blocking`。
    /// 认证入口：先把登录名归一成主名，再走密码校验。
    ///
    /// 归一路径（全部大小写不敏感）：
    /// 1. 输入是主名（`users.username`）→ 主名自身；
    /// 2. 输入是新增登录名（`login_names`）→ 所属主名；
    /// 3. 旧客户端把登录名写成 `user@domain` → 退回 `@` 之前的本地部分再试 1/2。
    ///
    /// 归一之后统一交给 `Self::authenticate_exact`：密码、密码历史、失败计数与锁定
    /// 都挂在**主账号**上，因此新增登录名与主名行为完全一致（含旧密码
    /// [`AuthOutcome::StalePassword`]）。成功时返回的 [`AuthOutcome::Ok::username`]
    /// 一律是主名，协议层据此打开主名 Maildir。
    pub fn authenticate(&self, username: &str, password: &str) -> Result<AuthOutcome> {
        // 账号名大小写不敏感：客户端可能发 `Alice@MAIL.example.com`。
        let lowered = username.to_ascii_lowercase();
        let mut candidates = vec![lowered.as_str()];
        if let Some((local, _domain)) = lowered.split_once('@')
            && !local.is_empty()
            && local != lowered
        {
            candidates.push(local);
        }
        // 已知登录名（主名或新增名）→ 直接按主名校验。命中后不再尝试其余候选：
        // 否则一次登录会跑两轮 argon2，失败计数也可能被记两次。
        for candidate in &candidates {
            if let Some(primary) = self.resolve_login(candidate)? {
                if primary != *candidate {
                    tracing::debug!(
                        event = "auth_login_name_resolved",
                        login = *candidate,
                        user = %primary,
                        "登录名已归一为主名"
                    );
                }
                return self.authenticate_exact(&primary, password);
            }
        }
        // 全部候选都不是已知登录名：走原路径（未知账号仍跑等时校验，不泄漏存在性）。
        self.authenticate_exact(candidates.last().copied().unwrap_or_default(), password)
    }

    fn authenticate_exact(&self, username: &str, password: &str) -> Result<AuthOutcome> {
        let username = match validate_username(username) {
            Ok(name) => name,
            Err(e) => {
                tracing::debug!(event = "auth_failure", reason = "invalid_username", error = %e);
                return Ok(AuthOutcome::BadCredentials);
            }
        };
        let now = now_unix();
        let conn = self.connect()?;
        let Some(user) = self.find_conn(&conn, username)? else {
            // 等时：不存在也跑一次 argon2，避免响应时间枚举账号。
            self.hasher.verify_dummy(password)?;
            tracing::warn!(
                event = "auth_failure",
                user = username,
                reason = "unknown_user"
            );
            return Ok(AuthOutcome::BadCredentials);
        };
        if user.disabled {
            // 安全审计 A-2/A-7：禁用分支也必须付一次 argon2id 成本，否则
            // "禁用账号"（0 次）与"未知账号"（1 次 dummy）的响应时间可区分。
            self.hasher.verify_dummy(password)?;
            tracing::warn!(event = "auth_failure", user = username, reason = "disabled");
            return Ok(AuthOutcome::Disabled);
        }
        if let Some(until) = user.locked_until.filter(|until| *until > now) {
            // 同上：锁定分支与未知账号等时（锁定状态本身已由"账号锁"公开，
            // 但不能让攻击者用时间差区分"锁定 / 不存在"）。
            self.hasher.verify_dummy(password)?;
            tracing::warn!(event = "auth_failure", user = username, reason = "locked");
            return Ok(AuthOutcome::Locked { until });
        }
        match self.hasher.verify(password, &user.password_hash) {
            Ok(VerifyOutcome::Verified { needs_rehash }) => {
                self.finish_success(&conn, &user, password, now, needs_rehash)?;
                tracing::info!(
                    event = "auth_success",
                    user = username,
                    rehash = needs_rehash
                );
                Ok(AuthOutcome::Ok {
                    user_id: user.id,
                    username: user.username.clone(),
                    needs_rehash,
                })
            }
            // 当前密码失败**之后**才比对历史密码（顺序很重要：不能先查历史，
            // 否则历史命中与否会带来不同的 argon2 次数/时序，泄漏"这是旧密码"）。
            Ok(VerifyOutcome::Mismatch) => {
                self.after_current_password_failure(&conn, &user, password, now, "bad_password")
            }
            Err(e) => {
                tracing::warn!(
                    event = "auth_failure",
                    user = username,
                    reason = "hash_error",
                    error = %e
                );
                self.after_current_password_failure(&conn, &user, password, now, "hash_error")
            }
        }
    }

    fn finish_success(
        &self,
        conn: &Connection,
        user: &User,
        password: &str,
        now: i64,
        needs_rehash: bool,
    ) -> Result<()> {
        let new_hash = if needs_rehash {
            Some(self.hasher.hash(password)?)
        } else {
            None
        };
        let tx = conn.unchecked_transaction()?;
        tx.execute(UPDATE_LOGIN_SUCCESS, params![user.id, now])?;
        if let Some(hash) = new_hash {
            // 条件写回：并发改密时不要覆盖新密码。
            tx.execute(
                UPDATE_PASSWORD_IF_UNCHANGED,
                params![user.id, hash, now, user.password_hash],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// 当前密码校验失败后的统一收尾：先判"是不是历史密码"，再决定计数/上锁。
    ///
    /// 历史密码命中时**不写任何库**（不计 `failed_attempts`、不写 `locked_until`），
    /// 只记 INFO `event="auth_stale_password"`；对外返回
    /// [`AuthOutcome::StalePassword`]（协议层必须映射成与普通失败相同的应答）。
    fn after_current_password_failure(
        &self,
        conn: &Connection,
        user: &User,
        password: &str,
        now: i64,
        reason: &str,
    ) -> Result<AuthOutcome> {
        if self.policy.password_history_len > 0
            && self.is_stale_password(conn, user.id, password)?
        {
            tracing::info!(
                event = "auth_stale_password",
                user = user.username,
                reason,
                "旧密码命中：不计失败、不锁号（客户端需要更新密码）"
            );
            return Ok(AuthOutcome::StalePassword);
        }
        self.finish_failure(conn, user, now, reason)
    }

    /// 密码是否命中该用户的历史密码（管理员改密后被替换掉的旧密码）。
    ///
    /// 只读；每个候选哈希都走同一条 argon2 校验路径（与正常校验同成本，不产生
    /// 可区分的时序）。历史表为空时立即返回 `false`，不额外付出成本。
    ///
    /// **有界**（安全审计 A-2）：最多只比对最近 [`HISTORY_VERIFY_BUDGET`] 条历史。
    /// 原实现按 `password_history_len`（上限曾为 1000）逐条跑 argon2id，单次错密码
    /// 最坏 1001 次内存硬计算，并与"未知账号 1 次"形成 11 倍可测量时序差。
    /// 现在最坏 1 + 2 = 3 次；更早的旧密码按普通错误密码计数（这是刻意取舍，
    /// 见 [`HISTORY_VERIFY_BUDGET`] 的论证）。
    fn is_stale_password(&self, conn: &Connection, user_id: i64, password: &str) -> Result<bool> {
        let budget = self.policy.password_history_len.min(HISTORY_VERIFY_BUDGET);
        if budget == 0 {
            return Ok(false);
        }
        let mut stmt = conn.prepare_cached(SELECT_PASSWORD_HISTORY)?;
        let hashes = stmt
            .query_map(params![user_id, i64::from(budget)], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for hash in hashes {
            if matches!(
                self.hasher.verify(password, &hash),
                Ok(VerifyOutcome::Verified { .. })
            ) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn finish_failure(
        &self,
        conn: &Connection,
        user: &User,
        now: i64,
        reason: &str,
    ) -> Result<AuthOutcome> {
        let (attempts, locked_until) = self.record_failure(conn, user.id, now)?;
        let locked = locked_until.filter(|until| *until > now);
        tracing::warn!(
            event = "auth_failure",
            user = user.username,
            reason,
            failed_attempts = attempts,
            locked_until = locked.unwrap_or_default(),
        );
        Ok(match locked {
            Some(until) => AuthOutcome::Locked { until },
            None => AuthOutcome::BadCredentials,
        })
    }

    fn record_failure(
        &self,
        conn: &Connection,
        user_id: i64,
        now: i64,
    ) -> Result<(u32, Option<i64>)> {
        conn.execute(
            RECORD_FAILURE,
            params![
                user_id,
                now,
                FAILURE_WINDOW_SECS,
                self.policy.max_failed_attempts,
                self.policy.lockout_secs
            ],
        )?;
        let state = conn.query_row(SELECT_LOCK_STATE, params![user_id], |row| {
            Ok((row.get::<_, u32>(0)?, row.get::<_, Option<i64>>(1)?))
        })?;
        Ok(state)
    }

    fn update_flag(&self, sql: &str, username: &str, value: bool) -> Result<()> {
        let username = validate_username(username)?;
        let conn = self.connect()?;
        let n = conn.execute(sql, params![username, value, now_unix()])?;
        if n == 0 {
            return Err(AuthError::UserNotFound(username.to_owned()));
        }
        tracing::info!(event = "user_updated", user = username, "用户标志已更新");
        Ok(())
    }

    /// # 阻塞
    ///
    /// SQLite 读；调用方已处于阻塞上下文（`spawn_blocking` 内的上层方法）。
    pub(crate) fn find_conn(&self, conn: &Connection, username: &str) -> Result<Option<User>> {
        let mut stmt = conn.prepare_cached(SELECT_USER_BY_NAME)?;
        let mut rows = stmt.query(params![username])?;
        match rows.next()? {
            Some(row) => Ok(Some(user_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// 打开一个短连接（WAL + busy_timeout + 外键约束）。
    ///
    /// # 阻塞
    ///
    /// 文件打开 + pragma 设置；只在阻塞线程池内调用。
    pub(crate) fn connect(&self) -> Result<Connection> {
        let conn = Connection::open(self.db_path.as_path())?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(AuthError::Database(format!(
                "无法启用 WAL（journal_mode={mode}）"
            )));
        }
        conn.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;")?;
        Ok(conn)
    }

    /// 建表 + schema 迁移（幂等，可重复执行）。
    ///
    /// - 新库（`user_version=0`）：建全部表后写入当前版本；
    /// - 已上线库（`user_version=1`，没有 `password_history`）：`SCHEMA_SQL` 里的
    ///   `CREATE TABLE IF NOT EXISTS password_history` 自动补表，**不升版本号**
    ///   （见 [`SCHEMA_VERSION`] 的说明：保留旧二进制的回滚能力）；
    /// - 版本高于本程序支持的：拒绝启动（防止新版库被旧二进制写坏）。
    fn init_schema(&self, conn: &Connection) -> Result<()> {
        conn.execute_batch(SCHEMA_SQL)?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(AuthError::Database(format!(
                "users 库 schema 版本 {version} 高于本程序支持的 {SCHEMA_VERSION}"
            )));
        }
        if version < SCHEMA_VERSION {
            conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
            tracing::info!(
                event = "schema_migrated",
                from = version,
                to = SCHEMA_VERSION,
                "users 库 schema 已初始化"
            );
        }
        Ok(())
    }
}

fn user_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        quota_mib: row.get::<_, i64>(3)?.max(0) as u64,
        is_admin: row.get(4)?,
        disabled: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
        last_login_at: row.get(8)?,
        failed_attempts: row.get(9)?,
        locked_until: row.get(10)?,
    })
}

fn create_dir_0700(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|e| AuthError::io(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &tempfile::TempDir) -> UserStore {
        let config = AuthConfig {
            argon2_memory_kib: 1024,
            argon2_iterations: 1,
            argon2_parallelism: 1,
            legacy_bcrypt: true,
            ..AuthConfig::default()
        };
        UserStore::open_with(dir.path().join("rustmail.db"), &config).unwrap()
    }

    /// 造一个 simplemail 风格的旧库。
    fn legacy_db(dir: &tempfile::TempDir, rows: &[(&str, &str, i64, i64)]) -> std::path::PathBuf {
        let path = dir.path().join("simplemail.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
             password_hash TEXT NOT NULL, quota_limit INTEGER NOT NULL DEFAULT 524288000,
             quota_used INTEGER NOT NULL DEFAULT 0, is_admin INTEGER NOT NULL DEFAULT 0);",
        )
        .unwrap();
        for (name, hash, quota, admin) in rows {
            conn.execute(
                "INSERT INTO users (username, password_hash, quota_limit, is_admin) VALUES (?1,?2,?3,?4)",
                params![name, hash, quota, admin],
            )
            .unwrap();
        }
        path
    }

    /// 形如 bcrypt 的固定串（只用于导入/跳过逻辑测试，不参与真实校验）。
    const BCRYPT_OLD: &str = "$2b$04$J9xIXn3rQ0m6nM0h6n0Q0e0Z0Z0Z0Z0Z0Z0Z0Z0Z0Z0Z0Z0Z0Z0Z0Z";

    /// 取 `Ok` 里的规范用户名；其他结论直接 panic，避免测试静默通过。
    fn canonical(outcome: AuthOutcome) -> String {
        match outcome {
            AuthOutcome::Ok { username, .. } => username,
            other => panic!("期望认证成功，实际 {other:?}"),
        }
    }

    #[test]
    fn authenticates_with_full_email_as_username() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        store.create_user("alice", "correct horse battery").unwrap();
        // 旧客户端常用完整邮箱当登录名：必须归一成库里的规范账号名。
        assert_eq!(
            canonical(
                store
                    .authenticate("alice@example.com", "correct horse battery")
                    .unwrap()
            ),
            "alice"
        );
        assert_eq!(
            canonical(
                store
                    .authenticate("alice@mail.example.com", "correct horse battery")
                    .unwrap()
            ),
            "alice"
        );
        // 大小写不敏感，同样归一到规范名。
        assert_eq!(
            canonical(
                store
                    .authenticate("Alice@MAIL.Example.COM", "correct horse battery")
                    .unwrap()
            ),
            "alice"
        );
        // 裸账号行为不变，规范名就是自己。
        assert_eq!(
            canonical(
                store
                    .authenticate("alice", "correct horse battery")
                    .unwrap()
            ),
            "alice"
        );
        // 密码错误仍然失败
        assert!(matches!(
            store
                .authenticate("alice@example.com", "wrong password")
                .unwrap(),
            AuthOutcome::BadCredentials
        ));
        // 不存在的账号不会因为带域而通过
        assert!(matches!(
            store
                .authenticate("nobody@example.com", "correct horse battery")
                .unwrap(),
            AuthOutcome::BadCredentials
        ));
    }

    #[test]
    fn imports_legacy_bcrypt_account_and_upgrades_on_login() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let legacy = legacy_db(&dir, &[("alice", BCRYPT_OLD, 524_288_000, 1)]);
        let (imported, skipped) = store.import_legacy_users(&legacy).unwrap();
        assert_eq!(imported, vec!["alice".to_string()]);
        assert!(skipped.is_empty());
        let user = store.find("alice").unwrap().unwrap();
        assert!(user.is_admin);
        assert_eq!(user.quota_mib, 500);
    }

    #[test]
    fn import_skips_existing_and_non_bcrypt_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        store.create_user("alice", "newpass123").unwrap();
        let legacy = legacy_db(
            &dir,
            &[
                ("alice", BCRYPT_OLD, 1024, 0),
                ("baduser", "$argon2id$abc", 1024, 0),
            ],
        );
        let (imported, skipped) = store.import_legacy_users(&legacy).unwrap();
        assert!(imported.is_empty());
        assert_eq!(skipped.len(), 2);
        assert_eq!(skipped[0].0, "alice");
        assert!(skipped[0].1.contains("已存在"));
        assert_eq!(skipped[1].0, "baduser");
        assert!(skipped[1].1.contains("bcrypt"));
        // 已存在账号的密码未被覆盖
        assert!(matches!(
            store.authenticate("alice", "newpass123").unwrap(),
            AuthOutcome::Ok { .. }
        ));
    }

    #[test]
    fn import_missing_legacy_db_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        assert!(
            store
                .import_legacy_users(&dir.path().join("nope.db"))
                .is_err()
        );
    }

    #[test]
    fn schema_is_created_and_wal_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let conn = store.connect().unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('users','aliases')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 2);
    }

    #[test]
    fn reopen_keeps_users() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = store(&dir);
            store.create_user("alice", "password 1234").unwrap();
        }
        let store = store(&dir);
        assert_eq!(store.count().unwrap(), 1);
        assert_eq!(store.find("alice").unwrap().unwrap().username, "alice");
    }

    #[test]
    fn login_names_schema_is_idempotent_and_does_not_bump_version() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = store(&dir);
            let conn = store.connect().unwrap();
            let tables: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='login_names'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(tables, 1, "启动时必须建出 login_names 表");
            store.create_user("alice", "password 1234").unwrap();
            store.add_login_name("alice", "alice-alt").unwrap();
        }
        // 重开两次：建表幂等、已有登录名保留、`user_version` 仍是 1
        // （不升版本号，保留旧二进制回滚能力，见 SCHEMA_VERSION 的说明）。
        for _ in 0..2 {
            let store = store(&dir);
            let conn = store.connect().unwrap();
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION);
            assert_eq!(
                store.list_login_names("alice").unwrap(),
                vec!["alice".to_string(), "alice-alt".to_string()]
            );
        }
    }

    #[test]
    fn concurrent_add_of_same_login_name_succeeds_only_once() {
        let dir = tempfile::tempdir().unwrap();
        // 上限调大，让"唯一性"而不是"上限"成为并发争用的裁决点。
        let config = AuthConfig {
            argon2_memory_kib: 1024,
            argon2_iterations: 1,
            argon2_parallelism: 1,
            legacy_bcrypt: false,
            max_login_names: 10,
            ..AuthConfig::default()
        };
        let store = UserStore::open_with(dir.path().join("rustmail.db"), &config).unwrap();
        store.create_user("alice", "password 1234").unwrap();
        let threads = 8;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
        let mut handles = Vec::new();
        for _ in 0..threads {
            let store = store.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                store.add_login_name("alice", "shared")
            }));
        }
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().expect("线程 panic"))
            .collect();
        let ok = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(ok, 1, "并发添加同名登录名只能成功 1 个: {results:?}");
        for result in results.iter().filter(|result| result.is_err()) {
            assert!(
                matches!(result, Err(LoginNameError::Exists(name)) if name == "shared"),
                "失败方必须是'已存在'而不是其它错误: {result:?}"
            );
        }
        assert_eq!(
            store.list_login_names("alice").unwrap(),
            vec!["alice".to_string(), "shared".to_string()]
        );
    }
}
