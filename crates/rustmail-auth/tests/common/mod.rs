//! 集成测试公共辅助。每个 test crate 独立编译本模块，未用到的函数允许 dead_code。
#![allow(dead_code)]

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rustmail_auth::UserStore;
use rustmail_core::AuthConfig;

/// 测试降参：1 MiB / t=1 / p=1，单次 argon2 约 1ms。
pub fn fast_config() -> AuthConfig {
    AuthConfig {
        argon2_memory_kib: 1024,
        argon2_iterations: 1,
        argon2_parallelism: 1,
        legacy_bcrypt: true,
        ..AuthConfig::default()
    }
}

/// 指定 t 参数的配置（验证"参数变更触发重哈希"）。
pub fn config_with_t(t_cost: u32) -> AuthConfig {
    AuthConfig {
        argon2_iterations: t_cost,
        ..fast_config()
    }
}

/// 打开临时目录下的 `rustmail.db`（快速参数）。
pub fn open_fast(db: &Path) -> UserStore {
    UserStore::open_with(db, &fast_config()).unwrap()
}

/// 用显式配置打开。
pub fn open_with(db: &Path, config: &AuthConfig) -> UserStore {
    UserStore::open_with(db, config).unwrap()
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn connect(db: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(db).unwrap()
}

/// 直接插入一行用户（用于伪造旧 bcrypt 哈希 / 损坏数据等测试前置状态）。
pub fn insert_raw_user(db: &Path, username: &str, password_hash: &str) {
    let ts = now();
    connect(db)
        .execute(
            "INSERT INTO users (username, password_hash, quota_mib, is_admin, disabled, created_at, updated_at) \
             VALUES (?1, ?2, 1024, 0, 0, ?3, ?3)",
            rusqlite::params![username, password_hash, ts],
        )
        .unwrap();
}

/// 读取库里的哈希字符串。
pub fn stored_hash(db: &Path, username: &str) -> String {
    connect(db)
        .query_row(
            "SELECT password_hash FROM users WHERE username = ?1",
            rusqlite::params![username],
            |row| row.get(0),
        )
        .unwrap()
}

/// 读取 `(failed_attempts, locked_until)`。
pub fn lock_state(db: &Path, username: &str) -> (u32, Option<i64>) {
    connect(db)
        .query_row(
            "SELECT failed_attempts, locked_until FROM users WHERE username = ?1",
            rusqlite::params![username],
            |row| Ok((row.get(0).unwrap(), row.get(1).unwrap())),
        )
        .unwrap()
}

/// 直接改写 `locked_until`（模拟锁到期/管理员改库）。
pub fn force_locked_until(db: &Path, username: &str, until: i64) {
    connect(db)
        .execute(
            "UPDATE users SET locked_until = ?2 WHERE username = ?1",
            rusqlite::params![username, until],
        )
        .unwrap();
}

/// 直接改写 `updated_at`（模拟失败窗口过去）。
pub fn force_updated_at(db: &Path, username: &str, ts: i64) {
    connect(db)
        .execute(
            "UPDATE users SET updated_at = ?2 WHERE username = ?1",
            rusqlite::params![username, ts],
        )
        .unwrap();
}

/// 用户表行数（验证 SQL 注入没有破坏 schema）。
pub fn user_count(db: &Path) -> i64 {
    connect(db)
        .query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))
        .unwrap()
}

/// 造一个旧库 bcrypt 哈希（cost=4，测试够快）。
pub fn bcrypt_hash(password: &str) -> String {
    bcrypt::hash(password, 4).unwrap()
}

/// 生成唯一用户名，避免并发测试互相干扰。
pub fn unique_name(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "{prefix}{}x{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// 指定的密码历史条数（其余参数同 [`fast_config`]）。
pub fn config_with_history(len: u32) -> AuthConfig {
    AuthConfig {
        password_history_len: len,
        ..fast_config()
    }
}

/// 同时指定锁定策略（测试用）。
pub fn config_with_policy(history_len: u32, max_failed: u32, lockout_secs: u64) -> AuthConfig {
    AuthConfig {
        password_history_len: history_len,
        max_failed_attempts: max_failed,
        lockout_secs,
        ..fast_config()
    }
}

/// 该用户的历史密码哈希（按写入顺序）。
pub fn history_hashes(db: &Path, username: &str) -> Vec<String> {
    let conn = connect(db);
    let mut stmt = conn
        .prepare(
            "SELECT h.password_hash FROM password_history h \
             JOIN users u ON u.id = h.user_id WHERE u.username = ?1 ORDER BY h.id",
        )
        .unwrap();
    let rows = stmt
        .query_map(rusqlite::params![username], |row| row.get::<_, String>(0))
        .unwrap();
    rows.map(|row| row.unwrap()).collect()
}

/// 该用户的历史密码条数。
pub fn history_count(db: &Path, username: &str) -> i64 {
    connect(db)
        .query_row(
            "SELECT COUNT(*) FROM password_history h \
             JOIN users u ON u.id = h.user_id WHERE u.username = ?1",
            rusqlite::params![username],
            |row| row.get(0),
        )
        .unwrap()
}
