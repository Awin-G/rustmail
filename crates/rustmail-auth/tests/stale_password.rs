//! 改密后的"旧密码"语义（2026-12-02 用户痛点）：
//!
//! 管理面板改密后，手机 / Thunderbird 仍拿旧密码重试 → 旧实现把账号锁 15 分钟、
//! fail2ban 封 IP。现在的规则：
//!
//! 1. 旧密码**不能登录**（新密码立即生效）；
//! 2. 命中 `password_history` 的密码返回 [`AuthOutcome::StalePassword`]：
//!    对外与普通失败一致，但**不计失败次数、不写 `locked_until`**；
//! 3. 历史长度可配（`[auth] password_history_len`，0 = 关闭，行为回到旧版）；
//! 4. 锁定阈值 / 锁定时长可配（`[auth] max_failed_attempts` / `lockout_secs`）。

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use common::{
    config_with_history, config_with_policy, fast_config, history_count, history_hashes,
    lock_state, now, open_fast, open_with, stored_hash,
};
use rustmail_auth::{
    AuthOutcome, DEFAULT_PASSWORD_HISTORY_LEN, FAILURE_WINDOW_SECS, LOCKOUT_SECS, LockoutPolicy,
    MAX_FAILED_ATTEMPTS, UserStore,
};
use rustmail_core::AuthConfig;

const OLD: &str = "old password 1234";
const NEW: &str = "new password 5678";
const NEWER: &str = "newer password 9012";

fn store_with_history(dir: &tempfile::TempDir, len: u32) -> (UserStore, std::path::PathBuf) {
    let db = dir.path().join("rustmail.db");
    let store = open_with(&db, &config_with_history(len));
    (store, db)
}

/// 期望结论是"旧密码"：不计失败、不放行。
fn assert_stale(outcome: AuthOutcome) {
    assert_eq!(
        outcome,
        AuthOutcome::StalePassword,
        "旧密码必须返回 StalePassword（对外与 BadCredentials 同应答）"
    );
}

// ---------------------------------------------------------------- 基本语义

#[test]
fn old_password_is_rejected_immediately_after_change() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    store.create_user("alice", OLD).unwrap();

    store.set_password("alice", NEW).unwrap();

    // 新密码立即可用。
    assert!(matches!(
        store.authenticate("alice", NEW).unwrap(),
        AuthOutcome::Ok { .. }
    ));
    // 旧密码不能登录（不是 Ok），但要被识别成"旧密码"。
    assert_stale(store.authenticate("alice", OLD).unwrap());
    // 旧密码不计失败次数、不锁号。
    assert_eq!(lock_state(&db, "alice"), (0, None));
    assert_eq!(history_count(&db, "alice"), 1);
}

#[test]
fn stale_attempts_never_lock_account() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    store.create_user("bob", OLD).unwrap();
    store.set_password("bob", NEW).unwrap();

    // 远超阈值（默认 20）的旧密码重试：一次都不能计数。
    for attempt in 1..=MAX_FAILED_ATTEMPTS * 3 {
        assert_stale(store.authenticate("bob", OLD).unwrap());
        assert_eq!(
            lock_state(&db, "bob"),
            (0, None),
            "第 {attempt} 次旧密码尝试不得计数/上锁"
        );
    }
    // 新密码仍然正常登录。
    assert!(matches!(
        store.authenticate("bob", NEW).unwrap(),
        AuthOutcome::Ok { .. }
    ));
}

#[test]
fn wrong_password_after_change_still_locks_normally() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("carol", OLD).unwrap();
    store.set_password("carol", NEW).unwrap();

    // 与历史无关的错误密码照常计数，并在阈值处锁定。
    for _ in 0..MAX_FAILED_ATTEMPTS - 1 {
        assert_eq!(
            store.authenticate("carol", "totally wrong").unwrap(),
            AuthOutcome::BadCredentials
        );
    }
    assert!(matches!(
        store.authenticate("carol", "totally wrong").unwrap(),
        AuthOutcome::Locked { .. }
    ));
}

#[test]
fn stale_password_keeps_existing_failure_counter_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    store.create_user("dave", OLD).unwrap();
    // 先制造 3 次真实失败。
    for _ in 0..3 {
        assert_eq!(
            store.authenticate("dave", "wrong entry").unwrap(),
            AuthOutcome::BadCredentials
        );
    }
    assert_eq!(lock_state(&db, "dave"), (3, None));

    store.set_password("dave", NEW).unwrap();
    // 改密会清零计数；之后旧密码尝试不得重新计数。
    assert_eq!(lock_state(&db, "dave"), (0, None));
    assert_stale(store.authenticate("dave", OLD).unwrap());
    assert_eq!(lock_state(&db, "dave"), (0, None));
}

#[test]
fn stale_detection_works_with_full_email_login() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    store.create_user("erin", OLD).unwrap();
    store.set_password("erin", NEW).unwrap();

    // 客户端习惯用 `user@domain` 当登录名；旧密码同样要识别成 stale。
    assert_stale(store.authenticate("erin@example.com", OLD).unwrap());
    assert_stale(store.authenticate("ERIN@mail.example.com", OLD).unwrap());
    assert_eq!(lock_state(&db, "erin"), (0, None));
}

#[test]
fn disabled_account_reports_disabled_before_stale_check() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _db) = store_with_history(&dir, 10);
    store.create_user("frank", OLD).unwrap();
    store.set_password("frank", NEW).unwrap();
    store.set_disabled("frank", true).unwrap();

    assert_eq!(
        store.authenticate("frank", OLD).unwrap(),
        AuthOutcome::Disabled
    );
}

#[test]
fn locked_account_reports_locked_before_stale_check() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    store.create_user("grace", OLD).unwrap();
    store.set_password("grace", NEW).unwrap();
    common::force_locked_until(&db, "grace", now() + 600);

    assert!(matches!(
        store.authenticate("grace", OLD).unwrap(),
        AuthOutcome::Locked { .. }
    ));
}

// ---------------------------------------------------------------- 历史维护

#[test]
fn history_keeps_replaced_hash_and_not_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    store.create_user("heidi", OLD).unwrap();
    let first_hash = stored_hash(&db, "heidi");

    store.set_password("heidi", NEW).unwrap();
    let history = history_hashes(&db, "heidi");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0], first_hash, "历史里应是改密前的哈希");
    assert!(history[0].starts_with("$argon2"));
    assert!(
        !history[0].contains(OLD),
        "历史表不得出现密码明文: {}",
        history[0]
    );
    // 当前哈希已经换成新密码的哈希。
    assert_ne!(stored_hash(&db, "heidi"), first_hash);
}

#[test]
fn only_most_recent_history_entries_are_recognized() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    store.create_user("ivan", OLD).unwrap();
    store.set_password("ivan", NEW).unwrap();
    store.set_password("ivan", NEWER).unwrap();

    // 两次改密：NEW 是"上一版"（stale），OLD 是"上上版"（也在历史里，仍 stale）。
    assert_stale(store.authenticate("ivan", NEW).unwrap());
    assert_stale(store.authenticate("ivan", OLD).unwrap());
    assert!(matches!(
        store.authenticate("ivan", NEWER).unwrap(),
        AuthOutcome::Ok { .. }
    ));
    assert_eq!(history_count(&db, "ivan"), 2);
    assert_eq!(lock_state(&db, "ivan"), (0, None));
}

#[test]
fn history_is_trimmed_to_configured_length() {
    let dir = tempfile::tempdir().unwrap();
    // 只保留 2 条：改 3 次后，最早那版密码不再被识别为 stale（按普通失败计数）。
    let (store, db) = store_with_history(&dir, 2);
    let p0 = "password zero 0";
    let p1 = "password one 11";
    let p2 = "password two 22";
    let p3 = "password three 3";
    store.create_user("judy", p0).unwrap();
    store.set_password("judy", p1).unwrap();
    store.set_password("judy", p2).unwrap();
    store.set_password("judy", p3).unwrap();

    assert_eq!(history_count(&db, "judy"), 2, "历史必须裁剪到 2 条");
    assert_stale(store.authenticate("judy", p2).unwrap());
    assert_stale(store.authenticate("judy", p1).unwrap());
    // p0 已被裁掉：按普通错误密码计数。
    assert_eq!(
        store.authenticate("judy", p0).unwrap(),
        AuthOutcome::BadCredentials
    );
    assert_eq!(lock_state(&db, "judy").0, 1);
}

#[test]
fn history_len_zero_restores_legacy_behaviour() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 0);
    store.create_user("kim", OLD).unwrap();
    store.set_password("kim", NEW).unwrap();

    assert_eq!(history_count(&db, "kim"), 0, "history_len=0 不写历史");
    // 旧密码按普通失败计数（旧行为）。
    assert_eq!(
        store.authenticate("kim", OLD).unwrap(),
        AuthOutcome::BadCredentials
    );
    assert_eq!(lock_state(&db, "kim").0, 1);
    // 连续错误仍然会锁定。
    for _ in 0..MAX_FAILED_ATTEMPTS - 1 {
        let _ = store.authenticate("kim", OLD).unwrap();
    }
    assert_eq!(lock_state(&db, "kim").0, MAX_FAILED_ATTEMPTS);
}

#[test]
fn history_rows_cascade_when_user_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    store.create_user("liam", OLD).unwrap();
    store.set_password("liam", NEW).unwrap();
    assert_eq!(history_count(&db, "liam"), 1);

    store.delete_user("liam").unwrap();
    assert_eq!(history_count(&db, "liam"), 0, "删号必须级联清历史");
}

#[test]
fn history_of_unknown_user_is_untouched_by_set_password_error() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    assert!(store.set_password("ghost", NEW).is_err());
    assert_eq!(history_count(&db, "ghost"), 0);
}

#[test]
fn changing_password_twice_does_not_duplicate_hash() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    store.create_user("molly", OLD).unwrap();
    store.set_password("molly", OLD).unwrap(); // 同值重设：历史里追加一份旧哈希
    store.set_password("molly", NEW).unwrap();
    assert_eq!(history_count(&db, "molly"), 2);
    // 与当前哈希相同的密码仍然正常登录（先校验当前哈希）。
    assert!(matches!(
        store.authenticate("molly", NEW).unwrap(),
        AuthOutcome::Ok { .. }
    ));
}

// ---------------------------------------------------------------- 只读/幂等

#[test]
fn stale_attempt_does_not_touch_updated_at_or_login_time() {
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    store.create_user("nina", OLD).unwrap();
    store.set_password("nina", NEW).unwrap();
    let before = store.find("nina").unwrap().unwrap();

    assert_stale(store.authenticate("nina", OLD).unwrap());
    let after = store.find("nina").unwrap().unwrap();
    assert_eq!(before.updated_at, after.updated_at);
    assert_eq!(before.last_login_at, after.last_login_at);
    assert_eq!(lock_state(&db, "nina"), (0, None));
}

// ---------------------------------------------------------------- 可配策略

#[test]
fn max_failed_attempts_comes_from_config() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_with(&db, &config_with_policy(10, 3, 900));
    assert_eq!(store.policy().max_failed_attempts, 3);
    store.create_user("olga", NEW).unwrap();

    for _ in 0..2 {
        assert_eq!(
            store.authenticate("olga", "wrong entry").unwrap(),
            AuthOutcome::BadCredentials
        );
    }
    assert!(matches!(
        store.authenticate("olga", "wrong entry").unwrap(),
        AuthOutcome::Locked { .. }
    ));
    assert_eq!(lock_state(&db, "olga").0, 3);
}

#[test]
fn lockout_secs_comes_from_config() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_with(&db, &config_with_policy(10, 2, 60));
    store.create_user("pete", NEW).unwrap();
    let before = now();
    let until = match store.authenticate("pete", "wrong entry").unwrap() {
        AuthOutcome::BadCredentials => match store.authenticate("pete", "wrong entry").unwrap() {
            AuthOutcome::Locked { until } => until,
            other => panic!("期望 Locked，实际 {other:?}"),
        },
        other => panic!("期望 BadCredentials，实际 {other:?}"),
    };
    let after = now();
    assert!(
        until >= before + 60 - 2 && until <= after + 60 + 2,
        "锁定时长应约 60s，实际 until={until} before={before} after={after}"
    );
}

#[test]
fn default_policy_matches_constants_and_config_defaults() {
    let policy = LockoutPolicy::default();
    assert_eq!(policy.max_failed_attempts, MAX_FAILED_ATTEMPTS);
    assert_eq!(policy.lockout_secs, LOCKOUT_SECS);
    assert_eq!(policy.password_history_len, DEFAULT_PASSWORD_HISTORY_LEN);
    let config = AuthConfig::default();
    assert_eq!(policy.max_failed_attempts, config.max_failed_attempts);
    assert_eq!(
        policy.lockout_secs,
        i64::try_from(config.lockout_secs).unwrap()
    );
    assert_eq!(policy.password_history_len, config.password_history_len);
    // 与 rustmail-core 的默认值常量保持一致（两处独立定义，这里做一致性护栏）。
    assert_eq!(
        policy.max_failed_attempts,
        rustmail_core::config::DEFAULT_MAX_FAILED_ATTEMPTS
    );
    assert_eq!(
        policy.lockout_secs,
        i64::try_from(rustmail_core::config::DEFAULT_LOCKOUT_SECS).unwrap()
    );
    assert_eq!(
        policy.password_history_len,
        rustmail_core::config::DEFAULT_PASSWORD_HISTORY_LEN
    );
}

#[test]
fn policy_sanitizes_zero_values_from_direct_config() {
    // 配置层会拒绝 0；直接构造 AuthConfig 时库内要兜底成"至少 1"，
    // 不能出现"第一次失败就永久锁"或"锁定 0 秒"。
    let config = AuthConfig {
        max_failed_attempts: 0,
        lockout_secs: 0,
        ..fast_config()
    };
    let dir = tempfile::tempdir().unwrap();
    let store = open_with(&dir.path().join("rustmail.db"), &config);
    assert_eq!(store.policy().max_failed_attempts, 1);
    assert_eq!(store.policy().lockout_secs, 1);
}

// ---------------------------------------------------------------- 迁移

/// 造一个 v1 架构的旧库（没有 `password_history`，`user_version=1`）。
fn create_v1_db(db: &std::path::Path, username: &str, password: &str) {
    let hasher = rustmail_auth::PasswordHasher::new(1024, 1, 1, false).unwrap();
    let hash = hasher.hash(password).unwrap();
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.execute_batch(
        "CREATE TABLE users (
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
         CREATE TABLE aliases (
           address TEXT PRIMARY KEY,
           target_user TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
           is_catch_all INTEGER NOT NULL DEFAULT 0 CHECK (is_catch_all IN (0, 1)),
           forward_to TEXT,
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL
         );
         CREATE INDEX idx_aliases_target ON aliases(target_user);
         PRAGMA user_version = 1;",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO users (username, password_hash, quota_mib, is_admin, disabled, created_at, updated_at) \
         VALUES (?1, ?2, 1024, 0, 0, ?3, ?3)",
        rusqlite::params![username, hash, now()],
    )
    .unwrap();
}

#[test]
fn migrates_v1_database_and_keeps_existing_users_working() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    create_v1_db(&db, "quinn", OLD);

    // 打开即迁移：补 password_history 表 + 版本号升到 2。
    let store = open_fast(&db);
    let conn = rusqlite::Connection::open(&db).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    // 版本号保持 1（新增表是幂等增量，回滚旧二进制不需要改库）。
    assert_eq!(version, rustmail_auth::SCHEMA_VERSION);
    assert_eq!(
        version, 1,
        "迁移不得提升 user_version（否则旧二进制拒绝启动）"
    );
    let table: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='password_history'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(table, 1, "迁移必须补出 password_history 表");

    // 老用户行为不变：密码正确可登录；历史为空。
    assert!(matches!(
        store.authenticate("quinn", OLD).unwrap(),
        AuthOutcome::Ok { .. }
    ));
    assert_eq!(history_hashes(&db, "quinn").len(), 0);

    // 改密后旧密码进入历史，语义立即生效。
    store.set_password("quinn", NEW).unwrap();
    assert_stale(store.authenticate("quinn", OLD).unwrap());
    assert_eq!(history_count(&db, "quinn"), 1);
}

#[test]
fn migration_is_idempotent_across_reopens() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    create_v1_db(&db, "rita", OLD);

    for _ in 0..3 {
        let store = open_fast(&db);
        assert!(matches!(
            store.authenticate("rita", OLD).unwrap(),
            AuthOutcome::Ok { .. }
        ));
    }
    let conn = rusqlite::Connection::open(&db).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, rustmail_auth::SCHEMA_VERSION);
    assert_eq!(history_hashes(&db, "rita").len(), 0);
}

// ---------------------------------------------------------------- 并发

/// 并发改密 + 认证：不产生错误状态（无数据库错误、历史不超限）。
///
/// 两个密码交替设置：历史里保留最近 10 条被替换的哈希，而**比对**只覆盖最近
/// [`HISTORY_VERIFY_BUDGET`] 条（安全审计 A-2 的有界预算）。因此并发窗口里认证
/// 结论可能是 `Ok` / `StalePassword` / `BadCredentials`（第三种是"两个密码恰好
/// 都被挤出最近 2 条"的正常结果，不是错误状态）。
///
/// 锁定阈值刻意放大到 1000：本用例验证的是并发一致性，不是"旧密码不锁号"
/// （后者由 `stale_attempts_never_lock_account` 确定性覆盖），否则并发产生的
/// 真实失败会按设计触发账号锁。
#[test]
fn concurrent_password_changes_and_authentications_stay_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = Arc::new(open_with(&db, &config_with_policy(10, 1000, 900)));
    store.create_user("sam", OLD).unwrap();
    // 先切一次，保证 history 非空（第二版密码进入历史）。
    store.set_password("sam", NEW).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for _ in 0..3 {
        let store = Arc::clone(&store);
        let stop = Arc::clone(&stop);
        handles.push(thread::spawn(move || {
            let mut i = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let password = if i.is_multiple_of(2) { OLD } else { NEW };
                store.set_password("sam", password).unwrap();
                i += 1;
                if i >= 20 {
                    break;
                }
            }
            i
        }));
    }
    for _ in 0..3 {
        let store = Arc::clone(&store);
        let stop = Arc::clone(&stop);
        handles.push(thread::spawn(move || {
            let mut i = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let password = if i.is_multiple_of(2) { OLD } else { NEW };
                match store.authenticate("sam", password).unwrap() {
                    AuthOutcome::Ok { .. }
                    | AuthOutcome::StalePassword
                    // 有界历史预算下，"很久以前"的那版密码按普通错误处理。
                    | AuthOutcome::BadCredentials => {}
                    other => panic!("并发期间出现意外结论: {other:?}"),
                }
                i += 1;
                if i >= 40 {
                    break;
                }
            }
            i
        }));
    }
    for handle in handles {
        handle.join().expect("并发线程不得 panic/deadlock");
    }
    stop.store(true, Ordering::Relaxed);

    // 结束后：历史不超过配置长度，且两个候选密码里恰好有一个是当前密码。
    assert!(
        history_count(&db, "sam") <= 10,
        "历史不得超过配置长度，实际 {}",
        history_count(&db, "sam")
    );
    let old_ok = matches!(
        store.authenticate("sam", OLD).unwrap(),
        AuthOutcome::Ok { .. }
    );
    let new_ok = matches!(
        store.authenticate("sam", NEW).unwrap(),
        AuthOutcome::Ok { .. }
    );
    assert!(
        old_ok ^ new_ok,
        "并发改密后必须恰好有一个密码是当前密码（old_ok={old_ok} new_ok={new_ok}）"
    );
}

#[test]
fn stale_attempts_are_bounded_by_caller_timeout_not_lockout() {
    // 回归：失败窗口内 N 次旧密码后，账号仍未锁定；
    // 窗口划过之后（模拟 10 分钟后）仍然不锁（因为根本没计数）。
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = store_with_history(&dir, 10);
    store.create_user("tina", OLD).unwrap();
    store.set_password("tina", NEW).unwrap();
    for _ in 0..MAX_FAILED_ATTEMPTS + 5 {
        assert_stale(store.authenticate("tina", OLD).unwrap());
    }
    common::force_updated_at(&db, "tina", now() - FAILURE_WINDOW_SECS - 1);
    assert_stale(store.authenticate("tina", OLD).unwrap());
    assert_eq!(lock_state(&db, "tina"), (0, None));
}
