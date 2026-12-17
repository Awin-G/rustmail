//! 认证状态机：成功 / 失败 / 锁定 / 解锁 / 禁用 / 并发。

mod common;

use std::sync::Arc;
use std::thread;

use common::{
    fast_config, force_locked_until, force_updated_at, lock_state, now, open_fast, open_with,
    user_count,
};
use rustmail_auth::{
    AuthError, AuthOutcome, FAILURE_WINDOW_SECS, LOCKOUT_SECS, MAX_FAILED_ATTEMPTS, NewUser,
    UserStore,
};

fn assert_locked(outcome: AuthOutcome) -> i64 {
    match outcome {
        AuthOutcome::Locked { until } => until,
        other => panic!("期望 Locked，实际 {other:?}"),
    }
}

#[test]
fn authenticate_success_updates_last_login() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    let created = store.create_user("alice", "password 1234").unwrap();
    let before = now();

    let outcome = store.authenticate("alice", "password 1234").unwrap();
    assert_eq!(
        outcome,
        AuthOutcome::Ok {
            user_id: created.id,
            username: "alice".to_string(),
            needs_rehash: false
        }
    );
    let user = store.find("alice").unwrap().unwrap();
    assert!(user.last_login_at.unwrap() >= before);
    assert_eq!(user.failed_attempts, 0);
    assert_eq!(user.locked_until, None);
}

#[test]
fn wrong_password_is_bad_credentials_and_counts() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("bob", "password 1234").unwrap();

    assert_eq!(
        store.authenticate("bob", "wrong password").unwrap(),
        AuthOutcome::BadCredentials
    );
    assert_eq!(lock_state(&db, "bob"), (1, None));
}

#[test]
fn unknown_user_is_bad_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    assert_eq!(
        store.authenticate("nobody", "password 1234").unwrap(),
        AuthOutcome::BadCredentials
    );
    assert_eq!(store.count().unwrap(), 0);
}

#[test]
fn locks_after_five_failures_in_window() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("carol", "password 1234").unwrap();
    for attempt in 1..MAX_FAILED_ATTEMPTS {
        assert_eq!(
            store.authenticate("carol", "wrong password").unwrap(),
            AuthOutcome::BadCredentials,
            "第 {attempt} 次失败不应锁定"
        );
        assert_eq!(lock_state(&db, "carol").0, attempt);
    }
    // 锁定时长从「触发锁定的那一刻」起算；慢机器上 20 次失败本身可能耗时数秒，
    // 所以窗口用最后一次尝试前后的时间戳夹逼，而不是整个测试开始时的时间。
    let before_lock = now();
    let until = assert_locked(store.authenticate("carol", "wrong password").unwrap());
    let after_lock = now();
    let (attempts, locked_until) = lock_state(&db, "carol");
    assert_eq!(attempts, MAX_FAILED_ATTEMPTS);
    assert_eq!(locked_until, Some(until));
    assert!(
        until >= before_lock + LOCKOUT_SECS - 2 && until <= after_lock + LOCKOUT_SECS + 2,
        "锁定时长应约 {LOCKOUT_SECS}s，实际 until={until} before_lock={before_lock} after_lock={after_lock}"
    );
}

#[test]
fn locked_account_rejects_correct_password() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("dave", "password 1234").unwrap();
    for _ in 0..MAX_FAILED_ATTEMPTS {
        let _ = store.authenticate("dave", "wrong password").unwrap();
    }
    let until = assert_locked(store.authenticate("dave", "password 1234").unwrap());
    assert!(until > now());
    // 锁定期间即使密码正确也不重置计数。
    assert_eq!(lock_state(&db, "dave").0, MAX_FAILED_ATTEMPTS);
}

#[test]
fn expired_lock_allows_login_and_resets() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("erin", "password 1234").unwrap();
    for _ in 0..MAX_FAILED_ATTEMPTS {
        let _ = store.authenticate("erin", "wrong password").unwrap();
    }
    // 锁到期（等价于 15 分钟后的状态，直接改库避免测试等待）。
    force_locked_until(&db, "erin", now() - 1);

    assert!(matches!(
        store.authenticate("erin", "password 1234").unwrap(),
        AuthOutcome::Ok { .. }
    ));
    assert_eq!(lock_state(&db, "erin"), (0, None));
}

#[test]
fn naturally_expired_lock_does_not_immediately_relock() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("molly", "password 1234").unwrap();
    for _ in 0..MAX_FAILED_ATTEMPTS {
        let _ = store.authenticate("molly", "wrong password").unwrap();
    }
    // 模拟自然到期：锁定结束 1 秒前，最后一次失败在 15 分钟前（窗口也过期）。
    force_locked_until(&db, "molly", now() - 1);
    force_updated_at(&db, "molly", now() - LOCKOUT_SECS - 1);

    assert_eq!(
        store.authenticate("molly", "wrong password").unwrap(),
        AuthOutcome::BadCredentials,
        "到期后第一次失败只计数，不应立即重新锁定"
    );
    assert_eq!(lock_state(&db, "molly"), (1, None), "过期锁定应被清空");
}

#[test]
fn manual_unlock_clears_lock() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("frank", "password 1234").unwrap();
    for _ in 0..MAX_FAILED_ATTEMPTS {
        let _ = store.authenticate("frank", "wrong password").unwrap();
    }
    store.unlock("frank").unwrap();
    assert_eq!(lock_state(&db, "frank"), (0, None));
    assert!(matches!(
        store.authenticate("frank", "password 1234").unwrap(),
        AuthOutcome::Ok { .. }
    ));
}

#[test]
fn set_password_clears_lock() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("grace", "password 1234").unwrap();
    for _ in 0..MAX_FAILED_ATTEMPTS {
        let _ = store.authenticate("grace", "wrong password").unwrap();
    }
    store.set_password("grace", "brand new password").unwrap();
    assert_eq!(lock_state(&db, "grace"), (0, None));
    assert!(matches!(
        store.authenticate("grace", "brand new password").unwrap(),
        AuthOutcome::Ok { .. }
    ));
}

#[test]
fn disabled_account_is_rejected_even_with_correct_password() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store
        .create_user_full(&NewUser {
            username: "heidi",
            password: "password 1234",
            quota_mib: None,
            is_admin: false,
            disabled: true,
        })
        .unwrap();

    assert_eq!(
        store.authenticate("heidi", "password 1234").unwrap(),
        AuthOutcome::Disabled
    );
    // 禁用状态不应累计失败次数。
    assert_eq!(lock_state(&db, "heidi").0, 0);
    assert_eq!(
        store.authenticate("heidi", "wrong password").unwrap(),
        AuthOutcome::Disabled
    );
}

#[test]
fn success_clears_failure_counter() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("ivan", "password 1234").unwrap();
    for _ in 0..(MAX_FAILED_ATTEMPTS - 1) {
        let _ = store.authenticate("ivan", "wrong password").unwrap();
    }
    assert_eq!(lock_state(&db, "ivan").0, MAX_FAILED_ATTEMPTS - 1);
    assert!(matches!(
        store.authenticate("ivan", "password 1234").unwrap(),
        AuthOutcome::Ok { .. }
    ));
    assert_eq!(lock_state(&db, "ivan"), (0, None));
}

#[test]
fn failures_outside_window_restart_counter() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("judy", "password 1234").unwrap();
    for _ in 0..(MAX_FAILED_ATTEMPTS - 1) {
        let _ = store.authenticate("judy", "wrong password").unwrap();
    }
    // 把窗口锚点（updated_at）推到窗口之外。
    force_updated_at(&db, "judy", now() - FAILURE_WINDOW_SECS - 1);

    assert_eq!(
        store.authenticate("judy", "wrong password").unwrap(),
        AuthOutcome::BadCredentials
    );
    assert_eq!(lock_state(&db, "judy"), (1, None), "窗口外应重新从 1 计数");
}

#[test]
fn invalid_username_never_touches_database() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("admin", "password 1234").unwrap();

    // 注意：账号名大小写不敏感（见 `username_identity.rs`），"ADMIN" 是合法登录名；
    // 这里只列**格式非法**、不应触碰数据库的输入。
    for evil in [
        "admin' OR '1'='1",
        "admin'--",
        "../admin",
        "admin..x",
        "",
        "a b",
    ] {
        assert_eq!(
            store.authenticate(evil, "password 1234").unwrap(),
            AuthOutcome::BadCredentials,
            "{evil:?} 不应通过"
        );
    }
    assert_eq!(user_count(&db), 1);
    assert_eq!(lock_state(&db, "admin"), (0, None));
}

#[test]
fn concurrent_valid_logins_all_succeed() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = Arc::new(open_with(&db, &fast_config()));
    store.create_user("kim", "password 1234").unwrap();

    thread::scope(|scope| {
        for _ in 0..8 {
            let store = Arc::clone(&store);
            scope.spawn(move || {
                for _ in 0..5 {
                    match store.authenticate("kim", "password 1234").unwrap() {
                        AuthOutcome::Ok { .. } => {}
                        other => panic!("并发登录失败: {other:?}"),
                    }
                }
            });
        }
    });
    assert_eq!(lock_state(&db, "kim"), (0, None));
}

#[test]
fn concurrent_failures_do_not_corrupt_lock_state() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = Arc::new(open_with(&db, &fast_config()));
    store.create_user("liam", "password 1234").unwrap();

    let outcomes: Vec<AuthOutcome> = thread::scope(|scope| {
        // 并发数要覆盖新的锁定阈值（20），多给几次确保触发 Locked
        (0..MAX_FAILED_ATTEMPTS + 4)
            .map(|_| {
                let store = Arc::clone(&store);
                scope.spawn(move || store.authenticate("liam", "wrong password").unwrap())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });

    let (attempts, locked_until) = lock_state(&db, "liam");
    assert!(
        attempts >= MAX_FAILED_ATTEMPTS,
        "至少应累计到 {MAX_FAILED_ATTEMPTS} 次，实际 {attempts}"
    );
    let until = locked_until.expect("应已锁定");
    assert!(until > now());
    assert!(
        outcomes
            .iter()
            .any(|o| matches!(o, AuthOutcome::Locked { .. })),
        "并发失败中至少有一次应返回 Locked: {outcomes:?}"
    );
    // 正确密码此时必须被锁定拒绝。
    assert!(matches!(
        store.authenticate("liam", "password 1234").unwrap(),
        AuthOutcome::Locked { .. }
    ));
}

#[test]
fn unknown_user_timing_equalizer_is_safe() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    // 用户不存在时走 verify_dummy，不应 panic / 误报内部错误。
    for _ in 0..3 {
        assert_eq!(
            store.authenticate("ghost", "password 1234").unwrap(),
            AuthOutcome::BadCredentials
        );
    }
}

#[test]
fn unknown_user_with_out_of_range_password_still_bad_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    // 等时校验路径不能因为密码长度不合法而变成内部错误。
    for password in ["x", "", &"y".repeat(200)] {
        assert_eq!(
            store.authenticate("ghost", password).unwrap(),
            AuthOutcome::BadCredentials
        );
    }
}

#[test]
fn errors_do_not_contain_password_material() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    let err = store
        .create_user("shorty", "abc")
        .expect_err("短密码应报错");
    let text = format!("{err:?} {err}");
    assert!(!text.contains("abc"), "错误信息泄漏密码: {text}");
    assert!(matches!(err, AuthError::PasswordLength(3)));
}

#[test]
fn store_is_send_sync_clone_and_debug_redacted() {
    fn assert_send_sync<T: Send + Sync + Clone>() {}
    assert_send_sync::<UserStore>();
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    let dbg = format!("{store:?}");
    assert!(dbg.contains("rustmail.db"));
    assert!(!dbg.contains("$argon2"));
}
