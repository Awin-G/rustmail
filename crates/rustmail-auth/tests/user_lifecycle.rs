//! 用户生命周期：创建 / 查重 / 删除 / 改密 / 边界校验 / 并发创建。

mod common;

use std::sync::Arc;
use std::thread;

use common::{fast_config, open_fast, open_with, user_count};
use rustmail_auth::{AuthError, AuthOutcome, NewUser, UserStore};

#[test]
fn creates_and_finds_user() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);

    let user = store.create_user("alice", "password 1234").unwrap();
    assert_eq!(user.username, "alice");
    assert_eq!(user.quota_mib, rustmail_auth::DEFAULT_QUOTA_MIB);
    assert!(!user.is_admin);
    assert!(!user.disabled);
    assert!(user.password_hash.starts_with("$argon2id$"));
    assert_eq!(user.failed_attempts, 0);
    assert!(user.last_login_at.is_none());

    let found = store.find("alice").unwrap().unwrap();
    assert_eq!(found, user);
    assert_eq!(store.count().unwrap(), 1);
}

#[test]
fn duplicate_username_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("bob", "password 1234").unwrap();
    let err = store.create_user("bob", "another password").unwrap_err();
    assert!(
        matches!(&err, AuthError::UserExists(name) if name == "bob"),
        "{err:?}"
    );
    assert_eq!(store.count().unwrap(), 1);
}

#[test]
fn delete_user_is_idempotent_and_removes_row() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("carol", "password 1234").unwrap();

    assert!(store.delete_user("carol").unwrap());
    assert!(!store.delete_user("carol").unwrap());
    assert!(store.find("carol").unwrap().is_none());
    assert_eq!(user_count(&db), 0);
}

#[test]
fn set_password_changes_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("dave", "old password 1").unwrap();
    store.set_password("dave", "new password 2").unwrap();

    // 旧密码不再能登录；结论是 `StalePassword`（对外与 BadCredentials 同应答，
    // 但不计失败、不锁号——2026-12-02 客户端旧密码重试把账号锁死的回归）。
    assert_eq!(
        store.authenticate("dave", "old password 1").unwrap(),
        AuthOutcome::StalePassword
    );
    assert!(matches!(
        store.authenticate("dave", "new password 2").unwrap(),
        AuthOutcome::Ok { .. }
    ));
}

#[test]
fn set_password_unknown_user_errors() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    let err = store.set_password("ghost", "password 1234").unwrap_err();
    assert!(matches!(err, AuthError::UserNotFound(name) if name == "ghost"));
}

#[test]
fn find_unknown_returns_none() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    assert!(store.find("nobody").unwrap().is_none());
}

#[test]
fn username_boundaries_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    let too_long = "y".repeat(65);
    for bad in [
        "", "Admin", "a b", "..", "a..b", "a/b", ".hidden", "用户", &too_long,
    ] {
        let err = store.create_user(bad, "password 1234").unwrap_err();
        assert!(
            matches!(err, AuthError::Username(_)),
            "{bad:?} 应被用户名规则拒绝: {err:?}"
        );
    }
    assert_eq!(store.count().unwrap(), 0, "非法用户名不得落库");
    // 上界 64 字节合法。
    let ok_name = "z".repeat(64);
    assert!(store.create_user(&ok_name, "password 1234").is_ok());
}

#[test]
fn password_length_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    assert!(matches!(
        store.create_user("eve", "short").unwrap_err(),
        AuthError::PasswordLength(5)
    ));
    assert!(matches!(
        store.create_user("eve", &"x".repeat(129)).unwrap_err(),
        AuthError::PasswordLength(129)
    ));
    assert!(store.create_user("eve", &"x".repeat(8)).is_ok());
    assert!(store.create_user("eve2", &"x".repeat(128)).is_ok());
}

#[test]
fn create_user_full_sets_flags() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    let user = store
        .create_user_full(&NewUser {
            username: "root",
            password: "password 1234",
            quota_mib: Some(42),
            is_admin: true,
            disabled: true,
        })
        .unwrap();
    assert!(user.is_admin);
    assert!(user.disabled);
    assert_eq!(user.quota_mib, 42);

    // 禁用账号不能登录，重新启用后可以。
    assert_eq!(
        store.authenticate("root", "password 1234").unwrap(),
        AuthOutcome::Disabled
    );
    store.set_disabled("root", false).unwrap();
    assert!(matches!(
        store.authenticate("root", "password 1234").unwrap(),
        AuthOutcome::Ok { .. }
    ));
}

#[test]
fn list_is_sorted_and_count_matches() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    for name in ["zoe", "amy", "moe"] {
        store.create_user(name, "password 1234").unwrap();
    }
    let names: Vec<_> = store
        .list()
        .unwrap()
        .into_iter()
        .map(|u| u.username)
        .collect();
    assert_eq!(names, vec!["amy", "moe", "zoe"]);
    assert_eq!(store.count().unwrap(), 3);
}

#[test]
fn debug_output_never_contains_hash_material() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    let user = store.create_user("frank", "password 1234").unwrap();
    let dbg = format!("{user:?}");
    assert!(dbg.contains("frank"));
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("$argon2"));
    assert!(!dbg.contains("password 1234"));
}

#[test]
fn reopening_database_keeps_users_and_schema_version() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    {
        let store = open_fast(&db);
        store.create_user("grace", "password 1234").unwrap();
    }
    let store = open_fast(&db);
    assert_eq!(store.count().unwrap(), 1);
    let conn = rusqlite::Connection::open(&db).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, rustmail_auth::SCHEMA_VERSION);
}

#[test]
fn open_in_data_dir_uses_rustmail_db_and_0700_dir() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("nested/data");
    let store = UserStore::open_in_data_dir(&data_dir).unwrap();
    assert_eq!(store.db_path(), data_dir.join("rustmail.db"));
    assert!(store.db_path().exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "数据目录必须是 0700，实际 {mode:o}");
    }
}

#[test]
fn concurrent_create_same_username_exactly_one_wins() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = Arc::new(open_with(&db, &fast_config()));

    let results: Vec<_> = thread::scope(|scope| {
        (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                scope.spawn(move || store.create_user("race", "password 1234"))
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });

    let ok = results.iter().filter(|r| r.is_ok()).count();
    let dup = results
        .iter()
        .filter(|r| matches!(r, Err(AuthError::UserExists(_))))
        .count();
    assert_eq!(ok, 1, "只能有一个线程创建成功: {results:?}");
    assert_eq!(dup, 7);
    assert_eq!(store.count().unwrap(), 1);
}

#[test]
fn concurrent_find_is_consistent_while_writing() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = Arc::new(open_fast(&db));
    store.create_user("reader", "password 1234").unwrap();

    thread::scope(|scope| {
        for _ in 0..4 {
            let store = Arc::clone(&store);
            scope.spawn(move || {
                for _ in 0..25 {
                    let user = store.find("reader").unwrap().expect("用户应始终存在");
                    assert!(user.created_at > 0);
                }
            });
        }
        for i in 0..4 {
            let store = Arc::clone(&store);
            scope.spawn(move || {
                for j in 0..10 {
                    let name = format!("writer{i}_{j}");
                    store
                        .create_user(&name, "password 1234")
                        .unwrap_or_else(|e| {
                            panic!("并发写失败 {name}: {e:?}");
                        });
                }
            });
        }
    });
    assert_eq!(store.count().unwrap(), 1 + 40);
}
