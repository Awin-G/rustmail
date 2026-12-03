//! 别名解析 + SQL 注入 / 越界输入防护。

mod common;

use common::{bcrypt_hash, insert_raw_user, open_fast, user_count};
use rustmail_auth::{AddressResolution, AuthOutcome};

#[test]
fn exact_alias_resolves_to_target() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("alice", "password 1234").unwrap();
    store.set_alias("sales@example.com", "alice").unwrap();

    assert_eq!(
        store.resolve("sales@example.com").unwrap(),
        AddressResolution::Alias {
            target_user: "alice".into(),
            forward_to: None,
        }
    );
    // 大小写与空白被规范化。
    assert!(matches!(
        store.resolve("  Sales@Example.COM ").unwrap(),
        AddressResolution::Alias { .. }
    ));
}

#[test]
fn alias_takes_precedence_over_same_name_user() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("info", "password 1234").unwrap();
    store.create_user("alice", "password 1234").unwrap();
    store.set_alias("info@example.com", "alice").unwrap();

    assert_eq!(
        store.resolve("info@example.com").unwrap(),
        AddressResolution::Alias {
            target_user: "alice".into(),
            forward_to: None,
        }
    );
}

#[test]
fn direct_address_resolves_to_account() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("bob", "password 1234").unwrap();
    assert_eq!(
        store.resolve("bob@mail.example.com").unwrap(),
        AddressResolution::Direct { user: "bob".into() }
    );
}

#[test]
fn catch_all_covers_unknown_local_part_but_not_other_domain() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();
    store.set_catch_all("example.com", "alice").unwrap();

    assert_eq!(
        store.resolve("anything@example.com").unwrap(),
        AddressResolution::CatchAll {
            target_user: "alice".into(),
            forward_to: None,
        }
    );
    assert_eq!(
        store.resolve("anything@other.example").unwrap(),
        AddressResolution::Unknown
    );
}

#[test]
fn forward_target_is_stored_for_future_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();
    store
        .set_alias_with_forward("billing@example.com", "alice", Some("ext@example.org"))
        .unwrap();
    assert_eq!(
        store.resolve("billing@example.com").unwrap(),
        AddressResolution::Alias {
            target_user: "alice".into(),
            forward_to: Some("ext@example.org".into()),
        }
    );
}

#[test]
fn alias_to_missing_user_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    let err = store
        .set_alias("sales@example.com", "ghost")
        .expect_err("目标账号不存在应失败");
    assert!(matches!(err, rustmail_auth::AuthError::UserNotFound(_)));
    assert!(store.list_aliases().unwrap().is_empty());
}

#[test]
fn invalid_alias_addresses_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();
    for bad in [
        "",
        "no-at-sign",
        ".leading@example.com",
        "a..b@example.com",
        "a@",
        "a@bad_domain",
    ] {
        let err = store.set_alias(bad, "alice").unwrap_err();
        assert!(
            matches!(err, rustmail_auth::AuthError::InvalidAlias(_)),
            "{bad:?} 应被拒绝: {err:?}"
        );
    }
    assert!(store.list_aliases().unwrap().is_empty());
}

#[test]
fn remove_alias_and_cascade_on_user_delete() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();
    store.set_alias("sales@example.com", "alice").unwrap();
    store.set_catch_all("mail.example.com", "alice").unwrap();
    assert_eq!(store.list_aliases().unwrap().len(), 2);

    assert!(store.remove_alias("sales@example.com").unwrap());
    assert!(!store.remove_alias("sales@example.com").unwrap());
    assert_eq!(store.list_aliases().unwrap().len(), 1);

    // 删除用户 → 外键级联删除其别名。
    assert!(store.delete_user("alice").unwrap());
    assert!(store.list_aliases().unwrap().is_empty());
}

#[test]
fn catch_all_remove_uses_wildcard_key() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();
    store.set_catch_all("example.com", "alice").unwrap();
    assert!(store.remove_alias("*@Example.COM").unwrap());
    assert!(store.list_aliases().unwrap().is_empty());
}

#[test]
fn sql_injection_in_password_is_stored_as_data() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    let evil = "'; DROP TABLE users; --";
    assert!(evil.len() >= 8);
    store.create_user("alice", evil).unwrap();

    assert_eq!(user_count(&db), 1);
    assert!(matches!(
        store.authenticate("alice", evil).unwrap(),
        AuthOutcome::Ok { .. }
    ));
    assert_eq!(
        store
            .authenticate("alice", "'; DROP TABLE users; --x")
            .unwrap(),
        AuthOutcome::BadCredentials
    );
    assert_eq!(user_count(&db), 1);
}

#[test]
fn sql_injection_in_username_rejected_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("admin", "password 1234").unwrap();

    for evil in [
        "admin'; DROP TABLE users; --",
        "admin' OR '1'='1",
        "admin\"; DELETE FROM users; --",
        "../admin",
        "admin/../root",
    ] {
        assert!(store.create_user(evil, "password 1234").is_err());
        assert!(store.find(evil).is_err());
        assert_eq!(
            store.authenticate(evil, "password 1234").unwrap(),
            AuthOutcome::BadCredentials
        );
    }
    assert_eq!(user_count(&db), 1);
    assert!(store.find("admin").unwrap().is_some());
}

#[test]
fn sql_injection_in_alias_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();

    for evil in [
        "x' OR '1'='1@example.com",
        "a'; DROP TABLE aliases; --@example.com",
        "a@b' --",
    ] {
        assert!(
            store.set_alias(evil, "alice").is_err(),
            "{evil:?} 不应成为合法别名"
        );
        assert!(store.resolve(evil).is_err());
    }
    let tables: i64 = {
        let conn = rusqlite::Connection::open(store.db_path()).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('users','aliases')",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(tables, 2);
}

#[test]
fn resolve_is_stable_for_legacy_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    insert_raw_user(&db, "legacy", &bcrypt_hash("legacy password 1"));
    assert_eq!(
        store.resolve("legacy@example.com").unwrap(),
        AddressResolution::Direct {
            user: "legacy".into()
        }
    );
}
