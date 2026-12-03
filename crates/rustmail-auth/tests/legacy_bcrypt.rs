//! 旧库 bcrypt 兼容校验 + 惰性重哈希（决策 O3）。

mod common;

use common::{
    bcrypt_hash, config_with_t, insert_raw_user, lock_state, open_fast, open_with, stored_hash,
};
use rustmail_auth::AuthOutcome;

#[test]
fn bcrypt_hash_accepted_then_lazily_rehashed() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    let legacy = bcrypt_hash("legacy password 1");
    assert!(legacy.starts_with("$2"));
    insert_raw_user(&db, "olduser", &legacy);

    let outcome = store.authenticate("olduser", "legacy password 1").unwrap();
    assert_eq!(
        outcome,
        AuthOutcome::Ok {
            user_id: store.find("olduser").unwrap().unwrap().id,
            username: "olduser".to_string(),
            needs_rehash: true
        }
    );

    let upgraded = stored_hash(&db, "olduser");
    assert!(
        upgraded.starts_with("$argon2id$"),
        "应惰性升级为 argon2id，实际: {upgraded}"
    );
    assert_ne!(upgraded, legacy);
    assert!(!upgraded.contains("legacy password 1"));

    // 第二次登录：已升级，不再需要重哈希。
    assert_eq!(
        store.authenticate("olduser", "legacy password 1").unwrap(),
        AuthOutcome::Ok {
            user_id: store.find("olduser").unwrap().unwrap().id,
            username: "olduser".to_string(),
            needs_rehash: false
        }
    );
}

#[test]
fn bcrypt_rejected_when_legacy_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let mut config = common::fast_config();
    config.legacy_bcrypt = false;
    let store = open_with(&db, &config);
    let legacy = bcrypt_hash("legacy password 1");
    insert_raw_user(&db, "olduser", &legacy);

    assert_eq!(
        store.authenticate("olduser", "legacy password 1").unwrap(),
        AuthOutcome::BadCredentials
    );
    assert_eq!(
        stored_hash(&db, "olduser"),
        legacy,
        "关闭兼容时不得改写哈希"
    );
    assert_eq!(lock_state(&db, "olduser").0, 1, "仍应计失败");
}

#[test]
fn wrong_bcrypt_password_does_not_rehash() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    let legacy = bcrypt_hash("legacy password 1");
    insert_raw_user(&db, "olduser", &legacy);

    assert_eq!(
        store.authenticate("olduser", "wrong password 1").unwrap(),
        AuthOutcome::BadCredentials
    );
    assert_eq!(stored_hash(&db, "olduser"), legacy);
}

#[test]
fn malformed_hash_is_bad_credentials_and_counts() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    insert_raw_user(&db, "broken", "not-a-hash-at-all");

    assert_eq!(
        store.authenticate("broken", "password 1234").unwrap(),
        AuthOutcome::BadCredentials
    );
    assert_eq!(stored_hash(&db, "broken"), "not-a-hash-at-all");
    assert_eq!(lock_state(&db, "broken").0, 1);
}

#[test]
fn argon2_hash_with_same_params_needs_no_rehash() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = open_fast(&db);
    store.create_user("modern", "password 1234").unwrap();
    assert!(stored_hash(&db, "modern").starts_with("$argon2id$"));

    assert_eq!(
        store.authenticate("modern", "password 1234").unwrap(),
        AuthOutcome::Ok {
            user_id: store.find("modern").unwrap().unwrap().id,
            username: "modern".to_string(),
            needs_rehash: false
        }
    );
    assert_eq!(
        store.find("modern").unwrap().unwrap().password_hash,
        stored_hash(&db, "modern")
    );
}

#[test]
fn param_upgrade_triggers_rehash_once() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    {
        let weak = open_with(&db, &config_with_t(1));
        weak.create_user("upgrade", "password 1234").unwrap();
        assert!(stored_hash(&db, "upgrade").contains("t=1"));
    }
    // 用 t=2 重新打开：模拟调高参数后的首次登录。
    let strong = open_with(&db, &config_with_t(2));
    assert_eq!(
        strong.authenticate("upgrade", "password 1234").unwrap(),
        AuthOutcome::Ok {
            user_id: strong.find("upgrade").unwrap().unwrap().id,
            username: "upgrade".to_string(),
            needs_rehash: true
        }
    );
    let upgraded = stored_hash(&db, "upgrade");
    assert!(
        upgraded.contains("t=2"),
        "参数应升级到 t=2，实际: {upgraded}"
    );
    assert_eq!(
        strong.authenticate("upgrade", "password 1234").unwrap(),
        AuthOutcome::Ok {
            user_id: strong.find("upgrade").unwrap().unwrap().id,
            username: "upgrade".to_string(),
            needs_rehash: false
        }
    );
}

#[test]
fn concurrent_legacy_logins_do_not_lose_new_hash() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rustmail.db");
    let store = std::sync::Arc::new(open_fast(&db));
    let legacy = bcrypt_hash("legacy password 1");
    insert_raw_user(&db, "olduser", &legacy);

    let outcomes: Vec<AuthOutcome> = std::thread::scope(|scope| {
        (0..4)
            .map(|_| {
                let store = std::sync::Arc::clone(&store);
                scope.spawn(move || store.authenticate("olduser", "legacy password 1").unwrap())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    assert!(outcomes.iter().all(|o| matches!(o, AuthOutcome::Ok { .. })));
    let upgraded = stored_hash(&db, "olduser");
    assert!(upgraded.starts_with("$argon2id$"));
    // 升级后的哈希仍能校验成功（没有被并发写坏）。
    assert!(matches!(
        store.authenticate("olduser", "legacy password 1").unwrap(),
        AuthOutcome::Ok { .. }
    ));
}

#[test]
fn cli_helper_matches_store_verification() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    let hash = rustmail_auth::create_user_credentials_with(
        &common::fast_config(),
        "cli-user",
        "password 1234",
    )
    .unwrap();
    assert!(hash.starts_with("$argon2id$v=19$"));
    assert!(!hash.contains("password 1234"));
    assert!(store.hasher().verify("password 1234", &hash).is_ok());
}
