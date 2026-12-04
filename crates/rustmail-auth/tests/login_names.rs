//! 附加登录名（2026-12-02 用户需求）：一个账号多个登录名，认证到同一主名、
//! 投递到主名 INBOX；主名不可改不可删，新增名可增可删，默认上限 2 个（含主名）。
//!
//! 契约：
//! - [`UserStore::list_login_names`] 主名排第一；
//! - [`UserStore::resolve_login`] 登录名 → 主名，未知/非法 → `None`；
//! - [`UserStore::authenticate`] 用任一登录名登录都返回主名（密码/历史/锁定都挂主账号）；
//! - 删除登录名后该地址立即失效；删除主账号级联清理登录名。

mod common;

use std::path::Path;

use common::{fast_config, open_fast, open_with};
use rustmail_auth::{AuthError, AuthOutcome, LoginNameError, UserStore};
use rustmail_core::AuthConfig;

/// 取 `Ok` 里的主名；其他结论 panic（测试不允许静默通过）。
fn canonical(outcome: AuthOutcome) -> String {
    match outcome {
        AuthOutcome::Ok { username, .. } => username,
        other => panic!("期望认证成功，实际 {other:?}"),
    }
}

fn config_with_max_login_names(max: u32) -> AuthConfig {
    AuthConfig {
        max_login_names: max,
        ..fast_config()
    }
}

fn open_max(dir: &Path, max: u32) -> UserStore {
    open_with(&dir.join("rustmail.db"), &config_with_max_login_names(max))
}

#[test]
fn new_login_name_authenticates_as_primary() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    let alice = store.create_user("alice", "password 1234").unwrap();
    store.add_login_name("alice", "alice-alt").unwrap();

    let outcome = store.authenticate("alice-alt", "password 1234").unwrap();
    let AuthOutcome::Ok {
        user_id,
        username,
        needs_rehash,
    } = outcome
    else {
        panic!("新增登录名应能认证: {outcome:?}");
    };
    assert_eq!(username, "alice", "必须返回主名，Maildir 才能对齐");
    assert_eq!(user_id, alice.id, "必须是主账号的 id");
    assert!(!needs_rehash);

    // 密码错误仍然失败，不会因为换了登录名而放松。
    assert!(matches!(
        store.authenticate("alice-alt", "wrong password").unwrap(),
        AuthOutcome::BadCredentials
    ));
}

#[test]
fn login_name_accepts_full_email_and_mixed_case() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();
    store.add_login_name("alice", "alice-alt").unwrap();
    for login in [
        "alice-alt",
        "alice-alt@example.com",
        "alice-alt@mail.example.com",
        "Alice-Alt@MAIL.Example.com",
    ] {
        assert_eq!(
            canonical(store.authenticate(login, "password 1234").unwrap()),
            "alice",
            "{login} 必须归一成主名"
        );
    }
}

#[test]
fn default_limit_is_two_including_primary() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    assert_eq!(store.max_login_names(), 2, "默认上限 2（含主名）");
    store.create_user("alice", "password 1234").unwrap();
    // 主名已占 1 个名额，只能再加 1 个。
    store.add_login_name("alice", "alice-alt").unwrap();
    let error = store.add_login_name("alice", "alice-alt2").unwrap_err();
    assert!(
        matches!(error, LoginNameError::Limit { max: 2 }),
        "第二个新增名必须被上限拒绝: {error}"
    );
    assert_eq!(
        store.list_login_names("alice").unwrap(),
        vec!["alice".to_string(), "alice-alt".to_string()]
    );
}

#[test]
fn max_one_allows_only_primary() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_max(dir.path(), 1);
    store.create_user("alice", "password 1234").unwrap();
    let error = store.add_login_name("alice", "alice-alt").unwrap_err();
    assert!(
        matches!(error, LoginNameError::Limit { max: 1 }),
        "max_login_names = 1 时不允许新增: {error}"
    );
    assert_eq!(store.list_login_names("alice").unwrap(), vec!["alice"]);
}

#[test]
fn duplicate_and_conflicting_names_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_max(dir.path(), 10);
    store.create_user("alice", "password 1234").unwrap();
    store.create_user("bob", "password 5678").unwrap();
    store.add_login_name("bob", "bob-alt").unwrap();
    store.add_login_name("alice", "alice-alt").unwrap();

    // 同账号重复添加
    assert!(matches!(
        store.add_login_name("alice", "alice-alt").unwrap_err(),
        LoginNameError::Exists(name) if name == "alice-alt"
    ));
    // 别人已有的登录名
    assert!(matches!(
        store.add_login_name("alice", "bob-alt").unwrap_err(),
        LoginNameError::Exists(name) if name == "bob-alt"
    ));
    // 别人的主名
    assert!(matches!(
        store.add_login_name("alice", "bob").unwrap_err(),
        LoginNameError::Exists(name) if name == "bob"
    ));
    // 自己的主名
    assert!(matches!(
        store.add_login_name("alice", "alice").unwrap_err(),
        LoginNameError::Exists(name) if name == "alice"
    ));
}

#[test]
fn invalid_login_names_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();
    let too_long = "x".repeat(65);
    for bad in [
        "",
        "Alice",
        "with space",
        "a@b",
        "..",
        ".hidden",
        too_long.as_str(),
    ] {
        let error = store.add_login_name("alice", bad).unwrap_err();
        assert!(
            matches!(error, LoginNameError::Invalid(_)),
            "{bad:?} 应被字符集校验拒绝: {error}"
        );
    }
}

#[test]
fn missing_primary_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    assert!(matches!(
        store.add_login_name("nobody", "nobody-alt").unwrap_err(),
        LoginNameError::UserNotFound(name) if name == "nobody"
    ));
    assert!(matches!(
        store.remove_login_name("nobody", "nobody-alt").unwrap_err(),
        LoginNameError::UserNotFound(name) if name == "nobody"
    ));
    assert!(matches!(
        store.list_login_names("nobody").unwrap_err(),
        AuthError::UserNotFound(name) if name == "nobody"
    ));
    assert_eq!(store.resolve_login("nobody-alt").unwrap(), None);
}

#[test]
fn primary_login_name_cannot_be_removed() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();
    store.add_login_name("alice", "alice-alt").unwrap();

    let error = store.remove_login_name("alice", "alice").unwrap_err();
    assert!(
        matches!(error, LoginNameError::PrimaryNotRemovable(ref name) if name == "alice"),
        "主名不可删: {error}"
    );
    // 主名仍然能登录。
    assert_eq!(
        canonical(store.authenticate("alice", "password 1234").unwrap()),
        "alice"
    );
}

#[test]
fn removing_unknown_or_foreign_login_name_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_max(dir.path(), 10);
    store.create_user("alice", "password 1234").unwrap();
    store.create_user("bob", "password 5678").unwrap();
    store.add_login_name("bob", "bob-alt").unwrap();

    // 不存在的名字
    assert!(matches!(
        store.remove_login_name("alice", "ghost").unwrap_err(),
        LoginNameError::NotFound(name) if name == "ghost"
    ));
    // 拿 alice 的主名当参数删 bob 的登录名：拒绝，且 bob 的登录名必须仍然有效。
    assert!(matches!(
        store.remove_login_name("alice", "bob-alt").unwrap_err(),
        LoginNameError::NotFound(name) if name == "bob-alt"
    ));
    assert_eq!(
        canonical(store.authenticate("bob-alt", "password 5678").unwrap()),
        "bob"
    );
}

#[test]
fn removed_login_name_stops_working() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();
    store.add_login_name("alice", "alice-alt").unwrap();
    assert_eq!(
        store.resolve_login("alice-alt").unwrap(),
        Some("alice".to_string())
    );

    store.remove_login_name("alice", "alice-alt").unwrap();
    assert_eq!(store.resolve_login("alice-alt").unwrap(), None);
    assert_eq!(
        store.list_login_names("alice").unwrap(),
        vec!["alice".to_string()]
    );
    assert!(matches!(
        store.authenticate("alice-alt", "password 1234").unwrap(),
        AuthOutcome::BadCredentials
    ));
    // 主名不受影响。
    assert_eq!(
        canonical(store.authenticate("alice", "password 1234").unwrap()),
        "alice"
    );
}

#[test]
fn stale_password_via_login_name_is_not_counted_as_failure() {
    let dir = tempfile::tempdir().unwrap();
    // 默认 password_history_len = 10。
    let store = open_with(&dir.path().join("rustmail.db"), &fast_config());
    store.create_user("alice", "old password 1234").unwrap();
    store.add_login_name("alice", "alice-alt").unwrap();
    store.set_password("alice", "new password 5678").unwrap();

    // 客户端拿旧密码走新增登录名重试：命中历史密码，不计失败、不锁号。
    assert!(matches!(
        store
            .authenticate("alice-alt", "old password 1234")
            .unwrap(),
        AuthOutcome::StalePassword
    ));
    let user = store.find("alice").unwrap().unwrap();
    assert_eq!(user.failed_attempts, 0, "旧密码不能计失败");
    assert_eq!(user.locked_until, None, "旧密码不能锁号");

    // 新密码走新增登录名正常登录。
    assert_eq!(
        canonical(
            store
                .authenticate("alice-alt", "new password 5678")
                .unwrap()
        ),
        "alice"
    );
}

#[test]
fn resolve_login_maps_both_name_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();
    store.add_login_name("alice", "alice-alt").unwrap();

    assert_eq!(
        store.resolve_login("alice").unwrap(),
        Some("alice".to_string()),
        "主名直接命中"
    );
    assert_eq!(
        store.resolve_login("alice-alt").unwrap(),
        Some("alice".to_string()),
        "登录名映射到主名"
    );
    assert_eq!(
        store.resolve_login("ALICE-ALT").unwrap(),
        Some("alice".to_string()),
        "大小写不敏感"
    );
    assert_eq!(store.resolve_login("ghost").unwrap(), None);
    assert_eq!(
        store.resolve_login("a@b").unwrap(),
        None,
        "非法输入返回 None"
    );
    assert_eq!(store.resolve_login("").unwrap(), None);
}

#[test]
fn list_login_names_puts_primary_first() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_max(dir.path(), 10);
    store.create_user("alice", "password 1234").unwrap();
    assert_eq!(
        store.list_login_names("alice").unwrap(),
        vec!["alice".to_string()],
        "没有新增名时只有主名"
    );
    store.add_login_name("alice", "alice-a").unwrap();
    store.add_login_name("alice", "alice-b").unwrap();
    assert_eq!(
        store.list_login_names("alice").unwrap(),
        vec![
            "alice".to_string(),
            "alice-a".to_string(),
            "alice-b".to_string()
        ]
    );
}

#[test]
fn deleting_user_cascades_login_names() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("alice", "password 1234").unwrap();
    store.add_login_name("alice", "alice-alt").unwrap();
    assert!(store.delete_user("alice").unwrap());

    // 主账号没了，登录名必须一起失效（外键级联），不能留下孤儿行。
    assert_eq!(store.resolve_login("alice-alt").unwrap(), None);
    assert!(matches!(
        store.authenticate("alice-alt", "password 1234").unwrap(),
        AuthOutcome::BadCredentials
    ));
    // 该名字可以被新账号重新使用（没有残留的唯一约束占位）。
    store.create_user("bob", "password 5678").unwrap();
    store.add_login_name("bob", "alice-alt").unwrap();
    assert_eq!(
        canonical(store.authenticate("alice-alt", "password 5678").unwrap()),
        "bob"
    );
}
