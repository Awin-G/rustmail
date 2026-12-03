//! 登录名 → 规范账号名的归一（生产回归：完整邮箱登录导致 Maildir 错位）。
//!
//! 生产现象：手机客户端用 `alice@mail.example.com` 登录 IMAP，会话把客户端输入
//! 直接当 store 身份，于是 `/var/mail/` 下多出 `alice@mail.example.com` 目录，
//! 收件箱为空，真实邮件还在 `/var/mail/alice`。
//!
//! 契约：`authenticate` 成功时 [`AuthOutcome::Ok::username`] **永远是库里的规范账号名**，
//! 与客户端提交的写法（裸账号 / 带域 / 混合大小写）无关。

mod common;

use common::open_fast;
use rustmail_auth::{AuthOutcome, MAX_FAILED_ATTEMPTS, NewUser, UserStore};

/// 取 `Ok` 里的规范用户名；其他结论 panic（测试不允许静默通过）。
fn canonical(outcome: AuthOutcome) -> String {
    match outcome {
        AuthOutcome::Ok { username, .. } => username,
        other => panic!("期望认证成功，实际 {other:?}"),
    }
}

fn store_with(dir: &tempfile::TempDir, username: &str) -> (UserStore, i64) {
    let store = open_fast(&dir.path().join("rustmail.db"));
    let user = store.create_user(username, "password 1234").unwrap();
    (store, user.id)
}

#[test]
fn full_email_login_returns_canonical_username() {
    let dir = tempfile::tempdir().unwrap();
    let (store, id) = store_with(&dir, "alice");
    for login in ["alice@example.com", "alice@mail.example.com"] {
        let outcome = store.authenticate(login, "password 1234").unwrap();
        let AuthOutcome::Ok {
            user_id,
            username,
            needs_rehash,
        } = outcome
        else {
            panic!("{login} 应认证成功: {outcome:?}");
        };
        assert_eq!(user_id, id);
        assert_eq!(username, "alice", "{login} 必须归一成库里的账号名");
        assert!(!needs_rehash);
    }
}

#[test]
fn mixed_case_login_is_normalized() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = store_with(&dir, "alice");
    for login in [
        "XueBao",
        "XUEBAO",
        "XueBao@example.com",
        "XueBao@MAIL.Example.COM",
    ] {
        assert_eq!(
            canonical(store.authenticate(login, "password 1234").unwrap()),
            "alice",
            "{login} 大小写不敏感"
        );
    }
}

#[test]
fn bare_username_behaviour_is_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = store_with(&dir, "admin");
    assert_eq!(
        canonical(store.authenticate("admin", "password 1234").unwrap()),
        "admin"
    );
}

#[test]
fn canonical_username_comes_from_db_not_input() {
    let dir = tempfile::tempdir().unwrap();
    // 账号名本身含 `.`/`-`/数字：归一后必须逐字等于库里那一行。
    let (store, _) = store_with(&dir, "xue-bao.2");
    assert_eq!(
        canonical(
            store
                .authenticate("Xue-Bao.2@Mail.Example.COM", "password 1234")
                .unwrap()
        ),
        "xue-bao.2"
    );
}

#[test]
fn wrong_password_with_email_is_bad_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = store_with(&dir, "alice");
    assert_eq!(
        store
            .authenticate("alice@example.com", "wrong password")
            .unwrap(),
        AuthOutcome::BadCredentials
    );
}

#[test]
fn unknown_user_with_email_is_bad_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = store_with(&dir, "alice");
    for login in ["nobody@example.com", "nobody@mail.example.com", "nobody"] {
        assert_eq!(
            store.authenticate(login, "password 1234").unwrap(),
            AuthOutcome::BadCredentials,
            "{login} 不得因为带域而通过"
        );
    }
}

#[test]
fn empty_local_part_is_bad_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = store_with(&dir, "alice");
    for login in ["@example.com", "@mail.example.com"] {
        assert_eq!(
            store.authenticate(login, "password 1234").unwrap(),
            AuthOutcome::BadCredentials,
            "{login} 不应回退成空账号"
        );
    }
}

#[test]
fn disabled_user_with_email_is_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = store_with(&dir, "alice");
    store.set_disabled("alice", true).unwrap();
    assert_eq!(
        store
            .authenticate("alice@mail.example.com", "password 1234")
            .unwrap(),
        AuthOutcome::Disabled,
        "带域登录不得绕过禁用状态"
    );
}

#[test]
fn locked_user_with_email_stays_locked() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = store_with(&dir, "alice");
    // 用完整邮箱连续试错，触发锁定。
    for _ in 0..MAX_FAILED_ATTEMPTS {
        store
            .authenticate("alice@mail.example.com", "wrong password")
            .unwrap();
    }
    let outcome = store
        .authenticate("alice@mail.example.com", "password 1234")
        .unwrap();
    assert!(
        matches!(outcome, AuthOutcome::Locked { .. }),
        "锁定后即使密码正确也必须 Locked: {outcome:?}"
    );
    // 解除锁定后按规范名恢复。
    store.unlock("alice").unwrap();
    assert_eq!(
        canonical(
            store
                .authenticate("alice@example.com", "password 1234")
                .unwrap()
        ),
        "alice"
    );
}

#[test]
fn admin_flag_does_not_change_canonical_identity() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store
        .create_user_full(&NewUser {
            username: "admin",
            password: "password 1234",
            quota_mib: None,
            is_admin: true,
            disabled: false,
        })
        .unwrap();
    assert_eq!(
        canonical(
            store
                .authenticate("Admin@Example.COM", "password 1234")
                .unwrap()
        ),
        "admin"
    );
}

#[test]
fn legacy_imported_account_normalizes_email_login() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    // 直接建号等价于旧库导入后的状态（规范名小写、bcrypt 哈希由 legacy 测试覆盖）。
    store.create_user("bob", "password 1234").unwrap();
    assert_eq!(
        canonical(
            store
                .authenticate("bob@mail.example.com", "password 1234")
                .unwrap()
        ),
        "bob"
    );
}

#[test]
fn repeated_email_logins_are_stable() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = store_with(&dir, "alice");
    let first = canonical(
        store
            .authenticate("alice@mail.example.com", "password 1234")
            .unwrap(),
    );
    let second = canonical(
        store
            .authenticate("XueBao@Example.COM", "password 1234")
            .unwrap(),
    );
    assert_eq!(first, "alice");
    assert_eq!(second, "alice");
}
