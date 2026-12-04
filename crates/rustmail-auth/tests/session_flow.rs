//! 管理面板会话：登录 → 签发令牌 → 校验 → 吊销 的完整流程。

mod common;

use common::open_fast;
use rustmail_auth::{AuthOutcome, SessionStore};

#[test]
fn admin_login_issues_revocable_session() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    let admin = store
        .create_user_full(&rustmail_auth::NewUser {
            username: "admin",
            password: "password 1234",
            quota_mib: None,
            is_admin: true,
            disabled: false,
        })
        .unwrap();

    let sessions = SessionStore::new();
    let outcome = store.authenticate("admin", "password 1234").unwrap();
    let AuthOutcome::Ok { user_id, .. } = outcome else {
        panic!("管理员登录失败: {outcome:?}");
    };
    assert_eq!(user_id, admin.id);

    let token = sessions.issue(user_id);
    let session = sessions.validate(token.as_str()).expect("令牌应有效");
    assert_eq!(session.user_id, admin.id);
    assert!(session.expires_at > session.created_at);

    assert!(sessions.revoke(token.as_str()));
    assert!(sessions.validate(token.as_str()).is_none());
    assert!(sessions.is_empty());
}

#[test]
fn changed_password_revokes_all_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    let user = store.create_user("alice", "password 1234").unwrap();
    let sessions = SessionStore::new();
    let a = sessions.issue(user.id);
    let b = sessions.issue(user.id);

    // 改密后管理员应主动吊销该用户全部会话（Web 层职责，接口在此）。
    store.set_password("alice", "brand new password").unwrap();
    assert_eq!(sessions.revoke_user(user.id), 2);
    assert!(sessions.validate(a.as_str()).is_none());
    assert!(sessions.validate(b.as_str()).is_none());
}

#[test]
fn token_is_not_derivable_and_expiry_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_fast(&dir.path().join("rustmail.db"));
    store.create_user("bob", "password 1234").unwrap();
    let sessions = SessionStore::with_limits(60, 4);
    let before = common::now();
    let token = sessions.issue(1);
    assert_eq!(token.as_str().len(), rustmail_auth::TOKEN_BYTES * 2);
    assert!(
        token.expires_at >= before + 59 && token.expires_at <= before + 61,
        "TTL=60s 应产生约 60s 的过期时间，实际 {}",
        token.expires_at
    );

    let mut forged = token.as_str().to_owned();
    forged.replace_range(..1, if forged.starts_with('0') { "1" } else { "0" });
    assert!(sessions.validate(&forged).is_none());
}
