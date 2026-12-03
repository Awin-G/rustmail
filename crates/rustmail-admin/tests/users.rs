//! `UserAdmin` 集成测试：真 SQLite + 临时目录，覆盖正常 / 边界 / 错误映射。

mod common;

use common::{Env, append_mail};
use rustmail_web::backend::types::{NewUser, Paging, UserListQuery, UserPatch};
use rustmail_web::backend::{AuthDecision, BackendError};

/// 断言认证成功并取出用户。
fn expect_user(decision: AuthDecision) -> rustmail_web::backend::types::User {
    match decision {
        AuthDecision::User(user) => user,
        other => panic!("期望认证成功，实际 {other:?}"),
    }
}

fn new_user(username: &str, is_admin: bool) -> NewUser {
    NewUser {
        username: username.to_string(),
        password: "password 1234".to_string(),
        display_name: Some(format!("User {username}")),
        quota_mib: Some(64),
        is_admin: Some(is_admin),
        enabled: Some(true),
    }
}

#[tokio::test]
async fn creates_and_reads_back_user() {
    let env = Env::new();
    let backends = env.backends();
    let created = backends
        .users
        .create_user(new_user("alice", false))
        .await
        .unwrap();
    assert_eq!(created.id, "alice");
    assert_eq!(created.username, "alice");
    assert!(!created.is_admin);
    assert!(created.enabled);
    assert_eq!(created.quota_mib, 64);
    assert_eq!(created.quota_used_bytes, 0);
    assert_eq!(created.last_login_at, None);
    assert_eq!(created.display_name.as_deref(), Some("User alice"));

    let fetched = backends.users.get_user("alice").await.unwrap().unwrap();
    assert_eq!(fetched, created);
    assert!(backends.users.get_user("nobody").await.unwrap().is_none());
}

#[tokio::test]
async fn duplicate_username_conflicts() {
    let env = Env::new();
    let backends = env.backends();
    backends
        .users
        .create_user(new_user("bob", false))
        .await
        .unwrap();
    let err = backends
        .users
        .create_user(new_user("bob", false))
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Conflict(_)), "{err:?}");
}

#[tokio::test]
async fn invalid_inputs_map_to_validation_errors() {
    let env = Env::new();
    let backends = env.backends();

    let mut req = new_user("bad name", false);
    req.username = "bad name".to_string();
    assert!(matches!(
        backends.users.create_user(req).await.unwrap_err(),
        BackendError::Invalid(_)
    ));

    let mut req = new_user("alice", false);
    req.password = "short".to_string();
    assert!(matches!(
        backends.users.create_user(req).await.unwrap_err(),
        BackendError::Invalid(_)
    ));

    let mut req = new_user("alice", false);
    req.quota_mib = Some(0);
    assert!(matches!(
        backends.users.create_user(req).await.unwrap_err(),
        BackendError::Invalid(_)
    ));

    let mut req = new_user("alice", false);
    req.display_name = Some("x".repeat(200));
    assert!(matches!(
        backends.users.create_user(req).await.unwrap_err(),
        BackendError::Invalid(_)
    ));
}

#[tokio::test]
async fn list_supports_pagination_search_and_enabled_filter() {
    let env = Env::new();
    let backends = env.backends();
    for name in ["alice", "bob", "carol"] {
        backends
            .users
            .create_user(new_user(name, false))
            .await
            .unwrap();
    }
    backends
        .users
        .update_user(
            "bob",
            UserPatch {
                enabled: Some(false),
                ..UserPatch::default()
            },
        )
        .await
        .unwrap();

    let all = backends
        .users
        .list_users(&UserListQuery {
            paging: Some(Paging {
                page: 1,
                per_page: 50,
            }),
            ..UserListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(all.total, 3);
    let names: Vec<String> = all.items.iter().map(|u| u.username.clone()).collect();
    assert_eq!(names, vec!["alice", "bob", "carol"]);

    let page2 = backends
        .users
        .list_users(&UserListQuery {
            paging: Some(Paging {
                page: 2,
                per_page: 2,
            }),
            ..UserListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(page2.total, 3);
    assert_eq!(page2.items.len(), 1);
    assert_eq!(page2.items[0].username, "carol");

    let enabled = backends
        .users
        .list_users(&UserListQuery {
            enabled: Some(true),
            paging: Some(Paging {
                page: 1,
                per_page: 50,
            }),
            ..UserListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(enabled.total, 2);
    assert!(!enabled.items.iter().any(|u| u.username == "bob"));

    let searched = backends
        .users
        .list_users(&UserListQuery {
            search: Some("ALI".to_string()),
            paging: Some(Paging {
                page: 1,
                per_page: 50,
            }),
            ..UserListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(searched.total, 1);
    assert_eq!(searched.items[0].username, "alice");

    let by_display = backends
        .users
        .list_users(&UserListQuery {
            search: Some("user carol".to_string()),
            paging: Some(Paging {
                page: 1,
                per_page: 50,
            }),
            ..UserListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(by_display.total, 1);
}

#[tokio::test]
async fn update_applies_quota_admin_enabled_and_display_name() {
    let env = Env::new();
    let backends = env.backends();
    backends
        .users
        .create_user(new_user("admin", true))
        .await
        .unwrap();
    backends
        .users
        .create_user(new_user("alice", false))
        .await
        .unwrap();

    let updated = backends
        .users
        .update_user(
            "alice",
            UserPatch {
                display_name: Some(Some("Alice Z".to_string())),
                quota_mib: Some(2048),
                is_admin: Some(true),
                enabled: Some(true),
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.display_name.as_deref(), Some("Alice Z"));
    assert_eq!(updated.quota_mib, 2048);
    assert!(updated.is_admin);

    let cleared = backends
        .users
        .update_user(
            "alice",
            UserPatch {
                display_name: Some(None),
                ..UserPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(cleared.display_name, None);
}

#[tokio::test]
async fn last_enabled_admin_cannot_be_disabled_or_demoted() {
    let env = Env::new();
    let backends = env.backends();
    backends
        .users
        .create_user(new_user("admin", true))
        .await
        .unwrap();

    let demote = backends
        .users
        .update_user(
            "admin",
            UserPatch {
                is_admin: Some(false),
                ..UserPatch::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(demote, BackendError::Conflict(_)));

    let disable = backends
        .users
        .update_user(
            "admin",
            UserPatch {
                enabled: Some(false),
                ..UserPatch::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(disable, BackendError::Conflict(_)));

    // 有第二个启用中的管理员之后就可以降级。
    backends
        .users
        .create_user(new_user("admin2", true))
        .await
        .unwrap();
    let demoted = backends
        .users
        .update_user(
            "admin",
            UserPatch {
                is_admin: Some(false),
                ..UserPatch::default()
            },
        )
        .await
        .unwrap();
    assert!(!demoted.is_admin);
}

#[tokio::test]
async fn last_admin_cannot_be_deleted_but_others_can() {
    let env = Env::new();
    let backends = env.backends();
    backends
        .users
        .create_user(new_user("admin", true))
        .await
        .unwrap();
    backends
        .users
        .create_user(new_user("alice", false))
        .await
        .unwrap();

    let err = backends.users.delete_user("admin").await.unwrap_err();
    assert!(matches!(err, BackendError::Conflict(_)));

    backends.users.delete_user("alice").await.unwrap();
    assert!(backends.users.get_user("alice").await.unwrap().is_none());
    assert!(matches!(
        backends.users.delete_user("alice").await.unwrap_err(),
        BackendError::NotFound(_)
    ));
    assert!(backends.users.get_user("alice").await.unwrap().is_none());
}

#[tokio::test]
async fn update_missing_user_is_not_found() {
    let env = Env::new();
    let backends = env.backends();
    assert!(matches!(
        backends
            .users
            .update_user(
                "ghost",
                UserPatch {
                    enabled: Some(true),
                    ..UserPatch::default()
                }
            )
            .await
            .unwrap_err(),
        BackendError::NotFound(_)
    ));
    assert!(matches!(
        backends
            .users
            .update_user("ghost", UserPatch::default())
            .await
            .unwrap_err(),
        BackendError::Invalid(_)
    ));
}

#[tokio::test]
async fn set_password_changes_credentials() {
    let env = Env::new();
    let backends = env.backends();
    backends
        .users
        .create_user(new_user("alice", false))
        .await
        .unwrap();

    backends
        .users
        .set_password("alice", "new password 123")
        .await
        .unwrap();
    // 旧密码：不能登录，但结论是 StalePassword（不计失败、不锁号；
    // 面板据此换日志，避免客户端重试被 fail2ban 封 IP）。
    assert!(matches!(
        backends
            .users
            .authenticate("alice", "password 1234")
            .await
            .unwrap(),
        AuthDecision::StalePassword
    ));
    let authed = expect_user(
        backends
            .users
            .authenticate("alice", "new password 123")
            .await
            .unwrap(),
    );
    assert_eq!(authed.username, "alice");
    assert!(
        authed.last_login_at.is_some(),
        "登录成功应刷新 last_login_at"
    );

    // 改密会重置失败计数：刚才的错误密码不应把账号锁住。
    assert!(matches!(
        backends
            .users
            .authenticate("alice", "new password 123")
            .await
            .unwrap(),
        AuthDecision::User(_)
    ));

    assert!(matches!(
        backends
            .users
            .set_password("ghost", "whatever 123")
            .await
            .unwrap_err(),
        BackendError::NotFound(_)
    ));
    assert!(matches!(
        backends
            .users
            .set_password("alice", "tiny")
            .await
            .unwrap_err(),
        BackendError::Invalid(_)
    ));
}

#[tokio::test]
async fn authenticate_rejects_wrong_password_and_disabled_account() {
    let env = Env::new();
    let backends = env.backends();
    backends
        .users
        .create_user(new_user("alice", false))
        .await
        .unwrap();
    assert!(matches!(
        backends
            .users
            .authenticate("alice", "wrong password")
            .await
            .unwrap(),
        AuthDecision::Rejected
    ));
    assert!(matches!(
        backends
            .users
            .authenticate("nobody", "password 1234")
            .await
            .unwrap(),
        AuthDecision::Rejected
    ));

    backends
        .users
        .update_user(
            "alice",
            UserPatch {
                enabled: Some(false),
                ..UserPatch::default()
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(
            backends
                .users
                .authenticate("alice", "password 1234")
                .await
                .unwrap(),
            AuthDecision::Rejected
        ),
        "禁用账号即使密码正确也必须被拒绝"
    );
}

#[tokio::test]
async fn quota_used_bytes_comes_from_real_index() {
    let env = Env::new();
    let backends = env.backends();
    let user = backends
        .users
        .create_user(new_user("alice", false))
        .await
        .unwrap();
    assert_eq!(user.quota_used_bytes, 0);

    append_mail(&env.maildir_base(), "alice", b"Subject: hi\r\n\r\nbody");
    let fetched = backends.users.get_user("alice").await.unwrap().unwrap();
    assert!(fetched.quota_used_bytes > 0, "追加邮件后应从索引读到用量");
}

#[tokio::test]
async fn touch_login_is_a_noop_but_succeeds() {
    let env = Env::new();
    let backends = env.backends();
    let user = backends
        .users
        .create_user(new_user("alice", false))
        .await
        .unwrap();
    backends.users.touch_login(&user).await.unwrap();
}

#[tokio::test]
async fn default_quota_applies_when_not_specified() {
    let env = Env::new();
    let backends = env.backends();
    let mut req = new_user("alice", false);
    req.quota_mib = None;
    let created = backends.users.create_user(req).await.unwrap();
    assert_eq!(created.quota_mib, 1024);
}

// ---------------------------------------------------------------------------
// 登录身份归一：面板必须接受完整邮箱/混合大小写，且后续查库用规范名。
// ---------------------------------------------------------------------------

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;

/// 把真实 `AdminBackends` 挂到面板路由上（与二进制层装配一致）。
fn panel_router(backends: rustmail_web::backend::Backends) -> axum::Router {
    rustmail_web::router(rustmail_web::AppState::new(
        rustmail_web::WebConfig {
            hostname: "mail.example.org".to_string(),
            cookie_secure: false,
            hsts: false,
            ..rustmail_web::WebConfig::default()
        },
        backends,
    ))
}

/// `POST /api/login`，返回 `(状态码, JSON body)`。
async fn login_request(
    app: &axum::Router,
    username: &str,
    password: &str,
) -> (StatusCode, serde_json::Value) {
    let body = serde_json::json!({"username": username, "password": password}).to_string();
    let request = Request::builder()
        .method("POST")
        .uri("/api/login")
        .header(header::HOST, "mail.example.org")
        .header(header::ORIGIN, "https://mail.example.org")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("构造登录请求失败");
    let response = app.clone().oneshot(request).await.expect("请求执行失败");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("读取响应体失败");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn authenticate_canonicalizes_full_email_login() {
    let env = Env::new();
    let backends = env.backends();
    backends
        .users
        .create_user(new_user("admin", true))
        .await
        .unwrap();

    for login in [
        "admin",
        "admin@example.org",
        "admin@mail.example.org",
        "Admin@MAIL.Example.ORG",
    ] {
        let authed = expect_user(
            backends
                .users
                .authenticate(login, "password 1234")
                .await
                .unwrap(),
        );
        assert_eq!(authed.username, "admin", "{login} 必须归一成库里的规范名");
    }

    // 错误密码/不存在账号仍然拒绝（防账号枚举）。
    for (login, password) in [
        ("admin@example.org", "wrong password"),
        ("nobody@example.org", "password 1234"),
    ] {
        assert!(
            matches!(
                backends.users.authenticate(login, password).await.unwrap(),
                AuthDecision::Rejected
            ),
            "{login} 不应通过"
        );
    }
}

#[tokio::test]
async fn panel_login_accepts_full_email_with_http_200() {
    let env = Env::new();
    let backends = env.backends();
    backends
        .users
        .create_user(new_user("admin", true))
        .await
        .unwrap();
    let app = panel_router(backends);

    for login in [
        "admin",
        "admin@example.org",
        "admin@mail.example.org",
        "Admin@MAIL.Example.ORG",
    ] {
        let (status, body) = login_request(&app, login, "password 1234").await;
        assert_eq!(status, StatusCode::OK, "{login} 登录失败: {body}");
        assert_eq!(
            body["user"]["username"], "admin",
            "{login} 返回的用户必须是规范名"
        );
        assert!(
            body["csrf_token"].as_str().is_some_and(|t| !t.is_empty()),
            "{login} 登录成功必须签发 csrf token"
        );
    }
}

#[tokio::test]
async fn panel_login_with_full_email_rejects_wrong_password_with_401() {
    let env = Env::new();
    let backends = env.backends();
    backends
        .users
        .create_user(new_user("admin", true))
        .await
        .unwrap();
    let app = panel_router(backends);

    for (login, password) in [
        ("admin@example.org", "wrong password"),
        ("admin@mail.example.org", "wrong password"),
        ("nobody@example.org", "password 1234"),
    ] {
        let (status, body) = login_request(&app, login, password).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{login}: {body}");
        assert_eq!(body["code"], "invalid_credentials", "{login}: {body}");
    }
}
