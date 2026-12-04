//! 账号自助（`/api/me/*`）与管理员全局规则（`/api/admin/filters/global*`）的
//! HTTP 级契约测试。
//!
//! 覆盖 `docs/architecture/web-api.md` §3.4–§3.9 与 `global-filters.md` §6：
//! 双角色鉴权、档案/配额、展示名、改密、客户端配置、DNS 指引、附加登录名 CRUD、
//! 全局规则 CRUD 与用户侧不可见、未登录/CSRF 拒绝。

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use rustmail_web::backend::mem::{
    DEMO_ALICE, DEMO_ALICE_PASSWORD, DEMO_MAX_LOGIN_NAMES, DEMO_PASSWORD,
};
use rustmail_web::backend::{UserAdmin, UserListQuery};
use rustmail_web::{MailClientConfig, WebConfig};
use serde_json::{Value, json};

use common::*;

const NEW_PASSWORD: &str = "new-alice-pass-2026";

async fn alice(app: &axum::Router) -> (String, String) {
    login_as(app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await
}

fn new_rule(name: &str) -> Value {
    json!({
        "name": name,
        "field": "subject",
        "op": "contains",
        "value": "invoice",
        "action": "move",
        "target": "Finance",
        "priority": 20
    })
}

// ---------------------------------------------------------------------------
// 角色与档案
// ---------------------------------------------------------------------------

#[tokio::test]
async fn non_admin_can_read_own_profile() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let response = send(&app, get("/api/me", Some((&token, &csrf)))).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    assert_eq!(body["username"], DEMO_ALICE);
    assert_eq!(body["is_admin"], false);
    assert_eq!(body["csrf_token"], csrf);
}

#[tokio::test]
async fn non_admin_is_forbidden_from_admin_endpoints() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let auth = Some((token.as_str(), csrf.as_str()));
    for path in [
        "/api/users",
        "/api/domains",
        "/api/queue",
        "/api/stats",
        "/api/audit",
        "/api/admin/filters/global",
    ] {
        let response = send(&app, get(path, auth)).await;
        assert_error(&response, StatusCode::FORBIDDEN, "forbidden");
    }
}

#[tokio::test]
async fn me_quota_matches_backend_user_record() {
    let (app, backend) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let body = send(&app, get("/api/me", Some((&token, &csrf))))
        .await
        .json();
    // demo 里的 alice：quota 1024 MiB / 已用 4096 字节。
    assert_eq!(body["quota_mib"], 1024);
    assert_eq!(body["quota_used_bytes"], 4096);
    let alice_id = body["username"].as_str().unwrap();
    let stored = backend.list_users(&UserListQuery::default()).await.unwrap();
    let stored = stored
        .items
        .iter()
        .find(|u| u.username == alice_id)
        .expect("后端缺少 alice");
    assert_eq!(stored.quota_mib, body["quota_mib"].as_u64().unwrap());
    assert_eq!(
        stored.quota_used_bytes,
        body["quota_used_bytes"].as_u64().unwrap()
    );
}

#[tokio::test]
async fn profile_update_changes_display_name() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let auth = (token.as_str(), csrf.as_str());
    let response = send(
        &app,
        patch("/api/me", json!({"display_name": "  Alice   Chen  "}), auth),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(response.json()["display_name"], "Alice Chen");
    let me = send(&app, get("/api/me", Some(auth))).await.json();
    assert_eq!(me["display_name"], "Alice Chen");
}

#[tokio::test]
async fn profile_update_rejects_blank_and_too_long_display_name() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let auth = (token.as_str(), csrf.as_str());
    for body in [
        json!({"display_name": ""}),
        json!({"display_name": "   "}),
        json!({"display_name": null}),
        json!({}),
        json!({"display_name": "x".repeat(129)}),
    ] {
        let response = send(&app, patch("/api/me", body.clone(), auth)).await;
        assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
    }
    // 上限内（128 字符）应成功。
    let ok = send(
        &app,
        patch("/api/me", json!({"display_name": "x".repeat(128)}), auth),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
}

#[tokio::test]
async fn profile_update_rejects_unknown_fields() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let response = send(
        &app,
        patch(
            "/api/me",
            json!({"display_name": "Alice", "is_admin": true}),
            (token.as_str(), csrf.as_str()),
        ),
    )
    .await;
    assert_error(&response, StatusCode::BAD_REQUEST, "invalid_json_payload");
}

// ---------------------------------------------------------------------------
// 改密
// ---------------------------------------------------------------------------

#[tokio::test]
async fn password_change_rejects_wrong_current_password() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let response = send(
        &app,
        post(
            "/api/me/password",
            json!({"current_password": "definitely-wrong", "new_password": NEW_PASSWORD}),
            Some((token.as_str(), csrf.as_str())),
        ),
    )
    .await;
    assert_error(&response, StatusCode::BAD_REQUEST, "invalid_credentials");
    // 密码没被改：旧密码仍能登录。
    let (renewed, _) = login_as(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    assert!(!renewed.is_empty());
}

#[tokio::test]
async fn password_change_rejects_weak_new_password() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let response = send(
        &app,
        post(
            "/api/me/password",
            json!({"current_password": DEMO_ALICE_PASSWORD, "new_password": "short"}),
            Some((token.as_str(), csrf.as_str())),
        ),
    )
    .await;
    assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
}

#[tokio::test]
async fn password_change_accepts_new_password_for_login() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let response = send(
        &app,
        post(
            "/api/me/password",
            json!({"current_password": DEMO_ALICE_PASSWORD, "new_password": NEW_PASSWORD}),
            Some((token.as_str(), csrf.as_str())),
        ),
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::NO_CONTENT,
        "{}",
        response.text()
    );

    // 旧密码 401，新密码 200（走真实登录入口）。
    let old = send(
        &app,
        post(
            "/api/login",
            json!({"username": DEMO_ALICE, "password": DEMO_ALICE_PASSWORD}),
            None,
        ),
    )
    .await;
    assert_error(&old, StatusCode::UNAUTHORIZED, "invalid_credentials");
    let (new_token, _) = login_as(&app, DEMO_ALICE, NEW_PASSWORD).await;
    assert!(!new_token.is_empty());
}

#[tokio::test]
async fn password_change_keeps_current_session_and_revokes_others() {
    let (app, _) = build(test_config());
    let (first, first_csrf) = alice(&app).await;
    let (second, second_csrf) = alice(&app).await;

    let changed = send(
        &app,
        post(
            "/api/me/password",
            json!({"current_password": DEMO_ALICE_PASSWORD, "new_password": NEW_PASSWORD}),
            Some((first.as_str(), first_csrf.as_str())),
        ),
    )
    .await;
    assert_eq!(changed.status, StatusCode::NO_CONTENT, "{}", changed.text());

    let current = send(&app, get("/api/me", Some((&first, &first_csrf)))).await;
    assert_eq!(current.status, StatusCode::OK, "当前会话应保留");
    let other = send(&app, get("/api/me", Some((&second, &second_csrf)))).await;
    assert_error(&other, StatusCode::UNAUTHORIZED, "unauthenticated");
}

// ---------------------------------------------------------------------------
// 客户端配置 / DNS 指引
// ---------------------------------------------------------------------------

#[tokio::test]
async fn client_config_has_complete_endpoints() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let body = send(&app, get("/api/me/client-config", Some((&token, &csrf))))
        .await
        .json();
    assert_eq!(body["username"], DEMO_ALICE);
    assert_eq!(body["login_names"], json!([DEMO_ALICE]));
    assert_eq!(body["imap"]["host"], "mail.test.example");
    assert_eq!(body["imap"]["port"], 993);
    assert_eq!(body["imap"]["security"], "ssl");
    assert_eq!(body["smtp"]["port"], 587);
    assert_eq!(body["smtp"]["security"], "starttls");
    assert_eq!(body["smtp_ssl"]["port"], 465);
    assert_eq!(body["smtp_ssl"]["security"], "ssl");
    assert_eq!(body["smtp"]["host"], body["imap"]["host"]);
}

#[tokio::test]
async fn client_config_domains_follow_configuration() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let body = send(&app, get("/api/me/client-config", Some((&token, &csrf))))
        .await
        .json();
    let domains = body["domains"].as_array().unwrap();
    assert_eq!(domains.len(), 2);
    assert_eq!(domains[0]["domain"], "test.example");
    assert_eq!(domains[0]["kind"], "builtin");
    assert_eq!(domains[0]["selected"], true);
    assert_eq!(domains[1]["domain"], "mail.test.example");
    assert_eq!(domains[1]["selected"], false);
}

#[tokio::test]
async fn dns_guide_contains_all_four_records() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let response = send(&app, get("/api/me/dns-guide", Some((&token, &csrf)))).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    let records = body["records"].as_array().unwrap();
    assert_eq!(records.len(), 4);

    assert_eq!(records[0]["type"], "MX");
    assert_eq!(records[0]["name"], "@");
    assert_eq!(records[0]["value"], "mail.test.example.");
    assert_eq!(records[0]["priority"], 10);

    assert_eq!(records[1]["type"], "TXT");
    assert_eq!(records[1]["value"], "v=spf1 ip4:192.0.2.10 -all");
    assert!(records[1].get("priority").is_none());

    assert_eq!(records[2]["name"], "default._domainkey");
    let dkim = records[2]["value"].as_str().unwrap();
    assert!(dkim.starts_with("v=DKIM1; k=rsa; p="), "{dkim}");
    assert!(
        dkim["v=DKIM1; k=rsa; p=".len()..]
            .bytes()
            .all(|b| { b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') })
    );

    assert_eq!(records[3]["name"], "_dmarc");
    assert_eq!(
        records[3]["value"],
        "v=DMARC1; p=none; rua=mailto:admin@test.example"
    );
    // 绝不出现私钥材料。
    let raw = response.text();
    assert!(!raw.contains("PRIVATE"));
    assert!(!raw.contains("BEGIN"));
}

#[tokio::test]
async fn dns_guide_returns_null_values_when_not_configured() {
    let config = WebConfig {
        mail_client: MailClientConfig {
            // 保留默认 selector，但没有公网 IP / DKIM 公钥 / 域名。
            ..MailClientConfig::default()
        },
        ..test_config()
    };
    let (app, _) = build(config);
    let (token, csrf) = alice(&app).await;
    let body = send(&app, get("/api/me/dns-guide", Some((&token, &csrf))))
        .await
        .json();
    let records = body["records"].as_array().unwrap();
    assert!(records[1]["value"].is_null(), "无 IP 时 SPF 应为 null");
    assert!(records[2]["value"].is_null(), "无密钥时 DKIM 应为 null");
    assert!(records[3]["value"].is_null(), "无域名时 DMARC 应为 null");
    // MX 仍可用（主机名来自 WebConfig.hostname）。
    assert_eq!(records[0]["value"], "mail.test.example.");
}

// ---------------------------------------------------------------------------
// 附加登录名
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_names_start_with_primary() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let auth = (token.as_str(), csrf.as_str());
    let body = send(&app, get("/api/me/login-names", Some(auth)))
        .await
        .json();
    assert_eq!(body["login_names"], json!([DEMO_ALICE]));
    assert_eq!(body["max_login_names"], DEMO_MAX_LOGIN_NAMES);

    let added = send(
        &app,
        post(
            "/api/me/login-names",
            json!({"name": "alice.alias"}),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text());
    assert_eq!(
        added.json()["login_names"],
        json!([DEMO_ALICE, "alice.alias"])
    );
    let me = send(&app, get("/api/me", Some(auth))).await.json();
    assert_eq!(me["login_names"], json!([DEMO_ALICE, "alice.alias"]));
}

#[tokio::test]
async fn login_name_limit_returns_conflict_code() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let auth = (token.as_str(), csrf.as_str());
    let first = send(
        &app,
        post(
            "/api/me/login-names",
            json!({"name": "alice.one"}),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text());
    let second = send(
        &app,
        post(
            "/api/me/login-names",
            json!({"name": "alice.two"}),
            Some(auth),
        ),
    )
    .await;
    assert_error(&second, StatusCode::CONFLICT, "login_name_limit");
}

#[tokio::test]
async fn login_name_duplicate_returns_conflict() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let auth = (token.as_str(), csrf.as_str());
    // 与自己的主名重复。
    let own = send(
        &app,
        post(
            "/api/me/login-names",
            json!({"name": DEMO_ALICE}),
            Some(auth),
        ),
    )
    .await;
    assert_error(&own, StatusCode::CONFLICT, "conflict");
    // 与其它账号主名重复。
    let other = send(
        &app,
        post("/api/me/login-names", json!({"name": "admin"}), Some(auth)),
    )
    .await;
    assert_error(&other, StatusCode::CONFLICT, "conflict");
}

#[tokio::test]
async fn login_name_can_be_removed() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let auth = (token.as_str(), csrf.as_str());
    let added = send(
        &app,
        post(
            "/api/me/login-names",
            json!({"name": "alice.temp"}),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text());

    let removed = send(&app, delete("/api/me/login-names/alice.temp", auth)).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.text());
    let body = send(&app, get("/api/me/login-names", Some(auth)))
        .await
        .json();
    assert_eq!(body["login_names"], json!([DEMO_ALICE]));
}

#[tokio::test]
async fn primary_login_name_cannot_be_removed() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let response = send(
        &app,
        delete("/api/me/login-names/alice", (token.as_str(), csrf.as_str())),
    )
    .await;
    assert_error(&response, StatusCode::FORBIDDEN, "primary_not_removable");
}

#[tokio::test]
async fn missing_login_name_returns_not_found() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let response = send(
        &app,
        delete("/api/me/login-names/nope", (token.as_str(), csrf.as_str())),
    )
    .await;
    assert_error(&response, StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn login_name_change_requires_csrf() {
    let (app, _) = build(test_config());
    let (token, _csrf) = alice(&app).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/me/login-names")
        .header(header::COOKIE, format!("rustmail_session={token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"name": "alice.nocsrf"}).to_string()))
        .unwrap();
    let response = send(&app, request).await;
    assert_error(&response, StatusCode::FORBIDDEN, "csrf_invalid");
}

// ---------------------------------------------------------------------------
// 未登录
// ---------------------------------------------------------------------------

#[tokio::test]
async fn self_service_endpoints_require_login() {
    let (app, _) = build(test_config());
    for (method, path) in [
        (Method::GET, "/api/me"),
        (Method::GET, "/api/me/client-config"),
        (Method::GET, "/api/me/dns-guide"),
        (Method::GET, "/api/me/login-names"),
        (Method::GET, "/api/admin/filters/global"),
    ] {
        let response = send(
            &app,
            Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_error(&response, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
}

// ---------------------------------------------------------------------------
// 管理员全局规则
// ---------------------------------------------------------------------------

#[tokio::test]
async fn global_filters_require_admin() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let auth = (token.as_str(), csrf.as_str());
    let list = send(&app, get("/api/admin/filters/global", Some(auth))).await;
    assert_error(&list, StatusCode::FORBIDDEN, "forbidden");
    let create = send(
        &app,
        post("/api/admin/filters/global", new_rule("越权"), Some(auth)),
    )
    .await;
    assert_error(&create, StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn admin_can_crud_global_filters() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    let created = send(
        &app,
        post(
            "/api/admin/filters/global",
            new_rule("全局拦截"),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let created = created.json();
    assert_eq!(created["user"], "", "全局规则没有归属账号");
    let id = created["id"].as_str().unwrap().to_string();

    let list = send(&app, get("/api/admin/filters/global", Some(auth))).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()["total"], 1);
    assert_eq!(list.json()["items"][0]["name"], "全局拦截");

    let updated = send(
        &app,
        patch(
            &format!("/api/admin/filters/global/{id}"),
            json!({"name": "全局拦截（改）", "priority": 5}),
            auth,
        ),
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text());
    assert_eq!(updated.json()["name"], "全局拦截（改）");
    assert_eq!(updated.json()["priority"], 5);

    // 空 PATCH → 400。
    let empty = send(
        &app,
        patch(&format!("/api/admin/filters/global/{id}"), json!({}), auth),
    )
    .await;
    assert_error(&empty, StatusCode::BAD_REQUEST, "validation_error");

    let deleted = send(
        &app,
        delete(&format!("/api/admin/filters/global/{id}"), auth),
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    let list = send(&app, get("/api/admin/filters/global", Some(auth))).await;
    assert_eq!(list.json()["total"], 0);

    let missing = send(
        &app,
        delete(&format!("/api/admin/filters/global/{id}"), auth),
    )
    .await;
    assert_error(&missing, StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn global_filters_are_invisible_to_user_filter_api() {
    let (app, _) = build(test_config());
    let (admin_token, admin_csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let admin = (admin_token.as_str(), admin_csrf.as_str());
    let (alice_token, alice_csrf) = alice(&app).await;
    let alice_auth = (alice_token.as_str(), alice_csrf.as_str());

    let created = send(
        &app,
        post(
            "/api/admin/filters/global",
            new_rule("全局规则"),
            Some(admin),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let global_id = created.json()["id"].as_str().unwrap().to_string();

    // 用户侧列表看不到全局规则（alice 自己一条都没有）。
    let alice_list = send(&app, get("/api/filters", Some(alice_auth))).await;
    assert_eq!(alice_list.status, StatusCode::OK);
    assert_eq!(alice_list.json()["total"], 0);

    // admin 自己的用户规则列表也不含全局规则（demo 预置 1 条）。
    let admin_list = send(&app, get("/api/filters", Some(admin))).await;
    assert_eq!(admin_list.json()["total"], 1);
    assert_eq!(admin_list.json()["items"][0]["user"], "admin");

    // 用户拿全局规则 ID 调用户接口 → 403（不能操作全局规则）。
    let get = send(
        &app,
        patch(
            &format!("/api/filters/{global_id}"),
            json!({"name": "篡改"}),
            alice_auth,
        ),
    )
    .await;
    assert_error(&get, StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn admin_global_patch_rejects_invalid_action_combination() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());
    let created = send(
        &app,
        post(
            "/api/admin/filters/global",
            new_rule("全局 move"),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let id = created.json()["id"].as_str().unwrap().to_string();

    // priority 超过 1000：合入后整体校验必须拒绝。
    let invalid = send(
        &app,
        patch(
            &format!("/api/admin/filters/global/{id}"),
            json!({"priority": 1001}),
            auth,
        ),
    )
    .await;
    assert_error(&invalid, StatusCode::BAD_REQUEST, "validation_error");
}
