//! 用户 / 域名 / 别名 / 队列 / 统计 / 审计 / 过滤器 的 HTTP 路由测试。

mod common;

use axum::http::StatusCode;
use rustmail_web::backend::mem::DEMO_PASSWORD;
use serde_json::json;

use common::*;

/// 从 `/api/users` 里取 `admin` 的 id（`/api/me` 不暴露内部 id）。
async fn admin_account_id(app: &axum::Router, auth: (&str, &str)) -> String {
    let page = send(app, get("/api/users", Some(auth))).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    page.json()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "admin")
        .expect("缺少 admin 账号")["id"]
        .as_str()
        .unwrap()
        .to_string()
}

// ---------------------------------------------------------------------------
// 用户
// ---------------------------------------------------------------------------

#[tokio::test]
async fn users_list_is_paginated_and_clamped() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = Some((token.as_str(), csrf.as_str()));

    let first = send(&app, get("/api/users?page=1&per_page=1", auth)).await;
    assert_eq!(first.status, StatusCode::OK);
    let body = first.json();
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["page"], 1);
    assert_eq!(body["per_page"], 1);
    assert_eq!(body["total"], 2);
    assert_eq!(body["items"][0]["username"], "admin");

    let clamped = send(&app, get("/api/users?per_page=9999", auth)).await;
    assert_eq!(clamped.json()["per_page"], 200);

    let bad = send(&app, get("/api/users?page=abc", auth)).await;
    assert_error(&bad, StatusCode::BAD_REQUEST, "invalid_query");
}

#[tokio::test]
async fn create_user_validates_fields() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = Some((token.as_str(), csrf.as_str()));

    let short_password = send(
        &app,
        post(
            "/api/users",
            json!({"username": "bob", "password": "short"}),
            auth,
        ),
    )
    .await;
    assert_error(&short_password, StatusCode::BAD_REQUEST, "validation_error");
    assert!(short_password.text().contains("password"));

    let bad_username = send(
        &app,
        post(
            "/api/users",
            json!({"username": "../etc/passwd", "password": "longenough123"}),
            auth,
        ),
    )
    .await;
    assert_error(&bad_username, StatusCode::BAD_REQUEST, "validation_error");
    assert!(bad_username.text().contains("username"));

    let duplicate = send(
        &app,
        post(
            "/api/users",
            json!({"username": "Admin", "password": "longenough123"}),
            auth,
        ),
    )
    .await;
    assert_error(&duplicate, StatusCode::CONFLICT, "conflict");
}

#[tokio::test]
async fn create_user_success_and_login() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = Some((token.as_str(), csrf.as_str()));

    let created = send(
        &app,
        post(
            "/api/users",
            json!({
                "username": "Carol",
                "password": "carol12345",
                "display_name": "  Carol   W  ",
                "quota_mib": 512
            }),
            auth,
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let user = created.json();
    assert_eq!(user["username"], "carol", "用户名必须规范化为小写");
    assert_eq!(user["display_name"], "Carol W");
    assert_eq!(user["quota_mib"], 512);
    assert_eq!(user["is_admin"], false);

    let (carol_token, _) = login_as(&app, "carol", "carol12345").await;
    assert!(!carol_token.is_empty());
}

#[tokio::test]
async fn patch_user_validation_and_normalization() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    let page = send(&app, get("/api/users", Some(auth))).await.json();
    let alice = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "alice")
        .unwrap()
        .clone();
    let alice_id = alice["id"].as_str().unwrap();

    let empty = send(
        &app,
        patch(&format!("/api/users/{alice_id}"), json!({}), auth),
    )
    .await;
    assert_error(&empty, StatusCode::BAD_REQUEST, "validation_error");

    let bad_quota = send(
        &app,
        patch(
            &format!("/api/users/{alice_id}"),
            json!({"quota_mib": 0}),
            auth,
        ),
    )
    .await;
    assert_error(&bad_quota, StatusCode::BAD_REQUEST, "validation_error");

    let ok = send(
        &app,
        patch(
            &format!("/api/users/{alice_id}"),
            json!({"display_name": "  Alice  Z ", "quota_mib": 2048, "enabled": true}),
            auth,
        ),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(ok.json()["display_name"], "Alice Z");
    assert_eq!(ok.json()["quota_mib"], 2048);

    let cleared = send(
        &app,
        patch(
            &format!("/api/users/{alice_id}"),
            json!({"display_name": null}),
            auth,
        ),
    )
    .await;
    assert_eq!(cleared.status, StatusCode::OK);
    assert!(cleared.json()["display_name"].is_null());
}

#[tokio::test]
async fn cannot_delete_self_and_delete_other_works() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());
    let admin_id = admin_account_id(&app, auth).await;

    let self_delete = send(&app, delete(&format!("/api/users/{admin_id}"), auth)).await;
    assert_error(&self_delete, StatusCode::CONFLICT, "cannot_modify_self");

    let alice_id = {
        let page = send(&app, get("/api/users", Some(auth))).await.json();
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["username"] == "alice")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let deleted = send(&app, delete(&format!("/api/users/{alice_id}"), auth)).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    let missing = send(&app, get(&format!("/api/users/{alice_id}"), Some(auth))).await;
    assert_error(&missing, StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn password_change_revokes_sessions() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());
    let admin_id = admin_account_id(&app, auth).await;

    let changed = send(
        &app,
        post(
            &format!("/api/users/{admin_id}/password"),
            json!({"password": "new-admin-pass-1"}),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(changed.status, StatusCode::NO_CONTENT, "{}", changed.text());

    let old_session = send(&app, get("/api/me", Some(auth))).await;
    assert_error(&old_session, StatusCode::UNAUTHORIZED, "unauthenticated");

    let (new_token, _) = login_as(&app, "admin", "new-admin-pass-1").await;
    assert!(!new_token.is_empty());
}

// ---------------------------------------------------------------------------
// 域名与别名
// ---------------------------------------------------------------------------

#[tokio::test]
async fn domains_are_read_only_and_byod_is_501() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = Some((token.as_str(), csrf.as_str()));

    let list = send(&app, get("/api/domains", auth)).await;
    assert_eq!(list.status, StatusCode::OK);
    let domains = list.json();
    assert_eq!(domains.as_array().unwrap().len(), 2);
    assert_eq!(domains[0]["kind"], "builtin");
    assert_eq!(domains[0]["status"], "active");

    let created = send(
        &app,
        post("/api/domains", json!({"name": "example.org"}), auth),
    )
    .await;
    assert_error(&created, StatusCode::NOT_IMPLEMENTED, "not_implemented");

    let removed = send(
        &app,
        delete("/api/domains/example.com", (token.as_str(), csrf.as_str())),
    )
    .await;
    assert_error(&removed, StatusCode::FORBIDDEN, "read_only_resource");
}

#[tokio::test]
async fn alias_crud() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = Some((token.as_str(), csrf.as_str()));

    let list = send(&app, get("/api/aliases", auth)).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()["total"], 1);

    let bad = send(
        &app,
        post(
            "/api/aliases",
            json!({"address": "not-an-email", "target": "admin"}),
            auth,
        ),
    )
    .await;
    assert_error(&bad, StatusCode::BAD_REQUEST, "validation_error");

    let created = send(
        &app,
        post(
            "/api/aliases",
            json!({"address": "abuse@example.com", "target": "admin@example.com"}),
            auth,
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let alias = created.json();
    assert_eq!(alias["address"], "abuse@example.com");
    let alias_id = alias["id"].as_str().unwrap().to_string();

    let duplicate = send(
        &app,
        post(
            "/api/aliases",
            json!({"address": "abuse@example.com", "target": "admin"}),
            auth,
        ),
    )
    .await;
    assert_error(&duplicate, StatusCode::CONFLICT, "conflict");

    let unknown_domain = send(
        &app,
        post(
            "/api/aliases",
            json!({"address": "x@not-local.example", "target": "admin"}),
            auth,
        ),
    )
    .await;
    assert_error(&unknown_domain, StatusCode::BAD_REQUEST, "validation_error");

    let deleted = send(
        &app,
        delete(
            &format!("/api/aliases/{alias_id}"),
            (token.as_str(), csrf.as_str()),
        ),
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let missing = send(
        &app,
        delete(
            &format!("/api/aliases/{alias_id}"),
            (token.as_str(), csrf.as_str()),
        ),
    )
    .await;
    assert_error(&missing, StatusCode::NOT_FOUND, "not_found");
}

// ---------------------------------------------------------------------------
// 队列
// ---------------------------------------------------------------------------

#[tokio::test]
async fn queue_list_filter_retry_delete() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = Some((token.as_str(), csrf.as_str()));

    let all = send(&app, get("/api/queue", auth)).await;
    assert_eq!(all.status, StatusCode::OK);
    assert_eq!(all.json()["total"], 2);

    let deferred = send(&app, get("/api/queue?state=deferred", auth)).await;
    let items = deferred.json()["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["state"], "deferred");
    let id = items[0]["id"].as_str().unwrap().to_string();

    let bad_state = send(&app, get("/api/queue?state=nonsense", auth)).await;
    assert_error(&bad_state, StatusCode::BAD_REQUEST, "invalid_query");

    let retried = send(
        &app,
        post(&format!("/api/queue/{id}/retry"), json!({}), auth),
    )
    .await;
    assert_eq!(retried.status, StatusCode::NO_CONTENT, "{}", retried.text());

    let after = send(&app, get("/api/queue?state=queued", auth)).await;
    assert!(
        after.json()["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == id)
    );

    let deleted = send(
        &app,
        delete(&format!("/api/queue/{id}"), (token.as_str(), csrf.as_str())),
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let again = send(
        &app,
        delete(&format!("/api/queue/{id}"), (token.as_str(), csrf.as_str())),
    )
    .await;
    assert_error(&again, StatusCode::NOT_FOUND, "not_found");
}

// ---------------------------------------------------------------------------
// 统计 / 审计 / 过滤器 / 指标
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stats_snapshot_and_history() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = Some((token.as_str(), csrf.as_str()));

    let snapshot = send(&app, get("/api/stats", auth)).await;
    assert_eq!(snapshot.status, StatusCode::OK);
    let body = snapshot.json();
    assert!(body["memory"]["rss_bytes"].as_u64().unwrap() > 0);
    assert_eq!(body["connections"]["total"], 25);
    assert_eq!(body["queue"]["depth"], 1);
    assert!(body["delivery"]["success_rate"].as_f64().unwrap() > 0.9);
    assert!(body["sampled_at"].as_str().unwrap().ends_with('Z'));

    let history = send(&app, get("/api/stats/history?range=15m", auth)).await;
    assert_eq!(history.status, StatusCode::OK);
    let points = history.json();
    assert_eq!(points["range"], "15m");
    assert_eq!(points["step_secs"], 30);
    assert!(!points["points"].as_array().unwrap().is_empty());

    let bad = send(&app, get("/api/stats/history?range=7d", auth)).await;
    assert_error(&bad, StatusCode::BAD_REQUEST, "validation_error");
}

#[tokio::test]
async fn audit_list_filters_and_range_check() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = Some((token.as_str(), csrf.as_str()));

    let page = send(&app, get("/api/audit", auth)).await;
    assert_eq!(page.status, StatusCode::OK);
    let body = page.json();
    assert!(body["total"].as_u64().unwrap() >= 4, "登录会写审计：{body}");
    assert!(
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "login" && e["result"] == "success")
    );

    let ghost = send(&app, get("/api/audit?actor=ghost", auth)).await;
    assert_eq!(ghost.json()["total"], 0);

    let reversed = send(
        &app,
        get(
            "/api/audit?since=2026-12-02T00:00:00Z&until=2026-12-01T00:00:00Z",
            auth,
        ),
    )
    .await;
    assert_error(&reversed, StatusCode::BAD_REQUEST, "validation_error");
}

#[tokio::test]
async fn filter_crud_and_validation() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    let list = send(&app, get("/api/filters", Some(auth))).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()["total"], 1);

    let no_target = send(
        &app,
        post(
            "/api/filters",
            json!({
                "name": "moving",
                "field": "subject",
                "op": "contains",
                "value": "invoice",
                "action": "move"
            }),
            Some(auth),
        ),
    )
    .await;
    assert_error(&no_target, StatusCode::BAD_REQUEST, "validation_error");

    let created = send(
        &app,
        post(
            "/api/filters",
            json!({
                "name": "发票归集",
                "field": "subject",
                "op": "contains",
                "value": "invoice",
                "action": "move",
                "target": "Finance",
                "priority": 20
            }),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let filter_id = created.json()["id"].as_str().unwrap().to_string();

    let patched = send(
        &app,
        patch(
            &format!("/api/filters/{filter_id}"),
            json!({"enabled": false}),
            auth,
        ),
    )
    .await;
    assert_eq!(patched.status, StatusCode::OK);
    assert_eq!(patched.json()["enabled"], false);

    // 把动作改成 forward 但不给 target：合入后仍应校验失败。
    let invalid_action = send(
        &app,
        patch(
            &format!("/api/filters/{filter_id}"),
            json!({"action": "forward", "target": null}),
            auth,
        ),
    )
    .await;
    assert_error(&invalid_action, StatusCode::BAD_REQUEST, "validation_error");

    let deleted = send(&app, delete(&format!("/api/filters/{filter_id}"), auth)).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
}
