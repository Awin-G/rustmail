//! 过滤器 HTTP 集成测试：身份隔离、header/case_sensitive 契约、CSRF/未登录、
//! 目标动作校验与完整 CRUD 链路。
//!
//! 内存后端预置一条 `admin` 名下的规则（`MemoryBackend::demo`），`alice` 名下为空：
//! 这正好用来验证"只看得到自己的规则 + 越权 403"。

mod common;

use axum::http::{Method, StatusCode};
use rustmail_web::backend::mem::{DEMO_ALICE, DEMO_ALICE_PASSWORD, DEMO_PASSWORD};
use serde_json::{Value, json};

use common::*;

async fn login_user(app: &axum::Router, username: &str, password: &str) -> (String, String) {
    login_as(app, username, password).await
}

async fn admin_rule_id(app: &axum::Router, auth: (&str, &str)) -> String {
    let list = send(app, get("/api/filters", Some(auth))).await;
    assert_eq!(list.status, StatusCode::OK);
    list.json()["items"][0]["id"].as_str().unwrap().to_string()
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

#[tokio::test]
async fn filter_list_is_scoped_to_the_logged_in_user() {
    let (app, _) = build(test_config());
    let (admin_token, admin_csrf) = login_user(&app, "admin", DEMO_PASSWORD).await;
    let admin = (admin_token.as_str(), admin_csrf.as_str());
    let (alice_token, alice_csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let alice = (alice_token.as_str(), alice_csrf.as_str());

    let admin_list = send(&app, get("/api/filters", Some(admin))).await;
    assert_eq!(admin_list.status, StatusCode::OK);
    assert_eq!(admin_list.json()["total"], 1);
    assert_eq!(admin_list.json()["items"][0]["user"], "admin");

    let alice_list = send(&app, get("/api/filters", Some(alice))).await;
    assert_eq!(alice_list.status, StatusCode::OK);
    assert_eq!(alice_list.json()["total"], 0, "alice 不能看到 admin 的规则");

    let created = send(
        &app,
        post("/api/filters", new_rule("alice 的规则"), Some(alice)),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(created.json()["user"], DEMO_ALICE);

    let alice_list = send(&app, get("/api/filters", Some(alice))).await;
    assert_eq!(alice_list.json()["total"], 1);

    // admin 的列表不受影响（多用户路由空间隔离）。
    let admin_list = send(&app, get("/api/filters", Some(admin))).await;
    assert_eq!(admin_list.json()["total"], 1);
    assert_eq!(admin_list.json()["items"][0]["user"], "admin");
}

#[tokio::test]
async fn create_persists_actor_header_name_and_case_sensitivity() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    let created = send(
        &app,
        post(
            "/api/filters",
            json!({
                "name": "垃圾头",
                "field": "header",
                "header_name": "X-Spam",
                "case_sensitive": true,
                "op": "equals",
                "value": "yes",
                "action": "move",
                "target": "Junk",
                "priority": 5
            }),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let body = created.json();
    assert_eq!(body["user"], DEMO_ALICE, "归属必须来自登录身份");
    assert_eq!(body["field"], "header");
    assert_eq!(body["header_name"], "X-Spam");
    assert_eq!(body["case_sensitive"], true);

    let list = send(&app, get("/api/filters", Some(auth))).await;
    let item = &list.json()["items"][0];
    assert_eq!(item["header_name"], "X-Spam");
    assert_eq!(item["case_sensitive"], true);
}

#[tokio::test]
async fn header_field_requires_a_valid_header_name() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    let base = json!({
        "name": "缺头名",
        "field": "header",
        "op": "contains",
        "value": "yes",
        "action": "discard"
    });
    let missing = send(&app, post("/api/filters", base.clone(), Some(auth))).await;
    assert_error(&missing, StatusCode::BAD_REQUEST, "validation_error");
    assert!(missing.text().contains("header_name"));

    for header_name in ["Bad:Name", "有空格", "换行\n名", ""] {
        let mut body = base.clone();
        body["header_name"] = json!(header_name);
        let response = send(&app, post("/api/filters", body, Some(auth))).await;
        assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
        assert!(
            response.text().contains("header_name"),
            "{header_name:?} 应被拒绝：{}",
            response.text()
        );
    }

    let mut too_long = base.clone();
    too_long["header_name"] = json!("X".repeat(65));
    let response = send(&app, post("/api/filters", too_long, Some(auth))).await;
    assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
}

#[tokio::test]
async fn header_name_is_dropped_for_non_header_fields() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    let created = send(
        &app,
        post(
            "/api/filters",
            json!({
                "name": "主题规则",
                "field": "subject",
                "header_name": "X-Spam",
                "op": "contains",
                "value": "spam",
                "action": "discard"
            }),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(created.json()["header_name"], Value::Null);
}

#[tokio::test]
async fn size_field_requires_numeric_comparison() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    for body in [
        json!({"name":"文本 gt","field":"subject","op":"gt","value":"10","action":"discard"}),
        json!({"name":"size contains","field":"size","op":"contains","value":"10","action":"discard"}),
        json!({"name":"size 非整数","field":"size","op":"gt","value":"many","action":"discard"}),
    ] {
        let response = send(&app, post("/api/filters", body, Some(auth))).await;
        assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
    }

    let ok = send(
        &app,
        post(
            "/api/filters",
            json!({"name":"大邮件","field":"size","op":"gt","value":"1048576","action":"discard"}),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.text());
}

#[tokio::test]
async fn target_requirements_follow_the_action() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    for action in ["move", "copy", "tag", "forward", "redirect"] {
        let response = send(
            &app,
            post(
                "/api/filters",
                json!({"name":action,"field":"subject","op":"contains",
                       "value":"x","action":action}),
                Some(auth),
            ),
        )
        .await;
        assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
        assert!(
            response.text().contains("target"),
            "{action} 必须提示 target"
        );
    }

    for (action, expected_target) in [
        ("discard", Value::Null),
        ("mark-read", Value::Null),
        ("keep", Value::Null),
    ] {
        let created = send(
            &app,
            post(
                "/api/filters",
                json!({"name":action,"field":"subject","op":"contains",
                       "value":"x","action":action,"target":"Junk"}),
                Some(auth),
            ),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
        assert_eq!(
            created.json()["target"],
            expected_target,
            "{action} 不接受 target"
        );
    }
}

#[tokio::test]
async fn patch_merges_before_validating_header_and_target() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    let created = send(&app, post("/api/filters", new_rule("待编辑"), Some(auth))).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let id = created.json()["id"].as_str().unwrap().to_string();
    let path = format!("/api/filters/{id}");

    // 切到 header 但没给头名：合入后整体校验必须失败。
    let missing_header = send(&app, patch(&path, json!({"field":"header"}), auth)).await;
    assert_error(&missing_header, StatusCode::BAD_REQUEST, "validation_error");
    assert!(missing_header.text().contains("header_name"));

    let updated = send(
        &app,
        patch(
            &path,
            json!({"field":"header","header_name":"X-Mailer","case_sensitive":true,"op":"equals"}),
            auth,
        ),
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text());
    assert_eq!(updated.json()["header_name"], "X-Mailer");
    assert_eq!(updated.json()["case_sensitive"], true);
    assert_eq!(updated.json()["action"], "move");
    assert_eq!(
        updated.json()["target"],
        "Finance",
        "未修改的 target 必须保留"
    );

    // 切回 subject：头名自动清空。
    let back = send(&app, patch(&path, json!({"field":"subject"}), auth)).await;
    assert_eq!(back.status, StatusCode::OK, "{}", back.text());
    assert_eq!(back.json()["header_name"], Value::Null);

    // 改成 discard 时旧 target 自动清空（不会留下投递期坏规则）。
    let discard = send(&app, patch(&path, json!({"action":"discard"}), auth)).await;
    assert_eq!(discard.status, StatusCode::OK, "{}", discard.text());
    assert_eq!(discard.json()["target"], Value::Null);

    // 改成 move 但没给 target → 400。
    let invalid = send(&app, patch(&path, json!({"action":"move"}), auth)).await;
    assert_error(&invalid, StatusCode::BAD_REQUEST, "validation_error");

    // 空 PATCH → 400。
    let empty = send(&app, patch(&path, json!({}), auth)).await;
    assert_error(&empty, StatusCode::BAD_REQUEST, "validation_error");
}

#[tokio::test]
async fn cross_user_mutation_is_forbidden() {
    let (app, _) = build(test_config());
    let (admin_token, admin_csrf) = login_user(&app, "admin", DEMO_PASSWORD).await;
    let admin = (admin_token.as_str(), admin_csrf.as_str());
    let (alice_token, alice_csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let alice = (alice_token.as_str(), alice_csrf.as_str());

    let rule_id = admin_rule_id(&app, admin).await;
    let path = format!("/api/filters/{rule_id}");

    let patch_other = send(&app, patch(&path, json!({"enabled": false}), alice)).await;
    assert_error(&patch_other, StatusCode::FORBIDDEN, "forbidden");

    let delete_other = send(&app, delete(&path, alice)).await;
    assert_error(&delete_other, StatusCode::FORBIDDEN, "forbidden");

    // 主人的规则没有被改动/删除。
    let list = send(&app, get("/api/filters", Some(admin))).await;
    assert_eq!(list.json()["total"], 1);
    assert_eq!(list.json()["items"][0]["id"], rule_id);
    assert_eq!(list.json()["items"][0]["enabled"], true);

    // 不存在的规则仍是 404（不能借 403 探测归属）。
    let ghost = send(
        &app,
        patch("/api/filters/f_ghost", json!({"enabled": false}), alice),
    )
    .await;
    assert_error(&ghost, StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn delete_full_chain() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    let created = send(&app, post("/api/filters", new_rule("删除我"), Some(auth))).await;
    let id = created.json()["id"].as_str().unwrap().to_string();
    let path = format!("/api/filters/{id}");

    let list = send(&app, get("/api/filters", Some(auth))).await;
    assert_eq!(list.json()["total"], 1);

    let deleted = send(&app, delete(&path, auth)).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    let list = send(&app, get("/api/filters", Some(auth))).await;
    assert_eq!(list.json()["total"], 0);

    let again = send(&app, delete(&path, auth)).await;
    assert_error(&again, StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn filter_list_pagination_is_scoped() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    for (index, priority) in [(1, 30), (2, 20), (3, 10)] {
        let mut rule = new_rule(&format!("规则{index}"));
        rule["priority"] = json!(priority);
        let response = send(&app, post("/api/filters", rule, Some(auth))).await;
        assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    }

    let page = send(&app, get("/api/filters?page=2&per_page=2", Some(auth))).await;
    let body = page.json();
    assert_eq!(body["total"], 3, "total 只统计自己的规则");
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["priority"], 30);
}

#[tokio::test]
async fn filter_mutations_require_csrf() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    let broken = (token.as_str(), "deadbeef");
    let create_no_csrf = send(&app, post("/api/filters", new_rule("x"), Some(broken))).await;
    assert_error(&create_no_csrf, StatusCode::FORBIDDEN, "csrf_invalid");

    let created = send(&app, post("/api/filters", new_rule("带 csrf"), Some(auth))).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let id = created.json()["id"].as_str().unwrap().to_string();
    let path = format!("/api/filters/{id}");

    let patch_no_csrf = send(&app, patch(&path, json!({"enabled": false}), broken)).await;
    assert_error(&patch_no_csrf, StatusCode::FORBIDDEN, "csrf_invalid");

    let delete_no_csrf = send(&app, delete(&path, broken)).await;
    assert_error(&delete_no_csrf, StatusCode::FORBIDDEN, "csrf_invalid");

    // 规则未被上面的失败请求改动。
    let list = send(&app, get("/api/filters", Some(auth))).await;
    assert_eq!(list.json()["total"], 1);
    assert_eq!(list.json()["items"][0]["enabled"], true);
}

#[tokio::test]
async fn filter_endpoints_require_login() {
    let (app, _) = build(test_config());

    for request in [
        get("/api/filters", None),
        post("/api/filters", new_rule("x"), None),
        request(
            Method::PATCH,
            "/api/filters/f_1",
            Some(json!({"enabled": false})),
            None,
        ),
        request(Method::DELETE, "/api/filters/f_1", None, None),
    ] {
        let response = send(&app, request).await;
        assert_error(&response, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
}

#[tokio::test]
async fn client_cannot_choose_the_rule_owner() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_user(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let auth = (token.as_str(), csrf.as_str());

    let mut spoofed = new_rule("伪装归属");
    spoofed["user"] = json!("admin");
    let response = send(&app, post("/api/filters", spoofed, Some(auth))).await;
    assert_error(&response, StatusCode::BAD_REQUEST, "invalid_json_payload");

    let list = send(&app, get("/api/filters", Some(auth))).await;
    assert_eq!(list.json()["total"], 0);
}
