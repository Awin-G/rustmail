//! 过滤器契约矩阵：`web-api.md` §9 的 **8 个动作 × 全部字段** 在 HTTP 层的
//! 接受/拒绝矩阵。
//!
//! `tests/filters.rs` 覆盖身份隔离、CSRF、header/case_sensitive 与合入语义；
//! 本文件只做矩阵式取证：每个动作的 target 契约（必填 5 个 / 不接受 3 个）、
//! 每个字段的 op 兼容性（`size` 只 gt/lt；文本字段拒绝数值比较）、
//! `body` / `attachment-name` 两个引擎超集字段走完整 CRUD、未知 enum 值拒绝、
//! 长度/控制字符上限。字段清单以 `rustmail-filters::rule::Field` 的 7 个变体为准
//! （`from/to/subject/header/size/body/attachment-name`；`header` 另需 `header_name`）。

mod common;

use axum::http::StatusCode;
use rustmail_web::backend::mem::{DEMO_ALICE, DEMO_ALICE_PASSWORD};
use serde_json::{Value, json};

use common::*;

/// 登录 `alice`（内存后端里她名下没有预置规则，矩阵互不干扰）。
async fn login(app: &axum::Router) -> (String, String) {
    login_as(app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await
}

/// 构造一条合法规则请求体；`target` 为 `None` 时不带该键。
fn new_rule(field: &str, op: &str, value: &str, action: &str, target: Option<&str>) -> Value {
    let mut body = json!({
        "name": format!("{field}-{op}-{action}"),
        "field": field,
        "op": op,
        "value": value,
        "action": action
    });
    if let Some(target) = target {
        body["target"] = json!(target);
    }
    if field == "header" {
        body["header_name"] = json!("X-Spam");
    }
    body
}

/// 所有动作（顺序与 `FilterAction` 枚举一致）。
const ALL_ACTIONS: [&str; 8] = [
    "move",
    "copy",
    "mark-read",
    "tag",
    "discard",
    "forward",
    "redirect",
    "keep",
];

/// 需要 target 的动作。
const TARGETED_ACTIONS: [&str; 5] = ["move", "copy", "tag", "forward", "redirect"];

/// 不接受 target 的动作。
const UNTARGETED_ACTIONS: [&str; 3] = ["mark-read", "discard", "keep"];

/// 引擎 `Field` 的 7 个变体及各自的代表值（`header` 配头名，`size` 用整数）。
const FIELD_CASES: [(&str, &str, &str); 7] = [
    ("from", "contains", "alice@example.org"),
    ("to", "contains", "bob@example.org"),
    ("subject", "starts_with", "发票"),
    ("header", "equals", "yes"),
    ("size", "gt", "1048576"),
    ("body", "regex", r"invoice\d+"),
    ("attachment-name", "contains", ".pdf"),
];

#[tokio::test]
async fn all_eight_actions_are_accepted_with_the_target_contract() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    for action in ALL_ACTIONS {
        let targeted = TARGETED_ACTIONS.contains(&action);
        let target = targeted.then_some("Junk");
        let created = send(
            &app,
            post(
                "/api/filters",
                new_rule("subject", "contains", "invoice", action, target),
                Some(auth),
            ),
        )
        .await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{action}: {}",
            created.text()
        );
        let body = created.json();
        assert_eq!(body["action"], action, "动作必须原样回显");
        if targeted {
            assert_eq!(body["target"], "Junk", "{action} 的 target 必须保留");
        } else {
            assert_eq!(body["target"], Value::Null, "{action} 不接受 target");
        }
    }

    let list = send(&app, get("/api/filters?per_page=50", Some(auth))).await;
    assert_eq!(list.json()["total"], 8, "8 个动作都应落库");
}

#[tokio::test]
async fn every_engine_field_accepts_a_representative_rule() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    for (field, op, value) in FIELD_CASES {
        // 用无 target 动作把注意力留在字段契约上。
        let created = send(
            &app,
            post(
                "/api/filters",
                new_rule(field, op, value, "discard", None),
                Some(auth),
            ),
        )
        .await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{field}: {}",
            created.text()
        );
        let body = created.json();
        assert_eq!(body["field"], field, "字段必须原样回显");
        assert_eq!(body["op"], op, "{field} 的 op 必须原样回显");
        assert_eq!(body["value"], value);
        if field == "header" {
            assert_eq!(body["header_name"], "X-Spam");
        } else {
            assert_eq!(
                body["header_name"],
                Value::Null,
                "{field} 不应带 header_name"
            );
        }
    }

    let list = send(&app, get("/api/filters?per_page=50", Some(auth))).await;
    assert_eq!(list.json()["total"], 7, "7 个字段都应落库");
}

#[tokio::test]
async fn body_and_attachment_name_reject_numeric_ops() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    for field in ["body", "attachment-name"] {
        for op in ["gt", "lt"] {
            let response = send(
                &app,
                post(
                    "/api/filters",
                    new_rule(field, op, "10", "discard", None),
                    Some(auth),
                ),
            )
            .await;
            assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
            assert!(
                response.text().contains("op"),
                "{field}/{op} 应指向 op：{}",
                response.text()
            );
        }
        // 非数值 op 正常接受。
        let ok = send(
            &app,
            post(
                "/api/filters",
                new_rule(field, "contains", "invoice", "discard", None),
                Some(auth),
            ),
        )
        .await;
        assert_eq!(ok.status, StatusCode::CREATED, "{field}: {}", ok.text());
    }
}

#[tokio::test]
async fn text_fields_reject_numeric_ops() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    for field in ["from", "to", "subject", "header", "body", "attachment-name"] {
        let response = send(
            &app,
            post(
                "/api/filters",
                new_rule(field, "gt", "10", "discard", None),
                Some(auth),
            ),
        )
        .await;
        assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
    }
}

#[tokio::test]
async fn size_field_accepts_only_gt_lt_with_integer_values() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    // op 不是 gt/lt。
    for op in ["contains", "equals", "starts_with", "regex"] {
        let response = send(
            &app,
            post(
                "/api/filters",
                new_rule("size", op, "1024", "discard", None),
                Some(auth),
            ),
        )
        .await;
        assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
    }
    // 值不是整数（负数/小数/文本/溢出 u64）。
    for value in ["many", "-1", "1.5", "1e3", "18446744073709551616"] {
        let response = send(
            &app,
            post(
                "/api/filters",
                new_rule("size", "gt", value, "discard", None),
                Some(auth),
            ),
        )
        .await;
        assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
    }
    // 合法的 gt/lt 与 0 字节。
    for (op, value) in [("gt", "0"), ("lt", "1048576")] {
        let ok = send(
            &app,
            post(
                "/api/filters",
                new_rule("size", op, value, "discard", None),
                Some(auth),
            ),
        )
        .await;
        assert_eq!(
            ok.status,
            StatusCode::CREATED,
            "{op}/{value}: {}",
            ok.text()
        );
    }
}

#[tokio::test]
async fn targeted_actions_reject_missing_or_blank_target() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    for action in TARGETED_ACTIONS {
        for target in [None, Some(""), Some("   ")] {
            let response = send(
                &app,
                post(
                    "/api/filters",
                    new_rule("subject", "contains", "x", action, target),
                    Some(auth),
                ),
            )
            .await;
            assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
            assert!(
                response.text().contains("target"),
                "{action} 缺 target 必须提示 target：{}",
                response.text()
            );
        }
    }
}

#[tokio::test]
async fn untargeted_actions_normalize_away_target_on_create_and_patch() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    let created = send(
        &app,
        post(
            "/api/filters",
            new_rule("subject", "contains", "x", "move", Some("Junk")),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let path = format!("/api/filters/{}", created.json()["id"].as_str().unwrap());

    for action in UNTARGETED_ACTIONS {
        let patched = send(
            &app,
            patch(
                &path,
                json!({"action": action, "target": "应被清空的旧目标"}),
                auth,
            ),
        )
        .await;
        assert_eq!(
            patched.status,
            StatusCode::OK,
            "{action}: {}",
            patched.text()
        );
        assert_eq!(patched.json()["target"], Value::Null, "{action}");
        assert_eq!(patched.json()["action"], action);
    }

    // 改回需要 target 的动作但不给 target → 400（合入语义下不能留非法中间态）。
    let invalid = send(&app, patch(&path, json!({"action": "move"}), auth)).await;
    assert_error(&invalid, StatusCode::BAD_REQUEST, "validation_error");
    assert!(invalid.text().contains("target"));
}

#[tokio::test]
async fn patch_switches_every_action_keeping_target_contract() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    let created = send(
        &app,
        post(
            "/api/filters",
            new_rule("subject", "contains", "x", "move", Some("Junk")),
            Some(auth),
        ),
    )
    .await;
    let path = format!("/api/filters/{}", created.json()["id"].as_str().unwrap());

    for action in ALL_ACTIONS {
        let targeted = TARGETED_ACTIONS.contains(&action);
        let body = if targeted {
            json!({"action": action, "target": "Archive"})
        } else {
            json!({"action": action})
        };
        let patched = send(&app, patch(&path, body, auth)).await;
        assert_eq!(
            patched.status,
            StatusCode::OK,
            "{action}: {}",
            patched.text()
        );
        assert_eq!(patched.json()["action"], action);
        if targeted {
            assert_eq!(patched.json()["target"], "Archive", "{action}");
        } else {
            assert_eq!(patched.json()["target"], Value::Null, "{action}");
        }
    }
}

#[tokio::test]
async fn patch_switches_every_field_with_header_and_size_rules() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    let created = send(
        &app,
        post(
            "/api/filters",
            new_rule("subject", "contains", "invoice", "discard", None),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let path = format!("/api/filters/{}", created.json()["id"].as_str().unwrap());

    for (field, op, value) in FIELD_CASES {
        // 切到 header 但没给头名：合入后必须整体校验失败。
        if field == "header" {
            let missing = send(&app, patch(&path, json!({"field": "header"}), auth)).await;
            assert_error(&missing, StatusCode::BAD_REQUEST, "validation_error");
            assert!(missing.text().contains("header_name"));
        }
        let mut body = json!({"field": field, "op": op, "value": value});
        if field == "header" {
            body["header_name"] = json!("X-Mailer");
        }
        let patched = send(&app, patch(&path, body, auth)).await;
        assert_eq!(
            patched.status,
            StatusCode::OK,
            "{field}: {}",
            patched.text()
        );
        assert_eq!(patched.json()["field"], field);
        if field == "header" {
            assert_eq!(patched.json()["header_name"], "X-Mailer");
        } else {
            assert_eq!(patched.json()["header_name"], Value::Null);
        }
    }
}

#[tokio::test]
async fn unknown_enum_values_are_rejected() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    // 未知 field：引擎没有该字段（`cc` 不在 `rule::Field` 里）。
    for field in ["cc", "reply-to", "header_name", "attachment"] {
        let response = send(
            &app,
            post(
                "/api/filters",
                json!({"name":"x","field":field,"op":"contains","value":"y","action":"discard"}),
                Some(auth),
            ),
        )
        .await;
        assert_error(&response, StatusCode::BAD_REQUEST, "invalid_json_payload");
    }
    // 未知 action：`add-flag` 是引擎内部名，管理契约只接受 `tag`。
    for action in ["add-flag", "mark_read", "DROP", ""] {
        let response = send(
            &app,
            post(
                "/api/filters",
                json!({"name":"x","field":"subject","op":"contains","value":"y","action":action}),
                Some(auth),
            ),
        )
        .await;
        assert_error(&response, StatusCode::BAD_REQUEST, "invalid_json_payload");
    }
    // 未知 op：`suffix` 是引擎超集，管理契约没有。
    for op in ["suffix", "matches-glob", "prefix", "ge"] {
        let response = send(
            &app,
            post(
                "/api/filters",
                json!({"name":"x","field":"subject","op":op,"value":"y","action":"discard"}),
                Some(auth),
            ),
        )
        .await;
        assert_error(&response, StatusCode::BAD_REQUEST, "invalid_json_payload");
    }
}

#[tokio::test]
async fn value_target_name_and_header_length_limits() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    // 值 1..=512 字节：512 接受、513 拒绝。
    let ok_value = send(
        &app,
        post(
            "/api/filters",
            json!({"name":"值上限","field":"body","op":"contains",
                   "value":"x".repeat(512),"action":"discard"}),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(ok_value.status, StatusCode::CREATED, "{}", ok_value.text());

    let too_long_value = send(
        &app,
        post(
            "/api/filters",
            json!({"name":"值超长","field":"body","op":"contains",
                   "value":"x".repeat(513),"action":"discard"}),
            Some(auth),
        ),
    )
    .await;
    assert_error(&too_long_value, StatusCode::BAD_REQUEST, "validation_error");
    assert!(too_long_value.text().contains("value"));

    // 控制字符（含 0x7f）在值与 target 上都必须拒绝。
    for value in ["a\tb", "a\u{7f}b"] {
        let response = send(
            &app,
            post(
                "/api/filters",
                json!({"name":"控制字符","field":"subject","op":"contains",
                       "value": value,"action":"discard"}),
                Some(auth),
            ),
        )
        .await;
        assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
    }
    let bad_target = send(
        &app,
        post(
            "/api/filters",
            json!({"name":"target 控制字符","field":"subject","op":"contains",
                   "value":"y","action":"forward","target":"a\nb@example.org"}),
            Some(auth),
        ),
    )
    .await;
    assert_error(&bad_target, StatusCode::BAD_REQUEST, "validation_error");

    // target ≤256 字节。
    let ok_target = send(
        &app,
        post(
            "/api/filters",
            json!({"name":"target 上限","field":"subject","op":"contains",
                   "value":"y","action":"copy","target":"x".repeat(256)}),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(
        ok_target.status,
        StatusCode::CREATED,
        "{}",
        ok_target.text()
    );
    let long_target = send(
        &app,
        post(
            "/api/filters",
            json!({"name":"target 超长","field":"subject","op":"contains",
                   "value":"y","action":"copy","target":"x".repeat(257)}),
            Some(auth),
        ),
    )
    .await;
    assert_error(&long_target, StatusCode::BAD_REQUEST, "validation_error");
    assert!(long_target.text().contains("target"));

    // 规则名 1..=64 字符（中文按字符计）。
    let ok_name = send(
        &app,
        post(
            "/api/filters",
            json!({"name": "名".repeat(64), "field": "subject", "op": "contains",
                   "value": "y", "action": "discard"}),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(ok_name.status, StatusCode::CREATED, "{}", ok_name.text());
    let long_name = send(
        &app,
        post(
            "/api/filters",
            json!({"name": "名".repeat(65), "field": "subject", "op": "contains",
                   "value": "y", "action": "discard"}),
            Some(auth),
        ),
    )
    .await;
    assert_error(&long_name, StatusCode::BAD_REQUEST, "validation_error");
    assert!(long_name.text().contains("name"));

    // 头名 ≤64 字节。
    for (header_name, expected) in [
        ("X".repeat(64), StatusCode::CREATED),
        ("X".repeat(65), StatusCode::BAD_REQUEST),
    ] {
        let response = send(
            &app,
            post(
                "/api/filters",
                json!({"name":"头名上限","field":"header","header_name":header_name,
                       "op":"contains","value":"y","action":"discard"}),
                Some(auth),
            ),
        )
        .await;
        assert_eq!(
            response.status,
            expected,
            "{} 字节头名：{}",
            header_name.len(),
            response.text()
        );
    }
}

#[tokio::test]
async fn body_and_copy_rules_round_trip_with_case_sensitivity() {
    let (app, _) = build(test_config());
    let (token, csrf) = login(&app).await;
    let auth = (token.as_str(), csrf.as_str());

    let created = send(
        &app,
        post(
            "/api/filters",
            json!({
                "name": "正文发票复制",
                "field": "body",
                "case_sensitive": true,
                "op": "contains",
                "value": "INVOICE",
                "action": "copy",
                "target": "Archive",
                "priority": 42
            }),
            Some(auth),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let id = created.json()["id"].as_str().unwrap().to_string();

    let list = send(&app, get("/api/filters", Some(auth))).await;
    let item = &list.json()["items"][0];
    assert_eq!(item["id"], id);
    assert_eq!(item["field"], "body");
    assert_eq!(item["op"], "contains");
    assert_eq!(item["action"], "copy");
    assert_eq!(item["target"], "Archive");
    assert_eq!(item["case_sensitive"], true);
    assert_eq!(item["user"], DEMO_ALICE);
}
