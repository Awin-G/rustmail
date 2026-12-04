//! `FilterStore` 单元测试（从 `filters.rs` 拆出，保持单文件 ≤900 行）。

use super::*;

const ACTOR: &str = "alice";

fn store() -> (tempfile::TempDir, FilterStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = FilterStore::open(dir.path().join("admin.db")).unwrap();
    (dir, store)
}

fn new_filter() -> NewFilter {
    NewFilter {
        name: " 拦截 spam ".to_string(),
        field: FilterField::Subject,
        op: FilterOp::Contains,
        value: "spam".to_string(),
        action: FilterAction::Move,
        target: Some("Junk".to_string()),
        header_name: None,
        case_sensitive: None,
        priority: Some(10),
        enabled: None,
    }
}

#[test]
fn enum_strings_round_trip() {
    for field in [
        FilterField::From,
        FilterField::To,
        FilterField::Subject,
        FilterField::Header,
        FilterField::Size,
        FilterField::Body,
        FilterField::AttachmentName,
    ] {
        assert_eq!(parse_field(field_str(field)), Some(field));
    }
    for op in [
        FilterOp::Contains,
        FilterOp::Equals,
        FilterOp::StartsWith,
        FilterOp::Regex,
        FilterOp::Gt,
        FilterOp::Lt,
    ] {
        assert_eq!(parse_op(op_str(op)), Some(op));
    }
    for action in [
        FilterAction::Move,
        FilterAction::Copy,
        FilterAction::MarkRead,
        FilterAction::Tag,
        FilterAction::Discard,
        FilterAction::Forward,
        FilterAction::Redirect,
        FilterAction::Keep,
    ] {
        assert_eq!(parse_action(action_str(action)), Some(action));
    }
    assert_eq!(parse_field("nope"), None);
    assert_eq!(parse_action("nope"), None);
}

#[test]
fn create_get_list_delete_sync() {
    let (_dir, store) = store();
    let filter = store.create_sync(ACTOR, new_filter()).unwrap();
    assert_eq!(filter.name, "拦截 spam", "name 应 trim");
    assert_eq!(filter.user, ACTOR, "归属账号必须取 actor");
    assert_eq!(filter.priority, 10);
    assert!(filter.enabled, "缺省启用");
    assert_eq!(filter.hits, 0);
    assert_eq!(filter.header_name, None);
    assert!(!filter.case_sensitive);
    assert_eq!(
        store.get_sync(ACTOR, &filter.id).unwrap(),
        Some(filter.clone())
    );
    let page = store
        .list_sync(
            ACTOR,
            Paging {
                page: 1,
                per_page: 10,
            },
        )
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].id, filter.id);
    store.delete_sync(ACTOR, &filter.id).unwrap();
    assert_eq!(store.get_sync(ACTOR, &filter.id).unwrap(), None);
    assert!(matches!(
        store.delete_sync(ACTOR, &filter.id).unwrap_err(),
        BackendError::NotFound(_)
    ));
}

#[test]
fn header_name_and_case_sensitive_persist() {
    let (_dir, store) = store();
    let mut req = new_filter();
    req.field = FilterField::Header;
    req.header_name = Some(" X-Spam ".to_string());
    req.case_sensitive = Some(true);
    req.action = FilterAction::Discard;
    req.target = None;
    let created = store.create_sync(ACTOR, req).unwrap();
    assert_eq!(created.header_name.as_deref(), Some("X-Spam"));
    assert!(created.case_sensitive);

    let patched = store
        .update_sync(
            ACTOR,
            &created.id,
            FilterPatch {
                case_sensitive: Some(false),
                header_name: Some(Some("X-Mailer".to_string())),
                ..FilterPatch::default()
            },
        )
        .unwrap();
    assert_eq!(patched.header_name.as_deref(), Some("X-Mailer"));
    assert!(!patched.case_sensitive);
}

#[test]
fn header_field_without_name_is_rejected() {
    let (_dir, store) = store();
    let mut req = new_filter();
    req.field = FilterField::Header;
    req.header_name = None;
    assert!(matches!(
        store.create_sync(ACTOR, req).unwrap_err(),
        BackendError::Invalid(_)
    ));
    assert_eq!(
        store
            .list_sync(
                ACTOR,
                Paging {
                    page: 1,
                    per_page: 10
                }
            )
            .unwrap()
            .total,
        0,
        "校验失败不能落库"
    );
}

#[test]
fn ownership_is_enforced_by_actor() {
    let (_dir, store) = store();
    let alice_rule = store.create_sync("alice", new_filter()).unwrap();
    let mut other = new_filter();
    other.name = "bob 的规则".to_string();
    let bob_rule = store.create_sync("bob", other).unwrap();

    assert_eq!(
        store
            .list_sync(
                "alice",
                Paging {
                    page: 1,
                    per_page: 50
                }
            )
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        store
            .list_sync(
                "bob",
                Paging {
                    page: 1,
                    per_page: 50
                }
            )
            .unwrap()
            .total,
        1
    );
    assert!(
        store
            .list_sync(
                "carol",
                Paging {
                    page: 1,
                    per_page: 50
                }
            )
            .unwrap()
            .items
            .is_empty()
    );

    assert!(matches!(
        store.get_sync("alice", &bob_rule.id).unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        store
            .update_sync(
                "alice",
                &bob_rule.id,
                FilterPatch {
                    enabled: Some(false),
                    ..FilterPatch::default()
                }
            )
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        store.delete_sync("alice", &bob_rule.id).unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(
        store
            .get_sync("bob", &bob_rule.id)
            .unwrap()
            .unwrap()
            .enabled,
        "越权失败不能改动规则"
    );
    store.delete_sync("alice", &alice_rule.id).unwrap();
    assert_eq!(
        store
            .list_sync(
                "bob",
                Paging {
                    page: 1,
                    per_page: 50
                }
            )
            .unwrap()
            .total,
        1
    );
}

#[test]
fn missing_actor_is_rejected() {
    let (_dir, store) = store();
    assert!(matches!(
        store.create_sync("  ", new_filter()).unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        store
            .list_sync(
                "",
                Paging {
                    page: 1,
                    per_page: 10
                }
            )
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
}

#[test]
fn invalid_rule_is_rejected_before_write() {
    let (_dir, store) = store();
    let mut req = new_filter();
    req.action = FilterAction::Move;
    req.target = None;
    assert!(matches!(
        store.create_sync(ACTOR, req).unwrap_err(),
        BackendError::Invalid(_)
    ));
    let mut req = new_filter();
    req.priority = Some(FILTER_PRIORITY_MAX + 1);
    assert!(matches!(
        store.create_sync(ACTOR, req).unwrap_err(),
        BackendError::Invalid(_)
    ));
    assert_eq!(
        store
            .list_sync(
                ACTOR,
                Paging {
                    page: 1,
                    per_page: 10
                }
            )
            .unwrap()
            .total,
        0,
        "校验失败不能落库"
    );
}

#[test]
fn update_merges_and_validates_action_target() {
    let (_dir, store) = store();
    let filter = store.create_sync(ACTOR, new_filter()).unwrap();
    // 只改 enabled 不应破坏 move+target 组合。
    let updated = store
        .update_sync(
            ACTOR,
            &filter.id,
            FilterPatch {
                enabled: Some(false),
                ..FilterPatch::default()
            },
        )
        .unwrap();
    assert!(!updated.enabled);
    assert_eq!(updated.action, FilterAction::Move);
    assert_eq!(updated.target.as_deref(), Some("Junk"));

    // 把 move 改成 discard 同时清空 target 是合法的。
    let updated = store
        .update_sync(
            ACTOR,
            &filter.id,
            FilterPatch {
                action: Some(FilterAction::Discard),
                target: Some(None),
                ..FilterPatch::default()
            },
        )
        .unwrap();
    assert_eq!(updated.action, FilterAction::Discard);
    assert_eq!(updated.target, None);

    // 改成 move 但不给 target → 400，且原值不变。
    let err = store
        .update_sync(
            ACTOR,
            &filter.id,
            FilterPatch {
                action: Some(FilterAction::Move),
                ..FilterPatch::default()
            },
        )
        .unwrap_err();
    assert!(matches!(err, BackendError::Invalid(_)));
    assert_eq!(
        store.get_sync(ACTOR, &filter.id).unwrap().unwrap().action,
        FilterAction::Discard
    );
}

#[test]
fn empty_patch_and_missing_id_are_rejected() {
    let (_dir, store) = store();
    assert!(matches!(
        store
            .update_sync(ACTOR, "missing", FilterPatch::default())
            .unwrap_err(),
        BackendError::Invalid(_)
    ));
    let patch = FilterPatch {
        enabled: Some(true),
        ..FilterPatch::default()
    };
    assert!(matches!(
        store.update_sync(ACTOR, "missing", patch).unwrap_err(),
        BackendError::NotFound(_)
    ));
}

#[test]
fn list_orders_by_priority_then_name() {
    let (_dir, store) = store();
    let mut a = new_filter();
    a.name = "b-rule".to_string();
    a.priority = Some(5);
    let mut b = new_filter();
    b.name = "a-rule".to_string();
    b.priority = Some(5);
    let mut c = new_filter();
    c.name = "first".to_string();
    c.priority = Some(1);
    for req in [a, b, c] {
        store.create_sync(ACTOR, req).unwrap();
    }
    let page = store
        .list_sync(
            ACTOR,
            Paging {
                page: 1,
                per_page: 10,
            },
        )
        .unwrap();
    let names: Vec<&str> = page.items.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, vec!["first", "a-rule", "b-rule"]);
}

#[test]
fn pagination_reports_scoped_total() {
    let (_dir, store) = store();
    for i in 0..5 {
        let mut req = new_filter();
        req.name = format!("rule-{i}");
        req.priority = Some(i as u16);
        store.create_sync(ACTOR, req).unwrap();
    }
    let mut other = new_filter();
    other.name = "other".to_string();
    store.create_sync("bob", other).unwrap();

    let page = store
        .list_sync(
            ACTOR,
            Paging {
                page: 2,
                per_page: 2,
            },
        )
        .unwrap();
    assert_eq!(page.total, 5, "total 只统计 actor 自己的规则");
    assert_eq!(page.items.len(), 2);
    assert_eq!(page.items[0].priority, 2);
}
