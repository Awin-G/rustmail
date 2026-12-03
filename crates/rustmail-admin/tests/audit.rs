//! `AuditSource` 集成测试：追加、过滤、分页与坏行容错。

mod common;

use common::Env;
use rustmail_admin::AuditLog;
use rustmail_web::backend::AuditSource;
use rustmail_web::backend::types::{AuditEvent, AuditListQuery, AuditResult, Paging};
use rustmail_web::timefmt::Ts;

fn event(actor: &str, action: &str, result: AuditResult, detail: &str) -> AuditEvent {
    AuditEvent {
        actor: actor.to_string(),
        action: action.to_string(),
        target: Some("u_1".to_string()),
        peer_ip: Some("198.51.100.7".to_string()),
        result,
        detail: Some(detail.to_string()),
    }
}

fn list_query() -> AuditListQuery {
    AuditListQuery {
        paging: Some(Paging {
            page: 1,
            per_page: 50,
        }),
        ..AuditListQuery::default()
    }
}

#[tokio::test]
async fn record_then_list_round_trip() {
    let env = Env::new();
    let audit = env.admin.audit().clone();
    audit
        .record(event(
            "admin",
            "user.create",
            AuditResult::Success,
            "创建 alice",
        ))
        .await
        .unwrap();
    audit
        .record(event(
            "admin",
            "user.delete",
            AuditResult::Failure,
            "删除失败",
        ))
        .await
        .unwrap();

    let page = audit.list_audit(&list_query()).await.unwrap();
    assert_eq!(page.total, 2);
    assert_eq!(page.items.len(), 2);
    // 按时间倒序：后写入的在前。
    assert_eq!(page.items[0].action, "user.delete");
    assert_eq!(page.items[0].result, AuditResult::Failure);
    assert_eq!(page.items[1].action, "user.create");
    assert_eq!(page.items[1].actor, "admin");
    assert_eq!(page.items[1].peer_ip.as_deref(), Some("198.51.100.7"));
    assert!(!page.items[1].id.is_empty());
}

#[tokio::test]
async fn filters_by_actor_action_and_result() {
    let env = Env::new();
    let audit = env.admin.audit().clone();
    audit
        .record(event("admin", "login", AuditResult::Success, "登录"))
        .await
        .unwrap();
    audit
        .record(event("alice", "login", AuditResult::Failure, "密码错误"))
        .await
        .unwrap();
    audit
        .record(event("admin", "queue.retry", AuditResult::Success, "重投"))
        .await
        .unwrap();

    let by_actor = audit
        .list_audit(&AuditListQuery {
            actor: Some("admin".to_string()),
            paging: Some(Paging {
                page: 1,
                per_page: 50,
            }),
            ..AuditListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(by_actor.total, 2);

    let by_action = audit
        .list_audit(&AuditListQuery {
            action: Some("login".to_string()),
            result: Some(AuditResult::Failure),
            paging: Some(Paging {
                page: 1,
                per_page: 50,
            }),
            ..AuditListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(by_action.total, 1);
    assert_eq!(by_action.items[0].actor, "alice");
}

#[tokio::test]
async fn time_range_filters() {
    let env = Env::new();
    let audit = env.admin.audit().clone();
    audit
        .record(event("admin", "login", AuditResult::Success, "登录"))
        .await
        .unwrap();

    let now = Ts::now();
    let recent = audit
        .list_audit(&AuditListQuery {
            since: Some(Ts(now.0 - 60)),
            until: Some(Ts(now.0 + 60)),
            paging: Some(Paging {
                page: 1,
                per_page: 50,
            }),
            ..AuditListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(recent.total, 1);

    let old = audit
        .list_audit(&AuditListQuery {
            since: Some(Ts(now.0 - 7_200)),
            until: Some(Ts(now.0 - 3_600)),
            paging: Some(Paging {
                page: 1,
                per_page: 50,
            }),
            ..AuditListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(old.total, 0);
}

#[tokio::test]
async fn pagination_reports_filtered_total_desc() {
    let env = Env::new();
    let audit = env.admin.audit().clone();
    for index in 0..5 {
        audit
            .record(event(
                "admin",
                "user.update",
                AuditResult::Success,
                &format!("第 {index} 次"),
            ))
            .await
            .unwrap();
    }
    let page = audit
        .list_audit(&AuditListQuery {
            paging: Some(Paging {
                page: 2,
                per_page: 2,
            }),
            ..AuditListQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(page.total, 5);
    assert_eq!(page.items.len(), 2);
    assert_eq!(page.items[0].detail.as_deref(), Some("第 2 次"));
    assert_eq!(page.items[1].detail.as_deref(), Some("第 1 次"));
}

#[tokio::test]
async fn missing_file_returns_empty_page() {
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditLog::new(dir.path().join("nope/audit.jsonl"));
    let page = audit.list_audit(&list_query()).await.unwrap();
    assert_eq!(page.total, 0);
    assert!(page.items.is_empty());
}

#[tokio::test]
async fn malformed_lines_do_not_break_listing() {
    let env = Env::new();
    let path = env.path().join("audit.jsonl");
    let audit = env.admin.audit().clone();
    audit
        .record(event("admin", "login", AuditResult::Success, "登录"))
        .await
        .unwrap();
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("{broken json\n\n");
    std::fs::write(&path, text).unwrap();
    audit
        .record(event("admin", "logout", AuditResult::Success, "登出"))
        .await
        .unwrap();

    let page = audit.list_audit(&list_query()).await.unwrap();
    assert_eq!(page.total, 2);
}

#[tokio::test]
async fn record_caps_oversized_fields() {
    let env = Env::new();
    let audit = env.admin.audit().clone();
    audit
        .record(AuditEvent {
            actor: "a".repeat(200),
            action: "b".repeat(200),
            target: Some("t".repeat(500)),
            peer_ip: None,
            result: AuditResult::Success,
            detail: Some("d".repeat(2_000)),
        })
        .await
        .unwrap();
    let page = audit.list_audit(&list_query()).await.unwrap();
    let entry = &page.items[0];
    assert_eq!(entry.actor.chars().count(), 64);
    assert_eq!(entry.action.chars().count(), 64);
    assert_eq!(entry.target.as_deref().unwrap().chars().count(), 128);
    assert_eq!(entry.detail.as_deref().unwrap().chars().count(), 512);
}
