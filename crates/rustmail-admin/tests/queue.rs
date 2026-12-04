//! `QueueAdmin` 集成测试：真临时目录里的 spool 文件解析、重投与删除。

mod common;

use std::path::Path;

use common::{write_eml, write_queue_meta};
use rustmail_admin::{QueueBackend, Spool};
use rustmail_web::backend::BackendError;
use rustmail_web::backend::QueueAdmin;
use rustmail_web::backend::types::{Paging, QueueListQuery, QueueState};

fn backend(root: &Path) -> QueueBackend {
    QueueBackend::new(Spool::new(root))
}

fn query(state: Option<QueueState>) -> QueueListQuery {
    QueueListQuery {
        state,
        search: None,
        paging: Some(Paging {
            page: 1,
            per_page: 50,
        }),
    }
}

#[tokio::test]
async fn empty_spool_returns_empty_page() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend(dir.path());
    let page = backend.list_queue(&query(None)).await.unwrap();
    assert_eq!(page.total, 0);
    assert!(page.items.is_empty());
}

#[tokio::test]
async fn scans_all_state_directories_and_sorts_by_created_at_desc() {
    let dir = tempfile::tempdir().unwrap();
    write_queue_meta(&dir.path().join("queue"), "queued-1", 1_000, None);
    write_queue_meta(
        &dir.path().join("deferred"),
        "deferred-1",
        2_000,
        Some("451 timeout"),
    );
    write_queue_meta(
        &dir.path().join("failed"),
        "failed-1",
        3_000,
        Some("550 rejected"),
    );
    write_queue_meta(&dir.path().join("active"), "active-1", 4_000, None);

    let backend = backend(dir.path());
    let page = backend.list_queue(&query(None)).await.unwrap();
    assert_eq!(page.total, 4);
    let states: Vec<QueueState> = page.items.iter().map(|item| item.state).collect();
    assert_eq!(
        states,
        vec![
            QueueState::Delivering,
            QueueState::Failed,
            QueueState::Deferred,
            QueueState::Queued
        ]
    );
    let queued = page.items.last().unwrap();
    assert_eq!(queued.id, "queued-1");
    assert_eq!(queued.from, "alice@example.org");
    assert_eq!(queued.to, "bob@example.net");
    assert_eq!(queued.attempts, 2);
    assert_eq!(queued.size_bytes, 2048);
    assert_eq!(queued.next_attempt_at.map(|t| t.0), Some(1_300));
}

#[tokio::test]
async fn filters_by_state_and_searches_from_to() {
    let dir = tempfile::tempdir().unwrap();
    write_queue_meta(&dir.path().join("queue"), "q1", 100, None);
    write_queue_meta(&dir.path().join("deferred"), "d1", 200, None);
    let backend = backend(dir.path());

    let deferred = backend
        .list_queue(&query(Some(QueueState::Deferred)))
        .await
        .unwrap();
    assert_eq!(deferred.total, 1);
    assert_eq!(deferred.items[0].id, "d1");

    let mut search = query(None);
    search.search = Some("BOB@EXAMPLE".to_string());
    let found = backend.list_queue(&search).await.unwrap();
    assert_eq!(found.total, 2, "from/to 都应参与搜索");

    search.search = Some("nobody".to_string());
    assert_eq!(backend.list_queue(&search).await.unwrap().total, 0);
}

#[tokio::test]
async fn pagination_reports_filtered_total() {
    let dir = tempfile::tempdir().unwrap();
    for index in 0..5 {
        write_queue_meta(
            &dir.path().join("queue"),
            &format!("q-{index}"),
            1_000 + index as i64,
            None,
        );
    }
    let backend = backend(dir.path());
    let page = backend
        .list_queue(&QueueListQuery {
            state: None,
            search: None,
            paging: Some(Paging {
                page: 2,
                per_page: 2,
            }),
        })
        .await
        .unwrap();
    assert_eq!(page.total, 5);
    assert_eq!(page.items.len(), 2);
    assert_eq!(page.items[0].id, "q-2");
}

#[tokio::test]
async fn large_queue_keeps_only_the_requested_window() {
    let dir = tempfile::tempdir().unwrap();
    for index in 0..900 {
        write_queue_meta(
            &dir.path().join("queue"),
            &format!("q-{index:03}"),
            1_000 + index as i64,
            None,
        );
    }
    let backend = backend(dir.path());
    let page = backend
        .list_queue(&QueueListQuery {
            state: None,
            search: None,
            paging: Some(Paging {
                page: 1,
                per_page: 200,
            }),
        })
        .await
        .unwrap();
    assert_eq!(page.total, 900, "total 必须精确，不能被有界窗口截断");
    assert_eq!(page.items.len(), 200);
    assert_eq!(page.items[0].id, "q-899", "最新入队的排最前");
}

#[tokio::test]
async fn subject_is_read_from_eml_headers() {
    let dir = tempfile::tempdir().unwrap();
    write_queue_meta(&dir.path().join("queue"), "q1", 100, None);
    write_eml(&dir.path().join("queue"), "q1", "周报 W30");
    let backend = backend(dir.path());
    let page = backend.list_queue(&query(None)).await.unwrap();
    assert_eq!(page.items[0].subject.as_deref(), Some("周报 W30"));
}

#[tokio::test]
async fn malformed_meta_is_skipped_without_failing_the_list() {
    let dir = tempfile::tempdir().unwrap();
    let queue = dir.path().join("queue");
    std::fs::create_dir_all(&queue).unwrap();
    std::fs::write(queue.join("broken.meta.json"), b"{not json").unwrap();
    write_queue_meta(&queue, "good", 100, None);
    let backend = backend(dir.path());
    let page = backend.list_queue(&query(None)).await.unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].id, "good");
}

#[tokio::test]
async fn retry_moves_meta_back_to_queue_and_clears_schedule() {
    let dir = tempfile::tempdir().unwrap();
    let deferred = dir.path().join("deferred");
    write_queue_meta(&deferred, "d1", 500, Some("451 4.4.1 timeout"));
    write_eml(&deferred, "d1", "retry me");

    let backend = backend(dir.path());
    backend.retry_queue_item("d1").await.unwrap();

    assert!(!deferred.join("d1.meta.json").exists());
    let meta_path = dir.path().join("queue/d1.meta.json");
    assert!(meta_path.is_file());
    assert!(dir.path().join("queue/d1.eml").is_file());

    let value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    assert_eq!(value["id"], "d1");
    assert_eq!(value["next_attempt_at"], 0);
    assert_eq!(value["last_error"], serde_json::Value::Null);
    assert_eq!(value["attempts"], 2, "重投不重置 attempts（保留追踪）");

    let page = backend
        .list_queue(&query(Some(QueueState::Queued)))
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].next_attempt_at, None);
    assert_eq!(page.items[0].last_error, None);
}

#[tokio::test]
async fn retry_unknown_or_unsafe_id_maps_errors() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend(dir.path());
    assert!(matches!(
        backend.retry_queue_item("ghost").await.unwrap_err(),
        BackendError::NotFound(_)
    ));
    assert!(matches!(
        backend.retry_queue_item("../../escape").await.unwrap_err(),
        BackendError::Invalid(_)
    ));
}

#[tokio::test]
async fn delete_moves_item_to_failed_archive() {
    let dir = tempfile::tempdir().unwrap();
    let queue = dir.path().join("queue");
    write_queue_meta(&queue, "q1", 100, None);
    write_eml(&queue, "q1", "delete me");

    let backend = backend(dir.path());
    backend.delete_queue_item("q1").await.unwrap();

    let failed = dir.path().join("failed");
    assert!(failed.join("q1.meta.json").is_file(), "删除必须保留 meta");
    assert!(failed.join("q1.eml").is_file(), "删除必须保留邮件原文");
    assert!(!queue.join("q1.meta.json").exists());

    // 再删一次：项已在 failed/，视为已归档，幂等成功。
    backend.delete_queue_item("q1").await.unwrap();
    let page = backend
        .list_queue(&query(Some(QueueState::Failed)))
        .await
        .unwrap();
    assert_eq!(page.total, 1);
}

#[tokio::test]
async fn delete_unknown_id_is_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend(dir.path());
    assert!(matches!(
        backend.delete_queue_item("ghost").await.unwrap_err(),
        BackendError::NotFound(_)
    ));
    assert!(matches!(
        backend.delete_queue_item("..").await.unwrap_err(),
        BackendError::Invalid(_)
    ));
}

#[tokio::test]
async fn queue_stats_reflect_directory_contents() {
    let dir = tempfile::tempdir().unwrap();
    write_queue_meta(&dir.path().join("queue"), "q1", 100, None);
    write_queue_meta(&dir.path().join("active"), "a1", 200, None);
    write_queue_meta(&dir.path().join("deferred"), "d1", 300, None);
    write_queue_meta(&dir.path().join("failed"), "f1", 400, None);
    let stats = Spool::new(dir.path()).queue_stats();
    assert_eq!(stats.depth, 2);
    assert_eq!(stats.deferred, 1);
    assert_eq!(stats.failed, 1);
    assert!(stats.oldest_secs > 1_000_000);
}
