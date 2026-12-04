//! [`super::queue`] 的单元测试（独立文件以保持单文件 ≤900 行）。

use super::*;

fn entry(id: &str, now: i64) -> QueueEntry {
    QueueEntry::new(
        id,
        "<alice@example.com>",
        ["bob@example.com", "carol@example.org"],
        1234,
        now,
    )
}

#[test]
fn legacy_meta_with_string_last_error_decodes() {
    let raw = br#"{
            "id": "20261202T003000Z-0001-a1b2",
            "mail_from": "<alice@example.com>",
            "rcpt_to": ["bob@example.com"],
            "attempts": 2,
            "first_attempt_at": 1764630000,
            "next_attempt_at": 1764633600,
            "last_error": "421 4.4.1 connection timed out",
            "bounce_depth": 0,
            "created_at": 1764630000,
            "size": 123456
        }"#;
    let decoded = QueueEntry::decode(raw).expect("旧格式必须能解析");
    assert_eq!(decoded.attempts, 2);
    assert_eq!(decoded.next_attempt_at, 1764633600);
    assert_eq!(decoded.size, 123456);
    assert_eq!(decoded.bounce_depth, 0);
    assert_eq!(decoded.first_failure_at, None, "旧 meta 没有延迟警告字段");
    assert_eq!(decoded.delayed_notified_at, None);
    assert_eq!(decoded.delayed_notified_count, 0);
    let error = decoded.last_error.expect("last_error 必须解析");
    assert_eq!(error.kind, FailureKind::Network);
    assert_eq!(error.smtp_text, "421 4.4.1 connection timed out");
    assert!(decoded.tls_status.is_none());
}

#[test]
fn encode_decode_roundtrip_preserves_all_fields() {
    let mut entry = entry("id-1", 100);
    entry.attempts = 3;
    entry.last_error = Some(QueueError::with_reply(
        FailureKind::Deferred,
        451,
        Some("4.7.1".into()),
        "greylisted",
    ));
    entry.first_failure_at = Some(99);
    entry.delayed_notified_at = Some(120);
    entry.delayed_notified_count = 1;
    entry.tls_status = Some("tls_ok".into());
    entry.policy_snapshot = Some(PolicySnapshot {
        id: "20260101T000000".into(),
        mode: "enforce".into(),
    });
    entry.dsn_params = Some(DsnParams {
        ret: Some("HDRS".into()),
        envid: Some("abc".into()),
        notify: vec!["FAILURE".into()],
        orcpt: vec!["rfc822;bob@example.com".into()],
    });
    let bytes = entry.encode().unwrap();
    let decoded = QueueEntry::decode(&bytes).unwrap();
    assert_eq!(decoded, entry);
    assert!(decoded.tls_status.is_some());
}

#[test]
fn null_sender_detection_accepts_angle_and_empty_forms() {
    let mut item = entry("id-1", 0);
    item.mail_from = "<>".into();
    assert!(item.is_null_sender());
    assert_eq!(item.sender_address(), None);
    item.mail_from = String::new();
    assert!(item.is_null_sender());
    item.mail_from = "<postmaster@example.com>".into();
    assert!(!item.is_null_sender());
    assert_eq!(item.sender_address(), Some("postmaster@example.com"));
}

#[test]
fn publish_claim_and_remove_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let store = QueueStore::open(dir.path()).unwrap();
    for state in [
        QueueState::Queue,
        QueueState::Active,
        QueueState::Deferred,
        QueueState::Failed,
    ] {
        assert!(store.dir(state).is_dir(), "{} 必须被创建", state.as_str());
    }
    let item = entry("m1", 10);
    let path = store
        .publish(&item, b"Subject: hi\r\n\r\nbody\r\n")
        .unwrap();
    assert!(path.exists());
    let due = store.list_due(10).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(store.pending_count().unwrap(), 1);

    let claimed = store.claim(&due[0]).unwrap().expect("应能认领");
    assert_eq!(claimed.entry.id, "m1");
    assert!(claimed.eml_path.ends_with("active/m1.eml"));
    assert!(store.list(QueueState::Active).unwrap().len() == 1);
    assert!(store.claim(&due[0]).unwrap().is_none(), "重复认领必须失败");

    store.remove(claimed).unwrap();
    assert!(store.list(QueueState::Active).unwrap().is_empty());
}

#[test]
fn commit_updates_meta_and_moves_to_deferred() {
    let dir = tempfile::tempdir().unwrap();
    let store = QueueStore::open(dir.path()).unwrap();
    let mut item = entry("m2", 10);
    store.publish(&item, b"body\r\n").unwrap();
    let due = store.list_due(10).unwrap();
    let claimed = store.claim(&due[0]).unwrap().unwrap();
    item.attempts = 1;
    item.next_attempt_at = 400;
    item.last_error = Some(QueueError::with_reply(
        FailureKind::Deferred,
        451,
        None,
        "try later",
    ));
    let dest = store.commit(claimed, &item, QueueState::Deferred).unwrap();
    assert!(dest.ends_with("deferred/m2.eml"));
    assert!(store.list_due(10).unwrap().is_empty(), "未到期不应被调度");
    let due = store.list_due(400).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].entry.attempts, 1);
    assert_eq!(
        due[0].entry.last_error.as_ref().unwrap().smtp_text,
        "try later"
    );
}

#[test]
fn recover_active_requeues_with_incremented_attempts() {
    let dir = tempfile::tempdir().unwrap();
    let store = QueueStore::open(dir.path()).unwrap();
    let mut item = entry("crash-1", 100);
    store.publish(&item, b"body\r\n").unwrap();
    let due = store.list_due(100).unwrap();
    let claimed = store.claim(&due[0]).unwrap().unwrap();
    // 模拟投递中崩溃：不 remove，也不 commit。
    assert!(store.list(QueueState::Active).unwrap().len() == 1);
    item.attempts = 0;
    drop(claimed);

    let recovered = store.recover_active(200).unwrap();
    assert_eq!(recovered, 1);
    let due = store.list_due(200).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].entry.attempts, 1, "崩溃恢复必须 attempts+1");
    assert_eq!(due[0].entry.id, "crash-1");
}

#[test]
fn recover_active_respects_future_next_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let store = QueueStore::open(dir.path()).unwrap();
    let mut item = entry("crash-2", 100);
    store.publish(&item, b"body\r\n").unwrap();
    let due = store.list_due(100).unwrap();
    let claimed = store.claim(&due[0]).unwrap().unwrap();
    item.next_attempt_at = 5000;
    store.commit(claimed, &item, QueueState::Active).unwrap();
    assert_eq!(store.recover_active(200).unwrap(), 1);
    assert!(
        store.list_due(200).unwrap().is_empty(),
        "未到 next_attempt_at 的崩溃项应进 deferred"
    );
    assert_eq!(store.list_due(5000).unwrap().len(), 1);
}

#[test]
fn cleanup_failed_applies_ttl_and_count_cap() {
    let dir = tempfile::tempdir().unwrap();
    let store = QueueStore::open(dir.path()).unwrap();
    for (index, created) in [100_i64, 200, 300, 400, 500].into_iter().enumerate() {
        let item = entry(&format!("f{index}"), created);
        store.publish(&item, b"body\r\n").unwrap();
        let due = store.list_due(created).unwrap();
        let claimed = store.claim(&due[0]).unwrap().unwrap();
        store.commit(claimed, &item, QueueState::Failed).unwrap();
    }
    // TTL：created_at + 250 <= 600 → 删除 100/200/300。
    let removed = store.cleanup_failed(600, 250, 100).unwrap();
    assert_eq!(removed, 3);
    assert_eq!(store.list(QueueState::Failed).unwrap().len(), 2);
    // 数量上限：只剩 2 个时上限 1 再删最旧的。
    let removed = store.cleanup_failed(700, 10_000, 1).unwrap();
    assert_eq!(removed, 1);
    assert_eq!(store.list(QueueState::Failed).unwrap().len(), 1);
}
