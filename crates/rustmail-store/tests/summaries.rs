//! `messages.summary` 摘要缓存（ENVELOPE / BODY / BODYSTRUCTURE）的存储层验收。

mod common;

use rustmail_store::{Store, SummaryKind};

fn inbox_id(store: &Store) -> i64 {
    store.index().mailbox_by_name("INBOX").unwrap().unwrap().id
}

#[test]
fn summary_roundtrip_and_missing() {
    let (_dir, store) = common::temp_store();
    store.append("INBOX", &common::payload(32, 1)).unwrap();
    let id = inbox_id(&store);
    let empty = store.index().summary(id, 1).unwrap().expect("邮件行存在");
    assert_eq!(empty.envelope, None);

    store
        .index()
        .store_summary(id, 1, SummaryKind::Envelope, b"ENVELOPE (NIL)")
        .unwrap();
    store
        .index()
        .store_summary(id, 1, SummaryKind::Body, b"BODY (\"TEXT\" \"PLAIN\")")
        .unwrap();
    let summary = store.index().summary(id, 1).unwrap().unwrap();
    assert_eq!(summary.envelope.as_deref(), Some(&b"ENVELOPE (NIL)"[..]));
    assert_eq!(
        summary.body.as_deref(),
        Some(&b"BODY (\"TEXT\" \"PLAIN\")"[..])
    );
    assert!(summary.bodystructure.is_none());

    // 不存在的邮件：读返回 None，写是空操作。
    assert!(store.index().summary(id, 99).unwrap().is_none());
    store
        .index()
        .store_summary(id, 99, SummaryKind::Envelope, b"x")
        .unwrap();
}

#[test]
fn summary_survives_reopen_and_flag_changes() {
    let (dir, store) = common::temp_store();
    store.append("INBOX", &common::payload(32, 1)).unwrap();
    let id = inbox_id(&store);
    store
        .index()
        .store_summary(
            id,
            1,
            SummaryKind::Bodystructure,
            b"BODYSTRUCTURE (\"TEXT\" \"PLAIN\")",
        )
        .unwrap();
    store
        .set_flags("INBOX", 1, rustmail_store::Flags::SEEN)
        .unwrap();
    drop(store);

    let store = common::open_store(dir.path());
    let id = inbox_id(&store);
    let summary = store.index().summary(id, 1).unwrap().unwrap();
    assert_eq!(
        summary.bodystructure.as_deref(),
        Some(&b"BODYSTRUCTURE (\"TEXT\" \"PLAIN\")"[..]),
        "flag 变更（文件 rename）不得使摘要缓存失效"
    );
}

#[test]
fn summary_cleared_with_message_and_mailbox() {
    let (_dir, store) = common::temp_store();
    store.append("INBOX", &common::payload(32, 1)).unwrap();
    let id = inbox_id(&store);
    store
        .index()
        .store_summary(id, 1, SummaryKind::Envelope, b"ENVELOPE (NIL)")
        .unwrap();
    store.expunge("INBOX", &[1]).unwrap();
    assert!(store.index().summary(id, 1).unwrap().is_none());

    store.create_mailbox("Work", None).unwrap();
    let work_id = store.index().mailbox_by_name("Work").unwrap().unwrap().id;
    store.append("Work", &common::payload(16, 2)).unwrap();
    store
        .index()
        .store_summary(work_id, 1, SummaryKind::Envelope, b"ENVELOPE (NIL)")
        .unwrap();
    store.delete_mailbox("Work").unwrap();
    assert!(store.index().summary(work_id, 1).unwrap().is_none());
}

#[test]
fn summary_writes_do_not_touch_modseq() {
    let (_dir, store) = common::temp_store();
    store.append("INBOX", &common::payload(32, 1)).unwrap();
    let id = inbox_id(&store);
    let before = store.index().message(id, 1).unwrap().unwrap().modseq;
    store
        .index()
        .store_summary(id, 1, SummaryKind::Envelope, b"ENVELOPE (NIL)")
        .unwrap();
    let after = store.index().message(id, 1).unwrap().unwrap().modseq;
    assert_eq!(before, after, "缓存写入不是邮件状态变化");
}
