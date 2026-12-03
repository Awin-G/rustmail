//! `\Recent` 会话独占语义与配额归还的验收测试。

mod common;

use rustmail_store::{Flags, Store};

fn inbox_meta(store: &Store) -> rustmail_store::MailboxMeta {
    store.index().mailbox_by_name("INBOX").unwrap().unwrap()
}

#[test]
fn recent_is_claimed_exactly_once() {
    let (dir, store) = common::temp_store();
    for index in 0..2u8 {
        store.append("INBOX", &common::payload(8, index)).unwrap();
    }
    let inbox = inbox_meta(&store);
    assert_eq!(store.index().peek_recent(inbox.id).unwrap(), vec![1, 2]);
    let (_, status) = store.status("INBOX").unwrap();
    assert_eq!(status.recent, 2);

    let first = store.open_selected("INBOX").unwrap();
    assert_eq!(first.recent_uids, vec![1, 2]);
    assert_eq!(first.stats.recent, 0, "认领后未认领计数应归零");
    let paths = store.mailbox_paths("INBOX").unwrap();
    for uid in [1u32, 2] {
        let selected = store.index().message(inbox.id, uid).unwrap().unwrap();
        assert!(selected.filename.ends_with(":2,"));
        assert!(paths.cur.join(&selected.filename).is_file());
    }

    let second = store.open_selected("INBOX").unwrap();
    assert!(
        second.recent_uids.is_empty(),
        "同一封不能给第二个会话 \\Recent"
    );
    assert_eq!(second.uids.len(), 2, "邮件本身仍在");
    drop(store);

    let store = common::open_store(dir.path());
    let inbox = inbox_meta(&store);
    assert!(
        store.index().peek_recent(inbox.id).unwrap().is_empty(),
        "last_seen_uid 必须持久化"
    );
    store.append("INBOX", &common::payload(8, 9)).unwrap();
    assert_eq!(store.index().peek_recent(inbox.id).unwrap(), vec![3]);
    let third = store.open_selected("INBOX").unwrap();
    assert_eq!(third.recent_uids, vec![3]);
}

#[test]
fn examine_also_claims_recent() {
    let (_dir, store) = common::temp_store();
    store.append("INBOX", &common::payload(4, 1)).unwrap();
    // open_selected 同时服务 SELECT 与 EXAMINE（RFC 3501 §6.3.2：只读也要认领）
    let examine = store.open_selected("INBOX").unwrap();
    assert_eq!(examine.recent_uids, vec![1]);
    assert!(store.open_selected("INBOX").unwrap().recent_uids.is_empty());
}

#[test]
fn quota_returns_immediately_after_delete() {
    let (dir, store) = common::temp_store();
    let sizes = [10usize, 20, 30];
    for (index, size) in sizes.iter().enumerate() {
        store
            .append("INBOX", &common::payload(*size, index as u8))
            .unwrap();
    }
    assert_eq!(store.quota_snapshot().usage, 60);
    let refreshed = store.refresh_quota().unwrap();
    assert_eq!(refreshed.usage, 60);
    assert_eq!(refreshed.remaining, refreshed.limit - 60);

    store.expunge("INBOX", &[2]).unwrap();
    assert_eq!(store.quota_snapshot().usage, 40, "删除后配额必须立即归还");
    assert_eq!(store.refresh_quota().unwrap().usage, 40);
    let (_, status) = store.status("INBOX").unwrap();
    assert_eq!(status.total_size, 40);
    assert_eq!(status.messages, 2);
    drop(store);

    let store = common::open_store(dir.path());
    assert_eq!(store.quota_snapshot().usage, 40, "重启后用量从索引恢复");
    assert_eq!(store.refresh_quota().unwrap().usage, 40);
}

#[test]
fn quota_tracks_batch_and_flags_do_not_change_usage() {
    let (_dir, store) = common::temp_store();
    let requests = vec![
        rustmail_store::AppendRequest {
            bytes: common::payload(5, 1),
            flags: Flags::empty(),
            internaldate: 1_700_000_000,
        },
        rustmail_store::AppendRequest {
            bytes: common::payload(7, 2),
            flags: Flags::SEEN,
            internaldate: 1_700_000_000,
        },
    ];
    store.append_batch("INBOX", &requests).unwrap();
    assert_eq!(store.quota_snapshot().usage, 12);
    store
        .set_flags("INBOX", 1, Flags::SEEN | Flags::FLAGGED)
        .unwrap();
    assert_eq!(store.quota_snapshot().usage, 12, "flag 修改不改变磁盘用量");
    store.expunge("INBOX", &[1, 2]).unwrap();
    assert_eq!(store.quota_snapshot().usage, 0);
}
