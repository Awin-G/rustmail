//! 索引 / UID / flags / modseq / 墓碑 / 配额的核心验收测试。

mod common;

use std::fs;

use rustmail_store::{AppendRequest, Flags, MessageFilter, Store, StoreOptions};

fn inbox(store: &Store) -> rustmail_store::MailboxMeta {
    store.index().mailbox_by_name("INBOX").unwrap().unwrap()
}

#[test]
fn append_100_keeps_index_and_disk_consistent() {
    let (_dir, store) = common::temp_store();
    let mut expected_sum = 0u64;
    let mut expected_sizes = Vec::new();
    for index in 0..100u32 {
        let size = 50 + (index as usize * 7) % 200;
        let bytes = common::payload(size, (index % 251) as u8);
        expected_sum += bytes.len() as u64;
        expected_sizes.push(bytes.len() as u64);
        let stored = store.append("INBOX", &bytes).unwrap();
        assert_eq!(stored.uid, index + 1, "UID 必须从 1 单调递增");
        assert_eq!(stored.size, bytes.len() as u64);
    }

    let inbox = inbox(&store);
    assert_eq!(inbox.uidnext, 101);
    let messages = store.index().messages(inbox.id).unwrap();
    assert_eq!(messages.len(), 100);
    for (offset, message) in messages.iter().enumerate() {
        assert_eq!(message.uid, offset as u32 + 1);
        assert_eq!(message.size, expected_sizes[offset]);
        assert_eq!(message.flags, Flags::empty());
    }
    let stats = store.index().stats(inbox.id).unwrap();
    assert_eq!(stats.messages, 100);
    assert_eq!(stats.total_size, expected_sum);
    assert_eq!(stats.recent, 100, "尚未 SELECT 的邮件都是 \\Recent");
    assert_eq!(store.quota_snapshot().usage, expected_sum);

    let disk = common::scan_all(&store, "INBOX");
    assert_eq!(disk.len(), 100);
    let disk_names: std::collections::HashSet<&str> =
        disk.iter().map(|entry| entry.filename.as_str()).collect();
    for message in &messages {
        assert!(disk_names.contains(message.filename.as_str()));
    }
    let report = store.calibrate("INBOX").unwrap();
    assert!(!report.is_dirty(), "索引与磁盘应完全一致: {report:?}");
}

#[test]
fn uid_is_monotonic_across_restart_and_delete() {
    let (dir, store) = common::temp_store();
    for index in 0..3 {
        store.append("INBOX", &common::payload(8, index)).unwrap();
    }
    assert_eq!(
        store.append("INBOX", &common::payload(8, 9)).unwrap().uid,
        4
    );
    drop(store);

    let store = common::open_store(dir.path());
    assert_eq!(
        store.append("INBOX", &common::payload(8, 10)).unwrap().uid,
        5,
        "重启后 UID 不能回退"
    );
    store.expunge("INBOX", &[5]).unwrap();
    assert_eq!(
        store.append("INBOX", &common::payload(8, 11)).unwrap().uid,
        6,
        "删除最大 UID 后不得复用"
    );
    drop(store);

    let store = common::open_store(dir.path());
    assert_eq!(inbox(&store).uidnext, 7);
    assert_eq!(
        store.append("INBOX", &common::payload(8, 12)).unwrap().uid,
        7
    );
}

#[test]
fn flags_change_only_renames_and_keeps_content() {
    let (_dir, store) = common::temp_store();
    let bytes = common::payload(123, 5);
    let stored = store.append("INBOX", &bytes).unwrap();
    store.open_selected("INBOX").unwrap();

    let old_path = store.message_path("INBOX", stored.uid).unwrap().unwrap();
    let old_hash = common::fnv1a(&fs::read(&old_path).unwrap());
    assert!(!stored.filename.contains(":2,"), "落 new/ 时不应带 info");

    let updated = store
        .set_flags("INBOX", stored.uid, Flags::SEEN | Flags::FLAGGED)
        .unwrap();
    assert_eq!(updated.flags, Flags::SEEN | Flags::FLAGGED);
    assert_ne!(updated.filename, stored.filename);
    assert!(
        updated.filename.ends_with(":2,FS"),
        "Maildir flag 映射应为 F+S: {}",
        updated.filename
    );
    let new_path = store.message_path("INBOX", stored.uid).unwrap().unwrap();
    assert_eq!(
        common::fnv1a(&fs::read(&new_path).unwrap()),
        old_hash,
        "改 flag 绝不能改写正文"
    );
    assert_eq!(fs::metadata(&new_path).unwrap().len(), 123);
    assert!(!old_path.exists(), "旧文件名应被 rename 掉");

    let message = store
        .index()
        .message(inbox(&store).id, stored.uid)
        .unwrap()
        .unwrap();
    assert_eq!(message.flags, Flags::SEEN | Flags::FLAGGED);
    assert_eq!(message.filename, updated.filename);

    // 幂等：相同 flags 不推进 modseq
    let again = store
        .set_flags("INBOX", stored.uid, Flags::SEEN | Flags::FLAGGED)
        .unwrap();
    assert_eq!(again.modseq, updated.modseq);
}

#[test]
fn modseq_tracks_flag_changes_for_condstore() {
    let (_dir, store) = common::temp_store();
    for index in 0..2 {
        store.append("INBOX", &common::payload(16, index)).unwrap();
    }
    let inbox = inbox(&store);
    assert_eq!(
        store
            .index()
            .messages_changed_since(inbox.id, 0)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        store
            .index()
            .messages_changed_since(inbox.id, 2)
            .unwrap()
            .len(),
        1
    );

    let updated = store.set_flags("INBOX", 1, Flags::SEEN).unwrap();
    assert_eq!(
        updated.modseq, 4,
        "两次追加用掉 modseq 2/3，flag 修改应为 4"
    );
    let changed = store.index().messages_changed_since(inbox.id, 3).unwrap();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].uid, 1);
}

#[test]
fn filters_by_flags_and_ranges() {
    let (_dir, store) = common::temp_store();
    for index in 0..5u32 {
        let flags = if index % 2 == 0 {
            Flags::SEEN
        } else {
            Flags::empty()
        };
        store
            .append_with(
                "INBOX",
                &common::payload(4, index as u8),
                flags,
                1_700_000_000,
                None,
            )
            .unwrap();
    }
    let inbox = inbox(&store);
    let seen = store
        .index()
        .messages_filtered(
            inbox.id,
            &MessageFilter {
                must_have: Flags::SEEN,
                ..MessageFilter::default()
            },
        )
        .unwrap();
    assert_eq!(seen.len(), 3);
    assert!(
        seen.iter()
            .all(|message| message.flags.contains(Flags::SEEN))
    );

    let unseen = store
        .index()
        .messages_filtered(
            inbox.id,
            &MessageFilter {
                must_not_have: Flags::SEEN,
                ..MessageFilter::default()
            },
        )
        .unwrap();
    assert_eq!(unseen.len(), 2);

    let range = store.index().messages_in_range(inbox.id, 2, 4).unwrap();
    assert_eq!(
        range.iter().map(|message| message.uid).collect::<Vec<_>>(),
        vec![2, 3, 4]
    );
}

#[test]
fn expunge_writes_vanish_tombstone_and_gc() {
    let (_dir, store) = common::temp_store();
    for index in 0..3 {
        store.append("INBOX", &common::payload(8, index)).unwrap();
    }
    let inbox = inbox(&store);
    store.expunge("INBOX", &[2]).unwrap();
    assert_eq!(store.index().vanished_since(inbox.id, 0).unwrap(), vec![2]);
    assert_eq!(store.index().message_count(inbox.id).unwrap(), 2);
    assert!(store.message_path("INBOX", 2).unwrap().is_none());

    let removed = store.index().gc_vanish(0, 1000).unwrap();
    assert_eq!(removed, 1);
    assert!(
        store
            .index()
            .vanished_since(inbox.id, 0)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn quota_rejects_over_limit_and_returns_on_delete() {
    let (_dir, store) = common::temp_store_with(StoreOptions {
        quota_limit: 100,
        ..StoreOptions::default()
    });
    store.append("INBOX", &common::payload(60, 1)).unwrap();
    let err = store
        .append("INBOX", &common::payload(60, 2))
        .expect_err("超过配额必须拒绝");
    assert!(err.is_over_quota(), "错误应可映射为 OVERQUOTA: {err}");
    let inbox = inbox(&store);
    assert_eq!(store.index().message_count(inbox.id).unwrap(), 1);
    assert_eq!(store.quota_snapshot().usage, 60);
    assert_eq!(store.index().quota_snapshot().unwrap().usage, 60);

    store.expunge("INBOX", &[1]).unwrap();
    assert_eq!(store.quota_snapshot().usage, 0);
    assert_eq!(store.quota_snapshot().remaining, 100);
    store.append("INBOX", &common::payload(60, 3)).unwrap();
    assert_eq!(store.quota_snapshot().usage, 60);
}

#[test]
fn batch_append_allocates_contiguous_uids_in_one_transaction() {
    let (_dir, store) = common::temp_store();
    let requests: Vec<AppendRequest> = (0..3u8)
        .map(|seed| AppendRequest {
            bytes: common::payload(32, seed),
            flags: Flags::SEEN,
            internaldate: 1_700_000_000,
        })
        .collect();
    let stored = store.append_batch("INBOX", &requests).unwrap();
    assert_eq!(
        stored.iter().map(|message| message.uid).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    let inbox = inbox(&store);
    assert_eq!(inbox.uidnext, 4);
    assert_eq!(store.index().message_count(inbox.id).unwrap(), 3);
    assert_eq!(common::disk_count(&store, "INBOX"), 3);
    assert_eq!(store.quota_snapshot().usage, 96);
    assert!(stored.iter().all(|message| message.flags == Flags::SEEN));
}

#[test]
fn uidvalidity_file_survives_index_loss() {
    let (dir, store) = common::temp_store();
    store.append("INBOX", &common::payload(10, 1)).unwrap();
    let first = inbox(&store).uidvalidity;
    let file = store.layout().uidvalidity_path();
    let text = fs::read_to_string(&file).unwrap();
    let first_from_file: u32 = text
        .lines()
        .find(|line| line.starts_with("INBOX\t"))
        .and_then(|line| line.split('\t').nth(1))
        .and_then(|value| value.parse().ok())
        .expect("uidvalidity 文件里应有 INBOX 行");
    assert_eq!(first_from_file, first);
    drop(store);

    // 模拟索引损坏/丢失：只保留 Maildir 与 .rustmail/uidvalidity
    for suffix in ["index.db", "index.db-wal", "index.db-shm"] {
        let _ = fs::remove_file(dir.path().join("alice/.rustmail").join(suffix));
    }
    let store = common::open_store(dir.path());
    let rebuilt = inbox(&store);
    assert!(
        rebuilt.uidvalidity > first,
        "索引重建必须递增 UIDVALIDITY: {first} -> {}",
        rebuilt.uidvalidity
    );
    let text = fs::read_to_string(store.layout().uidvalidity_path()).unwrap();
    let now_from_file: u32 = text
        .lines()
        .find(|line| line.starts_with("INBOX\t"))
        .and_then(|line| line.split('\t').nth(1))
        .and_then(|value| value.parse().ok())
        .unwrap();
    assert_eq!(now_from_file, rebuilt.uidvalidity);

    // 原有文件仍可被校准补录，不会丢信
    let report = store.calibrate("INBOX").unwrap();
    assert_eq!(report.added, 1);
    assert!(file.is_file());
}

#[test]
fn total_size_is_per_mailbox() {
    let (_dir, store) = common::temp_store();
    store.append("INBOX", &common::payload(10, 1)).unwrap();
    store.append("INBOX", &common::payload(20, 2)).unwrap();
    store.create_mailbox("Sent", Some("\\Sent")).unwrap();
    store.append("Sent", &common::payload(7, 3)).unwrap();
    let inbox = inbox(&store);
    let sent = store.index().mailbox_by_name("Sent").unwrap().unwrap();
    assert_eq!(store.index().total_size(inbox.id).unwrap(), 30);
    assert_eq!(store.index().total_size(sent.id).unwrap(), 7);
    assert_eq!(store.index().stats(inbox.id).unwrap().total_size, 30);
}
