//! 自定义 keyword 持久化验收（`RFC 3501 §2.3.2`、`imap-core.md` §7.18 T-STORE-4）。
//!
//! 覆盖：APPEND 带 keyword、STORE 改 keyword、系统 flag 变更不丢 keyword、
//! 事务级 modseq、删除/改名/校准路径的关键字保留。

mod common;

use std::fs;

use rustmail_store::{Flags, Keywords, Store, StoreError, with_flags};

fn keywords(store: &Store, name: &str, uid: u32) -> Vec<String> {
    let meta = store.index().mailbox_by_name(name).unwrap().unwrap();
    store.index().keywords(meta.id, uid).unwrap()
}

#[test]
fn append_with_keywords_persists_them() {
    let (_dir, store) = common::temp_store();
    let stored = store
        .append_with_keywords(
            "INBOX",
            &common::payload(32, 1),
            Flags::SEEN,
            &["$Important".to_string(), "Work".to_string()],
            1_700_000_000,
            None,
        )
        .unwrap();
    assert_eq!(
        keywords(&store, "INBOX", stored.uid),
        vec!["$Important", "Work"]
    );
    let inbox = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    let meta = store
        .index()
        .message(inbox.id, stored.uid)
        .unwrap()
        .unwrap();
    assert_eq!(meta.flags, Flags::SEEN, "系统 flag 仍走位掩码");
}

#[test]
fn keywords_survive_reopen() {
    let (dir, store) = common::temp_store();
    store
        .append_with_keywords(
            "INBOX",
            &common::payload(16, 1),
            Flags::empty(),
            &["Persisted".to_string()],
            1_700_000_000,
            None,
        )
        .unwrap();
    drop(store);
    let store = common::open_store(dir.path());
    assert_eq!(keywords(&store, "INBOX", 1), vec!["Persisted"]);
}

#[test]
fn set_flags_preserves_existing_keywords() {
    let (_dir, store) = common::temp_store();
    store
        .append_with_keywords(
            "INBOX",
            &common::payload(16, 1),
            Flags::empty(),
            &["Keep".to_string()],
            1_700_000_000,
            None,
        )
        .unwrap();
    store.set_flags("INBOX", 1, Flags::SEEN).unwrap();
    assert_eq!(keywords(&store, "INBOX", 1), vec!["Keep"]);
    let inbox = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    assert_eq!(
        store.index().message(inbox.id, 1).unwrap().unwrap().flags,
        Flags::SEEN
    );
}

#[test]
fn set_flags_keywords_replaces_set_case_insensitively() {
    let (_dir, store) = common::temp_store();
    store
        .append_with_keywords(
            "INBOX",
            &common::payload(16, 1),
            Flags::empty(),
            &["Old".to_string()],
            1_700_000_000,
            None,
        )
        .unwrap();
    // 只改大小写不应产生重复行。
    store
        .set_flags_keywords("INBOX", 1, Flags::empty(), &["old".to_string()])
        .unwrap();
    let stored = keywords(&store, "INBOX", 1);
    assert_eq!(stored.len(), 1, "keyword 大小写不敏感去重: {stored:?}");
    assert_eq!(stored[0], "Old", "集合未变化时不推进、不改写原始大小写");

    store
        .set_flags_keywords(
            "INBOX",
            1,
            Flags::FLAGGED,
            &["Work".to_string(), "$Junk".to_string()],
        )
        .unwrap();
    assert_eq!(keywords(&store, "INBOX", 1), vec!["$Junk", "Work"]);
    let inbox = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    assert_eq!(
        store.index().message(inbox.id, 1).unwrap().unwrap().flags,
        Flags::FLAGGED
    );
}

#[test]
fn keyword_change_bumps_modseq_once_and_idempotent_store_does_not() {
    let (_dir, store) = common::temp_store();
    store
        .append_with_keywords(
            "INBOX",
            &common::payload(16, 1),
            Flags::empty(),
            &[],
            1_700_000_000,
            None,
        )
        .unwrap();
    let inbox = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    let before = store.index().message(inbox.id, 1).unwrap().unwrap().modseq;
    let stored = store
        .set_flags_keywords("INBOX", 1, Flags::empty(), &["First".to_string()])
        .unwrap();
    assert_eq!(stored.modseq, before + 1, "keyword 变更必须推进 modseq");

    let again = store
        .set_flags_keywords("INBOX", 1, Flags::empty(), &["first".to_string()])
        .unwrap();
    assert_eq!(
        again.modseq, stored.modseq,
        "同一集合（大小写不同）不得再推进"
    );
}

#[test]
fn invalid_keyword_is_rejected() {
    let (_dir, store) = common::temp_store();
    for bad in ["", "\\Seen", "with space", "a(b"] {
        let error = store
            .append_with_keywords(
                "INBOX",
                &common::payload(8, 1),
                Flags::empty(),
                &[bad.to_string()],
                1_700_000_000,
                None,
            )
            .unwrap_err();
        assert!(
            matches!(error, StoreError::InvalidKeyword(_)),
            "应拒绝 {bad:?}: {error:?}"
        );
    }
    // 失败不应留下半封邮件。
    let meta = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    assert_eq!(store.index().messages(meta.id).unwrap().len(), 0);
}

#[test]
fn removing_messages_deletes_keyword_rows() {
    let (_dir, store) = common::temp_store();
    for seed in 0..2u8 {
        store
            .append_with_keywords(
                "INBOX",
                &common::payload(16, seed),
                Flags::empty(),
                &["Tag".to_string()],
                1_700_000_000,
                None,
            )
            .unwrap();
    }
    let meta = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    assert_eq!(store.index().all_keywords(meta.id).unwrap().len(), 2);
    store.expunge("INBOX", &[1]).unwrap();
    let remaining = store.index().all_keywords(meta.id).unwrap();
    assert_eq!(remaining.len(), 1, "被删除 UID 的 keyword 行必须清理");
    assert!(remaining.contains_key(&2));
}

#[test]
fn delete_mailbox_clears_keyword_rows() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("Tags", None).unwrap();
    store
        .append_with_keywords(
            "Tags",
            &common::payload(16, 1),
            Flags::empty(),
            &["Tag".to_string()],
            1_700_000_000,
            None,
        )
        .unwrap();
    let id = store.index().mailbox_by_name("Tags").unwrap().unwrap().id;
    store.delete_mailbox("Tags").unwrap();
    // 邮箱行已删除：直接用残留表查询确认无孤儿行。
    assert!(store.index().all_keywords(id).unwrap().is_empty());
}

#[test]
fn rename_preserves_keywords() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("Before", None).unwrap();
    store
        .append_with_keywords(
            "Before",
            &common::payload(16, 1),
            Flags::empty(),
            &["Work".to_string()],
            1_700_000_000,
            None,
        )
        .unwrap();
    store.rename_mailbox("Before", "After").unwrap();
    assert_eq!(keywords(&store, "After", 1), vec!["Work"]);
}

#[test]
fn rename_inbox_moves_keywords_to_target() {
    let (_dir, store) = common::temp_store();
    store
        .append_with_keywords(
            "INBOX",
            &common::payload(16, 1),
            Flags::empty(),
            &["$Junk".to_string()],
            1_700_000_000,
            None,
        )
        .unwrap();
    let inbox = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    store.rename_mailbox("INBOX", "Archive2").unwrap();
    let target = store.index().mailbox_by_name("Archive2").unwrap().unwrap();
    let moved = store.index().keywords(target.id, 1).unwrap();
    assert_eq!(moved, vec!["$Junk"]);
    assert!(store.index().all_keywords(inbox.id).unwrap().is_empty());
}

#[test]
fn keyword_set_reader_and_batch_map() {
    let (_dir, store) = common::temp_store();
    store
        .append_with_keywords(
            "INBOX",
            &common::payload(8, 1),
            Flags::empty(),
            &["A".to_string(), "B".to_string()],
            1_700_000_000,
            None,
        )
        .unwrap();
    store
        .append_with_keywords(
            "INBOX",
            &common::payload(8, 2),
            Flags::empty(),
            &["A".to_string()],
            1_700_000_000,
            None,
        )
        .unwrap();
    let meta = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    let set: Keywords = store.index().keyword_set(meta.id, 1).unwrap();
    assert_eq!(set.len(), 2);
    let map = store.index().keywords_for(meta.id, &[1, 2, 3]).unwrap();
    assert_eq!(map.get(&1).map(Vec::len), Some(2));
    assert_eq!(map.get(&2).map(Vec::len), Some(1));
    assert!(!map.contains_key(&3));
}

#[test]
fn keywords_do_not_change_size_or_quota() {
    let (_dir, store) = common::temp_store();
    let payload = common::payload(64, 1);
    store
        .append_with_keywords(
            "INBOX",
            &payload,
            Flags::empty(),
            &["Big".to_string()],
            1_700_000_000,
            None,
        )
        .unwrap();
    assert_eq!(store.quota_snapshot().usage, payload.len() as u64);
    store
        .set_flags_keywords(
            "INBOX",
            1,
            Flags::empty(),
            &["Big".to_string(), "Extra".to_string()],
        )
        .unwrap();
    assert_eq!(store.quota_snapshot().usage, payload.len() as u64);
}

#[test]
fn append_from_reader_preserves_keywords_for_copy() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("Dst", None).unwrap();
    let bytes = common::payload(48, 3);
    let stored = store
        .append_from_reader_keywords(
            "Dst",
            std::io::Cursor::new(bytes.clone()),
            Flags::FLAGGED,
            &["Copied".to_string()],
            1_700_000_000,
        )
        .unwrap();
    let destination = store.index().mailbox_by_name("Dst").unwrap().unwrap();
    assert_eq!(
        store.index().keywords(destination.id, stored.uid).unwrap(),
        vec!["Copied"]
    );
    assert_eq!(stored.size, bytes.len() as u64);
}

#[test]
fn calibration_keeps_keywords_when_maildir_flags_change() {
    let (_dir, store) = common::temp_store();
    store
        .append_with_keywords(
            "INBOX",
            &common::payload(32, 1),
            Flags::empty(),
            &["Survivor".to_string()],
            1_700_000_000,
            None,
        )
        .unwrap();
    let meta = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    let message = store.index().message(meta.id, 1).unwrap().unwrap();
    // 模拟外部工具改 Maildir 文件名（加 S → \Seen）。
    let paths = store.layout().mailbox_paths("INBOX").unwrap();
    let from = paths.new.join(&message.filename);
    let renamed = with_flags(&message.filename, Flags::SEEN, false);
    fs::rename(&from, paths.cur.join(&renamed)).unwrap();

    let report = store.calibrate("INBOX").unwrap();
    assert!(
        report.flags_changed >= 1 || report.filename_repaired >= 1,
        "{report:?}"
    );
    assert_eq!(
        store.index().message(meta.id, 1).unwrap().unwrap().flags,
        Flags::SEEN,
        "以磁盘为准修复 flags"
    );
    assert_eq!(
        store.index().keywords(meta.id, 1).unwrap(),
        vec!["Survivor"],
        "keyword 没有磁盘表示，校准必须保留索引值"
    );
}
