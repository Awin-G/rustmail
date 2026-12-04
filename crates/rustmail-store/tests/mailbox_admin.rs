//! 邮箱生命周期验收：`DELETE` / `RENAME`（含 `RENAME INBOX` 特例、子层级、UIDVALIDITY）。
//!
//! 对应 `docs/protocol/imap-core.md` §7.8 的 T-MBX-1..T-MBX-4 与
//! `RFC 3501 §6.3.4`、§6.3.5。

mod common;

use std::fs;

use rustmail_store::{Flags, Store, StoreError};

fn mailbox(store: &Store, name: &str) -> rustmail_store::MailboxMeta {
    store
        .index()
        .mailbox_by_name(name)
        .unwrap()
        .unwrap_or_else(|| panic!("邮箱 {name} 应存在"))
}

#[test]
fn delete_mailbox_removes_directory_index_and_quota() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("Work", None).unwrap();
    let stored = store.append("Work", &common::payload(128, 1)).unwrap();
    let before = store.quota_snapshot().usage;
    assert!(before >= stored.size);

    store.delete_mailbox("Work").unwrap();
    assert!(store.index().mailbox_by_name("Work").unwrap().is_none());
    assert!(
        !store.layout().mailbox_root("Work").unwrap().exists(),
        "DELETE 后磁盘目录必须消失"
    );
    assert_eq!(
        store.quota_snapshot().usage,
        before - stored.size,
        "删除邮箱必须立即释放配额"
    );
    // 已删除邮箱的 UID 目录不再出现在 LIST 数据来源里。
    let names: Vec<String> = store
        .index()
        .mailboxes()
        .unwrap()
        .into_iter()
        .map(|meta| meta.name)
        .collect();
    assert!(!names.contains(&"Work".to_string()));
}

#[test]
fn delete_inbox_is_rejected() {
    let (_dir, store) = common::temp_store();
    assert!(matches!(
        store.delete_mailbox("INBOX").unwrap_err(),
        StoreError::CannotDeleteInbox
    ));
    assert!(store.index().mailbox_by_name("INBOX").unwrap().is_some());
}

#[test]
fn delete_missing_mailbox_is_rejected() {
    let (_dir, store) = common::temp_store();
    assert!(matches!(
        store.delete_mailbox("Nope").unwrap_err(),
        StoreError::MailboxNotFound(_)
    ));
}

#[test]
fn delete_mailbox_with_children_is_rejected() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("Parent", None).unwrap();
    store.create_mailbox("Parent/Child", None).unwrap();
    let error = store.delete_mailbox("Parent").unwrap_err();
    assert!(
        matches!(error, StoreError::MailboxHasChildren(ref name) if name == "Parent"),
        "{error:?}"
    );
    assert!(store.layout().mailbox_root("Parent").unwrap().exists());
}

#[test]
fn recreate_after_delete_gets_new_uidvalidity_and_uid() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("Work", None).unwrap();
    for seed in 0..3u8 {
        store.append("Work", &common::payload(16, seed)).unwrap();
    }
    let first = mailbox(&store, "Work");
    assert_eq!(first.uidnext, 4);
    store.delete_mailbox("Work").unwrap();
    store.create_mailbox("Work", None).unwrap();
    let second = mailbox(&store, "Work");
    assert!(
        second.uidvalidity > first.uidvalidity,
        "DELETE 后重建必须换新 UIDVALIDITY: {} → {}",
        first.uidvalidity,
        second.uidvalidity
    );
    let stored = store.append("Work", &common::payload(16, 9)).unwrap();
    assert_eq!(stored.uid, 1, "重建邮箱的 UID 从 1 开始");
}

#[test]
fn rename_mailbox_preserves_uids_flags_and_uidvalidity() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("Old", None).unwrap();
    for seed in 0..3u8 {
        store.append("Old", &common::payload(32, seed)).unwrap();
    }
    store
        .set_flags("Old", 2, Flags::SEEN | Flags::FLAGGED)
        .unwrap();
    let before = mailbox(&store, "Old");

    let renamed = store.rename_mailbox("Old", "New").unwrap();
    assert_eq!(renamed.name, "New");
    assert_eq!(
        renamed.uidvalidity, before.uidvalidity,
        "RENAME 保留 UIDVALIDITY"
    );
    assert_eq!(renamed.uidnext, before.uidnext, "RENAME 保留 uidnext");
    assert_eq!(renamed.highest_modseq, before.highest_modseq);
    assert!(store.index().mailbox_by_name("Old").unwrap().is_none());
    assert!(!store.layout().mailbox_root("Old").unwrap().exists());
    assert!(
        store
            .layout()
            .mailbox_root("New")
            .unwrap()
            .join("cur")
            .exists()
    );

    let messages = store.index().messages(renamed.id).unwrap();
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[1].flags, Flags::SEEN | Flags::FLAGGED);
    // 磁盘文件必须跟着目录一起搬走。
    let disk = common::scan_all(&store, "New");
    assert_eq!(disk.len(), 3);
    assert!(common::scan_all(&store, "INBOX").is_empty(), "INBOX 已搬空");
}

#[test]
fn rename_mailbox_renames_descendant_subtree() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("a", None).unwrap();
    store.create_mailbox("a/b", None).unwrap();
    store.create_mailbox("a/b/c", None).unwrap();
    store.append("a/b/c", &common::payload(8, 1)).unwrap();

    store.rename_mailbox("a", "zap").unwrap();
    for name in ["zap", "zap/b", "zap/b/c"] {
        assert!(
            store.index().mailbox_by_name(name).unwrap().is_some(),
            "{name} 应存在"
        );
    }
    for name in ["a", "a/b", "a/b/c"] {
        assert!(store.index().mailbox_by_name(name).unwrap().is_none());
        assert!(!store.layout().mailbox_root(name).unwrap().exists());
    }
    assert_eq!(common::disk_count(&store, "zap/b/c"), 1);
    assert!(store.layout().mailbox_root("zap").unwrap().is_dir());
}

#[test]
fn rename_to_existing_target_is_rejected() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("One", None).unwrap();
    store.create_mailbox("Two", None).unwrap();
    assert!(matches!(
        store.rename_mailbox("One", "Two").unwrap_err(),
        StoreError::MailboxExists(_)
    ));
    // 目标内容必须没被合并/覆盖。
    assert!(store.index().mailbox_by_name("One").unwrap().is_some());
}

#[test]
fn rename_missing_mailbox_is_rejected() {
    let (_dir, store) = common::temp_store();
    assert!(matches!(
        store.rename_mailbox("Nope", "Other").unwrap_err(),
        StoreError::MailboxNotFound(_)
    ));
}

#[test]
fn rename_into_own_subtree_is_rejected() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("a", None).unwrap();
    assert!(matches!(
        store.rename_mailbox("a", "a/deeper").unwrap_err(),
        StoreError::InvalidRename(_)
    ));
    assert!(store.index().mailbox_by_name("a").unwrap().is_some());
}

#[test]
fn rename_inbox_moves_messages_but_keeps_inbox() {
    let (_dir, store) = common::temp_store();
    store.append("INBOX", &common::payload(64, 1)).unwrap();
    store.append("INBOX", &common::payload(64, 2)).unwrap();
    store.set_flags("INBOX", 1, Flags::SEEN).unwrap();
    let inbox_before = mailbox(&store, "INBOX");

    let moved = store.rename_mailbox("INBOX", "Archive/Old").unwrap();
    assert_eq!(moved.name, "Archive/Old");
    assert!(
        moved.uidvalidity > inbox_before.uidvalidity,
        "INBOX 特例的目标是新邮箱，UIDVALIDITY 必须换新"
    );

    let inbox_after = mailbox(&store, "INBOX");
    assert_eq!(inbox_after.uidvalidity, inbox_before.uidvalidity);
    assert_eq!(inbox_after.id, inbox_before.id, "INBOX 行不能重建");
    assert_eq!(store.index().messages(inbox_after.id).unwrap().len(), 0);
    assert_eq!(
        store
            .index()
            .mailbox_by_name("Archive/Old")
            .unwrap()
            .unwrap()
            .id,
        moved.id
    );
    let moved_messages = store.index().messages(moved.id).unwrap();
    assert_eq!(moved_messages.len(), 2);
    assert_eq!(moved_messages[0].flags, Flags::SEEN, "flags 保留");
    assert_eq!(moved_messages[0].uid, 1, "UID 在搬移中保留");
    assert_eq!(common::disk_count(&store, "Archive/Old"), 2);
    assert_eq!(common::disk_count(&store, "INBOX"), 0);

    // QRESYNC：INBOX 侧必须留下墓碑（modseq > 旧值）。
    let vanished = store.index().vanished_since(inbox_before.id, 0).unwrap();
    assert_eq!(vanished, vec![1, 2]);

    // INBOX 还能继续收信，且 UID 不回退。
    let stored = store.append("INBOX", &common::payload(8, 3)).unwrap();
    assert!(stored.uid > 2, "INBOX 的 uidnext 不能回退");
}

#[test]
fn rename_inbox_to_existing_target_is_rejected() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("Taken", None).unwrap();
    assert!(matches!(
        store.rename_mailbox("INBOX", "Taken").unwrap_err(),
        StoreError::MailboxExists(_)
    ));
}

#[test]
fn rename_updates_subscriptions_and_delete_clears_them() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("Feed", None).unwrap();
    store.index().subscribe("Feed").unwrap();
    store.rename_mailbox("Feed", "Feeds").unwrap();
    assert_eq!(store.index().subscriptions().unwrap(), vec!["Feeds"]);
    store.delete_mailbox("Feeds").unwrap();
    assert!(store.index().subscriptions().unwrap().is_empty());
}

#[test]
fn recover_completes_interrupted_delete() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("Gone", None).unwrap();
    store.append("Gone", &common::payload(32, 1)).unwrap();
    // 模拟 DELETE 崩在"目录已搬走、索引事务未提交"之间。
    let root = store.layout().mailbox_root("Gone").unwrap();
    let trash = store.layout().trash_dir();
    fs::create_dir_all(&trash).unwrap();
    fs::rename(&root, trash.join("Gone-interrupted")).unwrap();

    let reports = store.recover().unwrap();
    assert!(store.index().mailbox_by_name("Gone").unwrap().is_none());
    assert!(!reports.iter().any(|(name, _)| name == "Gone"));
    assert!(
        !trash.join("Gone-interrupted").exists(),
        "启动时必须清空暂存区"
    );
    assert_eq!(store.quota_snapshot().usage, 0, "配额一并释放");
}

#[test]
fn recover_adopts_renamed_directories_without_losing_uids() {
    let (_dir, store) = common::temp_store();
    store.create_mailbox("Before", None).unwrap();
    for seed in 0..3u8 {
        store.append("Before", &common::payload(16, seed)).unwrap();
    }
    // 模拟 RENAME 崩在"目录改完、索引未提交"之间。
    let root = store.layout().mailbox_root("Before").unwrap();
    let target = store.layout().mailbox_root("After").unwrap();
    fs::rename(&root, &target).unwrap();

    store.recover().unwrap();
    let adopted = mailbox(&store, "After");
    let uids: Vec<u32> = store.index().uids(adopted.id).unwrap();
    assert_eq!(uids, vec![1, 2, 3], "文件名 UID 前缀必须复用");
    assert!(store.index().mailbox_by_name("Before").unwrap().is_none());
}
