//! 崩溃自愈 / 外部改动对账（校准）验收测试。
//!
//! 通过直接操作 Maildir 文件模拟进程在任意点被 kill -9 的窗口。

mod common;

use std::fs;
use std::time::SystemTime;

use rustmail_store::{
    FilenameContext, Flags, MaildirDir, Store, canonical_filename, parse_filename, with_flags,
};

fn inbox(store: &Store) -> rustmail_store::MailboxMeta {
    store.index().mailbox_by_name("INBOX").unwrap().unwrap()
}

fn write_file_into(store: &Store, mailbox: &str, dir: MaildirDir, filename: &str, bytes: &[u8]) {
    let paths = store.mailbox_paths(mailbox).unwrap();
    let base = match dir {
        MaildirDir::Cur => paths.cur,
        MaildirDir::New => paths.new,
    };
    fs::write(base.join(filename), bytes).unwrap();
}

fn canonical(uid: u32, size: usize, seq: u64, in_new: bool) -> String {
    canonical_filename(
        uid,
        size as u64,
        Flags::empty(),
        &FilenameContext {
            host: "testhost".to_string(),
            pid: 1,
            now: SystemTime::now(),
            seq,
        },
        in_new,
    )
}

#[test]
fn recovers_unindexed_new_files_after_crash() {
    let (_dir, store) = common::temp_store();
    // 崩溃窗口 1: 落盘 new/ 完成，索引事务未执行（文件名带 UID）。
    let crashed = canonical(7, 5, 7, true);
    write_file_into(&store, "INBOX", MaildirDir::New, &crashed, b"hello");
    // 崩溃窗口 2: 外部工具（如 Python Maildir / mbsync）投放的文件名，无本系统 ,S=。
    write_file_into(
        &store,
        "INBOX",
        MaildirDir::New,
        "1700000000.M1P2.testhost",
        b"abcd",
    );

    let reports = store.recover().unwrap();
    let report = reports
        .iter()
        .find(|(name, _)| name == "INBOX")
        .map(|(_, report)| *report)
        .expect("recover 应覆盖 INBOX");
    assert_eq!(report.added, 2, "两封未入索引的邮件都应补录: {report:?}");

    let inbox = inbox(&store);
    let messages = store.index().messages(inbox.id).unwrap();
    assert_eq!(messages.len(), 2);
    let adopted = messages
        .iter()
        .find(|message| message.uid == 7)
        .expect("应复用文件名中的 UID");
    assert_eq!(adopted.size, 5);
    assert_eq!(adopted.filename, crashed);
    let external = messages.iter().find(|message| message.uid != 7).unwrap();
    assert_eq!(external.size, 4);
    assert!(
        external.uid < 1_700_000_000,
        "外部文件名的首段（Unix 秒）绝不能被当 UID 使用，实际 {}",
        external.uid
    );
    assert_eq!(
        inbox.uidnext,
        messages.iter().map(|m| m.uid).max().unwrap() + 1
    );

    let again = store.calibrate("INBOX").unwrap();
    assert!(!again.is_dirty(), "补录后再次校准应无差异: {again:?}");
}

#[test]
fn removes_missing_files_and_writes_vanish_tombstone() {
    let (_dir, store) = common::temp_store();
    let sizes = [10usize, 20, 30];
    for (index, size) in sizes.iter().enumerate() {
        store
            .append("INBOX", &common::payload(*size, index as u8))
            .unwrap();
    }
    store.open_selected("INBOX").unwrap();
    let inbox = inbox(&store);
    let removed_path = store.message_path("INBOX", 2).unwrap().unwrap();
    let before = store.quota_snapshot().usage;
    fs::remove_file(&removed_path).unwrap();

    let report = store.calibrate("INBOX").unwrap();
    assert_eq!(report.removed, 1, "消失的文件应清理索引: {report:?}");
    assert_eq!(store.index().message_count(inbox.id).unwrap(), 2);
    assert_eq!(store.index().vanished_since(inbox.id, 0).unwrap(), vec![2]);
    assert_eq!(store.quota_snapshot().usage, before - 20);
    assert!(store.message_path("INBOX", 2).unwrap().is_none());
    assert!(!store.calibrate("INBOX").unwrap().is_dirty());
}

#[test]
fn external_flag_change_wins_and_content_is_untouched() {
    let (_dir, store) = common::temp_store();
    let bytes = common::payload(64, 3);
    store.append("INBOX", &bytes).unwrap();
    store.open_selected("INBOX").unwrap();
    let inbox = inbox(&store);
    let message = store.index().message(inbox.id, 1).unwrap().unwrap();
    let paths = store.mailbox_paths("INBOX").unwrap();
    let hash_before = common::fnv1a(&fs::read(paths.cur.join(&message.filename)).unwrap());

    // 模拟 mutt/外部工具把文件改名加上 \Seen
    let renamed = with_flags(&message.filename, Flags::SEEN, false);
    fs::rename(paths.cur.join(&message.filename), paths.cur.join(&renamed)).unwrap();

    let report = store.calibrate("INBOX").unwrap();
    assert_eq!(report.flags_changed, 1);
    let updated = store.index().message(inbox.id, 1).unwrap().unwrap();
    assert_eq!(updated.flags, Flags::SEEN);
    assert_eq!(updated.filename, renamed);
    assert_eq!(parse_filename(&renamed).flags, Flags::SEEN);
    assert_eq!(
        common::fnv1a(&fs::read(paths.cur.join(&updated.filename)).unwrap()),
        hash_before,
        "校准/对账绝不能改正文"
    );
}

#[test]
fn repairs_claim_crash_where_file_is_still_in_new() {
    let (_dir, store) = common::temp_store();
    store.append("INBOX", &common::payload(12, 4)).unwrap();
    store.open_selected("INBOX").unwrap();
    let inbox = inbox(&store);
    let message = store.index().message(inbox.id, 1).unwrap().unwrap();
    let paths = store.mailbox_paths("INBOX").unwrap();

    // 模拟 last_seen_uid 已推进、索引文件名已改，但 rename 还没发生：
    // 文件退回 new/（无 info），索引文件名改回无 info 的版本。
    let stripped = with_flags(&message.filename, message.flags, true);
    fs::rename(paths.cur.join(&message.filename), paths.new.join(&stripped)).unwrap();
    store
        .index()
        .update_filename(inbox.id, 1, &stripped)
        .unwrap();

    let report = store.calibrate("INBOX").unwrap();
    assert_eq!(
        report.claimed, 1,
        "已认领但滞留在 new/ 的文件应搬回 cur/: {report:?}"
    );
    let repaired = store.index().message(inbox.id, 1).unwrap().unwrap();
    assert!(repaired.filename.ends_with(":2,"));
    assert!(paths.cur.join(&repaired.filename).is_file());
    assert_eq!(common::disk_count(&store, "INBOX"), 1);
    assert!(!store.calibrate("INBOX").unwrap().is_dirty());
}

#[test]
fn duplicate_uid_files_get_a_new_uid() {
    let (_dir, store) = common::temp_store();
    store.append("INBOX", &common::payload(24, 5)).unwrap();
    store.open_selected("INBOX").unwrap();
    let inbox = inbox(&store);
    let message = store.index().message(inbox.id, 1).unwrap().unwrap();
    let paths = store.mailbox_paths("INBOX").unwrap();

    // 构造同 UID 的第二个文件（文件名首段仍是 1，且保留 ,S= 与 :2,）
    let insert_at = message.filename.find(",S=").unwrap();
    let duplicate = format!(
        "{}x{}",
        &message.filename[..insert_at],
        &message.filename[insert_at..]
    );
    fs::copy(
        paths.cur.join(&message.filename),
        paths.cur.join(&duplicate),
    )
    .unwrap();

    let report = store.calibrate("INBOX").unwrap();
    assert_eq!(report.duplicates, 1);
    let messages = store.index().messages(inbox.id).unwrap();
    assert_eq!(messages.len(), 2);
    let uids: Vec<u32> = messages.iter().map(|message| message.uid).collect();
    assert_eq!(uids, vec![1, 2], "重复项必须分配新 UID");
    assert_eq!(common::disk_count(&store, "INBOX"), 2);
    assert!(!store.calibrate("INBOX").unwrap().is_dirty());
}

#[test]
fn recovers_mailbox_directory_that_has_no_index_row() {
    let (_dir, store) = common::temp_store();
    let root = store.layout().root();
    let orphan = root.join(".Orphan");
    for sub in ["cur", "new", "tmp"] {
        fs::create_dir_all(orphan.join(sub)).unwrap();
    }
    let name = canonical(3, 4, 3, true);
    fs::write(orphan.join("new").join(&name), b"test").unwrap();

    let reports = store.recover().unwrap();
    let report = reports
        .iter()
        .find(|(mailbox, _)| mailbox == "Orphan")
        .map(|(_, report)| *report)
        .expect("recover 应为未入索引的目录建行");
    assert_eq!(report.added, 1);

    let meta = store.index().mailbox_by_name("Orphan").unwrap().unwrap();
    let message = store.index().message(meta.id, 3).unwrap().unwrap();
    assert_eq!(message.size, 4);
    assert_eq!(message.filename, name);
    assert_eq!(meta.uidnext, 4);
}
