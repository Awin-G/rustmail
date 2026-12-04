//! 并发 `RENAME` / `DELETE` 与 APPEND 的**确定性**竞态用例。
//!
//! `tests/append_concurrency.rs::append_during_mailbox_rename_stays_consistent` 用压力
//! 方式覆盖同一语义（偶发失败时才暴露问题）；本文件用 [`GatedFileSync`] 在 A 段的
//! `fsync(file)` 处精确停住 APPEND（A 段不持写锁），此时执行改名/删除，确定性地制造
//! 「A→B 之间邮箱被改名/删除」窗口。
//!
//! 语义（`docs/architecture/storage.md` §6「并发改名与 APPEND」）：
//!
//! | A→B 之间发生的事 | 结果 |
//! |---|---|
//! | `RENAME`（id 不变、只换名字） | APPEND **成功**，落到同一个邮箱的新名字下（暂存文件随目录搬走） |
//! | `DELETE`（id 消失） | APPEND 失败，错误是 `MailboxNotFound`（可重试的明确错误），A 段产物被丢弃 |
//! | B 段之后、C 段之前 `DELETE` | APPEND 失败，错误是 `MailboxNotFound`（索引行已随级联删除消失、文件随目录进 trash） |
//!
//! 旧的实现按**名字**做 B 段解析：并发改名时 APPEND 全部以 `MailboxNotFound` 失败
//! （测试断言从"至少 ack 一部分"退化成"一封都不成功"），且 A 段不持锁还会撞上
//! 「磁盘已改名、索引未改名」的撕裂窗口而报 `ENOENT`。

mod append_common;

use append_common::*;
use rustmail_store::StoreError;

/// A→B 之间邮箱被 `RENAME`：APPEND 必须成功，且落到同一个邮箱（新名字）下。
#[test]
fn append_survives_rename_between_a_and_b_phases() {
    let dir = tempfile::tempdir().expect("临时目录");
    let gate = Arc::new(GatedFileSync::new());
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Always,
            Some(Arc::clone(&gate) as Arc<dyn FsyncOps>),
        ),
    );
    let payload = common::payload(128, 7);
    let appender = {
        let store = Arc::clone(&store);
        let payload = payload.clone();
        std::thread::spawn(move || store.append("Sent", &payload))
    };
    // 此刻 APPEND 已进入 A 段 `fsync(file)`（不持写锁）。
    gate.wait_entered();
    store.rename_mailbox("Sent", "Archived").expect("并发改名");
    gate.release();
    let stored = appender
        .join()
        .expect("APPEND 线程正常结束")
        .expect("A→B 之间改名不应让 APPEND 失败");

    assert!(
        store
            .index()
            .mailbox_by_name("Sent")
            .expect("索引")
            .is_none(),
        "改名后旧名字必须不存在"
    );
    let path = store
        .message_path("Archived", stored.uid)
        .expect("查路径")
        .expect("已 ack 的邮件必须能在改名的邮箱里定位");
    assert_eq!(fs::read(&path).expect("读文件"), payload, "内容完整");
    assert_eq!(index_count(&store, "Archived"), 1, "索引行落到新名字");
    assert_eq!(disk_count(&store, "Archived"), 1, "文件落到新名字");
    assert_eq!(store.metrics().appends, 1);
    let report = store.calibrate("Archived").expect("校准");
    assert!(!report.is_dirty(), "改名竞态后校准不应有差异: {report:?}");

    // 改名的语义边界：改名完成后再用旧名字 APPEND 必须是明确的 `MailboxNotFound`。
    let error = store
        .append("Sent", &common::payload(64, 9))
        .expect_err("旧名字已不存在，APPEND 必须失败");
    assert!(
        matches!(error, StoreError::MailboxNotFound(_)),
        "必须是可重试的明确错误: {error}"
    );
    assert_eq!(store.metrics().appends, 1, "失败不得计入 ack");
}

/// A→B 之间邮箱被 `DELETE`：APPEND 必须干净失败（`MailboxNotFound`），A 段产物不残留。
#[test]
fn append_fails_cleanly_when_mailbox_deleted_between_phases() {
    let dir = tempfile::tempdir().expect("临时目录");
    let gate = Arc::new(GatedFileSync::new());
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Always,
            Some(Arc::clone(&gate) as Arc<dyn FsyncOps>),
        ),
    );
    let payload = common::payload(256, 11);
    let appender = {
        let store = Arc::clone(&store);
        let payload = payload.clone();
        std::thread::spawn(move || store.append("Sent", &payload))
    };
    gate.wait_entered();
    store.delete_mailbox("Sent").expect("并发删除");
    gate.release();
    let error = appender
        .join()
        .expect("APPEND 线程正常结束")
        .expect_err("邮箱已被删除，APPEND 必须失败");
    assert!(
        matches!(error, StoreError::MailboxNotFound(_)),
        "必须是可重试的明确错误: {error}"
    );
    assert_eq!(trash_tmp_count(&store), 0, "A 段 tmp 产物必须被丢弃");
    assert_eq!(store.metrics().appends, 0, "失败不得计入 ack");
    assert_eq!(store.quota_snapshot().usage, 0, "失败不得记账配额");
    let reports = store.recover().expect("恢复");
    assert!(
        reports.iter().all(|(_, report)| !report.is_dirty()),
        "删除竞态后校准不应有差异: {reports:?}"
    );
}

/// A→B 之间邮箱被 `RENAME`：MULTIAPPEND 整批仍成功，UID 连续、内容完整。
#[test]
fn multiappend_survives_rename_between_files() {
    let dir = tempfile::tempdir().expect("临时目录");
    let gate = Arc::new(GatedFileSync::new());
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Always,
            Some(Arc::clone(&gate) as Arc<dyn FsyncOps>),
        ),
    );
    let requests: Vec<AppendRequest> = (0..3)
        .map(|index| AppendRequest {
            bytes: common::payload(96 + index, index as u8),
            flags: Flags::empty(),
            internaldate: 1_700_000_000 + index as i64,
        })
        .collect();
    let appender = {
        let store = Arc::clone(&store);
        let requests = requests.clone();
        std::thread::spawn(move || store.append_batch("Sent", &requests))
    };
    // 第一封的 A 段 `fsync(file)`：改名发生在整批的中间。
    gate.wait_entered();
    store.rename_mailbox("Sent", "Archived").expect("并发改名");
    gate.release();
    let stored = appender
        .join()
        .expect("MULTIAPPEND 线程正常结束")
        .expect("整批改名不应让 MULTIAPPEND 失败");
    assert_eq!(stored.len(), 3);
    let uids: Vec<u32> = stored.iter().map(|message| message.uid).collect();
    assert_eq!(uids, vec![1, 2, 3], "整批 UID 连续");
    for (index, message) in stored.iter().enumerate() {
        let path = store
            .message_path("Archived", message.uid)
            .expect("查路径")
            .expect("已 ack 的邮件必须可定位");
        assert_eq!(
            fs::read(&path).expect("读文件"),
            requests[index].bytes,
            "第 {index} 封内容完整"
        );
    }
    assert_eq!(index_count(&store, "Archived"), 3);
    assert_eq!(disk_count(&store, "Archived"), 3);
    let report = store.calibrate("Archived").expect("校准");
    assert!(!report.is_dirty(), "{report:?}");
}

/// B 段之后、C 段之前邮箱被 `DELETE`：APPEND 必须以 `MailboxNotFound` 结束，不留孤儿。
#[test]
fn append_reports_not_found_when_mailbox_deleted_between_b_and_c_phases() {
    let dir = tempfile::tempdir().expect("临时目录");
    let gate = Arc::new(GatedDirSync::new());
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Always,
            Some(Arc::clone(&gate) as Arc<dyn FsyncOps>),
        ),
    );
    let payload = common::payload(192, 5);
    let appender = {
        let store = Arc::clone(&store);
        let payload = payload.clone();
        std::thread::spawn(move || store.append("Sent", &payload))
    };
    // 此刻 B 段已提交（索引行 + 文件已在 new/），C 段的目录 fsync 还没真正执行。
    gate.wait_entered();
    store.delete_mailbox("Sent").expect("并发删除");
    gate.release();
    let error = appender
        .join()
        .expect("APPEND 线程正常结束")
        .expect_err("邮箱已被删除，APPEND 必须失败");
    assert!(
        matches!(error, StoreError::MailboxNotFound(_)),
        "C 段发现邮箱已删除时必须报可重试的明确错误，而不是路径 I/O 错误: {error}"
    );
    assert_eq!(store.metrics().appends, 0, "失败不得计入 ack");
    let reports = store.recover().expect("恢复");
    assert!(
        reports.iter().all(|(_, report)| !report.is_dirty()),
        "B→C 之间删除后校准不应有差异: {reports:?}"
    );
}

/// `.rustmail/trash` 里残留的 `tmp/` 文件数（DELETE 会先把邮箱目录整体搬进 trash）。
fn trash_tmp_count(store: &Store) -> usize {
    let trash = store.layout().trash_dir();
    let Ok(entries) = fs::read_dir(&trash) else {
        return 0;
    };
    let mut count = 0;
    for entry in entries.flatten() {
        let tmp = entry.path().join("tmp");
        if let Ok(files) = fs::read_dir(&tmp) {
            count += files.filter_map(Result::ok).count();
        }
    }
    count
}
