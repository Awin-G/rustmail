//! **跨 `StoreRegistry` 实例**的写并发回归（安全审计 C-1）。
//!
//! 修复前进程内同一用户会被三个独立注册表打开（IMAP / 入站投递 / 出站本域投递），
//! 每把 `Store::write_lock` 互不相干：`RENAME INBOX` 的「拍索引快照 → 逐封搬文件 →
//! 搬索引行」与另一个实例的 APPEND 交错时，APPEND 的索引行会被搬进目标邮箱、文件
//! 却留在 `INBOX/new/` —— SMTP 已回 250 的邮件对 IMAP 完全不可读，6 小时后 `recover()`
//! 还会把它当残留文件换新 UID 补录回 INBOX（UID 稳定性被破坏）。
//!
//! 本文件用两个独立 [`StoreRegistry::new`] 打开**同一个**用户目录（模拟修复前
//! 三个组件的错误用法），并用可注入的 [`FsyncOps`] 在改名 / 删除 / flag 编辑的
//! 目录 fsync 处**确定性停住**（不是压力测试碰运气），断言：
//!
//! | 场景 | 期望 |
//! |---|---|
//! | `RENAME INBOX` 中 APPEND | APPEND 等改名结束后成功（落到 INBOX），已 ack 的邮件可读、无残留 |
//! | 普通邮箱改名中 APPEND | APPEND 成功落到改名后的邮箱（`docs/architecture/storage.md` §6.1） |
//! | `DELETE` 邮箱中 APPEND | APPEND 干净失败 `MailboxNotFound`，不是路径撕裂的 I/O 错误 |
//! | flag 编辑中 APPEND | 与 APPEND 串行，两边结果都生效，索引/磁盘一致 |
//!
//! 共享写锁的进程级实现见 `rustmail-store/src/store.rs::shared_write_lock`。

mod append_common;

use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use append_common::*;
use rustmail_store::{Flags, FsyncOps, INBOX, Store, StoreError, StoreOptions, StoreRegistry};

/// 等待上限：任何一步卡住都当作失败（而不是让整个测试挂死）。
const WAIT: Duration = Duration::from_secs(10);
/// 「另一个实例的操作还没结束」的观测窗口：修复后 APPEND/编辑必须等锁，不能抢跑。
const RACE_WINDOW: Duration = Duration::from_millis(300);

/// 一个不带闸门的注册表（等价于修复后 IMAP 侧 / 投递侧共享的那个实例）。
fn plain_registry(dir: &Path) -> Arc<StoreRegistry> {
    Arc::new(StoreRegistry::new(dir, StoreOptions::default()))
}

/// 一个带目录 fsync 闸门的注册表（用来确定性停住改名/删除/编辑，见 `GatedDirSync`）。
fn gated_registry(dir: &Path, gate: &Arc<GatedDirSync>) -> Arc<StoreRegistry> {
    Arc::new(StoreRegistry::new(
        dir,
        options(
            FsyncPolicy::Always,
            Some(Arc::clone(gate) as Arc<dyn FsyncOps>),
        ),
    ))
}

/// 在后台线程跑一个返回 `Result` 的操作，把结果送回来。
fn spawn_operation<F, T>(f: F) -> (std::thread::JoinHandle<()>, mpsc::Receiver<T>)
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    (handle, rx)
}

/// 断言「这个操作在 `RACE_WINDOW` 内没有完成」——即共享写锁真的把它挡住了。
fn assert_blocked<T>(rx: &mpsc::Receiver<T>, what: &str) {
    match rx.recv_timeout(RACE_WINDOW) {
        Err(mpsc::RecvTimeoutError::Timeout) => {}
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("{what}: 线程提前退出"),
        Ok(_) => panic!("{what}: 另一个实例还在持写锁时它却先完成了（共享写锁未生效）"),
    }
}

/// 已 ack 的邮件必须**恰好**在一个邮箱里可读，且内容完整。
fn assert_readable_exactly_once(
    store: &Store,
    uid: u32,
    payload: &[u8],
    mailboxes: &[(&str, bool)],
) {
    let mut readable = Vec::new();
    for (mailbox, expected) in mailboxes {
        match store
            .message_path(mailbox, uid)
            .expect("查 message_path 失败")
        {
            Some(path) => {
                assert_eq!(
                    fs::read(&path).expect("读已 ack 的邮件"),
                    payload,
                    "{mailbox} 里的 UID {uid} 内容不完整"
                );
                readable.push(*mailbox);
            }
            None => assert!(
                !*expected,
                "{mailbox} 里的 UID {uid} 索引行存在但文件不可定位（已 ack 但不可读）"
            ),
        }
    }
    assert_eq!(
        readable.len(),
        1,
        "已 ack 的 UID {uid} 必须恰好在一个邮箱里可读，实际: {readable:?}"
    );
}

/// `RENAME INBOX x` 期间，另一个实例的 APPEND 必须等改名结束；
/// 已 ack 的邮件可读、`recover()` 无差异（不得换新 UID 补录）。
#[test]
fn cross_instance_append_during_rename_inbox_is_readable() {
    let dir = tempfile::tempdir().expect("临时目录");
    let gate = Arc::new(GatedDirSync::new());
    let writer_registry = plain_registry(dir.path());
    let renamer_registry = gated_registry(dir.path(), &gate);

    let writer = writer_registry.get("alice").expect("打开写入实例");
    let renamer = renamer_registry.get("alice").expect("打开改名实例");
    // 底噪：RENAME INBOX 要逐封搬文件（真实触发「快照 → 搬文件 → 搬行」窗口）。
    let mut seed_uids = Vec::new();
    for index in 0..8u8 {
        seed_uids.push(
            writer
                .append(INBOX, &common::payload(256, index))
                .expect("预置 INBOX 邮件")
                .uid,
        );
    }

    let (rename_handle, rename_rx) = {
        let store = Arc::clone(&renamer);
        spawn_operation(move || store.rename_mailbox(INBOX, "Filed"))
    };
    // 此刻改名已搬完文件、尚未搬索引行，且仍持写锁。
    gate.wait_entered();

    let payload = common::payload(512, 0x5a);
    let (append_handle, append_rx) = {
        let store = Arc::clone(&writer);
        let payload = payload.clone();
        spawn_operation(move || store.append(INBOX, &payload))
    };
    assert_blocked(&append_rx, "RENAME INBOX 期间跨实例 APPEND");

    gate.release();
    rename_rx
        .recv_timeout(WAIT)
        .expect("改名应完成")
        .expect("RENAME INBOX 应成功");
    let stored = append_rx
        .recv_timeout(WAIT)
        .expect("APPEND 应完成")
        .expect("改名结束后 APPEND 应成功");
    append_handle.join().expect("APPEND 线程正常结束");
    rename_handle.join().expect("改名线程正常结束");

    // 底噪必须全部在改名后的 Archive 里可读（UID 不变）。
    for uid in seed_uids {
        let path = renamer
            .message_path("Filed", uid)
            .expect("查 Archive")
            .unwrap_or_else(|| panic!("改名后 UID {uid} 在 Filed 里不可定位"));
        assert_eq!(fs::read(path).expect("读底噪邮件").len(), 256);
    }
    assert_readable_exactly_once(
        &writer,
        stored.uid,
        &payload,
        &[(INBOX, true), ("Filed", false)],
    );
    assert_eq!(
        index_count(&renamer, INBOX),
        1,
        "INBOX 只应剩 APPEND 进来的那封"
    );
    assert_eq!(index_count(&renamer, "Filed"), 8, "底噪都应搬到 Filed");

    // 修复前这里会把 INBOX/new 的残留文件当无主文件换新 UID 补录。
    let reports = writer.recover().expect("recover");
    assert!(
        reports.iter().all(|(_, report)| !report.is_dirty()),
        "跨实例改名 + APPEND 后 recover 不应有差异: {reports:?}"
    );
    assert_readable_exactly_once(
        &writer,
        stored.uid,
        &payload,
        &[(INBOX, true), ("Filed", false)],
    );
}

/// 普通邮箱改名（A 段窗口）：APPEND 必须落到改名后邮箱，不能丢在旧名字下。
#[test]
fn cross_instance_append_lands_in_renamed_mailbox() {
    let dir = tempfile::tempdir().expect("临时目录");
    let gate = Arc::new(GatedFileSync::new());
    let writer_registry = Arc::new(StoreRegistry::new(
        dir.path(),
        options(
            FsyncPolicy::Always,
            Some(Arc::clone(&gate) as Arc<dyn FsyncOps>),
        ),
    ));
    let renamer_registry = plain_registry(dir.path());

    let writer = writer_registry.get("alice").expect("打开写入实例");
    let renamer = renamer_registry.get("alice").expect("打开改名实例");
    let payload = common::payload(384, 0x33);

    // APPEND 在 A 段的 fsync(file)（不持写锁）处停住，制造「名字已解析、尚未提交」窗口。
    let (append_handle, append_rx) = {
        let store = Arc::clone(&writer);
        let payload = payload.clone();
        spawn_operation(move || store.append("Sent", &payload))
    };
    gate.wait_entered();

    renamer
        .rename_mailbox("Sent", "Archived")
        .expect("并发改名 Sent → Archived");
    gate.release();

    let stored = append_rx
        .recv_timeout(WAIT)
        .expect("APPEND 应完成")
        .expect("改名期间 APPEND 不应失败");
    append_handle.join().expect("APPEND 线程正常结束");

    let path = renamer
        .message_path("Archived", stored.uid)
        .expect("查改名后的邮箱")
        .expect("APPEND 必须落到改名后邮箱（按 mailbox_id 追踪）");
    assert_eq!(fs::read(path).expect("读邮件"), payload);
    assert_eq!(index_count(&renamer, "Archived"), 1);
    assert_eq!(disk_count(&renamer, "Archived"), 1);
    let report = renamer.calibrate("Archived").expect("校准");
    assert!(!report.is_dirty(), "改名竞态后校准不应有差异: {report:?}");
}

/// `DELETE` 邮箱期间，另一个实例的 APPEND 必须等删除结束并干净失败
/// （`MailboxNotFound`），不能撞上「目录已进 trash、索引行还在」的撕裂窗口。
#[test]
fn cross_instance_append_during_delete_fails_cleanly() {
    let dir = tempfile::tempdir().expect("临时目录");
    let gate = Arc::new(GatedDirSync::new());
    let writer_registry = plain_registry(dir.path());
    let deleter_registry = gated_registry(dir.path(), &gate);

    let writer = writer_registry.get("alice").expect("打开写入实例");
    let deleter = deleter_registry.get("alice").expect("打开删除实例");
    writer
        .append("Sent", &common::payload(128, 1))
        .expect("预置 Sent 邮件");

    let (delete_handle, delete_rx) = {
        let store = Arc::clone(&deleter);
        spawn_operation(move || store.delete_mailbox("Sent"))
    };
    // 目录已 rename 进 trash、索引行尚未删除，删除仍持写锁。
    gate.wait_entered();

    let (append_handle, append_rx) = {
        let store = Arc::clone(&writer);
        spawn_operation(move || store.append("Sent", &common::payload(256, 2)))
    };
    assert_blocked(&append_rx, "DELETE 邮箱期间跨实例 APPEND");

    gate.release();
    delete_rx
        .recv_timeout(WAIT)
        .expect("删除应完成")
        .expect("DELETE 应成功");
    let error = append_rx
        .recv_timeout(WAIT)
        .expect("APPEND 应完成")
        .expect_err("邮箱已删除，APPEND 必须失败");
    append_handle.join().expect("APPEND 线程正常结束");
    delete_handle.join().expect("删除线程正常结束");

    assert!(
        matches!(error, StoreError::MailboxNotFound(_)),
        "删除后 APPEND 必须是明确的 MailboxNotFound（不是路径撕裂的 I/O 错误）: {error}"
    );
    assert_eq!(
        writer.metrics().appends,
        1,
        "失败不得计入 ack（只有预置的那封）"
    );
    assert_eq!(writer.quota_snapshot().usage, 128, "失败不得记账配额");
    let reports = writer.recover().expect("recover");
    assert!(
        reports.iter().all(|(_, report)| !report.is_dirty()),
        "删除竞态后 recover 不应有差异: {reports:?}"
    );
}

/// flag 编辑（IMAP STORE 的写路径）持写锁期间，另一个实例的 APPEND 必须串行；
/// 放行后编辑与新邮件都生效，索引/磁盘一致。
#[test]
fn cross_instance_append_waits_for_flag_edit() {
    let dir = tempfile::tempdir().expect("临时目录");
    let gate = Arc::new(GatedDirSync::new());
    let writer_registry = plain_registry(dir.path());
    let editor_registry = gated_registry(dir.path(), &gate);

    let writer = writer_registry.get("alice").expect("打开写入实例");
    let editor = editor_registry.get("alice").expect("打开编辑实例");
    let seeded = writer
        .append(INBOX, &common::payload(128, 9))
        .expect("预置 INBOX 邮件");
    // `new/` 的文件名不带 `:2,<flags>`，flag 编辑只改索引；先认领 \Recent 把它搬进
    // `cur/`，编辑才会真的 rename 文件并触发目录 fsync（也是真实 IMAP 的时序）。
    writer
        .open_selected(INBOX)
        .expect("认领 \\Recent（new → cur）");

    // 编辑在「文件已改名、索引行还没更新」处停住，仍持写锁。
    let (edit_handle, edit_rx) = {
        let store = Arc::clone(&editor);
        let uid = seeded.uid;
        spawn_operation(move || store.set_flags(INBOX, uid, Flags::SEEN))
    };
    gate.wait_entered();

    let payload = common::payload(256, 0x77);
    let (append_handle, append_rx) = {
        let store = Arc::clone(&writer);
        let payload = payload.clone();
        spawn_operation(move || store.append(INBOX, &payload))
    };
    assert_blocked(&append_rx, "flag 编辑期间跨实例 APPEND");

    gate.release();
    edit_rx
        .recv_timeout(WAIT)
        .expect("编辑应完成")
        .expect("set_flags 应成功");
    let stored = append_rx
        .recv_timeout(WAIT)
        .expect("APPEND 应完成")
        .expect("编辑结束后 APPEND 应成功");
    edit_handle.join().expect("编辑线程正常结束");
    append_handle.join().expect("APPEND 线程正常结束");

    let edited = editor
        .index()
        .message(
            editor
                .index()
                .mailbox_by_name(INBOX)
                .expect("索引")
                .expect("INBOX 存在")
                .id,
            seeded.uid,
        )
        .expect("查索引")
        .expect("预置邮件仍在");
    assert!(edited.flags.contains(Flags::SEEN), "flag 编辑必须生效");
    assert_readable_exactly_once(&writer, stored.uid, &payload, &[(INBOX, true)]);
    assert_eq!(index_count(&writer, INBOX), 2);
    assert_eq!(disk_count(&writer, INBOX), 2);
    let report = writer.calibrate(INBOX).expect("校准");
    assert!(
        !report.is_dirty(),
        "编辑 + APPEND 后校准不应有差异: {report:?}"
    );
}
