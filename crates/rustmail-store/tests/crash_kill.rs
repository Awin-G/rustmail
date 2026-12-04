//! kill -9 注入验收：子进程在 APPEND 过程中被 SIGKILL，重启后校准必须自愈。
//!
//! 覆盖 AGENTS.md §5.3「涉及存储的改动必须过崩溃安全测试（kill -9 注入）」。

#![cfg(unix)]

mod common;

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use rustmail_store::{FsyncPolicy, Store, StoreOptions};

const CHILD_ENV: &str = "RUSTMAIL_KILL9_DIR";
const CHILD_BATCHED_ENV: &str = "RUSTMAIL_KILL9_BATCHED_DIR";

/// 子进程模式：只由父测试通过 `--exact` 启动，正常情况下直接返回。
#[test]
fn child_worker_appends_until_killed() {
    let Ok(dir) = std::env::var(CHILD_ENV) else {
        return;
    };
    let store = Store::open(Path::new(&dir), "alice").expect("子进程打开 Store");
    for index in 0..100_000u32 {
        println!("KILL9-START {index}");
        std::io::stdout().flush().expect("flush stdout");
        store
            .append("INBOX", &common::payload(4096, (index % 251) as u8))
            .expect("子进程 APPEND");
    }
}

#[test]
fn kill9_mid_append_is_recovered_on_restart() {
    let dir = tempfile::tempdir().expect("临时目录");
    let exe = std::env::current_exe().expect("测试二进制路径");
    let mut child = Command::new(exe)
        .args([
            "--exact",
            "child_worker_appends_until_killed",
            "--nocapture",
        ])
        .env(CHILD_ENV, dir.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("启动子进程");
    let stdout = child.stdout.take().expect("子进程 stdout");
    let mut reader = BufReader::new(stdout);
    let mut started = 0usize;
    let mut line = String::new();
    while started < 3 {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        if line.contains("KILL9-START") {
            started += 1;
        }
    }
    assert_eq!(started, 3, "子进程应至少开始 3 次 APPEND");
    // SIGKILL：不给任何 Drop / flush / checkpoint 机会
    child.kill().expect("SIGKILL 子进程");
    let status = child.wait().expect("等待子进程");
    assert!(!status.success());
    drop(reader);

    // 父进程重新打开：WAL 恢复 + recover 校准
    let store = Store::open(dir.path(), "alice").expect("父进程重开 Store");
    let reports = store.recover().expect("崩溃后恢复");
    assert!(reports.iter().any(|(name, _)| name == "INBOX"));

    let inbox = store
        .index()
        .mailbox_by_name("INBOX")
        .unwrap()
        .expect("INBOX 索引行");
    let messages = store.index().messages(inbox.id).unwrap();
    let disk = common::scan_all(&store, "INBOX");
    assert!(
        disk.len() >= 2,
        "至少应有 2 封已完成落盘，实际 {}",
        disk.len()
    );
    assert_eq!(
        messages.len(),
        disk.len(),
        "kill -9 后索引与磁盘必须被校准到一致"
    );

    let disk_names: HashSet<&str> = disk.iter().map(|entry| entry.filename.as_str()).collect();
    let mut uids = HashSet::new();
    for message in &messages {
        assert!(
            disk_names.contains(message.filename.as_str()),
            "索引行 {} 在磁盘上不存在",
            message.filename
        );
        assert!(uids.insert(message.uid), "UID {} 重复", message.uid);
    }
    let report = store.calibrate("INBOX").expect("再次校准");
    assert!(!report.is_dirty(), "恢复后再次校准不应有差异: {report:?}");

    // 恢复后还能继续正常投递，UID 不回退
    let next = store
        .append("INBOX", &common::payload(16, 7))
        .expect("恢复后 APPEND");
    assert!(next.uid > messages.iter().map(|m| m.uid).max().unwrap_or(0));
}

// ---------------------------------------------------------------------------
// 组提交（`FsyncPolicy::Batched`）下的 kill -9：已 ack 的消息必须零丢失
// ---------------------------------------------------------------------------

/// 子进程模式（批量策略）：每封 ack 后把 `uid + 内容哈希` 打到 stdout。
#[test]
fn child_batched_worker_appends_until_killed() {
    let Ok(dir) = std::env::var(CHILD_BATCHED_ENV) else {
        return;
    };
    let options = StoreOptions {
        fsync_policy: FsyncPolicy::batched(),
        ..StoreOptions::default()
    };
    let store = Store::open_with(Path::new(&dir), "alice", options).expect("子进程打开 Store");
    for index in 0..100_000u32 {
        let payload = common::payload(1024, (index % 251) as u8);
        let stored = store.append("INBOX", &payload).expect("子进程 APPEND");
        println!("KILL9-ACKED {} {}", stored.uid, common::fnv1a(&payload));
        std::io::stdout().flush().expect("flush stdout");
    }
}

#[test]
fn batched_acked_messages_survive_kill9() {
    let dir = tempfile::tempdir().expect("临时目录");
    let exe = std::env::current_exe().expect("测试二进制路径");
    let mut child = Command::new(exe)
        .args([
            "--exact",
            "child_batched_worker_appends_until_killed",
            "--nocapture",
        ])
        .env(CHILD_BATCHED_ENV, dir.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("启动子进程");
    let stdout = child.stdout.take().expect("子进程 stdout");
    let mut reader = BufReader::new(stdout);
    let mut acked: Vec<(u32, u64)> = Vec::new();
    let mut line = String::new();
    while acked.len() < 8 {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let Some(rest) = line.trim().strip_prefix("KILL9-ACKED ") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let uid: u32 = parts.next().expect("uid").parse().expect("uid 数字");
        let hash: u64 = parts.next().expect("hash").parse().expect("hash 数字");
        acked.push((uid, hash));
    }
    assert!(
        acked.len() >= 8,
        "子进程应至少 ack 8 封，实际 {}",
        acked.len()
    );
    // SIGKILL：不给任何 Drop / flush / tmp reaper 机会（可能正卡在组提交 fsync 里）。
    child.kill().expect("SIGKILL 子进程");
    let status = child.wait().expect("等待子进程");
    assert!(!status.success());
    drop(reader);

    let store = Store::open(dir.path(), "alice").expect("父进程重开 Store");
    let reports = store.recover().expect("崩溃后恢复");
    assert!(reports.iter().any(|(name, _)| name == "INBOX"));

    // 语义红线：客户端收到 ack（含批量策略的目录 fsync 完成后）的邮件必须一封不少、内容完整。
    for (uid, hash) in &acked {
        let path = store
            .message_path("INBOX", *uid)
            .expect("查路径")
            .unwrap_or_else(|| panic!("已 ack 的 UID {uid} 在 kill -9 后丢失"));
        let bytes = std::fs::read(&path).expect("读文件");
        assert_eq!(
            common::fnv1a(&bytes),
            *hash,
            "已 ack 的 UID {uid} 内容被截断或改写"
        );
    }

    let inbox = store
        .index()
        .mailbox_by_name("INBOX")
        .expect("索引可用")
        .expect("INBOX 索引行");
    let messages = store.index().messages(inbox.id).expect("读索引");
    let disk = common::scan_all(&store, "INBOX");
    assert_eq!(
        messages.len(),
        disk.len(),
        "kill -9 后索引与磁盘必须被校准到一致"
    );
    // 恢复后还能继续正常投递，UID 不回退。
    let next = store
        .append("INBOX", &common::payload(64, 9))
        .expect("恢复后 APPEND");
    assert!(
        next.uid > acked.iter().map(|(uid, _)| *uid).max().unwrap_or(0),
        "恢复后 UID 必须继续增长"
    );
}
