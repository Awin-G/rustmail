//! Maildir 布局、文件名规范、fsync 路径与 tmp reaper 的验收测试。

mod common;

use std::fs;
use std::time::{Duration, SystemTime};

use rustmail_store::{
    Flags, MaildirDir, STREAM_CHUNK_BYTES, Store, ensure_mailbox, parse_filename,
};

fn mode(path: &std::path::Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).expect("stat").permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0o700
    }
}

#[test]
fn creates_0700_layout_with_default_mailboxes() {
    let (dir, store) = common::temp_store();
    let user_dir = dir.path().join("alice");
    let maildir = user_dir.join("Maildir");
    for path in [
        user_dir.clone(),
        maildir.clone(),
        maildir.join("cur"),
        maildir.join("new"),
        maildir.join("tmp"),
        user_dir.join(".rustmail"),
    ] {
        assert!(path.is_dir(), "目录应存在: {}", path.display());
        assert_eq!(mode(&path), 0o700, "目录权限应为 0700: {}", path.display());
    }
    assert_eq!(mode(&user_dir.join(".rustmail/index.db")), 0o600);

    let names = store.layout().list_names().unwrap();
    for expected in ["INBOX", "Sent", "Drafts", "Trash", "Junk", "Archive"] {
        assert!(
            names.contains(&expected.to_string()),
            "缺少默认邮箱 {expected}: {names:?}"
        );
    }
    let sent = store.index().mailbox_by_name("Sent").unwrap().unwrap();
    assert_eq!(sent.special_use.as_deref(), Some("\\Sent"));
    assert_eq!(store.index().mailboxes().unwrap().len(), 6);
}

#[test]
fn ensure_mailbox_free_function_creates_nested_0700() {
    let dir = tempfile::tempdir().unwrap();
    let root = ensure_mailbox(dir.path(), "bob", "Foo/Bar").unwrap();
    assert_eq!(root, dir.path().join("bob/Maildir/.Foo.Bar"));
    for sub in ["", "cur", "new", "tmp"] {
        let path = if sub.is_empty() {
            root.clone()
        } else {
            root.join(sub)
        };
        assert_eq!(mode(&path), 0o700, "{} 应为 0700", path.display());
    }
    // INBOX 映射到 Maildir 根
    let inbox = ensure_mailbox(dir.path(), "bob", "INBOX").unwrap();
    assert_eq!(inbox, dir.path().join("bob/Maildir"));
}

#[test]
fn rejects_path_traversal_and_bad_names() {
    let (dir, store) = common::temp_store();
    for bad in ["../evil", "a.b", "a:b", ".hidden", "a//b", "a/"] {
        assert!(
            store.create_mailbox(bad, None).is_err(),
            "create_mailbox({bad:?}) 应被拒绝"
        );
    }
    for bad_user in ["../etc", "a/b", ".hidden", ""] {
        assert!(
            Store::open(dir.path(), bad_user).is_err(),
            "用户 {bad_user:?} 应被拒绝"
        );
    }
}

#[test]
fn append_filename_matches_spec_and_claim_moves_to_cur() {
    let (_dir, store) = common::temp_store();
    let stored = store.append("INBOX", &common::payload(310, 7)).unwrap();
    assert_eq!(stored.uid, 1);
    assert_eq!(stored.size, 310);

    // new/ 中：规范文件名、带 ,S=310、无 :2, info
    let new_entries = common::scan_all(&store, "INBOX");
    assert_eq!(new_entries.len(), 1);
    let entry = &new_entries[0];
    assert_eq!(entry.dir, MaildirDir::New);
    assert_eq!(entry.filename, stored.filename);
    assert!(
        entry.filename.starts_with("1."),
        "UID 必须做前缀: {}",
        entry.filename
    );
    assert!(
        entry.filename.contains(",S=310"),
        "文件名应含物理大小: {}",
        entry.filename
    );
    assert!(
        !entry.filename.contains(":2,"),
        "new/ 不应带 info: {}",
        entry.filename
    );
    let parsed = parse_filename(&entry.filename);
    assert_eq!(parsed.canonical_uid(), Some(1));
    assert_eq!(parsed.size, Some(310));

    // tmp/ 已清空
    let tmp = store.mailbox_paths("INBOX").unwrap().tmp;
    assert_eq!(fs::read_dir(tmp).unwrap().count(), 0);

    // SELECT/EXAMINE 认领后：cur/ 中，文件名带 :2,
    let selected = store.open_selected("INBOX").unwrap();
    assert_eq!(selected.recent_uids, vec![1]);
    assert_eq!(selected.uids, vec![1]);
    let paths = store.mailbox_paths("INBOX").unwrap();
    let cur_entries: Vec<_> = common::scan_all(&store, "INBOX")
        .into_iter()
        .filter(|entry| entry.dir == MaildirDir::Cur)
        .collect();
    assert_eq!(cur_entries.len(), 1);
    assert!(
        cur_entries[0].filename.ends_with(":2,"),
        "cur 文件应带 info: {}",
        cur_entries[0].filename
    );
    let message = store.index().message(selected.meta.id, 1).unwrap().unwrap();
    assert_eq!(cur_entries[0].filename, message.filename);
    assert!(paths.cur.join(&cur_entries[0].filename).is_file());
    assert_eq!(parse_filename(&cur_entries[0].filename).size, Some(310));
}

#[test]
fn fsync_happens_on_write_path() {
    let (_dir, store) = common::temp_store();
    for index in 0..3 {
        store
            .append("INBOX", &common::payload(64 + index, index as u8))
            .unwrap();
    }
    let metrics = store.metrics();
    assert_eq!(metrics.appends, 3);
    assert_eq!(metrics.file_syncs, 3, "每封都必须 fsync 文件");
    assert!(metrics.dir_syncs >= 3, "rename 后必须 fsync 目录");
    assert_eq!(common::disk_count(&store, "INBOX"), 3);
}

#[test]
fn tmp_reaper_removes_only_stale_files() {
    let (_dir, store) = common::temp_store();
    let tmp = store.mailbox_paths("INBOX").unwrap().tmp;
    let stale = tmp.join("stale.tmp");
    let fresh = tmp.join("fresh.tmp");
    fs::write(&stale, b"partial").unwrap();
    fs::write(&fresh, b"partial").unwrap();
    let old = SystemTime::now() - Duration::from_secs(48 * 3600);
    fs::File::options()
        .write(true)
        .open(&stale)
        .unwrap()
        .set_modified(old)
        .unwrap();

    let reaped = store.reap_tmp().unwrap();
    assert_eq!(reaped, 1);
    assert!(!stale.exists(), "过期残文件应被清理");
    assert!(fresh.exists(), "新残文件应保留");
}

#[test]
fn streaming_append_buffer_stays_below_one_mib_for_1000_messages() {
    let (_dir, store) = common::temp_store();
    let mut global_max = 0usize;
    for index in 0..1000u32 {
        let data = common::payload(2048 + (index as usize % 97), (index % 251) as u8);
        let (reader, max_buffer) = common::TrackingReader::new(data);
        store
            .append_from_reader(
                "INBOX",
                reader,
                Flags::empty(),
                1_700_000_000 + i64::from(index),
            )
            .unwrap();
        global_max = global_max.max(max_buffer.load(std::sync::atomic::Ordering::Relaxed));
    }
    assert!(
        global_max <= STREAM_CHUNK_BYTES,
        "单次读取缓冲 {global_max} 超过流式块大小 {STREAM_CHUNK_BYTES}"
    );
    assert!(
        global_max < 1024 * 1024,
        "单次读取缓冲必须 < 1 MiB，实际 {global_max}"
    );
    assert_eq!(common::disk_count(&store, "INBOX"), 1000);
    let inbox_id = store.index().mailbox_by_name("INBOX").unwrap().unwrap().id;
    assert_eq!(
        store.index().message_count(inbox_id).unwrap(),
        1000,
        "索引应有 1000 封"
    );
    let report = store.calibrate("INBOX").unwrap();
    assert!(
        !report.is_dirty(),
        "1000 封落盘后校准不应有差异: {report:?}"
    );
    // 文件大小从索引复核
    let inbox = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    let messages = store.index().messages(inbox.id).unwrap();
    assert_eq!(messages.len(), 1000);
    assert!(messages.iter().all(|message| message.size >= 2048));
}

#[test]
fn maildir_scan_is_streamed_in_batches() {
    use rustmail_store::SCAN_BATCH;

    let (_dir, store) = common::temp_store();
    for index in 0..600u32 {
        store
            .append("INBOX", &common::payload(4, (index % 251) as u8))
            .unwrap();
    }
    let mut batch_sizes = Vec::new();
    let total = store
        .layout()
        .scan_batched("INBOX", |batch| {
            batch_sizes.push(batch.len());
            Ok(())
        })
        .unwrap();
    assert_eq!(total, 600);
    assert_eq!(batch_sizes.iter().sum::<usize>(), 600);
    assert!(
        batch_sizes.iter().all(|size| *size <= SCAN_BATCH),
        "扫描批大小不得超过 {SCAN_BATCH}: {batch_sizes:?}"
    );
    assert!(batch_sizes.len() >= 2, "600 封邮件应至少分两批返回");
}

#[test]
fn scan_batched_since_filters_by_mtime() {
    let (_dir, store) = common::temp_store();
    for index in 0..3u32 {
        store
            .append_with(
                "INBOX",
                &common::payload(8, index as u8),
                Flags::empty(),
                1_700_000_000,
                None,
            )
            .unwrap();
    }
    let since_old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_699_999_999);
    let mut old_count = 0usize;
    store
        .layout()
        .scan_batched_since("INBOX", Some(since_old), |batch| {
            old_count += batch.len();
            Ok(())
        })
        .unwrap();
    assert_eq!(old_count, 3, "早于 since 的文件应被增量扫描包含");

    let since_future = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    let mut future_count = 0usize;
    store
        .layout()
        .scan_batched_since("INBOX", Some(since_future), |batch| {
            future_count += batch.len();
            Ok(())
        })
        .unwrap();
    assert_eq!(future_count, 0, "mtime 增量扫描应跳过未变化文件");
}
