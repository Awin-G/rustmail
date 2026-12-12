//! APPEND 三段式写路径的并发与回归验收（正确性红线的主干见 `tests/append_pipeline.rs`）。
//!
//! 覆盖：
//!
//! 1. 并发 APPEND 全部成功、UID 唯一连续（`Always` / `Batched` 两种策略）；
//! 2. 并发 APPEND 与并发 STORE / EXPUNGE 混跑后索引与磁盘一致；
//! 3. 并发 RENAME 邮箱时 APPEND 要么成功要么干净失败，不产生索引/磁盘错配；
//! 4. 单线程顺序 APPEND 回归（UID 单调、内容完整、fsync 计数不变）；
//! 5. `Batched` 在锁外仍然合并目录 fsync（组提交没有因为缩小临界区而失效）；
//! 6. 流式 APPEND 的 64 KiB 内存上限与并发正确性。

mod append_common;

use append_common::*;
use rustmail_store::StoreError;

// ---------------------------------------------------------------------------
// 2. 并发正确性（两种策略）
// ---------------------------------------------------------------------------

#[test]
fn concurrent_appends_unique_uids_always() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    assert_concurrent_state(&store, 16);
}

#[test]
fn concurrent_appends_unique_uids_batched() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Batched {
                max_batch: 16,
                max_delay: Duration::from_millis(20),
            },
            None,
        ),
    );
    assert_concurrent_state(&store, 16);
}

// ---------------------------------------------------------------------------
// 6. 并发 APPEND + STORE / EXPUNGE
// ---------------------------------------------------------------------------

#[test]
fn concurrent_append_store_expunge_keep_mailbox_consistent() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Batched {
                max_batch: 16,
                max_delay: Duration::from_millis(10),
            },
            None,
        ),
    );
    for index in 0..40u8 {
        store
            .append(INBOX, &common::payload(128, index))
            .expect("预置");
    }
    let mut handles = Vec::new();
    for worker in 0..6u8 {
        let store = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            for index in 0..15u8 {
                store
                    .append(
                        INBOX,
                        &common::payload(64, worker.wrapping_mul(17).wrapping_add(index)),
                    )
                    .expect("并发 APPEND 必须成功");
            }
        }));
    }
    for worker in 0..3u8 {
        let store = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            for round in 0..20u32 {
                let uid = (round % 20) + 1;
                let flags = if (worker + round as u8).is_multiple_of(2) {
                    Flags::SEEN
                } else {
                    Flags::FLAGGED
                };
                // 可能已被 EXPUNGE：MessageNotFound 属于预期竞态。
                let _ = store.set_flags(INBOX, uid, flags);
            }
        }));
    }
    for worker in 0..2u32 {
        let store = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            let uids: Vec<u32> = if worker == 0 {
                (21..=30).collect()
            } else {
                (31..=40).collect()
            };
            store.expunge(INBOX, &uids).expect("EXPUNGE 成功");
        }));
    }
    for handle in handles {
        handle.join().expect("工作线程正常结束");
    }

    let meta = store
        .index()
        .mailbox_by_name(INBOX)
        .expect("索引")
        .expect("INBOX");
    let messages = store.index().messages(meta.id).expect("读索引");
    assert_eq!(
        messages.len(),
        40 + 6 * 15 - 20,
        "预置 40 封 + 6×15 并发 APPEND - 2×10 EXPUNGE"
    );
    assert_eq!(
        disk_count(&store, INBOX),
        messages.len(),
        "索引与磁盘必须一致"
    );
    let mut uids: Vec<u32> = messages.iter().map(|message| message.uid).collect();
    let before = uids.len();
    uids.sort_unstable();
    uids.dedup();
    assert_eq!(uids.len(), before, "UID 不得重复");
    for message in &messages {
        assert!(
            store
                .message_path(INBOX, message.uid)
                .expect("查路径")
                .is_some(),
            "索引行 UID {} 在磁盘上找不到",
            message.uid
        );
    }
    let report = store.calibrate(INBOX).expect("校准");
    assert!(!report.is_dirty(), "并发混跑后校准不应有差异: {report:?}");
}

// ---------------------------------------------------------------------------
// 7. 并发 RENAME 邮箱
// ---------------------------------------------------------------------------

#[test]
fn append_during_mailbox_rename_stays_consistent() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for worker in 0..4u8 {
        let store = Arc::clone(&store);
        let stop = Arc::clone(&stop);
        handles.push(std::thread::spawn(move || {
            let mut acked: Vec<(u32, u64)> = Vec::new();
            let mut missing = 0usize;
            let mut unexpected: Option<String> = None;
            let mut index = 0u8;
            while !stop.load(Ordering::Relaxed) || index < 10 {
                index = index.wrapping_add(1);
                let bytes = common::payload(128, worker.wrapping_add(index));
                match store.append("Sent", &bytes) {
                    Ok(stored) => acked.push((stored.uid, common::fnv1a(&bytes))),
                    Err(error) => {
                        // 改名期间**唯一**允许的失败：提交那一刻 "Sent" 这个名字不存在
                        // （改名进行中，客户端重试即可）。不能是路径撕裂的 I/O 错误——
                        // 改动前 A 段按索引里的旧名字建 tmp 文件，会撞上已搬走的目录报
                        // `ENOENT`，改名期间几百次 APPEND 全部失败（本用例即触发点）。
                        if !matches!(error, StoreError::MailboxNotFound(_)) {
                            unexpected.get_or_insert(error.to_string());
                        }
                        missing += 1;
                    }
                }
                if index >= 60 {
                    break;
                }
            }
            (acked, missing, unexpected)
        }));
    }
    let renamer = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || {
            for _ in 0..15 {
                let _ = store.rename_mailbox("Sent", "Archived");
                let _ = store.rename_mailbox("Archived", "Sent");
            }
        })
    };
    renamer.join().expect("改名线程正常结束");
    stop.store(true, Ordering::Relaxed);
    let mut acked: Vec<(u32, u64)> = Vec::new();
    let mut missing = 0usize;
    let mut unexpected: Vec<String> = Vec::new();
    for handle in handles {
        let (worker_acked, worker_missing, worker_unexpected) =
            handle.join().expect("APPEND 线程正常结束");
        acked.extend(worker_acked);
        missing += worker_missing;
        unexpected.extend(worker_unexpected);
    }
    assert!(
        unexpected.is_empty(),
        "并发改名期间 APPEND 只允许以「名字此刻不存在」这种可重试的明确错误失败: {unexpected:?}"
    );
    // 断言「不能一封都不成功」——改动前 B 段按名字解析，改名后名字失效，导致并发
    // APPEND 全部失败（回归特征）。具体成功多少封取决于调度与机器快慢（CI 上 4 个
    // worker 可能整段落在改名窗口内），所以这里只要求 acked > 0，不设固定下限。
    assert!(
        !acked.is_empty(),
        "并发改名期间应至少成功 ack 一部分 APPEND（acked=0, missing={missing}）"
    );
    // 收尾：把邮箱名恢复成 Sent（改名线程最后一次可能停在 Archived）。
    if store
        .index()
        .mailbox_by_name("Sent")
        .expect("索引")
        .is_none()
    {
        let _ = store.rename_mailbox("Archived", "Sent");
    }
    // 改名结束后 "Sent" 必须恢复可用，且能继续正常 APPEND —— 与调度无关的确定性断言，
    // 防止「并发期间侥幸成功、事后状态坏掉」被漏掉。
    for i in 0..20u8 {
        let bytes = common::payload(128, 200u8.wrapping_add(i));
        store
            .append("Sent", &bytes)
            .unwrap_or_else(|e| panic!("改名结束后 APPEND 必须成功: {e}"));
    }
    let reports = store.recover().expect("恢复");
    assert!(
        reports.iter().all(|(_, report)| !report.is_dirty()),
        "并发改名后校准不应有差异: {reports:?}"
    );
    // ack 即持久化：改名竞态下返回成功的每一封都必须仍可定位且内容完整。
    for (uid, hash) in &acked {
        let path = store
            .message_path("Sent", *uid)
            .expect("查路径")
            .unwrap_or_else(|| panic!("已 ack 的 UID {uid} 在并发改名后丢失"));
        assert_eq!(
            common::fnv1a(&fs::read(&path).expect("读文件")),
            *hash,
            "已 ack 的 UID {uid} 内容被截断或改写"
        );
    }
    for mailbox in ["Sent", "Archived"] {
        if store
            .index()
            .mailbox_by_name(mailbox)
            .expect("索引")
            .is_none()
        {
            continue;
        }
        assert_eq!(
            index_count(&store, mailbox),
            disk_count(&store, mailbox),
            "邮箱 {mailbox} 索引与磁盘必须一致"
        );
    }
}

// ---------------------------------------------------------------------------
// 8. 单线程回归 + 策略计数 + 组提交仍然生效
// ---------------------------------------------------------------------------

#[test]
fn single_thread_append_regression_both_policies() {
    for policy in [FsyncPolicy::Always, FsyncPolicy::batched()] {
        let dir = tempfile::tempdir().expect("临时目录");
        let ops = Arc::new(CountingFsync::default());
        let store = open(
            dir.path(),
            options(policy, Some(Arc::clone(&ops) as Arc<dyn FsyncOps>)),
        );
        let mut total = 0u64;
        for index in 0..30u8 {
            let bytes = common::payload(256, index);
            let stored = store.append(INBOX, &bytes).expect("顺序 APPEND 成功");
            assert_eq!(
                stored.uid,
                u32::from(index) + 1,
                "{policy:?}: UID 必须顺序递增"
            );
            total += bytes.len() as u64;
            let path = store
                .message_path(INBOX, stored.uid)
                .expect("查路径")
                .expect("文件存在");
            assert_eq!(
                fs::read(path).expect("读文件"),
                bytes,
                "{policy:?}: 内容完整"
            );
        }
        let metrics = store.metrics();
        assert_eq!(metrics.appends, 30, "{policy:?}");
        assert_eq!(
            metrics.file_syncs, 30,
            "{policy:?}: 文件 fsync 逐封一次，不合并"
        );
        assert_eq!(
            metrics.dir_syncs, 30,
            "{policy:?}: 顺序 APPEND 每封一次目录 fsync"
        );
        if policy.is_batched() {
            assert!(
                metrics.group_commits >= 1,
                "{policy:?}: 单封也走一次批次 flush"
            );
        } else {
            assert_eq!(metrics.group_commits, 0, "{policy:?}: Always 不走组提交");
        }
        assert_eq!(store.quota_snapshot().usage, total, "{policy:?}: 配额记账");
        assert_eq!(ops.file_syncs.load(Ordering::SeqCst), 30);
        let report = store.calibrate(INBOX).expect("校准");
        assert!(!report.is_dirty(), "{policy:?}: {report:?}");
    }
}

#[test]
fn batched_group_commit_still_merges_dir_fsync_after_lock_shrink() {
    let dir = tempfile::tempdir().expect("临时目录");
    let ops = Arc::new(CountingFsync::default());
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Batched {
                max_batch: 16,
                max_delay: Duration::from_millis(100),
            },
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    for (index, result) in append_threads(&store, 16, INBOX, 512)
        .into_iter()
        .enumerate()
    {
        result.unwrap_or_else(|error| panic!("第 {index} 个并发 APPEND 失败: {error}"));
    }
    let metrics = store.metrics();
    assert_eq!(metrics.appends, 16);
    assert!(
        metrics.dir_syncs < 16,
        "缩小临界区后组提交仍必须合并目录 fsync: dir_syncs={}",
        metrics.dir_syncs
    );
    assert!(
        metrics.group_commits >= 1,
        "至少一次批次 flush: {}",
        metrics.group_commits
    );
    assert_eq!(metrics.file_syncs, 16, "文件 fsync 不合并");
    assert_eq!(index_count(&store, INBOX), 16);
}

// ---------------------------------------------------------------------------
// 9. 流式 A 段：内存上限不变
// ---------------------------------------------------------------------------

#[test]
fn streaming_append_keeps_fixed_buffer_and_is_durable() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let payload = common::payload(1024 * 1024, 3);
    let (reader, max_buffer) = common::TrackingReader::new(payload.clone());
    let stored = store
        .append_from_reader(INBOX, reader, Flags::empty(), 1_700_000_000)
        .expect("流式 APPEND 成功");
    assert_eq!(stored.size, payload.len() as u64);
    assert!(
        max_buffer.load(Ordering::Relaxed) <= STREAM_CHUNK_BYTES,
        "流式写盘缓冲区不得随邮件大小增长: {}",
        max_buffer.load(Ordering::Relaxed)
    );
    let path = store
        .message_path(INBOX, stored.uid)
        .expect("查路径")
        .expect("文件");
    assert_eq!(
        common::fnv1a(&fs::read(path).expect("读文件")),
        common::fnv1a(&payload)
    );
    let report = store.calibrate(INBOX).expect("校准");
    assert!(!report.is_dirty(), "{report:?}");
}

#[test]
fn concurrent_streaming_appends_all_succeed() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Batched {
                max_batch: 8,
                max_delay: Duration::from_millis(20),
            },
            None,
        ),
    );
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8u32)
        .map(|index| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let payload = common::payload(256 * 1024, (index % 251) as u8);
                let reader = io::Cursor::new(payload.clone());
                barrier.wait();
                let stored = store
                    .append_from_reader(INBOX, reader, Flags::empty(), 0)
                    .expect("并发流式 APPEND 成功");
                let hash = common::fnv1a(&payload);
                (stored.uid, hash, stored.filename)
            })
        })
        .collect();
    let mut uids = Vec::new();
    for handle in handles {
        let (uid, hash, filename) = handle.join().expect("线程正常结束");
        uids.push(uid);
        let paths = store.mailbox_paths(INBOX).expect("路径");
        let on_disk = fs::read(paths.new.join(filename)).expect("文件可读");
        assert_eq!(common::fnv1a(&on_disk), hash, "流式并发写入不得串写");
    }
    uids.sort_unstable();
    uids.dedup();
    assert_eq!(uids.len(), 8, "UID 不得重复");
    let report = store.calibrate(INBOX).expect("校准");
    assert!(!report.is_dirty(), "{report:?}");
}

#[test]
fn batch_multi_append_uids_and_flags_are_preserved() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let requests: Vec<AppendRequest> = (0..5)
        .map(|index| AppendRequest {
            bytes: common::payload(200 + index, index as u8),
            flags: Flags::from_bits_truncate(flags_for(index)),
            internaldate: 1_700_000_000 + index as i64,
        })
        .collect();
    let stored = store
        .append_batch(INBOX, &requests)
        .expect("MULTIAPPEND 成功");
    assert_eq!(stored.len(), 5);
    let uids: Vec<u32> = stored.iter().map(|message| message.uid).collect();
    assert_eq!(uids, (1..=5).collect::<Vec<_>>(), "整批 UID 连续");
    let meta = store
        .index()
        .mailbox_by_name(INBOX)
        .expect("索引")
        .expect("INBOX");
    for (index, message) in stored.iter().enumerate() {
        let on_disk = store
            .message_path(INBOX, message.uid)
            .expect("路径")
            .expect("文件");
        assert_eq!(fs::read(on_disk).expect("读文件"), requests[index].bytes);
        let meta_row = store
            .index()
            .message(meta.id, message.uid)
            .expect("查询")
            .expect("行");
        assert_eq!(meta_row.flags, requests[index].flags);
        assert_eq!(meta_row.internaldate, requests[index].internaldate);
    }
    let report = store.calibrate(INBOX).expect("校准");
    assert!(!report.is_dirty(), "{report:?}");
}

fn flags_for(index: usize) -> u32 {
    // 只使用系统 flag 位：SEEN=1、ANSWERED=2、FLAGGED=4、DELETED=8、DRAFT=16。
    match index % 5 {
        0 => 0,
        1 => 1,
        2 => 2 | 4,
        3 => 8,
        _ => 16,
    }
}

#[test]
fn quota_exceeded_fails_before_writing_tmp() {
    let dir = tempfile::tempdir().expect("临时目录");
    let options = StoreOptions {
        quota_limit: 1024,
        ..StoreOptions::default()
    };
    let store = open(dir.path(), options);
    store
        .append(INBOX, &common::payload(900, 1))
        .expect("首封在配额内");
    let error = store
        .append(INBOX, &common::payload(900, 2))
        .expect_err("超配额必须报错");
    assert!(error.is_over_quota(), "{error}");
    assert_eq!(tmp_count(&store, INBOX), 0, "A 段前置软校验应拦住写盘");
    assert_eq!(disk_count(&store, INBOX), 1);
    assert_eq!(index_count(&store, INBOX), 1);
    assert_eq!(store.quota_snapshot().usage, 900);
}

#[test]
fn store_exposes_stream_chunk_constant_for_protocol_layer() {
    // 协议层按该常量决定单次搬运上限；改小时这里会提醒同步文档。
    assert_eq!(STREAM_CHUNK_BYTES, 64 * 1024);
}
