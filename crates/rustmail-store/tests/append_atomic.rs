//! UID 分配与消息插入合并为**单事务**后的原子性验收（`docs/architecture/storage.md` §5）。
//!
//! 旧实现 B 段是「先提交 `allocate_uid`（独立事务）→ `rename` → 再提交 `insert_message`」，
//! 两个事务之间存在「`uidnext` 已前进、索引行还不可见」的窗口：并发读者会看到
//! `uidnext = N + 1` 却查不到 UID `N`（IMAP 会话层曾因此漏推新邮件，靠"水位只推进到
//! 已观察最大 UID + 1"兜底）。现在分配 + 插入 + 配额记账在**同一个 `BEGIN IMMEDIATE`**
//! 事务里提交，读者要么看不到该 UID、要么看到完整行。
//!
//! 覆盖：
//!
//! 1. 并发 APPEND 期间读侧持续探测 `uidnext` 与 `messages_in_range`，断言「无空洞、
//!    无半个 UID、可见行指向的文件已落盘」（`Always` / `Batched` 两种策略）；
//! 2. 32 并发下 UID 唯一且连续；
//! 3. MULTIAPPEND 整批原子可见（读者看不到"区间只前进了一半"）；
//! 4. 失败回滚：rename / 索引事务 / 目录 fsync / 批量索引失败都不得留下半截状态，
//!    已分配的 UID 被烧成空洞（不复用）；
//! 5. 与 `recover()` 校准、重开 Store 的交互；
//! 6. 崩溃残留文件（`rename` 后、`COMMIT` 前被杀）不会顶替已 ack 邮件的 UID；
//! 7. 单线程回归：UID 连续、内容完整、fsync 计数不变。

mod append_common;

use append_common::*;

use std::collections::HashSet;

// ---------------------------------------------------------------------------
// 读侧一致性探测
// ---------------------------------------------------------------------------

fn inbox_meta(store: &Store) -> rustmail_store::MailboxMeta {
    store
        .index()
        .mailbox_by_name(INBOX)
        .expect("读索引")
        .expect("INBOX 索引行")
}

/// 读侧一次一致性探测：**只读**，可在任意时刻与写线程并发调用。
///
/// 断言顺序是「先读 `uidnext`、再读行」，因此 Rows 的快照一定不早于 `uidnext` 的快照：
/// 对纯追加场景，`[1, uidnext)` 的每一封都必须已经可见。旧实现（两个事务）在
/// 「分配已提交、插入未提交」的窗口里会让这条断言失败。
fn probe_consistent(store: &Store, check_files: bool) -> Result<(), String> {
    let meta = inbox_meta(store);
    let uidnext = meta.uidnext;
    let rows = store
        .index()
        .messages_in_range(meta.id, 1, u32::MAX)
        .map_err(|error| error.to_string())?;
    for pair in rows.windows(2) {
        if pair[0].uid >= pair[1].uid {
            return Err(format!(
                "UID 顺序异常/重复: {} >= {}",
                pair[0].uid, pair[1].uid
            ));
        }
    }
    let present: HashSet<u32> = rows.iter().map(|row| row.uid).collect();
    for uid in 1..uidnext {
        if !present.contains(&uid) {
            return Err(format!(
                "UID {uid} 不可见但 uidnext 已推进到 {uidnext}（半个 UID 泄露；可见最大 UID={:?}）",
                rows.last().map(|row| row.uid)
            ));
        }
    }
    if check_files {
        for row in [rows.first(), rows.last()].into_iter().flatten() {
            match store
                .message_path(INBOX, row.uid)
                .map_err(|error| error.to_string())?
            {
                Some(path) if path.is_file() => {}
                other => {
                    return Err(format!(
                        "UID {} 的索引行可见但文件不可见: {other:?}",
                        row.uid
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Drop 时通知读线程退出（写线程 panic 时也不会把读线程留在忙等里）。
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// 并发写 + 单读线程持续探测，返回全部成功 APPEND 的 UID。
fn run_concurrent_probed(
    store: &Arc<Store>,
    writers: usize,
    per_writer: usize,
    check_files: bool,
) -> Vec<u32> {
    let stop = Arc::new(AtomicBool::new(false));
    let guard = StopOnDrop(Arc::clone(&stop));
    let reader = {
        let store = Arc::clone(store);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(120);
            let mut probes = 0usize;
            loop {
                probe_consistent(&store, check_files)
                    .unwrap_or_else(|error| panic!("读侧看到不一致状态: {error}"));
                probes += 1;
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "并发探测超时（写线程未在 120s 内结束）"
                );
            }
            probes
        })
    };
    let barrier = Arc::new(Barrier::new(writers));
    let handles: Vec<_> = (0..writers)
        .map(|worker| {
            let store = Arc::clone(store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let mut uids = Vec::with_capacity(per_writer);
                for index in 0..per_writer {
                    let seed = (worker.wrapping_mul(31).wrapping_add(index) % 251) as u8;
                    let stored = store
                        .append(INBOX, &common::payload(1024, seed))
                        .expect("并发 APPEND 必须成功");
                    uids.push(stored.uid);
                }
                uids
            })
        })
        .collect();
    let mut uids = Vec::with_capacity(writers * per_writer);
    for handle in handles {
        uids.extend(handle.join().expect("写线程正常结束"));
    }
    stop.store(true, Ordering::Relaxed);
    let probes = reader.join().expect("读线程正常结束");
    assert!(probes > 0, "读线程至少要完成一次探测");
    drop(guard);
    uids
}

fn assert_contiguous(mut uids: Vec<u32>, expected: usize) {
    uids.sort_unstable();
    assert_eq!(
        uids,
        (1..=expected as u32).collect::<Vec<_>>(),
        "UID 必须唯一且连续（不能有空洞/复用）"
    );
}

// ---------------------------------------------------------------------------
// 1. 并发 APPEND：读侧看不到半个 UID（两种策略）
// ---------------------------------------------------------------------------

#[test]
fn concurrent_appends_never_expose_half_committed_uid_always() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let uids = run_concurrent_probed(&store, 12, 40, false);
    assert_contiguous(uids, 12 * 40);
    let meta = inbox_meta(&store);
    assert_eq!(meta.uidnext, 12 * 40 + 1, "uidnext 必须等于封数 + 1");
}

#[test]
fn concurrent_appends_never_expose_half_committed_uid_batched() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Batched {
                max_batch: 16,
                max_delay: Duration::from_millis(5),
            },
            None,
        ),
    );
    let uids = run_concurrent_probed(&store, 12, 40, false);
    assert_contiguous(uids, 12 * 40);
    let meta = inbox_meta(&store);
    assert_eq!(meta.uidnext, 12 * 40 + 1);
}

// ---------------------------------------------------------------------------
// 2. 「完整行」：可见的索引行必须指向已落盘文件（rename 先于 COMMIT）
// ---------------------------------------------------------------------------

#[test]
fn concurrent_readers_see_only_complete_rows_always() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let uids = run_concurrent_probed(&store, 8, 30, true);
    assert_contiguous(uids, 8 * 30);
    assert_eq!(
        disk_count(&store, INBOX),
        8 * 30,
        "磁盘文件数必须与索引一致"
    );
}

#[test]
fn concurrent_readers_see_only_complete_rows_batched() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Batched {
                max_batch: 8,
                max_delay: Duration::from_millis(10),
            },
            None,
        ),
    );
    let uids = run_concurrent_probed(&store, 8, 30, true);
    assert_contiguous(uids, 8 * 30);
    assert_eq!(disk_count(&store, INBOX), 8 * 30);
}

// ---------------------------------------------------------------------------
// 3. 高并发：UID 连续唯一（32 线程）
// ---------------------------------------------------------------------------

#[test]
fn thirty_two_concurrent_appends_yield_contiguous_uids_always() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let results = append_threads_count(&store, 32, 8);
    for (index, result) in results.into_iter().enumerate() {
        result.unwrap_or_else(|error| panic!("第 {index} 个并发 APPEND 失败: {error}"));
    }
    let mut uids: Vec<u32> = store.index().uids(inbox_meta(&store).id).expect("读 UID");
    assert_contiguous(uids.clone(), 32 * 8);
    uids.sort_unstable();
    assert_eq!(&uids[uids.len() - 1] + 1, inbox_meta(&store).uidnext);
}

/// 每个线程连续追加 `per_thread` 封（比 [`append_threads`] 更密集地压 B 段事务）。
fn append_threads_count(
    store: &Arc<Store>,
    threads: usize,
    per_thread: usize,
) -> Vec<rustmail_store::Result<StoredMessage>> {
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|worker| {
            let store = Arc::clone(store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let mut last = None;
                for index in 0..per_thread {
                    let seed = (worker.wrapping_mul(17).wrapping_add(index) % 251) as u8;
                    last = Some(store.append(INBOX, &common::payload(512, seed)));
                }
                last.expect("至少一封")
            })
        })
        .collect();
    handles
        .into_iter()
        .map(|handle| handle.join().expect("线程正常结束"))
        .collect()
}

// ---------------------------------------------------------------------------
// 4. MULTIAPPEND：整批一次事务提交，读侧看不到"半批"
// ---------------------------------------------------------------------------

#[test]
fn multiappend_commits_whole_range_atomically() {
    for policy in [FsyncPolicy::Always, FsyncPolicy::batched()] {
        let dir = tempfile::tempdir().expect("临时目录");
        let store = open(dir.path(), options(policy, None));
        let stop = Arc::new(AtomicBool::new(false));
        let guard = StopOnDrop(Arc::clone(&stop));
        let reader = {
            let store = Arc::clone(&store);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(120);
                loop {
                    probe_consistent(&store, true)
                        .unwrap_or_else(|error| panic!("{policy:?} 读侧看到半批状态: {error}"));
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    assert!(Instant::now() < deadline, "MULTIAPPEND 探测超时");
                }
            })
        };
        let mut expected = 0u32;
        for round in 0..40u8 {
            let requests: Vec<AppendRequest> = (0..3)
                .map(|offset| AppendRequest {
                    bytes: common::payload(256, round.wrapping_add(offset)),
                    flags: Flags::empty(),
                    internaldate: i64::from(round),
                })
                .collect();
            let stored = store.append_batch(INBOX, &requests).expect("MULTIAPPEND");
            assert_eq!(stored.len(), 3);
            for (offset, message) in stored.iter().enumerate() {
                assert_eq!(
                    message.uid,
                    expected + offset as u32 + 1,
                    "整批 UID 必须连续"
                );
            }
            expected += 3;
        }
        stop.store(true, Ordering::Relaxed);
        reader.join().expect("读线程正常结束");
        drop(guard);
        assert_eq!(inbox_meta(&store).uidnext, expected + 1);
        assert_eq!(disk_count(&store, INBOX), expected as usize);
    }
}

// ---------------------------------------------------------------------------
// 5. 失败回滚：不留半截状态，已分配 UID 烧成空洞（不复用）
// ---------------------------------------------------------------------------

#[test]
fn rename_failure_keeps_no_row_and_never_reuses_uid() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let paths = store.mailbox_paths(INBOX).expect("邮箱路径");
    // 把 new/ 换成普通文件：rename(tmp → new/…) 必然 ENOTDIR。
    fs::remove_dir_all(&paths.new).expect("删 new/");
    fs::write(&paths.new, b"not a directory").expect("占位文件");
    let error = store
        .append(INBOX, b"body\r\n")
        .expect_err("rename 失败必须报错");
    assert!(error.is_transient(), "rename 失败应可重试: {error}");
    // 事务回滚把 uidnext 也退回了；B 段失败回滚必须把它烧回 2（UID 1 永不复用）。
    assert_eq!(inbox_meta(&store).uidnext, 2, "已分配的 UID 必须被烧成空洞");
    assert_eq!(index_count(&store, INBOX), 0, "回滚后不得残留索引行");
    assert_eq!(tmp_count(&store, INBOX), 0, "回滚后不得残留 tmp 文件");
    assert_eq!(store.quota_snapshot().usage, 0, "回滚不得污染配额");
    fs::remove_file(&paths.new).expect("删占位文件");
    fs::create_dir(&paths.new).expect("重建 new/");
    let stored = store.append(INBOX, b"ok\r\n").expect("恢复后 APPEND");
    assert_eq!(stored.uid, 2, "UID 1 已分配过，不得复用");
    assert_eq!(disk_count(&store, INBOX), 1);
    assert_eq!(index_count(&store, INBOX), 1);
}

#[test]
fn index_transaction_failure_rolls_back_row_file_and_burns_uid() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let db = store.layout().index_db_path();
    install_failing_insert_trigger(&db, 1);
    let error = store
        .append(INBOX, b"body\r\n")
        .expect_err("索引事务失败必须报错");
    drop_failing_insert_trigger(&db);
    assert!(error.is_transient(), "索引失败应可重试: {error}");
    assert_eq!(inbox_meta(&store).uidnext, 2, "失败已消耗的 UID 不得复用");
    assert_eq!(
        disk_count(&store, INBOX),
        0,
        "事务回滚必须删掉已 rename 的文件"
    );
    assert_eq!(tmp_count(&store, INBOX), 0);
    assert_eq!(index_count(&store, INBOX), 0);
    assert_eq!(store.quota_snapshot().usage, 0);
    let stored = store.append(INBOX, b"ok\r\n").expect("回滚后继续 APPEND");
    assert_eq!(stored.uid, 2);
}

#[test]
fn batch_index_failure_rolls_back_whole_range() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let db = store.layout().index_db_path();
    // 批次起点 = 1，第 3 封（UID 3）插入失败 → 整批（1..=4）回滚。
    install_failing_insert_trigger(&db, 3);
    let requests: Vec<AppendRequest> = (0..4)
        .map(|index| AppendRequest {
            bytes: common::payload(128, index as u8),
            flags: Flags::empty(),
            internaldate: i64::from(index),
        })
        .collect();
    store
        .append_batch(INBOX, &requests)
        .expect_err("批量索引失败必须报错");
    drop_failing_insert_trigger(&db);
    assert_eq!(inbox_meta(&store).uidnext, 5, "整段 UID 必须被烧成空洞");
    assert_eq!(index_count(&store, INBOX), 0, "整批索引必须回滚");
    assert_eq!(disk_count(&store, INBOX), 0, "整批已 rename 文件必须清理");
    assert_eq!(tmp_count(&store, INBOX), 0);
    assert_eq!(store.quota_snapshot().usage, 0);
    // 下一批必须从 5 开始（1..=4 已分配过）。
    let stored = store
        .append_batch(
            INBOX,
            &[AppendRequest {
                bytes: common::payload(64, 9),
                flags: Flags::empty(),
                internaldate: 0,
            }],
        )
        .expect("回滚后继续 MULTIAPPEND");
    assert_eq!(stored[0].uid, 5);
}

#[test]
fn dir_fsync_failure_rolls_back_rows_and_keeps_uid_range_advanced() {
    // C 段失败：索引事务已提交（因此 UID 已消耗），随后按 UID 回滚行 + 文件。
    let dir = tempfile::tempdir().expect("临时目录");
    let ops = Arc::new(FailingDirFsync::new());
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Always,
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    let requests: Vec<AppendRequest> = (0..4)
        .map(|index| AppendRequest {
            bytes: common::payload(256, index as u8),
            flags: Flags::empty(),
            internaldate: i64::from(index),
        })
        .collect();
    store
        .append_batch(INBOX, &requests)
        .expect_err("目录 fsync 失败必须报错");
    assert_eq!(disk_count(&store, INBOX), 0, "失败批次的文件必须删除");
    assert_eq!(index_count(&store, INBOX), 0, "失败批次的索引行必须删除");
    assert_eq!(tmp_count(&store, INBOX), 0);
    assert_eq!(store.quota_snapshot().usage, 0);
    assert_eq!(inbox_meta(&store).uidnext, 5, "已提交的 UID 区间不回退");
    ops.fail.store(false, Ordering::SeqCst);
    let stored = store
        .append(INBOX, b"ok\r\n")
        .expect("恢复目录 fsync 后 APPEND");
    assert_eq!(stored.uid, 5, "UID 1..=4 已消耗，下一封必须是 5");
}

// ---------------------------------------------------------------------------
// 6. 与 recover() 校准 / 重开 Store 的交互
// ---------------------------------------------------------------------------

#[test]
fn recover_after_failed_append_is_clean_and_keeps_uid_floor() {
    let dir = tempfile::tempdir().expect("临时目录");
    let ops = Arc::new(FailingDirFsync::new());
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Always,
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    store
        .append(INBOX, b"first\r\n")
        .expect_err("第一次必须失败");
    // C 段失败：UID 1 已提交，索引行/文件已回滚；恢复默认策略后校准不应有差异。
    let reports = store.recover().expect("恢复");
    assert!(
        reports.iter().all(|(_, report)| !report.is_dirty()),
        "失败回滚后 recover 不应补录/删除任何东西: {reports:?}"
    );
    verify_floor(&store, 2);
    ops.fail.store(false, Ordering::SeqCst);
    let stored = store.append(INBOX, b"second\r\n").expect("恢复后 APPEND");
    assert_eq!(stored.uid, 2, "已分配的 UID 1 不得复用");
    assert_eq!(index_count(&store, INBOX), 1);
    assert_eq!(disk_count(&store, INBOX), 1);
}

#[test]
fn reopen_after_failed_append_keeps_uid_floor_and_recovers_clean() {
    let dir = tempfile::tempdir().expect("临时目录");
    let burned;
    {
        let ops = Arc::new(FailingDirFsync::new());
        let store = open(
            dir.path(),
            options(
                FsyncPolicy::Always,
                Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
            ),
        );
        store.append(INBOX, b"body\r\n").expect_err("注入失败");
        burned = inbox_meta(&store).uidnext;
        assert_eq!(burned, 2, "失败必须把 UID 1 烧成空洞");
    }
    let store = Store::open(dir.path(), "alice").expect("重开 Store");
    let reports = store.recover().expect("恢复");
    assert!(reports.iter().all(|(_, report)| !report.is_dirty()));
    verify_floor(&store, burned);
    let stored = store.append(INBOX, b"again\r\n").expect("重开后 APPEND");
    assert_eq!(stored.uid, burned, "重开后 UID 水位必须保持");
}

/// 断言「已分配过的 UID 从不复用」：水位 ≥ `expected_next`，且所有现存 UID 都 < 水位。
fn verify_floor(store: &Store, expected_next: u32) {
    let meta = inbox_meta(store);
    assert_eq!(
        meta.uidnext, expected_next,
        "uidnext 必须保持在已分配值之后"
    );
    let uids = store.index().uids(meta.id).expect("读 UID");
    assert!(
        uids.iter().all(|uid| *uid < meta.uidnext),
        "现存 UID 必须全部小于 uidnext"
    );
}

// ---------------------------------------------------------------------------
// 7. 崩溃残留：同 UID 的孤儿文件不得顶替已 ack 邮件
// ---------------------------------------------------------------------------

#[test]
fn crash_leftover_same_uid_does_not_steal_committed_row() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let stored = store.append(INBOX, b"acked").expect("APPEND");
    assert_eq!(stored.uid, 1);
    // 模拟「rename 已进 new/、COMMIT 前被杀」留下的孤儿：UID 前缀相同、文件名不同。
    let paths = store.mailbox_paths(INBOX).expect("邮箱路径");
    let orphan = "1.0000000001.M1P1Q1.localhost,S=6";
    fs::write(paths.new.join(orphan), b"orphan").expect("写孤儿文件");
    let report = store.calibrate(INBOX).expect("校准");
    assert_eq!(
        report.duplicates, 1,
        "同 UID 残留文件必须重分配 UID: {report:?}"
    );
    assert_eq!(report.added, 0, "已 ack 邮件不得被当成新邮件: {report:?}");
    let meta = inbox_meta(&store);
    assert_eq!(meta.uidnext, 3);
    let first = store
        .index()
        .message(meta.id, 1)
        .expect("查索引")
        .expect("UID 1 必须存在");
    assert_eq!(
        first.filename, stored.filename,
        "已 ack 邮件的文件名不得被顶替"
    );
    let path = store
        .message_path(INBOX, 1)
        .expect("查路径")
        .expect("文件必须存在");
    assert_eq!(fs::read(path).expect("读文件"), b"acked");
    let second = store
        .index()
        .message(meta.id, 2)
        .expect("查索引")
        .expect("孤儿应补录为 UID 2");
    assert_eq!(second.size, 6);
    assert!(store.message_path(INBOX, 2).expect("查路径").is_some());
    assert_eq!(index_count(&store, INBOX), 2);
    let report = store.calibrate(INBOX).expect("再次校准");
    assert!(!report.is_dirty(), "校准后不应再有差异: {report:?}");
}

#[test]
fn expunged_uid_is_not_resurrected_by_crash_leftover() {
    // 合并事务让「崩溃残留」也可能带着一个**已 ack 过**的 UID：崩在 `rename` 后、
    // `COMMIT` 前 → `uidnext` 回退 → 新 APPEND 复用该 UID 并 ack → 那封被 EXPUNGE
    // → 校准才发现残留文件。此时绝不能把已宣布消失的 UID 复活。
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let stored = store.append(INBOX, b"acked").expect("APPEND");
    assert_eq!(stored.uid, 1);
    let meta = inbox_meta(&store);
    store.expunge(INBOX, &[1]).expect("EXPUNGE");
    assert_eq!(
        store.index().vanished_since(meta.id, 0).expect("读墓碑"),
        vec![1],
        "EXPUNGE 必须留下墓碑"
    );
    let paths = store.mailbox_paths(INBOX).expect("邮箱路径");
    let orphan = "1.0000000004.M4P4Q4.localhost,S=6";
    fs::write(paths.new.join(orphan), b"orphan").expect("写残留文件");
    let report = store.calibrate(INBOX).expect("校准");
    assert_eq!(report.added, 1, "残留文件必须补录（换新 UID）: {report:?}");
    let meta = inbox_meta(&store);
    assert!(
        store.index().message(meta.id, 1).expect("查索引").is_none(),
        "已 EXPUNGE 的 UID 1 不得复活"
    );
    let reassigned = store
        .index()
        .message(meta.id, 2)
        .expect("查索引")
        .expect("残留文件应被重分配为 UID 2");
    assert_eq!(reassigned.size, 6);
    assert_eq!(meta.uidnext, 3);
    assert_eq!(disk_count(&store, INBOX), 1);
    assert!(!store.calibrate(INBOX).expect("再次校准").is_dirty());
}

#[test]
fn crash_window_orphan_with_free_uid_is_adopted() {
    // 旧语义（必须保留）：崩在 rename 后、索引前 → 启动校准按文件名里的 UID 补录。
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let paths = store.mailbox_paths(INBOX).expect("邮箱路径");
    let orphan = "1.0000000002.M2P2Q2.localhost,S=5";
    fs::write(paths.new.join(orphan), b"hello").expect("写孤儿文件");
    assert_eq!(index_count(&store, INBOX), 0);
    let report = store.calibrate(INBOX).expect("校准");
    assert_eq!(report.added, 1, "孤儿文件必须被补录: {report:?}");
    assert_eq!(inbox_meta(&store).uidnext, 2);
    let message = store
        .index()
        .message(inbox_meta(&store).id, 1)
        .expect("查索引")
        .expect("补录为 UID 1");
    assert_eq!(message.size, 5);
    let stored = store.append(INBOX, b"next").expect("补录后 APPEND");
    assert_eq!(stored.uid, 2);
}

// ---------------------------------------------------------------------------
// 8. ack 即完整行：返回时 uidnext / 索引行 / 文件三者同时可见
// ---------------------------------------------------------------------------

#[test]
fn ack_exposes_uidnext_row_and_file_together() {
    for policy in [FsyncPolicy::Always, FsyncPolicy::batched()] {
        let dir = tempfile::tempdir().expect("临时目录");
        let store = open(dir.path(), options(policy, None));
        for index in 0..20u8 {
            let bytes = common::payload(300, index);
            let stored = store.append(INBOX, &bytes).expect("APPEND");
            let meta = inbox_meta(&store);
            assert_eq!(
                meta.uidnext,
                stored.uid + 1,
                "{policy:?}: ack 时 uidnext 必须已包含本封"
            );
            let row = store
                .index()
                .message(meta.id, stored.uid)
                .expect("查索引")
                .expect("ack 后索引行必须可见");
            assert_eq!(row.filename, stored.filename);
            let path = store
                .message_path(INBOX, stored.uid)
                .expect("查路径")
                .expect("ack 后文件必须存在");
            assert_eq!(fs::read(path).expect("读文件"), bytes);
        }
        assert_eq!(index_count(&store, INBOX), 20);
        assert_eq!(disk_count(&store, INBOX), 20);
        probe_consistent(&store, true).expect("最终状态一致");
    }
}

// ---------------------------------------------------------------------------
// 9. 单线程回归：UID 连续、内容完整、fsync 计数不退化
// ---------------------------------------------------------------------------

#[test]
fn single_thread_append_regression_both_policies() {
    for policy in [FsyncPolicy::Always, FsyncPolicy::batched()] {
        let dir = tempfile::tempdir().expect("临时目录");
        let store = open(dir.path(), options(policy, None));
        let total = 200u8;
        let paths = store.mailbox_paths(INBOX).expect("邮箱路径");
        for index in 0..total {
            let bytes = common::payload(512, index);
            let stored = store.append(INBOX, &bytes).expect("单线程 APPEND");
            assert_eq!(
                stored.uid,
                u32::from(index) + 1,
                "{policy:?}: UID 必须从 1 连续"
            );
            assert_eq!(stored.size, 512);
            let on_disk = fs::read(paths.new.join(&stored.filename)).expect("ack 后文件可读");
            assert_eq!(on_disk, bytes, "{policy:?}: 内容不得改写");
        }
        let meta = inbox_meta(&store);
        assert_eq!(meta.uidnext, u32::from(total) + 1);
        assert_eq!(index_count(&store, INBOX), usize::from(total));
        assert_eq!(disk_count(&store, INBOX), usize::from(total));
        let metrics = store.metrics();
        assert_eq!(metrics.appends, u64::from(total), "{policy:?}: ack 计数");
        assert_eq!(
            metrics.file_syncs,
            u64::from(total),
            "{policy:?}: 每封一次 fsync(file)"
        );
        assert_eq!(
            metrics.dir_syncs,
            u64::from(total),
            "{policy:?}: 目录 fsync 计数"
        );
        assert_eq!(store.quota_snapshot().usage, u64::from(total) * 512);
        probe_consistent(&store, true).expect("单线程回归一致");
    }
}

// ---------------------------------------------------------------------------
// SQLite 触发器注入（确定性制造索引事务失败）
// ---------------------------------------------------------------------------

fn install_failing_insert_trigger(db_path: &Path, uid: u32) {
    let conn = rusqlite::Connection::open(db_path).expect("打开索引库");
    conn.execute_batch(&format!(
        "CREATE TRIGGER rustmail_test_fail_insert BEFORE INSERT ON messages \
         WHEN NEW.uid = {uid} BEGIN SELECT RAISE(ABORT, '注入索引写入失败'); END;"
    ))
    .expect("创建注入触发器");
}

fn drop_failing_insert_trigger(db_path: &Path) {
    let conn = rusqlite::Connection::open(db_path).expect("打开索引库");
    conn.execute_batch("DROP TRIGGER IF EXISTS rustmail_test_fail_insert")
        .expect("删除注入触发器");
}
