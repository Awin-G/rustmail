//! APPEND 三段式写路径验收（`docs/architecture/storage.md` §5、§5.2）。
//!
//! 覆盖把 `fsync(file)` / 目录 fsync 移出写锁后的**正确性红线**（并发与回归用例见
//! `tests/append_concurrency.rs`）：
//!
//! 1. A 段（写 tmp + `fsync(file)`）确实不持写锁 —— 否则 8 个线程无法同时进入 `sync_file`；
//! 2. ack 即持久化：返回成功后立刻读文件，字节完整；
//! 3. 写 / 文件 fsync / rename / 索引事务 / 目录 fsync 任一失败都完整回滚：
//!    `tmp/` 无残文件、`new/` 无孤儿、索引行删除、配额缓存不涨；
//! 4. 回滚后 `recover()` 校准不报差异，之后还能继续投递且 UID 不回退。

mod append_common;

use append_common::*;

// ---------------------------------------------------------------------------
// 1. A 段的 `fsync(file)` 不持写锁（本改造的核心）
// ---------------------------------------------------------------------------

#[test]
fn append_phase_a_file_fsync_is_concurrent_always() {
    let dir = tempfile::tempdir().expect("临时目录");
    let ops = Arc::new(RendezvousFsync::new(8));
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Always,
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    for (index, result) in append_threads(&store, 8, INBOX, 2048)
        .into_iter()
        .enumerate()
    {
        result.unwrap_or_else(|error| {
            panic!("第 {index} 个 APPEND 未能在 A 段并发执行（fsync(file) 仍在写锁内？）: {error}")
        });
    }
    assert_eq!(store.metrics().file_syncs, 8);
    assert_eq!(index_count(&store, INBOX), 8);
}

#[test]
fn append_phase_a_file_fsync_is_concurrent_batched() {
    let dir = tempfile::tempdir().expect("临时目录");
    let ops = Arc::new(RendezvousFsync::new(8));
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Batched {
                max_batch: 8,
                max_delay: Duration::from_millis(20),
            },
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    for (index, result) in append_threads(&store, 8, INBOX, 2048)
        .into_iter()
        .enumerate()
    {
        result.unwrap_or_else(|error| panic!("第 {index} 个并发 APPEND 失败: {error}"));
    }
    assert_eq!(index_count(&store, INBOX), 8);
    assert_eq!(disk_count(&store, INBOX), 8);
}

// ---------------------------------------------------------------------------
// 3. ack 即持久化：返回后立刻读文件
// ---------------------------------------------------------------------------

#[test]
fn ack_means_bytes_complete_always() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8u8)
        .map(|index| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let bytes = common::payload(4096, index);
                barrier.wait();
                let stored = store.append(INBOX, &bytes).expect("APPEND 成功");
                let paths = store.mailbox_paths(INBOX).expect("路径");
                let on_disk =
                    fs::read(paths.new.join(&stored.filename)).expect("ack 后文件必须可读");
                assert_eq!(on_disk, bytes, "ack 后文件内容必须完整");
                common::fnv1a(&on_disk)
            })
        })
        .collect();
    let hashes: Vec<u64> = handles
        .into_iter()
        .map(|handle| handle.join().expect("线程正常结束"))
        .collect();
    let unique: std::collections::HashSet<u64> = hashes.into_iter().collect();
    assert_eq!(unique.len(), 8, "每封内容都应完整且互不串写");
}

#[test]
fn ack_means_file_and_index_persisted_batched() {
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
    let results = append_threads(&store, 8, INBOX, 512);
    for (index, result) in results.into_iter().enumerate() {
        let stored = result.expect("APPEND 成功");
        let path = store.message_path(INBOX, stored.uid).expect("查路径");
        let path = path.expect("ack 后索引行与文件都必须存在");
        assert_eq!(fs::read(path).expect("读文件").len(), 512, "第 {index} 封");
        let meta = store
            .index()
            .mailbox_by_name(INBOX)
            .expect("索引")
            .expect("INBOX");
        assert!(
            store
                .index()
                .message(meta.id, stored.uid)
                .expect("查询")
                .is_some()
        );
    }
}

// ---------------------------------------------------------------------------
// 4. 失败注入：写 / 文件 fsync / rename / 索引 / 目录 fsync 全部完整回滚
// ---------------------------------------------------------------------------

/// 读到一半报错的 reader（模拟 SMTP/IMAP 客户端断流）。
struct FailAfter {
    remaining: usize,
}

impl Read for FailAfter {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::Error::other("注入读失败"));
        }
        let read = buf.len().min(self.remaining);
        buf[..read].fill(b'z');
        self.remaining -= read;
        Ok(read)
    }
}

#[test]
fn streaming_write_failure_leaves_no_tmp_index_or_quota() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let error = store
        .append_from_reader(INBOX, FailAfter { remaining: 10_000 }, Flags::empty(), 0)
        .expect_err("读流失败必须报错");
    assert!(error.is_transient(), "读流失败应映射为瞬时错误: {error}");
    assert_eq!(tmp_count(&store, INBOX), 0, "失败后 tmp/ 不应有残文件");
    assert_eq!(disk_count(&store, INBOX), 0, "失败后 new/ 不应有文件");
    assert_eq!(index_count(&store, INBOX), 0, "失败后索引不应有行");
    assert_eq!(store.quota_snapshot().usage, 0, "失败不得污染配额缓存");
    assert_eq!(store.metrics().appends, 0);
}

#[test]
fn oversized_stream_fails_without_residue() {
    let dir = tempfile::tempdir().expect("临时目录");
    let options = StoreOptions {
        max_message_size: 1024,
        ..StoreOptions::default()
    };
    let store = open(dir.path(), options);
    let error = store
        .append_from_reader(INBOX, io::Cursor::new(vec![b'x'; 4096]), Flags::empty(), 0)
        .expect_err("超过单封上限必须报错");
    assert!(
        error.is_over_quota(),
        "MessageTooLarge 属于配额类错误: {error}"
    );
    assert_eq!(tmp_count(&store, INBOX), 0);
    assert_eq!(disk_count(&store, INBOX), 0);
    assert_eq!(index_count(&store, INBOX), 0);
    assert_eq!(store.quota_snapshot().usage, 0);
}

#[test]
fn file_fsync_failure_leaves_no_tmp_or_new_file() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Always,
            Some(Arc::new(FailingFileFsync::always()) as Arc<dyn FsyncOps>),
        ),
    );
    let error = store
        .append(INBOX, b"body\r\n")
        .expect_err("文件 fsync 失败必须报错");
    assert!(error.is_transient());
    assert_eq!(tmp_count(&store, INBOX), 0, "A 段失败必须清掉 tmp");
    assert_eq!(disk_count(&store, INBOX), 0, "未持久化的文件不得进 new/");
    assert_eq!(index_count(&store, INBOX), 0, "A 段失败不得分配索引行");
    assert_eq!(store.quota_snapshot().usage, 0);
}

#[test]
fn rename_failure_rolls_back_tmp_and_index() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    let paths = store.mailbox_paths(INBOX).expect("邮箱路径");
    // 把 new/ 换成普通文件：rename(tmp → new/…) 必然 ENOTDIR。
    fs::remove_dir_all(&paths.new).expect("删 new/");
    fs::write(&paths.new, b"not a directory").expect("占位文件");
    let error = store
        .append(INBOX, b"body\r\n")
        .expect_err("rename 失败必须报错");
    assert!(error.is_transient(), "rename 失败应映射为瞬时错误: {error}");
    assert_eq!(tmp_count(&store, INBOX), 0, "rename 失败必须清掉 tmp");
    assert_eq!(index_count(&store, INBOX), 0, "rename 失败不得留下索引行");
    assert_eq!(store.quota_snapshot().usage, 0);
    // 恢复目录后同一 Store 必须能继续工作（UID 不回退到已分配值）。
    fs::remove_file(&paths.new).expect("删占位文件");
    fs::create_dir(&paths.new).expect("重建 new/");
    let stored = store.append(INBOX, b"ok\r\n").expect("恢复后 APPEND 成功");
    assert!(stored.uid >= 2, "失败已消耗 UID，不得复用: {}", stored.uid);
    assert_eq!(disk_count(&store, INBOX), 1);
}

#[test]
fn index_transaction_failure_rolls_back_renamed_file() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open(dir.path(), options(FsyncPolicy::Always, None));
    // 确定性注入：临时索引库里给「UID = 下一条」挂一个 ABORT 触发器，
    // A/B 段前半都成功（文件已 rename 进 new/、UID 已分配），只有索引事务失败。
    let db = store.layout().index_db_path();
    install_failing_insert_trigger(&db, 1);
    let error = store
        .append(INBOX, b"body\r\n")
        .expect_err("索引事务失败必须报错");
    drop_failing_insert_trigger(&db);
    assert!(
        matches!(error, rustmail_store::StoreError::Sqlite(_)),
        "应映射为类型化的 SQLite 错误: {error}"
    );
    assert!(error.is_transient(), "索引失败应可重试: {error}");
    assert_eq!(
        disk_count(&store, INBOX),
        0,
        "索引失败必须删掉已 rename 的文件"
    );
    assert_eq!(tmp_count(&store, INBOX), 0);
    assert_eq!(index_count(&store, INBOX), 0, "回滚后不得残留索引行");
    assert_eq!(store.quota_snapshot().usage, 0, "回滚不得污染配额缓存");
    assert_eq!(store.metrics().appends, 0, "失败不得计入 ack");
    // 失败后同一 Store 必须继续可用；UID 已消耗，不得复用。
    let stored = store.append(INBOX, b"ok\r\n").expect("回滚后继续 APPEND");
    assert!(stored.uid >= 2, "已分配的 UID 不得复用: {}", stored.uid);
    assert_eq!(disk_count(&store, INBOX), 1);
    assert_eq!(index_count(&store, INBOX), 1);
}

/// 在临时索引库里注入 `messages` 插入失败（`RAISE(ABORT)`），用于验证索引回滚。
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

#[test]
fn dir_fsync_failure_rolls_back_file_index_and_quota_always() {
    let dir = tempfile::tempdir().expect("临时目录");
    let ops = Arc::new(FailingDirFsync::new());
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Always,
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    let error = store
        .append(INBOX, b"body\r\n")
        .expect_err("目录 fsync 失败必须报错");
    assert!(
        error.is_transient(),
        "目录 fsync 失败应映射为瞬时错误: {error}"
    );
    assert_eq!(disk_count(&store, INBOX), 0, "回滚后不得残留文件");
    assert_eq!(index_count(&store, INBOX), 0, "回滚后不得残留索引行");
    assert_eq!(tmp_count(&store, INBOX), 0);
    assert_eq!(store.quota_snapshot().usage, 0, "回滚不得污染配额缓存");
    assert_eq!(store.metrics().appends, 0);
    assert_eq!(store.metrics().group_commits, 0, "Always 不走组提交");
}

#[test]
fn dir_fsync_failure_rolls_back_whole_batch() {
    for policy in [FsyncPolicy::Always, FsyncPolicy::batched()] {
        let dir = tempfile::tempdir().expect("临时目录");
        let ops = Arc::new(FailingDirFsync::new());
        let store = open(
            dir.path(),
            options(policy, Some(Arc::clone(&ops) as Arc<dyn FsyncOps>)),
        );
        let requests: Vec<AppendRequest> = (0..3)
            .map(|index| AppendRequest {
                bytes: common::payload(256 + index, index as u8),
                flags: Flags::empty(),
                internaldate: 100 + index as i64,
            })
            .collect();
        store
            .append_batch(INBOX, &requests)
            .expect_err("目录 fsync 失败必须报错");
        assert_eq!(disk_count(&store, INBOX), 0, "{policy:?}: 整批必须回滚文件");
        assert_eq!(
            index_count(&store, INBOX),
            0,
            "{policy:?}: 整批必须回滚索引"
        );
        assert_eq!(tmp_count(&store, INBOX), 0, "{policy:?}: tmp 不得残留");
        assert_eq!(store.quota_snapshot().usage, 0, "{policy:?}: 配额不得涨");
        assert_eq!(store.metrics().appends, 0, "{policy:?}");
    }
}

#[test]
fn batch_a_phase_failure_cleans_all_tmp_files() {
    let dir = tempfile::tempdir().expect("临时目录");
    // 第 2 封的文件 fsync 失败：第 1 封已写好的 tmp 也必须一起清掉。
    let store = open(
        dir.path(),
        options(
            FsyncPolicy::Always,
            Some(Arc::new(FailingFileFsync::nth(2)) as Arc<dyn FsyncOps>),
        ),
    );
    let requests: Vec<AppendRequest> = (0..3)
        .map(|index| AppendRequest {
            bytes: common::payload(128, index as u8),
            flags: Flags::empty(),
            internaldate: 0,
        })
        .collect();
    store
        .append_batch(INBOX, &requests)
        .expect_err("批量 A 段失败必须报错");
    assert_eq!(tmp_count(&store, INBOX), 0, "已写的 tmp 也必须清理");
    assert_eq!(disk_count(&store, INBOX), 0);
    assert_eq!(index_count(&store, INBOX), 0);
    assert_eq!(store.quota_snapshot().usage, 0);
}

// ---------------------------------------------------------------------------
// 5. 与 recover() 校准的交互
// ---------------------------------------------------------------------------

#[test]
fn rollback_then_recover_reports_clean_and_append_continues() {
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
    // 回滚把磁盘与索引都恢复成空，recover 不应报差异。
    let reports = store.recover().expect("恢复");
    assert!(
        reports.iter().all(|(_, report)| !report.is_dirty()),
        "回滚后 recover 不应试图补录/删除任何东西: {reports:?}"
    );
    let report = store.calibrate(INBOX).expect("校准");
    assert!(!report.is_dirty(), "回滚后校准不应有差异: {report:?}");
    // 解除注入后同一 Store 继续投递，UID 不回退。
    ops.fail.store(false, Ordering::SeqCst);
    let stored = store
        .append(INBOX, b"second\r\n")
        .expect("恢复后 APPEND 成功");
    assert!(stored.uid >= 1);
    assert_eq!(disk_count(&store, INBOX), 1);
    assert_eq!(index_count(&store, INBOX), 1);
    assert_eq!(store.quota_snapshot().usage, 8);
    let report = store.calibrate(INBOX).expect("再次校准");
    assert!(!report.is_dirty(), "正常写入后校准不应有差异: {report:?}");
}

#[test]
fn reopen_after_rollback_sees_consistent_empty_mailbox() {
    let dir = tempfile::tempdir().expect("临时目录");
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
    }
    let store = Store::open(dir.path(), "alice").expect("重开 Store");
    let reports = store.recover().expect("恢复");
    assert!(reports.iter().all(|(_, report)| !report.is_dirty()));
    assert_eq!(disk_count(&store, INBOX), 0);
    assert_eq!(index_count(&store, INBOX), 0);
}
