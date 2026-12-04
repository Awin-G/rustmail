//! 组提交（`FsyncPolicy::Batched`）验收测试：正确性、ack 语义、计数、故障注入与默认策略回归。
//!
//! 覆盖 `docs/architecture/storage.md` §5.2 的语义红线：
//!
//! 1. 并发 APPEND 全部成功，文件内容完整、索引一致；
//! 2. **ack 即持久化**：append 返回后立刻读文件，必须存在且字节完整；
//! 3. 目录 fsync 失败 → 整批等待者都收到错误、不残留文件与索引行；
//! 4. fsync 次数：N 次 APPEND 的目录 fsync 次数 < N（文件 fsync 仍逐封一次）；
//! 5. `Always` 默认策略行为与 M0 一致（回归）。

mod common;

use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use rustmail_store::{
    AppendRequest, Flags, FsyncOps, FsyncPolicy, INBOX, MaildirDir, Store, StoreOptions,
    StoredMessage,
};

// ---------------------------------------------------------------------------
// 可注入的 fsync 实现
// ---------------------------------------------------------------------------

/// 计数并转发真实系统调用（ack 语义测试必须真的落盘）。
#[derive(Debug, Default)]
struct CountingFsync {
    file_syncs: AtomicU64,
    dir_syncs: AtomicU64,
}

impl FsyncOps for CountingFsync {
    fn sync_file(&self, file: &fs::File, _path: &Path) -> io::Result<()> {
        self.file_syncs.fetch_add(1, Ordering::SeqCst);
        file.sync_all()
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        self.dir_syncs.fetch_add(1, Ordering::SeqCst);
        fs::File::open(path)?.sync_all()
    }
}

/// 目录 fsync 故障注入：`fail` 为 true 时所有目录 fsync 都失败。
#[derive(Debug, Default)]
struct FailingFsync {
    file_syncs: AtomicU64,
    dir_syncs: AtomicU64,
    fail: AtomicBool,
}

impl FailingFsync {
    fn failing() -> Self {
        let this = Self::default();
        this.fail.store(true, Ordering::SeqCst);
        this
    }
}

impl FsyncOps for FailingFsync {
    fn sync_file(&self, file: &fs::File, _path: &Path) -> io::Result<()> {
        self.file_syncs.fetch_add(1, Ordering::SeqCst);
        file.sync_all()
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        self.dir_syncs.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("注入目录 fsync 失败: {}", path.display()),
            ));
        }
        fs::File::open(path)?.sync_all()
    }
}

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

fn batched_options(
    max_batch: usize,
    max_delay: Duration,
    ops: Option<Arc<dyn FsyncOps>>,
) -> StoreOptions {
    StoreOptions {
        fsync_policy: FsyncPolicy::Batched {
            max_batch,
            max_delay,
        },
        fsync_ops: ops,
        ..StoreOptions::default()
    }
}

fn open_store(dir: &Path, options: StoreOptions) -> Arc<Store> {
    Arc::new(Store::open_with(dir, "alice", options).expect("打开 Store"))
}

/// 同时（barrier 对齐）发起 `count` 个 APPEND 并收集结果。
fn append_concurrently(
    store: &Arc<Store>,
    count: usize,
    mailbox: &str,
    payload_size: usize,
) -> Vec<rustmail_store::Result<StoredMessage>> {
    let barrier = Arc::new(Barrier::new(count));
    let handles: Vec<_> = (0..count)
        .map(|index| {
            let store = Arc::clone(store);
            let barrier = Arc::clone(&barrier);
            let mailbox = mailbox.to_string();
            std::thread::spawn(move || {
                let bytes = common::payload(payload_size, (index % 251) as u8);
                barrier.wait();
                store.append(&mailbox, &bytes)
            })
        })
        .collect();
    handles
        .into_iter()
        .map(|handle| handle.join().expect("APPEND 线程正常结束"))
        .collect()
}

/// 读回已 ack 的邮件字节（`new/` 里的文件；测试不做 SELECT，不会被搬到 `cur/`）。
fn read_acked(store: &Store, mailbox: &str, message: &StoredMessage) -> Vec<u8> {
    let paths = store.mailbox_paths(mailbox).expect("邮箱路径");
    fs::read(paths.new.join(&message.filename)).expect("ack 后文件必须存在且可读")
}

fn index_count(store: &Store) -> usize {
    let meta = store
        .index()
        .mailbox_by_name(INBOX)
        .expect("索引可用")
        .expect("INBOX 存在");
    store.index().messages(meta.id).expect("读索引").len()
}

// ---------------------------------------------------------------------------
// 1. 批量模式正确性
// ---------------------------------------------------------------------------

#[test]
fn batched_concurrent_appends_all_succeed_with_unique_uids() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(dir.path(), batched_options(8, Duration::from_secs(5), None));
    let count = 24;
    let results = append_concurrently(&store, count, INBOX, 2048);
    let mut uids = std::collections::HashSet::new();
    for result in &results {
        let stored = result.as_ref().expect("批量模式下并发 APPEND 必须全部成功");
        assert!(uids.insert(stored.uid), "UID {} 重复分配", stored.uid);
        assert_eq!(stored.size, 2048);
    }
    assert_eq!(
        common::disk_count(&store, INBOX),
        count,
        "磁盘文件数应等于 APPEND 数"
    );
    assert_eq!(index_count(&store), count, "索引行数应与 APPEND 数一致");
    let metrics = store.metrics();
    assert_eq!(metrics.appends, count as u64, "只有 ack 成功才计入 appends");
}

#[test]
fn batched_index_matches_disk_filenames_and_sizes() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(4, Duration::from_millis(50), None),
    );
    let results = append_concurrently(&store, 12, INBOX, 777);
    let stored: Vec<StoredMessage> = results
        .into_iter()
        .map(|result| result.expect("APPEND 成功"))
        .collect();
    let entries = common::scan_all(&store, INBOX);
    assert_eq!(entries.len(), stored.len());
    let disk_names: std::collections::HashSet<&str> = entries
        .iter()
        .map(|entry| entry.filename.as_str())
        .collect();
    for message in &stored {
        assert!(
            disk_names.contains(message.filename.as_str()),
            "索引行 {} 在磁盘缺失",
            message.filename
        );
        let message_meta = store
            .index()
            .message(
                store.index().mailbox_by_name(INBOX).unwrap().unwrap().id,
                message.uid,
            )
            .expect("查询索引")
            .expect("索引行存在");
        assert_eq!(message_meta.filename, message.filename);
        assert_eq!(message_meta.size, 777);
    }
}

// ---------------------------------------------------------------------------
// 2. ack 即持久化
// ---------------------------------------------------------------------------

#[test]
fn batched_ack_means_file_is_complete_on_disk() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(dir.path(), batched_options(8, Duration::from_secs(5), None));
    let count = 8;
    let barrier = Arc::new(Barrier::new(count));
    let handles: Vec<_> = (0..count)
        .map(|index| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let bytes = common::payload(4096, index as u8);
                barrier.wait();
                let stored = store.append(INBOX, &bytes).expect("APPEND 成功");
                // 返回即已 ack：立刻读文件，必须存在且与写入字节完全一致。
                let on_disk = read_acked(&store, INBOX, &stored);
                assert_eq!(on_disk, bytes, "ack 后文件内容必须完整");
                common::fnv1a(&on_disk)
            })
        })
        .collect();
    let hashes: Vec<u64> = handles
        .into_iter()
        .map(|handle| handle.join().expect("线程正常结束"))
        .collect();
    assert_eq!(hashes.len(), count);
    // 内容各不相同（payload 随 seed 变化），证明没有串写。
    let unique: std::collections::HashSet<u64> = hashes.into_iter().collect();
    assert_eq!(unique.len(), count, "每封 ack 的内容都应不同且完整");
}

#[test]
fn batched_ack_survives_reopen_without_calibration() {
    let dir = tempfile::tempdir().expect("临时目录");
    let base = dir.path().to_path_buf();
    let messages = {
        let store = open_store(&base, batched_options(4, Duration::from_millis(20), None));
        let results = append_concurrently(&store, 6, INBOX, 1024);
        let messages: Vec<StoredMessage> = results
            .into_iter()
            .map(|result| result.expect("APPEND 成功"))
            .collect();
        // 模拟"服务器重启"：不调 recover，只重新打开；已 ack 的邮件必须仍在磁盘上。
        messages
    };
    let store = Store::open(&base, "alice").expect("重开 Store");
    let entries = common::scan_all(&store, INBOX);
    let names: std::collections::HashSet<&str> = entries
        .iter()
        .map(|entry| entry.filename.as_str())
        .collect();
    for message in &messages {
        assert!(
            names.contains(message.filename.as_str()),
            "已 ack 的邮件 {} 重启后丢失",
            message.filename
        );
    }
}

// ---------------------------------------------------------------------------
// 3. fsync 计数
// ---------------------------------------------------------------------------

#[test]
fn batched_dir_fsync_count_is_far_below_append_count() {
    let ops = Arc::new(CountingFsync::default());
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(
            8,
            Duration::from_millis(100),
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    let count = 32;
    for result in append_concurrently(&store, count, INBOX, 512) {
        result.expect("APPEND 成功");
    }
    let metrics = store.metrics();
    assert!(
        metrics.dir_syncs < count as u64,
        "组提交必须合并目录 fsync：dir_syncs={} 应小于 appends={count}",
        metrics.dir_syncs
    );
    assert!(
        metrics.group_commits >= 1 && metrics.group_commits <= 8,
        "32 封按 max_batch=8 分组，批次数应落在 1..=8，实际 {}",
        metrics.group_commits
    );
    assert_eq!(
        ops.dir_syncs.load(Ordering::SeqCst),
        metrics.dir_syncs,
        "注入实现的目录 fsync 次数应与 Store 计数器一致"
    );
    // 文件 fsync 不能合并：仍是一封一次。
    assert_eq!(metrics.file_syncs, count as u64, "文件 fsync 仍逐封一次");
    assert_eq!(ops.file_syncs.load(Ordering::SeqCst), count as u64);
}

#[test]
fn batched_full_batch_shares_exactly_one_dir_fsync() {
    let ops = Arc::new(CountingFsync::default());
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(
            8,
            Duration::from_secs(5),
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    let results = append_concurrently(&store, 8, INBOX, 256);
    assert!(results.iter().all(|result| result.is_ok()));
    let metrics = store.metrics();
    assert_eq!(metrics.appends, 8);
    assert_eq!(
        metrics.group_commits, 1,
        "8 个并发 APPEND、max_batch=8 应恰好一批"
    );
    assert_eq!(metrics.dir_syncs, 1, "整批只 fsync 一次目录");
    assert_eq!(ops.dir_syncs.load(Ordering::SeqCst), 1);
}

#[test]
fn batched_delay_bounds_single_append_latency() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(128, Duration::from_millis(20), None),
    );
    let started = Instant::now();
    let stored = store
        .append(INBOX, b"Subject: solo\r\n\r\nbody\r\n")
        .expect("APPEND 成功");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "单封 APPEND 的等待应受 max_delay 约束，实际 {elapsed:?}"
    );
    assert_eq!(
        read_acked(&store, INBOX, &stored),
        b"Subject: solo\r\n\r\nbody\r\n"
    );
    assert_eq!(store.metrics().group_commits, 1, "单封也会形成一个批次");
}

#[test]
fn batched_max_batch_one_behaves_like_sync_group() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(1, Duration::from_millis(1), None),
    );
    for index in 0..5u8 {
        let bytes = common::payload(128, index);
        let stored = store.append(INBOX, &bytes).expect("APPEND 成功");
        assert_eq!(read_acked(&store, INBOX, &stored), bytes);
    }
    let metrics = store.metrics();
    assert_eq!(metrics.appends, 5);
    assert_eq!(metrics.dir_syncs, 5, "max_batch=1 时每封各一次目录 fsync");
}

// ---------------------------------------------------------------------------
// 4. fsync 失败注入
// ---------------------------------------------------------------------------

#[test]
fn batched_fsync_failure_is_delivered_to_every_waiter() {
    let ops = Arc::new(FailingFsync::failing());
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(
            8,
            Duration::from_secs(5),
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    let results = append_concurrently(&store, 8, INBOX, 512);
    assert!(
        results.iter().all(|result| result.is_err()),
        "目录 fsync 失败时该批所有等待者都必须收到错误，不能静默成功"
    );
    for result in results {
        let error = result.expect_err("必须是错误");
        assert!(
            error.is_transient(),
            "fsync 失败应映射为瞬时错误（4xx 可重试）: {error}"
        );
    }
    assert_eq!(store.metrics().appends, 0, "失败批次不得计入已 ack 数");
}

#[test]
fn batched_fsync_failure_leaves_no_files_or_index_rows() {
    let ops = Arc::new(FailingFsync::failing());
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(
            4,
            Duration::from_millis(50),
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    let results = append_concurrently(&store, 4, INBOX, 1024);
    assert!(results.iter().all(|result| result.is_err()));
    assert_eq!(
        common::disk_count(&store, INBOX),
        0,
        "失败后不得残留半截/完整文件"
    );
    assert_eq!(index_count(&store), 0, "失败后索引不得留下不可达的行");
    let paths = store.mailbox_paths(INBOX).expect("邮箱路径");
    let tmp_left = fs::read_dir(&paths.tmp)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(tmp_left, 0, "失败回滚后 tmp/ 不应有残文件");
    // 配额缓存也不能被失败批次污染。
    assert_eq!(store.quota_snapshot().usage, 0);
}

#[test]
fn batched_recovers_after_injected_fsync_failure() {
    let ops = Arc::new(FailingFsync::failing());
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(
            2,
            Duration::from_millis(10),
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    let first = store.append(INBOX, b"fail\r\n");
    assert!(first.is_err(), "第一次必须失败");
    // 注入解除后同一 Store 必须继续可用（协调器不卡死）。
    ops.fail.store(false, Ordering::SeqCst);
    let stored = store
        .append(INBOX, b"ok\r\n")
        .expect("失败后仍可继续 APPEND");
    assert_eq!(common::disk_count(&store, INBOX), 1);
    assert_eq!(index_count(&store), 1);
    assert_eq!(read_acked(&store, INBOX, &stored), b"ok\r\n");
}

#[test]
fn batched_file_fsync_failure_never_renames_into_new() {
    /// 文件 fsync（`MaildirWriter::finish`）失败注入。
    #[derive(Debug, Default)]
    struct FailingFileFsync;
    impl FsyncOps for FailingFileFsync {
        fn sync_file(&self, _file: &fs::File, path: &Path) -> io::Result<()> {
            Err(io::Error::other(format!(
                "注入文件 fsync 失败: {}",
                path.display()
            )))
        }
    }
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(
            4,
            Duration::from_millis(10),
            Some(Arc::new(FailingFileFsync)),
        ),
    );
    let error = store
        .append(INBOX, b"body\r\n")
        .expect_err("文件 fsync 失败必须报错");
    assert!(error.is_transient());
    assert_eq!(
        common::disk_count(&store, INBOX),
        0,
        "文件未持久化前不得出现在 new/"
    );
    let paths = store.mailbox_paths(INBOX).expect("邮箱路径");
    let tmp_left = fs::read_dir(&paths.tmp)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(tmp_left, 0, "文件 fsync 失败要清掉 tmp 残文件");
}

// ---------------------------------------------------------------------------
// 5. 多邮箱 / MULTIAPPEND / 流式 / 边界
// ---------------------------------------------------------------------------

#[test]
fn batched_batch_across_mailboxes_fsyncs_each_dir_once() {
    let ops = Arc::new(CountingFsync::default());
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(
            2,
            Duration::from_secs(5),
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = [INBOX, "Sent"]
        .into_iter()
        .map(|mailbox| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                store.append(mailbox, common::payload(256, 7).as_slice())
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("线程正常结束").expect("APPEND 成功");
    }
    let metrics = store.metrics();
    assert_eq!(metrics.group_commits, 1, "两个邮箱的 APPEND 应在同一批");
    assert_eq!(metrics.dir_syncs, 2, "一批涉及两个目录时各 fsync 一次");
    assert_eq!(ops.dir_syncs.load(Ordering::SeqCst), 2);
}

#[test]
fn batched_multiappend_uses_single_dir_fsync() {
    let ops = Arc::new(CountingFsync::default());
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(
            4,
            Duration::from_millis(20),
            Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
        ),
    );
    let requests: Vec<AppendRequest> = (0..3)
        .map(|index| AppendRequest {
            bytes: common::payload(300 + index, index as u8),
            flags: Flags::empty(),
            internaldate: 1_700_000_000 + index as i64,
        })
        .collect();
    let stored = store
        .append_batch(INBOX, &requests)
        .expect("MULTIAPPEND 成功");
    assert_eq!(stored.len(), 3);
    for (message, request) in stored.iter().zip(&requests) {
        assert_eq!(read_acked(&store, INBOX, message), request.bytes);
    }
    let metrics = store.metrics();
    assert_eq!(metrics.appends, 3);
    assert_eq!(metrics.dir_syncs, 1, "MULTIAPPEND 整批只 fsync 一次目录");
    assert_eq!(ops.dir_syncs.load(Ordering::SeqCst), 1);
}

#[test]
fn batched_streaming_append_from_reader_is_durable() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(2, Duration::from_millis(10), None),
    );
    let payload = common::payload(4096, 42);
    let stored = store
        .append_from_reader(
            INBOX,
            io::Cursor::new(payload.clone()),
            Flags::empty(),
            1_700_000_000,
        )
        .expect("流式 APPEND 成功");
    assert_eq!(stored.size, 4096);
    assert_eq!(read_acked(&store, INBOX, &stored), payload);
}

#[test]
fn batched_empty_message_is_acked_and_durable() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(2, Duration::from_millis(10), None),
    );
    let stored = store.append(INBOX, b"").expect("空邮件 APPEND 成功");
    assert_eq!(stored.size, 0);
    assert_eq!(read_acked(&store, INBOX, &stored).len(), 0);
    assert_eq!(index_count(&store), 1);
}

#[test]
fn batched_selected_mailbox_still_reads_acked_message() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        batched_options(4, Duration::from_millis(10), None),
    );
    let stored = store
        .append(INBOX, b"Subject: hi\r\n\r\nbody\r\n")
        .expect("APPEND 成功");
    // SELECT 会把 new/ 文件认领到 cur/；ack 过的邮件必须仍可定位、内容不变。
    let selected = store.open_selected(INBOX).expect("SELECT");
    assert_eq!(selected.uids, vec![stored.uid]);
    let path = store
        .message_path(INBOX, stored.uid)
        .expect("查路径")
        .expect("文件存在");
    assert_eq!(
        fs::read(path).expect("读文件"),
        b"Subject: hi\r\n\r\nbody\r\n"
    );
    let entries = common::scan_all(&store, INBOX);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].dir, MaildirDir::Cur, "SELECT 后文件应在 cur/");
}

// ---------------------------------------------------------------------------
// 6. 默认策略（Always）回归
// ---------------------------------------------------------------------------

#[test]
fn always_mode_syncs_dir_per_append_and_never_groups() {
    let ops = Arc::new(CountingFsync::default());
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        StoreOptions {
            fsync_ops: Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
            ..StoreOptions::default()
        },
    );
    assert_eq!(store.fsync_policy(), FsyncPolicy::Always);
    assert_eq!(store.options().fsync_policy, FsyncPolicy::Always);
    for index in 0..4u8 {
        store
            .append(INBOX, &common::payload(64, index))
            .expect("APPEND 成功");
    }
    let metrics = store.metrics();
    assert_eq!(metrics.appends, 4);
    assert_eq!(metrics.file_syncs, 4, "每封一次文件 fsync");
    assert_eq!(metrics.dir_syncs, 4, "Always 模式每封一次目录 fsync");
    assert_eq!(metrics.group_commits, 0, "Always 模式不使用组提交");
    assert_eq!(ops.dir_syncs.load(Ordering::SeqCst), 4);
}

#[test]
fn always_mode_fsync_failure_is_reported() {
    let ops = Arc::new(FailingFsync::failing());
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(
        dir.path(),
        StoreOptions {
            fsync_ops: Some(Arc::clone(&ops) as Arc<dyn FsyncOps>),
            ..StoreOptions::default()
        },
    );
    let error = store
        .append(INBOX, b"body\r\n")
        .expect_err("目录 fsync 失败必须报错");
    assert!(error.is_transient());
    assert_eq!(store.metrics().appends, 0);
}

// ---------------------------------------------------------------------------
// 7. 环境变量注入（crash_test.sh --fsync-policy batched 用的同一通道）
// ---------------------------------------------------------------------------

#[test]
fn child_probe_env_policy() {
    let Ok(dir) = std::env::var("RUSTMAIL_TEST_POLICY_DIR") else {
        return; // 只由父测试通过 --exact 启动
    };
    let store = Store::open(Path::new(&dir), "alice").expect("子进程打开 Store");
    println!("POLICY {:?}", store.fsync_policy());
    assert!(store.fsync_policy().is_batched(), "环境变量应覆盖默认策略");
    store
        .append("INBOX", b"Subject: env\r\n\r\nbody\r\n")
        .expect("APPEND 成功");
    println!("APPENDED");
}

#[test]
fn env_variable_selects_batched_policy_in_child_process() {
    let dir = tempfile::tempdir().expect("临时目录");
    let exe = std::env::current_exe().expect("测试二进制路径");
    let output = std::process::Command::new(exe)
        .args(["--exact", "child_probe_env_policy", "--nocapture"])
        .env("RUSTMAIL_TEST_POLICY_DIR", dir.path())
        .env("RUSTMAIL_FSYNC_POLICY", "batched")
        .env("RUSTMAIL_FSYNC_MAX_BATCH", "16")
        .env("RUSTMAIL_FSYNC_MAX_DELAY_MS", "2")
        .output()
        .expect("启动子进程");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "子进程失败: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("POLICY Batched"),
        "环境变量应把默认策略切到 Batched，实际输出: {stdout}"
    );
    assert!(
        stdout.contains("APPENDED"),
        "子进程 APPEND 应成功: {stdout}"
    );
    // 子进程 ack 后退出：重开目录，文件必须在磁盘上。
    let store = Store::open(dir.path(), "alice").expect("父进程打开");
    assert_eq!(common::disk_count(&store, INBOX), 1);
}
