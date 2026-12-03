//! APPEND 三段式写路径测试的共享工具：可注入 `FsyncOps`、并发发射器与状态断言。
//!
//! 被 `tests/append_pipeline.rs` 与 `tests/append_concurrency.rs` 共用。
#![allow(dead_code)]

#[path = "../common/mod.rs"]
pub mod common;

// 测试文件 `use append_common::*;` 即可拿到这些常用依赖（glob 导入不会触发 unused 告警）。
#[allow(unused_imports)] // 各测试二进制用到的符号不同
pub use std::fs::{self, File};
#[allow(unused_imports)] // 各测试二进制用到的符号不同
pub use std::io::{self, Read};
pub use std::path::Path;
pub use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
pub use std::sync::{Arc, Barrier, Condvar, Mutex};
pub use std::time::{Duration, Instant};

#[allow(unused_imports)] // 各测试二进制用到的符号不同
pub use rustmail_store::{
    AppendRequest, Flags, FsyncOps, FsyncPolicy, INBOX, STREAM_CHUNK_BYTES, Store, StoreOptions,
    StoredMessage,
};

// ---------------------------------------------------------------------------
// 可注入的 fsync 实现
// ---------------------------------------------------------------------------

/// 计数并转发真实系统调用（ack 语义测试必须真的落盘）。
#[derive(Debug, Default)]
pub struct CountingFsync {
    pub file_syncs: AtomicU64,
    pub dir_syncs: AtomicU64,
}

impl FsyncOps for CountingFsync {
    fn sync_file(&self, file: &File, _path: &Path) -> io::Result<()> {
        self.file_syncs.fetch_add(1, Ordering::SeqCst);
        file.sync_all()
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        self.dir_syncs.fetch_add(1, Ordering::SeqCst);
        File::open(path)?.sync_all()
    }
}

/// 目录 fsync 故障注入（可开关）。
#[derive(Debug, Default)]
pub struct FailingDirFsync {
    pub fail: AtomicBool,
    pub dir_syncs: AtomicU64,
}

impl FailingDirFsync {
    pub fn new() -> Self {
        Self {
            fail: AtomicBool::new(true),
            dir_syncs: AtomicU64::new(0),
        }
    }
}

impl FsyncOps for FailingDirFsync {
    fn sync_file(&self, file: &File, _path: &Path) -> io::Result<()> {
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
        File::open(path)?.sync_all()
    }
}

/// 文件 fsync 故障注入：全部失败或第 N 次失败。
#[derive(Debug)]
pub struct FailingFileFsync {
    fail_at: Option<usize>,
    count: AtomicUsize,
}

impl FailingFileFsync {
    pub fn always() -> Self {
        Self {
            fail_at: None,
            count: AtomicUsize::new(0),
        }
    }

    pub fn nth(n: usize) -> Self {
        Self {
            fail_at: Some(n),
            count: AtomicUsize::new(0),
        }
    }
}

impl FsyncOps for FailingFileFsync {
    fn sync_file(&self, file: &File, path: &Path) -> io::Result<()> {
        let index = self.count.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_at.is_none_or(|n| n == index) {
            return Err(io::Error::other(format!(
                "注入文件 fsync 失败（第 {index} 次）: {}",
                path.display()
            )));
        }
        file.sync_all()
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        File::open(path)?.sync_all()
    }
}

/// 会合点：要求 `expected` 个线程**同时**进入 `sync_file`，证明 A 段的 `fsync(file)` 不持写锁。
///
/// 如果 `fsync(file)` 仍在写锁内，第一个线程会在这里等到超时（返回错误），测试失败。
#[derive(Debug)]
pub struct RendezvousFsync {
    expected: usize,
    entered: Mutex<usize>,
    cond: Condvar,
    pub dir_syncs: AtomicU64,
}

impl RendezvousFsync {
    pub fn new(expected: usize) -> Self {
        Self {
            expected,
            entered: Mutex::new(0),
            cond: Condvar::new(),
            dir_syncs: AtomicU64::new(0),
        }
    }
}

impl FsyncOps for RendezvousFsync {
    fn sync_file(&self, file: &File, _path: &Path) -> io::Result<()> {
        {
            let mut entered = self
                .entered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *entered += 1;
            self.cond.notify_all();
            let deadline = Instant::now() + Duration::from_secs(10);
            while *entered < self.expected {
                let now = Instant::now();
                if now >= deadline {
                    return Err(io::Error::other(format!(
                        "sync_file 只等到 {} / {} 个并发线程（A 段仍持写锁？）",
                        *entered, self.expected
                    )));
                }
                let (guard, _) = self
                    .cond
                    .wait_timeout(entered, deadline - now)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                entered = guard;
            }
        }
        file.sync_all()
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        self.dir_syncs.fetch_add(1, Ordering::SeqCst);
        File::open(path)?.sync_all()
    }
}

/// A 段闸门：`sync_file` 进入后**停住**并通知测试线程，直到测试线程调用
/// [`GatedFileSync::release`]。
///
/// `sync_file` 发生在 A 段（**不持写锁**），因此测试线程可以在这个窗口里确定性地
/// 执行并发 `RENAME` / `DELETE`，复现「A→B 之间邮箱被改名/删除」的真实竞态
/// （不需要靠压力测试碰运气）。见 `tests/rename_append.rs`。
#[derive(Debug, Default)]
pub struct GatedFileSync {
    state: Mutex<GateState>,
    cond: Condvar,
}

#[derive(Debug, Default)]
struct GateState {
    entered: bool,
    released: bool,
}

impl GatedFileSync {
    pub fn new() -> Self {
        Self::default()
    }

    /// 等 APPEND 进入 A 段的 `fsync(file)`（超时 panic：说明 A 段没有走到这里）。
    pub fn wait_entered(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !state.entered {
            let now = Instant::now();
            assert!(now < deadline, "APPEND 未在 10s 内进入 A 段 fsync(file)");
            let (guard, _) = self
                .cond
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = guard;
        }
    }

    /// 放行 A 段（测试线程完成并发改名/删除之后调用）。
    pub fn release(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.released = true;
        self.cond.notify_all();
    }
}

impl FsyncOps for GatedFileSync {
    fn sync_file(&self, file: &File, _path: &Path) -> io::Result<()> {
        file.sync_all()?;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.entered = true;
        self.cond.notify_all();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !state.released {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::other("A 段闸门 10s 内未被放行"));
            }
            let (guard, _) = self
                .cond
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = guard;
        }
        Ok(())
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        File::open(path)?.sync_all()
    }
}

/// C 段闸门：目录 fsync **先停住**（尚未真正 fsync），直到测试线程调用
/// [`GatedDirSync::release`] 才真正执行。
///
/// 用来确定性制造「B 段已提交（索引行 + 文件已在 `new/`）、C 段尚未持久化」的窗口：
/// 测试线程可以在这个窗口里并发 `DELETE` 邮箱，放行后目录已不存在，`fsync` 如实返回
/// `ENOENT`，正好走 C 段的错误分支。见 `tests/rename_append.rs`。
#[derive(Debug, Default)]
pub struct GatedDirSync {
    state: Mutex<GateState>,
    cond: Condvar,
    /// 只在第一次 `sync_dir` 停住；放行后（含 C 段重试）直接执行真实 fsync。
    gated_once: AtomicBool,
}

impl GatedDirSync {
    pub fn new() -> Self {
        Self::default()
    }

    /// 等 APPEND 进入 C 段的目录 fsync。
    pub fn wait_entered(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !state.entered {
            let now = Instant::now();
            assert!(now < deadline, "APPEND 未在 10s 内进入 C 段目录 fsync");
            let (guard, _) = self
                .cond
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = guard;
        }
    }

    /// 放行 C 段。
    pub fn release(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.released = true;
        self.cond.notify_all();
    }
}

impl FsyncOps for GatedDirSync {
    fn sync_file(&self, file: &File, _path: &Path) -> io::Result<()> {
        file.sync_all()
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        if !self.gated_once.swap(true, Ordering::SeqCst) {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.entered = true;
            self.cond.notify_all();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !state.released {
                let now = Instant::now();
                if now >= deadline {
                    return Err(io::Error::other("C 段闸门 10s 内未被放行"));
                }
                let (guard, _) = self
                    .cond
                    .wait_timeout(state, deadline - now)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state = guard;
            }
        }
        File::open(path)?.sync_all()
    }
}

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

pub fn options(policy: FsyncPolicy, ops: Option<Arc<dyn FsyncOps>>) -> StoreOptions {
    StoreOptions {
        fsync_policy: policy,
        fsync_ops: ops,
        ..StoreOptions::default()
    }
}

pub fn open(dir: &Path, options: StoreOptions) -> Arc<Store> {
    Arc::new(Store::open_with(dir, "alice", options).expect("打开 Store"))
}

pub fn tmp_count(store: &Store, mailbox: &str) -> usize {
    let paths = store.mailbox_paths(mailbox).expect("邮箱路径");
    fs::read_dir(&paths.tmp)
        .map(|entries| entries.filter_map(Result::ok).count())
        .unwrap_or(0)
}

pub fn disk_count(store: &Store, mailbox: &str) -> usize {
    common::disk_count(store, mailbox)
}

pub fn index_count(store: &Store, mailbox: &str) -> usize {
    let meta = store
        .index()
        .mailbox_by_name(mailbox)
        .expect("索引可用")
        .unwrap_or_else(|| panic!("邮箱 {mailbox} 不存在"));
    store.index().message_count(meta.id).expect("读索引") as usize
}

/// 并发发起 `count` 个 APPEND，返回每个线程的结果。
pub fn append_threads(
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

/// 并发 APPEND 后校验：UID 唯一、连续 1..=N、索引/磁盘/校准一致。
pub fn assert_concurrent_state(store: &Arc<Store>, count: usize) {
    let mut uids: Vec<u32> = Vec::with_capacity(count);
    for (index, result) in append_threads(store, count, INBOX, 2048)
        .into_iter()
        .enumerate()
    {
        let stored =
            result.unwrap_or_else(|error| panic!("第 {index} 个并发 APPEND 失败: {error}"));
        uids.push(stored.uid);
    }
    uids.sort_unstable();
    assert_eq!(
        uids,
        (1..=count as u32).collect::<Vec<_>>(),
        "UID 必须唯一且连续"
    );
    assert_eq!(index_count(store, INBOX), count);
    assert_eq!(disk_count(store, INBOX), count);
    let report = store.calibrate(INBOX).expect("校准");
    assert!(
        !report.is_dirty(),
        "并发 APPEND 后校准不应有差异: {report:?}"
    );
}
