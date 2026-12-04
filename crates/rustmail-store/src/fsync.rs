//! fsync 策略、可注入的 fsync 实现与组提交（group commit）。
//!
//! # 两种策略
//!
//! - [`FsyncPolicy::Always`]（**默认**）：每个 APPEND 返回前 `fsync(file)` + `fsync(dir)`，
//!   与 M0 语义完全一致；
//! - [`FsyncPolicy::Batched`]：并发 APPEND 在 `tmp → new/` rename 之后进入组提交队列，
//!   由批次 leader 在 `max_delay` 内收集最多 `max_batch` 个请求，对涉及到的**目录各 fsync 一次**，
//!   然后唤醒整批等待者。
//!
//! # 语义红线（`docs/architecture/storage.md` §5.2）
//!
//! 1. **ack 即持久化**：APPEND 返回成功之前，覆盖它的那次目录 fsync 必须已经完成；
//! 2. **失败必传**：批次内任一目录 fsync 失败，该批**所有**等待者都收到错误，
//!    调用方据此删除文件、回 4xx，绝不静默成功；
//! 3. **文件 fsync 不合并**：数据块无法跨文件合并，`Batched` 只合并目录 fsync
//!    （目录项持久化是唯一能安全批量化的部分）。
//!
//! # 注入点
//!
//! [`FsyncOps`] 是 fsync 的唯一入口：生产用 [`SystemFsync`]，测试可注入计数 / 故障实现
//! （见 `crates/rustmail-store/tests/group_commit.rs`）。`FsyncOps` 的实现**不得 panic**；
//! 若 leader 在 flush 中 panic，`FlushGuard` 会给整批等待者补发错误，避免永久挂起。

use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::error::{Result, StoreError};

/// 默认批大小上限（并发 APPEND 共享一次目录 fsync 的最大条数）。
pub const DEFAULT_MAX_BATCH: usize = 128;
/// 默认批收集延迟上限（leader 最多等这么久来凑批）。
pub const DEFAULT_MAX_DELAY: Duration = Duration::from_millis(5);
/// 批大小硬上限（防御配置错误导致的延迟/内存失控）。
pub const MAX_BATCH_LIMIT: usize = 4096;
/// 收集延迟硬上限（ack 延迟上限；配置超过即夹紧）。
pub const MAX_DELAY_LIMIT: Duration = Duration::from_secs(5);

/// 策略环境变量：`always` / `batched`。
pub const ENV_POLICY: &str = "RUSTMAIL_FSYNC_POLICY";
/// `Batched` 的批大小覆盖。
pub const ENV_MAX_BATCH: &str = "RUSTMAIL_FSYNC_MAX_BATCH";
/// `Batched` 的收集延迟（毫秒）覆盖。
pub const ENV_MAX_DELAY_MS: &str = "RUSTMAIL_FSYNC_MAX_DELAY_MS";

/// 落盘持久化策略（`docs/architecture/storage.md` §5.2）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FsyncPolicy {
    /// 每个 APPEND 自己 fsync 文件 + 目录（默认，行为与 M0 一致）。
    #[default]
    Always,
    /// 并发 APPEND 组提交：一批共享一次目录 fsync。
    Batched {
        /// 一批最多合并多少个 APPEND。
        max_batch: usize,
        /// leader 最多等待多久来凑批（ack 延迟上界）。
        max_delay: Duration,
    },
}

impl FsyncPolicy {
    /// 用默认参数构造 `Batched`（`max_batch = 128`、`max_delay = 5ms`）。
    pub fn batched() -> Self {
        Self::Batched {
            max_batch: DEFAULT_MAX_BATCH,
            max_delay: DEFAULT_MAX_DELAY,
        }
    }

    /// 是否启用组提交。
    pub fn is_batched(&self) -> bool {
        matches!(self, Self::Batched { .. })
    }

    /// 夹紧到合法区间：`max_batch ≥ 1`、`max_delay ≤ 5s`。
    ///
    /// 配置错误（0 批、超长延迟）不应 panic，也不应让 ack 无限期延长。
    pub fn normalized(self) -> Self {
        match self {
            Self::Always => Self::Always,
            Self::Batched {
                max_batch,
                max_delay,
            } => Self::Batched {
                max_batch: max_batch.clamp(1, MAX_BATCH_LIMIT),
                max_delay: max_delay.min(MAX_DELAY_LIMIT),
            },
        }
    }

    /// 从键值查找函数解析策略（便于单元测试；[`Self::from_env`] 是它的环境变量版本）。
    ///
    /// 只认 `always` / `off` / `batched`；未设置或非法时返回 `None`。
    pub fn from_lookup(mut lookup: impl FnMut(&str) -> Option<String>) -> Option<Self> {
        let raw = lookup(ENV_POLICY)?;
        match raw.trim().to_ascii_lowercase().as_str() {
            "always" | "off" | "" => Some(Self::Always),
            "batched" | "batch" => {
                let max_batch = lookup(ENV_MAX_BATCH)
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(DEFAULT_MAX_BATCH);
                let max_delay = lookup(ENV_MAX_DELAY_MS)
                    .and_then(|value| value.trim().parse::<u64>().ok())
                    .map(Duration::from_millis)
                    .unwrap_or(DEFAULT_MAX_DELAY);
                Some(
                    Self::Batched {
                        max_batch,
                        max_delay,
                    }
                    .normalized(),
                )
            }
            _ => None,
        }
    }

    /// 读取环境变量覆盖（测试 / 运维注入；默认策略不受影响）。
    ///
    /// 仅当 [`ENV_POLICY`] 存在时生效；非法值只告警、保持调用方传入的策略不变。
    pub fn from_env() -> Option<Self> {
        let raw = std::env::var(ENV_POLICY).ok()?;
        match Self::from_lookup(|key| std::env::var(key).ok()) {
            Some(policy) => {
                tracing::info!(value = %raw, ?policy, "按环境变量覆盖 fsync 策略");
                Some(policy)
            }
            None => {
                tracing::warn!(value = %raw, "忽略非法的 fsync 策略环境变量");
                None
            }
        }
    }
}

/// fsync 的可注入实现：生产用 [`SystemFsync`]，测试可注入计数 / 故障。
///
/// 默认方法走真实系统调用；实现者只需覆盖需要观测/注入的方法。
pub trait FsyncOps: Send + Sync {
    /// `fsync` 一个已打开的文件（数据 + 元数据）。
    fn sync_file(&self, file: &File, _path: &Path) -> io::Result<()> {
        file.sync_all()
    }

    /// `fsync` 一个目录（保证 rename 的目录项持久化）。
    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        let dir = File::open(path)?;
        dir.sync_all()
    }
}

/// 真实系统 fsync（默认实现）。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemFsync;

impl FsyncOps for SystemFsync {}

/// 一次目录 fsync 失败的可克隆描述。
///
/// [`std::io::Error`] 不可 Clone，而组提交要把同一个错误发给整批等待者，
/// 因此保存 `kind + message` 并在返回时重建（保留 `is_transient` 语义）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SyncFailure {
    pub(crate) path: PathBuf,
    pub(crate) kind: io::ErrorKind,
    pub(crate) message: String,
}

impl SyncFailure {
    pub(crate) fn new(path: &Path, error: io::Error) -> Self {
        Self {
            path: path.to_path_buf(),
            kind: error.kind(),
            message: error.to_string(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            path: PathBuf::from("<sync-group>"),
            kind: io::ErrorKind::Other,
            message: message.into(),
        }
    }

    pub(crate) fn into_store_error(self) -> StoreError {
        StoreError::io(
            self.path,
            io::Error::new(self.kind, format!("fsync 失败: {}", self.message)),
        )
    }
}

/// 一次组提交的结果（leader 与等待者各拿到一份）。
#[derive(Debug, Clone)]
pub(crate) struct BatchOutcome {
    /// 本线程是否是批次 leader（只有 leader 的 `dir_syncs` 计入计数器）。
    pub(crate) leader: bool,
    /// 本批实际执行的目录 fsync 次数。
    pub(crate) dir_syncs: u64,
    pub(crate) failure: Option<SyncFailure>,
}

impl BatchOutcome {
    fn error(&self) -> Option<StoreError> {
        self.failure.clone().map(SyncFailure::into_store_error)
    }
}

/// fsync 引擎：策略 + 实现 + （可选的）组提交协调器。
pub(crate) struct FsyncEngine {
    policy: FsyncPolicy,
    ops: Arc<dyn FsyncOps>,
    group: Option<SyncGroup>,
}

impl FsyncEngine {
    pub(crate) fn new(policy: FsyncPolicy, ops: Arc<dyn FsyncOps>) -> Self {
        let policy = policy.normalized();
        let group = match policy {
            FsyncPolicy::Always => None,
            FsyncPolicy::Batched {
                max_batch,
                max_delay,
            } => Some(SyncGroup::new(max_batch, max_delay, Arc::clone(&ops))),
        };
        Self { policy, ops, group }
    }

    pub(crate) fn policy(&self) -> FsyncPolicy {
        self.policy
    }

    pub(crate) fn is_batched(&self) -> bool {
        self.group.is_some()
    }

    /// 文件 fsync 使用的注入实现（传给 [`crate::maildir::MaildirWriter`]）。
    pub(crate) fn ops(&self) -> Arc<dyn FsyncOps> {
        Arc::clone(&self.ops)
    }

    /// 同步 fsync 一个目录：`Always` 路径 / `Batched` 的非 APPEND 路径（flag rename 等）。
    pub(crate) fn sync_dir(&self, path: &Path) -> Result<()> {
        self.ops
            .sync_dir(path)
            .map_err(|error| StoreError::io(path, error))
    }

    /// 把目录交给组提交，**阻塞**到覆盖本请求的那次目录 fsync 完成。
    ///
    /// `in_flight` 是调用方 Store 当前在飞的 APPEND 数（含本请求）。leader 只等到
    /// 「所有这些请求都已加入本批」或 `max_delay` 到点就 flush：
    ///
    /// - 单条连接（`in_flight == 1`）立即 flush，不为凑批白付一次延迟；
    /// - 2 条并发连接在双方都进入提交段后立即 flush，不必干等满 `max_delay`；
    /// - 高并发时仍受 `max_batch` 与 `max_delay` 双上限约束，避免 ack 延迟失控。
    ///
    /// 调用方必须在返回成功后才对客户端 ack（语义红线）。
    pub(crate) fn submit(&self, dir: PathBuf, in_flight: usize) -> BatchOutcome {
        match &self.group {
            Some(group) => group.submit(dir, in_flight),
            // 只有 Batched 会走到这里；误用时退化为同步 fsync，语义不降级。
            None => {
                let failure = self
                    .ops
                    .sync_dir(&dir)
                    .err()
                    .map(|error| SyncFailure::new(&dir, error));
                BatchOutcome {
                    leader: true,
                    dir_syncs: 1,
                    failure,
                }
            }
        }
    }

    /// 便捷入口：`submit` + 错误转换。
    pub(crate) fn submit_checked(&self, dir: PathBuf, in_flight: usize) -> Result<BatchOutcome> {
        let outcome = self.submit(dir, in_flight);
        match outcome.error() {
            Some(error) => Err(error),
            None => Ok(outcome),
        }
    }
}

impl std::fmt::Debug for FsyncEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsyncEngine")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// 组提交协调器：收集请求 → 由 leader 合并目录 → 通知整批等待者。
struct SyncGroup {
    max_batch: usize,
    max_delay: Duration,
    ops: Arc<dyn FsyncOps>,
    state: Mutex<GroupState>,
    cond: Condvar,
}

struct GroupState {
    phase: Phase,
    /// 当前收集批次里的请求数（含 leader）。
    pending: usize,
    /// 当前收集批次涉及的目录（去重后每个目录只 fsync 一次）。
    dirs: BTreeSet<PathBuf>,
    next_generation: u64,
}

enum Phase {
    Idle,
    /// 正在收集一批请求（leader 已选出）。
    Collecting(Arc<BatchTicket>),
    /// 一批已在 fsync 中；此时到达的请求必须等下一批（不能保证覆盖本次 rename）。
    Flushing,
}

/// 一批请求的完成通知（每个请求共享同一个 ticket）。
struct BatchTicket {
    #[allow(dead_code)]
    generation: u64,
    result: Mutex<Option<BatchResult>>,
    cond: Condvar,
}

impl BatchTicket {
    fn new(generation: u64) -> Self {
        Self {
            generation,
            result: Mutex::new(None),
            cond: Condvar::new(),
        }
    }
}

#[derive(Clone)]
struct BatchResult {
    dir_syncs: u64,
    failure: Option<SyncFailure>,
}

impl SyncGroup {
    fn new(max_batch: usize, max_delay: Duration, ops: Arc<dyn FsyncOps>) -> Self {
        Self {
            max_batch,
            max_delay,
            ops,
            state: Mutex::new(GroupState {
                phase: Phase::Idle,
                pending: 0,
                dirs: BTreeSet::new(),
                next_generation: 1,
            }),
            cond: Condvar::new(),
        }
    }

    /// 登记一次目录 fsync 请求并等到覆盖它的批次完成。
    ///
    /// `in_flight` 是调用方当前在飞的 APPEND 数（含自己）。leader 的凑批目标是
    /// `min(in_flight, max_batch)`：所有在飞请求都进批后立即 flush，不必干等满
    /// `max_delay`（`in_flight == 1` 时目标为 1，等价于「单连接不等待」）。
    fn submit(&self, dir: PathBuf, in_flight: usize) -> BatchOutcome {
        let mut state = lock(&self.state);
        let (ticket, leader) = loop {
            match &state.phase {
                Phase::Idle => {
                    let generation = state.next_generation;
                    state.next_generation = generation.wrapping_add(1);
                    let ticket = Arc::new(BatchTicket::new(generation));
                    state.pending = 1; // leader 自己
                    state.dirs.clear();
                    state.dirs.insert(dir.clone());
                    state.phase = Phase::Collecting(Arc::clone(&ticket));
                    break (ticket, true);
                }
                Phase::Collecting(ticket) => {
                    let ticket = Arc::clone(ticket);
                    state.pending += 1;
                    state.dirs.insert(dir.clone());
                    // 叫醒 leader：可能刚好凑满一批，不必等满 max_delay。
                    self.cond.notify_all();
                    break (ticket, false);
                }
                // 上一批已在 fsync 中：它没覆盖我们的 rename，必须等它结束再开新批。
                Phase::Flushing => state = wait(&self.cond, state),
            }
        };
        if !leader {
            drop(state);
            return self.wait_ticket(&ticket, false);
        }

        // leader：凑批（在飞请求全部进批、凑满 max_batch 或 max_delay 到点立即 flush）。
        let target = in_flight.clamp(1, self.max_batch);
        let deadline = Instant::now() + self.max_delay;
        while state.pending < target {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            state = wait_timeout(&self.cond, state, deadline - now);
        }
        let dirs = std::mem::take(&mut state.dirs);
        state.pending = 0;
        state.phase = Phase::Flushing;
        drop(state);

        // panic 兜底：flush 中途 panic 也要唤醒整批等待者，不能永久挂起。
        let mut guard = FlushGuard {
            group: self,
            ticket: Arc::clone(&ticket),
            published: false,
        };
        let mut dir_syncs = 0u64;
        let mut failure = None;
        for dir in dirs {
            dir_syncs += 1;
            if let Err(error) = self.ops.sync_dir(&dir) {
                failure = Some(SyncFailure::new(&dir, error));
                break; // 该批整体失败，其余目录不必再 fsync
            }
        }
        guard.publish(BatchResult {
            dir_syncs,
            failure: failure.clone(),
        });
        BatchOutcome {
            leader: true,
            dir_syncs,
            failure,
        }
    }

    fn wait_ticket(&self, ticket: &Arc<BatchTicket>, leader: bool) -> BatchOutcome {
        let mut slot = lock(&ticket.result);
        loop {
            if let Some(result) = slot.as_ref() {
                return BatchOutcome {
                    leader,
                    dir_syncs: result.dir_syncs,
                    failure: result.failure.clone(),
                };
            }
            slot = wait(&ticket.cond, slot);
        }
    }
}

/// 批次收尾守卫：正常路径调用 [`Self::publish`]；panic 展开时由 Drop 补发错误。
struct FlushGuard<'a> {
    group: &'a SyncGroup,
    ticket: Arc<BatchTicket>,
    published: bool,
}

impl FlushGuard<'_> {
    fn publish(&mut self, result: BatchResult) {
        self.published = true;
        self.finish(result);
    }

    fn finish(&self, result: BatchResult) {
        {
            let mut slot = lock(&self.ticket.result);
            *slot = Some(result);
        }
        self.ticket.cond.notify_all();
        // 回到 Idle，让 Flushing 期间到达的请求重新竞选下一批 leader。
        let mut state = lock(&self.group.state);
        state.phase = Phase::Idle;
        state.pending = 0;
        state.dirs.clear();
        self.group.cond.notify_all();
    }
}

impl Drop for FlushGuard<'_> {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        self.finish(BatchResult {
            dir_syncs: 0,
            failure: Some(SyncFailure::internal(
                "fsync 批次在完成前中断（leader panic）",
            )),
        });
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // 组提交不依赖"持锁 panic 后状态必损坏"的假设：poison 后继续用，错误由 ticket 传播。
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wait<'a, T>(cond: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cond.wait(guard)
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wait_timeout<'a, T>(
    cond: &Condvar,
    guard: MutexGuard<'a, T>,
    timeout: Duration,
) -> MutexGuard<'a, T> {
    cond.wait_timeout(guard, timeout)
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// 只统计目录 fsync 次数的实现（文件 fsync 走默认真实调用）。
    #[derive(Default)]
    struct CountingFsync {
        dir_syncs: AtomicUsize,
        file_syncs: AtomicUsize,
    }

    impl FsyncOps for CountingFsync {
        fn sync_file(&self, file: &File, _path: &Path) -> io::Result<()> {
            self.file_syncs.fetch_add(1, Ordering::SeqCst);
            file.sync_all()
        }

        fn sync_dir(&self, _path: &Path) -> io::Result<()> {
            self.dir_syncs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn engine(policy: FsyncPolicy, ops: Arc<dyn FsyncOps>) -> FsyncEngine {
        FsyncEngine::new(policy, ops)
    }

    #[test]
    fn default_policy_is_always() {
        assert_eq!(FsyncPolicy::default(), FsyncPolicy::Always);
        assert!(!FsyncPolicy::default().is_batched());
        assert!(FsyncPolicy::batched().is_batched());
    }

    #[test]
    fn normalized_clamps_bad_configuration() {
        let clamped = FsyncPolicy::Batched {
            max_batch: 0,
            max_delay: Duration::from_secs(60),
        }
        .normalized();
        assert_eq!(
            clamped,
            FsyncPolicy::Batched {
                max_batch: 1,
                max_delay: MAX_DELAY_LIMIT,
            }
        );
        let huge = FsyncPolicy::Batched {
            max_batch: usize::MAX,
            max_delay: Duration::ZERO,
        }
        .normalized();
        assert_eq!(
            huge,
            FsyncPolicy::Batched {
                max_batch: MAX_BATCH_LIMIT,
                max_delay: Duration::ZERO,
            }
        );
        assert_eq!(FsyncPolicy::Always.normalized(), FsyncPolicy::Always);
    }

    #[test]
    fn policy_parses_from_lookup() {
        let from = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            FsyncPolicy::from_lookup(|key| {
                pairs
                    .iter()
                    .find(|(name, _)| name == key)
                    .map(|(_, value)| value.clone())
            })
        };
        assert_eq!(from(&[]), None, "未设置环境变量时保持调用方策略");
        assert_eq!(from(&[(ENV_POLICY, "always")]), Some(FsyncPolicy::Always));
        assert_eq!(
            from(&[(ENV_POLICY, " Batched ")]),
            Some(FsyncPolicy::batched())
        );
        assert_eq!(
            from(&[
                (ENV_POLICY, "batched"),
                (ENV_MAX_BATCH, "8"),
                (ENV_MAX_DELAY_MS, "2"),
            ]),
            Some(FsyncPolicy::Batched {
                max_batch: 8,
                max_delay: Duration::from_millis(2),
            })
        );
        assert_eq!(from(&[(ENV_POLICY, "sometimes")]), None);
    }

    #[test]
    fn leader_collects_full_batch_into_single_dir_fsync() {
        let ops = Arc::new(CountingFsync::default());
        let engine = Arc::new(engine(
            FsyncPolicy::Batched {
                max_batch: 4,
                max_delay: Duration::from_secs(2),
            },
            Arc::clone(&ops) as Arc<dyn FsyncOps>,
        ));
        let dir = std::env::temp_dir().join("rustmail-sync-group-test");
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let engine = Arc::clone(&engine);
            let barrier = Arc::clone(&barrier);
            let dir = dir.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                engine.submit(dir, 4)
            }));
        }
        let outcomes: Vec<BatchOutcome> = handles
            .into_iter()
            .map(|handle| handle.join().expect("线程正常结束"))
            .collect();
        assert!(outcomes.iter().all(|outcome| outcome.failure.is_none()));
        assert_eq!(
            outcomes.iter().filter(|outcome| outcome.leader).count(),
            1,
            "一批只有一个 leader"
        );
        assert_eq!(
            ops.dir_syncs.load(Ordering::SeqCst),
            1,
            "同一目录在一批里只 fsync 一次"
        );
    }

    #[test]
    fn batch_failure_is_delivered_to_every_waiter() {
        struct Failing;
        impl FsyncOps for Failing {
            fn sync_dir(&self, path: &Path) -> io::Result<()> {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    path.display().to_string(),
                ))
            }
        }
        let engine = Arc::new(engine(
            FsyncPolicy::Batched {
                max_batch: 3,
                max_delay: Duration::from_secs(2),
            },
            Arc::new(Failing),
        ));
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let dir = std::env::temp_dir().join("rustmail-sync-group-fail");
        let handles: Vec<_> = (0..3)
            .map(|_| {
                let engine = Arc::clone(&engine);
                let barrier = Arc::clone(&barrier);
                let dir = dir.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    engine.submit(dir, 3)
                })
            })
            .collect();
        for handle in handles {
            let outcome = handle.join().expect("线程正常结束");
            let error = outcome.failure.expect("整批等待者都必须收到错误");
            assert_eq!(error.kind, io::ErrorKind::PermissionDenied);
            assert!(
                outcome.leader || outcome.dir_syncs >= 1,
                "等待者也能看到批次结果"
            );
        }
    }

    #[test]
    fn group_recovers_after_a_failure() {
        struct Flaky {
            fail_next: AtomicUsize,
        }
        impl FsyncOps for Flaky {
            fn sync_dir(&self, path: &Path) -> io::Result<()> {
                if self.fail_next.fetch_sub(1, Ordering::SeqCst) > 0 {
                    return Err(io::Error::other(path.display().to_string()));
                }
                Ok(())
            }
        }
        let ops = Arc::new(Flaky {
            fail_next: AtomicUsize::new(1),
        });
        let engine = engine(
            FsyncPolicy::Batched {
                max_batch: 1,
                max_delay: Duration::from_millis(1),
            },
            ops,
        );
        let dir = std::env::temp_dir().join("rustmail-sync-group-recover");
        assert!(
            engine.submit(dir.clone(), 1).failure.is_some(),
            "第一次失败"
        );
        assert!(
            engine.submit(dir, 1).failure.is_none(),
            "失败后组提交仍可继续工作"
        );
    }

    #[test]
    fn batch_spans_multiple_dirs_and_syncs_each_once() {
        let ops = Arc::new(CountingFsync::default());
        let engine = Arc::new(engine(
            FsyncPolicy::Batched {
                max_batch: 2,
                max_delay: Duration::from_secs(2),
            },
            Arc::clone(&ops) as Arc<dyn FsyncOps>,
        ));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = [0u8, 1]
            .into_iter()
            .map(|index| {
                let engine = Arc::clone(&engine);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    engine.submit(
                        std::env::temp_dir().join(format!("rustmail-sync-dir-{index}")),
                        2,
                    )
                })
            })
            .collect();
        for handle in handles {
            assert!(handle.join().expect("线程正常结束").failure.is_none());
        }
        assert_eq!(
            ops.dir_syncs.load(Ordering::SeqCst),
            2,
            "一批里两个目录各 fsync 一次"
        );
    }

    #[test]
    fn always_policy_syncs_synchronously() {
        let ops = Arc::new(CountingFsync::default());
        let engine = engine(FsyncPolicy::Always, Arc::clone(&ops) as Arc<dyn FsyncOps>);
        assert!(!engine.is_batched());
        let dir = std::env::temp_dir().join("rustmail-sync-always");
        let outcome = engine.submit(dir, 1);
        assert!(outcome.leader);
        assert_eq!(outcome.dir_syncs, 1);
        assert_eq!(ops.dir_syncs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn leader_panic_does_not_wedge_followers() {
        struct PanicOnce {
            panicked: AtomicUsize,
        }
        impl FsyncOps for PanicOnce {
            fn sync_dir(&self, path: &Path) -> io::Result<()> {
                if self.panicked.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("注入 fsync panic: {}", path.display());
                }
                Ok(())
            }
        }
        let ops = Arc::new(PanicOnce {
            panicked: AtomicUsize::new(0),
        });
        let engine = Arc::new(engine(
            FsyncPolicy::Batched {
                max_batch: 2,
                max_delay: Duration::from_secs(2),
            },
            ops,
        ));
        let dir = std::env::temp_dir().join("rustmail-sync-panic");
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let spawn = |engine: Arc<FsyncEngine>, barrier: Arc<std::sync::Barrier>, dir: PathBuf| {
            std::thread::spawn(move || {
                barrier.wait();
                engine.submit(dir, 2)
            })
        };
        let first = spawn(Arc::clone(&engine), Arc::clone(&barrier), dir.clone());
        let second = spawn(Arc::clone(&engine), Arc::clone(&barrier), dir);
        // 两个线程恰好一个成为 leader 并 panic，另一个作为等待者必须拿到错误而不是挂起。
        let results = [first.join(), second.join()];
        let panicked = results.iter().filter(|result| result.is_err()).count();
        let succeeded = results
            .iter()
            .filter_map(|result| result.as_ref().ok())
            .filter(|outcome| outcome.failure.is_some())
            .count();
        assert_eq!(panicked, 1, "只有一个 leader 触发注入 panic");
        assert_eq!(succeeded, 1, "等待者必须收到错误而不是永久挂起");
    }
}
