//! 每用户存储门面：[`Store`] 组合 Maildir 与 SQLite 索引，对外提供 IMAP/SMTP 需要的
//! 原子写路径、flag 修改、`\Recent` 认领、配额校验与校准入口。
//!
//! # 写路径（`docs/architecture/storage.md` §5）
//!
//! APPEND 分三段（实现见 `crate::append` 与 `crate::commit`）：
//!
//! ```text
//! A 写盘: 解析名字(持锁,微秒) → 建 tmp/ → 写内容 → fsync(file)
//! B 持锁: 配额校验 → 分配 UID → rename(tmp → new/) → 索引事务
//! C 锁外: 目录 fsync（Always 本线程 / Batched 组提交）→ ack
//! ```
//!
//! 慢操作（写正文、`fsync(file)`、目录 fsync）都在写锁之外，并发 APPEND 因此能重叠；
//! 锁内只剩「A 段的名字解析 + 建暂存文件」与「B 段的 UID 分配 + 索引事务」（SQLite 单写者）。
//!
//! 目录持久化有两种策略（[`FsyncPolicy`]，默认 [`FsyncPolicy::Always`]）：
//!
//! - `Always`：每个 APPEND 在锁外自己 `fsync(new/)`，失败即回滚；
//! - `Batched`：写索引后把目录交给组提交协调器，由批次 leader 合并目录 fsync，
//!   覆盖它的那次 fsync 完成才返回成功（「ack 即持久化」）。
//!
//! 任何一步之后进程被杀：`tmp/` 残文件由 reaper 清理；已在 `new/` 的完整文件由
//! [`Store::calibrate`] / [`Store::recover`] 补录，`UID` 从文件名复用。
//!
//! # 锁
//!
//! 同一用户的写操作（append / store / expunge / 校准）由一把进程内 [`Mutex`] 串行化。
//! APPEND 的锁内部分只有「A 段解析名字 + 建暂存文件」与「B 段 UID + 索引事务」；
//! 写正文、`fsync(file)`、目录 fsync 都在锁外，因此同一用户的并发 APPEND 不再互相等待
//! 写盘与 fsync。A 段的名字解析必须与 `RENAME` 互斥（`RENAME` 的磁盘改名与索引改名之间
//! 有撕裂窗口），并发改名期间 APPEND 的一致视图见 `docs/architecture/storage.md` §6.1。
//! 读操作（元数据、配额、状态）走 WAL 读连接，无需持写锁。协议层在 async 上下文必须使用
//! [`crate::AsyncStore`]（内部 `spawn_blocking`）。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use crate::error::{Result, StoreError};
use crate::flags::{Flags, Keywords};
use crate::fsync::{FsyncEngine, FsyncOps, FsyncPolicy, SystemFsync};
use crate::index::{Index, MailboxMeta, MailboxStats, NewMessage};
use crate::lock_unpoison;
use crate::maildir::{
    DEFAULT_MAILBOXES, DiskEntry, FilenameContext, INBOX, MailboxPaths, MaildirDir, MaildirLayout,
    MaildirWriter, normalize_mailbox_name, tmp_filename, with_flags,
};
use crate::quota::{Quota, QuotaSnapshot};
use crate::recent;

/// 流式读邮件时固定使用的块大小（内存上限，不随邮件大小增长）。
pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// [`Store`] 的可调参数。默认值对齐 `rustmail-core` 的 `StorageConfig` 默认值。
#[derive(Clone)]
pub struct StoreOptions {
    /// 单用户 STORAGE 配额上限（字节），默认 1 GiB（`quota_default_mib = 1024`）。
    pub quota_limit: u64,
    /// 单封邮件上限（字节），默认 50 MiB（`limits.max_message_size` 默认值）。
    pub max_message_size: u64,
    /// 写入文件名中的 host 段（建议传配置的 `server.hostname`）。
    pub host: String,
    /// `tmp/` 残文件保留时间，超过即被 reaper 清理。
    pub tmp_max_age: Duration,
    /// fsync 策略：默认 [`FsyncPolicy::Always`]（行为与 M0 一致）；
    /// `Batched` 见 `docs/architecture/storage.md` §5.2。
    ///
    /// 也可用环境变量 `RUSTMAIL_FSYNC_POLICY` 覆盖（测试 / 运维注入，见
    /// [`crate::fsync::FsyncPolicy::from_env`]）。
    pub fsync_policy: FsyncPolicy,
    /// 可注入的 fsync 实现：`None` = 真实系统调用（[`SystemFsync`]）。
    ///
    /// **仅供测试**计数 / 故障注入，生产不要设置。
    pub fsync_ops: Option<Arc<dyn FsyncOps>>,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            quota_limit: 1024 * 1024 * 1024,
            max_message_size: 50 * 1024 * 1024,
            host: "localhost".to_string(),
            tmp_max_age: Duration::from_secs(24 * 60 * 60),
            fsync_policy: FsyncPolicy::Always,
            fsync_ops: None,
        }
    }
}

impl std::fmt::Debug for StoreOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreOptions")
            .field("quota_limit", &self.quota_limit)
            .field("max_message_size", &self.max_message_size)
            .field("host", &self.host)
            .field("tmp_max_age", &self.tmp_max_age)
            .field("fsync_policy", &self.fsync_policy)
            .field("fsync_ops", &self.fsync_ops.as_ref().map(|_| "<injected>"))
            .finish()
    }
}

impl StoreOptions {
    /// 应用环境变量覆盖（测试 / 运维注入；未设置时原样返回）。
    fn with_env_overrides(mut self) -> Self {
        if let Some(policy) = FsyncPolicy::from_env() {
            self.fsync_policy = policy;
        }
        self
    }
}

/// 落盘成功后的邮件标识（`APPEND` / `COPY` 应答与索引行一一对应）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub uid: u32,
    pub filename: String,
    pub size: u64,
    pub internaldate: i64,
    pub flags: Flags,
    pub modseq: u64,
}

/// 批量 APPEND 的单项输入（MULTIAPPEND 用；失败时整批回滚索引，已写盘文件由校准接管）。
#[derive(Debug, Clone)]
pub struct AppendRequest {
    pub bytes: Vec<u8>,
    pub flags: Flags,
    pub internaldate: i64,
}

/// `SELECT` / `EXAMINE` 快照（seq→uid 由调用方用 `messages` 顺序得到）。
#[derive(Debug, Clone)]
pub struct SelectedMailbox {
    pub meta: MailboxMeta,
    /// seqno 顺序的 UID 列表（`seqno - 1` 即下标），不预加载邮件元数据。
    pub uids: Vec<u32>,
    /// 本次会话新认领的 `\Recent` UID（其他会话不会再看到）。
    pub recent_uids: Vec<u32>,
    pub stats: MailboxStats,
}

/// 校准差异报告（日志/监控用；`total_changes() > 0` 时应告警）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// 扫描到的磁盘文件数。
    pub scanned: usize,
    /// 索引缺失、已补录的邮件。
    pub added: usize,
    /// 磁盘已消失、已删除索引行并写墓碑的邮件。
    pub removed: usize,
    /// 磁盘 flags 与索引不一致、已以磁盘为准修复的邮件。
    pub flags_changed: usize,
    /// 文件名与索引记录不一致、已修复的邮件。
    pub filename_repaired: usize,
    /// 文件大小与索引不一致、已修复的邮件。
    pub resized: usize,
    /// 同一 UID 对应多个文件、已重新分配 UID 的重复项。
    pub duplicates: usize,
    /// 索引已认领但文件仍在 `new/`、已搬到 `cur/` 的邮件。
    pub claimed: usize,
}

impl ReconcileReport {
    pub fn total_changes(&self) -> usize {
        self.added
            + self.removed
            + self.flags_changed
            + self.filename_repaired
            + self.resized
            + self.duplicates
            + self.claimed
    }

    pub fn is_dirty(&self) -> bool {
        self.total_changes() > 0
    }
}

/// 存储层计数器快照（`fsync` 路径可观测，供测试与运维指标）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreMetrics {
    /// 文件 fsync 次数（每封一次；组提交不合并文件 fsync）。
    pub file_syncs: u64,
    /// 目录 fsync 次数（`Batched` 下一批目录各一次，因此远小于 `appends`）。
    pub dir_syncs: u64,
    /// 已 ack 的 APPEND 数。
    pub appends: u64,
    /// 组提交批次 flush 次数（只有 leader 计入；`Always` 下恒为 0）。
    pub group_commits: u64,
    pub flag_renames: u64,
    pub expunged: u64,
    pub tmp_reaped: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Metrics {
    pub(crate) file_syncs: AtomicU64,
    pub(crate) dir_syncs: AtomicU64,
    pub(crate) appends: AtomicU64,
    pub(crate) group_commits: AtomicU64,
    pub(crate) flag_renames: AtomicU64,
    pub(crate) expunged: AtomicU64,
    pub(crate) tmp_reaped: AtomicU64,
}

impl Metrics {
    pub(crate) fn snapshot(&self) -> StoreMetrics {
        StoreMetrics {
            file_syncs: self.file_syncs.load(Ordering::Relaxed),
            dir_syncs: self.dir_syncs.load(Ordering::Relaxed),
            appends: self.appends.load(Ordering::Relaxed),
            group_commits: self.group_commits.load(Ordering::Relaxed),
            flag_renames: self.flag_renames.load(Ordering::Relaxed),
            expunged: self.expunged.load(Ordering::Relaxed),
            tmp_reaped: self.tmp_reaped.load(Ordering::Relaxed),
        }
    }
}

/// 单个默认邮箱的补建结果（[`Store::ensure_default_mailboxes`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultMailboxOutcome {
    /// 索引行原本不存在，已补建（Maildir 目录可能同时新建，也可能早已在磁盘上）。
    Created,
    /// 已存在且 SPECIAL-USE 完整，本次未做任何改动。
    Existing,
    /// 已存在但 `special_use` 为空，只补写了属性（目录、UID、UIDVALIDITY、邮件均未动）。
    SpecialUseFilled,
}

/// 单个默认邮箱的补建明细。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultMailboxStatus {
    pub name: &'static str,
    pub special_use: &'static str,
    pub outcome: DefaultMailboxOutcome,
}

/// 一次默认邮箱补建的逐邮箱结果（`rustmail user repair-mailboxes` 与启动期共用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultMailboxReport {
    pub user: String,
    pub entries: Vec<DefaultMailboxStatus>,
}

impl DefaultMailboxReport {
    /// 本次新建的邮箱名。
    pub fn created(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.entries
            .iter()
            .filter(|entry| entry.outcome == DefaultMailboxOutcome::Created)
            .map(|entry| entry.name)
    }

    /// 已存在、未改动的邮箱名。
    pub fn existing(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.entries
            .iter()
            .filter(|entry| entry.outcome == DefaultMailboxOutcome::Existing)
            .map(|entry| entry.name)
    }

    /// 已存在、仅补写 SPECIAL-USE 的邮箱名。
    pub fn special_use_filled(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.entries
            .iter()
            .filter(|entry| entry.outcome == DefaultMailboxOutcome::SpecialUseFilled)
            .map(|entry| entry.name)
    }

    /// 本次是否没有任何改动（全部已存在且属性完整）。
    pub fn is_noop(&self) -> bool {
        self.entries
            .iter()
            .all(|entry| entry.outcome == DefaultMailboxOutcome::Existing)
    }
}

/// 每用户邮件存储。由调用方按需创建（不要为所有用户常驻打开），Drop 即关闭
/// SQLite 连接并释放页缓存。
#[derive(Debug)]
pub struct Store {
    pub(crate) user: String,
    pub(crate) layout: MaildirLayout,
    pub(crate) index: Index,
    pub(crate) quota: Quota,
    pub(crate) options: StoreOptions,
    /// 每用户写锁。**进程级共享**（见 [`shared_write_lock`]）：同一 Maildir 被多个
    /// `Store` 实例打开时仍只有一把锁，`RENAME`/`APPEND` 不会跨实例交错。
    pub(crate) write_lock: Arc<Mutex<()>>,
    pub(crate) tmp_seq: AtomicU64,
    pub(crate) metrics: Metrics,
    /// fsync 引擎（策略 + 可注入实现 + 组提交协调器）。
    pub(crate) sync: FsyncEngine,
    /// 正在飞行（未 ack / 未失败）的 APPEND 数：组提交据此判断是否值得等 `max_delay` 凑批。
    pub(crate) appends_in_flight: AtomicUsize,
}

/// 进程内按用户 Maildir 共享的写锁。
///
/// 同一个用户的 Maildir 可能被进程内多个 [`Store`] 实例打开（多份
/// [`crate::StoreRegistry`]：IMAP 会话、入站投递、出站本域投递）。写锁若按实例分配，
/// `RENAME INBOX`（拍索引快照 → 逐封搬文件 → 搬索引行）与另一个实例的 APPEND 会交错：
/// 索引行被搬进目标邮箱、文件留在 `INBOX/new/`，SMTP 已 ack 的邮件对 IMAP 不可读，
/// 下次 `recover()` 还会给残留文件分配新 UID（安全审计 C-1）。
///
/// 这里以**规范化后的用户 Maildir 根目录**为键做进程级登记：同一用户的全部 `Store`
/// 实例共用一把 `Mutex`。登记表只持 [`Weak`]，`Store` 全部释放后条目自动失效，
/// 不会随用户数泄漏；进程内并发打开同一用户时由登记表互斥保证只建一把锁。
///
/// 边界：只覆盖**单进程**（`docs/architecture/storage.md` §6：部署模型是单进程）；
/// 多进程仍需外部锁（当前不支持，也不在审计范围内）。
fn shared_write_lock(maildir_root: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();
    let table = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    // 规范化路径：同一目录的不同写法（相对路径、尾斜杠、软链）必须命中同一把锁。
    let key = fs::canonicalize(maildir_root).unwrap_or_else(|_| maildir_root.to_path_buf());
    let mut table = lock_unpoison(table);
    // 顺手清掉已失效的条目（用户 Store 全部释放后 Weak 无法 upgrade）。
    if table.len() >= 64 {
        table.retain(|_, lock| lock.strong_count() > 0);
    }
    if let Some(lock) = table.get(&key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(Mutex::new(()));
    table.insert(key, Arc::downgrade(&lock));
    lock
}

impl Store {
    /// 用默认参数打开用户存储（必要时初始化 Maildir + 索引 + 默认邮箱）。
    pub fn open(base: impl AsRef<Path>, user: &str) -> Result<Self> {
        Self::open_with(base, user, StoreOptions::default())
    }

    /// 按指定参数打开。首次创建用户时自动建 INBOX 与默认邮箱；
    /// 已存在时只确保卷与元数据目录存在，不重复做重活。
    pub fn open_with(base: impl AsRef<Path>, user: &str, options: StoreOptions) -> Result<Self> {
        let layout = MaildirLayout::new(base.as_ref(), user)?;
        let fresh_user = !layout.root().exists();
        layout.ensure_user()?;
        let options = options.with_env_overrides();
        let index = Index::open(layout.index_db_path(), options.quota_limit)?;
        layout.ensure_mailbox(INBOX)?;
        index.ensure_mailbox(INBOX, None)?;
        let quota_row = index.quota_snapshot()?;
        let ops: Arc<dyn FsyncOps> = options
            .fsync_ops
            .clone()
            .unwrap_or_else(|| Arc::new(SystemFsync));
        let sync = FsyncEngine::new(options.fsync_policy, ops);
        // 同一用户 Maildir 的写锁进程级共享（见 `shared_write_lock`：安全审计 C-1）。
        let write_lock = shared_write_lock(layout.root());
        let store = Self {
            user: user.to_string(),
            layout,
            index,
            quota: Quota::new(quota_row.limit, quota_row.usage),
            options,
            write_lock,
            tmp_seq: AtomicU64::new(1),
            metrics: Metrics::default(),
            sync,
            appends_in_flight: AtomicUsize::new(0),
        };
        if fresh_user {
            store.ensure_default_mailboxes()?;
        }
        Ok(store)
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn layout(&self) -> &MaildirLayout {
        &self.layout
    }

    pub fn index(&self) -> &Index {
        &self.index
    }

    pub fn options(&self) -> &StoreOptions {
        &self.options
    }

    pub fn metrics(&self) -> StoreMetrics {
        self.metrics.snapshot()
    }

    /// 创建/确认默认邮箱（Sent/Drafts/Trash/Junk/Archive），幂等。
    ///
    /// 与 `create_user` 的初始化路径同源，也用于**导入账号**的补建（旧库只搬了邮件，
    /// 没走账号初始化，因此缺默认邮箱，客户端看不到"已发送/垃圾箱"）：
    ///
    /// - 索引行缺失 → 补 Maildir 目录 + 索引行 + SPECIAL-USE（[`DefaultMailboxOutcome::Created`]）；
    /// - 已存在 → 目录、索引行、UID、UIDVALIDITY、邮件**一律不动**
    ///   （[`DefaultMailboxOutcome::Existing`]）；
    /// - 已存在但 `special_use` 为空（用户手工建过同名邮箱）→ 只补写属性，让客户端
    ///   能识别 `\Junk` 等（[`DefaultMailboxOutcome::SpecialUseFilled`]）；
    ///   已有属性（哪怕是 `\All`）**绝不覆盖**。
    ///
    /// 幂等：重复调用只会返回全 [`DefaultMailboxOutcome::Existing`] 的报告。
    pub fn ensure_default_mailboxes(&self) -> Result<DefaultMailboxReport> {
        let _guard = lock_unpoison(&self.write_lock);
        let mut entries = Vec::with_capacity(DEFAULT_MAILBOXES.len());
        for (name, special_use) in DEFAULT_MAILBOXES {
            entries.push(DefaultMailboxStatus {
                name,
                special_use,
                outcome: self.ensure_default_mailbox_locked(name, special_use)?,
            });
        }
        Ok(DefaultMailboxReport {
            user: self.user.clone(),
            entries,
        })
    }

    /// 补建单个默认邮箱（调用方已持有写锁）。
    fn ensure_default_mailbox_locked(
        &self,
        name: &str,
        special_use: &str,
    ) -> Result<DefaultMailboxOutcome> {
        if let Some(meta) = self.index.mailbox_by_name(name)? {
            if meta.special_use.is_some() {
                return Ok(DefaultMailboxOutcome::Existing);
            }
            // 同名邮箱已存在（导入或手工创建）但缺 SPECIAL-USE：只补属性列，
            // UID/UIDVALIDITY/邮件/目录一概不动（绝不因"修复"改动已有数据）。
            if self.index.fill_special_use(name, special_use)? {
                return Ok(DefaultMailboxOutcome::SpecialUseFilled);
            }
            return Ok(DefaultMailboxOutcome::Existing);
        }
        // 索引行缺失：目录可能已存在（外部工具建过/索引重建），`ensure_mailbox` 幂等，
        // 只创建缺的那部分。目录被同名文件占用时 `create_dir_mode` 会吞掉
        // `AlreadyExists`，因此这里显式复核，避免"补建成功"但磁盘上是文件。
        let paths = self.layout.mailbox_paths(name)?;
        self.layout.ensure_mailbox(name)?;
        for dir in [&paths.root, &paths.cur, &paths.new, &paths.tmp] {
            if !dir.is_dir() {
                return Err(StoreError::io(
                    dir,
                    std::io::Error::from(std::io::ErrorKind::NotADirectory),
                ));
            }
        }
        self.index.ensure_mailbox(name, Some(special_use))?;
        Ok(DefaultMailboxOutcome::Created)
    }

    /// 创建邮箱（Maildir 目录 + 索引行 + SPECIAL-USE），幂等。
    pub fn create_mailbox(&self, mailbox: &str, special_use: Option<&str>) -> Result<MailboxMeta> {
        let _guard = lock_unpoison(&self.write_lock);
        let mailbox = normalize_mailbox_name(mailbox)?;
        self.create_mailbox_locked(&mailbox, special_use)
    }

    /// 调用方已持有写锁时使用（`RENAME INBOX` 内部创建目标邮箱）。
    pub(crate) fn create_mailbox_locked(
        &self,
        mailbox: &str,
        special_use: Option<&str>,
    ) -> Result<MailboxMeta> {
        let mailbox = normalize_mailbox_name(mailbox)?;
        self.layout.ensure_mailbox(&mailbox)?;
        self.index.ensure_mailbox(&mailbox, special_use)
    }

    /// 邮箱路径（`cur/new/tmp`）。
    pub fn mailbox_paths(&self, mailbox: &str) -> Result<MailboxPaths> {
        self.layout.mailbox_paths(mailbox)
    }

    // ------------------------------------------------------------- flags

    /// 永久删除指定 UID（EXPUNGE / CLOSE 核心）：先 unlink 文件，再单事务删索引并写墓碑。
    ///
    /// 崩在两步之间时索引行仍在、文件已消失 → 校准删除索引行并写墓碑，语义不变。
    pub fn expunge(&self, mailbox: &str, uids: &[u32]) -> Result<u64> {
        let mailbox = normalize_mailbox_name(mailbox)?;
        let _guard = lock_unpoison(&self.write_lock);
        let meta = self.require_mailbox(&mailbox)?;
        let mut removed = Vec::new();
        let mut removed_size = 0u64;
        for uid in uids {
            let Some(message) = self.index.message(meta.id, *uid)? else {
                continue;
            };
            if let Some((_, path)) =
                self.layout
                    .find_message_file(&mailbox, &message.filename, *uid)?
            {
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(StoreError::io(&path, err)),
                }
            }
            removed_size = removed_size.saturating_add(message.size);
            removed.push(*uid);
        }
        let modseq = self.index.remove_messages(meta.id, &removed)?;
        self.metrics
            .expunged
            .fetch_add(removed.len() as u64, Ordering::Relaxed);
        self.quota
            .record(-i64::try_from(removed_size).unwrap_or(i64::MAX));
        self.quota.mark_recalc();
        Ok(modseq)
    }

    // ------------------------------------------------------------- 读取

    /// `SELECT` / `EXAMINE`：认领 `\Recent`（索引先推进，再 move 文件），返回快照。
    pub fn open_selected(&self, mailbox: &str) -> Result<SelectedMailbox> {
        let mailbox = normalize_mailbox_name(mailbox)?;
        let _guard = lock_unpoison(&self.write_lock);
        let meta = self.require_mailbox(&mailbox)?;
        let paths = self.layout.mailbox_paths(&mailbox)?;
        let claim = recent::claim(&self.index, meta.id)?;
        for uid in &claim.uids {
            if let Err(err) = self.move_new_to_cur(&mailbox, &paths, meta.id, *uid) {
                tracing::warn!(mailbox, uid, error = %err, "\\Recent 认领后搬移文件失败，等待校准修复");
            }
        }
        let meta = self
            .index
            .mailbox_by_id(meta.id)?
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox.clone()))?;
        let uids = self.index.uids(meta.id)?;
        let stats = self.index.stats(meta.id)?;
        Ok(SelectedMailbox {
            meta,
            uids,
            recent_uids: claim.uids,
            stats,
        })
    }

    /// `STATUS`：不认领 `\Recent`、不改变任何状态。
    pub fn status(&self, mailbox: &str) -> Result<(MailboxMeta, MailboxStats)> {
        let mailbox = normalize_mailbox_name(mailbox)?;
        let meta = self.require_mailbox(&mailbox)?;
        let stats = self.index.stats(meta.id)?;
        Ok((meta, stats))
    }

    /// 定位邮件文件（索引文件名优先，UID 前缀兜底）。
    pub fn message_path(&self, mailbox: &str, uid: u32) -> Result<Option<PathBuf>> {
        let mailbox = normalize_mailbox_name(mailbox)?;
        let meta = self.require_mailbox(&mailbox)?;
        let Some(message) = self.index.message(meta.id, uid)? else {
            return Ok(None);
        };
        Ok(self
            .layout
            .find_message_file(&mailbox, &message.filename, uid)?
            .map(|(_, path)| path))
    }

    /// 配额快照（缓存值，协议层 `GETQUOTAROOT` 用）。
    pub fn quota_snapshot(&self) -> QuotaSnapshot {
        self.quota.snapshot()
    }

    /// 设置 `STORAGE` 配额上限（`SETQUOTA`），同步索引与内存缓存。
    pub fn set_quota_limit(&self, limit: u64) -> Result<QuotaSnapshot> {
        let _guard = lock_unpoison(&self.write_lock);
        self.index.set_quota_limit(limit)?;
        self.quota.set_limit(limit);
        Ok(self.quota.snapshot())
    }

    /// 从索引 `SUM(size)` 重算配额缓存（每秒最多建议一次）。
    pub fn refresh_quota(&self) -> Result<QuotaSnapshot> {
        let row = self.index.recalc_quota()?;
        self.quota.set_limit(row.limit);
        self.quota.set_usage(row.usage);
        self.quota.mark_recalc();
        Ok(self.quota.snapshot())
    }

    /// 清理所有邮箱 `tmp/` 中超过 `tmp_max_age` 的残文件。
    pub fn reap_tmp(&self) -> Result<usize> {
        let _guard = lock_unpoison(&self.write_lock);
        let names = self.layout.list_names()?;
        self.reap_tmp_locked(&names)
    }

    /// 优雅关闭：合并 WAL，释放页缓存。
    pub fn checkpoint(&self) -> Result<()> {
        self.index.checkpoint()
    }

    // ------------------------------------------------------------- 内部

    pub(crate) fn require_mailbox(&self, mailbox: &str) -> Result<MailboxMeta> {
        self.index
            .mailbox_by_name(mailbox)?
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox.to_string()))
    }

    /// 按 `mailbox_id` 解析邮箱**当前**元数据（`RENAME` 保留 id、只换名字）。
    ///
    /// 并发 `RENAME` 期间用它替代按名字解析：APPEND 的 A 段解析到邮箱后、B 段提交前
    /// 邮箱可能被改名，按 id 重新解析才能让 APPEND 落到**同一个邮箱**（新名字），而不是
    /// 误报「邮箱不存在」；只有邮箱被 `DELETE`（id 行不存在）才返回
    /// [`StoreError::MailboxNotFound`]，`mailbox` 参数只用于错误信息。
    ///
    /// 语义见 `docs/architecture/storage.md` §6「并发改名与 APPEND」。
    pub(crate) fn current_mailbox(&self, mailbox_id: i64, mailbox: &str) -> Result<MailboxMeta> {
        self.index
            .mailbox_by_id(mailbox_id)?
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox.to_string()))
    }

    pub(crate) fn create_tmp(&self, paths: &MailboxPaths) -> Result<(PathBuf, MaildirWriter)> {
        let filename = tmp_filename(&FilenameContext::new(
            self.options.host.clone(),
            self.next_seq(),
        ));
        let path = paths.tmp.join(filename);
        let writer = MaildirWriter::create_with_sync(
            path.clone(),
            self.options.max_message_size,
            Some(self.sync.ops()),
        )?;
        Ok((path, writer))
    }

    pub(crate) fn next_seq(&self) -> u64 {
        self.tmp_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// 标记一次 APPEND 进入飞行状态（Drop 时自动退出）；`Batched` 用它判断并发度。
    pub(crate) fn inflight(&self) -> InflightGuard<'_> {
        self.appends_in_flight.fetch_add(1, Ordering::Relaxed);
        InflightGuard(&self.appends_in_flight)
    }

    /// 当前在飞的 APPEND 数（含自己）：`Batched` 组提交据此判断「值得等多久凑批」。
    pub(crate) fn append_inflight(&self) -> usize {
        self.appends_in_flight.load(Ordering::Relaxed)
    }

    pub(crate) fn ensure_quota(&self, additional: u64) -> Result<()> {
        let row = self.index.quota_snapshot()?;
        if row.usage.saturating_add(additional) > row.limit {
            return Err(StoreError::OverQuota {
                usage: row.usage,
                limit: row.limit,
                requested: additional,
            });
        }
        Ok(())
    }

    fn move_new_to_cur(
        &self,
        mailbox: &str,
        paths: &MailboxPaths,
        mailbox_id: i64,
        uid: u32,
    ) -> Result<()> {
        let Some(message) = self.index.message(mailbox_id, uid)? else {
            return Ok(());
        };
        let Some((dir, path)) = self
            .layout
            .find_message_file(mailbox, &message.filename, uid)?
        else {
            return Ok(());
        };
        if dir != MaildirDir::New {
            return Ok(());
        }
        let filename = with_flags(&message.filename, message.flags, false);
        let dest = paths.cur.join(&filename);
        fs::rename(&path, &dest).map_err(|err| StoreError::io(&dest, err))?;
        self.sync.sync_dir(&paths.cur)?;
        self.metrics.dir_syncs.fetch_add(1, Ordering::Relaxed);
        self.index.update_filename(mailbox_id, uid, &filename)?;
        Ok(())
    }

    pub(crate) fn reap_tmp_locked(&self, names: &[String]) -> Result<usize> {
        let mut total = 0usize;
        for name in names {
            total += self.layout.cleanup_tmp(name, self.options.tmp_max_age)?;
        }
        self.metrics
            .tmp_reaped
            .fetch_add(total as u64, Ordering::Relaxed);
        Ok(total)
    }
}

/// 磁盘条目 → 索引写入参数（校准补录用）。
pub(crate) fn new_message_from_disk<'a>(
    entry: &'a DiskEntry,
    filename: &'a str,
    flags: Flags,
) -> NewMessage<'a> {
    NewMessage {
        internaldate: crate::unix_secs(entry.modified),
        size: entry.size,
        flags: flags.persistent(),
        filename,
        msgid: None,
        subject_collapsed: None,
        // Maildir 没有 keyword 的磁盘表示：校准**不以磁盘为准**清除索引里的 keyword
        // （`docs/protocol/imap-core.md` §7.18：keyword 存索引，对账时保留）。
        keywords: &[],
    }
}

/// 校验并去重一批 keyword；非法名字映射成类型化错误（协议层回 `NO [CANNOT]`）。
pub(crate) fn normalize_keywords(keywords: &[String]) -> Result<Vec<String>> {
    let mut set = Keywords::new();
    for keyword in keywords {
        set.insert(keyword).map_err(StoreError::InvalidKeyword)?;
    }
    Ok(set.as_slice().to_vec())
}

/// [`Store::inflight`] 的 RAII 守卫：任何退出路径（成功 / 错误 / panic）都会减回去。
pub(crate) struct InflightGuard<'a>(&'a AtomicUsize);

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
