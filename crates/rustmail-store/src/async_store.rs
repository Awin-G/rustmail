//! tokio async 门面：所有阻塞 IO（文件、`fsync`、SQLite）都放进 `spawn_blocking`。
//!
//! 用法（IMAP/SMTP 连接任务）：
//!
//! ```no_run
//! # async fn example() -> Result<(), rustmail_store::StoreError> {
//! use rustmail_store::AsyncStore;
//! let store = AsyncStore::open("/var/mail", "alice").await?;
//! let stored = store.append("INBOX", b"Subject: hi\r\n\r\nbody\r\n".to_vec()).await?;
//! assert_eq!(stored.uid, 1);
//! # Ok(())
//! # }
//! ```
//!
//! 写操作先拿进程内 `tokio::sync::Mutex`（同一用户串行化，形成背压），再进
//! `spawn_blocking`；只读操作（`status` / `quota_snapshot`）不加写锁，直接读 WAL。

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Mutex;

use crate::error::{Result, StoreError};
use crate::flags::Flags;
use crate::index::{MailboxMeta, MailboxStats};
use crate::quota::QuotaSnapshot;
use crate::store::{
    AppendRequest, ReconcileReport, SelectedMailbox, Store, StoreMetrics, StoreOptions,
    StoredMessage,
};

/// [`Store`] 的异步包装（可克隆；克隆共享同一底层 Store 与写锁）。
#[derive(Clone)]
pub struct AsyncStore {
    inner: Arc<Store>,
    write_lock: Arc<Mutex<()>>,
}

impl AsyncStore {
    /// 打开用户存储（默认参数）。
    pub async fn open(base: impl Into<PathBuf>, user: impl Into<String>) -> Result<Self> {
        Self::open_with(base, user, StoreOptions::default()).await
    }

    /// 打开用户存储（自定义参数）。
    pub async fn open_with(
        base: impl Into<PathBuf>,
        user: impl Into<String>,
        options: StoreOptions,
    ) -> Result<Self> {
        let base = base.into();
        let user = user.into();
        let store = tokio::task::spawn_blocking(move || Store::open_with(&base, &user, options))
            .await
            .map_err(StoreError::from)??;
        Ok(Self {
            inner: Arc::new(store),
            write_lock: Arc::new(Mutex::new(())),
        })
    }

    /// 同步底层入口（只读快路径 / 自定义 `spawn_blocking` 用）。
    pub fn store(&self) -> &Store {
        &self.inner
    }

    /// 执行任意同步闭包（在阻塞线程池中）。
    pub async fn run<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&Store) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let store = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || f(store.as_ref()))
            .await
            .map_err(StoreError::from)?
    }

    /// 追加一封邮件（无 flags，当前时间）。
    pub async fn append(
        &self,
        mailbox: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Result<StoredMessage> {
        let mailbox = mailbox.into();
        let _guard = self.write_lock.lock().await;
        self.run(move |store| store.append(&mailbox, &bytes)).await
    }

    /// 追加一封邮件并指定 flags / INTERNALDATE。
    pub async fn append_with(
        &self,
        mailbox: impl Into<String>,
        bytes: Vec<u8>,
        flags: Flags,
        internaldate: i64,
    ) -> Result<StoredMessage> {
        let mailbox = mailbox.into();
        let _guard = self.write_lock.lock().await;
        self.run(move |store| store.append_with(&mailbox, &bytes, flags, internaldate, None))
            .await
    }

    /// 追加一封邮件并写入自定义 keyword。
    pub async fn append_with_keywords(
        &self,
        mailbox: impl Into<String>,
        bytes: Vec<u8>,
        flags: Flags,
        keywords: Vec<String>,
        internaldate: i64,
    ) -> Result<StoredMessage> {
        let mailbox = mailbox.into();
        let _guard = self.write_lock.lock().await;
        self.run(move |store| {
            store.append_with_keywords(&mailbox, &bytes, flags, &keywords, internaldate, None)
        })
        .await
    }

    /// 批量追加（MULTIAPPEND）。
    pub async fn append_batch(
        &self,
        mailbox: impl Into<String>,
        requests: Vec<AppendRequest>,
    ) -> Result<Vec<StoredMessage>> {
        let mailbox = mailbox.into();
        let _guard = self.write_lock.lock().await;
        self.run(move |store| store.append_batch(&mailbox, &requests))
            .await
    }

    /// 修改 flags（只 rename，不重写正文）。
    pub async fn set_flags(
        &self,
        mailbox: impl Into<String>,
        uid: u32,
        flags: Flags,
    ) -> Result<StoredMessage> {
        let mailbox = mailbox.into();
        let _guard = self.write_lock.lock().await;
        self.run(move |store| store.set_flags(&mailbox, uid, flags))
            .await
    }

    /// 同时修改系统 flag 与 keyword。
    pub async fn set_flags_keywords(
        &self,
        mailbox: impl Into<String>,
        uid: u32,
        flags: Flags,
        keywords: Vec<String>,
    ) -> Result<StoredMessage> {
        let mailbox = mailbox.into();
        let _guard = self.write_lock.lock().await;
        self.run(move |store| store.set_flags_keywords(&mailbox, uid, flags, &keywords))
            .await
    }

    /// 删除邮箱（`DELETE`）。
    pub async fn delete_mailbox(&self, mailbox: impl Into<String>) -> Result<()> {
        let mailbox = mailbox.into();
        let _guard = self.write_lock.lock().await;
        self.run(move |store| store.delete_mailbox(&mailbox)).await
    }

    /// 改名邮箱（`RENAME`，含 INBOX 特例）。
    pub async fn rename_mailbox(
        &self,
        from: impl Into<String>,
        to: impl Into<String>,
    ) -> Result<MailboxMeta> {
        let (from, to) = (from.into(), to.into());
        let _guard = self.write_lock.lock().await;
        self.run(move |store| store.rename_mailbox(&from, &to))
            .await
    }

    /// 设置 `STORAGE` 配额上限（`SETQUOTA`）。
    pub async fn set_quota_limit(&self, limit: u64) -> Result<QuotaSnapshot> {
        let _guard = self.write_lock.lock().await;
        self.run(move |store| store.set_quota_limit(limit)).await
    }

    /// 永久删除（EXPUNGE / CLOSE）。
    pub async fn expunge(&self, mailbox: impl Into<String>, uids: Vec<u32>) -> Result<u64> {
        let mailbox = mailbox.into();
        let _guard = self.write_lock.lock().await;
        self.run(move |store| store.expunge(&mailbox, &uids)).await
    }

    /// `SELECT` / `EXAMINE` 快照（认领 `\Recent`）。
    pub async fn open_selected(&self, mailbox: impl Into<String>) -> Result<SelectedMailbox> {
        let mailbox = mailbox.into();
        let _guard = self.write_lock.lock().await;
        self.run(move |store| store.open_selected(&mailbox)).await
    }

    /// `STATUS`（只读，不认领 `\Recent`）。
    pub async fn status(&self, mailbox: impl Into<String>) -> Result<(MailboxMeta, MailboxStats)> {
        let mailbox = mailbox.into();
        self.run(move |store| store.status(&mailbox)).await
    }

    /// 单邮箱校准（会写索引，占写锁）。
    pub async fn calibrate(&self, mailbox: impl Into<String>) -> Result<ReconcileReport> {
        let mailbox = mailbox.into();
        let _guard = self.write_lock.lock().await;
        self.run(move |store| store.calibrate(&mailbox)).await
    }

    /// 启动/定期恢复（逐邮箱校准 + tmp reaper）。
    pub async fn recover(&self) -> Result<Vec<(String, ReconcileReport)>> {
        let _guard = self.write_lock.lock().await;
        self.run(Store::recover).await
    }

    /// 配额缓存快照（无 IO，同步）。
    pub fn quota_snapshot(&self) -> QuotaSnapshot {
        self.inner.quota_snapshot()
    }

    /// 从索引重算配额缓存。
    pub async fn refresh_quota(&self) -> Result<QuotaSnapshot> {
        let _guard = self.write_lock.lock().await;
        self.run(Store::refresh_quota).await
    }

    /// 清理 `tmp/` 残文件。
    pub async fn reap_tmp(&self) -> Result<usize> {
        let _guard = self.write_lock.lock().await;
        self.run(Store::reap_tmp).await
    }

    /// 合并 WAL（优雅退出）。
    pub async fn checkpoint(&self) -> Result<()> {
        let _guard = self.write_lock.lock().await;
        self.run(Store::checkpoint).await
    }

    /// 计数器快照（测试 / 指标）。
    pub fn metrics(&self) -> StoreMetrics {
        self.inner.metrics()
    }
}

impl std::fmt::Debug for AsyncStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncStore")
            .field("user", &self.inner.user())
            .finish_non_exhaustive()
    }
}
