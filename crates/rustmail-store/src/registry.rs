//! 按需打开 / 关闭的每用户 [`Store`] 注册表。
//!
//! 内存纪律（`docs/architecture/memory-budget.md` §5.6）：≤10 用户也必须**惰性**打开
//! SQLite 连接；空闲用户（默认 15 分钟未访问）且没有外部引用时，把 [`Store`] 从注册表
//! 移除，Drop 即关闭连接、释放 SQLite 页缓存。
//!
//! 注册表本身不缓存邮件元数据，只持 `Arc<Store>`；协议层（IMAP/SMTP）按用户名
//! `get()`，用完后丢弃 `Arc`，后台定时任务调用 [`StoreRegistry::close_idle`]。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::error::Result;
use crate::lock_unpoison;
use crate::maildir::validate_user;
use crate::store::{DefaultMailboxReport, Store, StoreOptions};

/// 默认空闲回收时间（15 分钟）。
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

struct Entry {
    store: Arc<Store>,
    last_used: SystemTime,
}

/// 惰性 [`Store`] 注册表（线程安全）。
pub struct StoreRegistry {
    base: PathBuf,
    options: StoreOptions,
    idle_timeout: Duration,
    entries: Mutex<HashMap<String, Entry>>,
    /// 串行化"打开新用户"，避免同一用户被并发打开成两个 Store（两个写锁 = 无锁）。
    opening: Mutex<()>,
}

impl StoreRegistry {
    pub fn new(base: impl Into<PathBuf>, options: StoreOptions) -> Self {
        Self::with_idle_timeout(base, options, DEFAULT_IDLE_TIMEOUT)
    }

    pub fn with_idle_timeout(
        base: impl Into<PathBuf>,
        options: StoreOptions,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            base: base.into(),
            options,
            idle_timeout,
            entries: Mutex::new(HashMap::new()),
            opening: Mutex::new(()),
        }
    }

    pub fn base(&self) -> &Path {
        &self.base
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// 取用户存储；不存在则打开。返回的 `Arc` 生命周期内 Store 不会被回收。
    pub fn get(&self, user: &str) -> Result<Arc<Store>> {
        validate_user(user)?;
        {
            let mut entries = lock_unpoison(&self.entries);
            if let Some(entry) = entries.get_mut(user) {
                entry.last_used = SystemTime::now();
                return Ok(Arc::clone(&entry.store));
            }
        }
        let _opening = lock_unpoison(&self.opening);
        {
            let mut entries = lock_unpoison(&self.entries);
            if let Some(entry) = entries.get_mut(user) {
                entry.last_used = SystemTime::now();
                return Ok(Arc::clone(&entry.store));
            }
        }
        let store = Arc::new(Store::open_with(&self.base, user, self.options.clone())?);
        let mut entries = lock_unpoison(&self.entries);
        entries.insert(
            user.to_string(),
            Entry {
                store: Arc::clone(&store),
                last_used: SystemTime::now(),
            },
        );
        Ok(store)
    }

    /// 对一组用户幂等补建默认邮箱（启动期与 `rustmail user repair-mailboxes` 共用）。
    ///
    /// 逐个用户惰性打开 [`Store`] 再调 [`Store::ensure_default_mailboxes`]：
    /// 单个用户失败（权限/只读/磁盘满）**不中断**其他用户，错误随结果返回，
    /// 由调用方决定是告警（启动期）还是非零退出（CLI）。
    /// 用户数很少，串行执行即可；每个用户只做 5 次索引查询 + 缺目录的 mkdir。
    pub fn ensure_default_mailboxes(
        &self,
        users: &[String],
    ) -> Vec<(String, Result<DefaultMailboxReport>)> {
        users
            .iter()
            .map(|user| {
                let report = self
                    .get(user)
                    .and_then(|store| store.ensure_default_mailboxes());
                (user.clone(), report)
            })
            .collect()
    }

    /// 移除空闲超时且无外部引用的用户（返回移除数量）。
    ///
    /// `last_used` 在每次 [`StoreRegistry::get`] 时刷新，因此只回收"最近没人用"的用户。
    pub fn close_idle(&self) -> usize {
        let now = SystemTime::now();
        let mut removed = 0usize;
        let mut entries = lock_unpoison(&self.entries);
        entries.retain(|_, entry| {
            let idle = now
                .duration_since(entry.last_used)
                .map(|elapsed| elapsed >= self.idle_timeout)
                .unwrap_or(false);
            let only_registry_holds = Arc::strong_count(&entry.store) == 1;
            if idle && only_registry_holds {
                removed += 1;
                false
            } else {
                true
            }
        });
        if removed > 0 {
            tracing::info!(removed, "回收空闲用户的存储连接");
        }
        removed
    }

    /// 立即移除某用户（外部 `Arc` 仍可用，最后一个 Drop 时关闭连接）。
    pub fn close_user(&self, user: &str) -> bool {
        lock_unpoison(&self.entries).remove(user).is_some()
    }

    /// 当前常驻打开的 Store 数量（不是用户总数）。
    pub fn cached_users(&self) -> usize {
        lock_unpoison(&self.entries).len()
    }

    /// 当前常驻打开的用户名（排障用）。
    pub fn cached_user_names(&self) -> Vec<String> {
        let mut names: Vec<String> = lock_unpoison(&self.entries).keys().cloned().collect();
        names.sort();
        names
    }
}

impl std::fmt::Debug for StoreRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreRegistry")
            .field("base", &self.base)
            .field("idle_timeout", &self.idle_timeout)
            .field("cached_users", &self.cached_users())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_lazily_and_reuses_instances() {
        let dir = tempfile::tempdir().unwrap();
        let registry = StoreRegistry::new(dir.path(), StoreOptions::default());
        assert_eq!(registry.cached_users(), 0, "注册表初始不打开任何用户");
        let first = registry.get("alice").unwrap();
        assert_eq!(registry.cached_users(), 1);
        let second = registry.get("alice").unwrap();
        assert!(Arc::ptr_eq(&first, &second), "同一用户复用同一 Store");
        assert_eq!(registry.cached_user_names(), vec!["alice".to_string()]);
        registry.get("bob").unwrap();
        assert_eq!(registry.cached_users(), 2);
        assert!(registry.close_user("bob"));
        assert_eq!(registry.cached_users(), 1);
    }

    #[test]
    fn closes_only_idle_and_unreferenced_stores() {
        let dir = tempfile::tempdir().unwrap();
        let registry =
            StoreRegistry::with_idle_timeout(dir.path(), StoreOptions::default(), Duration::ZERO);
        let held = registry.get("alice").unwrap();
        assert_eq!(registry.close_idle(), 0, "仍有外部引用时不能回收");
        drop(held);
        assert_eq!(registry.close_idle(), 1);
        assert_eq!(registry.cached_users(), 0);
    }
}
