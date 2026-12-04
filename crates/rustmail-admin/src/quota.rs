//! 存储用量探针：从每用户 `index.db`（只读）读取配额用量与邮件数，带短 TTL 缓存。
//!
//! 为什么不用 `rustmail_store::StoreRegistry::get`：那是给协议层投递用的，打开 Store
//! 会**创建** Maildir 目录、初始化索引与默认邮箱——管理面板列用户列表时不该产生写副作用。
//! 这里用 [`rustmail_store::MaildirLayout`] 定位 `<maildir>/<user>/.rustmail/index.db`，
//! 以 `SQLITE_OPEN_READ_ONLY` 打开后做 `COUNT(*) / SUM(size)`，文件不存在或打不开就按 0 计。
//!
//! 缓存：`username → (bytes, messages, fetched_at)`，默认 TTL 30 秒、最多 4096 项；
//! 管理面板是低频人工操作，这个粒度足以避免每次翻页都扫全部用户索引。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags};

/// 缓存条目上限（有界缓存，`AGENTS.md` §4）。
pub const MAX_CACHE_ENTRIES: usize = 4096;

/// 目录体积扫描的条目上限（防异常目录拖慢面板）。
pub const MAX_WALK_ENTRIES: usize = 50_000;

/// 内存中的用量快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StorageTotals {
    pub messages: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    messages: u64,
    bytes: u64,
    fetched_at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct TotalsEntry {
    totals: StorageTotals,
    fetched_at: Instant,
}

/// 存储用量探针（线程安全）。
#[derive(Debug)]
pub struct QuotaCache {
    maildir_base: PathBuf,
    ttl: Duration,
    entries: Mutex<HashMap<String, Entry>>,
    totals: Mutex<Option<TotalsEntry>>,
}

impl QuotaCache {
    pub fn new(maildir_base: impl Into<PathBuf>, ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            maildir_base: maildir_base.into(),
            ttl,
            entries: Mutex::new(HashMap::new()),
            totals: Mutex::new(None),
        })
    }

    pub fn maildir_base(&self) -> &Path {
        &self.maildir_base
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 用户已用字节数。
    pub fn usage(&self, username: &str) -> u64 {
        self.usage_and_messages(username).1
    }

    /// 用户 `(邮件数, 已用字节数)`；索引不存在时为 `(0, 0)`。
    pub fn usage_and_messages(&self, username: &str) -> (u64, u64) {
        let cached = self.entries().get(username).copied();
        if let Some(entry) = cached
            && entry.fetched_at.elapsed() < self.ttl
        {
            return (entry.messages, entry.bytes);
        }
        let (messages, bytes) = read_user_usage(&self.maildir_base, username);
        let mut entries = self.entries();
        if entries.len() >= MAX_CACHE_ENTRIES && !entries.contains_key(username) {
            entries.clear();
        }
        entries.insert(
            username.to_string(),
            Entry {
                messages,
                bytes,
                fetched_at: Instant::now(),
            },
        );
        (messages, bytes)
    }

    /// 作废某用户的缓存（改密/删除/新邮件后可由调用方触发）。
    pub fn invalidate(&self, username: &str) {
        self.entries().remove(username);
        *self
            .totals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    /// 全部用户的邮件数与字节数（仪表盘 `storage` 字段）。
    pub fn storage_totals(&self) -> StorageTotals {
        {
            let totals = self
                .totals
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = *totals
                && entry.fetched_at.elapsed() < self.ttl
            {
                return entry.totals;
            }
        }
        let totals = scan_storage_totals(&self.maildir_base);
        *self
            .totals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(TotalsEntry {
            totals,
            fetched_at: Instant::now(),
        });
        totals
    }
}

/// 读取单个用户索引里的 `COUNT(*) / SUM(size)`；失败或不存在时返回 0。
fn read_user_usage(maildir_base: &Path, username: &str) -> (u64, u64) {
    let Ok(layout) = rustmail_store::MaildirLayout::new(maildir_base, username) else {
        return (0, 0);
    };
    read_index_totals(&layout.index_db_path())
}

fn read_index_totals(index_path: &Path) -> (u64, u64) {
    if !index_path.is_file() {
        return (0, 0);
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = Connection::open_with_flags(index_path, flags) else {
        return (0, 0);
    };
    // 读连接只等很短时间：索引正在 checkpoint 时按 0 报，下一次请求会刷新。
    let _ = conn.busy_timeout(Duration::from_millis(250));
    conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM messages",
        [],
        |row| {
            let messages: i64 = row.get(0)?;
            let bytes: i64 = row.get(1)?;
            Ok((messages.max(0) as u64, bytes.max(0) as u64))
        },
    )
    .unwrap_or((0, 0))
}

/// 扫描 Maildir 根下所有用户（跳过隐藏目录与非法用户名）。
fn scan_storage_totals(maildir_base: &Path) -> StorageTotals {
    let mut totals = StorageTotals::default();
    let Ok(read_dir) = std::fs::read_dir(maildir_base) else {
        return totals;
    };
    for entry in read_dir.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let (messages, bytes) = read_user_usage(maildir_base, &name);
        totals.messages = totals.messages.saturating_add(messages);
        totals.bytes = totals.bytes.saturating_add(bytes);
    }
    totals
}

/// 递归统计目录中普通文件总字节（`spool`/`maildir` 的磁盘占用）；条目数有上限。
pub fn walk_usage(root: &Path, max_entries: usize) -> u64 {
    let mut total = 0u64;
    let mut seen = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in read_dir.flatten() {
            if seen >= max_entries {
                return total;
            }
            seen += 1;
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                total = total.saturating_add(entry.metadata().map(|m| m.len()).unwrap_or(0));
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_base_reports_zero() {
        let cache = QuotaCache::new("/nonexistent/rustmail", Duration::from_secs(0));
        assert_eq!(cache.usage("alice"), 0);
        assert_eq!(
            cache.storage_totals(),
            StorageTotals {
                messages: 0,
                bytes: 0
            }
        );
    }

    #[test]
    fn reads_real_index_usage() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("mail");
        let store = rustmail_store::Store::open(&base, "alice").unwrap();
        store.append("INBOX", b"Subject: hi\r\n\r\nbody").unwrap();
        store
            .append("INBOX", b"Subject: second\r\n\r\nbody2")
            .unwrap();
        drop(store);

        let cache = QuotaCache::new(&base, Duration::from_secs(30));
        let (messages, bytes) = cache.usage_and_messages("alice");
        assert_eq!(messages, 2);
        assert!(bytes > 0);
        assert_eq!(cache.usage("alice"), bytes);
        assert_eq!(cache.storage_totals().messages, 2);
        assert_eq!(cache.storage_totals().bytes, bytes);
    }

    #[test]
    fn cache_returns_stale_until_ttl_and_invalidate() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("mail");
        let store = rustmail_store::Store::open(&base, "bob").unwrap();
        store.append("INBOX", b"a").unwrap();
        drop(store);

        let cache = QuotaCache::new(&base, Duration::from_secs(3600));
        assert_eq!(cache.usage_and_messages("bob").0, 1);

        let store = rustmail_store::Store::open(&base, "bob").unwrap();
        store.append("INBOX", b"b").unwrap();
        drop(store);
        assert_eq!(cache.usage_and_messages("bob").0, 1, "TTL 内应命中缓存");
        cache.invalidate("bob");
        assert_eq!(cache.usage_and_messages("bob").0, 2);
    }

    #[test]
    fn zero_ttl_always_refreshes() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("mail");
        let store = rustmail_store::Store::open(&base, "carol").unwrap();
        store.append("INBOX", b"a").unwrap();
        drop(store);
        let cache = QuotaCache::new(&base, Duration::from_secs(0));
        assert_eq!(cache.usage_and_messages("carol").0, 1);
        let store = rustmail_store::Store::open(&base, "carol").unwrap();
        store.append("INBOX", b"b").unwrap();
        drop(store);
        assert_eq!(cache.usage_and_messages("carol").0, 2);
    }

    #[test]
    fn walk_usage_counts_files_and_respects_cap() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("queue")).unwrap();
        std::fs::write(dir.path().join("queue/a.eml"), vec![0u8; 100]).unwrap();
        std::fs::write(dir.path().join("b.meta.json"), vec![0u8; 50]).unwrap();
        let total = walk_usage(dir.path(), 1000);
        assert_eq!(total, 150);
        // cap=1 时最多只看一个条目，读数不确定但绝不能 panic / 越界。
        let capped = walk_usage(dir.path(), 1);
        assert!(capped <= 150);
    }
}
