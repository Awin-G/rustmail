//! spool 磁盘占用记账与上限（安全审计 M-8）。
//!
//! 背景：`[queue] max_queue_items` 只限条数（默认 100000），单封上限 50 MiB，
//! 极端情况下队列 + DATA 临时文件可写满整块盘（审计：100000 × 50 MiB vs 盘余 6.6 GiB）。
//! 这里用 `[limits] max_spool_mib`（默认 2048 MiB）给 spool 目录（`tmp/`、`queue/`、
//! `active/`、`deferred/`、`failed/`）一个总字节预算：
//!
//! - 启动时按目录实际占用初始化计数；
//! - DATA 写入**逐块记账**（先记账再写）：`try_charge(bytes)` 同时记入 `used` 与
//!   `pending`（待落盘/仍在 `SpoolWriter` 内存缓冲里的字节）；写盘/`finish` 实际
//!   flush 后由 `on_flushed(n)` 把对应字节从 `pending` 移出；
//! - 临界超限或 `RCPT`/入队前检查时**重扫目录校正**：`used = 目录实际占用 + pending`，
//!   因此 worker 删除队列项后能自动恢复，而内存缓冲里尚未落盘的字节不会被漏算；
//! - 临时文件删除/写入失败/回滚时 `release_deleted(charged, buffered)` 归还；成功入队
//!   则保留记账（文件从 `tmp/` 移到 `queue/`，磁盘占用不变）；
//! - 过滤器转发副本直接落盘（不经过 `SpoolWriter` 缓冲），用 `try_charge_direct`
//!   只记 `used`；失败时 `release_deleted(bytes, 0)` 归还。
//!
//! 记账在 `Mutex` 下串行；重扫只在即将超限或 `RCPT` 预检时发生，不会成为 DATA
//! 热路径瓶颈。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// `[limits] max_spool_mib` 的默认值（MiB）：2 GiB。
pub const DEFAULT_MAX_SPOOL_MIB: u64 = 2048;

#[derive(Debug, Default)]
struct State {
    /// 估算总占用（已落盘文件 + 内存缓冲中的在途字节）。
    used: u64,
    /// 已记账但尚未落盘（仍可能在内存缓冲）的在途字节；目录重扫看不到它们。
    pending: u64,
}

/// spool 总字节预算与当前占用估算。
#[derive(Debug)]
pub struct SpoolBudget {
    dir: PathBuf,
    limit_bytes: u64,
    state: Mutex<State>,
}

impl SpoolBudget {
    /// 以目录当前实际占用初始化；目录不存在按 0 计。
    pub fn new(dir: impl Into<PathBuf>, limit_bytes: u64) -> Self {
        let dir = dir.into();
        let used = scan_usage(&dir);
        Self {
            dir,
            limit_bytes: limit_bytes.max(1),
            state: Mutex::new(State { used, pending: 0 }),
        }
    }

    pub fn limit_bytes(&self) -> u64 {
        self.limit_bytes
    }

    /// 当前估算占用（可能因队列项被 worker 删除而略偏高，直到下次重扫校正）。
    pub fn used_bytes(&self) -> u64 {
        self.lock().used
    }

    /// 当前尚未落盘的在途字节（诊断/测试用）。
    pub fn pending_bytes(&self) -> u64 {
        self.lock().pending
    }

    /// 以磁盘实际占用重扫校正：`used = 实际 + pending`，返回校正后的值。
    pub fn refresh(&self) -> u64 {
        let mut state = self.lock();
        let actual = scan_usage(&self.dir);
        state.used = actual.saturating_add(state.pending);
        state.used
    }

    /// 是否还有可用空间（`RCPT` 阶段预检；`used >= limit` 时重扫磁盘校正一次）。
    pub fn has_room(&self) -> bool {
        let mut state = self.lock();
        if state.used >= self.limit_bytes {
            let actual = scan_usage(&self.dir);
            state.used = actual.saturating_add(state.pending);
        }
        state.used < self.limit_bytes
    }

    /// DATA 路径记账 `bytes` 字节（随后写入 `SpoolWriter`，可能先进入内存缓冲）。
    ///
    /// 超限时返回 `false` 且不改变计数；若估算已超限，先重扫目录校正
    /// （`actual + pending`）——队列项被 worker 消费后这里能立即看到释放的空间，
    /// 而尚未落盘的在途字节仍被计入。
    pub fn try_charge(&self, bytes: u64) -> bool {
        let mut state = self.lock();
        if state.used.saturating_add(bytes) > self.limit_bytes {
            let actual = scan_usage(&self.dir);
            state.used = actual.saturating_add(state.pending);
            if state.used.saturating_add(bytes) > self.limit_bytes {
                return false;
            }
        }
        state.used = state.used.saturating_add(bytes);
        state.pending = state.pending.saturating_add(bytes);
        true
    }

    /// 直接落盘路径记账 `bytes` 字节（过滤器转发副本；不进入 `pending`）。
    pub fn try_charge_direct(&self, bytes: u64) -> bool {
        let mut state = self.lock();
        if state.used.saturating_add(bytes) > self.limit_bytes {
            let actual = scan_usage(&self.dir);
            state.used = actual.saturating_add(state.pending);
            if state.used.saturating_add(bytes) > self.limit_bytes {
                return false;
            }
        }
        state.used = state.used.saturating_add(bytes);
        true
    }

    /// `bytes` 已由 `SpoolWriter` 实际 flush 到磁盘：从 `pending` 移出（`used` 不变）。
    pub fn on_flushed(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut state = self.lock();
        state.pending = state.pending.saturating_sub(bytes);
    }

    /// 某次记账对应的写入失败：撤销 `bytes`（`used` 与 `pending` 同时扣减）。
    pub fn cancel_charge(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut state = self.lock();
        state.used = state.used.saturating_sub(bytes);
        state.pending = state.pending.saturating_sub(bytes);
    }

    /// 临时文件已删除（abort/回滚/本地投递后清理/入队失败）：归还 `charged` 字节，
    /// 并清掉该事务仍留在 `pending` 的 `buffered` 字节。
    pub fn release_deleted(&self, charged: u64, buffered: u64) {
        let mut state = self.lock();
        state.used = state.used.saturating_sub(charged);
        state.pending = state.pending.saturating_sub(buffered);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// 递归统计目录下普通文件字节数（忽略符号链接与读取失败的项）。
pub fn scan_usage(dir: &Path) -> u64 {
    fn walk(dir: &Path, total: &mut u64) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                walk(&path, total);
            } else if meta.is_file() {
                *total = total.saturating_add(meta.len());
            }
        }
    }
    let mut total = 0;
    walk(dir, &mut total);
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_file(path: &Path, bytes: usize) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, vec![b'x'; bytes]).unwrap();
    }

    #[test]
    fn scan_counts_nested_files_and_ignores_missing_dir() {
        let dir = tempfile::tempdir().unwrap();
        write_file(&dir.path().join("tmp/a.eml"), 100);
        write_file(&dir.path().join("queue/b.eml"), 250);
        write_file(&dir.path().join("deferred/c.eml"), 50);
        assert_eq!(scan_usage(dir.path()), 400);
        assert_eq!(scan_usage(&dir.path().join("missing")), 0);
    }

    #[test]
    fn buffered_charges_survive_reconcile_and_flush_moves_to_disk() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("tmp")).unwrap();
        let budget = SpoolBudget::new(dir.path(), 1000);
        assert_eq!(budget.used_bytes(), 0);

        // 两个在途事务各记 600/400 字节，但都还在内存缓冲（磁盘为空）。
        assert!(budget.try_charge(600));
        assert!(budget.try_charge(400));
        assert_eq!(budget.used_bytes(), 1000);
        assert_eq!(budget.pending_bytes(), 1000);
        assert!(!budget.has_room(), "缓冲中的在途字节也必须计入占用");

        // 再记 1 字节：超限 → 重扫磁盘（0）+ pending(1000) = 1000 → 仍拒绝，
        // 不能因为数据还没落盘就把在途字节丢掉。
        assert!(!budget.try_charge(1));
        assert_eq!(budget.used_bytes(), 1000);
        assert_eq!(budget.pending_bytes(), 1000);

        // 先 flush 600 字节到 tmp：pending 降为 400，used 不变（800+? 仍 1000）。
        write_file(&dir.path().join("tmp/a.eml"), 600);
        budget.on_flushed(600);
        assert_eq!(budget.used_bytes(), 1000);
        assert_eq!(budget.pending_bytes(), 400);
        assert!(!budget.has_room());

        // 释放 400 字节的第二个事务（删除/回滚）：used=600，pending=0。
        budget.cancel_charge(400);
        assert_eq!(budget.used_bytes(), 600);
        assert_eq!(budget.pending_bytes(), 0);

        // 队列项被 worker 删除（模拟）：下一次临界记账重扫实际 0 → 恢复。
        fs::remove_file(dir.path().join("tmp/a.eml")).unwrap();
        // 估算仍是 600（偏高）；记 500 字节时 used+500>1000 → 重扫 0+0 → 放行。
        assert!(budget.try_charge(500));
        assert_eq!(budget.used_bytes(), 500);
        assert_eq!(budget.pending_bytes(), 500);
    }

    #[test]
    fn release_deleted_restores_room_and_disk_scan_accounts_committed_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("queue")).unwrap();
        write_file(&dir.path().join("queue/q.eml"), 600);
        let budget = SpoolBudget::new(dir.path(), 1000);
        assert_eq!(budget.used_bytes(), 600);

        // DATA 记账（先缓冲）400 → 满；落盘后 pending 归零。
        assert!(budget.try_charge(400));
        assert_eq!(budget.used_bytes(), 1000);
        assert!(!budget.try_charge(1));
        write_file(&dir.path().join("tmp/t.eml"), 400);
        budget.on_flushed(400);
        assert_eq!(budget.pending_bytes(), 0);

        // 入队失败删除临时文件并归还本事务 400 → 剩 600。
        fs::remove_file(dir.path().join("tmp/t.eml")).unwrap();
        budget.release_deleted(400, 0);
        assert_eq!(budget.used_bytes(), 600);
        assert!(budget.has_room());

        // 删除队列文件后，下一次临界检查自动重扫恢复。
        fs::remove_file(dir.path().join("queue/q.eml")).unwrap();
        assert!(budget.try_charge(900));
        assert_eq!(budget.used_bytes(), 900);
    }

    #[test]
    fn direct_charge_is_not_pending_and_can_be_released() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("tmp")).unwrap();
        let budget = SpoolBudget::new(dir.path(), 100);
        write_file(&dir.path().join("tmp/a.eml"), 60);
        assert!(budget.try_charge_direct(60));
        assert_eq!(budget.used_bytes(), 60);
        assert_eq!(budget.pending_bytes(), 0, "直接落盘路径不计入 pending");
        write_file(&dir.path().join("tmp/b.eml"), 40);
        assert!(budget.try_charge_direct(40));
        // 再记 1 字节：重扫实际 100 → 拒绝。
        assert!(!budget.try_charge_direct(1));
        fs::remove_file(dir.path().join("tmp/b.eml")).unwrap();
        budget.release_deleted(40, 0);
        assert_eq!(budget.used_bytes(), 60);
        assert!(budget.try_charge_direct(40));
    }
}
