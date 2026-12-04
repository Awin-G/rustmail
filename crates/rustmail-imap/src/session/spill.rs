//! 外置字面量落盘与磁盘预算（审计 B-2）。
//!
//! 修复前的行为：会话在**每条命令前**无条件注册 `SpillSink`，因此未认证客户端
//! 对任意命令（哪怕命令名非法）发 `{52428800+}` 都会在 `temp_dir()` 落一个
//! ≤50 MiB 的临时文件，既没有认证门槛也没有总量/磁盘配额。
//!
//! 现在的约束：
//! 1. **只在认证后注册 sink**（`session::Session::install_spill_sink`），且
//!    [`SpillSink::check`] 只放行 `APPEND` —— 未认证/非 APPEND 的大字面量在
//!    读取任何字节、创建任何文件之前就 `NO [TOOBIG]` + 断开；
//! 2. `APPEND` 的声明长度在**落盘前**与 `append_limit`（= `max_message_size`）
//!    比较，超限不进磁盘；
//! 3. 全服务器共享 [`SpillBudget`]（默认 512 MiB）：每个外置字面量按声明长度
//!    预留预算，超限拒绝；sink 析构时归还，避免慢速连接长期占住配额；
//! 4. 临时文件显式 `0600` 创建（审计 B-11），懒创建（没收到字节就不落盘），
//!    文件清理仍由会话的 `cleanup_spill`/`Drop` 负责（崩溃安全语义不变）。

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::ast::SinkId;
use crate::parser::LiteralSink;

/// 全服务器外置字面量磁盘预算（同一 `ServerConfig` 的所有连接共享）。
#[derive(Debug)]
pub struct SpillBudget {
    limit: u64,
    reserved: AtomicU64,
}

impl SpillBudget {
    /// 以字节为单位创建预算（0 表示禁止任何外置落盘）。
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            reserved: AtomicU64::new(0),
        }
    }

    /// 预算上限（字节）。
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// 当前已预留字节数（诊断/指标/测试用）。
    pub fn reserved(&self) -> u64 {
        self.reserved.load(Ordering::Acquire)
    }

    /// 预留 `len` 字节；成功返回预留量，超限返回 `None`。
    fn try_reserve(&self, len: u64) -> Option<u64> {
        if len > self.limit {
            return None;
        }
        let mut current = self.reserved.load(Ordering::Acquire);
        loop {
            let next = current.saturating_add(len);
            if next > self.limit {
                return None;
            }
            match self.reserved.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(len),
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self, len: u64) {
        if len == 0 {
            return;
        }
        let _ = self
            .reserved
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_sub(len))
            });
    }
}

/// 一次外置字面量的磁盘预算租约。
///
/// 预留发生在字面量头预检时，**归还发生在临时文件被删除之后**：正因为落盘文件
/// 在字面量收完后还要被 `APPEND` 读取（随后由会话 `cleanup_spill` 删除），预算不能
/// 随 sink 析构就归还，否则同一时刻的磁盘占用可以超过全局预算。会话与 sink 各持
/// 一份 `Arc`，最后一个引用释放时才归还。
pub(crate) struct SpillLease {
    budget: Arc<SpillBudget>,
    reserved: AtomicU64,
}

impl SpillLease {
    pub(crate) fn new(budget: Arc<SpillBudget>) -> Self {
        Self {
            budget,
            reserved: AtomicU64::new(0),
        }
    }

    /// 为本条字面量预留 `len` 字节（每个 sink 每条命令只调用一次）。
    fn reserve(&self, len: u64) -> Result<(), u64> {
        self.budget
            .try_reserve(len)
            .map(|_| ())
            .ok_or_else(|| self.budget.limit())?;
        self.reserved.store(len, Ordering::Release);
        Ok(())
    }
}

impl Drop for SpillLease {
    fn drop(&mut self) {
        self.budget.release(self.reserved.swap(0, Ordering::AcqRel));
    }
}

/// 外置字面量落盘 sink（懒创建文件；只允许已认证 `APPEND`）。
pub(crate) struct SpillSink {
    path: PathBuf,
    file: Option<std::fs::File>,
    /// `APPEND` 单封上限（与 store 的 `max_message_size` 同值）。
    append_limit: u64,
    /// 磁盘预算租约（与 `Session` 共享；文件清理后才真正归还）。
    lease: Arc<SpillLease>,
}

impl SpillSink {
    pub(crate) fn new(path: PathBuf, append_limit: u64, lease: Arc<SpillLease>) -> Self {
        Self {
            path,
            file: None,
            append_limit,
            lease,
        }
    }
}

impl LiteralSink for SpillSink {
    fn sink_id(&self) -> SinkId {
        SinkId::new(1)
    }

    fn check(&mut self, line: &[u8], len: u64) -> Result<(), u64> {
        // 只有 APPEND 需要外置字面量；其余命令的字面量都是小字符串，走内联路径。
        if !is_append_command(line) {
            // 不记录命令行原文：认证后仍可能收到带凭据的畸形命令。
            tracing::debug!(len, "非 APPEND 命令的大字面量被拒绝（不落盘）");
            return Err(self.append_limit);
        }
        // ⚠️ 顺序：先比 `append_limit`（= `limits.max_message_size`），再预留磁盘，
        // 两者都在写任何字节之前。
        if len > self.append_limit {
            return Err(self.append_limit);
        }
        self.lease.reserve(len).inspect_err(|&limit| {
            tracing::warn!(
                len,
                reserved = self.lease.budget.reserved(),
                limit,
                "IMAP spill 磁盘预算超限，拒绝落盘"
            );
        })
    }

    fn write(&mut self, chunk: &[u8]) -> io::Result<()> {
        use std::io::Write;
        if self.file.is_none() {
            self.file = Some(create_private_file(&self.path)?);
        }
        let file = self.file.as_mut().expect("刚创建");
        file.write_all(chunk)
    }
}

/// 创建仅属主可读写的临时文件（`0600`，审计 B-11）。
fn create_private_file(path: &std::path::Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// 命令行前缀（`tag SP command ...`）的第二 token 是否为 `APPEND`。
fn is_append_command(line: &[u8]) -> bool {
    let mut tokens = line
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|token| !token.is_empty());
    let _tag = tokens.next();
    matches!(tokens.next(), Some(command) if command.eq_ignore_ascii_case(b"APPEND"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_command_detection() {
        assert!(is_append_command(b"A1 APPEND INBOX"));
        assert!(is_append_command(b"a1 append INBOX (\\Seen)"));
        assert!(is_append_command(b"  A1   APPEND  INBOX "));
        assert!(!is_append_command(b"A1 LOGIN alice"));
        assert!(!is_append_command(b"A1 APPENDX INBOX"));
        assert!(!is_append_command(b"APPEND INBOX"));
        assert!(!is_append_command(b""));
    }

    #[test]
    fn budget_reserves_and_releases() {
        let budget = SpillBudget::new(1024);
        assert_eq!(budget.try_reserve(512), Some(512));
        assert_eq!(budget.reserved(), 512);
        assert_eq!(budget.try_reserve(600), None, "超预算必须拒绝");
        assert_eq!(budget.try_reserve(512), Some(512));
        assert_eq!(budget.reserved(), 1024);
        budget.release(512);
        assert_eq!(budget.reserved(), 512);
        budget.release(512);
        assert_eq!(budget.reserved(), 0);
        // 归还后可以重新预留。
        assert_eq!(budget.try_reserve(1024), Some(1024));
    }

    #[test]
    fn sink_rejects_non_append_and_over_limit_before_writing() {
        let dir = tempfile::tempdir().expect("临时目录");
        let path = dir.path().join("x.lit");
        let budget = Arc::new(SpillBudget::new(1024 * 1024));
        let lease = Arc::new(SpillLease::new(Arc::clone(&budget)));

        let mut sink = SpillSink::new(path.clone(), 100, Arc::clone(&lease));
        // 非 APPEND：拒绝，且不预留、不建文件。
        assert_eq!(sink.check(b"A1 LOGIN x", 10), Err(100));
        assert_eq!(budget.reserved(), 0);
        assert!(!path.exists());
        // APPEND 但超 append_limit：拒绝，且不预留、不建文件。
        assert_eq!(sink.check(b"A1 APPEND INBOX", 101), Err(100));
        assert_eq!(budget.reserved(), 0);
        assert!(!path.exists());
        // 合法 APPEND：预留，但仍然懒创建文件。
        assert_eq!(sink.check(b"A1 APPEND INBOX", 100), Ok(()));
        assert_eq!(budget.reserved(), 100);
        assert!(!path.exists(), "预检阶段不得创建文件");
        // 丢 sink 归还预算。
        drop(sink);
        drop(lease);
        assert_eq!(budget.reserved(), 0);
    }

    #[test]
    fn sink_rejects_when_global_budget_is_exhausted() {
        let dir = tempfile::tempdir().expect("临时目录");
        let budget = Arc::new(SpillBudget::new(150));
        let first_lease = Arc::new(SpillLease::new(Arc::clone(&budget)));
        let mut first = SpillSink::new(dir.path().join("a.lit"), 1000, Arc::clone(&first_lease));
        assert_eq!(first.check(b"A1 APPEND INBOX", 100), Ok(()));
        let second_lease = Arc::new(SpillLease::new(Arc::clone(&budget)));
        let mut second = SpillSink::new(dir.path().join("b.lit"), 1000, Arc::clone(&second_lease));
        assert_eq!(second.check(b"A1 APPEND INBOX", 100), Err(150));
        assert_eq!(budget.reserved(), 100);
        drop(first);
        // 租约仍被外层持有 → 预算不归还（模拟文件尚未清理）。
        assert_eq!(budget.reserved(), 100);
        drop(first_lease);
        assert_eq!(budget.reserved(), 0);
        assert_eq!(second.check(b"A1 APPEND INBOX", 100), Ok(()));
    }

    #[cfg(unix)]
    #[test]
    fn spill_file_is_created_with_owner_only_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("临时目录");
        let path = dir.path().join("secret.lit");
        let budget = Arc::new(SpillBudget::new(1024));
        let mut sink = SpillSink::new(path.clone(), 1024, Arc::new(SpillLease::new(budget)));
        sink.check(b"A1 APPEND INBOX", 4).expect("预检通过");
        sink.write(b"data").expect("写入");
        let mode = std::fs::metadata(&path)
            .expect("元数据")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "spill 文件必须只对属主可读写");
        assert_eq!(std::fs::read(&path).expect("读回"), b"data");
    }
}
