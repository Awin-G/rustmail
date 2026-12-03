//! 配额缓存与增量记账。
//!
//! 权威值是索引里的 `SUM(size)`（`docs/architecture/storage.md` §7），但 `APPEND` /
//! `RCPT` 的软校验不能每次都全表求和。这里用原子计数做快速判断，并允许每秒最多
//! 从索引重算一次（[`Quota::needs_recalc`]）把漂移拉回来。
//!
//! 增量记账与索引事务的配合方式：
//! - 索引事务成功后才调用 [`Quota::record`]（事务失败不改缓存）；
//! - 删除后立即扣减，绝不出现旧系统"配额只增不减"的缺陷。

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::error::{Result, StoreError};

/// 缓存重算最短间隔。
pub const RECALC_INTERVAL: Duration = Duration::from_secs(1);

/// 配额缓存快照（协议层 `GETQUOTAROOT` / `STATUS` 使用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaSnapshot {
    pub usage: u64,
    pub limit: u64,
    pub remaining: u64,
    pub over_quota: bool,
}

/// 单用户 STORAGE 资源配额（原子、无锁读）。
#[derive(Debug)]
pub struct Quota {
    limit: AtomicU64,
    usage: AtomicU64,
    last_recalc_ms: AtomicU64,
    started: Instant,
}

impl Quota {
    /// 从索引读出的初始值构造。
    pub fn new(limit: u64, usage: u64) -> Self {
        Self {
            limit: AtomicU64::new(limit),
            usage: AtomicU64::new(usage),
            last_recalc_ms: AtomicU64::new(0),
            started: Instant::now(),
        }
    }

    pub fn limit(&self) -> u64 {
        self.limit.load(Ordering::Relaxed)
    }

    pub fn usage(&self) -> u64 {
        self.usage.load(Ordering::Relaxed)
    }

    pub fn remaining(&self) -> u64 {
        self.limit().saturating_sub(self.usage())
    }

    pub fn snapshot(&self) -> QuotaSnapshot {
        let usage = self.usage();
        let limit = self.limit();
        QuotaSnapshot {
            usage,
            limit,
            remaining: limit.saturating_sub(usage),
            over_quota: usage > limit,
        }
    }

    /// 软校验：仅供 SMTP `RCPT` / IMAP `APPEND` 预检；权威校验在索引事务内。
    pub fn check(&self, additional: u64) -> Result<()> {
        let usage = self.usage();
        let limit = self.limit();
        if usage.saturating_add(additional) > limit {
            return Err(StoreError::OverQuota {
                usage,
                limit,
                requested: additional,
            });
        }
        Ok(())
    }

    /// 增量记账（正数增加、负数扣减，扣到 0 为止）。
    pub fn record(&self, delta: i64) {
        match delta.cmp(&0) {
            std::cmp::Ordering::Equal => {}
            std::cmp::Ordering::Greater => {
                self.usage
                    .fetch_add(delta.unsigned_abs(), Ordering::Relaxed);
            }
            std::cmp::Ordering::Less => {
                let sub = delta.unsigned_abs();
                let _ = self
                    .usage
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                        Some(current.saturating_sub(sub))
                    });
            }
        }
    }

    pub fn set_usage(&self, usage: u64) {
        self.usage.store(usage, Ordering::Relaxed);
    }

    pub fn set_limit(&self, limit: u64) {
        self.limit.store(limit, Ordering::Relaxed);
    }

    /// 记录一次全量重算时间点。
    pub fn mark_recalc(&self) {
        self.last_recalc_ms
            .store(elapsed_ms(self.started), Ordering::Relaxed);
    }

    /// 距上次重算是否已超过 [`RECALC_INTERVAL`]。
    pub fn needs_recalc(&self) -> bool {
        let now = elapsed_ms(self.started);
        let last = self.last_recalc_ms.load(Ordering::Relaxed);
        now.saturating_sub(last) >= RECALC_INTERVAL.as_millis() as u64
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_and_snapshot() {
        let quota = Quota::new(100, 0);
        quota.record(60);
        assert_eq!(quota.usage(), 60);
        assert_eq!(quota.remaining(), 40);
        quota.record(-20);
        assert_eq!(quota.usage(), 40);
        quota.record(-100);
        assert_eq!(quota.usage(), 0, "扣减不能下溢");
        assert!(!quota.snapshot().over_quota);
    }

    #[test]
    fn check_reports_over_quota() {
        let quota = Quota::new(10, 8);
        assert!(quota.check(2).is_ok());
        let err = quota.check(3).unwrap_err();
        assert!(err.is_over_quota());
        assert_eq!(quota.snapshot().remaining, 2);
    }

    #[test]
    fn recalc_interval_is_one_second() {
        let quota = Quota::new(10, 0);
        assert!(!quota.needs_recalc(), "刚构造不需要重算");
        assert_eq!(RECALC_INTERVAL, Duration::from_secs(1));
    }
}
