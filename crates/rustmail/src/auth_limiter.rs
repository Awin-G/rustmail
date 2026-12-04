//! 认证限流：同时进行的阻塞认证（argon2id）数量上限。
//!
//! 认证是 CPU + 内存密集操作（生产 argon2id 19 MiB / t=2），并发登录必须限流，
//! 否则少量并发就能把 RSS 顶到硬上限（安全审计 A-1 / B-8）。
//!
//! 本模块提供两个**同容量语义**的闸门：
//!
//! | 类型 | 使用方 | 语义 |
//! |---|---|---|
//! | [`AuthLimiter`]（同步） | SMTP / IMAP / POP3 认证（调用方已在 `spawn_blocking` 里） | 超过槽位排队，`wait_timeout` 超时或队列满返回 [`AuthLimitError::Busy`]，由协议层映射 454 / `NO [UNAVAILABLE]` |
//! | [`PanelAuthGate`]（异步） | 面板 `/api/login`、`/api/me/password` | 排队让出 tokio worker，超时返回 503；容量与同步闸门一致 |
//!
//! 两者容量分开计数（协议 2 + 面板 2 = 最多 4 个并发 argon2id ≈ 76 MiB 工作集），
//! 在 `MemoryMax=200M` 的 cgroup 下留足余量；生产 `max_blocking_threads` 同步降到 8
//! （见 `main.rs`），保证"排队"而不是"无限堆线程"。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rustmail_web::ratelimit::{AuthGate, AuthGateError, AuthPermit};

/// 同步闸门默认排队上限（线程数）：超过就直接拒绝，不攒等待线程。
pub const DEFAULT_MAX_WAITING: usize = 32;
/// 同步闸门默认排队超时。
pub const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// 同步认证限流器（信号量式）。
///
/// 与旧实现的差别（安全审计 B-8）：`Condvar::wait` 无超时 → 阻塞池被占满时等待者
/// 永远拿不到槽位（饥饿）。现在：
///
/// - `wait_timeout`（默认 5 s）到期返回 [`AuthLimitError::Busy`]；
/// - 等待队列有上限（默认 32），队列满立即拒绝；
/// - 被拒绝的调用方映射成协议层"临时不可用"（SMTP 454、IMAP `NO [UNAVAILABLE]`、
///   POP3 `-ERR [SYS/TEMP]`），而不是挂死。
pub struct AuthLimiter {
    limit: usize,
    wait_timeout: Duration,
    max_waiting: usize,
    state: Mutex<LimiterState>,
    cv: Condvar,
}

#[derive(Debug, Default)]
struct LimiterState {
    /// 持有槽位的调用数。
    active: usize,
    /// 正在排队等待的调用数（有界）。
    waiting: usize,
}

/// 拿不到槽位（排队超时 / 队列已满）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthLimitError {
    /// 临时繁忙：协议层应按"稍后重试"应答。
    Busy,
}

impl AuthLimiter {
    /// 默认排队策略（5 s / 32 个等待者）。
    pub fn new(limit: usize) -> Self {
        Self::with_limits(limit, DEFAULT_WAIT_TIMEOUT, DEFAULT_MAX_WAITING)
    }

    /// 显式指定排队策略（测试用短超时）。
    pub fn with_limits(limit: usize, wait_timeout: Duration, max_waiting: usize) -> Self {
        Self {
            limit: limit.max(1),
            wait_timeout,
            max_waiting: max_waiting.max(1),
            state: Mutex::new(LimiterState::default()),
            cv: Condvar::new(),
        }
    }

    /// 获取一个认证槽位；成功返回的 lease 在 `Drop` 时释放。
    pub fn acquire(&self) -> Result<AuthLease<'_>, AuthLimitError> {
        let deadline = Instant::now() + self.wait_timeout;
        let mut state = self.lock();
        if state.active < self.limit {
            state.active += 1;
            return Ok(AuthLease { limiter: self });
        }
        if state.waiting >= self.max_waiting {
            tracing::warn!(
                event = "auth_limiter_queue_full",
                limit = self.limit,
                waiting = state.waiting,
                "认证限流等待队列已满，直接拒绝"
            );
            return Err(AuthLimitError::Busy);
        }
        state.waiting += 1;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.waiting -= 1;
                tracing::warn!(
                    event = "auth_limiter_timeout",
                    limit = self.limit,
                    "认证限流排队超时，按临时不可用返回"
                );
                return Err(AuthLimitError::Busy);
            }
            let (guard, timeout) = self
                .cv
                .wait_timeout(state, remaining)
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
            if timeout.timed_out() {
                state.waiting -= 1;
                tracing::warn!(
                    event = "auth_limiter_timeout",
                    limit = self.limit,
                    "认证限流排队超时，按临时不可用返回"
                );
                return Err(AuthLimitError::Busy);
            }
            if state.active < self.limit {
                state.active += 1;
                state.waiting -= 1;
                return Ok(AuthLease { limiter: self });
            }
        }
    }

    /// 当前持有槽位的调用数（测试 / 排障用）。
    #[cfg(test)]
    pub fn active(&self) -> usize {
        self.lock().active
    }

    /// 当前排队的调用数（测试 / 排障用）。
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.lock().waiting
    }

    /// 容量。
    #[cfg(test)]
    pub fn limit(&self) -> usize {
        self.limit
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LimiterState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 一次认证占用的槽位；`Drop` 时释放并唤醒一个等待者。
pub struct AuthLease<'a> {
    limiter: &'a AuthLimiter,
}

impl Drop for AuthLease<'_> {
    fn drop(&mut self) {
        let mut state = self.limiter.lock();
        state.active = state.active.saturating_sub(1);
        drop(state);
        // 只唤醒一个：每个 lease 最多对应一个等待者，避免惊群。
        self.limiter.cv.notify_one();
    }
}

/// 面板认证异步闸门（实现 `rustmail_web` 的注入点）。
///
/// 与 [`AuthLimiter`] 容量语义一致，但等待是 `async` 的：排队期间让出 tokio worker，
/// 超过 `wait_timeout` / 等待队列上限返回 [`AuthGateError::Busy`]（web 层映射 503）。
pub struct PanelAuthGate {
    semaphore: Arc<tokio::sync::Semaphore>,
    max_waiting: usize,
    waiting: AtomicUsize,
}

impl PanelAuthGate {
    /// 默认排队上限（与同步闸门一致）。
    pub fn new(limit: usize) -> Self {
        Self::with_max_waiting(limit, DEFAULT_MAX_WAITING)
    }

    /// 显式指定等待队列上限。
    pub fn with_max_waiting(limit: usize, max_waiting: usize) -> Self {
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(limit.max(1))),
            max_waiting: max_waiting.max(1),
            waiting: AtomicUsize::new(0),
        }
    }

    /// 当前空闲槽位（测试 / 排障用）。
    #[cfg(test)]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// 当前排队数（测试 / 排障用）。
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Relaxed)
    }
}

#[async_trait::async_trait]
impl AuthGate for PanelAuthGate {
    async fn acquire(&self, timeout: Duration) -> Result<AuthPermit, AuthGateError> {
        // 快路径：有空槽位直接拿，不占等待名额。
        if let Ok(permit) = self.semaphore.clone().try_acquire_owned() {
            return Ok(AuthPermit::new(permit));
        }
        // 有界等待队列：满了立刻拒绝，不无限攒 future（A-1 的"排队而不是堆积"）。
        if self.waiting.fetch_add(1, Ordering::AcqRel) >= self.max_waiting {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            tracing::warn!(
                event = "panel_auth_queue_full",
                max_waiting = self.max_waiting,
                "面板认证等待队列已满，返回 503"
            );
            return Err(AuthGateError::Busy);
        }
        let result = tokio::time::timeout(timeout, self.semaphore.clone().acquire_owned()).await;
        self.waiting.fetch_sub(1, Ordering::AcqRel);
        match result {
            Ok(Ok(permit)) => Ok(AuthPermit::new(permit)),
            Ok(Err(_)) => Err(AuthGateError::Busy),
            Err(_) => {
                tracing::warn!(
                    event = "panel_auth_timeout",
                    wait_ms = timeout.as_millis() as u64,
                    "面板认证排队超时，返回 503"
                );
                Err(AuthGateError::Busy)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;

    #[test]
    fn sync_limiter_queues_then_releases() {
        let limiter = Arc::new(AuthLimiter::new(1));
        let lease = limiter.acquire().expect("第一个槽位必然成功");
        assert_eq!(limiter.active(), 1);

        let (tx, rx) = mpsc::channel();
        let waiter = {
            let limiter = Arc::clone(&limiter);
            thread::spawn(move || {
                let lease = limiter.acquire();
                tx.send(lease.is_ok()).unwrap();
            })
        };
        // 等待者应处于排队状态（不是死锁，也不是立刻拿到）。
        let deadline = Instant::now() + Duration::from_secs(2);
        while limiter.waiting() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(limiter.waiting(), 1, "第二个调用必须排队");
        drop(lease);
        assert!(rx.recv_timeout(Duration::from_secs(2)).unwrap());
        waiter.join().unwrap();
        assert_eq!(limiter.active(), 0);
    }

    #[test]
    fn sync_limiter_times_out_instead_of_blocking_forever() {
        let limiter = AuthLimiter::with_limits(1, Duration::from_millis(30), 8);
        assert_eq!(limiter.limit(), 1);
        let lease = limiter.acquire().unwrap();
        let started = Instant::now();
        assert_eq!(limiter.acquire().err(), Some(AuthLimitError::Busy));
        assert!(
            started.elapsed() >= Duration::from_millis(30),
            "必须等满超时才拒绝"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "必须在超时后返回，不能挂死"
        );
        drop(lease);
        // 超时后槽位状态必须干净：还能再拿到。
        assert!(limiter.acquire().is_ok());
        assert_eq!(limiter.waiting(), 0, "超时路径必须回收等待计数");
    }

    #[test]
    fn sync_limiter_bounds_wait_queue() {
        let limiter = Arc::new(AuthLimiter::with_limits(1, Duration::from_secs(5), 1));
        let _lease = limiter.acquire().unwrap();
        let (first_tx, first_rx) = mpsc::channel();
        let first = {
            let limiter = Arc::clone(&limiter);
            thread::spawn(move || {
                let _ = limiter.acquire();
                first_tx.send(()).unwrap();
            })
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while limiter.waiting() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        // 队列上限 1：第二个等待者必须立刻 Busy，而不是再排一个。
        let started = Instant::now();
        assert_eq!(limiter.acquire().err(), Some(AuthLimitError::Busy));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "队列满必须立刻拒绝"
        );
        assert_eq!(limiter.waiting(), 1);
        drop(_lease);
        first_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        first.join().unwrap();
    }

    #[tokio::test]
    async fn panel_gate_serializes_and_times_out() {
        let gate = Arc::new(PanelAuthGate::with_max_waiting(1, 4));
        let first = gate.acquire(Duration::from_millis(50)).await.unwrap();
        assert_eq!(gate.available_permits(), 0);

        let started = Instant::now();
        assert!(matches!(
            gate.acquire(Duration::from_millis(30)).await,
            Err(AuthGateError::Busy)
        ));
        assert!(started.elapsed() >= Duration::from_millis(30));
        assert!(started.elapsed() < Duration::from_secs(2));

        drop(first);
        assert_eq!(gate.available_permits(), 1);
        assert!(gate.acquire(Duration::from_millis(50)).await.is_ok());
        assert_eq!(gate.waiting(), 0);
    }

    #[tokio::test]
    async fn panel_gate_releases_on_drop() {
        let gate = PanelAuthGate::new(2);
        let a = gate.acquire(Duration::from_millis(50)).await.unwrap();
        let b = gate.acquire(Duration::from_millis(50)).await.unwrap();
        assert_eq!(gate.available_permits(), 0);
        drop(a);
        drop(b);
        assert_eq!(gate.available_permits(), 2);
        // 连续多轮获取不泄漏槽位。
        for _ in 0..16 {
            let _permit = gate.acquire(Duration::from_millis(50)).await.unwrap();
        }
        assert_eq!(gate.available_permits(), 2);
    }

    #[tokio::test]
    async fn panel_gate_bounds_waiters() {
        let gate = Arc::new(PanelAuthGate::with_max_waiting(1, 1));
        let held = gate.acquire(Duration::from_secs(5)).await.unwrap();

        // 占满唯一的等待名额：这个任务会等到超时（超时 1s）。
        let waiter = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.acquire(Duration::from_secs(1)).await })
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while gate.waiting() == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(gate.waiting(), 1);
        // 队列满：第二个等待者立刻 Busy。
        let started = Instant::now();
        assert!(matches!(
            gate.acquire(Duration::from_secs(5)).await,
            Err(AuthGateError::Busy)
        ));
        assert!(started.elapsed() < Duration::from_millis(500));
        drop(held);
        let _ = waiter.await;
        assert_eq!(gate.waiting(), 0);
    }
}
