//! 面板认证的两层防护：**并发闸门**与 **per-IP 令牌桶**。
//!
//! 背景（安全审计 A-1 / A-3 / B-8）：
//!
//! - 面板登录最终会落到 `spawn_blocking` 里的 argon2id 校验（生产 m=19MiB / t=2），
//!   一条未认证请求就能吃满一个 19 MiB 的工作集。审计实测 16 并发未知用户名
//!   → `VmHWM` +289 MiB，超过生产 `MemoryMax=200M` 直接被 cgroup OOM kill。
//!   因此面板认证必须和 SMTP/IMAP/POP3 一样经过**并发闸门**：超过槽位的请求排队，
//!   排队超时返回 503（`service_unavailable`），而不是无限堆阻塞线程。
//! - 未知用户名不得比已知用户名更便宜：per-IP 令牌桶与用户名完全无关，在对密码做
//!   任何计算**之前**扣一个 token；桶空直接 429（`rate_limited`），不再进认证后端。
//! - 旧密码（[`crate::backend::AuthDecision`] 的历史密码分支）同样会消耗 token，
//!   但**不**累加账号失败计数、不锁号（产品语义见 `docs/architecture/security.md` §2）。
//!
//! 两者都是**进程内**状态：面板只监听回环，单实例部署（`deploy/rustmail.service`）。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// 并发闸门
// ---------------------------------------------------------------------------

/// 认证并发闸门：限制同时进行的阻塞认证（argon2id）数量。
///
/// 由二进制层注入（复用 `AuthLimiter` 的容量语义，见 `crates/rustmail/src/auth_limiter.rs`），
/// web 层只负责在调用 [`crate::backend::UserAdmin::authenticate`] 前排一次队。
///
/// 契约：
/// - `acquire` 是**异步**的：排队期间必须让出 runtime，不能阻塞 worker 线程；
/// - 返回的 [`AuthPermit`] 在 `Drop` 时释放槽位，调用方必须把它持有到认证结束；
/// - 排队超时/队列满返回 [`AuthGateError::Busy`]，handler 映射 HTTP 503。
#[async_trait::async_trait]
pub trait AuthGate: Send + Sync {
    /// 排队获取一个认证槽位，最多等待 `timeout`。
    async fn acquire(&self, timeout: Duration) -> Result<AuthPermit, AuthGateError>;
}

/// 闸门拒绝原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthGateError {
    /// 排队超时或等待队列已满：认证后端繁忙（HTTP 503 `service_unavailable`）。
    Busy,
}

/// 一次认证占用的槽位；`Drop` 时释放。
///
/// 内部是一个类型擦除的所有权 guard（实现方通常是 `tokio::sync::OwnedSemaphorePermit`），
/// 这样 web 层不需要依赖具体实现，也不会把 `async_trait` 的生命周期泄漏到公开 API。
pub struct AuthPermit {
    _inner: Box<dyn std::any::Any + Send + Sync>,
}

impl AuthPermit {
    /// 用实现方自己的 guard 构造（对象在 `Drop` 时释放槽位）。
    pub fn new<T: std::any::Any + Send + Sync>(permit: T) -> Self {
        Self {
            _inner: Box::new(permit),
        }
    }
}

impl std::fmt::Debug for AuthPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthPermit(..)")
    }
}

/// 未注入闸门时的实现：不限并发（嵌入式 / 单测默认）。
///
/// 生产装配（`crates/rustmail/src/app.rs`）必须换成真实闸门；忘记注入时行为等于
/// 审计前的"裸 `spawn_blocking`"，因此这里刻意写得显眼。
pub struct UnlimitedGate;

#[async_trait::async_trait]
impl AuthGate for UnlimitedGate {
    async fn acquire(&self, _timeout: Duration) -> Result<AuthPermit, AuthGateError> {
        Ok(AuthPermit::new(()))
    }
}

// ---------------------------------------------------------------------------
// per-IP 令牌桶
// ---------------------------------------------------------------------------

/// per-IP 认证尝试令牌桶的判定结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpAuthVerdict {
    /// 扣掉一个 token，放行到认证阶段。
    Allow,
    /// 桶空：直接 429，`retry_after_secs` 为补满一个 token 的估算秒数（至少 1）。
    Limited { retry_after_secs: u64 },
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    updated: Instant,
}

/// per-IP 令牌桶（与用户名无关，未知用户名不能更便宜）。
///
/// 语义：容量 `burst`，按 `refill_per_sec` 匀速补充；每次认证尝试扣 1 个 token。
/// 键是客户端 IP（面板经 nginx 反代时取 `X-Forwarded-For` 首项，见
/// [`crate::reqctx`]）；没有 IP 信息时（单测 / 非 TCP 传输）统一归入 `None` 桶。
///
/// 键数上限 `max_keys`（默认 4096）：满了先清"已补满"的桶，再不行随机淘汰一个，
/// 保证状态有界，不会被伪造源地址撑爆内存。
#[derive(Debug)]
pub struct IpAuthBucket {
    burst: f64,
    refill_per_sec: f64,
    max_keys: usize,
    inner: Mutex<HashMap<Option<IpAddr>, Bucket>>,
}

impl IpAuthBucket {
    /// `burst` 为 0 时按 1 处理（不能让人把面板锁死）；`refill_per_sec` 非法时按 1.0/s。
    pub fn new(burst: u32, refill_per_sec: f64) -> Self {
        let refill_per_sec = if refill_per_sec.is_finite() && refill_per_sec > 0.0 {
            refill_per_sec
        } else {
            1.0
        };
        Self {
            burst: f64::from(burst.max(1)),
            refill_per_sec,
            max_keys: 4096,
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// 检查并扣一个 token。
    ///
    /// 扣 token 的时机是**认证之前**：无论随后凭据对错、账号是否存在、是否命中旧密码，
    /// 这一次尝试都已经花掉了 IP 的预算（A-3：旧密码命中也要计入 per-IP 限速）。
    pub fn check_and_consume(&self, ip: Option<IpAddr>) -> IpAuthVerdict {
        let now = Instant::now();
        let mut map = self.lock();
        if !map.contains_key(&ip) && map.len() >= self.max_keys {
            // 先清已补满的桶（它们不再携带"惩罚"信息）。
            map.retain(|_, bucket| {
                let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
                bucket.tokens + elapsed * self.refill_per_sec < self.burst
            });
            if map.len() >= self.max_keys
                && let Some(victim) = map.keys().next().copied()
            {
                map.remove(&victim);
            }
        }
        let bucket = map.entry(ip).or_insert(Bucket {
            tokens: self.burst,
            updated: now,
        });
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.burst);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            IpAuthVerdict::Allow
        } else {
            let missing = 1.0 - bucket.tokens;
            let secs = (missing / self.refill_per_sec).ceil();
            let retry_after_secs = if secs.is_finite() && secs >= 1.0 {
                // 上限只是防御异常配置，正常速率下不会触发。
                (secs.min(86_400.0)) as u64
            } else {
                1
            };
            IpAuthVerdict::Limited { retry_after_secs }
        }
    }

    /// 当前记录的 IP 数（测试 / 排障用）。
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Option<IpAddr>, Bucket>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn lo() -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    #[test]
    fn bucket_allows_burst_then_limits() {
        let bucket = IpAuthBucket::new(3, 1.0);
        for _ in 0..3 {
            assert_eq!(bucket.check_and_consume(lo()), IpAuthVerdict::Allow);
        }
        match bucket.check_and_consume(lo()) {
            IpAuthVerdict::Limited { retry_after_secs } => assert!(retry_after_secs >= 1),
            other => panic!("第 4 次必须被限流，实际 {other:?}"),
        }
    }

    #[test]
    fn bucket_is_per_ip() {
        let bucket = IpAuthBucket::new(1, 0.001);
        assert_eq!(bucket.check_and_consume(lo()), IpAuthVerdict::Allow);
        assert!(matches!(
            bucket.check_and_consume(lo()),
            IpAuthVerdict::Limited { .. }
        ));
        let other = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)));
        assert_eq!(
            bucket.check_and_consume(other),
            IpAuthVerdict::Allow,
            "不同 IP 必须独立计数"
        );
    }

    #[test]
    fn bucket_refills_over_time() {
        // 1000 token/s：等 5ms 就够补一个。
        let bucket = IpAuthBucket::new(1, 1000.0);
        assert_eq!(bucket.check_and_consume(lo()), IpAuthVerdict::Allow);
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(bucket.check_and_consume(lo()), IpAuthVerdict::Allow);
    }

    #[test]
    fn bucket_is_bounded() {
        let mut bucket = IpAuthBucket::new(1, 0.001);
        bucket.max_keys = 8;
        for i in 0..64u32 {
            let ip = Some(IpAddr::V4(Ipv4Addr::from(i.to_be_bytes())));
            let _ = bucket.check_and_consume(ip);
        }
        assert!(bucket.len() <= 8, "键数必须有界，实际 {}", bucket.len());
    }
}
