//! 连接循环与监听器（`imap-core.md` §12.4、`docs/architecture/memory-budget.md` §5）。
//!
//! - 每连接一个 tokio task；`Session` 单任务串行执行命令；
//! - 连接数用 `Semaphore` 做**有界**并发（超限直接关闭，不排队）；
//! - 单 IP 同时连接数由 [`PerIpLimiter`] 限制（安全审计 M-2）：明文监听器超限时
//!   先写 `* BYE Too many connections from this IP` 再关闭；隐式 TLS 监听器复用
//!   同一限流器，在 TLS 握手前拒绝（无法发明文 `BYE`）；
//! - 优雅关闭：外部 `watch` 置位后停止 accept → 触发 [`Shutdown`] → 每个会话
//!   发 `* BYE` 后退出，等待任务结束（最多 30 秒）；
//! - `STARTTLS` 的握手实现在二进制层，通过 [`crate::auth::TlsUpgrader`] 注入。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustmail_store::StoreRegistry;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use crate::auth::{Authenticator, TlsUpgrader};
use crate::session::{EventBus, ServerConfig, Session, Shutdown};
use crate::transport::PlainStream;

/// 优雅关闭等待上限（`overview.md` §7：超时 30s 强杀）。
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// 单 IP 超限时明文监听器写出的 `BYE`（`RFC 3501 §7.1.5`：发 `BYE` 后关闭连接）。
const PER_IP_LIMIT_BYE: &[u8] = b"* BYE Too many connections from this IP\r\n";

/// 拒绝连接时写 `BYE` 的等待上限：正常内核发送缓冲足以立即容纳这一行，
/// 上限只用于防止异常客户端拖住 accept 循环。
const REJECT_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// per-IP 并发连接限流器（安全审计 M-2）。
///
/// 明文监听器（[`Server::run`]）、隐式 TLS 监听器（二进制层 `serve_imaps`）与测试
/// 共用同一实现。名额在 accept 成功后、**TLS 握手/会话开始之前**取得，
/// [`PerIpPermit`] 交给连接 task 持有：task 结束（正常、错误、panic、abort、
/// 握手失败）时 `Drop` 自动归还。超限只拒绝该 IP，不影响其它 IP；计数归零后
/// 条目会被移除，不留常驻内存。
///
/// 全局 `max_connections`（`Semaphore`）仍是硬上限：调用方应先 `try_acquire` 本
/// 限流器，再取全局信号量许可，避免被 per-IP 拒绝的连接占用全局名额。
#[derive(Debug)]
pub struct PerIpLimiter {
    limit: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl PerIpLimiter {
    /// `limit` 为同一 IP 允许的同时连接数（0 按 1 处理，与全局并发下限一致）。
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// 每个 IP 的连接上限。
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// 尝试为 `ip` 取得一个连接名额；已达上限返回 `None`。
    ///
    /// 需要通过 `Arc<Self>` 调用：返回的 [`PerIpPermit`] 持有 `Arc`，`Drop` 时归还名额。
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerIpPermit> {
        let mut counts = self.lock_counts();
        let active = counts.entry(ip).or_insert(0);
        if *active >= self.limit {
            return None;
        }
        *active += 1;
        Some(PerIpPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }

    /// 当前 `ip` 的活跃连接数（测试/指标用）。
    pub fn active_for(&self, ip: IpAddr) -> usize {
        self.lock_counts().get(&ip).copied().unwrap_or(0)
    }

    /// 当前被跟踪的 IP 数（全部释放后应为 0；测试用）。
    pub fn tracked_ips(&self) -> usize {
        self.lock_counts().len()
    }

    fn lock_counts(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, usize>> {
        // 计数只是限额状态；锁中毒时继续使用内部数据，避免一个 panic 让整个监听器拒绝服务。
        self.counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn release(&self, ip: IpAddr) {
        let mut counts = self.lock_counts();
        let remove = {
            let Some(active) = counts.get_mut(&ip) else {
                return;
            };
            *active = active.saturating_sub(1);
            *active == 0
        };
        if remove {
            counts.remove(&ip);
        }
    }
}

/// [`PerIpLimiter::try_acquire`] 返回的连接名额；`Drop` 时释放对应 IP 的计数。
#[derive(Debug)]
pub struct PerIpPermit {
    limiter: Arc<PerIpLimiter>,
    ip: IpAddr,
}

impl PerIpPermit {
    /// 名额所属的 IP。
    pub fn ip(&self) -> IpAddr {
        self.ip
    }
}

impl Drop for PerIpPermit {
    fn drop(&mut self) {
        self.limiter.release(self.ip);
    }
}

/// 一个监听器需要的全部依赖（二进制层构造一次，所有连接共享）。
#[derive(Clone)]
pub struct ConnectionContext {
    pub config: Arc<ServerConfig>,
    pub registry: Arc<StoreRegistry>,
    pub authenticator: Arc<dyn Authenticator>,
    pub tls: Option<Arc<dyn TlsUpgrader>>,
    pub bus: Arc<EventBus>,
}

impl ConnectionContext {
    pub fn new(
        config: Arc<ServerConfig>,
        registry: Arc<StoreRegistry>,
        authenticator: Arc<dyn Authenticator>,
    ) -> Self {
        let capacity = config.event_capacity;
        Self {
            config,
            registry,
            authenticator,
            tls: None,
            bus: Arc::new(EventBus::with_capacity(capacity)),
        }
    }

    pub fn with_tls(mut self, tls: Arc<dyn TlsUpgrader>) -> Self {
        self.tls = Some(tls);
        self
    }

    pub fn with_bus(mut self, bus: Arc<EventBus>) -> Self {
        self.bus = bus;
        self
    }
}

impl std::fmt::Debug for ConnectionContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionContext")
            .field("config", &self.config)
            .field("tls", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

/// 服务一条已建立的连接（测试直接用它 + `tokio::io::duplex`）。
pub async fn serve_connection(
    stream: Box<dyn PlainStream>,
    context: ConnectionContext,
    peer: String,
    shutdown: Arc<Shutdown>,
) -> std::io::Result<()> {
    let mut session = Session::new(
        stream,
        context.config,
        context.registry,
        context.authenticator,
        context.tls,
        context.bus,
        shutdown,
        peer,
    );
    session.run().await
}

/// 服务一条已由隐式 TLS 保护的连接（993 端口；不需要也不允许 `STARTTLS`）。
///
/// 行为同 [`serve_connection`]，但会话初始即 `tls_active = true`：
/// - `capabilities()` 不含 `STARTTLS` / `LOGINDISABLED`，始终含 `AUTH=PLAIN`；
/// - `LOGIN` / `AUTHENTICATE` 不受 `config.allow_plaintext_login` 限制
///   （TLS 已由监听器在交给本函数之前完成，会话里没有明文阶段）；
/// - `STARTTLS` 命令回 tagged `BAD`，不会进入第二次 TLS 握手。
pub async fn serve_secure_connection(
    stream: Box<dyn PlainStream>,
    context: ConnectionContext,
    peer: String,
    shutdown: Arc<Shutdown>,
) -> std::io::Result<()> {
    let mut session = Session::new(
        stream,
        context.config,
        context.registry,
        context.authenticator,
        context.tls,
        context.bus,
        shutdown,
        peer,
    )
    .with_tls_active(true);
    session.run().await
}

/// 超限时向明文连接写一条 `BYE` 后关闭；写失败/对端不读都不影响 accept 循环。
async fn reject_with_bye(mut stream: TcpStream, line: &[u8]) {
    let _ = tokio::time::timeout(REJECT_WRITE_TIMEOUT, async {
        let _ = stream.write_all(line).await;
        let _ = stream.shutdown().await;
    })
    .await;
}

/// 监听器：accept → 有界并发 → 优雅关闭。
pub struct Server {
    context: ConnectionContext,
}

impl Server {
    pub fn new(context: ConnectionContext) -> Self {
        Self { context }
    }

    /// 运行 accept 循环，直到 `shutdown` 置位（或发送端被丢弃）。
    pub async fn run(
        self,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let context = Arc::new(self.context);
        let signal = Arc::new(Shutdown::new());
        let limit = context.config.max_connections.max(1);
        let semaphore = Arc::new(Semaphore::new(limit));
        let per_ip = Arc::new(PerIpLimiter::new(context.config.max_connections_per_ip));
        let mut tasks = tokio::task::JoinSet::new();
        let mut stopping = false;
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        stopping = true;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            let _ = stream.set_nodelay(true);
                            // 先检查 per-IP（超限不占用全局信号量名额），再取全局许可。
                            let ip = peer.ip();
                            let Some(ip_permit) = per_ip.try_acquire(ip) else {
                                tracing::warn!(
                                    %peer,
                                    ip = %ip,
                                    limit = per_ip.limit(),
                                    "IMAP 单 IP 连接数达到上限，拒绝新连接"
                                );
                                reject_with_bye(stream, PER_IP_LIMIT_BYE).await;
                                continue;
                            };
                            let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                                tracing::warn!(%peer, limit, "IMAP 连接数达到上限，拒绝新连接");
                                drop(ip_permit);
                                drop(stream);
                                continue;
                            };
                            let context = Arc::clone(&context);
                            let signal = Arc::clone(&signal);
                            let peer = peer.to_string();
                            tasks.spawn(async move {
                                // 先声明 per-IP 名额、后声明全局许可：析构按相反顺序先归还全局
                                // 许可再归还 per-IP 名额，避免"同 IP 已恢复但全局许可仍被本
                                // task 占用"的观察窗口。两者都随 task 结束（正常/错误/panic/
                                // abort/握手失败）Drop 归还。
                                let _ip_permit = ip_permit;
                                let _permit = permit;
                                let stream: Box<dyn PlainStream> = Box::new(stream);
                                if let Err(error) =
                                    serve_connection(stream, (*context).clone(), peer.clone(), signal).await
                                {
                                    tracing::debug!(%peer, error = %error, "IMAP 连接结束");
                                }
                            });
                        }
                        Err(error) => {
                            tracing::warn!(error = %error, "IMAP accept 失败");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
            if stopping {
                break;
            }
        }
        signal.trigger();
        let _ = tokio::time::timeout(SHUTDOWN_GRACE, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Barrier;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, last))
    }

    #[test]
    fn per_ip_limiter_enforces_limit_isolates_ips_and_cleans_up() {
        let limiter = Arc::new(PerIpLimiter::new(2));
        let first = limiter.try_acquire(ip(1)).expect("第 1 个名额");
        let second = limiter.try_acquire(ip(1)).expect("第 2 个名额");
        assert!(
            limiter.try_acquire(ip(1)).is_none(),
            "同一 IP 达到上限后必须拒绝"
        );
        assert_eq!(limiter.active_for(ip(1)), 2);

        // 另一个 IP 不受影响。
        let other = limiter.try_acquire(ip(2)).expect("其它 IP 仍可取得名额");
        assert_eq!(limiter.active_for(ip(2)), 1);
        assert_eq!(limiter.active_for(ip(1)), 2);

        // 释放一个名额后，同一 IP 可再次取得。
        drop(first);
        assert_eq!(limiter.active_for(ip(1)), 1);
        let replacement = limiter.try_acquire(ip(1)).expect("释放后同 IP 可再次取得");
        assert!(limiter.try_acquire(ip(1)).is_none());

        // 全部释放：计数归零，条目被移除（不留常驻内存）。
        drop(second);
        drop(other);
        drop(replacement);
        assert_eq!(limiter.active_for(ip(1)), 0);
        assert_eq!(limiter.active_for(ip(2)), 0);
        assert_eq!(limiter.tracked_ips(), 0);
    }

    #[test]
    fn per_ip_limiter_concurrent_acquire_release_does_not_lose_counts() {
        const WORKERS: usize = 8;
        const ROUNDS: usize = 2_000;
        let limiter = Arc::new(PerIpLimiter::new(WORKERS));
        let barrier = Arc::new(Barrier::new(WORKERS));
        let mut handles = Vec::new();
        for _ in 0..WORKERS {
            let limiter = Arc::clone(&limiter);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..ROUNDS {
                    // 每个线程任一时刻最多持有 1 个名额，因此并发持有数 ≤ WORKERS；
                    // 若计数丢失（减多了）这里会误拒，若归还丢失（少减）最终名额会变少。
                    let permit = limiter
                        .try_acquire(ip(1))
                        .expect("并发下同一 IP 的名额不应被误拒");
                    drop(permit);
                }
            }));
        }
        for handle in handles {
            handle.join().expect("并发线程不应 panic");
        }
        assert_eq!(limiter.active_for(ip(1)), 0, "全部释放后计数必须归零");
        assert_eq!(limiter.tracked_ips(), 0, "计数归零后应清理 IP 条目");
        // 名额全部归还：仍能恰好取得 WORKERS 个，再多一个被拒。
        let permits: Vec<PerIpPermit> = (0..WORKERS)
            .map(|_| limiter.try_acquire(ip(1)).expect("名额应全部归还"))
            .collect();
        assert!(limiter.try_acquire(ip(1)).is_none());
        drop(permits);
        assert_eq!(limiter.active_for(ip(1)), 0);
        assert_eq!(limiter.tracked_ips(), 0);
    }
}
