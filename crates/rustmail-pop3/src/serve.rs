//! 连接循环与监听器（`docs/protocol/pop3.md` §1、§10；`docs/architecture/overview.md` 优雅关闭）。
//!
//! - 每连接一个 tokio task，`Session` 单任务串行执行命令（POP3 天然串行）；
//! - 连接数用 `Semaphore` **有界**并发（超限直接关闭，不排队）；
//! - 单 IP 同时连接数由 [`PerIpLimiter`] 限制（安全审计 M-2）：明文 110 超限时写
//!   `-ERR too many connections` 后关闭；隐式 TLS 995 在握手前直接干净关闭 TCP
//!   （不能发明文 `-ERR`，否则会污染 TLS 记录层）；
//! - 空闲超时与 `-ERR` 握手在 [`crate::session::Session`] 内，超时/关闭路径
//!   **绝不**提交删除（`RFC 1939 §3`、`docs/protocol/pop3.md` §2.1 P1）；
//! - `STLS` 的握手实现在二进制层，通过 [`crate::transport::TlsUpgrader`] 注入；
//! - 995 的隐式 TLS 由二进制层用 [`crate::transport::TlsAcceptor`] 套好后交给
//!   [`Server::run_implicit_tls`]，本 crate 不依赖 rustls。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustmail_auth::Authenticator;
use rustmail_store::StoreRegistry;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use crate::session::{ServerConfig, Session, SessionLocks, Shutdown};
use crate::transport::{PlainStream, TlsAcceptor, TlsUpgrader};

/// 优雅关闭等待上限（`overview.md` §7：30s 后强杀）。
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// 单 IP 超限时明文监听器写出的 `-ERR`（`RFC 1939 §3`：`-ERR` 后关闭连接）。
const PER_IP_LIMIT_ERR: &[u8] = b"-ERR too many connections\r\n";

/// 拒绝连接时写 `-ERR` 的等待上限：正常内核发送缓冲足以立即容纳这一行，
/// 上限只用于防止异常客户端拖住 accept 循环。
const REJECT_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// per-IP 并发连接限流器（安全审计 M-2）。
///
/// 明文 110 与隐式 TLS 995 两条 accept 路径共用；语义与 `rustmail-imap` 的同名类型
/// 一致（本 crate 不依赖 `rustmail-imap`，故各自保留一份小实现）。名额在 accept
/// 成功后、**TLS 握手/会话开始之前**取得，[`PerIpPermit`] 交给连接 task 持有：
/// task 结束（正常、错误、panic、abort、TLS 握手失败）时 `Drop` 自动归还。
/// 超限只拒绝该 IP，不影响其它 IP；计数归零后条目会被移除，不留常驻内存。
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

/// 超限时向明文连接写一条 `-ERR` 后关闭；写失败/对端不读都不影响 accept 循环。
async fn reject_with_err(mut stream: TcpStream, line: &[u8]) {
    let _ = tokio::time::timeout(REJECT_WRITE_TIMEOUT, async {
        let _ = stream.write_all(line).await;
        let _ = stream.shutdown().await;
    })
    .await;
}

/// 一个监听器需要的全部依赖（二进制层构造一次，所有连接共享）。
///
/// `locks` 必须在同一用户的 110/995 两个监听器之间共享，否则排他锁形同虚设。
#[derive(Clone)]
pub struct ConnectionContext {
    pub config: Arc<ServerConfig>,
    pub registry: Arc<StoreRegistry>,
    pub authenticator: Arc<dyn Authenticator>,
    pub tls: Option<Arc<dyn TlsUpgrader>>,
    pub locks: Arc<SessionLocks>,
}

impl ConnectionContext {
    pub fn new(
        config: Arc<ServerConfig>,
        registry: Arc<StoreRegistry>,
        authenticator: Arc<dyn Authenticator>,
    ) -> Self {
        Self {
            config,
            registry,
            authenticator,
            tls: None,
            locks: Arc::new(SessionLocks::new()),
        }
    }

    /// 注入 `STLS` 升级器（明文 110 端口）。
    pub fn with_tls(mut self, tls: Arc<dyn TlsUpgrader>) -> Self {
        self.tls = Some(tls);
        self
    }

    /// 共享排他锁表（多个监听器/测试会话之间复用）。
    pub fn with_locks(mut self, locks: Arc<SessionLocks>) -> Self {
        self.locks = locks;
        self
    }
}

impl std::fmt::Debug for ConnectionContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionContext")
            .field("config", &self.config)
            .field("tls", &self.tls.is_some())
            .field("locks", &Arc::as_ptr(&self.locks))
            .finish_non_exhaustive()
    }
}

/// 服务一条**明文**连接（110 端口；支持 `STLS`）。测试直接用它 + `tokio::io::duplex`。
pub async fn serve_connection(
    stream: Box<dyn PlainStream>,
    context: ConnectionContext,
    peer: String,
    shutdown: Arc<Shutdown>,
) -> std::io::Result<()> {
    serve_stream(stream, context, peer, shutdown, false).await
}

/// 服务一条**已 TLS** 连接（995 隐式 TLS）。`STLS` 不再可用。
pub async fn serve_secure_connection(
    stream: Box<dyn PlainStream>,
    context: ConnectionContext,
    peer: String,
    shutdown: Arc<Shutdown>,
) -> std::io::Result<()> {
    serve_stream(stream, context, peer, shutdown, true).await
}

async fn serve_stream(
    stream: Box<dyn PlainStream>,
    context: ConnectionContext,
    peer: String,
    shutdown: Arc<Shutdown>,
    secure: bool,
) -> std::io::Result<()> {
    let session = Session::new(
        stream,
        context.config,
        context.registry,
        context.authenticator,
        context.tls,
        context.locks,
        shutdown,
        secure,
        peer,
    );
    session.run().await
}

/// 监听器：accept → 有界并发 → 优雅关闭。
pub struct Server {
    context: ConnectionContext,
}

impl Server {
    pub fn new(context: ConnectionContext) -> Self {
        Self { context }
    }

    /// 明文监听（110）：连接可 `STLS`。
    pub async fn run(
        self,
        listener: TcpListener,
        shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        self.run_with(listener, shutdown, None).await
    }

    /// 隐式 TLS 监听（995）：先经 `acceptor` 完成握手，再按"已加密"会话服务。
    pub async fn run_implicit_tls(
        self,
        listener: TcpListener,
        shutdown: watch::Receiver<bool>,
        acceptor: Arc<dyn TlsAcceptor>,
    ) -> std::io::Result<()> {
        self.run_with(listener, shutdown, Some(acceptor)).await
    }

    async fn run_with(
        self,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
        acceptor: Option<Arc<dyn TlsAcceptor>>,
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
                                    implicit_tls = acceptor.is_some(),
                                    "POP3 单 IP 连接数达到上限，拒绝新连接"
                                );
                                if acceptor.is_some() {
                                    // 隐式 TLS：握手前不能发明文 `-ERR`（会污染 TLS 记录层），
                                    // 直接干净关闭 TCP；客户端看到 EOF。
                                    drop(stream);
                                } else {
                                    reject_with_err(stream, PER_IP_LIMIT_ERR).await;
                                }
                                continue;
                            };
                            let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                                tracing::warn!(%peer, limit, "POP3 连接数达到上限，拒绝新连接");
                                drop(ip_permit);
                                drop(stream);
                                continue;
                            };
                            let context = Arc::clone(&context);
                            let signal = Arc::clone(&signal);
                            let acceptor = acceptor.clone();
                            let secure = acceptor.is_some();
                            let peer = peer.to_string();
                            tasks.spawn(async move {
                                // 先声明 per-IP 名额、后声明全局许可：析构按相反顺序先归还全局
                                // 许可再归还 per-IP 名额，避免"同 IP 已恢复但全局许可仍被本
                                // task 占用"的观察窗口。两者都随 task 结束（正常/错误/panic/
                                // abort/隐式 TLS 握手失败）Drop 归还。
                                let _ip_permit = ip_permit;
                                let _permit = permit;
                                let stream: Box<dyn PlainStream> = match &acceptor {
                                    Some(acceptor) => match acceptor.accept(stream).await {
                                        Ok(stream) => stream,
                                        Err(error) => {
                                            tracing::warn!(%peer, error = %error, "POP3 隐式 TLS 握手失败");
                                            return;
                                        }
                                    },
                                    None => Box::new(stream),
                                };
                                let result = if secure {
                                    serve_secure_connection(stream, (*context).clone(), peer.clone(), signal).await
                                } else {
                                    serve_connection(stream, (*context).clone(), peer.clone(), signal).await
                                };
                                if let Err(error) = result {
                                    tracing::debug!(%peer, error = %error, "POP3 连接结束");
                                }
                            });
                        }
                        Err(error) => {
                            tracing::warn!(error = %error, "POP3 accept 失败");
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
