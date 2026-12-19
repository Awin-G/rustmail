//! 连接服务循环（M2）：accept → 每连接一个 tokio task → [`Session`]。
//!
//! 结构（`docs/architecture/overview.md` §2、`docs/protocol/smtp-core.md` §11）：
//!
//! ```text
//! TcpListener::accept
//!   ├─ 关停信号已触发？ → 停止 accept，等现有连接收尾（≤ grace），再 abort
//!   ├─ 连接数已达上限？ → 立刻 `421 4.3.0` 后 close（不排队）
//!   └─ 取得 Semaphore permit → task 内跑 Session::run
//!        ├─ IO 错误 / 协议错误 → 记日志，仅影响本连接
//!        └─ panic → 由 JoinSet 收集 JoinError（`is_panic`），accept 循环不受影响
//! ```
//!
//! 设计约束：
//! - **task 隔离**：任何连接的错误/panic 都不会向上传播到 accept 循环；
//! - **有界**：每连接持有 `Semaphore` permit，容量即 `max_connections`；
//! - **平滑关停**：停止 accept 后，现有会话在命令边界收到 `421 4.3.1`
//!   （见 [`crate::Session::with_shutdown`]），超过 `shutdown_grace` 才强杀；
//! - **不阻塞**：accept 循环只做 socket 操作，投递/存储由 handler 内部 `spawn_blocking`。

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::config::SessionConfig;
use crate::error::{SessionError, SessionOutcome, SmtpError};
use crate::handler::SmtpHandler;
use crate::session::Session;
use crate::wire::TlsUpgrader;

/// 连接来源抽象：把「accept 出什么流」与「怎么服务」解耦。
///
/// - [`TcpListener`] 直接实现本 trait（明文监听器，25/587 用）；
/// - 465 这类**隐式 TLS** 监听器在二进制层实现本 trait：accept 后先完成 TLS 握手，
///   把 `TlsStream<TcpStream>` 作为 `Stream` 返回（`SessionConfig::tls = Active`）。
///
/// 这样连接上限、平滑关停、panic 隔离等策略对两类监听器完全一致。
pub trait ConnectionAcceptor: Send + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// 接受一条连接；`None` 表示对端地址不可知（例如代理/测试流）。
    fn accept(
        &mut self,
    ) -> impl Future<Output = std::io::Result<(Self::Stream, Option<SocketAddr>)>> + Send;
}

impl ConnectionAcceptor for TcpListener {
    type Stream = tokio::net::TcpStream;

    async fn accept(&mut self) -> std::io::Result<(Self::Stream, Option<SocketAddr>)> {
        let (stream, peer) = TcpListener::accept(self).await?;
        Ok((stream, Some(peer)))
    }
}

/// 广播给每个会话的关停信号（克隆廉价，多监听器共享）。
#[derive(Clone, Debug, Default)]
pub struct Shutdown {
    tx: watch::Sender<bool>,
}

impl Shutdown {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx }
    }

    /// 触发关停：accept 循环退出、现有会话在命令边界回 `421 4.3.1`。
    pub fn trigger(&self) {
        self.tx.send_replace(true);
    }

    pub fn is_triggered(&self) -> bool {
        *self.tx.borrow()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }
}

/// 服务循环的资源上限与关停参数。
#[derive(Debug, Clone)]
pub struct ServeLimits {
    /// 同时服务的连接数上限（对应 `limits.max_connections`）。
    pub max_connections: usize,
    /// 每来源 IP 的同时连接数上限（对应 `limits.max_connections_per_ip`，安全审计 M-2）。
    ///
    /// 每个监听器独立计数；超限连接回 `421 4.7.0` 后干净关闭，不影响其它 IP。
    pub max_connections_per_ip: usize,
    /// 关停后等待现有连接收尾的时间，超时强制 abort。
    pub shutdown_grace: Duration,
}

impl Default for ServeLimits {
    fn default() -> Self {
        Self {
            max_connections: 2048,
            max_connections_per_ip: 64,
            shutdown_grace: Duration::from_secs(30),
        }
    }
}

/// 每来源 IP 的同时连接计数（安全审计 M-2）。
///
/// 每个监听器一份；连接在 accept 后计数，连接 task 结束（正常/错误/panic/握手失败）
/// 时由 [`PerIpPermit`] 的 `Drop` 释放。表项只在计数降为 0 时删除，因此表大小
/// 不可能超过活跃连接数（`max_connections`）。
#[derive(Debug)]
pub struct PerIpLimiter {
    limit: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl PerIpLimiter {
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            counts: Mutex::new(HashMap::new()),
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// 尝试为 `ip` 取得一个连接名额；达到上限返回 `None`（不改变计数）。
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerIpPermit> {
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = counts.get(&ip).copied().unwrap_or(0);
        if current >= self.limit {
            return None;
        }
        counts.insert(ip, current + 1);
        Some(PerIpPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }

    /// 当前该 IP 的活跃连接数（测试/诊断用）。
    pub fn active_for(&self, ip: IpAddr) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&ip)
            .copied()
            .unwrap_or(0)
    }
}

/// [`PerIpLimiter`] 的占位凭证：Drop 时归还该 IP 的连接名额。
#[derive(Debug)]
pub struct PerIpPermit {
    limiter: Arc<PerIpLimiter>,
    ip: IpAddr,
}

impl Drop for PerIpPermit {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match counts.get_mut(&self.ip) {
            Some(current) if *current > 1 => *current -= 1,
            Some(_) => {
                counts.remove(&self.ip);
            }
            None => {}
        }
    }
}

/// 服务循环计数器（原子，可在运行时读取；`session` 关闭后仍有值）。
#[derive(Debug, Default)]
pub struct ServeStats {
    accepted: AtomicU64,
    rejected_over_limit: AtomicU64,
    rejected_per_ip: AtomicU64,
    completed: AtomicU64,
    failed: AtomicU64,
    panicked: AtomicU64,
    current: AtomicUsize,
}

impl ServeStats {
    pub fn accepted(&self) -> u64 {
        self.accepted.load(Ordering::Relaxed)
    }

    pub fn rejected_over_limit(&self) -> u64 {
        self.rejected_over_limit.load(Ordering::Relaxed)
    }

    /// 因单 IP 连接数超限被 421 拒绝的连接数（安全审计 M-2）。
    pub fn rejected_per_ip(&self) -> u64 {
        self.rejected_per_ip.load(Ordering::Relaxed)
    }

    pub fn completed(&self) -> u64 {
        self.completed.load(Ordering::Relaxed)
    }

    pub fn failed(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }

    pub fn panicked(&self) -> u64 {
        self.panicked.load(Ordering::Relaxed)
    }

    pub fn current(&self) -> usize {
        self.current.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> ServeStatsSnapshot {
        ServeStatsSnapshot {
            accepted: self.accepted(),
            rejected_over_limit: self.rejected_over_limit(),
            rejected_per_ip: self.rejected_per_ip(),
            completed: self.completed(),
            failed: self.failed(),
            panicked: self.panicked(),
            current: self.current(),
        }
    }
}

/// [`ServeStats`] 的只读快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServeStatsSnapshot {
    pub accepted: u64,
    pub rejected_over_limit: u64,
    /// 单 IP 连接数超限被拒绝的连接数（安全审计 M-2）。
    pub rejected_per_ip: u64,
    pub completed: u64,
    pub failed: u64,
    pub panicked: u64,
    pub current: usize,
}

/// `serve` 的返回值：循环干净退出还是被 grace 强杀，以及最终的计数器。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServeReport {
    pub stats: ServeStatsSnapshot,
    /// `true` = 现有连接在 `shutdown_grace` 内全部收尾；`false` = 有连接被 abort。
    pub drained: bool,
}

/// 单条连接：建 [`Session`] 并驱动到结束。
///
/// 监听器（[`serve`]）与“已经在 TLS 层完成握手”的调用方（465 隐式 TLS）都可以直接用它。
/// `shutdown` 为 `None` 时不响应关停信号（测试/单连接场景）。
pub async fn serve_connection<S, H, U>(
    stream: S,
    peer: Option<SocketAddr>,
    config: Arc<SessionConfig>,
    handler: H,
    tls: U,
    shutdown: Option<watch::Receiver<bool>>,
) -> Result<SessionOutcome, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: SmtpHandler,
    U: TlsUpgrader,
{
    let mut session = Session::new(stream, config, handler, tls);
    if let Some(peer) = peer {
        session = session.with_peer(peer);
    }
    if let Some(shutdown) = shutdown {
        session = session.with_shutdown(shutdown);
    }
    session.run().await
}

/// 以 `listener` 为入口跑 accept 循环，返回时所有连接均已收尾或 abort。
///
/// `factory` 每连接调用一次，生成 `(handler, tls_upgrader)`（两者都应该是轻量构造：
/// handler 持有 `Arc<Service>`，upgrader 克隆 `Arc<rustls::ServerConfig>`）。
///
/// 泛型参数约束保证 accept 循环本身只依赖 [`SmtpHandler`] / [`TlsUpgrader`] 抽象，
/// 不绑定任何具体存储或 TLS 实现。
pub async fn serve<A, F, H, U>(
    mut listener: A,
    config: Arc<SessionConfig>,
    limits: ServeLimits,
    factory: F,
    shutdown: Shutdown,
    stats: Arc<ServeStats>,
) -> ServeReport
where
    A: ConnectionAcceptor,
    F: Fn() -> (H, U) + Send + Sync + 'static,
    H: SmtpHandler + 'static,
    U: TlsUpgrader + 'static,
{
    let factory = Arc::new(factory);
    let permits = Arc::new(Semaphore::new(limits.max_connections.max(1)));
    let per_ip = Arc::new(PerIpLimiter::new(limits.max_connections_per_ip));
    let mut shutdown_rx = shutdown.subscribe();
    let mut tasks: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx) => break,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                log_join(joined, &stats);
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    // 安全审计 M-2：先按来源 IP 限流（超限回 421 4.7.0 后关闭）。
                    // 计数凭证随连接 task 生命周期释放（含握手失败/panic/abort）。
                    let ip_permit = match peer {
                        Some(addr) => match per_ip.try_acquire(addr.ip()) {
                            Some(permit) => Some(permit),
                            None => {
                                stats.rejected_per_ip.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(
                                    peer = ?peer,
                                    limit = per_ip.limit(),
                                    "SMTP 单 IP 连接数达到上限，回 421 4.7.0 后关闭"
                                );
                                reject_connection_with(stream, SmtpError::TooManyConnections)
                                    .await;
                                continue;
                            }
                        },
                        None => None,
                    };
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        stats.rejected_over_limit.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(peer = ?peer, "SMTP 连接数已达上限，回 421 后关闭");
                        drop(ip_permit);
                        reject_connection(stream).await;
                        continue;
                    };
                    stats.accepted.fetch_add(1, Ordering::Relaxed);
                    stats.current.fetch_add(1, Ordering::Relaxed);
                    let config = Arc::clone(&config);
                    let factory = Arc::clone(&factory);
                    let stats = Arc::clone(&stats);
                    let shutdown_rx = shutdown.subscribe();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let _ip_permit = ip_permit;
                        let (handler, tls) = factory();
                        match serve_connection(stream, peer, config, handler, tls, Some(shutdown_rx)).await {
                            Ok(outcome) => {
                                stats.completed.fetch_add(1, Ordering::Relaxed);
                                tracing::debug!(peer = ?peer, ?outcome, "SMTP 连接结束");
                            }
                            Err(err) => {
                                stats.failed.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(peer = ?peer, error = %err, "SMTP 连接异常结束");
                            }
                        }
                        stats.current.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Err(err) => {
                    // accept 失败（EMFILE 等）不能空转：记日志并短暂退避。
                    tracing::warn!(error = %err, "accept 失败");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
        }
    }

    tracing::info!(
        accepted = stats.accepted(),
        current = stats.current(),
        "SMTP 监听器停止 accept，等待现有连接收尾"
    );
    let drained = if tasks.is_empty() {
        true
    } else {
        tokio::time::timeout(limits.shutdown_grace, async {
            while let Some(joined) = tasks.join_next().await {
                log_join(Some(joined), &stats);
            }
        })
        .await
        .is_ok()
    };
    if !drained {
        tracing::warn!(
            grace = ?limits.shutdown_grace,
            remaining = tasks.len(),
            "关停 grace 超时，强制关闭剩余 SMTP 连接"
        );
        tasks.abort_all();
        while let Some(joined) = tasks.join_next().await {
            log_join(Some(joined), &stats);
        }
    }
    ServeReport {
        stats: stats.snapshot(),
        drained,
    }
}

/// 超限连接的礼貌拒绝：尽力写出 `421 4.3.0`（smtp-core §11.1）。
async fn reject_connection<S>(stream: S)
where
    S: AsyncWrite + Unpin,
{
    reject_connection_with(stream, SmtpError::ServiceUnavailable).await;
}

/// 用指定错误应答拒绝连接（`421`）后干净关闭。
async fn reject_connection_with<S>(mut stream: S, error: SmtpError)
where
    S: AsyncWrite + Unpin,
{
    let _ = stream.write_all(&error.reply().as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// 等待关停信号置位；发送端提前释放时永久挂起（不能误判成关停）。
async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow_and_update() {
            return;
        }
        if shutdown.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// 记录连接任务的结束方式；panic 只记日志并计数，绝不影响 accept 循环。
fn log_join(joined: Option<Result<(), tokio::task::JoinError>>, stats: &ServeStats) {
    match joined {
        Some(Ok(())) => {}
        Some(Err(err)) if err.is_panic() => {
            stats.panicked.fetch_add(1, Ordering::Relaxed);
            tracing::error!(panic = %err, "SMTP 连接任务 panic，已隔离（accept 循环继续）");
        }
        Some(Err(err)) => {
            stats.failed.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(error = %err, "SMTP 连接任务异常退出");
        }
        None => {}
    }
}
