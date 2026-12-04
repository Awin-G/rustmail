//! 连接循环与监听器（`imap-core.md` §12.4、`docs/architecture/memory-budget.md` §5）。
//!
//! - 每连接一个 tokio task；`Session` 单任务串行执行命令；
//! - 连接数用 `Semaphore` 做**有界**并发（超限直接关闭，不排队）；
//! - 优雅关闭：外部 `watch` 置位后停止 accept → 触发 [`Shutdown`] → 每个会话
//!   发 `* BYE` 后退出，等待任务结束（最多 30 秒）；
//! - `STARTTLS` 的握手实现在二进制层，通过 [`crate::auth::TlsUpgrader`] 注入。

use std::sync::Arc;
use std::time::Duration;

use rustmail_store::StoreRegistry;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use crate::auth::{Authenticator, TlsUpgrader};
use crate::session::{EventBus, ServerConfig, Session, Shutdown};
use crate::transport::PlainStream;

/// 优雅关闭等待上限（`overview.md` §7：超时 30s 强杀）。
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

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
                            let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                                tracing::warn!(%peer, limit, "IMAP 连接数达到上限，拒绝新连接");
                                drop(stream);
                                continue;
                            };
                            let context = Arc::clone(&context);
                            let signal = Arc::clone(&signal);
                            let peer = peer.to_string();
                            tasks.spawn(async move {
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
