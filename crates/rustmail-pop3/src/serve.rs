//! 连接循环与监听器（`docs/protocol/pop3.md` §1、§10；`docs/architecture/overview.md` 优雅关闭）。
//!
//! - 每连接一个 tokio task，`Session` 单任务串行执行命令（POP3 天然串行）；
//! - 连接数用 `Semaphore` **有界**并发（超限直接关闭，不排队）；
//! - 空闲超时与 `-ERR` 握手在 [`crate::session::Session`] 内，超时/关闭路径
//!   **绝不**提交删除（`RFC 1939 §3`、`docs/protocol/pop3.md` §2.1 P1）；
//! - `STLS` 的握手实现在二进制层，通过 [`crate::transport::TlsUpgrader`] 注入；
//! - 995 的隐式 TLS 由二进制层用 [`crate::transport::TlsAcceptor`] 套好后交给
//!   [`Server::run_implicit_tls`]，本 crate 不依赖 rustls。

use std::sync::Arc;
use std::time::Duration;

use rustmail_auth::Authenticator;
use rustmail_store::StoreRegistry;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use crate::session::{ServerConfig, Session, SessionLocks, Shutdown};
use crate::transport::{PlainStream, TlsAcceptor, TlsUpgrader};

/// 优雅关闭等待上限（`overview.md` §7：30s 后强杀）。
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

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
                                tracing::warn!(%peer, limit, "POP3 连接数达到上限，拒绝新连接");
                                drop(stream);
                                continue;
                            };
                            let context = Arc::clone(&context);
                            let signal = Arc::clone(&signal);
                            let acceptor = acceptor.clone();
                            let secure = acceptor.is_some();
                            let peer = peer.to_string();
                            tasks.spawn(async move {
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
