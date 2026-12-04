//! TLS 接线适配器：把 `tokio-rustls` 的 `TlsAcceptor` 适配成各协议 crate 的注入点。
//!
//! 协议 crate 不依赖 rustls；POP3/SMTP/IMAP 的 TLS 升级与隐式 TLS accept 都在
//! 二进制层实现（见 ADR-0001：TLS 在进程内终结）。

use std::io;
use std::net::SocketAddr;

use tokio::net::TcpListener;

use rustmail_imap::transport::PlainStream;
use rustmail_smtp::serve::ConnectionAcceptor;
use rustmail_smtp::wire::{BoxStream, TlsUpgradeError, TlsUpgrader as SmtpTlsUpgrader};

/// 995 隐式 TLS 的目标端适配器（pop3 crate 不依赖 rustls）。
pub struct Pop3TlsAcceptor {
    pub(crate) acceptor: tokio_rustls::TlsAcceptor,
}

impl rustmail_pop3::transport::TlsAcceptor for Pop3TlsAcceptor {
    fn accept(
        &self,
        stream: tokio::net::TcpStream,
    ) -> rustmail_pop3::transport::TlsAcceptFuture<'_> {
        Box::pin(async move {
            let tls = self.acceptor.accept(stream).await.map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("TLS 握手失败: {e}"))
            })?;
            Ok(Box::new(tls) as Box<dyn rustmail_pop3::transport::PlainStream>)
        })
    }
}

/// SMTP STARTTLS 升级器（rustls）。
pub struct SmtpUpgrader {
    pub(crate) acceptor: tokio_rustls::TlsAcceptor,
}

#[async_trait::async_trait]
impl SmtpTlsUpgrader for SmtpUpgrader {
    async fn upgrade(&mut self, io: BoxStream) -> Result<BoxStream, TlsUpgradeError> {
        let stream = self
            .acceptor
            .accept(io)
            .await
            .map_err(|e| TlsUpgradeError::new(format!("handshake failed: {e}")))?;
        Ok(Box::new(stream))
    }
}

/// IMAP STARTTLS 升级器（993 为隐式 TLS，不使用本路径；保留给 143 后续启用）。
pub struct ImapUpgrader {
    pub(crate) acceptor: tokio_rustls::TlsAcceptor,
}

impl rustmail_imap::auth::TlsUpgrader for ImapUpgrader {
    fn upgrade(&self, stream: Box<dyn PlainStream>) -> rustmail_imap::auth::TlsUpgradeFuture<'_> {
        Box::pin(async move {
            let upgraded = self
                .acceptor
                .accept(stream)
                .await
                .map_err(|e| rustmail_imap::auth::TlsError::Handshake(e.to_string()))?;
            Ok(Box::new(upgraded) as Box<dyn PlainStream>)
        })
    }
}

/// 465 隐式 TLS 监听器：accept 后先完成握手，再交给通用 SMTP 服务循环。
pub struct ImplicitTlsListener {
    pub(crate) listener: TcpListener,
    pub(crate) acceptor: tokio_rustls::TlsAcceptor,
}

impl ConnectionAcceptor for ImplicitTlsListener {
    type Stream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

    async fn accept(&mut self) -> io::Result<(Self::Stream, Option<SocketAddr>)> {
        let (stream, peer) = self.listener.accept().await?;
        let stream = self.acceptor.accept(stream).await.map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("TLS 握手失败: {e}"))
        })?;
        Ok((stream, Some(peer)))
    }
}
