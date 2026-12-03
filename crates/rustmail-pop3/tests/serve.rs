//! `serve`：真实 TCP 监听器、连接数上限、隐式 TLS 注入、优雅关闭
//! （`docs/protocol/pop3.md` §1、§10；`docs/architecture/overview.md` §7）。

use std::sync::Arc;
use std::time::Duration;

use rustmail_auth::{AuthOutcome, Authenticator};
use rustmail_pop3::ConnectionContext;
use rustmail_pop3::serve::{Server, serve_connection};
use rustmail_pop3::session::{ServerConfig, Shutdown};
use rustmail_pop3::transport::{PlainStream, TlsAcceptFuture, TlsAcceptor};
use rustmail_store::{StoreOptions, StoreRegistry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

struct TestAuthenticator;

impl Authenticator for TestAuthenticator {
    fn authenticate(&self, username: &str, password: &str) -> rustmail_auth::Result<AuthOutcome> {
        if username == "alice" && password == "secret" {
            Ok(AuthOutcome::Ok {
                user_id: 1,
                username: "alice".to_string(),
                needs_rehash: false,
            })
        } else {
            Ok(AuthOutcome::BadCredentials)
        }
    }
}

/// 假隐式 TLS：原样返回 TCP 流，只验证 995 的接线与"已加密"状态语义。
struct NoopTlsAcceptor;

impl TlsAcceptor for NoopTlsAcceptor {
    fn accept(&self, stream: TcpStream) -> TlsAcceptFuture<'_> {
        Box::pin(async move { Ok(Box::new(stream) as Box<dyn PlainStream>) })
    }
}

/// 一个临时 store + 可复用的监听器上下文。
#[allow(dead_code)]
struct Harness {
    dir: tempfile::TempDir,
    registry: Arc<StoreRegistry>,
    config: Arc<ServerConfig>,
}

impl Harness {
    fn new(config: ServerConfig) -> Self {
        let dir = tempfile::tempdir().expect("临时目录");
        let registry = Arc::new(StoreRegistry::new(dir.path(), StoreOptions::default()));
        Self {
            dir,
            registry,
            config: Arc::new(ServerConfig {
                auth_delay: Duration::ZERO,
                ..config
            }),
        }
    }

    fn append(&self, bytes: &[u8]) {
        self.registry
            .get("alice")
            .expect("打开 store")
            .append("INBOX", bytes)
            .expect("投递");
    }

    fn context(&self) -> ConnectionContext {
        ConnectionContext::new(
            self.config.clone(),
            self.registry.clone(),
            Arc::new(TestAuthenticator),
        )
    }

    async fn spawn_server(
        &self,
        max_connections: usize,
    ) -> (
        std::net::SocketAddr,
        watch::Sender<bool>,
        tokio::task::JoinHandle<std::io::Result<()>>,
    ) {
        let config = Arc::new(ServerConfig {
            max_connections,
            ..(*self.config).clone()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (sender, receiver) = watch::channel(false);
        let context =
            ConnectionContext::new(config, self.registry.clone(), Arc::new(TestAuthenticator));
        let handle = tokio::spawn(Server::new(context).run(listener, receiver));
        (addr, sender, handle)
    }
}

/// 极简 TCP 客户端（行缓冲）。
struct TcpClient {
    stream: TcpStream,
    buffer: Vec<u8>,
}

impl TcpClient {
    async fn connect(addr: std::net::SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.expect("连接测试服务器");
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    async fn send_line(&mut self, text: &str) {
        self.stream
            .write_all(format!("{text}\r\n").as_bytes())
            .await
            .expect("发送命令");
        self.stream.flush().await.expect("flush");
    }

    async fn read_line(&mut self) -> String {
        match tokio::time::timeout(Duration::from_secs(5), self.read_line_inner()).await {
            Ok(line) => line,
            Err(_) => panic!("等待 TCP 应答超时"),
        }
    }

    async fn read_line_inner(&mut self) -> String {
        loop {
            if let Some(position) = self.buffer.windows(2).position(|pair| pair == b"\r\n") {
                let frame: Vec<u8> = self.buffer.drain(..position + 2).collect();
                return String::from_utf8_lossy(&frame[..position]).into_owned();
            }
            let mut chunk = [0u8; 4096];
            let read = self.stream.read(&mut chunk).await.expect("读取应答");
            assert!(read > 0, "服务器提前关闭 TCP 连接");
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    async fn login(&mut self) {
        self.send_line("USER alice").await;
        assert_eq!(self.read_line().await, "+OK send PASS");
        self.send_line("PASS secret").await;
        assert!(self.read_line().await.starts_with("+OK maildrop has "));
    }

    async fn expect_eof(&mut self) {
        let mut chunk = [0u8; 64];
        match tokio::time::timeout(Duration::from_secs(5), self.stream.read(&mut chunk)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(read)) => panic!(
                "期望关闭，却读到 {:?}",
                String::from_utf8_lossy(&chunk[..read])
            ),
            Ok(Err(error)) => panic!("读取关闭出错: {error}"),
            Err(_) => panic!("等待服务器关闭超时"),
        }
    }
}

#[tokio::test]
async fn tcp_listener_serves_pop3_session() {
    let harness = Harness::new(ServerConfig::default());
    harness.append(b"Subject: one\r\n\r\nbody\r\n");
    let (addr, sender, handle) = harness.spawn_server(16).await;

    let mut client = TcpClient::connect(addr).await;
    assert_eq!(client.read_line().await, "+OK rustmail POP3 server ready");
    client.login().await;
    client.send_line("STAT").await;
    assert_eq!(client.read_line().await, "+OK 1 22");
    client.send_line("QUIT").await;
    assert_eq!(
        client.read_line().await,
        "+OK rustmail POP3 server signing off"
    );
    client.expect_eof().await;

    sender.send(true).expect("触发关闭");
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("监听器应在优雅关闭后退出")
        .expect("join")
        .expect("run 不应出错");
}

#[tokio::test]
async fn connection_limit_rejects_extra_connections() {
    let harness = Harness::new(ServerConfig::default());
    harness.append(b"Subject: one\r\n\r\nbody\r\n");
    let (addr, sender, handle) = harness.spawn_server(1).await;

    let mut first = TcpClient::connect(addr).await;
    assert_eq!(first.read_line().await, "+OK rustmail POP3 server ready");
    first.login().await;

    // 第二个连接被信号量拒绝：accept 后立刻 drop，客户端看到 EOF。
    let mut second = TcpClient::connect(addr).await;
    second.expect_eof().await;

    // 第一个连接不受影响。
    first.send_line("NOOP").await;
    assert_eq!(first.read_line().await, "+OK OK");

    sender.send(true).expect("触发关闭");
    let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
}

#[tokio::test]
async fn implicit_tls_listener_marks_session_secure() {
    let harness = Harness::new(ServerConfig::default());
    harness.append(b"Subject: one\r\n\r\nbody\r\n");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (sender, receiver) = watch::channel(false);
    let server = Server::new(harness.context());
    let handle =
        tokio::spawn(server.run_implicit_tls(listener, receiver, Arc::new(NoopTlsAcceptor)));

    let mut client = TcpClient::connect(addr).await;
    assert_eq!(client.read_line().await, "+OK rustmail POP3 server ready");
    client.send_line("CAPA").await;
    assert_eq!(client.read_line().await, "+OK Capability list follows");
    let mut capabilities = Vec::new();
    loop {
        let line = client.read_line().await;
        if line == "." {
            break;
        }
        capabilities.push(line);
    }
    assert!(
        !capabilities.iter().any(|capability| capability == "STLS"),
        "隐式 TLS 连接不得宣告 STLS: {capabilities:?}"
    );
    client.login().await;
    client.send_line("QUIT").await;
    assert!(client.read_line().await.starts_with("+OK "));
    client.expect_eof().await;

    sender.send(true).expect("触发关闭");
    let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
}

#[tokio::test]
async fn shutdown_loop_iterates_and_session_gets_err() {
    // 直接调用 serve_connection + 共享 Shutdown：验证"sessions 先收到 -ERR 再关闭"。
    let harness = Harness::new(ServerConfig::default());
    harness.append(b"Subject: one\r\n\r\nbody\r\n");
    let (server_side, client_side) = tokio::io::duplex(64 * 1024);
    let shutdown = Arc::new(Shutdown::new());
    let context = harness.context();
    let server_shutdown = shutdown.clone();
    tokio::spawn(async move {
        let stream: Box<dyn PlainStream> = Box::new(server_side);
        let _ = serve_connection(stream, context, "127.0.0.1:0".to_string(), server_shutdown).await;
    });
    let mut client = DuplexClient::new(client_side);
    assert_eq!(client.read_line().await, "+OK rustmail POP3 server ready");
    client.login().await;
    shutdown.trigger();
    let line = client.read_line().await;
    assert!(
        line.starts_with("-ERR") && line.contains("shutting down"),
        "{line:?}"
    );
    client.expect_eof().await;
}

/// `serve_connection` 测试用的 duplex 客户端。
struct DuplexClient {
    stream: tokio::io::DuplexStream,
    buffer: Vec<u8>,
}

impl DuplexClient {
    fn new(stream: tokio::io::DuplexStream) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    async fn read_line(&mut self) -> String {
        loop {
            if let Some(position) = self.buffer.windows(2).position(|pair| pair == b"\r\n") {
                let frame: Vec<u8> = self.buffer.drain(..position + 2).collect();
                return String::from_utf8_lossy(&frame[..position]).into_owned();
            }
            let mut chunk = [0u8; 4096];
            let read = self.stream.read(&mut chunk).await.expect("读取应答");
            assert!(read > 0, "服务器提前关闭连接");
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    async fn send_line(&mut self, text: &str) {
        self.stream
            .write_all(format!("{text}\r\n").as_bytes())
            .await
            .expect("发送命令");
        self.stream.flush().await.expect("flush");
    }

    async fn login(&mut self) {
        self.send_line("USER alice").await;
        assert_eq!(self.read_line().await, "+OK send PASS");
        self.send_line("PASS secret").await;
        assert!(self.read_line().await.starts_with("+OK maildrop has "));
    }

    async fn expect_eof(&mut self) {
        let mut chunk = [0u8; 64];
        let read = tokio::time::timeout(Duration::from_secs(5), self.stream.read(&mut chunk))
            .await
            .expect("等待关闭超时")
            .expect("读取关闭出错");
        assert_eq!(read, 0, "期望连接关闭");
    }
}
