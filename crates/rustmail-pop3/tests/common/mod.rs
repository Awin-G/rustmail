//! POP3 协议级集成测试支撑：`tokio::io::duplex` + 临时 `rustmail-store` + 真实 `Session`。
//!
//! 断言一律对着**裸字节行**做（`AGENTS.md` §5.2：协议改动必须有协议级测试）；
//! 需要并发/跨协议场景时，用同一份 [`StoreRegistry`] 起多个连接。

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use rustmail_auth::{AuthOutcome, Authenticator};
use rustmail_pop3::serve::{ConnectionContext, serve_connection, serve_secure_connection};
use rustmail_pop3::session::{ServerConfig, SessionLocks, Shutdown};
use rustmail_pop3::transport::{PlainStream, TlsUpgradeFuture, TlsUpgrader};
use rustmail_store::{Store, StoreOptions, StoreRegistry};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// 测试账号（与 `TestAuthenticator` 对应）。
pub const USER: &str = "alice";
pub const PASSWORD: &str = "secret";
/// 旧客户端常用的完整邮箱登录名：认证后必须归一成 [`USER`] 才能看到真实邮件。
pub const USER_EMAIL: &str = "alice@mail.example.com";

/// 固定口令的测试认证后端（真实实现由二进制层注入 `rustmail-auth`）。
///
/// 语义与 `rustmail-auth` 一致：登录名可以是裸账号或 `user@domain`（大小写不敏感），
/// 认证成功后返回**规范用户名**，协议层据此打开 maildrop。
pub struct TestAuthenticator;

impl Authenticator for TestAuthenticator {
    fn authenticate(&self, username: &str, password: &str) -> rustmail_auth::Result<AuthOutcome> {
        let local = username
            .split_once('@')
            .map_or(username, |(local, _)| local);
        if local.eq_ignore_ascii_case(USER) && password == PASSWORD {
            Ok(AuthOutcome::Ok {
                user_id: 1,
                username: USER.to_string(),
                needs_rehash: false,
            })
        } else {
            Ok(AuthOutcome::BadCredentials)
        }
    }
}

/// 模拟 TLS 升级：原样返回流（只验证 `STLS` 的状态迁移与缓冲丢弃）。
pub struct NoopTlsUpgrader;

impl TlsUpgrader for NoopTlsUpgrader {
    fn upgrade(&self, stream: Box<dyn PlainStream>) -> TlsUpgradeFuture<'_> {
        Box::pin(async move { Ok(stream) })
    }
}

/// 测试服务器：临时目录 + store 注册表 + 可复用排他锁表。
pub struct TestServer {
    pub dir: tempfile::TempDir,
    pub registry: Arc<StoreRegistry>,
    pub config: Arc<ServerConfig>,
    pub locks: Arc<SessionLocks>,
    pub tls: Option<Arc<dyn TlsUpgrader>>,
}

impl TestServer {
    pub fn new() -> Self {
        Self::with_config(ServerConfig {
            auth_delay: Duration::ZERO,
            ..ServerConfig::default()
        })
    }

    pub fn with_config(config: ServerConfig) -> Self {
        let dir = tempfile::tempdir().expect("临时目录");
        let registry = Arc::new(StoreRegistry::new(dir.path(), StoreOptions::default()));
        Self {
            dir,
            registry,
            config: Arc::new(config),
            locks: Arc::new(SessionLocks::new()),
            tls: None,
        }
    }

    pub fn with_tls(mut self, tls: Arc<dyn TlsUpgrader>) -> Self {
        self.tls = Some(tls);
        self
    }

    pub fn config(&self) -> Arc<ServerConfig> {
        self.config.clone()
    }

    /// 直接打开 store（模拟 SMTP 投递 / IMAP 侧对同一 Maildir 的操作）。
    pub fn store(&self) -> Arc<Store> {
        self.registry.get(USER).expect("打开 alice 的 store")
    }

    /// 绕过协议直接投递一封邮件（模拟 SMTP 投递）。
    pub fn append(&self, bytes: &[u8]) -> u32 {
        self.store().append("INBOX", bytes).expect("直接投递").uid
    }

    pub fn context(&self) -> ConnectionContext {
        let context = ConnectionContext::new(
            self.config(),
            self.registry.clone(),
            Arc::new(TestAuthenticator),
        )
        .with_locks(self.locks.clone());
        match self.tls.clone() {
            Some(tls) => context.with_tls(tls),
            None => context,
        }
    }

    pub async fn connect(&self) -> Client {
        let mut client = self.connect_raw().await;
        client.greeting = client.read_line().await;
        assert!(
            client.greeting.starts_with("+OK "),
            "greeting 必须是单行 +OK: {:?}",
            client.greeting
        );
        client
    }

    /// 建连接并返回（会话共用的）关闭信号，测优雅关闭用。
    pub async fn connect_with_shutdown(&self, shutdown: Arc<Shutdown>) -> Client {
        let (server_side, client_side) = tokio::io::duplex(128 * 1024);
        let context = self.context();
        tokio::spawn(async move {
            let stream: Box<dyn PlainStream> = Box::new(server_side);
            let _ = serve_connection(stream, context, "127.0.0.1:0".to_string(), shutdown).await;
        });
        let mut client = Client::new(client_side);
        client.greeting = client.read_line().await;
        client
    }

    /// 已 TLS 连接（模拟 995：二进制层握手完成后传入）。
    pub async fn connect_secure(&self) -> Client {
        let (server_side, client_side) = tokio::io::duplex(128 * 1024);
        let context = self.context();
        let shutdown = Arc::new(Shutdown::new());
        tokio::spawn(async move {
            let stream: Box<dyn PlainStream> = Box::new(server_side);
            let _ =
                serve_secure_connection(stream, context, "127.0.0.1:0".to_string(), shutdown).await;
        });
        let mut client = Client::new(client_side);
        client.greeting = client.read_line().await;
        client
    }

    pub async fn connect_raw(&self) -> Client {
        let (server_side, client_side) = tokio::io::duplex(128 * 1024);
        let context = self.context();
        let shutdown = Arc::new(Shutdown::new());
        tokio::spawn(async move {
            let stream: Box<dyn PlainStream> = Box::new(server_side);
            let _ = serve_connection(stream, context, "127.0.0.1:0".to_string(), shutdown).await;
        });
        Client::new(client_side)
    }

    /// 等待排他锁释放（QUIT / 断线都是异步收尾）。
    pub async fn wait_unlocked(&self) {
        for _ in 0..200 {
            if !self.locks.is_locked(USER) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("等待 maildrop 排他锁释放超时");
    }
}

impl Default for TestServer {
    fn default() -> Self {
        Self::new()
    }
}

/// 一条测试客户端连接（`duplex` 的一端），带行缓冲。
pub struct Client {
    pub stream: DuplexStream,
    pub greeting: String,
    buffer: Vec<u8>,
}

impl Client {
    pub fn new(stream: DuplexStream) -> Self {
        Self {
            stream,
            greeting: String::new(),
            buffer: Vec::new(),
        }
    }

    pub async fn send_line(&mut self, text: &str) {
        self.send_bytes(format!("{text}\r\n").as_bytes()).await;
    }

    pub async fn send_bytes(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.expect("发送命令失败");
        self.stream.flush().await.expect("flush 失败");
    }

    /// 读一行（不含 CRLF）；5 秒无应答即判失败，避免测试挂死。
    pub async fn read_line(&mut self) -> String {
        match tokio::time::timeout(Duration::from_secs(5), self.read_line_inner()).await {
            Ok(line) => line,
            Err(_) => panic!("等待 POP3 应答超时"),
        }
    }

    async fn read_line_inner(&mut self) -> String {
        loop {
            if let Some(position) = self.buffer.windows(2).position(|pair| pair == b"\r\n") {
                let frame: Vec<u8> = self.buffer.drain(..position + 2).collect();
                return String::from_utf8_lossy(&frame[..position]).into_owned();
            }
            let mut chunk = [0u8; 8 * 1024];
            let read = self.stream.read(&mut chunk).await.expect("读取应答失败");
            assert!(read > 0, "服务器在对端仍期待应答时关闭了连接");
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    /// 发一条命令并读一条单行应答。
    pub async fn command(&mut self, text: &str) -> String {
        self.send_line(text).await;
        self.read_line().await
    }

    /// 发一条命令，断言 `+OK` 并读到 `.` 为止（返回内容行，原始字节已剥 CRLF）。
    pub async fn command_multiline(&mut self, text: &str) -> Vec<String> {
        let head = self.command(text).await;
        assert!(head.starts_with("+OK"), "{text} 期望 +OK，实际 {head:?}");
        let mut lines = Vec::new();
        loop {
            let line = self.read_line().await;
            if line == "." {
                return lines;
            }
            lines.push(line);
        }
    }

    pub async fn expect_ok(&mut self, text: &str) -> String {
        let line = self.command(text).await;
        assert!(line.starts_with("+OK"), "{text} 期望 +OK，实际 {line:?}");
        line
    }

    pub async fn expect_err(&mut self, text: &str) -> String {
        let line = self.command(text).await;
        assert!(line.starts_with("-ERR"), "{text} 期望 -ERR，实际 {line:?}");
        line
    }

    /// `USER` + `PASS` 登录（断言应答进入 TRANSACTION）。
    pub async fn login(&mut self) {
        let user = self.expect_ok(&format!("USER {USER}")).await;
        assert_eq!(user, "+OK send PASS");
        let pass = self.expect_ok(&format!("PASS {PASSWORD}")).await;
        assert!(
            pass.starts_with("+OK maildrop has "),
            "PASS 成功后应报告邮件数: {pass:?}"
        );
    }

    /// 断言服务器已关闭连接。
    pub async fn expect_closed(&mut self) {
        let mut chunk = [0u8; 64];
        match tokio::time::timeout(Duration::from_secs(5), self.stream.read(&mut chunk)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(read)) => panic!(
                "期望连接关闭，却读到 {:?}",
                String::from_utf8_lossy(&chunk[..read])
            ),
            Ok(Err(error)) => panic!("读取关闭时出错: {error}"),
            Err(_) => panic!("等待服务器关闭连接超时"),
        }
    }
}

/// 把多行应答里 dot-stuffing 的行还原（客户端视角）。
pub fn unstuff(line: &str) -> String {
    match line.strip_prefix('.') {
        Some(rest) => rest.to_string(),
        None => line.to_string(),
    }
}
