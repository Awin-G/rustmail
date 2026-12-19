//! 协议级集成测试支撑：`tokio::io::duplex` + 临时 `rustmail-store` + 真实 [`Session`]。
//!
//! 所有断言对着**裸字节行**做（`AGENTS.md` §5.2：协议改动必须有协议级测试）。

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use rustmail_imap::auth::{
    AuthError, AuthIdentity, Authenticator, Credentials, TlsError, TlsUpgrader,
};
use rustmail_imap::serve::{ConnectionContext, serve_connection, serve_secure_connection};
use rustmail_imap::session::{EventBus, ServerConfig, Shutdown};
use rustmail_imap::transport::PlainStream;
use rustmail_store::{Store, StoreOptions, StoreRegistry};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};

pub const USER: &str = "alice";
pub const PASSWORD: &str = "secret";

/// 固定口令的测试认证后端（真实实现由二进制层注入）。
pub struct TestAuthenticator;

impl Authenticator for TestAuthenticator {
    fn authenticate(&self, credentials: Credentials<'_>) -> Result<AuthIdentity, AuthError> {
        if credentials.user == USER.as_bytes() && credentials.password == PASSWORD.as_bytes() {
            Ok(AuthIdentity {
                username: USER.to_string(),
            })
        } else {
            Err(AuthError::Rejected)
        }
    }
}

/// 模拟 TLS 升级：原样返回流（只验证会话层的 STARTTLS 状态迁移与缓冲丢弃）。
pub struct NoopTlsUpgrader;

impl TlsUpgrader for NoopTlsUpgrader {
    fn upgrade(&self, stream: Box<dyn PlainStream>) -> rustmail_imap::auth::TlsUpgradeFuture<'_> {
        Box::pin(async move { Ok::<_, TlsError>(stream) })
    }
}

/// 测试服务器：一个临时目录 + 每用户 store 注册表 + 事件总线。
pub struct TestServer {
    pub dir: tempfile::TempDir,
    pub registry: Arc<StoreRegistry>,
    pub bus: Arc<EventBus>,
    pub config: Arc<ServerConfig>,
    pub tls: Option<Arc<dyn TlsUpgrader>>,
}

impl TestServer {
    pub fn new() -> Self {
        let config = ServerConfig {
            auth_delay: Duration::ZERO,
            ..ServerConfig::default()
        };
        Self::with_config(config)
    }

    pub fn with_config(config: ServerConfig) -> Self {
        let dir = tempfile::tempdir().expect("临时目录");
        let config = ServerConfig {
            auth_delay: Duration::ZERO,
            ..config
        };
        let registry = Arc::new(StoreRegistry::new(dir.path(), StoreOptions::default()));
        let bus = Arc::new(EventBus::with_capacity(config.event_capacity));
        Self {
            dir,
            registry,
            bus,
            config: Arc::new(config),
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

    /// 直接打开 store（模拟外部投递 / 外部修改 Maildir）。
    pub fn store(&self) -> Arc<Store> {
        self.registry.get(USER).expect("打开 alice 的 store")
    }

    /// 绕过 IMAP，直接投递一封邮件（模拟 SMTP 投递）。
    pub fn append(&self, mailbox: &str, bytes: &[u8]) -> u32 {
        self.store().append(mailbox, bytes).expect("直接投递").uid
    }

    /// 构造连接上下文（`serve::Server` 测试用）。
    pub fn context(&self) -> ConnectionContext {
        ConnectionContext {
            config: self.config.clone(),
            registry: self.registry.clone(),
            authenticator: Arc::new(TestAuthenticator),
            tls: self.tls.clone(),
            bus: self.bus.clone(),
        }
    }

    /// 建一个真实会话（返回客户端端，并已读掉问候）。
    pub async fn connect(&self) -> DuplexClient {
        let mut client = self.connect_raw().await;
        let greeting = client.read_line().await;
        assert!(
            greeting.starts_with("* OK [CAPABILITY "),
            "问候必须带 CAPABILITY: {greeting:?}"
        );
        client.greeting = greeting;
        client
    }

    /// 指定配置建会话（已读掉问候）。
    pub async fn connect_with(&self, config: Arc<ServerConfig>) -> DuplexClient {
        let mut client = self.spawn_client(config).await;
        let greeting = client.read_line().await;
        assert!(
            greeting.starts_with("* OK [CAPABILITY "),
            "问候必须带 CAPABILITY: {greeting:?}"
        );
        client.greeting = greeting;
        client
    }

    /// 建会话但不读问候（测试原始字节用）。
    pub async fn connect_raw(&self) -> DuplexClient {
        self.spawn_client_with(self.config(), false).await
    }

    /// 建一个隐式 TLS 会话（调用 [`serve_secure_connection`]，已读掉问候）。
    ///
    /// 用于模拟 993：连接在进入会话前已由监听器完成 TLS 握手，会话初始即
    /// `tls_active = true`，不宣告/不接受 `STARTTLS`。
    pub async fn connect_secure(&self) -> DuplexClient {
        self.connect_secure_with(self.config()).await
    }

    /// 指定配置建隐式 TLS 会话（已读掉问候）。
    pub async fn connect_secure_with(&self, config: Arc<ServerConfig>) -> DuplexClient {
        let mut client = self.spawn_client_with(config, true).await;
        let greeting = client.read_line().await;
        assert!(
            greeting.starts_with("* OK [CAPABILITY "),
            "问候必须带 CAPABILITY: {greeting:?}"
        );
        client.greeting = greeting;
        client
    }

    async fn spawn_client(&self, config: Arc<ServerConfig>) -> DuplexClient {
        self.spawn_client_with(config, false).await
    }

    async fn spawn_client_with(&self, config: Arc<ServerConfig>, secure: bool) -> DuplexClient {
        let (server_side, client_side) = tokio::io::duplex(128 * 1024);
        let context = ConnectionContext {
            config,
            registry: self.registry.clone(),
            authenticator: Arc::new(TestAuthenticator),
            tls: self.tls.clone(),
            bus: self.bus.clone(),
        };
        let shutdown = Arc::new(Shutdown::new());
        tokio::spawn(async move {
            let stream: Box<dyn PlainStream> = Box::new(server_side);
            let result = if secure {
                serve_secure_connection(stream, context, "127.0.0.1:0".to_string(), shutdown).await
            } else {
                serve_connection(stream, context, "127.0.0.1:0".to_string(), shutdown).await
            };
            let _ = result;
        });
        Client::new(client_side)
    }
}

/// 一次命令的原始输出。
#[derive(Debug, Default)]
pub struct Output {
    /// 所有非 tagged 行（literal 之前的行；literal 内容单独存）。
    pub lines: Vec<String>,
    /// 命令期间收到的 literal 内容（按出现顺序）。
    pub literals: Vec<Vec<u8>>,
    /// tagged 完成行。
    pub tagged: String,
}

impl Output {
    pub fn assert_tagged(&self, prefix: &str) {
        assert!(
            self.tagged.starts_with(prefix),
            "期望 tagged 以 {prefix:?} 开头，实际 {:?}",
            self.tagged
        );
    }

    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    pub fn joined(&self) -> String {
        let mut joined = self.lines.join("\n");
        joined.push('\n');
        joined.push_str(&self.tagged);
        joined
    }
}

/// duplex 客户端别名。
pub type DuplexClient = Client<DuplexStream>;

/// 协议测试客户端（任意 `AsyncRead + AsyncWrite`，duplex 或真实 TCP）。
pub struct Client<S> {
    stream: S,
    buffer: Vec<u8>,
    /// 已读取的问候（`connect_raw` 时为空）。
    pub greeting: String,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
            greeting: String::new(),
        }
    }

    /// 直接访问底层流（连接被拒绝等场景的断言）。
    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.expect("写 socket");
        self.stream.flush().await.expect("flush");
    }

    pub async fn send_line(&mut self, line: &str) {
        self.send_raw(format!("{line}\r\n").as_bytes()).await;
    }

    /// 断言对端已关闭连接（读到 EOF）。
    pub async fn expect_closed(&mut self) {
        let mut chunk = [0u8; 64];
        let read = tokio::time::timeout(Duration::from_secs(5), self.stream.read(&mut chunk))
            .await
            .expect("等待连接关闭超时")
            .expect("读 socket 失败");
        assert_eq!(read, 0, "期望连接已关闭，实际收到 {read} 字节");
    }

    /// 读当前已到达的原始字节（测试 CRLF / 响应字节序）。
    pub async fn read_raw_chunk(&mut self) -> Vec<u8> {
        if self.buffer.is_empty() {
            self.fill().await;
        }
        std::mem::take(&mut self.buffer)
    }

    /// 读一行（去掉 CRLF）；超时 5 秒 panic。
    pub async fn read_line(&mut self) -> String {
        loop {
            if let Some(index) = find_crlf(&self.buffer) {
                let line = self.buffer[..index].to_vec();
                self.buffer.drain(..index + 2);
                return String::from_utf8_lossy(&line).into_owned();
            }
            self.fill().await;
        }
    }

    /// 是否还有已缓冲但未读的数据。
    pub fn has_buffered(&self) -> bool {
        !self.buffer.is_empty()
    }

    pub async fn read_exact_bytes(&mut self, count: usize) -> Vec<u8> {
        while self.buffer.len() < count {
            self.fill().await;
        }
        let bytes = self.buffer[..count].to_vec();
        self.buffer.drain(..count);
        bytes
    }

    async fn fill(&mut self) {
        let mut chunk = [0u8; 8192];
        let read = tokio::time::timeout(Duration::from_secs(5), self.stream.read(&mut chunk))
            .await
            .expect("读 socket 超时")
            .expect("读 socket 失败");
        assert!(read > 0, "连接被对端关闭");
        self.buffer.extend_from_slice(&chunk[..read]);
    }

    /// 发命令并读到 tagged 应答（自动处理 literal 续行）。
    pub async fn command(&mut self, tag: &str, command: &str) -> Output {
        self.send_line(&format!("{tag} {command}")).await;
        self.read_until_tagged(tag).await
    }

    pub async fn read_until_tagged(&mut self, tag: &str) -> Output {
        let mut output = Output::default();
        loop {
            let mut line = self.read_line().await;
            loop {
                if let Some(length) = literal_length(&line) {
                    let bytes = self.read_exact_bytes(length).await;
                    output.literals.push(bytes);
                    output.lines.push(line);
                    // literal 之后同一响应行继续（可能直接是 `)`）。
                    line = self.read_line().await;
                    continue;
                }
                break;
            }
            if line.starts_with(tag) && line.as_bytes().get(tag.len()) == Some(&b' ') {
                output.tagged = line;
                return output;
            }
            output.lines.push(line);
        }
    }

    /// 登录（断言成功）。
    pub async fn login(&mut self) {
        let output = self
            .command("l1", &format!("LOGIN {USER} {PASSWORD}"))
            .await;
        output.assert_tagged("l1 OK");
    }
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|window| window == b"\r\n")
}

/// 解析行尾的 `{n}`（返回 literal 长度）。
pub fn literal_length(line: &str) -> Option<usize> {
    let end = line.rfind('{')?;
    let tail = &line[end + 1..];
    let digits = tail.strip_suffix('}')?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}
