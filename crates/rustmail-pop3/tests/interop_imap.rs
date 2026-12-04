//! `pop3_concurrency` 的跨协议部分：POP3 ↔ IMAP 同时打开同一信箱
//! （`docs/protocol/pop3.md` §8.2；T-POP-1..3）。
//!
//! 两个协议**共享** `rustmail-store`（同一 `StoreRegistry`），不加跨协议排他锁：
//! - POP3 认领时 IMAP 可以继续在线；
//! - POP3 `QUIT` 提交删除后，IMAP 在安全点（`NOOP`）用索引对账并发出 `* n EXPUNGE`；
//! - IMAP `EXPUNGE` 之后，POP3 的 `STAT` 立即减少、被删编号回 `-ERR`。

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rustmail_imap::auth::{AuthError, AuthIdentity, Authenticator, Credentials};
use rustmail_imap::session::{ServerConfig as ImapConfig, Shutdown as ImapShutdown};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const MESSAGE_ONE: &[u8] = b"Subject: one\r\n\r\nbody one\r\n";
const MESSAGE_TWO: &[u8] = b"Subject: two\r\n\r\nbody two\r\n";

struct ImapAuthenticator;

impl Authenticator for ImapAuthenticator {
    fn authenticate(&self, credentials: Credentials<'_>) -> Result<AuthIdentity, AuthError> {
        if credentials.user == b"alice" && credentials.password == b"secret" {
            Ok(AuthIdentity {
                username: "alice".to_string(),
            })
        } else {
            Err(AuthError::Rejected)
        }
    }
}

/// 极简 IMAP 客户端：只发固定命令、读到 tag 应答为止。
struct ImapClient {
    stream: DuplexStream,
    buffer: Vec<u8>,
}

impl ImapClient {
    async fn connect(server: &TestServer) -> Self {
        let (server_side, client_side) = tokio::io::duplex(256 * 1024);
        let config = Arc::new(ImapConfig {
            auth_delay: Duration::ZERO,
            ..ImapConfig::default()
        });
        let context = rustmail_imap::serve::ConnectionContext::new(
            config,
            server.registry.clone(),
            Arc::new(ImapAuthenticator),
        );
        let shutdown = Arc::new(ImapShutdown::new());
        tokio::spawn(async move {
            let stream: Box<dyn rustmail_imap::PlainStream> = Box::new(server_side);
            let _ = rustmail_imap::serve_connection(
                stream,
                context,
                "127.0.0.1:0".to_string(),
                shutdown,
            )
            .await;
        });
        let mut client = Self {
            stream: client_side,
            buffer: Vec::new(),
        };
        let greeting = client.read_line().await;
        assert!(greeting.starts_with("* OK"), "IMAP greeting: {greeting:?}");
        client
    }

    async fn send(&mut self, line: &str) {
        self.stream
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .expect("发送 IMAP 命令");
        self.stream.flush().await.expect("flush");
    }

    async fn read_line(&mut self) -> String {
        match tokio::time::timeout(Duration::from_secs(5), self.read_line_inner()).await {
            Ok(line) => line,
            Err(_) => panic!("等待 IMAP 应答超时"),
        }
    }

    async fn read_line_inner(&mut self) -> String {
        loop {
            if let Some(position) = self.buffer.windows(2).position(|pair| pair == b"\r\n") {
                let frame: Vec<u8> = self.buffer.drain(..position + 2).collect();
                return String::from_utf8_lossy(&frame[..position]).into_owned();
            }
            let mut chunk = [0u8; 8192];
            let read = self.stream.read(&mut chunk).await.expect("读取 IMAP 应答");
            assert!(read > 0, "IMAP 服务器提前关闭连接");
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    /// 发命令并收集应答，直到出现以 `tag ` 开头的 tagged 应答。
    async fn command(&mut self, tag: &str, line: &str) -> Vec<String> {
        self.send(line).await;
        let mut lines = Vec::new();
        loop {
            let response = self.read_line().await;
            let done = response.starts_with(&format!("{tag} "));
            lines.push(response);
            if done {
                return lines;
            }
        }
    }

    async fn login_and_select(&mut self) -> Vec<String> {
        let login = self.command("a1", "a1 LOGIN alice secret").await;
        assert!(
            login.last().is_some_and(|line| line.starts_with("a1 OK")),
            "LOGIN 失败: {login:?}"
        );
        self.command("a2", "a2 SELECT INBOX").await
    }
}

fn exists_count(lines: &[String]) -> u32 {
    lines
        .iter()
        .find_map(|line| {
            line.strip_prefix("* ")
                .and_then(|rest| rest.strip_suffix(" EXISTS"))
        })
        .and_then(|count| count.parse().ok())
        .expect("SELECT 应答必须包含 EXISTS")
}

#[tokio::test]
async fn imap_and_pop3_can_share_the_same_mailbox() {
    let server = TestServer::new();
    server.append(MESSAGE_ONE);
    server.append(MESSAGE_TWO);

    let mut pop = server.connect().await;
    pop.login().await;
    assert!(pop.command("STAT").await.starts_with("+OK 2 "));

    let mut imap = ImapClient::connect(&server).await;
    let selected = imap.login_and_select().await;
    assert_eq!(exists_count(&selected), 2, "IMAP 应看到 2 封: {selected:?}");

    // POP3 在 IMAP 在线时继续工作（不加跨协议排他锁）。
    assert_eq!(
        pop.command("RETR 1").await,
        format!("+OK {} octets", MESSAGE_ONE.len())
    );
    assert_eq!(pop.read_line().await, "Subject: one");
    assert_eq!(pop.read_line().await, "");
    assert_eq!(pop.read_line().await, "body one");
    assert_eq!(pop.read_line().await, ".");
    assert!(pop.command("STAT").await.starts_with("+OK 2 "));

    let logout = imap.command("a9", "a9 LOGOUT").await;
    assert!(logout.last().is_some_and(|line| line.starts_with("a9 OK")));
    assert!(pop.command("QUIT").await.starts_with("+OK "));
}

#[tokio::test]
async fn pop3_deletion_is_visible_to_imap_on_next_safe_point() {
    let server = TestServer::new();
    server.append(MESSAGE_ONE);
    server.append(MESSAGE_TWO);

    let mut imap = ImapClient::connect(&server).await;
    let selected = imap.login_and_select().await;
    assert_eq!(exists_count(&selected), 2);

    let mut pop = server.connect().await;
    pop.login().await;
    assert!(pop.command("DELE 1").await.starts_with("+OK "));
    assert!(pop.command("QUIT").await.starts_with("+OK "));
    server.wait_unlocked().await;

    // IMAP 在下一个安全点（NOOP）与索引对账，推送 EXPUNGE。
    let noop = imap.command("a3", "a3 NOOP").await;
    assert!(
        noop.iter().any(|line| line == "* 1 EXPUNGE"),
        "IMAP 应收到 `* 1 EXPUNGE`: {noop:?}"
    );
    assert!(noop.last().is_some_and(|line| line.starts_with("a3 OK")));

    let mut relogin = server.connect().await;
    relogin.login().await;
    assert_eq!(
        relogin.command("STAT").await,
        format!("+OK 1 {}", MESSAGE_TWO.len())
    );
}

#[tokio::test]
async fn imap_expunge_is_visible_to_pop3_session() {
    let server = TestServer::new();
    server.append(MESSAGE_ONE);
    server.append(MESSAGE_TWO);

    let mut pop = server.connect().await;
    pop.login().await;
    assert!(pop.command("STAT").await.starts_with("+OK 2 "));

    let mut imap = ImapClient::connect(&server).await;
    let selected = imap.login_and_select().await;
    assert_eq!(exists_count(&selected), 2);

    let store = imap.command("a3", "a3 STORE 1 +FLAGS (\\Deleted)").await;
    assert!(store.last().is_some_and(|line| line.starts_with("a3 OK")));
    let expunge = imap.command("a4", "a4 EXPUNGE").await;
    assert!(
        expunge.iter().any(|line| line == "* 1 EXPUNGE"),
        "EXPUNGE 失败: {expunge:?}"
    );

    // POP3 会话不需要 IMAP 的事件总线：每条命令按 uid 查索引即见效。
    assert_eq!(
        pop.command("STAT").await,
        format!("+OK 1 {}", MESSAGE_TWO.len())
    );
    assert!(pop.expect_err("RETR 1").await.starts_with("-ERR"));
    assert_eq!(
        pop.command("RETR 2").await,
        format!("+OK {} octets", MESSAGE_TWO.len())
    );
    assert_eq!(pop.read_line().await, "Subject: two");
    assert_eq!(pop.read_line().await, "");
    assert_eq!(pop.read_line().await, "body two");
    assert_eq!(pop.read_line().await, ".");
}
