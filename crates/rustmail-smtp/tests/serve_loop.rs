//! 连接服务循环测试：真实 TCP 监听器 + 裸字节断言。
//!
//! 覆盖：连接数上限 `421 4.3.0`、平滑关停 `421 4.3.1`、panic 隔离、
//! 读超时与总时限。

mod common;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use rustmail_smtp::{
    Envelope, MailParams, MailPath, NoTlsUpgrader, RcptParams, ServeLimits, ServeStats,
    SessionConfig, SessionContext, Shutdown, SmtpError, SmtpHandler, UserRecord, serve,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

const SHUTDOWN_WAIT: Duration = Duration::from_secs(10);

struct Client {
    reader: BufReader<TcpStream>,
}

impl Client {
    async fn connect(addr: std::net::SocketAddr) -> std::io::Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        Ok(Self {
            reader: BufReader::new(stream),
        })
    }

    async fn write_line(&mut self, line: &str) {
        self.reader
            .get_mut()
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .expect("写客户端失败");
    }

    async fn read_reply(&mut self) -> (u16, String) {
        let mut text = String::new();
        loop {
            let mut line = String::new();
            let read = timeout(SHUTDOWN_WAIT, self.reader.read_line(&mut line))
                .await
                .expect("等待应答超时")
                .expect("读应答失败");
            assert!(read > 0, "连接在应答中途关闭");
            let code: u16 = line[..3].parse().expect("应答码必须是数字");
            text.push_str(&line);
            if line.as_bytes()[3] == b' ' {
                return (code, text);
            }
        }
    }

    async fn ehlo(&mut self) {
        self.write_line("EHLO client.example").await;
        assert_eq!(self.read_reply().await.0, 250);
    }

    async fn send_message(&mut self, rcpt: &str, body: &str) {
        self.send_message_from("sender@example.org", rcpt, body)
            .await;
    }

    async fn send_message_from(&mut self, sender: &str, rcpt: &str, body: &str) {
        self.write_line(&format!("MAIL FROM:<{sender}>")).await;
        assert_eq!(self.read_reply().await.0, 250);
        self.write_line(&format!("RCPT TO:<{rcpt}>")).await;
        assert_eq!(self.read_reply().await.0, 250);
        self.write_line("DATA").await;
        assert_eq!(self.read_reply().await.0, 354);
        self.reader
            .get_mut()
            .write_all(format!("{body}\r\n.\r\n").as_bytes())
            .await
            .unwrap();
        let (code, text) = self.read_reply().await;
        assert_eq!(code, 250, "DATA 结束应答: {text}");
    }

    async fn expect_eof(&mut self) {
        let mut buffer = [0u8; 1];
        let read = timeout(SHUTDOWN_WAIT, self.reader.read(&mut buffer))
            .await
            .expect("等待连接关闭超时")
            .expect("读失败");
        assert_eq!(read, 0, "服务端应关闭连接");
    }
}

fn fixture() -> Fixture {
    Fixture::with_users([UserRecord::new("alice")])
}

#[tokio::test]
async fn serves_connections_then_shuts_down_gracefully() {
    let fixture = fixture();
    let service = Arc::clone(&fixture.service);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = Shutdown::new();
    let stats = Arc::new(ServeStats::default());
    let task = {
        let shutdown = shutdown.clone();
        let stats = Arc::clone(&stats);
        let limits = ServeLimits {
            max_connections: 8,
            max_connections_per_ip: 64,
            shutdown_grace: Duration::from_secs(5),
        };
        tokio::spawn(async move {
            serve(
                listener,
                Arc::new(mta_config(1024 * 1024)),
                limits,
                move || (service.handler(), NoTlsUpgrader),
                shutdown,
                stats,
            )
            .await
        })
    };

    let mut client = Client::connect(addr).await.unwrap();
    assert_eq!(client.read_reply().await.0, 220, "必须先发 220 问候");
    client.ehlo().await;
    client
        .send_message("alice@example.com", "Subject: tcp\r\n\r\nhello\r\n")
        .await;
    assert_eq!(fixture.new_files("alice").len(), 1);

    // 保持连接空闲，触发平滑关停：现有会话在命令边界收到 421 4.3.1 后关闭。
    shutdown.trigger();
    let (code, text) = client.read_reply().await;
    assert_eq!(code, 421, "关停应答: {text}");
    assert!(
        text.contains("4.3.1"),
        "关停必须回 421 4.3.1 Service shutting down: {text}"
    );
    client.expect_eof().await;

    let report = timeout(SHUTDOWN_WAIT, task)
        .await
        .expect("serve 未在关停后退出")
        .expect("serve 任务 panic");
    assert!(report.drained, "现有连接应在 grace 内收尾");
    assert_eq!(report.stats.current, 0);
    assert!(report.stats.accepted >= 1);
    assert!(report.stats.completed >= 1);
    assert_eq!(stats.current(), 0);

    // accept 循环已退出、监听器已析构：新连接必须失败。
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "关停后不得再接受新连接"
    );
}

#[tokio::test]
async fn connection_over_limit_gets_421_and_permit_is_released() {
    let fixture = fixture();
    let service = Arc::clone(&fixture.service);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = Shutdown::new();
    let stats = Arc::new(ServeStats::default());
    let held = {
        let shutdown = shutdown.clone();
        let stats = Arc::clone(&stats);
        let limits = ServeLimits {
            max_connections: 1,
            max_connections_per_ip: 64,
            shutdown_grace: Duration::from_secs(2),
        };
        tokio::spawn(async move {
            serve(
                listener,
                Arc::new(mta_config(1024 * 1024)),
                limits,
                move || (service.handler(), NoTlsUpgrader),
                shutdown,
                stats,
            )
            .await
        })
    };

    let mut first = Client::connect(addr).await.unwrap();
    assert_eq!(first.read_reply().await.0, 220);

    let mut second = Client::connect(addr).await.unwrap();
    let (code, text) = second.read_reply().await;
    assert_eq!(code, 421, "超限连接应答: {text}");
    assert!(
        text.contains("4.3.0"),
        "连接数超限必须回 421 4.3.0（smtp-core §11.1）: {text}"
    );
    second.expect_eof().await;

    // 释放 permit 后必须能继续接受连接。
    drop(first);
    let mut accepted = None;
    for _ in 0..100 {
        if let Ok(mut client) = Client::connect(addr).await
            && let Ok((code, _)) = timeout(Duration::from_millis(500), client.read_reply()).await
            && code == 220
        {
            accepted = Some(client);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _third = accepted.expect("permit 释放后应能接受新连接");

    shutdown.trigger();
    let report = timeout(SHUTDOWN_WAIT, held)
        .await
        .expect("serve 未退出")
        .expect("serve 任务 panic");
    assert!(report.stats.rejected_over_limit >= 1);
    assert_eq!(report.stats.current, 0);
}

/// 在 `RCPT` 阶段 panic 的 handler：验证连接 task 的 panic 不会打穿 accept 循环。
struct PanickingHandler;

#[async_trait]
impl SmtpHandler for PanickingHandler {
    async fn mail_from(
        &mut self,
        _ctx: &SessionContext,
        _path: &MailPath,
        _params: &MailParams,
    ) -> Result<(), SmtpError> {
        Ok(())
    }

    async fn rcpt_to(
        &mut self,
        _ctx: &SessionContext,
        _path: &MailPath,
        _params: &RcptParams,
    ) -> Result<(), SmtpError> {
        panic!("测试注入的连接级 panic")
    }

    async fn data_start(
        &mut self,
        _ctx: &SessionContext,
        _envelope: &Envelope,
    ) -> Result<(), SmtpError> {
        Ok(())
    }
}

#[tokio::test]
async fn panicking_connection_is_isolated_from_accept_loop() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = Shutdown::new();
    let stats = Arc::new(ServeStats::default());
    let task = {
        let shutdown = shutdown.clone();
        let stats = Arc::clone(&stats);
        let limits = ServeLimits {
            max_connections: 4,
            max_connections_per_ip: 64,
            shutdown_grace: Duration::from_secs(2),
        };
        tokio::spawn(async move {
            serve(
                listener,
                Arc::new(mta_config(1024 * 1024)),
                limits,
                || (PanickingHandler, NoTlsUpgrader),
                shutdown,
                stats,
            )
            .await
        })
    };

    let mut doomed = Client::connect(addr).await.unwrap();
    assert_eq!(doomed.read_reply().await.0, 220);
    doomed.ehlo().await;
    doomed.write_line("MAIL FROM:<a@b.c>").await;
    assert_eq!(doomed.read_reply().await.0, 250);
    doomed.write_line("RCPT TO:<x@example.com>").await;
    // panic 后连接被关闭（不产生未定义应答）。
    doomed.expect_eof().await;

    // accept 循环必须继续工作：新连接仍能正常问候并 QUIT。
    let mut healthy = Client::connect(addr).await.unwrap();
    assert_eq!(healthy.read_reply().await.0, 220);
    healthy.write_line("QUIT").await;
    assert_eq!(healthy.read_reply().await.0, 221);

    shutdown.trigger();
    let report = timeout(SHUTDOWN_WAIT, task)
        .await
        .expect("serve 未退出")
        .expect("serve 任务 panic");
    assert!(report.stats.panicked >= 1, "panic 必须被计数: {report:?}");
    assert!(report.stats.accepted >= 2);
}

#[tokio::test]
async fn idle_connection_hits_read_timeout_and_gets_421() {
    let fixture = fixture();
    let service = Arc::clone(&fixture.service);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = Shutdown::new();
    let stats = Arc::new(ServeStats::default());
    let mut config = mta_config(1024 * 1024);
    config.read_timeout = Duration::from_millis(150);
    let task = {
        let shutdown = shutdown.clone();
        let stats = Arc::clone(&stats);
        let limits = ServeLimits {
            max_connections: 4,
            max_connections_per_ip: 64,
            shutdown_grace: Duration::from_secs(2),
        };
        tokio::spawn(async move {
            serve(
                listener,
                Arc::new(config),
                limits,
                move || (service.handler(), NoTlsUpgrader),
                shutdown,
                stats,
            )
            .await
        })
    };

    let mut client = Client::connect(addr).await.unwrap();
    assert_eq!(client.read_reply().await.0, 220);
    let (code, text) = timeout(Duration::from_secs(5), client.read_reply())
        .await
        .expect("读超时后必须收到 421");
    assert_eq!(code, 421, "读超时应答: {text}");
    client.expect_eof().await;

    shutdown.trigger();
    timeout(SHUTDOWN_WAIT, task)
        .await
        .expect("serve 未退出")
        .expect("serve 任务 panic");
}

#[tokio::test]
async fn total_session_deadline_closes_idle_connection() {
    let fixture = fixture();
    let service = Arc::clone(&fixture.service);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = Shutdown::new();
    let stats = Arc::new(ServeStats::default());
    // 总时限 200 ms，读超时 5 s：验证总时限独立生效（smtp-core §5.1）。
    let mut config = mta_config(1024 * 1024);
    config.read_timeout = Duration::from_secs(5);
    config.total_timeout = Duration::from_millis(200);
    let task = {
        let shutdown = shutdown.clone();
        let stats = Arc::clone(&stats);
        let limits = ServeLimits {
            max_connections: 4,
            max_connections_per_ip: 64,
            shutdown_grace: Duration::from_secs(2),
        };
        tokio::spawn(async move {
            serve(
                listener,
                Arc::new(config),
                limits,
                move || (service.handler(), NoTlsUpgrader),
                shutdown,
                stats,
            )
            .await
        })
    };

    let mut client = Client::connect(addr).await.unwrap();
    assert_eq!(client.read_reply().await.0, 220);
    let (code, text) = timeout(Duration::from_secs(5), client.read_reply())
        .await
        .expect("总时限到期必须收到 421");
    assert_eq!(code, 421, "总时限应答: {text}");
    client.expect_eof().await;

    shutdown.trigger();
    timeout(SHUTDOWN_WAIT, task)
        .await
        .expect("serve 未退出")
        .expect("serve 任务 panic");
}

/// 让编译器检查测试里用到的配置类型（避免未使用 import 被 clippy 拦）。
#[allow(dead_code)]
fn _assert_config_type(config: SessionConfig) -> SessionConfig {
    config
}

/// 465 风格：监听器自己完成 TLS 握手后再交给 `serve`（连接上限/关停策略完全复用）。
struct ImplicitTlsAcceptor {
    listener: tokio::net::TcpListener,
    handshakes: Arc<std::sync::atomic::AtomicUsize>,
}

impl rustmail_smtp::serve::ConnectionAcceptor for ImplicitTlsAcceptor {
    type Stream = rustmail_smtp::BoxStream;

    async fn accept(&mut self) -> std::io::Result<(Self::Stream, Option<std::net::SocketAddr>)> {
        let (stream, peer) = tokio::net::TcpListener::accept(&self.listener).await?;
        // 真实实现这里是 `tls_acceptor.accept(stream).await`，并带握手超时。
        self.handshakes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok((Box::new(stream), Some(peer)))
    }
}

#[tokio::test]
async fn implicit_tls_acceptor_reuses_serve_loop_and_marks_esmtpsa() {
    let fixture = Fixture::with_users([
        UserRecord::new("alice")
            .with_sender("alice@example.com")
            .with_sender("sales@mail.example.com"),
        UserRecord::new("bob"),
    ]);
    let service = Arc::clone(&fixture.service);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handshakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let acceptor = ImplicitTlsAcceptor {
        listener,
        handshakes: Arc::clone(&handshakes),
    };
    let shutdown = Shutdown::new();
    let stats = Arc::new(ServeStats::default());
    let config = submissions_config();
    let task = {
        let shutdown = shutdown.clone();
        let stats = Arc::clone(&stats);
        let limits = ServeLimits {
            max_connections: 4,
            max_connections_per_ip: 64,
            shutdown_grace: Duration::from_secs(2),
        };
        tokio::spawn(async move {
            serve(
                acceptor,
                Arc::new(config),
                limits,
                move || (service.handler(), NoTlsUpgrader),
                shutdown,
                stats,
            )
            .await
        })
    };

    let mut client = Client::connect(addr).await.unwrap();
    assert_eq!(client.read_reply().await.0, 220);
    let ehlo = {
        client.write_line("EHLO client.example").await;
        let (code, text) = client.read_reply().await;
        assert_eq!(code, 250);
        text
    };
    assert!(ehlo.contains("AUTH PLAIN LOGIN"), "{ehlo}");
    client.write_line(&format!("AUTH PLAIN {AUTH_ALICE}")).await;
    assert_eq!(client.read_reply().await.0, 235);
    client
        .send_message_from(
            "alice@example.com",
            "bob@example.com",
            "From: alice@example.com\r\nSubject: implicit\r\n\r\nhi\r\n",
        )
        .await;
    client.write_line("QUIT").await;
    assert_eq!(client.read_reply().await.0, 221);

    assert_eq!(handshakes.load(std::sync::atomic::Ordering::Relaxed), 1);
    let (_, bytes) = fixture.only_message("bob");
    let text = String::from_utf8(bytes).unwrap();
    assert!(
        text.contains(" with ESMTPSA "),
        "隐式 TLS 会话必须记 ESMTPSA: {text}"
    );

    shutdown.trigger();
    let report = timeout(SHUTDOWN_WAIT, task)
        .await
        .expect("serve 未退出")
        .expect("serve 任务 panic");
    assert!(report.stats.accepted >= 1);
    assert_eq!(report.stats.current, 0);
}

// ---- M-2：每来源 IP 连接上限（安全审计 0.2 收口） ----

async fn connect_from(bind: &str, addr: std::net::SocketAddr) -> std::io::Result<Client> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind(bind.parse().expect("合法绑定地址"))?;
    let stream = socket.connect(addr).await?;
    Ok(Client {
        reader: BufReader::new(stream),
    })
}

#[test]
fn per_ip_limiter_tracks_each_ip_and_releases_on_drop() {
    use rustmail_smtp::serve::PerIpLimiter;
    use std::net::{IpAddr, Ipv4Addr};

    let limiter = Arc::new(PerIpLimiter::new(2));
    let a: IpAddr = Ipv4Addr::new(203, 0, 113, 1).into();
    let b: IpAddr = Ipv4Addr::new(203, 0, 113, 2).into();

    let first = limiter.try_acquire(a).expect("第 1 个名额");
    let second = limiter.try_acquire(a).expect("第 2 个名额");
    assert!(limiter.try_acquire(a).is_none(), "同 IP 超过上限必须拒绝");
    assert_eq!(limiter.active_for(a), 2);
    assert_eq!(limiter.active_for(b), 0);

    // 其它 IP 不受影响。
    let other = limiter.try_acquire(b).expect("其它 IP 应仍可连接");
    assert_eq!(limiter.active_for(b), 1);

    // 释放一个名额后同 IP 恢复。
    drop(first);
    assert_eq!(limiter.active_for(a), 1);
    let again = limiter.try_acquire(a).expect("释放后必须恢复");
    assert!(limiter.try_acquire(a).is_none());
    drop(second);
    drop(again);
    drop(other);
    assert_eq!(limiter.active_for(a), 0);
    assert_eq!(limiter.active_for(b), 0);
}

#[tokio::test]
async fn per_ip_connection_limit_rejects_same_ip_only_and_releases_on_close() {
    let fixture = fixture();
    let service = Arc::clone(&fixture.service);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = Shutdown::new();
    let stats = Arc::new(ServeStats::default());
    let held = {
        let shutdown = shutdown.clone();
        let stats = Arc::clone(&stats);
        let limits = ServeLimits {
            max_connections: 8,
            max_connections_per_ip: 1,
            shutdown_grace: Duration::from_secs(2),
        };
        tokio::spawn(async move {
            serve(
                listener,
                Arc::new(mta_config(1024 * 1024)),
                limits,
                move || (service.handler(), NoTlsUpgrader),
                shutdown,
                stats,
            )
            .await
        })
    };

    // 127.0.0.1 的第 1 条连接占满该 IP 的名额。
    let mut first = Client::connect(addr).await.unwrap();
    assert_eq!(first.read_reply().await.0, 220);

    // 同 IP 的第 2 条连接：421 4.7.0 后干净关闭，不进入会话。
    let mut second = Client::connect(addr).await.unwrap();
    let (code, text) = second.read_reply().await;
    assert_eq!(code, 421, "单 IP 超限应答: {text}");
    assert!(
        text.contains("4.7.0") && text.contains("Too many connections"),
        "单 IP 超限必须回 421 4.7.0 Too many connections: {text}"
    );
    second.expect_eof().await;

    // 另一个来源 IP（127.0.0.2）不受该 IP 计数影响。
    let mut other = connect_from("127.0.0.2:0", addr)
        .await
        .expect("127.0.0.2 应可绑定并连接回环");
    let (other_code, other_text) = other.read_reply().await;
    assert_eq!(other_code, 220, "其它 IP 必须不受影响: {other_text}");
    other.write_line("QUIT").await;
    let _ = other.read_reply().await;
    drop(other);

    // 第 1 条连接关闭后名额释放：同 IP 可再次连接。
    drop(first);
    let mut accepted = None;
    for _ in 0..100 {
        if let Ok(mut client) = Client::connect(addr).await
            && let Ok((code, _)) = timeout(Duration::from_millis(500), client.read_reply()).await
            && code == 220
        {
            accepted = Some(client);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut accepted = accepted.expect("连接关闭后同 IP 应恢复");
    accepted.write_line("QUIT").await;
    let _ = accepted.read_reply().await;

    shutdown.trigger();
    let report = timeout(SHUTDOWN_WAIT, held)
        .await
        .expect("serve 未退出")
        .expect("serve 任务 panic");
    assert!(
        report.stats.rejected_per_ip >= 1,
        "必须计数单 IP 拒绝：{:?}",
        report.stats
    );
    assert_eq!(report.stats.current, 0);
}
