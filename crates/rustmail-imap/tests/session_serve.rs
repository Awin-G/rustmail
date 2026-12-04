//! 监听器与优雅关闭（`serve.rs`、`imap-core.md` §12.4、§3.4 S7）。

mod support;

use std::time::Duration;

use rustmail_imap::serve::Server;
use support::{Client, TestServer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

#[tokio::test]
async fn tcp_listener_serves_real_clients() {
    let server = TestServer::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let imap = Server::new(server.context());
    let handle = tokio::spawn(async move { imap.run(listener, shutdown_rx).await });

    for _ in 0..2 {
        let stream = TcpStream::connect(address).await.expect("connect");
        let mut client = Client::new(stream);
        let greeting = client.read_line().await;
        assert!(greeting.starts_with("* OK [CAPABILITY "), "{greeting:?}");
        client
            .command("a1", "CAPABILITY")
            .await
            .assert_tagged("a1 OK");
        client
            .command("a2", &format!("LOGIN {} secret", support::USER))
            .await
            .assert_tagged("a2 OK");
        client.command("a3", "LOGOUT").await.assert_tagged("a3 OK");
    }
    drop(handle);
}

#[tokio::test]
async fn graceful_shutdown_sends_bye_to_idle_connection() {
    let server = TestServer::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let imap = Server::new(server.context());
    let handle = tokio::spawn(async move { imap.run(listener, shutdown_rx).await });

    let stream = TcpStream::connect(address).await.expect("connect");
    let mut client = Client::new(stream);
    assert!(client.read_line().await.starts_with("* OK"));
    client.command("a1", "NOOP").await.assert_tagged("a1 OK");

    shutdown_tx.send(true).expect("发送关闭信号");
    let bye = client.read_line().await;
    assert!(
        bye.starts_with("* BYE"),
        "优雅关闭必须先发 BYE（§3.4 S7）: {bye:?}"
    );
    client.expect_closed().await;
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("服务器应在 5 秒内退出")
        .expect("服务器任务 panic")
        .expect("服务器返回错误");
}

#[tokio::test]
async fn connection_limit_drops_extra_connections() {
    let server = TestServer::with_config(rustmail_imap::session::ServerConfig {
        max_connections: 1,
        ..rustmail_imap::session::ServerConfig::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let imap = Server::new(server.context());
    let handle = tokio::spawn(async move { imap.run(listener, shutdown_rx).await });

    let first = TcpStream::connect(address).await.expect("connect");
    let mut first_client = Client::new(first);
    assert!(first_client.greeting.is_empty());
    let greeting = first_client.read_line().await;
    assert!(greeting.starts_with("* OK"), "{greeting:?}");

    // 第二个连接会被 accept 后立即丢弃（信号量已满）。
    let second = TcpStream::connect(address).await.expect("connect");
    let mut second_client = Client::new(second);
    let mut buffer = [0u8; 64];
    use tokio::io::AsyncReadExt;
    let read = tokio::time::timeout(
        Duration::from_secs(5),
        second_client.stream_mut().read(&mut buffer),
    )
    .await
    .expect("等待超时")
    .expect("读取失败");
    assert_eq!(read, 0, "超限连接必须直接关闭");
    drop(handle);
}
