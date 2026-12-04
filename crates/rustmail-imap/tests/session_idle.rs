//! `IDLE`（`RFC 2177 §3`、`imap-extensions.md` §2.4.4）。

mod support;

use std::sync::Arc;
use std::time::Duration;

use rustmail_imap::session::ServerConfig;
use support::{PASSWORD, TestServer, USER};

#[tokio::test]
async fn idle_enters_done_exits() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    client.send_line("a1 IDLE").await;
    let continuation = client.read_line().await;
    assert_eq!(continuation, "+ idling");
    client.send_line("DONE").await;
    client.read_until_tagged("a1").await.assert_tagged("a1 OK");
    // IDLE 结束后命令仍可用。
    client.command("a2", "NOOP").await.assert_tagged("a2 OK");
}

#[tokio::test]
async fn idle_is_allowed_in_authenticated_state() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client.send_line("a1 IDLE").await;
    assert_eq!(client.read_line().await, "+ idling");
    client.send_line("DONE").await;
    client.read_until_tagged("a1").await.assert_tagged("a1 OK");
}

#[tokio::test]
async fn idle_receives_exists_for_other_session_append() {
    let server = TestServer::new();
    server.append("INBOX", b"Subject: first\r\n\r\none\r\n");
    let mut observer = server.connect().await;
    observer.login().await;
    observer
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");

    let mut writer = server.connect().await;
    writer.login().await;

    observer.send_line("a1 IDLE").await;
    assert_eq!(observer.read_line().await, "+ idling");

    let message = b"Subject: idle\r\n\r\nnotified\r\n";
    let mut payload = format!("a2 APPEND INBOX {{{}}}\r\n", message.len()).into_bytes();
    payload.extend_from_slice(message);
    payload.extend_from_slice(b"\r\n");
    writer.send_raw(&payload).await;
    let append = writer.read_until_tagged("a2").await;
    append.assert_tagged("a2 OK");

    let exists = observer.read_line().await;
    assert_eq!(exists, "* 2 EXISTS", "IDLE 必须尽快收到 EXISTS");
    let recent = observer.read_line().await;
    assert!(recent.ends_with(" RECENT"), "{recent:?}");
    observer.send_line("DONE").await;
    observer
        .read_until_tagged("a1")
        .await
        .assert_tagged("a1 OK");
}

#[tokio::test]
async fn idle_rejects_non_done_lines() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client.send_line("a1 IDLE").await;
    assert_eq!(client.read_line().await, "+ idling");
    client.send_line("NOOP").await;
    let output = client.read_until_tagged("a1").await;
    output.assert_tagged("a1 BAD");
    client.command("a2", "NOOP").await.assert_tagged("a2 OK");
}

#[tokio::test]
async fn idle_times_out_with_bye() {
    let server = TestServer::with_config(ServerConfig {
        idle_timeout: Duration::from_millis(120),
        ..ServerConfig::default()
    });
    let mut client = server.connect().await;
    client.login().await;
    client.send_line("a1 IDLE").await;
    assert_eq!(client.read_line().await, "+ idling");
    let bye = client.read_line().await;
    assert!(bye.starts_with("* BYE"), "{bye:?}");
    client.expect_closed().await;
    let _ = (Arc::new(()), USER, PASSWORD);
}

#[tokio::test]
async fn idle_polls_external_delivery() {
    let server = TestServer::new();
    let mut observer = server.connect().await;
    observer.login().await;
    observer
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    observer.send_line("a1 IDLE").await;
    assert_eq!(observer.read_line().await, "+ idling");

    // SMTP/外部投递：只写 store，不发布事件 → 依赖 IDLE 的索引轮询。
    server.append("INBOX", b"Subject: outside\r\n\r\noutside\r\n");
    let exists = tokio::time::timeout(Duration::from_secs(5), observer.read_line())
        .await
        .expect("IDLE 轮询超时");
    assert_eq!(exists, "* 1 EXISTS", "IDLE 必须轮询到外部投递");
    observer.send_line("DONE").await;
    observer
        .read_until_tagged("a1")
        .await
        .assert_tagged("a1 OK");
}
