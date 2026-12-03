//! 错误应答：`BAD`（语法/状态）与 `NO`（语义/只读/超限）的区分（`imap-core.md` §14.4）。

mod support;

use rustmail_imap::session::ServerConfig;
use support::TestServer;

#[tokio::test]
async fn bad_is_for_syntax_and_state_no_is_for_semantics() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    // 语法/未知命令 → BAD
    client.command("a1", "WHAT").await.assert_tagged("a1 BAD");
    client.login().await;
    // 语义（mailbox 不存在）→ NO
    let missing = client.command("a2", "SELECT nothere").await;
    missing.assert_tagged("a2 NO");
    assert!(missing.tagged.contains("[NONEXISTENT]"), "{missing:?}");
}

#[tokio::test]
async fn invalid_fetch_item_is_bad_and_connection_survives() {
    let server = TestServer::new();
    server.append("INBOX", b"Subject: x\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    client
        .command("a1", "FETCH 1 BOGUS")
        .await
        .assert_tagged("a1 BAD");
    client.command("a2", "NOOP").await.assert_tagged("a2 OK");
}

#[tokio::test]
async fn macro_mixed_with_items_is_bad() {
    let server = TestServer::new();
    server.append("INBOX", b"Subject: x\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 (FLAGS ALL)").await;
    output.assert_tagged("a1 BAD");
}

#[tokio::test]
async fn invalid_status_item_is_bad() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "STATUS INBOX (BOGUS)").await;
    output.assert_tagged("a1 BAD");
}

#[tokio::test]
async fn invalid_modified_utf7_mailbox_is_bad() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "SELECT &AOk").await;
    output.assert_tagged("a1 BAD");
    assert!(output.tagged.to_lowercase().contains("utf-7"), "{output:?}");
}

#[tokio::test]
async fn append_over_configured_limit_returns_no_toobig() {
    let server = TestServer::with_config(ServerConfig {
        append_limit: 10,
        ..ServerConfig::default()
    });
    let mut client = server.connect().await;
    client.login().await;
    let payload = b"Subject: too big\r\n\r\nbody\r\n";
    client
        .send_raw(format!("a1 APPEND INBOX {{{}}}\r\n", payload.len()).as_bytes())
        .await;
    assert!(client.read_line().await.starts_with("+ "));
    client.send_raw(payload).await;
    client.send_raw(b"\r\n").await;
    let output = client.read_until_tagged("a1").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[TOOBIG]"), "{output:?}");
    client.command("a2", "NOOP").await.assert_tagged("a2 OK");
}

#[tokio::test]
async fn oversized_inline_literal_closes_connection_with_toobig() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    // 超过 50 MiB + 4 KiB 上限：解析器在读取字节之前就拒绝。
    client.send_line("a1 APPEND INBOX {60000000}").await;
    let first = client.read_line().await;
    assert!(
        first.contains("BAD") || first.contains("NO"),
        "必须拒绝超限 literal: {first:?}"
    );
    let second = client.read_line().await;
    assert!(second.starts_with("* BYE"), "随后必须 BYE: {second:?}");
    client.expect_closed().await;
}
