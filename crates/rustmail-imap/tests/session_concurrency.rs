//! 并发会话：`EXPUNGE` 安全点推送与 `\Recent` 独占（`imap-core.md` §10.2、§12）。

mod support;

use support::TestServer;

#[tokio::test]
async fn expunge_is_pushed_to_other_session_at_noop() {
    let server = TestServer::new();
    server.append("INBOX", b"Subject: one\r\n\r\none\r\n");
    server.append("INBOX", b"Subject: two\r\n\r\ntwo\r\n");

    let mut observer = server.connect().await;
    observer.login().await;
    observer
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");

    let mut writer = server.connect().await;
    writer.login().await;
    writer
        .command("s2", "SELECT INBOX")
        .await
        .assert_tagged("s2 OK");
    writer.command("a1", "STORE 1 +FLAGS (\\Deleted)").await;
    writer.command("a2", "EXPUNGE").await.assert_tagged("a2 OK");

    let noop = observer.command("a3", "NOOP").await;
    noop.assert_tagged("a3 OK");
    assert!(
        noop.lines.iter().any(|line| line == "* 1 EXPUNGE"),
        "其他会话 EXPUNGE 必须在 NOOP 安全点推送: {noop:?}"
    );
    // observer 的 seqno 已重排：只剩 UID 2，编号为 1。
    let fetch = observer.command("a4", "FETCH 1:* (UID)").await;
    let text = fetch.text();
    assert!(text.contains("UID 2"), "{text}");
    assert!(!text.contains("UID 1 "), "{text}");
}

#[tokio::test]
async fn recent_is_claimed_only_by_first_session() {
    let server = TestServer::new();
    server.append("INBOX", b"Subject: new\r\n\r\nbody\r\n");

    let mut first = server.connect().await;
    first.login().await;
    let select = first.command("s1", "SELECT INBOX").await;
    assert!(
        select.lines.iter().any(|line| line == "* 1 RECENT"),
        "第一个会话必须认领 \\Recent: {select:?}"
    );

    let mut second = server.connect().await;
    second.login().await;
    let select = second.command("s1", "SELECT INBOX").await;
    assert!(
        select.lines.iter().any(|line| line == "* 0 RECENT"),
        "第二个会话不能再看到 \\Recent: {select:?}"
    );
}

#[tokio::test]
async fn other_session_append_is_visible_after_noop() {
    let server = TestServer::new();
    let mut observer = server.connect().await;
    observer.login().await;
    observer
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");

    let mut writer = server.connect().await;
    writer.login().await;
    let message = b"Subject: concurrency\r\n\r\nhi\r\n";
    let mut payload = format!("a1 APPEND INBOX {{{}}}\r\n", message.len()).into_bytes();
    payload.extend_from_slice(message);
    payload.extend_from_slice(b"\r\n");
    writer.send_raw(&payload).await;
    writer.read_until_tagged("a1").await.assert_tagged("a1 OK");

    let noop = observer.command("a2", "NOOP").await;
    noop.assert_tagged("a2 OK");
    assert!(
        noop.lines.iter().any(|line| line == "* 1 EXISTS"),
        "外部 APPEND 必须在 NOOP 推送 EXISTS: {noop:?}"
    );
}

#[tokio::test]
async fn commands_from_two_sessions_interleave_safely() {
    let server = TestServer::new();
    server.append("INBOX", b"Subject: shared\r\n\r\nbody\r\n");
    let mut first = server.connect().await;
    let mut second = server.connect().await;
    first.login().await;
    second.login().await;
    first
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    second
        .command("s2", "SELECT INBOX")
        .await
        .assert_tagged("s2 OK");
    first
        .command("a1", "STORE 1 +FLAGS (\\Seen)")
        .await
        .assert_tagged("a1 OK");
    second
        .command("a2", "FETCH 1 FLAGS")
        .await
        .assert_tagged("a2 OK");
    let noop = second.command("a3", "NOOP").await;
    assert!(
        noop.lines.iter().all(|line| !line.contains("EXPUNGE")),
        "{noop:?}"
    );
}

#[tokio::test]
async fn noop_polls_external_delivery_without_event_bus() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    // 模拟 SMTP 直接投递：只写 store，不经过 IMAP 会话/事件总线。
    server.append("INBOX", b"Subject: smtp\r\n\r\nsmtp delivery\r\n");
    let noop = client.command("a1", "NOOP").await;
    noop.assert_tagged("a1 OK");
    assert!(
        noop.lines.iter().any(|line| line == "* 1 EXISTS"),
        "NOOP 必须轮询到外部投递: {noop:?}"
    );
}
