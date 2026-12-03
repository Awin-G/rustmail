//! `APPEND`（流式落盘 / LITERAL+ / TRYCREATE）与 `COPY`/`MOVE`（`imap-core.md` §7.12、§7.19–§7.20）。

mod support;

use support::{Client, TestServer};
use tokio::io::{AsyncRead, AsyncWrite};

const MESSAGE: &[u8] = b"From: alice@example.com\r\nSubject: appended\r\n\r\nhello append\r\n";

async fn append<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut Client<S>,
    tag: &str,
    mailbox: &str,
    bytes: &[u8],
) -> support::Output {
    client
        .send_raw(format!("{tag} APPEND {mailbox} {{{}}}\r\n", bytes.len()).as_bytes())
        .await;
    let continuation = client.read_line().await;
    assert!(continuation.starts_with("+ "), "{continuation:?}");
    client.send_raw(bytes).await;
    client.send_raw(b"\r\n").await;
    client.read_until_tagged(tag).await
}

#[tokio::test]
async fn append_stores_message_and_returns_appenduid() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = append(&mut client, "a1", "INBOX", MESSAGE).await;
    output.assert_tagged("a1 OK [APPENDUID ");
    assert!(output.tagged.ends_with("1] APPEND completed"), "{output:?}");

    let select = client.command("s1", "SELECT INBOX").await;
    assert!(
        select.lines.iter().any(|line| line == "* 1 EXISTS"),
        "{select:?}"
    );
    let fetch = client
        .command("a2", "FETCH 1 (RFC822.SIZE BODY.PEEK[])")
        .await;
    assert!(
        fetch
            .text()
            .contains(&format!("RFC822.SIZE {}", MESSAGE.len())),
        "{fetch:?}"
    );
    assert_eq!(fetch.literals[0], MESSAGE);
}

#[tokio::test]
async fn append_to_selected_mailbox_sends_exists() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = append(&mut client, "a1", "INBOX", MESSAGE).await;
    output.assert_tagged("a1 OK");
    assert!(
        output.lines.iter().any(|line| line == "* 1 EXISTS"),
        "APPEND 到当前 mailbox SHOULD 发 EXISTS: {output:?}"
    );
}

#[tokio::test]
async fn append_to_missing_mailbox_returns_trycreate_and_consumes_literal() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client.send_raw(b"a1 APPEND nothere {5}\r\n").await;
    assert!(client.read_line().await.starts_with("+ "));
    client.send_raw(b"hello\r\n").await;
    let output = client.read_until_tagged("a1").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[TRYCREATE]"), "{output:?}");
    // literal 已收干净：后续命令仍能正常解析。
    client.command("a2", "NOOP").await.assert_tagged("a2 OK");
}

#[tokio::test]
async fn append_literal_plus_does_not_wait_for_continuation() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let mut payload = format!("a1 APPEND INBOX {{{}+}}\r\n", MESSAGE.len()).into_bytes();
    payload.extend_from_slice(MESSAGE);
    payload.extend_from_slice(b"\r\n");
    client.send_raw(&payload).await;
    let output = client.read_until_tagged("a1").await;
    output.assert_tagged("a1 OK");
    assert!(
        !output.lines.iter().any(|line| line.starts_with('+')),
        "LITERAL+ 不得发 continuation: {output:?}"
    );
}

#[tokio::test]
async fn append_spills_large_literal_to_disk() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let mut message = b"From: big@example.com\r\nSubject: big\r\n\r\n".to_vec();
    message.extend(std::iter::repeat_n(b'x', 1_500_000));
    message.extend_from_slice(b"\r\n");
    let output = append(&mut client, "a1", "INBOX", &message).await;
    output.assert_tagged("a1 OK");
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let fetch = client.command("a2", "FETCH 1 RFC822.SIZE").await;
    assert!(
        fetch
            .text()
            .contains(&format!("RFC822.SIZE {}", message.len())),
        "{fetch:?}"
    );
}

#[tokio::test]
async fn append_records_flags_and_internaldate() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .send_raw(
            format!(
                "a1 APPEND INBOX (\\Seen) \"01-Feb-1994 12:34:56 +0800\" {{{}}}\r\n",
                MESSAGE.len()
            )
            .as_bytes(),
        )
        .await;
    assert!(client.read_line().await.starts_with("+ "));
    client.send_raw(MESSAGE).await;
    client.send_raw(b"\r\n").await;
    client.read_until_tagged("a1").await.assert_tagged("a1 OK");

    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let fetch = client.command("a2", "FETCH 1 (FLAGS INTERNALDATE)").await;
    let text = fetch.text();
    assert!(text.contains("\\Seen"), "{text}");
    assert!(
        text.contains("INTERNALDATE \"01-Feb-1994 04:34:56 +0000\""),
        "INTERNALDATE 必须按 UTC 回显: {text}"
    );
}

#[tokio::test]
async fn copy_assigns_new_uid_and_reports_copyuid() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    server.append("INBOX", b"Subject: second\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("c1", "CREATE Saved")
        .await
        .assert_tagged("c1 OK");
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");

    let copy = client.command("a1", "COPY 1:2 Saved").await;
    copy.assert_tagged("a1 OK [COPYUID ");
    assert!(copy.tagged.contains(" 1:2 1:2]"), "{copy:?}");

    client
        .command("s2", "SELECT Saved")
        .await
        .assert_tagged("s2 OK");
    let exists = client.command("a2", "STATUS Saved (MESSAGES)").await;
    assert!(exists.text().contains("MESSAGES 2"), "{exists:?}");
}

#[tokio::test]
async fn copy_to_missing_mailbox_returns_trycreate() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "COPY 1 nothere").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[TRYCREATE]"), "{output:?}");
}

#[tokio::test]
async fn copy_preserves_flags() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("c1", "CREATE Saved")
        .await
        .assert_tagged("c1 OK");
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    client.command("a1", "STORE 1 +FLAGS (\\Flagged)").await;
    client
        .command("a2", "COPY 1 Saved")
        .await
        .assert_tagged("a2 OK [COPYUID ");
    client
        .command("s2", "SELECT Saved")
        .await
        .assert_tagged("s2 OK");
    let fetch = client.command("a3", "FETCH 1 FLAGS").await;
    assert!(fetch.text().contains("\\Flagged"), "{fetch:?}");
}

#[tokio::test]
async fn move_removes_source_and_emits_expunge() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("c1", "CREATE Saved")
        .await
        .assert_tagged("c1 OK");
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "MOVE 1 Saved").await;
    output.assert_tagged("a1 OK [COPYUID ");
    assert!(
        output.lines.iter().any(|line| line == "* 1 EXPUNGE"),
        "MOVE 必须发 EXPUNGE: {output:?}"
    );
    client.command("a2", "STATUS INBOX (MESSAGES)").await;
    client
        .command("s2", "SELECT Saved")
        .await
        .assert_tagged("s2 OK");
    let fetch = client.command("a3", "FETCH 1:* (UID FLAGS)").await;
    assert!(fetch.text().contains("UID 1"), "{fetch:?}");
}

#[tokio::test]
async fn moved_message_does_not_keep_deleted_flag() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("c1", "CREATE Saved")
        .await
        .assert_tagged("c1 OK");
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    client.command("a1", "STORE 1 +FLAGS (\\Deleted)").await;
    client
        .command("a2", "MOVE 1 Saved")
        .await
        .assert_tagged("a2 OK [COPYUID ");
    client
        .command("s2", "SELECT Saved")
        .await
        .assert_tagged("s2 OK");
    let fetch = client.command("a3", "FETCH 1 FLAGS").await;
    assert!(!fetch.text().contains("\\Deleted"), "{fetch:?}");
}

#[tokio::test]
async fn uid_copy_reports_uid_sets() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("c1", "CREATE Saved")
        .await
        .assert_tagged("c1 OK");
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "UID COPY 1 Saved").await;
    output.assert_tagged("a1 OK [COPYUID ");
    assert!(output.tagged.contains(" 1 1]"), "{output:?}");
}
