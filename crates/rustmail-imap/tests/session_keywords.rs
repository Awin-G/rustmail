//! 自定义 keyword 的协议级验收（`RFC 3501 §2.3.2`、§6.4.6；`imap-core.md` §7.18 T-STORE-4）。

mod support;

use support::{Client, TestServer};
use tokio::io::{AsyncRead, AsyncWrite};

const MESSAGE: &[u8] = b"Subject: keyword\r\n\r\ntagged\r\n";

fn message(index: u32) -> Vec<u8> {
    format!("Subject: keyword-{index}\r\n\r\ntagged {index}\r\n").into_bytes()
}

async fn append_with_flags<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut Client<S>,
    tag: &str,
    mailbox: &str,
    flags: &str,
    bytes: &[u8],
) -> support::Output {
    client
        .send_raw(format!("{tag} APPEND {mailbox} ({flags}) {{{}}}\r\n", bytes.len()).as_bytes())
        .await;
    let continuation = client.read_line().await;
    assert!(continuation.starts_with("+ "), "{continuation:?}");
    client.send_raw(bytes).await;
    client.send_raw(b"\r\n").await;
    client.read_until_tagged(tag).await
}

async fn select_inbox(client: &mut Client<tokio::io::DuplexStream>) {
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
}

#[tokio::test]
async fn permanentflags_include_keyword_wildcard() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let select = client.command("s1", "SELECT INBOX").await;
    let permanent = select
        .lines
        .iter()
        .find(|line| line.contains("[PERMANENTFLAGS "))
        .expect("PERMANENTFLAGS");
    assert!(permanent.contains("\\*"), "{permanent}");
    // EXAMINE 是只读的：PERMANENTFLAGS 必须为空（RFC 3501 §6.3.2）。
    let examine = client.command("s2", "EXAMINE INBOX").await;
    let permanent = examine
        .lines
        .iter()
        .find(|line| line.contains("[PERMANENTFLAGS "))
        .expect("PERMANENTFLAGS");
    assert!(permanent.contains("[PERMANENTFLAGS ()]"), "{permanent}");
}

#[tokio::test]
async fn store_keyword_and_fetch_roundtrip() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    select_inbox(&mut client).await;

    let store = client.command("a1", "STORE 1 +FLAGS ($Work custom1)").await;
    store.assert_tagged("a1 OK");
    assert!(store.text().contains("$Work"), "{store:?}");
    assert!(store.text().contains("custom1"), "{store:?}");

    let fetch = client.command("a2", "FETCH 1 FLAGS").await;
    assert!(fetch.text().contains("$Work"), "{fetch:?}");
    assert!(fetch.text().contains("custom1"), "{fetch:?}");

    // keyword 与系统 flag 可以共存，且顺序稳定（系统 flag 在前）。
    client
        .command("a3", "STORE 1 +FLAGS (\\Seen)")
        .await
        .assert_tagged("a3 OK");
    let fetch = client.command("a4", "FETCH 1 FLAGS").await;
    assert!(fetch.text().contains("\\Seen"), "{fetch:?}");
    assert!(fetch.text().contains("$Work custom1"), "{fetch:?}");
    // 大小写不敏感：同一 keyword 不会重复。
    client
        .command("a5", "STORE 1 +FLAGS ($work)")
        .await
        .assert_tagged("a5 OK");
    let fetch = client.command("a6", "FETCH 1 FLAGS").await;
    let text = fetch.text().to_ascii_lowercase();
    assert_eq!(
        text.matches("$work").count(),
        1,
        "大小写不敏感去重: {fetch:?}"
    );
}

#[tokio::test]
async fn store_removes_keyword() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    select_inbox(&mut client).await;
    client
        .command("a1", "STORE 1 +FLAGS (Keep Drop)")
        .await
        .assert_tagged("a1 OK");
    let store = client.command("a2", "STORE 1 -FLAGS (Drop)").await;
    store.assert_tagged("a2 OK");
    let fetch = client.command("a3", "FETCH 1 FLAGS").await;
    assert!(fetch.text().contains("Keep"), "{fetch:?}");
    assert!(!fetch.text().contains("Drop"), "{fetch:?}");
}

#[tokio::test]
async fn store_replace_flags_clears_keywords() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    select_inbox(&mut client).await;
    client
        .command("a1", "STORE 1 +FLAGS (Tag)")
        .await
        .assert_tagged("a1 OK");
    client
        .command("a2", "STORE 1 FLAGS (\\Seen)")
        .await
        .assert_tagged("a2 OK");
    let fetch = client.command("a3", "FETCH 1 FLAGS").await;
    assert!(fetch.text().contains("\\Seen"), "{fetch:?}");
    assert!(!fetch.text().contains("Tag"), "{fetch:?}");
}

#[tokio::test]
async fn append_with_keyword_persists() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let append = append_with_flags(&mut client, "a1", "INBOX", "\\Seen $Junk", MESSAGE).await;
    append.assert_tagged("a1 OK [APPENDUID ");
    select_inbox(&mut client).await;
    let fetch = client.command("a2", "FETCH 1 FLAGS").await;
    assert!(fetch.text().contains("\\Seen"), "{fetch:?}");
    assert!(fetch.text().contains("$Junk"), "{fetch:?}");
}

#[tokio::test]
async fn search_keyword_and_unkeyword() {
    let server = TestServer::new();
    for index in 1..=3u32 {
        server.append("INBOX", &message(index));
    }
    let mut client = server.connect().await;
    client.login().await;
    select_inbox(&mut client).await;
    client
        .command("a1", "STORE 2 +FLAGS (Work)")
        .await
        .assert_tagged("a1 OK");

    let keyword = client.command("a2", "SEARCH KEYWORD Work").await;
    assert_eq!(keyword.text(), "* SEARCH 2", "{keyword:?}");
    let unkeyword = client.command("a3", "SEARCH UNKEYWORD Work").await;
    assert_eq!(unkeyword.text(), "* SEARCH 1 3", "{unkeyword:?}");
    let uid = client.command("a4", "UID SEARCH KEYWORD work").await;
    assert_eq!(uid.text(), "* SEARCH 2", "KEYWORD 大小写不敏感: {uid:?}");
}

#[tokio::test]
async fn uid_store_keyword_includes_uid() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    select_inbox(&mut client).await;
    let output = client.command("a1", "UID STORE 1 +FLAGS (Tag)").await;
    output.assert_tagged("a1 OK");
    assert!(output.text().contains("UID 1"), "{output:?}");
    assert!(output.text().contains("Tag"), "{output:?}");
}

#[tokio::test]
async fn overlong_keyword_is_rejected_with_cannot() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    select_inbox(&mut client).await;
    let long = "k".repeat(80);
    let output = client
        .command("a1", &format!("STORE 1 +FLAGS ({long})"))
        .await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[CANNOT]"), "{output:?}");
}

#[tokio::test]
async fn copy_and_move_preserve_keywords() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    select_inbox(&mut client).await;
    client
        .command("a1", "STORE 1 +FLAGS (Portable)")
        .await
        .assert_tagged("a1 OK");

    client
        .command("a2", "COPY 1 Archive")
        .await
        .assert_tagged("a2 OK");
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a3", "SELECT Archive")
        .await
        .assert_tagged("a3 OK");
    let copied = client.command("a4", "FETCH 1 FLAGS").await;
    assert!(copied.text().contains("Portable"), "{copied:?}");

    // MOVE 到 Trash：源删除、目标仍带 keyword。
    client
        .command("a5", "SELECT INBOX")
        .await
        .assert_tagged("a5 OK");
    client
        .command("a6", "MOVE 1 Trash")
        .await
        .assert_tagged("a6 OK");
    let moved = client.command("a7", "SELECT Trash").await;
    moved.assert_tagged("a7 OK");
    let fetch = client.command("a8", "FETCH 1 FLAGS").await;
    assert!(fetch.text().contains("Portable"), "{fetch:?}");
}

#[tokio::test]
async fn keywords_survive_reconnect() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    select_inbox(&mut client).await;
    client
        .command("a1", "STORE 1 +FLAGS (Durable)")
        .await
        .assert_tagged("a1 OK");
    drop(client);

    let mut client = server.connect().await;
    client.login().await;
    select_inbox(&mut client).await;
    let fetch = client.command("a2", "FETCH 1 FLAGS").await;
    assert!(fetch.text().contains("Durable"), "{fetch:?}");
}
