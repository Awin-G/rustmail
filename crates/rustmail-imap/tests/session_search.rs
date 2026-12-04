//! `SEARCH`（基础键 + `UID` + `CHARSET`，`imap-core.md` §9）。

mod support;

use support::TestServer;

const ONE: &[u8] = b"From: Alice <alice@example.com>\r\nSubject: hello\r\n\r\nalpha\r\n";
const TWO: &[u8] = b"From: Bob <bob@example.com>\r\nSubject: world\r\nX-Foo: bar\r\n\r\nbeta\r\n";
const THREE: &[u8] = b"From: Carol <carol@example.com>\r\nSubject: hello\r\n\r\ngamma needle\r\n";

async fn fixture() -> (TestServer, support::DuplexClient) {
    let server = TestServer::new();
    server.append("INBOX", ONE);
    server.append("INBOX", TWO);
    server.append("INBOX", THREE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    (server, client)
}

fn search_line(output: &support::Output) -> String {
    output
        .lines
        .iter()
        .find(|line| line.starts_with("* SEARCH"))
        .expect("SEARCH 应答")
        .clone()
}

#[tokio::test]
async fn search_all_returns_every_sequence() {
    let (_server, mut client) = fixture().await;
    let output = client.command("a1", "SEARCH ALL").await;
    output.assert_tagged("a1 OK");
    assert_eq!(search_line(&output), "* SEARCH 1 2 3");
}

#[tokio::test]
async fn search_unseen_after_store_seen() {
    let (_server, mut client) = fixture().await;
    client.command("a1", "STORE 2 +FLAGS (\\Seen)").await;
    let output = client.command("a2", "SEARCH UNSEEN").await;
    assert_eq!(search_line(&output), "* SEARCH 1 3");
}

#[tokio::test]
async fn search_flagged() {
    let (_server, mut client) = fixture().await;
    client.command("a1", "STORE 1 +FLAGS (\\Flagged)").await;
    let output = client.command("a2", "SEARCH FLAGGED").await;
    assert_eq!(search_line(&output), "* SEARCH 1");
    assert_eq!(
        search_line(&client.command("a3", "SEARCH UNFLAGGED").await),
        "* SEARCH 2 3"
    );
}

#[tokio::test]
async fn search_or_and_not() {
    let (_server, mut client) = fixture().await;
    client.command("a1", "STORE 2 +FLAGS (\\Seen)").await;
    client.command("a2", "STORE 3 +FLAGS (\\Deleted)").await;
    assert_eq!(
        search_line(&client.command("a3", "SEARCH OR (SEEN) (DELETED)").await),
        "* SEARCH 2 3"
    );
    assert_eq!(
        search_line(&client.command("a4", "SEARCH NOT SEEN").await),
        "* SEARCH 1 3"
    );
    assert_eq!(
        search_line(&client.command("a5", "SEARCH (UNSEEN UNDELETED)").await),
        "* SEARCH 1"
    );
}

#[tokio::test]
async fn search_uid_returns_uids() {
    let (_server, mut client) = fixture().await;
    // 删一封让 seqno 与 UID 分离。
    client.command("a1", "STORE 1 +FLAGS (\\Deleted)").await;
    client.command("a2", "EXPUNGE").await;
    let output = client.command("a3", "UID SEARCH ALL").await;
    output.assert_tagged("a3 OK");
    assert_eq!(search_line(&output), "* SEARCH 2 3");
}

#[tokio::test]
async fn search_header_exists_with_empty_string() {
    let (_server, mut client) = fixture().await;
    let output = client.command("a1", "SEARCH HEADER X-Foo \"\"").await;
    assert_eq!(search_line(&output), "* SEARCH 2");
}

#[tokio::test]
async fn search_header_value_and_subject() {
    let (_server, mut client) = fixture().await;
    let output = client.command("a1", "SEARCH SUBJECT \"hell\"").await;
    assert_eq!(search_line(&output), "* SEARCH 1 3");
    let output = client.command("a2", "SEARCH FROM \"bob\"").await;
    assert_eq!(search_line(&output), "* SEARCH 2");
}

#[tokio::test]
async fn search_size_range() {
    let (_server, mut client) = fixture().await;
    let output = client.command("a1", "SEARCH LARGER 40").await;
    output.assert_tagged("a1 OK");
    assert_eq!(search_line(&output), "* SEARCH 1 2 3");
    let output = client.command("a2", "SEARCH SMALLER 60").await;
    assert_eq!(search_line(&output), "* SEARCH 1", "第一封是最小的");
}

#[tokio::test]
async fn search_text_scans_body() {
    let (_server, mut client) = fixture().await;
    let output = client.command("a1", "SEARCH TEXT \"needle\"").await;
    assert_eq!(search_line(&output), "* SEARCH 3");
    let output = client.command("a2", "SEARCH BODY \"beta\"").await;
    assert_eq!(search_line(&output), "* SEARCH 2");
}

#[tokio::test]
async fn search_sequence_set_key() {
    let (_server, mut client) = fixture().await;
    let output = client.command("a1", "SEARCH 2:3").await;
    assert_eq!(search_line(&output), "* SEARCH 2 3");
    let output = client.command("a2", "SEARCH UID 2").await;
    assert_eq!(search_line(&output), "* SEARCH 2");
}

#[tokio::test]
async fn search_charset_utf8_is_accepted() {
    let (_server, mut client) = fixture().await;
    let output = client
        .command("a1", "SEARCH CHARSET UTF-8 SUBJECT \"hello\"")
        .await;
    output.assert_tagged("a1 OK");
    assert_eq!(search_line(&output), "* SEARCH 1 3");
}

#[tokio::test]
async fn search_unsupported_charset_returns_badcharset() {
    let (_server, mut client) = fixture().await;
    let output = client
        .command("a1", "SEARCH CHARSET KOI8-R TEXT \"x\"")
        .await;
    output.assert_tagged("a1 NO");
    assert!(
        output.tagged.contains("[BADCHARSET (US-ASCII UTF-8)]"),
        "{output:?}"
    );
}

#[tokio::test]
async fn search_empty_result_still_sends_empty_search_line() {
    let (_server, mut client) = fixture().await;
    let output = client
        .command("a1", "SEARCH SUBJECT \"nothing-matches\"")
        .await;
    output.assert_tagged("a1 OK");
    assert_eq!(search_line(&output), "* SEARCH");
}

#[tokio::test]
async fn search_does_not_change_flags_or_state() {
    let (_server, mut client) = fixture().await;
    client.command("a1", "SEARCH ALL").await;
    let select = client.command("a2", "SELECT INBOX").await;
    select.assert_tagged("a2 OK");
    let flags = client.command("a3", "FETCH 1:* FLAGS").await;
    assert!(
        !flags.text().contains("\\Seen"),
        "SEARCH 不得置 \\Seen: {flags:?}"
    );
}

#[tokio::test]
async fn search_scan_budget_returns_no_limit() {
    use rustmail_imap::session::ServerConfig;
    let server = TestServer::with_config(ServerConfig {
        search_scan_bytes: 8,
        ..ServerConfig::default()
    });
    let mut message = b"Subject: big\r\n\r\n".to_vec();
    message.extend(std::iter::repeat_n(b'z', 1024));
    server.append("INBOX", &message);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "SEARCH TEXT \"zzzz\"").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[LIMIT]"), "{output:?}");
}

#[tokio::test]
async fn search_intervaldate_keys() {
    use rustmail_store::Flags;
    let server = TestServer::new();
    let old = rustmail_imap::datetime::unix_from_parts(1994, 2, 1, 12, 0, 0, 0);
    let new = rustmail_imap::datetime::unix_from_parts(2026, 12, 1, 12, 0, 0, 0);
    let store = server.store();
    store
        .append_with(
            "INBOX",
            b"Subject: old\r\n\r\nold\r\n",
            Flags::empty(),
            old,
            None,
        )
        .expect("旧邮件");
    store
        .append_with(
            "INBOX",
            b"Subject: new\r\n\r\nnew\r\n",
            Flags::empty(),
            new,
            None,
        )
        .expect("新邮件");
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    assert_eq!(
        search_line(&client.command("a1", "SEARCH BEFORE 1-Jan-2000").await),
        "* SEARCH 1"
    );
    assert_eq!(
        search_line(&client.command("a2", "SEARCH SINCE 1-Jan-2000").await),
        "* SEARCH 2"
    );
    assert_eq!(
        search_line(&client.command("a3", "SEARCH ON 1-Feb-1994").await),
        "* SEARCH 1"
    );
}
