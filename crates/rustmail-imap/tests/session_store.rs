//! 写路径：`STORE`/`EXPUNGE`/`UID EXPUNGE`/`CLOSE`/`UNSELECT`/`LOGOUT` 的 seqno 语义
//! （`imap-core.md` §6、§7.14–§7.18）。

mod support;

use support::TestServer;

fn message(index: u32) -> Vec<u8> {
    format!("Subject: msg-{index}\r\n\r\nbody {index}\r\n").into_bytes()
}

#[tokio::test]
async fn store_add_and_remove_flags_roundtrip() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");

    let add = client.command("a1", "STORE 1 +FLAGS (\\Deleted)").await;
    add.assert_tagged("a1 OK");
    assert!(add.text().contains("\\Deleted"), "{add:?}");

    let remove = client.command("a2", "STORE 1 -FLAGS (\\Deleted)").await;
    remove.assert_tagged("a2 OK");
    assert!(!remove.text().contains("\\Deleted"), "{remove:?}");

    let flags = client.command("a3", "FETCH 1 FLAGS").await;
    assert!(!flags.text().contains("\\Deleted"), "{flags:?}");
}

#[tokio::test]
async fn store_silent_suppresses_untagged_fetch() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "STORE 1 +FLAGS.SILENT (\\Seen)").await;
    output.assert_tagged("a1 OK");
    assert!(output.lines.is_empty(), "{output:?}");
    let flags = client.command("a2", "FETCH 1 FLAGS").await;
    assert!(flags.text().contains("\\Seen"), "{flags:?}");
}

#[tokio::test]
async fn permanentflags_excludes_recent() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let select = client.command("s1", "SELECT INBOX").await;
    let permanent = select
        .lines
        .iter()
        .find(|line| line.contains("[PERMANENTFLAGS "))
        .expect("PERMANENTFLAGS");
    assert!(
        !permanent.contains("\\Recent"),
        "PERMANENTFLAGS 不得含 \\Recent: {permanent}"
    );
    // STORE 设置未知/会话态 flag 不报错（RFC 3501 §2.3.2 允许忽略）。
    server.append("INBOX", &message(1));
    client
        .command("a1", "STORE 1 +FLAGS (\\Recent)")
        .await
        .assert_tagged("a1 OK");
}

#[tokio::test]
async fn store_uid_mode_includes_uid() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "UID STORE 1 +FLAGS (\\Seen)").await;
    output.assert_tagged("a1 OK");
    assert!(output.text().contains("UID 1"), "{output:?}");
}

#[tokio::test]
async fn expunge_renumbers_remaining_messages() {
    let server = TestServer::new();
    for index in 1..=5 {
        server.append("INBOX", &message(index));
    }
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    client.command("a1", "STORE 2 +FLAGS (\\Deleted)").await;
    client.command("a2", "STORE 4 +FLAGS (\\Deleted)").await;
    let expunge = client.command("a3", "EXPUNGE").await;
    expunge.assert_tagged("a3 OK");
    let numbers: Vec<u32> = expunge
        .lines
        .iter()
        .filter_map(|line| {
            line.strip_prefix("* ")
                .and_then(|rest| rest.split(' ').next())
                .and_then(|number| number.parse().ok())
        })
        .collect();
    assert_eq!(numbers.len(), 2, "{expunge:?}");
    let mut sorted = numbers.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        vec![2, 4],
        "删除 2、4 后应回 2 与 4 对应的 seqno: {numbers:?}"
    );

    // 剩下的 UID 1/3/5 现在的 seqno 必须是 1/2/3。
    let fetch = client.command("a4", "FETCH 1:* (UID)").await;
    let text = fetch.text();
    assert!(text.contains("UID 1"), "{text}");
    assert!(text.contains("UID 3"), "{text}");
    assert!(text.contains("UID 5"), "{text}");
    assert!(text.contains("* 3 FETCH"), "{text}");
}

#[tokio::test]
async fn uid_expunge_only_deletes_selected_uid() {
    let server = TestServer::new();
    for index in 1..=3 {
        server.append("INBOX", &message(index));
    }
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    client
        .command("a1", "UID STORE 1:2 +FLAGS (\\Deleted)")
        .await;
    let expunge = client.command("a2", "UID EXPUNGE 1").await;
    expunge.assert_tagged("a2 OK");
    assert_eq!(expunge.lines.len(), 1, "{expunge:?}");
    // UID 2 仍是 \Deleted，UID 3 未受影响。
    let fetch = client.command("a3", "FETCH 1:* (UID FLAGS)").await;
    let text = fetch.text();
    assert!(text.contains("UID 2"), "{text}");
    assert!(text.contains("UID 3"), "{text}");
    assert!(!text.contains("UID 1 "), "{text}");
}

#[tokio::test]
async fn close_deletes_deleted_without_expunge_responses() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    server.append("INBOX", &message(2));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    client.command("a1", "STORE 1 +FLAGS (\\Deleted)").await;
    let close = client.command("a2", "CLOSE").await;
    close.assert_tagged("a2 OK");
    assert!(close.lines.is_empty(), "CLOSE 不得发 EXPUNGE: {close:?}");

    let select = client.command("s2", "SELECT INBOX").await;
    select.assert_tagged("s2 OK");
    assert!(
        select.lines.iter().any(|line| line == "* 1 EXISTS"),
        "CLOSE 后应只剩 1 封: {select:?}"
    );
}

#[tokio::test]
async fn unselect_keeps_deleted_messages() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    server.append("INBOX", &message(2));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    client.command("a1", "STORE 1 +FLAGS (\\Deleted)").await;
    client
        .command("a2", "UNSELECT")
        .await
        .assert_tagged("a2 OK");
    let select = client.command("s2", "SELECT INBOX").await;
    select.assert_tagged("s2 OK");
    assert!(
        select.lines.iter().any(|line| line == "* 2 EXISTS"),
        "{select:?}"
    );
    let flags = client.command("a3", "FETCH 1 FLAGS").await;
    assert!(flags.text().contains("\\Deleted"), "{flags:?}");
}

#[tokio::test]
async fn logout_does_not_expunge() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    client.command("a1", "STORE 1 +FLAGS (\\Deleted)").await;
    client.send_line("a2 LOGOUT").await;
    assert!(client.read_line().await.starts_with("* BYE"));
    assert!(client.read_line().await.starts_with("a2 OK"));

    let mut next = server.connect().await;
    next.login().await;
    let select = next.command("s1", "SELECT INBOX").await;
    assert!(
        select.lines.iter().any(|line| line == "* 1 EXISTS"),
        "LOGOUT 不得 expunge: {select:?}"
    );
}

#[tokio::test]
async fn store_out_of_range_is_ok() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "STORE 99 +FLAGS (\\Seen)").await;
    output.assert_tagged("a1 OK");
    assert!(output.lines.is_empty(), "{output:?}");
}

#[tokio::test]
async fn store_unchangedsince_returns_modified_code() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");

    // 条件宽松（modseq < 100）：修改成功，无 MODIFIED。
    let ok = client
        .command("a1", "STORE 1 +FLAGS (\\Seen) (UNCHANGEDSINCE 100)")
        .await;
    ok.assert_tagged("a1 OK");
    assert!(!ok.tagged.contains("MODIFIED"), "{ok:?}");
    assert!(ok.text().contains("\\Seen"), "{ok:?}");

    // 修改后 modseq > 1：条件失败，回 OK [MODIFIED 1]，且 flags 不变。
    let modified = client
        .command("a2", "STORE 1 +FLAGS (\\Flagged) (UNCHANGEDSINCE 1)")
        .await;
    modified.assert_tagged("a2 OK [MODIFIED 1]");
    let flags = client.command("a3", "FETCH 1 FLAGS").await;
    assert!(!flags.text().contains("\\Flagged"), "{flags:?}");
}
