//! 邮箱管理：`SELECT`/`EXAMINE`/`STATUS`/`LIST`/`LSUB`/`CREATE`/`SUBSCRIBE`（`imap-core.md` §7.7–§7.11）。

mod support;

use rustmail_imap::utf7;
use support::TestServer;

#[tokio::test]
async fn select_emits_required_untagged_in_order() {
    let server = TestServer::new();
    server.append("INBOX", b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "SELECT INBOX").await;
    output.assert_tagged("a1 OK [READ-WRITE]");

    let expected_prefixes = [
        "* FLAGS (",
        "* 1 EXISTS",
        "* 1 RECENT",
        "* OK [UNSEEN ",
        "* OK [PERMANENTFLAGS ",
        "* OK [UIDNEXT ",
        "* OK [UIDVALIDITY ",
    ];
    for (index, prefix) in expected_prefixes.iter().enumerate() {
        let line = output.lines.get(index).expect("缺少 untagged 应答");
        assert!(
            line.starts_with(prefix),
            "第 {index} 行应为 {prefix:?}，实际 {line:?}"
        );
    }
}

#[tokio::test]
async fn examine_is_read_only_and_rejects_writes() {
    let server = TestServer::new();
    server.append("INBOX", b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    let select = client.command("a1", "EXAMINE INBOX").await;
    select.assert_tagged("a1 OK [READ-ONLY]");

    let store = client.command("a2", "STORE 1 +FLAGS (\\Deleted)").await;
    store.assert_tagged("a2 NO");
    assert!(store.tagged.contains("[READ-ONLY]"), "{store:?}");

    let expunge = client.command("a3", "EXPUNGE").await;
    expunge.assert_tagged("a3 NO");
}

#[tokio::test]
async fn select_nonexistent_falls_back_to_authenticated() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let failed = client.command("a1", "SELECT \"missing\"").await;
    failed.assert_tagged("a1 NO");
    assert!(failed.tagged.contains("[NONEXISTENT]"), "{failed:?}");

    // 失败后必须停留在 Authenticated：FETCH 不可用，SELECT 仍可用（§3.2 S3）。
    client
        .command("a2", "FETCH 1 FLAGS")
        .await
        .assert_tagged("a2 BAD");
    client
        .command("a3", "SELECT INBOX")
        .await
        .assert_tagged("a3 OK");
}

#[tokio::test]
async fn select_inbox_is_case_insensitive() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "SELECT inbox")
        .await
        .assert_tagged("a1 OK");
}

#[tokio::test]
async fn status_reports_requested_items() {
    let server = TestServer::new();
    server.append("INBOX", b"Subject: one\r\n\r\nbody\r\n");
    server.append("INBOX", b"Subject: two\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    let output = client
        .command(
            "a1",
            "STATUS INBOX (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN)",
        )
        .await;
    output.assert_tagged("a1 OK");
    let line = output
        .lines
        .iter()
        .find(|line| line.starts_with("* STATUS "))
        .expect("STATUS 应答");
    assert!(line.contains("MESSAGES 2"), "{line}");
    assert!(line.contains("RECENT 2"), "{line}");
    assert!(line.contains("UNSEEN 2"), "{line}");
    assert!(line.contains("UIDNEXT 3"), "{line}");
    assert!(line.contains("UIDVALIDITY "), "{line}");
}

#[tokio::test]
async fn status_empty_item_list_is_valid() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "STATUS INBOX ()").await;
    output.assert_tagged("a1 OK");
    assert!(
        output
            .lines
            .iter()
            .any(|line| line == "* STATUS \"INBOX\" ()"),
        "{output:?}"
    );
}

#[tokio::test]
async fn status_nonexistent_returns_no() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "STATUS missing (MESSAGES)").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[NONEXISTENT]"), "{output:?}");
}

#[tokio::test]
async fn list_empty_pattern_probes_delimiter() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "LIST \"\" \"\"").await;
    output.assert_tagged("a1 OK");
    assert!(
        output
            .lines
            .iter()
            .any(|line| line == "* LIST (\\Noselect) \"/\" \"\""),
        "{output:?}"
    );
}

#[tokio::test]
async fn list_wildcards_distinguish_percent_and_star() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "CREATE top")
        .await
        .assert_tagged("a1 OK");
    client
        .command("a2", "CREATE top/child")
        .await
        .assert_tagged("a2 OK");

    let top_only = client.command("a3", "LIST \"\" \"%\"").await;
    top_only.assert_tagged("a3 OK");
    let names = top_only.text();
    assert!(names.contains("\"top\""), "{names}");
    assert!(!names.contains("top/child"), "% 只匹配一层: {names}");

    let recursive = client.command("a4", "LIST \"\" \"*\"").await;
    recursive.assert_tagged("a4 OK");
    let names = recursive.text();
    assert!(names.contains("\"top\""), "{names}");
    assert!(names.contains("\"top/child\""), "{names}");
    // CHILDREN 能力：父级带 \HasChildren，子级带 \HasNoChildren。
    assert!(
        names
            .lines()
            .any(|line| line.contains("\\HasChildren") && line.contains("\"top\"")),
        "{names}"
    );
}

#[tokio::test]
async fn create_existing_returns_alreadyexists() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "CREATE dup")
        .await
        .assert_tagged("a1 OK");
    let output = client.command("a2", "CREATE dup").await;
    output.assert_tagged("a2 NO");
    assert!(output.tagged.contains("[ALREADYEXISTS]"), "{output:?}");
}

#[tokio::test]
async fn subscribe_nonexistent_succeeds_and_lsub_lists_it() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "SUBSCRIBE future/box")
        .await
        .assert_tagged("a1 OK");
    let lsub = client.command("a2", "LSUB \"\" \"*\"").await;
    lsub.assert_tagged("a2 OK");
    assert!(lsub.text().contains("\"future/box\""), "{lsub:?}");
    let listing = client.command("a3", "LIST \"\" \"*\"").await;
    assert!(
        !listing.text().contains("future/box"),
        "未创建的订阅不能出现在 LIST: {listing:?}"
    );
    client
        .command("a4", "UNSUBSCRIBE future/box")
        .await
        .assert_tagged("a4 OK");
    let lsub = client.command("a5", "LSUB \"\" \"*\"").await;
    assert!(!lsub.text().contains("future/box"), "{lsub:?}");
}

#[tokio::test]
async fn unicode_mailbox_roundtrips_through_modified_utf7() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let encoded = String::from_utf8(utf7::encode("测试/收件箱")).expect("ASCII");
    client
        .command("a1", &format!("CREATE \"{encoded}\""))
        .await
        .assert_tagged("a1 OK");
    let listing = client.command("a2", "LIST \"\" \"*\"").await;
    assert!(
        listing.text().contains(&format!("\"{encoded}\"")),
        "LIST 必须回显 modified UTF-7 原名: {listing:?}"
    );
    client
        .command("a3", &format!("SELECT \"{encoded}\""))
        .await
        .assert_tagged("a3 OK");
}

#[tokio::test]
async fn rename_then_delete_mailbox_roundtrip() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "CREATE doomed")
        .await
        .assert_tagged("a1 OK");
    client
        .command("a2", "RENAME doomed alive")
        .await
        .assert_tagged("a2 OK");
    let listing = client.command("a3", "LIST \"\" \"*\"").await;
    assert!(listing.text().contains("alive"), "{listing:?}");
    assert!(!listing.text().contains("doomed"), "{listing:?}");
    client
        .command("a4", "DELETE alive")
        .await
        .assert_tagged("a4 OK");
    let listing = client.command("a5", "LIST \"\" \"*\"").await;
    assert!(!listing.text().contains("alive"), "{listing:?}");
}

#[tokio::test]
async fn path_traversal_mailbox_name_is_rejected() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "CREATE \"../../etc\"").await;
    output.assert_tagged("a1 NO");
    // 文件系统不应出现任何东西（用 LIST 验证邮箱表未变化）。
    let listing = client.command("a2", "LIST \"\" \"*\"").await;
    assert!(!listing.text().contains(".."), "{listing:?}");
}
