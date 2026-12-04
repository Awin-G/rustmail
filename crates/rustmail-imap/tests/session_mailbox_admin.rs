//! `DELETE` / `RENAME` 协议级验收（`RFC 3501 §6.3.4`、§6.3.5、`imap-core.md` §7.8）。

mod support;

use support::TestServer;

fn message(index: u32) -> Vec<u8> {
    format!("Subject: msg-{index}\r\n\r\nbody {index}\r\n").into_bytes()
}

#[tokio::test]
async fn delete_mailbox_removes_it_from_list() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "CREATE Work")
        .await
        .assert_tagged("a1 OK");
    client
        .command("a2", "DELETE Work")
        .await
        .assert_tagged("a2 OK");
    let listing = client.command("a3", "LIST \"\" \"*\"").await;
    assert!(!listing.text().contains("Work"), "{listing:?}");
}

#[tokio::test]
async fn delete_inbox_returns_cannot() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "DELETE INBOX").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[CANNOT]"), "{output:?}");
}

#[tokio::test]
async fn delete_nonexistent_returns_nonexistent() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "DELETE \"missing\"").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[NONEXISTENT]"), "{output:?}");
}

#[tokio::test]
async fn delete_parent_with_children_returns_cannot() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "CREATE a")
        .await
        .assert_tagged("a1 OK");
    client
        .command("a2", "CREATE a/b")
        .await
        .assert_tagged("a2 OK");
    let output = client.command("a3", "DELETE a").await;
    output.assert_tagged("a3 NO");
    assert!(output.tagged.contains("[CANNOT]"), "{output:?}");
    // 子邮箱必须还在。
    let listing = client.command("a4", "LIST \"\" \"a/*\"").await;
    assert!(listing.text().contains("a/b"), "{listing:?}");
}

#[tokio::test]
async fn delete_selected_mailbox_returns_cannot() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "CREATE Work")
        .await
        .assert_tagged("a1 OK");
    client
        .command("a2", "SELECT Work")
        .await
        .assert_tagged("a2 OK");
    let output = client.command("a3", "DELETE Work").await;
    output.assert_tagged("a3 NO");
    assert!(output.tagged.contains("[CANNOT]"), "{output:?}");
}

#[tokio::test]
async fn rename_preserves_messages_flags_and_uidvalidity() {
    let server = TestServer::new();
    server.store().create_mailbox("Old", None).expect("建邮箱");
    for index in 1..=3 {
        server.store().append("Old", &message(index)).expect("投递");
    }
    let stored = server
        .store()
        .set_flags("Old", 2, rustmail_store::Flags::SEEN);
    assert!(stored.is_ok());
    let mut client = server.connect().await;
    client.login().await;
    let before = client
        .command("a1", "STATUS Old (UIDVALIDITY MESSAGES)")
        .await;
    assert!(before.text().contains("MESSAGES 3"), "{before:?}");
    client
        .command("a2", "RENAME Old New")
        .await
        .assert_tagged("a2 OK");
    let after = client
        .command("a3", "STATUS New (UIDVALIDITY MESSAGES)")
        .await;
    assert!(after.text().contains("MESSAGES 3"), "{after:?}");
    // UIDVALIDITY 必须保留：RENAME 只是改名字。
    let before_validity = before
        .text()
        .split("UIDVALIDITY ")
        .nth(1)
        .and_then(|tail| tail.split([')', ' ']).next())
        .map(str::to_string);
    let after_validity = after
        .text()
        .split("UIDVALIDITY ")
        .nth(1)
        .and_then(|tail| tail.split([')', ' ']).next())
        .map(str::to_string);
    assert_eq!(before_validity, after_validity);
    // 旧名字消失。
    let listing = client.command("a4", "LIST \"\" \"*\"").await;
    assert!(!listing.text().contains("\"Old\""), "{listing:?}");
    // 消息与 flags 都还在。
    client
        .command("a5", "SELECT New")
        .await
        .assert_tagged("a5 OK");
    let fetch = client.command("a6", "FETCH 2 (UID FLAGS)").await;
    assert!(fetch.text().contains("UID 2"), "{fetch:?}");
    assert!(fetch.text().contains("\\Seen"), "{fetch:?}");
}

#[tokio::test]
async fn rename_to_existing_returns_alreadyexists() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "CREATE One")
        .await
        .assert_tagged("a1 OK");
    client
        .command("a2", "CREATE Two")
        .await
        .assert_tagged("a2 OK");
    let output = client.command("a3", "RENAME One Two").await;
    output.assert_tagged("a3 NO");
    assert!(output.tagged.contains("[ALREADYEXISTS]"), "{output:?}");
}

#[tokio::test]
async fn rename_nonexistent_returns_nonexistent() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "RENAME \"missing\" other").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[NONEXISTENT]"), "{output:?}");
}

#[tokio::test]
async fn rename_descendant_subtree() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "CREATE a")
        .await
        .assert_tagged("a1 OK");
    client
        .command("a2", "CREATE a/b")
        .await
        .assert_tagged("a2 OK");
    client
        .command("a3", "RENAME a zap")
        .await
        .assert_tagged("a3 OK");
    let listing = client.command("a4", "LIST \"\" \"zap/*\"").await;
    assert!(listing.text().contains("zap/b"), "{listing:?}");
    let old = client.command("a5", "LIST \"\" \"a/*\"").await;
    assert!(!old.text().contains("a/b"), "{old:?}");
}

#[tokio::test]
async fn rename_inbox_moves_messages_and_keeps_inbox() {
    let server = TestServer::new();
    for index in 1..=2 {
        server.append("INBOX", &message(index));
    }
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "SELECT INBOX")
        .await
        .assert_tagged("a1 OK");
    let renamed = client.command("a2", "RENAME INBOX Saved").await;
    // 当前选中 INBOX 时，命令结束前必须把旧的 seqno 映射清掉（EXPUNGE/VANISHED）。
    assert!(
        renamed.text().contains("EXPUNGE") || renamed.text().contains("VANISHED"),
        "{renamed:?}"
    );
    renamed.assert_tagged("a2 OK");
    let exists = client.command("a3", "NOOP").await;
    assert!(!exists.text().contains("EXISTS"), "{exists:?}");

    // INBOX 仍然存在且为空。
    let inbox = client.command("a4", "SELECT INBOX").await;
    inbox.assert_tagged("a4 OK");
    assert!(
        inbox.lines.iter().any(|line| line == "* 0 EXISTS"),
        "{inbox:?}"
    );
    // 目标邮箱拿到 2 封邮件。
    let saved = client.command("a5", "SELECT Saved").await;
    saved.assert_tagged("a5 OK");
    assert!(
        saved.lines.iter().any(|line| line == "* 2 EXISTS"),
        "{saved:?}"
    );
    // INBOX 继续可用，UID 不回退。
    let appended = server.append("INBOX", &message(9));
    assert!(appended > 2, "INBOX 的 uidnext 不能回退");
}

#[tokio::test]
async fn rename_inbox_to_existing_returns_alreadyexists() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "RENAME INBOX Sent").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[ALREADYEXISTS]"), "{output:?}");
}

#[tokio::test]
async fn rename_selected_mailbox_updates_session_state() {
    let server = TestServer::new();
    server.store().create_mailbox("Old", None).expect("建邮箱");
    server.append("Old", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "SELECT Old")
        .await
        .assert_tagged("a1 OK");
    client
        .command("a2", "RENAME Old New")
        .await
        .assert_tagged("a2 OK");
    // 选中状态必须已经指向新名字，FETCH 仍然可用。
    let fetch = client.command("a3", "FETCH 1 UID").await;
    fetch.assert_tagged("a3 OK");
    assert!(fetch.text().contains("* 1 FETCH (UID 1)"), "{fetch:?}");
    let status = client.command("a4", "STATUS New (MESSAGES)").await;
    assert!(status.text().contains("MESSAGES 1"), "{status:?}");
}

#[tokio::test]
async fn delete_then_recreate_changes_uidvalidity() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "CREATE Work")
        .await
        .assert_tagged("a1 OK");
    let first = client.command("a2", "STATUS Work (UIDVALIDITY)").await;
    client
        .command("a3", "DELETE Work")
        .await
        .assert_tagged("a3 OK");
    client
        .command("a4", "CREATE Work")
        .await
        .assert_tagged("a4 OK");
    let second = client.command("a5", "STATUS Work (UIDVALIDITY)").await;
    let value = |output: &support::Output| -> u32 {
        output
            .text()
            .split("UIDVALIDITY ")
            .nth(1)
            .and_then(|tail| tail.split([')', ' ']).next())
            .and_then(|number| number.parse().ok())
            .unwrap_or(0)
    };
    assert!(value(&first) > 0, "{first:?}");
    assert!(value(&second) > value(&first), "{second:?} vs {first:?}");
}
