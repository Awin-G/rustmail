//! ENVELOPE / BODYSTRUCTURE 摘要缓存的行为验收：第二次 FETCH 不再读文件。
//!
//! 验证方式：第一次 FETCH 把渲染结果写进索引后，直接删掉 Maildir 文件；
//! 命中缓存的 FETCH 仍然成功，而需要正文的 `BODY[]` 必须失败。

mod support;

use support::TestServer;

const RAW: &[u8] = b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: cached\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\nMessage-ID: <cached@example>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello cache\r\n";

fn highest_modseq(output: &support::Output) -> u64 {
    output
        .text()
        .split("HIGHESTMODSEQ ")
        .nth(1)
        .and_then(|tail| tail.split([']', ')']).next())
        .and_then(|number| number.trim().parse().ok())
        .unwrap_or_else(|| panic!("HIGHESTMODSEQ: {output:?}"))
}

fn remove_message_file(server: &TestServer, mailbox: &str, uid: u32) {
    let store = server.store();
    let path = store
        .message_path(mailbox, uid)
        .expect("查询路径")
        .expect("邮件文件存在");
    std::fs::remove_file(&path).expect("删除邮件文件");
}

#[tokio::test]
async fn envelope_cache_survives_missing_file() {
    let server = TestServer::new();
    server.append("INBOX", RAW);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");

    let first = client.command("a1", "FETCH 1 ENVELOPE").await;
    first.assert_tagged("a1 OK");
    assert!(first.text().contains("ENVELOPE ("), "{first:?}");

    remove_message_file(&server, "INBOX", 1);

    // 只有 ENVELOPE 请求命中缓存，不需要文件。
    let second = client.command("a2", "FETCH 1 ENVELOPE").await;
    second.assert_tagged("a2 OK");
    assert_eq!(first.text(), second.text(), "缓存必须与现场渲染一致");
    // 正文仍需读盘 → 明确失败（证明缓存不是"整封邮件缓存"）。
    let body = client.command("a3", "FETCH 1 BODY.PEEK[]").await;
    body.assert_tagged("a3 NO");
    assert!(body.tagged.contains("[NONEXISTENT]"), "{body:?}");
}

#[tokio::test]
async fn bodystructure_cache_survives_missing_file() {
    let server = TestServer::new();
    server.append("INBOX", RAW);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let first = client.command("a1", "FETCH 1 BODYSTRUCTURE").await;
    first.assert_tagged("a1 OK");
    assert!(first.text().contains("BODYSTRUCTURE ("), "{first:?}");

    remove_message_file(&server, "INBOX", 1);
    let second = client.command("a2", "FETCH 1 BODYSTRUCTURE").await;
    second.assert_tagged("a2 OK");
    assert_eq!(first.text(), second.text(), "{second:?}");
}

#[tokio::test]
async fn body_and_bodystructure_use_separate_cache_slots() {
    let server = TestServer::new();
    server.append("INBOX", RAW);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    // 只缓存非扩展 BODY。
    client
        .command("a1", "FETCH 1 BODY")
        .await
        .assert_tagged("a1 OK");
    remove_message_file(&server, "INBOX", 1);
    let body = client.command("a2", "FETCH 1 BODY").await;
    body.assert_tagged("a2 OK");
    let structure = client.command("a3", "FETCH 1 BODYSTRUCTURE").await;
    structure.assert_tagged("a3 NO");
    assert!(structure.tagged.contains("[NONEXISTENT]"), "{structure:?}");
}

#[tokio::test]
async fn envelope_cache_hit_does_not_change_modseq() {
    let server = TestServer::new();
    server.append("INBOX", RAW);
    let mut client = server.connect().await;
    client.login().await;
    let select = client.command("s1", "SELECT INBOX").await;
    let before = highest_modseq(&select);
    client
        .command("a1", "FETCH 1 (ENVELOPE MODSEQ)")
        .await
        .assert_tagged("a1 OK");
    let fetch = client.command("a2", "FETCH 1 (ENVELOPE MODSEQ)").await;
    assert!(fetch.text().contains("MODSEQ ("), "{fetch:?}");
    let status = client.command("a3", "STATUS INBOX (HIGHESTMODSEQ)").await;
    assert_eq!(highest_modseq(&status), before, "写缓存不得推进 modseq");
}
