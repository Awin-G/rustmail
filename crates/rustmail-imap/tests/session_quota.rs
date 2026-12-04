//! `QUOTA` 协议级验收（`RFC 9208`；`imap-extensions.md` §2.6.3）。

mod support;

use support::TestServer;

fn message(index: u32, size: usize) -> Vec<u8> {
    format!("Subject: quota-{index}\r\n\r\n{}\r\n", "x".repeat(size)).into_bytes()
}

fn quota_numbers(output: &support::Output) -> (u64, u64) {
    let line = output
        .lines
        .iter()
        .find(|line| line.starts_with("* QUOTA "))
        .expect("QUOTA 应答");
    let numbers: Vec<u64> = line
        .split(['(', ')', ' '])
        .filter_map(|part| part.parse().ok())
        .collect();
    (numbers[0], numbers[1])
}

#[tokio::test]
async fn capabilities_advertise_quota_and_consistency() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let greeting = client.greeting.clone();
    for expected in [
        "QUOTA=RES-STORAGE",
        "CONDSTORE",
        "QRESYNC",
        "SORT",
        "THREAD=REFERENCES",
        "THREAD=ORDEREDSUBJECT",
    ] {
        assert!(
            greeting.contains(expected),
            "能力串缺少 {expected}: {greeting}"
        );
    }
    // 宣告的扩展命令必须真的可用（不许宣告未实现）。
    client.login().await;
    let quota = client.command("a1", "GETQUOTA \"\"").await;
    quota.assert_tagged("a1 OK");
}

#[tokio::test]
async fn getquotaroot_reports_usage_and_limit() {
    let server = TestServer::new();
    let payload = message(1, 100);
    server.append("INBOX", &payload);
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "GETQUOTAROOT INBOX").await;
    output.assert_tagged("a1 OK");
    assert!(
        output
            .lines
            .iter()
            .any(|line| line == "* QUOTAROOT \"INBOX\" \"\""),
        "{output:?}"
    );
    let (usage, limit) = quota_numbers(&output);
    assert_eq!(usage, payload.len() as u64);
    assert_eq!(limit, 1024 * 1024 * 1024, "默认配额 1 GiB");
}

#[tokio::test]
async fn getquotaroot_missing_mailbox_returns_nonexistent() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "GETQUOTAROOT \"missing\"").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[NONEXISTENT]"), "{output:?}");
}

#[tokio::test]
async fn getquota_and_unknown_root() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "GETQUOTA \"\"").await;
    output.assert_tagged("a1 OK");
    let (usage, limit) = quota_numbers(&output);
    assert_eq!(usage, 0);
    assert!(limit > 0);
    let unknown = client.command("a2", "GETQUOTA other").await;
    unknown.assert_tagged("a2 NO");
    assert!(unknown.tagged.contains("[CANNOT]"), "{unknown:?}");
}

#[tokio::test]
async fn setquota_updates_limit() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "SETQUOTA \"\" (STORAGE 4096)").await;
    output.assert_tagged("a1 OK");
    assert_eq!(quota_numbers(&output).1, 4096);
    let readback = client.command("a2", "GETQUOTA \"\"").await;
    assert_eq!(quota_numbers(&readback).1, 4096);
}

#[tokio::test]
async fn setquota_rejects_unknown_resource_and_root() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let resource = client.command("a1", "SETQUOTA \"\" (MESSAGES 10)").await;
    resource.assert_tagged("a1 NO");
    assert!(resource.tagged.contains("[CANNOT]"), "{resource:?}");
    let root = client.command("a2", "SETQUOTA other (STORAGE 10)").await;
    root.assert_tagged("a2 NO");
    assert!(root.tagged.contains("[CANNOT]"), "{root:?}");
}

#[tokio::test]
async fn append_over_quota_returns_overquota() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "SETQUOTA \"\" (STORAGE 100)")
        .await
        .assert_tagged("a1 OK");
    let payload = message(1, 500);
    client
        .send_raw(format!("a2 APPEND INBOX {{{}}}\r\n", payload.len()).as_bytes())
        .await;
    assert!(client.read_line().await.starts_with("+ "));
    client.send_raw(&payload).await;
    client.send_raw(b"\r\n").await;
    let output = client.read_until_tagged("a2").await;
    output.assert_tagged("a2 NO");
    assert!(output.tagged.contains("[OVERQUOTA]"), "{output:?}");
    // 被拒绝的字面量不能落盘。
    let select = client.command("a3", "SELECT INBOX").await;
    assert!(
        select.lines.iter().any(|line| line == "* 0 EXISTS"),
        "{select:?}"
    );
}

#[tokio::test]
async fn quota_usage_drops_after_expunge() {
    let server = TestServer::new();
    let payload = message(1, 50);
    server.append("INBOX", &payload);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let before = client.command("a1", "GETQUOTA \"\"").await;
    assert_eq!(quota_numbers(&before).0, payload.len() as u64);

    client
        .command("a2", "STORE 1 +FLAGS (\\Deleted)")
        .await
        .assert_tagged("a2 OK");
    client.command("a3", "EXPUNGE").await.assert_tagged("a3 OK");
    let after = client.command("a4", "GETQUOTA \"\"").await;
    assert_eq!(quota_numbers(&after).0, 0, "{after:?}");
}
