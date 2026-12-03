//! CONDSTORE / QRESYNC 协议级验收（`RFC 7162 §3`；`imap-extensions.md` §2.4.1/§2.4.2）。
//!
//! 覆盖：`HIGHESTMODSEQ`、`MODSEQ` 数据项、`CHANGEDSINCE`、`UNCHANGEDSINCE` +
//! `[MODIFIED]`、`VANISHED (EARLIER)`、`VANISHED` 替代 `EXPUNGE`、`[CLOSED]`。

mod support;

use support::TestServer;

fn message(index: u32) -> Vec<u8> {
    format!("Subject: condstore-{index}\r\n\r\nbody {index}\r\n").into_bytes()
}

fn uidvalidity(output: &support::Output) -> u32 {
    output
        .text()
        .split("[UIDVALIDITY ")
        .nth(1)
        .and_then(|tail| tail.split(']').next())
        .and_then(|number| number.parse().ok())
        .expect("UIDVALIDITY")
}

fn highest_modseq(output: &support::Output) -> u64 {
    output
        .text()
        .split("[HIGHESTMODSEQ ")
        .nth(1)
        .and_then(|tail| tail.split(']').next())
        .and_then(|number| number.parse().ok())
        .expect("HIGHESTMODSEQ")
}

fn modseq_of(output: &support::Output) -> u64 {
    output
        .text()
        .split("MODSEQ (")
        .nth(1)
        .and_then(|tail| tail.split(')').next())
        .and_then(|number| number.parse().ok())
        .expect("FETCH MODSEQ")
}

fn uids_in(line: &str, prefix: &str) -> Vec<u32> {
    line.strip_prefix(prefix)
        .unwrap_or("")
        .split([' ', ',', ':'])
        .filter_map(|part| part.parse().ok())
        .collect()
}

#[tokio::test]
async fn select_reports_highestmodseq() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    let select = client.command("s1", "SELECT INBOX").await;
    select.assert_tagged("s1 OK");
    assert!(
        select
            .lines
            .iter()
            .any(|line| line.starts_with("* OK [HIGHESTMODSEQ ")),
        "{select:?}"
    );
    assert!(
        select
            .lines
            .iter()
            .any(|line| line.starts_with("* OK [UIDVALIDITY "))
            && select
                .lines
                .iter()
                .any(|line| line.starts_with("* OK [HIGHESTMODSEQ ")),
        "CONDSTORE 与核心应答共存: {select:?}"
    );
}

#[tokio::test]
async fn fetch_modseq_item_and_status() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let fetch = client.command("a1", "FETCH 1 (FLAGS MODSEQ)").await;
    fetch.assert_tagged("a1 OK");
    assert!(modseq_of(&fetch) >= 1, "{fetch:?}");
    let status = client.command("a2", "STATUS INBOX (HIGHESTMODSEQ)").await;
    assert!(status.text().contains("HIGHESTMODSEQ "), "{status:?}");
}

#[tokio::test]
async fn store_unchangedsince_returns_modified() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let before = client.command("a1", "FETCH 1 (MODSEQ)").await;
    let stale = modseq_of(&before);

    // 推进 modseq。
    client
        .command("a2", "STORE 1 +FLAGS (\\Seen)")
        .await
        .assert_tagged("a2 OK");

    let modified = client
        .command(
            "a3",
            &format!("STORE 1 +FLAGS (\\Flagged) (UNCHANGEDSINCE {stale})"),
        )
        .await;
    modified.assert_tagged("a3 OK");
    assert!(modified.tagged.contains("[MODIFIED 1]"), "{modified:?}");

    let flags = client.command("a4", "FETCH 1 FLAGS").await;
    assert!(
        !flags.text().contains("\\Flagged"),
        "条件更新必须整条跳过: {flags:?}"
    );
    assert!(flags.text().contains("\\Seen"), "{flags:?}");
}

#[tokio::test]
async fn store_unchangedsince_success_updates_and_reports_modseq() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    let select = client.command("s1", "SELECT INBOX").await;
    let current = highest_modseq(&select);

    let output = client
        .command(
            "a1",
            &format!("STORE 1 +FLAGS (\\Flagged) (UNCHANGEDSINCE {current})"),
        )
        .await;
    output.assert_tagged("a1 OK");
    assert!(!output.tagged.contains("[MODIFIED"), "{output:?}");
    assert!(output.text().contains("\\Flagged"), "{output:?}");
    assert!(output.text().contains("MODSEQ ("), "{output:?}");
}

#[tokio::test]
async fn fetch_changedsince_filters_messages() {
    let server = TestServer::new();
    for index in 1..=3u32 {
        server.append("INBOX", &message(index));
    }
    let mut client = server.connect().await;
    client.login().await;
    let select = client.command("s1", "SELECT INBOX").await;
    select.assert_tagged("s1 OK");
    let baseline = highest_modseq(&select);

    // 改第 2 封的 flag → 只有它 modseq 超过 baseline。
    client
        .command("a2", "STORE 2 +FLAGS (\\Seen)")
        .await
        .assert_tagged("a2 OK");

    let changed = client
        .command(
            "a3",
            &format!("FETCH 1:* (FLAGS) (CHANGEDSINCE {baseline})"),
        )
        .await;
    changed.assert_tagged("a3 OK");
    assert!(changed.text().contains("* 2 FETCH "), "{changed:?}");
    assert!(!changed.text().contains("* 1 FETCH "), "{changed:?}");
    assert!(!changed.text().contains("* 3 FETCH "), "{changed:?}");
    // CHANGEDSINCE 的响应必须带 MODSEQ（RFC 7162 §3.1.4.1）。
    assert!(changed.text().contains("MODSEQ ("), "{changed:?}");
}

#[tokio::test]
async fn search_modseq_key() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    server.append("INBOX", &message(2));
    let mut client = server.connect().await;
    client.login().await;
    let select = client.command("s1", "SELECT INBOX").await;
    let baseline = highest_modseq(&select);
    client
        .command("a1", "STORE 1 +FLAGS (\\Seen)")
        .await
        .assert_tagged("a1 OK");
    let changed = client
        .command("a2", &format!("SEARCH MODSEQ {}", baseline + 1))
        .await;
    assert_eq!(changed.text(), "* SEARCH 1", "{changed:?}");
    let unchanged = client
        .command("a3", &format!("SEARCH MODSEQ {}", baseline + 2))
        .await;
    assert_eq!(unchanged.text(), "* SEARCH", "{unchanged:?}");
}

#[tokio::test]
async fn qresync_select_requires_enable() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "SELECT INBOX (QRESYNC (1 1))").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[CANNOT]"), "{output:?}");
    // 失败后仍可正常 SELECT（会话回到 Authenticated）。
    client
        .command("a2", "SELECT INBOX")
        .await
        .assert_tagged("a2 OK");
}

#[tokio::test]
async fn enable_qresync_reports_only_requested() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "ENABLE QRESYNC").await;
    output.assert_tagged("a1 OK");
    assert!(
        output.lines.iter().any(|line| line == "* ENABLED QRESYNC"),
        "{output:?}"
    );
}

#[tokio::test]
async fn expunge_uses_vanished_when_qresync_enabled() {
    let server = TestServer::new();
    for index in 1..=3u32 {
        server.append("INBOX", &message(index));
    }
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "ENABLE QRESYNC")
        .await
        .assert_tagged("a1 OK");
    client
        .command("a2", "SELECT INBOX")
        .await
        .assert_tagged("a2 OK");
    client
        .command("a3", "STORE 2 +FLAGS (\\Deleted)")
        .await
        .assert_tagged("a3 OK");
    let expunge = client.command("a4", "EXPUNGE").await;
    expunge.assert_tagged("a4 OK");
    assert!(
        expunge.lines.iter().any(|line| line == "* VANISHED 2"),
        "{expunge:?}"
    );
    assert!(
        !expunge.text().contains("EXPUNGE"),
        "QRESYNC 会话不得混用 EXPUNGE: {expunge:?}"
    );
}

#[tokio::test]
async fn qresync_select_returns_vanished_earlier() {
    let server = TestServer::new();
    for index in 1..=3u32 {
        server.append("INBOX", &message(index));
    }
    // 会话 1：记录 uidvalidity + highest modseq，然后删除第 2 封。
    let mut first = server.connect().await;
    first.login().await;
    let select = first.command("s1", "SELECT INBOX").await;
    let validity = uidvalidity(&select);
    let baseline = highest_modseq(&select);
    first
        .command("a1", "STORE 2 +FLAGS (\\Deleted)")
        .await
        .assert_tagged("a1 OK");
    first.command("a2", "EXPUNGE").await.assert_tagged("a2 OK");
    drop(first);

    // 会话 2：ENABLE QRESYNC 后用 QRESYNC 参数重连。
    let mut second = server.connect().await;
    second.login().await;
    second
        .command("e1", "ENABLE QRESYNC")
        .await
        .assert_tagged("e1 OK");
    let output = second
        .command(
            "a1",
            &format!("SELECT INBOX (QRESYNC ({validity} {baseline} 1:3))"),
        )
        .await;
    output.assert_tagged("a1 OK");
    assert!(
        output
            .lines
            .iter()
            .any(|line| line == "* VANISHED (EARLIER) 2"),
        "{output:?}"
    );
    // VANISHED (EARLIER) 必须出现在 EXISTS 之前。
    let vanished_at = output
        .lines
        .iter()
        .position(|line| line.contains("VANISHED (EARLIER)"))
        .expect("VANISHED");
    let exists_at = output
        .lines
        .iter()
        .position(|line| line.ends_with(" EXISTS"))
        .expect("EXISTS");
    assert!(vanished_at < exists_at, "{output:?}");
}

#[tokio::test]
async fn qresync_fetch_returns_vanished_earlier() {
    let server = TestServer::new();
    for index in 1..=3u32 {
        server.append("INBOX", &message(index));
    }
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("e1", "ENABLE QRESYNC")
        .await
        .assert_tagged("e1 OK");
    let select = client.command("s1", "SELECT INBOX").await;
    let baseline = highest_modseq(&select);
    client
        .command("a1", "STORE 2 +FLAGS (\\Deleted)")
        .await
        .assert_tagged("a1 OK");
    client.command("a2", "EXPUNGE").await.assert_tagged("a2 OK");

    let fetch = client
        .command(
            "a3",
            &format!("UID FETCH 1:* (FLAGS) (CHANGEDSINCE {baseline} VANISHED)"),
        )
        .await;
    fetch.assert_tagged("a3 OK");
    let vanished = fetch
        .lines
        .iter()
        .find(|line| line.starts_with("* VANISHED (EARLIER) "))
        .expect("VANISHED (EARLIER)");
    assert_eq!(uids_in(vanished, "* VANISHED (EARLIER) "), vec![2]);
}

#[tokio::test]
async fn qresync_select_pushes_changed_fetch() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("e1", "ENABLE QRESYNC")
        .await
        .assert_tagged("e1 OK");
    let select = client.command("s1", "SELECT INBOX").await;
    let validity = uidvalidity(&select);
    let baseline = highest_modseq(&select);
    client
        .command("a1", "STORE 1 +FLAGS (\\Seen)")
        .await
        .assert_tagged("a1 OK");

    let output = client
        .command(
            "a2",
            &format!("SELECT INBOX (QRESYNC ({validity} {baseline} 1:1))"),
        )
        .await;
    output.assert_tagged("a2 OK");
    assert!(
        output
            .lines
            .iter()
            .any(|line| line.contains("* 1 FETCH (UID 1 FLAGS (") && line.contains("MODSEQ (")),
        "重同步必须把变化邮件推回: {output:?}"
    );
}

#[tokio::test]
async fn reselect_emits_closed() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("s2", "SELECT INBOX").await;
    output.assert_tagged("s2 OK");
    assert!(
        output
            .lines
            .iter()
            .any(|line| line.starts_with("* OK [CLOSED]")),
        "{output:?}"
    );
}

#[tokio::test]
async fn vanished_requires_uid_fetch_and_changedsince() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("e1", "ENABLE QRESYNC")
        .await
        .assert_tagged("e1 OK");
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let bad = client
        .command("a1", "FETCH 1 (FLAGS) (CHANGEDSINCE 1 VANISHED)")
        .await;
    bad.assert_tagged("a1 BAD");
    let bad_changedsince = client.command("a2", "UID FETCH 1 (FLAGS) (VANISHED)").await;
    bad_changedsince.assert_tagged("a2 BAD");
}
