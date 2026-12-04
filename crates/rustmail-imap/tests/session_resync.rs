//! 跨会话重同步：事件合并、安全点推送、增量水位与 `APPEND` 的 `EXISTS` 语义
//! （`RFC 3501 §5.2`/§6.3.11/§7.4.1、`RFC 7162 §3.2`、`imap-core.md` §12）。
//!
//! 这些用例全部对着裸字节行断言：只看服务器实际写出的 untagged 应答。

mod support;

use std::time::{Duration, Instant};

use support::{DuplexClient, Output, TestServer};
use tokio::io::{AsyncRead, AsyncWrite};

/// 一封可区分的小邮件。
fn message(index: u32) -> Vec<u8> {
    format!("From: alice@example.com\r\nSubject: msg-{index}\r\n\r\nbody {index}\r\n").into_bytes()
}

async fn append<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut support::Client<S>,
    tag: &str,
    mailbox: &str,
    bytes: &[u8],
) -> Output {
    client
        .send_raw(format!("{tag} APPEND {mailbox} {{{}}}\r\n", bytes.len()).as_bytes())
        .await;
    let continuation = client.read_line().await;
    assert!(continuation.starts_with("+ "), "{continuation:?}");
    client.send_raw(bytes).await;
    client.send_raw(b"\r\n").await;
    client.read_until_tagged(tag).await
}

async fn login_select(server: &TestServer, tag: &str) -> DuplexClient {
    let mut client = server.connect().await;
    client.login().await;
    client
        .command(tag, "SELECT INBOX")
        .await
        .assert_tagged(&format!("{tag} OK"));
    client
}

/// 提取 `* <n> <suffix>` 形式的计数行（`EXISTS`/`EXPUNGE`）。
fn counts(lines: &[String], suffix: &str) -> Vec<u32> {
    lines
        .iter()
        .filter_map(|line| {
            let rest = line.strip_prefix("* ")?;
            let (number, tail) = rest.split_once(' ')?;
            if tail != suffix {
                return None;
            }
            number.parse().ok()
        })
        .collect()
}

/// 提取所有 `* n FETCH (... UID <uid> ...)` 里的 UID（按出现顺序）。
fn fetch_uids(lines: &[String]) -> Vec<u32> {
    lines
        .iter()
        .filter_map(|line| {
            if !line.contains(" FETCH ") {
                return None;
            }
            let start = line.find("UID ")? + 4;
            let digits: String = line[start..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse().ok()
        })
        .collect()
}

/// 提取 `* OK [HIGHESTMODSEQ n]` 里的 n。
fn highest_modseq(lines: &[String]) -> u64 {
    lines
        .iter()
        .find_map(|line| {
            let start = line.find("[HIGHESTMODSEQ ")? + 15;
            let digits: String = line[start..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse().ok()
        })
        .expect("SELECT 必须带 HIGHESTMODSEQ")
}

fn modseq_of(line: &str) -> u64 {
    let start = line.find("MODSEQ (").expect("缺少 MODSEQ") + 8;
    let digits: String = line[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().expect("MODSEQ 非法")
}

// ---------------------------------------------------------------- APPEND 语义

/// `RFC 3501 §6.3.11`：APPEND 到当前选中邮箱时 SHOULD 立即回 `* n EXISTS`，
/// 且条数必须准确（不依赖下一次 NOOP）。
#[tokio::test]
async fn append_to_selected_mailbox_returns_immediate_accurate_exists() {
    let server = TestServer::new();
    let mut client = login_select(&server, "s1").await;
    for expected in 1..=3u32 {
        let output = append(
            &mut client,
            &format!("a{expected}"),
            "INBOX",
            &message(expected),
        )
        .await;
        output.assert_tagged(&format!("a{expected} OK [APPENDUID "));
        assert_eq!(
            counts(&output.lines, "EXISTS"),
            vec![expected],
            "第 {expected} 封 APPEND 后必须立即回准确的 EXISTS: {output:?}"
        );
    }
}

/// 其他会话穿插 APPEND 时，本会话 APPEND 后的 `EXISTS` 仍要准确（先补增量缺口）。
#[tokio::test]
async fn append_exists_is_accurate_when_other_session_appended_first() {
    let server = TestServer::new();
    let mut first = login_select(&server, "s1").await;
    let mut second = login_select(&server, "s2").await;

    append(&mut second, "b1", "INBOX", &message(1))
        .await
        .assert_tagged("b1 OK");
    // 第一个会话还没看到别人的邮件（不要求它已经收到 EXISTS），此时自己 APPEND 一封：
    // 必须先补齐 UID 3 的缺口，再回 EXISTS 2，而不是乐观地回 2 封。
    let output = append(&mut first, "a1", "INBOX", &message(2)).await;
    output.assert_tagged("a1 OK");
    assert_eq!(
        counts(&output.lines, "EXISTS"),
        vec![2],
        "APPEND 的 EXISTS 必须反映当前邮箱真实封数: {output:?}"
    );
    let fetch = first.command("a2", "FETCH 1:* (UID)").await;
    assert_eq!(fetch_uids(&fetch.lines), vec![1, 2], "{fetch:?}");
}

/// 10 个会话并发 APPEND 同一 INBOX：最终每个会话都能看到全部 30 封、UID 唯一且升序。
#[tokio::test]
async fn ten_sessions_shared_inbox_concurrent_appends_converge() {
    let server = TestServer::new();
    let mut clients = Vec::new();
    for _ in 0..10 {
        clients.push(login_select(&server, "s1").await);
    }
    let mut tasks = Vec::new();
    for (index, mut client) in clients.into_iter().enumerate() {
        tasks.push(tokio::spawn(async move {
            for round in 0..3u32 {
                let tag = format!("c{index}-{round}");
                append(
                    &mut client,
                    &tag,
                    "INBOX",
                    &message(index as u32 * 10 + round),
                )
                .await
                .assert_tagged(&format!("{tag} OK"));
            }
            client
        }));
    }
    let mut clients = Vec::new();
    for task in tasks {
        clients.push(task.await.expect("并发 APPEND 任务失败"));
    }

    for client in clients.iter_mut() {
        // 视图命令前会做一次合并后的增量重同步。
        let fetch = client.command("f1", "FETCH 1:* (UID)").await;
        fetch.assert_tagged("f1 OK");
        let uids = fetch_uids(&fetch.lines);
        assert_eq!(uids.len(), 30, "最终必须一致看到 30 封: {fetch:?}");
        let mut sorted = uids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted,
            (1..=30).collect::<Vec<u32>>(),
            "UID 必须完整: {fetch:?}"
        );
        // NOOP 若推送 EXISTS，条数必须是最终值。
        let noop = client.command("n1", "NOOP").await;
        for count in counts(&noop.lines, "EXISTS") {
            assert_eq!(count, 30, "NOOP 推送的 EXISTS 必须是最新条数: {noop:?}");
        }
    }
}

// ------------------------------------------------------------ 事件合并 / 不丢

/// 同一批 `Appended` 事件必须合并成一次重同步：5 封新邮件只产生一条 `* 5 EXISTS`。
#[tokio::test]
async fn merged_append_events_emit_single_exists() {
    let server = TestServer::new();
    let mut observer = login_select(&server, "s1").await;
    let mut writer = server.connect().await;
    writer.login().await;
    for index in 1..=5u32 {
        append(&mut writer, &format!("b{index}"), "INBOX", &message(index))
            .await
            .assert_tagged(&format!("b{index} OK"));
    }
    let noop = observer.command("a1", "NOOP").await;
    noop.assert_tagged("a1 OK");
    let exists = counts(&noop.lines, "EXISTS");
    assert_eq!(exists, vec![5], "合并后只允许一条 EXISTS: {noop:?}");
}

/// 事件合并不能吞掉 `EXPUNGE`：两条删除都要按当前映射的 seqno 送达。
#[tokio::test]
async fn merged_events_do_not_lose_expunges() {
    let server = TestServer::new();
    for index in 1..=5u32 {
        server.append("INBOX", &message(index));
    }
    let mut observer = login_select(&server, "s1").await;
    let mut writer = login_select(&server, "s2").await;
    writer
        .command("b1", "STORE 2,4 +FLAGS (\\Deleted)")
        .await
        .assert_tagged("b1 OK");
    writer.command("b2", "EXPUNGE").await.assert_tagged("b2 OK");

    let noop = observer.command("a1", "NOOP").await;
    noop.assert_tagged("a1 OK");
    assert_eq!(
        counts(&noop.lines, "EXPUNGE"),
        vec![2, 3],
        "两条删除要分别按当前 seqno 推送: {noop:?}"
    );
    assert_eq!(counts(&noop.lines, "EXISTS"), vec![3], "{noop:?}");
    let fetch = observer.command("a2", "FETCH 1:* (UID)").await;
    assert_eq!(fetch_uids(&fetch.lines), vec![1, 3, 5], "{fetch:?}");
}

/// 需要一致视图的命令（`FETCH`）之前推送合并后的删除，且 seqno 已重排。
#[tokio::test]
async fn expunge_is_pushed_before_fetch_with_realigned_seqnos() {
    let server = TestServer::new();
    for index in 1..=3u32 {
        server.append("INBOX", &message(index));
    }
    let mut observer = login_select(&server, "s1").await;
    let mut writer = login_select(&server, "s2").await;
    writer
        .command("b1", "STORE 1 +FLAGS (\\Deleted)")
        .await
        .assert_tagged("b1 OK");
    writer.command("b2", "EXPUNGE").await.assert_tagged("b2 OK");

    let fetch = observer.command("a1", "FETCH 1:* (UID)").await;
    fetch.assert_tagged("a1 OK");
    let expunge_at = fetch
        .lines
        .iter()
        .position(|line| line == "* 1 EXPUNGE")
        .expect("FETCH 前必须推送 EXPUNGE");
    let first_fetch_at = fetch
        .lines
        .iter()
        .position(|line| line.contains(" FETCH "))
        .expect("必须有 FETCH 应答");
    assert!(
        expunge_at < first_fetch_at,
        "EXPUNGE 必须在 FETCH 数据之前: {fetch:?}"
    );
    assert_eq!(fetch_uids(&fetch.lines), vec![2, 3], "{fetch:?}");
}

/// 不需要一致视图的命令不应触发重同步，但事件不能丢，随后的 `NOOP` 仍要送达。
#[tokio::test]
async fn non_view_commands_defer_but_do_not_drop_events() {
    let server = TestServer::new();
    let mut observer = login_select(&server, "s1").await;
    let mut writer = server.connect().await;
    writer.login().await;
    for index in 1..=3u32 {
        append(&mut writer, &format!("b{index}"), "INBOX", &message(index))
            .await
            .assert_tagged(&format!("b{index} OK"));
    }
    let status = observer.command("a1", "STATUS INBOX (MESSAGES)").await;
    status.assert_tagged("a1 OK");
    assert!(status.text().contains("MESSAGES 3"), "{status:?}");
    assert!(
        counts(&status.lines, "EXISTS").is_empty(),
        "STATUS 不需要一致视图，不应推送跨会话 EXISTS: {status:?}"
    );
    let list = observer.command("a2", "LIST \"\" \"*\"").await;
    list.assert_tagged("a2 OK");
    assert!(counts(&list.lines, "EXISTS").is_empty(), "{list:?}");

    let noop = observer.command("a3", "NOOP").await;
    assert_eq!(
        counts(&noop.lines, "EXISTS"),
        vec![3],
        "事件不能丢: {noop:?}"
    );
}

/// `STORE` 的 flag 变化不能破坏 seqno 映射，FETCH 直接读索引拿到最新 flag。
#[tokio::test]
async fn flags_change_keeps_mapping_and_is_visible_on_fetch() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut observer = login_select(&server, "s1").await;
    let mut writer = login_select(&server, "s2").await;
    writer
        .command("b1", "STORE 1 +FLAGS (\\Seen)")
        .await
        .assert_tagged("b1 OK");
    let fetch = observer.command("a1", "FETCH 1 (FLAGS UID)").await;
    fetch.assert_tagged("a1 OK");
    assert!(fetch.text().contains("\\Seen"), "{fetch:?}");
    assert!(fetch.text().contains("UID 1"), "{fetch:?}");
    let noop = observer.command("a2", "NOOP").await;
    assert!(
        counts(&noop.lines, "EXPUNGE").is_empty(),
        "仅 flag 变化不得推送 EXPUNGE: {noop:?}"
    );
}

/// 空 mailbox 上连续的 `NOOP` 不应产生任何 untagged 噪声。
#[tokio::test]
async fn quiet_noop_emits_nothing() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut client = login_select(&server, "s1").await;
    for tag in ["a1", "a2"] {
        let noop = client.command(tag, "NOOP").await;
        noop.assert_tagged(&format!("{tag} OK"));
        assert!(
            noop.lines.is_empty(),
            "无变化时不得有 untagged 应答: {noop:?}"
        );
    }
}

// ------------------------------------------------------------------- IDLE

/// `IDLE` 唤醒及时：其他会话 APPEND 后应在事件到达后立即收到 `EXISTS`/`RECENT`。
#[tokio::test]
async fn idle_wakes_promptly_on_other_session_append() {
    let server = TestServer::new();
    let mut observer = login_select(&server, "s1").await;
    let mut writer = server.connect().await;
    writer.login().await;

    observer.send_line("a1 IDLE").await;
    assert_eq!(observer.read_line().await, "+ idling");
    let started = Instant::now();
    append(&mut writer, "b1", "INBOX", &message(1))
        .await
        .assert_tagged("b1 OK");

    let exists = observer.read_line().await;
    assert_eq!(exists, "* 1 EXISTS", "IDLE 必须尽快收到 EXISTS");
    let recent = observer.read_line().await;
    assert!(recent.ends_with(" RECENT"), "{recent:?}");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "IDLE 唤醒耗时过长: {:?}",
        started.elapsed()
    );
    observer.send_line("DONE").await;
    observer
        .read_until_tagged("a1")
        .await
        .assert_tagged("a1 OK");
}

/// `IDLE` 期间一批 APPEND 合并处理：最终 `EXISTS` 必须覆盖全部新邮件（不丢）。
#[tokio::test]
async fn idle_merges_burst_of_appends_without_losing_any() {
    let server = TestServer::new();
    let mut observer = login_select(&server, "s1").await;
    let mut writer = server.connect().await;
    writer.login().await;
    observer.send_line("a1 IDLE").await;
    assert_eq!(observer.read_line().await, "+ idling");

    for index in 1..=8u32 {
        append(&mut writer, &format!("b{index}"), "INBOX", &message(index))
            .await
            .assert_tagged(&format!("b{index} OK"));
    }
    // 读到不再有 untagged 行为止（最多 2 秒）。
    let mut seen_exists: Vec<u32> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let line =
            match tokio::time::timeout(Duration::from_millis(300), observer.read_line()).await {
                Ok(line) => line,
                Err(_) => break,
            };
        if let Some(number) = line
            .strip_prefix("* ")
            .and_then(|rest| rest.strip_suffix(" EXISTS"))
            .and_then(|number| number.parse::<u32>().ok())
        {
            seen_exists.push(number);
        }
    }
    assert_eq!(
        seen_exists.last().copied(),
        Some(8),
        "IDLE 必须最终报告 8 封: {seen_exists:?}"
    );
    let mut monotonic = seen_exists.clone();
    monotonic.sort_unstable();
    assert_eq!(seen_exists, monotonic, "EXISTS 不能回退: {seen_exists:?}");

    observer.send_line("DONE").await;
    observer
        .read_until_tagged("a1")
        .await
        .assert_tagged("a1 OK");
    let noop = observer.command("a2", "NOOP").await;
    // 若 IDLE 已经把 8 封推完，NOOP 就没有变化；否则必须补到 8。
    for count in counts(&noop.lines, "EXISTS") {
        assert_eq!(count, 8, "{noop:?}");
    }
}

// --------------------------------------------------- CONDSTORE / QRESYNC

/// 增量重同步不破坏 CONDSTORE：合并后 `CHANGEDSINCE` 仍能查到变化的 MODSEQ。
#[tokio::test]
async fn condstore_changedsince_after_merged_resync() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut observer = server.connect().await;
    observer.login().await;
    observer
        .command("e1", "ENABLE CONDSTORE")
        .await
        .assert_tagged("e1 OK");
    let select = observer.command("s1", "SELECT INBOX").await;
    let baseline = highest_modseq(&select.lines);

    let mut writer = login_select(&server, "s2").await;
    writer
        .command("b1", "STORE 1 +FLAGS (\\Flagged)")
        .await
        .assert_tagged("b1 OK");
    observer.command("a1", "NOOP").await.assert_tagged("a1 OK");

    let changed = observer
        .command(
            "a2",
            &format!("FETCH 1:* (FLAGS MODSEQ) (CHANGEDSINCE {baseline})"),
        )
        .await;
    changed.assert_tagged("a2 OK");
    let fetch_line = changed
        .lines
        .iter()
        .find(|line| line.contains(" FETCH "))
        .expect("必须返回变化的邮件");
    assert!(modseq_of(fetch_line) > baseline, "{changed:?}");
    assert!(changed.text().contains("\\Flagged"), "{changed:?}");

    let reselect = observer.command("s3", "SELECT INBOX").await;
    assert!(
        highest_modseq(&reselect.lines) >= modseq_of(fetch_line),
        "HIGHESTMODSEQ 不得小于已观察到的 MODSEQ: {reselect:?}"
    );
}

/// QRESYNC：增量 expunge 用 `* VANISHED` 送达，不混用 `* n EXPUNGE`。
#[tokio::test]
async fn qresync_incremental_expunge_uses_vanished() {
    let server = TestServer::new();
    for index in 1..=2u32 {
        server.append("INBOX", &message(index));
    }
    let mut observer = server.connect().await;
    observer.login().await;
    observer
        .command("e1", "ENABLE QRESYNC")
        .await
        .assert_tagged("e1 OK");
    observer
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");

    let mut writer = login_select(&server, "s2").await;
    writer
        .command("b1", "STORE 2 +FLAGS (\\Deleted)")
        .await
        .assert_tagged("b1 OK");
    writer.command("b2", "EXPUNGE").await.assert_tagged("b2 OK");

    let noop = observer.command("a1", "NOOP").await;
    noop.assert_tagged("a1 OK");
    assert_eq!(
        counts(&noop.lines, "EXPUNGE"),
        Vec::<u32>::new(),
        "QRESYNC 会话不得混用 EXPUNGE: {noop:?}"
    );
    assert!(
        noop.lines.iter().any(|line| line == "* VANISHED 2"),
        "增量 expunge 必须走 VANISHED: {noop:?}"
    );
    assert_eq!(counts(&noop.lines, "EXISTS"), vec![1], "{noop:?}");
}

/// QRESYNC：需要一致视图的命令前先送 `VANISHED`，再送 FETCH 数据。
#[tokio::test]
async fn qresync_vanished_precedes_fetch_data() {
    let server = TestServer::new();
    for index in 1..=2u32 {
        server.append("INBOX", &message(index));
    }
    let mut observer = server.connect().await;
    observer.login().await;
    observer
        .command("e1", "ENABLE QRESYNC")
        .await
        .assert_tagged("e1 OK");
    observer
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");

    let mut writer = login_select(&server, "s2").await;
    writer
        .command("b1", "STORE 1 +FLAGS (\\Deleted)")
        .await
        .assert_tagged("b1 OK");
    writer.command("b2", "EXPUNGE").await.assert_tagged("b2 OK");

    let fetch = observer.command("a1", "FETCH 1:* (UID)").await;
    fetch.assert_tagged("a1 OK");
    let vanished_at = fetch
        .lines
        .iter()
        .position(|line| line.starts_with("* VANISHED "))
        .expect("FETCH 前必须送 VANISHED");
    let first_fetch_at = fetch
        .lines
        .iter()
        .position(|line| line.contains(" FETCH "))
        .expect("必须有 FETCH 应答");
    assert!(vanished_at < first_fetch_at, "{fetch:?}");
    assert_eq!(fetch_uids(&fetch.lines), vec![2], "{fetch:?}");
}

/// 外部投递（不经事件总线）靠 `NOOP` 的水位探测发现，不依赖全量扫描。
#[tokio::test]
async fn external_delivery_detected_by_noop() {
    let server = TestServer::new();
    let mut observer = login_select(&server, "s1").await;
    server.append("INBOX", &message(1));
    let noop = observer.command("a1", "NOOP").await;
    assert_eq!(counts(&noop.lines, "EXISTS"), vec![1], "{noop:?}");
    let fetch = observer.command("a2", "FETCH 1 (UID)").await;
    assert_eq!(fetch_uids(&fetch.lines), vec![1], "{fetch:?}");
}

// ------------------------------------------------------ 单连接 / 边界回归

/// 单连接 50 连发 APPEND：每次 `EXISTS` 递增，最终映射完整（无回归）。
#[tokio::test]
async fn single_connection_append_regression() {
    let server = TestServer::new();
    let mut client = login_select(&server, "s1").await;
    for index in 1..=50u32 {
        let output = append(&mut client, &format!("a{index}"), "INBOX", &message(index)).await;
        output.assert_tagged(&format!("a{index} OK"));
        assert_eq!(counts(&output.lines, "EXISTS"), vec![index], "{output:?}");
    }
    let fetch = client.command("f1", "FETCH 1:* (UID)").await;
    let uids = fetch_uids(&fetch.lines);
    assert_eq!(uids, (1..=50).collect::<Vec<u32>>(), "{fetch:?}");
}

/// APPEND 到未选中的 mailbox 不应给当前选中邮箱推送 `EXISTS`。
#[tokio::test]
async fn append_to_unselected_mailbox_does_not_emit_exists() {
    let server = TestServer::new();
    let mut client = login_select(&server, "s1").await;
    client
        .command("c1", "CREATE Other")
        .await
        .assert_tagged("c1 OK");
    let output = append(&mut client, "a1", "Other", &message(1)).await;
    output.assert_tagged("a1 OK [APPENDUID ");
    assert!(
        counts(&output.lines, "EXISTS").is_empty(),
        "非选中邮箱的 APPEND 不应影响当前视图: {output:?}"
    );
    let noop = client.command("a2", "NOOP").await;
    assert!(counts(&noop.lines, "EXISTS").is_empty(), "{noop:?}");
}

/// APPEND 的 `EXISTS` 要扣掉并发删除：先推 `EXPUNGE`，再回真实条数。
#[tokio::test]
async fn append_exists_accounts_for_concurrent_expunge() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut appender = login_select(&server, "s1").await;
    let mut writer = login_select(&server, "s2").await;

    // writer 先 APPEND 一封（appender 还没看到）。
    append(&mut writer, "b1", "INBOX", &message(2))
        .await
        .assert_tagged("b1 OK");
    // appender APPEND 时补齐缺口：UID 1,2,3 → EXISTS 3。
    let first = append(&mut appender, "a1", "INBOX", &message(3)).await;
    assert_eq!(counts(&first.lines, "EXISTS"), vec![3], "{first:?}");

    // writer 删除自己刚追加的那封（UID 2），appender 再 APPEND 一封。
    writer
        .command("b2", "STORE 2 +FLAGS (\\Deleted)")
        .await
        .assert_tagged("b2 OK");
    writer.command("b3", "EXPUNGE").await.assert_tagged("b3 OK");
    let second = append(&mut appender, "a2", "INBOX", &message(4)).await;
    second.assert_tagged("a2 OK");
    assert_eq!(
        counts(&second.lines, "EXPUNGE"),
        vec![2],
        "APPEND 前必须先把并发删除送达: {second:?}"
    );
    assert_eq!(
        counts(&second.lines, "EXISTS"),
        vec![3],
        "EXISTS 必须是删除后的真实条数: {second:?}"
    );
    let status = appender
        .command("a3", "STATUS INBOX (MESSAGES UIDNEXT)")
        .await;
    assert!(status.text().contains("MESSAGES 3"), "{status:?}");
}

/// 增量合并后 `uids` 保持升序：交错 APPEND 的 seqno 与 UID 一一对应。
#[tokio::test]
async fn interleaved_appends_keep_uid_mapping_sorted() {
    let server = TestServer::new();
    let mut first = login_select(&server, "s1").await;
    let mut second = login_select(&server, "s2").await;
    append(&mut second, "b1", "INBOX", &message(1))
        .await
        .assert_tagged("b1 OK");
    append(&mut first, "a1", "INBOX", &message(2))
        .await
        .assert_tagged("a1 OK");
    append(&mut second, "b2", "INBOX", &message(3))
        .await
        .assert_tagged("b2 OK");
    append(&mut first, "a2", "INBOX", &message(4))
        .await
        .assert_tagged("a2 OK");

    let fetch = first.command("a3", "FETCH 1:* (UID)").await;
    assert_eq!(fetch_uids(&fetch.lines), vec![1, 2, 3, 4], "{fetch:?}");
    let uid_fetch = first.command("a4", "UID FETCH 1:* (UID)").await;
    assert_eq!(
        fetch_uids(&uid_fetch.lines),
        vec![1, 2, 3, 4],
        "{uid_fetch:?}"
    );
}

/// `CHECK`（`RFC 3501 §6.4.1`）与 `NOOP` 一样是显式探测点：外部投递必须被看到。
#[tokio::test]
async fn check_probes_external_delivery() {
    let server = TestServer::new();
    let mut observer = login_select(&server, "s1").await;
    server.append("INBOX", &message(1));
    let check = observer.command("a1", "CHECK").await;
    check.assert_tagged("a1 OK");
    assert_eq!(counts(&check.lines, "EXISTS"), vec![1], "{check:?}");
}

/// `SEARCH` 需要一致视图：其他会话的 APPEND 必须先并入 seqno 映射。
#[tokio::test]
async fn search_after_other_session_append_sees_new_message() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut observer = login_select(&server, "s1").await;
    let mut writer = server.connect().await;
    writer.login().await;
    append(&mut writer, "b1", "INBOX", &message(2))
        .await
        .assert_tagged("b1 OK");

    let search = observer.command("a1", "SEARCH ALL").await;
    search.assert_tagged("a1 OK");
    assert!(search.text().contains("* SEARCH 1 2"), "{search:?}");
    let uid_search = observer.command("a2", "UID SEARCH ALL").await;
    assert!(uid_search.text().contains("SEARCH 1 2"), "{uid_search:?}");
}

/// `STORE` 的 seqno 必须按重同步后的映射解析（并发新增后 seqno 2 是新邮件）。
#[tokio::test]
async fn store_seqno_realigns_after_concurrent_append() {
    let server = TestServer::new();
    server.append("INBOX", &message(1));
    let mut observer = login_select(&server, "s1").await;
    let mut writer = server.connect().await;
    writer.login().await;
    append(&mut writer, "b1", "INBOX", &message(2))
        .await
        .assert_tagged("b1 OK");

    let store = observer.command("a1", "STORE 2 +FLAGS (\\Seen)").await;
    store.assert_tagged("a1 OK");
    assert!(
        store
            .lines
            .iter()
            .any(|line| line.starts_with("* 2 FETCH ")),
        "seqno 2 必须命中新邮件: {store:?}"
    );
    let flags = observer.command("a2", "UID FETCH 2 (FLAGS)").await;
    assert!(flags.text().contains("\\Seen"), "{flags:?}");
    let first = observer.command("a3", "FETCH 1 FLAGS").await;
    assert!(
        !first.text().contains("\\Seen"),
        "第 1 封不应被误改: {first:?}"
    );
}

/// 事件通道 `Lagged`（超过容量未消费）时必须退回全量重算，且不丢新邮件。
#[tokio::test]
async fn event_channel_lag_falls_back_to_full_resync() {
    let server = TestServer::new();
    let mut observer = login_select(&server, "s1").await;
    let mut writer = server.connect().await;
    writer.login().await;
    // 通道容量 256：连续 300 个 APPEND 让观察者必然 Lagged。
    for index in 0..300u32 {
        append(&mut writer, &format!("b{index}"), "INBOX", &message(index))
            .await
            .assert_tagged(&format!("b{index} OK"));
    }
    let noop = observer.command("a1", "NOOP").await;
    noop.assert_tagged("a1 OK");
    assert_eq!(
        counts(&noop.lines, "EXISTS"),
        vec![300],
        "Lagged 后必须用全量重算补齐: {noop:?}"
    );
    let fetch = observer.command("a2", "FETCH 1:* (UID)").await;
    assert_eq!(fetch_uids(&fetch.lines).len(), 300, "{fetch:?}");
}

/// 从未见过的邮件被删除时不应发 `EXPUNGE`（客户端本来就没有它的 seqno）。
#[tokio::test]
async fn expunge_of_never_seen_message_emits_no_expunge() {
    let server = TestServer::new();
    let mut observer = login_select(&server, "s1").await;
    let mut writer = server.connect().await;
    writer.login().await;
    append(&mut writer, "b1", "INBOX", &message(1))
        .await
        .assert_tagged("b1 OK");
    append(&mut writer, "b2", "INBOX", &message(2))
        .await
        .assert_tagged("b2 OK");
    // 观察者从未同步过 UID 1/2，直接删掉 UID 2。
    let mut expunge_writer = login_select(&server, "s2").await;
    expunge_writer
        .command("c1", "STORE 2 +FLAGS (\\Deleted)")
        .await
        .assert_tagged("c1 OK");
    expunge_writer
        .command("c2", "EXPUNGE")
        .await
        .assert_tagged("c2 OK");

    let noop = observer.command("a1", "NOOP").await;
    assert!(
        counts(&noop.lines, "EXPUNGE").is_empty(),
        "未见过的邮件不应产生 EXPUNGE: {noop:?}"
    );
    assert_eq!(counts(&noop.lines, "EXISTS"), vec![1], "{noop:?}");
    let fetch = observer.command("a2", "FETCH 1:* (UID)").await;
    assert_eq!(fetch_uids(&fetch.lines), vec![1], "{fetch:?}");
}
