//! `sequence set` 上限、命令行长度边界与分帧错误应答（裸字节断言）。
//!
//! 覆盖 `imap-core.md` §4.3（条目上限 1024）、§13（命令行 8 KiB 上限）、
//! §14.4（分帧错误处置）与 `RFC 3501 §7.1.3`（超长/错误命令必须回 `BAD`，
//! 而不是只回 `* BYE` 让客户端失去连接）。
//!
//! 背景：生产验收观察到"大序列集 `STORE` 回 `BYE: protocol error` 并断连"。
//! 本文件把可复现的两类失败钉住：
//! 1. 条目数超限（1025 项）→ `BAD`，连接**必须**继续可用；
//! 2. 命令行超长（8193 字节）→ 先回**带 tag 的** `BAD`，能安全重同步时继续，
//!    只有行内出现 `{`（可能跟着字面量数据）才 `BYE` + 断开。

mod support;

use support::{Output, TestServer};

const MESSAGES: u32 = 300;

fn message(index: u32) -> Vec<u8> {
    format!("Subject: seqset-{index}\r\n\r\nbody {index}\r\n").into_bytes()
}

/// 建一个带 [`MESSAGES`] 封邮件、已登录并 `SELECT INBOX` 的会话。
async fn selected_server() -> (TestServer, support::DuplexClient) {
    let server = TestServer::new();
    for index in 1..=MESSAGES {
        server.append("INBOX", &message(index));
    }
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    (server, client)
}

/// 1..=count 的逗号序列集（生产上批量删除用的形态）。
fn comma_set(count: u32) -> String {
    (1..=count)
        .map(|index| index.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// 命令应答里 untagged `* n FETCH (` 的 seqno 列表（按出现顺序）。
fn fetch_seqs(output: &Output) -> Vec<u32> {
    output
        .lines
        .iter()
        .filter_map(|line| {
            let rest = line.strip_prefix("* ")?;
            let (seq, tail) = rest.split_once(' ')?;
            if !tail.starts_with("FETCH (") {
                return None;
            }
            seq.parse().ok()
        })
        .collect()
}

/// 构造一条长度**恰好**为 `line_len` 字节（不含 CRLF）的 `STORE` 命令行。
///
/// 固定 1024 个条目（条目上限内）、每项 1..=10 位数字：总长度可精确落在
/// 8 KiB 边界上，且不触发条目数限制。
fn store_line_with_len(tag: &str, line_len: usize) -> String {
    const COUNT: usize = 1024;
    let prefix = format!("{tag} STORE ");
    let suffix = " +FLAGS (\\Deleted)";
    let fixed = prefix.len() + suffix.len();
    let base = COUNT + (COUNT - 1); // 每项 1 字节 + 英文逗号
    let target = line_len
        .checked_sub(fixed)
        .expect("命令行长度不足以容纳命令头");
    assert!(
        target >= base && target <= base + COUNT * 9,
        "目标长度 {line_len} 无法用 {COUNT} 个 1..=10 位条目精确构造"
    );
    let mut remaining = target - base;
    let mut items = Vec::with_capacity(COUNT);
    for _ in 0..COUNT {
        let grow = remaining.min(9);
        remaining -= grow;
        items.push("1".repeat(1 + grow));
    }
    let line = format!("{prefix}{}{suffix}", items.join(","));
    assert_eq!(line.len(), line_len, "构造的行长度必须精确");
    line
}

#[tokio::test]
async fn store_two_hundred_item_comma_set_succeeds() {
    let (_server, mut client) = selected_server().await;
    let output = client
        .command(
            "a1",
            &format!("STORE {} +FLAGS (\\Deleted)", comma_set(200)),
        )
        .await;
    output.assert_tagged("a1 OK");
    assert_eq!(
        fetch_seqs(&output),
        (1..=200).collect::<Vec<_>>(),
        "{output:?}"
    );
    // 连接必须继续可用（生产报告的失败现象是断连）。
    client.command("a2", "NOOP").await.assert_tagged("a2 OK");
}

#[tokio::test]
async fn store_1024_item_comma_set_is_within_the_entry_limit() {
    let (_server, mut client) = selected_server().await;
    let output = client
        .command(
            "a1",
            &format!("STORE {} +FLAGS (\\Deleted)", comma_set(1024)),
        )
        .await;
    output.assert_tagged("a1 OK");
    // 只有 300 封存在，1024 项里的其余序号仍必须被接受（解析成功即 OK）。
    assert_eq!(fetch_seqs(&output).len(), MESSAGES as usize, "{output:?}");
    client.command("a2", "NOOP").await.assert_tagged("a2 OK");
}

#[tokio::test]
async fn store_1025_item_comma_set_is_bad_and_connection_survives() {
    let (_server, mut client) = selected_server().await;
    let output = client
        .command(
            "a1",
            &format!("STORE {} +FLAGS (\\Deleted)", comma_set(1025)),
        )
        .await;
    output.assert_tagged("a1 BAD");
    assert!(
        output.tagged.contains("sequence set"),
        "BAD 文本必须点明 sequence set 超限: {output:?}"
    );
    assert!(
        fetch_seqs(&output).is_empty(),
        "被拒的命令不得生效: {output:?}"
    );
    // 连接不断、且没有副作用：邮件仍是未删除状态。
    client.command("a2", "NOOP").await.assert_tagged("a2 OK");
    let flags = client.command("a3", "FETCH 1 FLAGS").await;
    assert!(!flags.text().contains("\\Deleted"), "{flags:?}");
}

#[tokio::test]
async fn command_lines_of_8191_and_8192_bytes_are_accepted() {
    let (_server, mut client) = selected_server().await;
    for (tag, len) in [("b1", 8191usize), ("b2", 8192usize)] {
        let line = store_line_with_len(tag, len);
        assert_eq!(line.len(), len);
        let output = client.command(tag, &line[tag.len() + 1..]).await;
        output.assert_tagged(&format!("{tag} OK"));
        client
            .command(&format!("n{tag}"), "NOOP")
            .await
            .assert_tagged(&format!("n{tag} OK"));
    }
}

#[tokio::test]
async fn command_line_of_8193_bytes_gets_tagged_bad_and_connection_survives() {
    let (_server, mut client) = selected_server().await;
    let line = store_line_with_len("c1", 8193);
    let output = client.command("c1", &line["c1".len() + 1..]).await;
    // 🔴 关键断言：先回**带 tag 的** BAD，而不是只回 `* BYE`（生产现象）。
    output.assert_tagged("c1 BAD");
    assert!(
        output.tagged.contains("command line too long"),
        "BAD 文本必须点明命令行超长: {output:?}"
    );
    assert!(
        !output.lines.iter().any(|line| line.starts_with("* BAD")),
        "tag 可确定时必须回 tagged BAD: {output:?}"
    );
    // 整行没有 `{`，可以安全丢弃到 CRLF：连接继续可用。
    client.command("c2", "NOOP").await.assert_tagged("c2 OK");
}

#[tokio::test]
async fn overlong_line_with_literal_braces_is_bad_then_bye() {
    let (_server, mut client) = selected_server().await;
    // 行内出现 `{`：后面可能跟着字面量字节，丢弃到 CRLF 会把字面量内容当命令执行，
    // 因此必须 BAD 之后断开（`imap-core.md` §14.4）。
    let line = format!("d1 APPEND INBOX {} {{5}}", "a".repeat(8300));
    assert!(line.len() > 8192);
    client.send_line(&line).await;
    let bad = client.read_line().await;
    assert!(bad.starts_with("d1 BAD"), "先回 tagged BAD: {bad:?}");
    let bye = client.read_line().await;
    assert!(bye.starts_with("* BYE"), "随后 BYE: {bye:?}");
    assert!(
        !bye.contains("protocol error"),
        "BYE 文本必须给出具体原因: {bye:?}"
    );
    client.expect_closed().await;
}

#[tokio::test]
async fn bare_lf_gets_tagged_bad_then_bye_and_closes() {
    let (_server, mut client) = selected_server().await;
    client.send_raw(b"e1 NOOP\n").await;
    let bad = client.read_line().await;
    assert!(bad.starts_with("e1 BAD"), "裸 LF 回 tagged BAD: {bad:?}");
    let bye = client.read_line().await;
    assert!(bye.starts_with("* BYE"), "随后 BYE: {bye:?}");
    client.expect_closed().await;
}

#[tokio::test]
async fn uid_store_comma_set_matches_store_range_semantics() {
    let (_server, mut client) = selected_server().await;
    let uid_set = comma_set(MESSAGES);

    let by_uid = client
        .command("u1", &format!("UID STORE {uid_set} +FLAGS (\\Deleted)"))
        .await;
    by_uid.assert_tagged("u1 OK");
    assert_eq!(
        fetch_seqs(&by_uid),
        (1..=MESSAGES).collect::<Vec<_>>(),
        "{by_uid:?}"
    );

    // 复原后再用 `1:*` 走一遍，两条路径的 flag 变更集合必须一致。
    let clear = client
        .command("u2", &format!("UID STORE {uid_set} -FLAGS (\\Deleted)"))
        .await;
    clear.assert_tagged("u2 OK");
    assert_eq!(fetch_seqs(&clear).len(), MESSAGES as usize, "{clear:?}");

    let by_range = client.command("u3", "STORE 1:* +FLAGS (\\Deleted)").await;
    by_range.assert_tagged("u3 OK");
    assert_eq!(fetch_seqs(&by_range), fetch_seqs(&by_uid), "{by_range:?}");

    // 最终状态一致：300 封都带 \Deleted。
    let flags = client.command("u4", "FETCH 1:* FLAGS").await;
    flags.assert_tagged("u4 OK");
    assert_eq!(
        flags
            .lines
            .iter()
            .filter(|line| line.contains("\\Deleted"))
            .count(),
        MESSAGES as usize,
        "{flags:?}"
    );
}
