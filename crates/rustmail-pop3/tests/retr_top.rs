//! `pop3_retr` / `pop3_top`：整封下载、dot-stuffing、`+OK` octets、TOP 截断
//! （`docs/protocol/pop3.md` §5.6、§5.10、§11.1、§11.2；T-RETR-1/3、T-SYN-2）。

mod common;

use common::*;

const DOT_MESSAGE: &[u8] = b"Subject: dot\r\n\r\n.first\r\n..second\r\nnormal\r\n";

#[tokio::test]
async fn retr_returns_exact_message_with_dot_stuffing() {
    let server = TestServer::new();
    server.append(DOT_MESSAGE);
    let mut client = server.connect().await;
    client.login().await;

    let lines = client.command_multiline("RETR 1").await;
    let expected: Vec<String> = ["Subject: dot", "", "..first", "...second", "normal"]
        .iter()
        .map(|line| line.to_string())
        .collect();
    assert_eq!(lines, expected, "RETR 输出必须逐字节 dot-stuff");

    // 客户端剥掉 dot-stuffing 后应还原原始正文（T-SYN-2）。
    let restored: Vec<String> = lines.iter().map(|line| unstuff(line)).collect();
    assert_eq!(
        restored,
        vec![
            "Subject: dot".to_string(),
            String::new(),
            ".first".to_string(),
            "..second".to_string(),
            "normal".to_string(),
        ]
    );
}

#[tokio::test]
async fn retr_ok_octets_match_list_size() {
    let server = TestServer::new();
    server.append(DOT_MESSAGE);
    server.append(b"Subject: second\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    let list_line = client.command("LIST 1").await;
    let head = client.command("RETR 1").await;
    assert_eq!(
        head,
        format!("+OK {} octets", DOT_MESSAGE.len()),
        "RETR 的 octets 必须是 CRLF 规范化字节数（不含 dot-stuffing）"
    );
    assert_eq!(list_line, format!("+OK 1 {}", DOT_MESSAGE.len()));
    // 读完正文，保持连接同步。
    while client.read_line().await != "." {}
    assert!(client.command("LIST 2").await.starts_with("+OK 2 "));
}

#[tokio::test]
async fn retr_out_of_range_keeps_connection_usable() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    for command in ["RETR 0", "RETR 2", "RETR 999"] {
        assert!(client.expect_err(command).await.starts_with("-ERR"));
    }
    assert!(client.command("RETR 1").await.starts_with("+OK "));
    while client.read_line().await != "." {}
    assert_eq!(client.command("NOOP").await, "+OK OK");
}

#[tokio::test]
async fn retr_deleted_message_returns_err_before_sending_body() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("DELE 1").await.starts_with("+OK "));
    assert!(client.expect_err("RETR 1").await.starts_with("-ERR"));
    assert!(client.expect_err("TOP 1 0").await.starts_with("-ERR"));
    // 会话仍可用（编号不变，只是被标记删除）。
    assert_eq!(client.command("STAT").await, "+OK 0 0");
}

#[tokio::test]
async fn retr_after_external_deletion_returns_err() {
    let server = TestServer::new();
    let uid = server.append(b"Subject: one\r\n\r\nbody\r\n");
    server.append(b"Subject: two\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("STAT").await.starts_with("+OK 2 "));

    // 模拟 IMAP `EXPUNGE` 走同一删除核心删掉 uid=1。
    let store = server.store();
    tokio::task::spawn_blocking(move || store.expunge("INBOX", &[uid]))
        .await
        .expect("expunge 任务")
        .expect("expunge");

    assert!(
        client.command("STAT").await.starts_with("+OK 1 "),
        "STAT 必须随外部删除减少"
    );
    assert!(client.expect_err("RETR 1").await.starts_with("-ERR"));
    assert!(client.expect_err("LIST 1").await.starts_with("-ERR"));
    // 未删除的编号仍可读（编号不重排）。
    assert!(client.command("RETR 2").await.starts_with("+OK "));
    while client.read_line().await != "." {}
}

#[tokio::test]
async fn retr_retr_does_not_mark_imap_seen() {
    let server = TestServer::new();
    let uid = server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("RETR 1").await.starts_with("+OK "));
    while client.read_line().await != "." {}

    let store = server.store();
    let flags = tokio::task::spawn_blocking(move || {
        let meta = store.index().mailbox_by_name("INBOX")?.expect("INBOX");
        let message = store.index().message(meta.id, uid)?.expect("索引存在");
        Ok::<_, rustmail_store::StoreError>(message.flags)
    })
    .await
    .expect("查询 flags")
    .expect("查询 flags");
    assert_eq!(
        flags,
        rustmail_store::Flags::empty(),
        "RETR 不得设置 \\Seen"
    );
}

#[tokio::test]
async fn retr_empty_message_sends_only_terminator() {
    let server = TestServer::new();
    server.append(b"");
    let mut client = server.connect().await;
    client.login().await;
    assert_eq!(client.command("RETR 1").await, "+OK 0 octets");
    assert_eq!(client.read_line().await, ".");
}

#[tokio::test]
async fn retr_malformed_message_without_trailing_crlf_is_terminated() {
    let server = TestServer::new();
    let message: &[u8] = b"Subject: x\r\n\r\nno-crlf-tail";
    server.append(message);
    let mut client = server.connect().await;
    client.login().await;
    assert_eq!(
        client.command("RETR 1").await,
        format!("+OK {} octets", message.len())
    );
    assert_eq!(client.read_line().await, "Subject: x");
    assert_eq!(client.read_line().await, "");
    assert_eq!(client.read_line().await, "no-crlf-tail");
    assert_eq!(client.read_line().await, ".");
    assert_eq!(client.command("NOOP").await, "+OK OK");
}

const TOP_MESSAGE: &[u8] = b"Subject: top\r\nX: 1\r\n\r\nbody1\r\nbody2\r\nbody3\r\n";

#[tokio::test]
async fn top_zero_sends_headers_and_blank_line_only() {
    let server = TestServer::new();
    server.append(TOP_MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    assert_eq!(
        client.command_multiline("TOP 1 0").await,
        vec![
            "Subject: top".to_string(),
            "X: 1".to_string(),
            String::new()
        ]
    );
}

#[tokio::test]
async fn top_limits_body_lines() {
    let server = TestServer::new();
    server.append(TOP_MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    assert_eq!(
        client.command_multiline("TOP 1 2").await,
        vec![
            "Subject: top".to_string(),
            "X: 1".to_string(),
            String::new(),
            "body1".to_string(),
            "body2".to_string(),
        ]
    );
    assert_eq!(
        client.command_multiline("TOP 1 1").await,
        vec![
            "Subject: top".to_string(),
            "X: 1".to_string(),
            String::new(),
            "body1".to_string(),
        ]
    );
}

#[tokio::test]
async fn top_more_lines_than_body_sends_whole_message() {
    let server = TestServer::new();
    server.append(TOP_MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    let lines = client.command_multiline("TOP 1 100").await;
    assert_eq!(lines.len(), 6);
    assert_eq!(lines.last().map(String::as_str), Some("body3"));
}

#[tokio::test]
async fn top_with_dot_lines_is_stuffed_and_huge_line_count_is_bounded() {
    let server = TestServer::new();
    server.append(b"A: 1\r\n\r\n.line\r\nbody2\r\n");
    let mut client = server.connect().await;
    client.login().await;
    let lines = client.command_multiline("TOP 1 999999999").await;
    assert_eq!(
        lines,
        vec![
            "A: 1".to_string(),
            String::new(),
            "..line".to_string(),
            "body2".to_string(),
        ]
    );
}

#[tokio::test]
async fn top_does_not_participate_in_dele_counts() {
    let server = TestServer::new();
    server.append(TOP_MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("TOP 1 0").await.starts_with("+OK "));
    while client.read_line().await != "." {}
    assert_eq!(
        client.command("STAT").await,
        format!("+OK 1 {}", TOP_MESSAGE.len())
    );
}
