//! `FETCH` 数据项 / 部分取 / section / `\Seen` 语义（`imap-core.md` §8、§15）。

mod support;

use support::TestServer;

const MESSAGE: &[u8] = b"From: Alice <alice@example.com>\r\n\
Subject: hello\r\n\
To: bob@example.com\r\n\
Date: Tue, 1 Feb 1994 12:34:56 +0800\r\n\
\r\n\
body text\r\n";

const MULTIPART: &[u8] = b"From: alice@example.com\r\n\
Subject: multi\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\
\r\n\
--b\r\n\
Content-Type: text/plain; charset=UTF-8\r\n\
\r\n\
part one\r\n\
--b\r\n\
Content-Type: text/plain\r\n\
\r\n\
part two\r\n\
--b--\r\n";

fn header_len(message: &[u8]) -> usize {
    message
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("头部结束")
        + 4
}

#[tokio::test]
async fn fetch_metadata_items() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client
        .command("a1", "FETCH 1 (FLAGS UID RFC822.SIZE INTERNALDATE)")
        .await;
    output.assert_tagged("a1 OK");
    let line = &output.lines[0];
    assert!(line.starts_with("* 1 FETCH ("), "{line}");
    assert!(line.contains("FLAGS ("), "{line}");
    assert!(line.contains("UID 1"), "{line}");
    assert!(
        line.contains(&format!("RFC822.SIZE {}", MESSAGE.len())),
        "{line}"
    );
    assert!(line.contains("INTERNALDATE \""), "{line}");
    let date = line
        .split("INTERNALDATE \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("INTERNALDATE 值");
    assert_eq!(
        date.len(),
        26,
        "格式必须是 dd-Mon-yyyy hh:mm:ss +zzzz: {date}"
    );
    assert!(date.ends_with(" +0000"), "{date}");
}

#[tokio::test]
async fn uid_fetch_includes_uid_but_plain_fetch_does_not() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");

    let uid_mode = client.command("a1", "UID FETCH 1:* (FLAGS)").await;
    uid_mode.assert_tagged("a1 OK");
    for line in &uid_mode.lines {
        assert!(line.contains("UID "), "UID FETCH 必须含 UID: {line}");
    }
    let plain = client.command("a2", "FETCH 1:* FLAGS").await;
    for line in &plain.lines {
        assert!(!line.contains("UID "), "普通 FETCH 不应含 UID: {line}");
    }
}

#[tokio::test]
async fn body_peek_does_not_set_seen() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let peek = client.command("a1", "FETCH 1 BODY.PEEK[]").await;
    peek.assert_tagged("a1 OK");
    assert_eq!(peek.literals.len(), 1);
    assert_eq!(peek.literals[0], MESSAGE);
    assert!(
        peek.lines[0].contains("BODY[] {"),
        "响应名必须是 BODY[]: {:?}",
        peek.lines[0]
    );
    let flags = client.command("a2", "FETCH 1 FLAGS").await;
    assert!(
        !flags.text().contains("\\Seen"),
        "PEEK 不得置 \\Seen: {flags:?}"
    );
}

#[tokio::test]
async fn body_fetch_sets_seen_and_reports_flags() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 BODY[]").await;
    output.assert_tagged("a1 OK");
    assert_eq!(output.literals[0], MESSAGE);
    let text = output.text();
    assert!(
        text.contains("FLAGS (") && text.contains("\\Seen"),
        "隐式置 \\Seen 后 SHOULD 带 FLAGS: {output:?}"
    );
    let flags = client.command("a2", "FETCH 1 FLAGS").await;
    assert!(flags.text().contains("\\Seen"), "{flags:?}");
}

#[tokio::test]
async fn body_section_partial_within_range() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 BODY.PEEK[]<0.10>").await;
    output.assert_tagged("a1 OK");
    assert!(
        output.lines[0].contains("BODY[]<0> {10}"),
        "partial 只回显 origin: {:?}",
        output.lines[0]
    );
    assert_eq!(output.literals[0], MESSAGE[..10]);
}

#[tokio::test]
async fn body_section_partial_past_end_returns_empty_literal() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 BODY.PEEK[]<9999.10>").await;
    output.assert_tagged("a1 OK");
    assert!(
        output.lines[0].contains("BODY[]<9999> {0}"),
        "{:?}",
        output.lines[0]
    );
    assert!(
        output.literals.iter().all(Vec::is_empty),
        "空 literal 不产生内容块: {output:?}"
    );
}

#[tokio::test]
async fn rfc822_header_returns_header_only() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 RFC822.HEADER").await;
    output.assert_tagged("a1 OK");
    let literal = &output.literals[0];
    assert!(literal.ends_with(b"\r\n\r\n"), "头部必须含结尾空行");
    assert!(String::from_utf8_lossy(literal).contains("Subject: hello"));
    assert!(!String::from_utf8_lossy(literal).contains("body text"));
    assert!(output.lines[0].contains("RFC822.HEADER {"));
}

#[tokio::test]
async fn header_fields_section_filters_and_echoes_origin() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client
        .command("a1", "FETCH 1 BODY.PEEK[HEADER.FIELDS (from SUBJECT)]")
        .await;
    output.assert_tagged("a1 OK");
    let literal = String::from_utf8_lossy(&output.literals[0]).into_owned();
    assert!(literal.contains("From: Alice"), "{literal}");
    assert!(literal.contains("Subject: hello"), "{literal}");
    assert!(!literal.contains("To: bob"), "{literal}");
    assert!(literal.ends_with("\r\n\r\n"), "{literal}");
    assert!(
        output.lines[0].contains("BODY[HEADER.FIELDS (from SUBJECT)]"),
        "必须回显客户端字段名: {:?}",
        output.lines[0]
    );
}

#[tokio::test]
async fn text_section_starts_after_header() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 BODY.PEEK[TEXT]").await;
    output.assert_tagged("a1 OK");
    assert_eq!(output.literals[0], &MESSAGE[header_len(MESSAGE)..]);
}

#[tokio::test]
async fn multipart_sections_are_addressable() {
    let server = TestServer::new();
    server.append("INBOX", MULTIPART);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client
        .command("a1", "FETCH 1 (BODY.PEEK[1] BODY.PEEK[2])")
        .await;
    output.assert_tagged("a1 OK");
    assert_eq!(output.literals[0], b"part one");
    assert_eq!(output.literals[1], b"part two");
}

#[tokio::test]
async fn missing_part_returns_no_not_bad() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 BODY[9]").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[NONEXISTENT]"), "{output:?}");
}

#[tokio::test]
async fn fetch_on_empty_mailbox_returns_ok_with_no_untagged() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1:* FLAGS").await;
    output.assert_tagged("a1 OK");
    assert!(output.lines.is_empty(), "{output:?}");
}

#[tokio::test]
async fn envelope_contains_addresses() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 ENVELOPE").await;
    output.assert_tagged("a1 OK");
    let line = &output.lines[0];
    assert!(line.contains("ENVELOPE ("), "{line}");
    assert!(line.contains("\"hello\""), "{line}");
    assert!(line.contains("\"alice\""), "{line}");
    assert!(line.contains("\"example.com\""), "{line}");
}

#[tokio::test]
async fn bodystructure_describes_singlepart_message() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 BODYSTRUCTURE").await;
    output.assert_tagged("a1 OK");
    let line = &output.lines[0];
    assert!(line.contains("BODYSTRUCTURE (\"TEXT\" \"PLAIN\""), "{line}");
}

#[tokio::test]
async fn all_macro_expands_to_four_items() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 ALL").await;
    output.assert_tagged("a1 OK");
    let line = &output.lines[0];
    for item in ["FLAGS (", "INTERNALDATE ", "RFC822.SIZE ", "ENVELOPE ("] {
        assert!(line.contains(item), "ALL 宏缺少 {item}: {line}");
    }
}

#[tokio::test]
async fn fetch_multiple_messages_have_ascending_seq() {
    let server = TestServer::new();
    server.append("INBOX", b"Subject: 1\r\n\r\none\r\n");
    server.append("INBOX", b"Subject: 2\r\n\r\ntwo\r\n");
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1:* FLAGS").await;
    assert_eq!(output.lines.len(), 2, "{output:?}");
    assert!(output.lines[0].starts_with("* 1 FETCH"), "{output:?}");
    assert!(output.lines[1].starts_with("* 2 FETCH"), "{output:?}");
}

#[tokio::test]
async fn uid_set_star_includes_last_message_even_when_start_exceeds_max() {
    let server = TestServer::new();
    server.append("INBOX", b"Subject: 1\r\n\r\none\r\n");
    server.append("INBOX", b"Subject: 2\r\n\r\ntwo\r\n");
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    // RFC 3501 §6.4.8：559 > 最大 UID 时 `559:*` 按端点排序后仍命中最后一封（UID 2）。
    let output = client.command("a1", "UID FETCH 559:* FLAGS").await;
    output.assert_tagged("a1 OK");
    assert_eq!(output.lines.len(), 1, "{output:?}");
    assert!(output.lines[0].contains("UID 2"), "{output:?}");
}

#[tokio::test]
async fn uid_fetch_unknown_uid_is_ok_with_no_results() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "UID FETCH 999999 FLAGS").await;
    output.assert_tagged("a1 OK");
    assert!(output.lines.is_empty(), "{output:?}");
}

#[tokio::test]
async fn rfc822_alias_returns_full_message_with_its_own_name() {
    let server = TestServer::new();
    server.append("INBOX", MESSAGE);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 RFC822").await;
    output.assert_tagged("a1 OK");
    assert_eq!(output.literals[0], MESSAGE);
    assert!(
        output.lines[0].contains("RFC822 {"),
        "{:?}",
        output.lines[0]
    );
}

#[tokio::test]
async fn fetch_large_message_streams_in_chunks() {
    let server = TestServer::new();
    let mut message = b"From: big@example.com\r\nSubject: big\r\n\r\n".to_vec();
    message.extend(std::iter::repeat_n(b'y', 5 * 1024 * 1024));
    message.extend_from_slice(b"\r\n");
    server.append("INBOX", &message);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 BODY.PEEK[]").await;
    output.assert_tagged("a1 OK");
    assert_eq!(output.literals[0].len(), message.len());
    assert_eq!(output.literals[0], message);
    // 部分取跨越 64 KiB 流式块边界。
    let partial = client.command("a2", "FETCH 1 BODY.PEEK[]<65530.20>").await;
    partial.assert_tagged("a2 OK");
    assert_eq!(partial.literals[0], message[65530..65550]);
}
