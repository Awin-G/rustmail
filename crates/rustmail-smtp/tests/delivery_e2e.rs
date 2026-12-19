//! M2 投递管线端到端测试（协议级：`serve_connection` + 裸字节断言）。
//!
//! 覆盖：inbound 本地投递、RCPT 阶段拒绝矩阵（未知域/未知用户/配额/声明 SIZE）、
//! 超尺寸 552、submission 强制 AUTH 与发件人归属、外部收件人入队、STARTTLS 状态重置、
//! 20 连接并发投递互不污染。

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use common::*;
use rustmail_smtp::{
    BoxStream, DeliveryMetricsSnapshot, SessionOutcome, TlsUpgradeError, TlsUpgrader, UserRecord,
};

fn alice_record() -> UserRecord {
    UserRecord::new("alice")
        .with_sender("alice@example.com")
        .with_sender("sales@mail.example.com")
}

fn text_of(reply: &str) -> &str {
    reply.trim_end_matches("\r\n")
}

async fn begin_transaction(harness: &mut Harness, mail_from: &str, rcpt_to: &str) {
    harness.ehlo().await;
    harness.send_line(&format!("MAIL FROM:<{mail_from}>")).await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line(&format!("RCPT TO:<{rcpt_to}>")).await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
}

/// 发送 `DATA` 正文（`body` 必须以 CRLF 结尾），返回 `250` 应答。
async fn send_data(harness: &mut Harness, body: &str) -> String {
    harness.send_line("DATA").await;
    let reply = harness.expect_code(354).await;
    assert!(reply.starts_with("354 "), "DATA 应答: {reply}");
    harness.send(body.as_bytes()).await;
    harness.send(b".\r\n").await;
    harness.expect_code(250).await
}

fn header_of<'a>(bytes: &'a [u8], body: &[u8]) -> &'a [u8] {
    let index = bytes
        .windows(body.len())
        .position(|window| window == body)
        .expect("落盘内容必须包含原始正文");
    &bytes[..index]
}

#[tokio::test]
async fn inbound_local_delivery_writes_maildir_with_received_and_return_path() {
    let fixture = Fixture::with_users([UserRecord::new("alice")]);
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;

    begin_transaction(&mut harness, "sender@example.org", "alice@example.com").await;
    let body = "Subject: hello\r\n\
                From: sender@example.org\r\n\
                To: alice@example.com\r\n\
                \r\n\
                body line 1\r\n\
                body line 2\r\n";
    let reply = send_data(&mut harness, body).await;
    assert!(
        reply.starts_with("250 2.0.0"),
        "本地投递成功应答必须是 250 2.0.0: {reply}"
    );
    assert_eq!(harness.quit().await, SessionOutcome::Quit);

    let (path, bytes) = fixture.only_message("alice");
    assert_eq!(
        declared_size(&path),
        bytes.len() as u64,
        "Maildir 文件名的 ,S= 必须等于实际文件大小"
    );
    assert!(bytes.ends_with(body.as_bytes()), "正文必须原样保留（CRLF）");
    let header = String::from_utf8(header_of(&bytes, body.as_bytes()).to_vec()).unwrap();
    let header_text = header.as_str();

    assert!(
        header_text.starts_with("Return-Path: <sender@example.org>\r\n"),
        "第一行必须是最终投递写入的 Return-Path: {header_text:?}"
    );
    assert_eq!(header_text.matches("Return-Path:").count(), 1);
    assert_eq!(
        header_text.matches("Received:").count(),
        1,
        "只前插一条 Received"
    );
    assert!(
        header_text.contains("Received: from client.example ([unknown])")
            || header_text.contains("Received: from client.example by "),
        "Received 必须含 FROM/BY: {header_text:?}"
    );
    assert!(
        header_text.contains(" by mail.example.test (rustmail) with ESMTP id "),
        "Received 必须含 BY/WITH/ID 子句: {header_text:?}"
    );
    assert!(
        header_text.contains(" for <alice@example.com>; "),
        "单收件人事务必须带 FOR 子句: {header_text:?}"
    );
    assert!(
        header_text.contains(" +0000\r\n"),
        "日期必须是带显式偏移的 RFC 5322 格式: {header_text:?}"
    );

    let metrics = fixture.metrics();
    let return_path = "Return-Path: <sender@example.org>\r\n";
    assert_eq!(
        metrics,
        DeliveryMetricsSnapshot {
            messages: 1,
            local_delivered: 1,
            // bytes 统计 spool 文件内容（Received + 正文）；Return-Path 只在前插时存在。
            bytes: (bytes.len() - return_path.len()) as u64,
            ..DeliveryMetricsSnapshot::default()
        }
    );
}

#[tokio::test]
async fn rcpt_stage_rejects_unknown_domain_and_unknown_user() {
    let fixture = Fixture::with_users([UserRecord::new("alice")]);
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;

    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));

    harness.send_line("RCPT TO:<ghost@example.com>").await;
    let unknown_user = harness.expect_code(550).await;
    assert!(
        text_of(&unknown_user).starts_with("550 5.1.1 "),
        "未知用户必须在 RCPT 阶段 550 5.1.1: {unknown_user}"
    );

    harness.send_line("RCPT TO:<alice@other.example>").await;
    let relay = harness.expect_code(550).await;
    assert!(
        text_of(&relay).starts_with("550 5.7.1 "),
        "未认证会话向外部域必须在 RCPT 阶段 550 5.7.1: {relay}"
    );

    // 被拒绝的 RCPT 不能污染事务：同一连接仍可投递到本地用户。
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    let reply = send_data(&mut harness, "Subject: ok\r\n\r\nhi\r\n").await;
    assert!(reply.starts_with("250 2.0.0"));
    harness.quit().await;

    let metrics = fixture.metrics();
    assert_eq!(metrics.rejected_unknown_recipient, 1);
    assert_eq!(metrics.rejected_relay, 1);
    assert_eq!(metrics.local_delivered, 1);
}

#[tokio::test]
async fn quota_exhausted_is_rejected_at_rcpt_with_452_4_2_2() {
    let users = Arc::new(MemoryUsers::new([UserRecord::new("alice")]));
    let fixture = Fixture::new(
        FixtureOptions {
            quota_limit: 150,
            ..FixtureOptions::default()
        },
        Arc::clone(&users),
    );
    // 预置一封正好占满配额的邮件（服务尚未打开该用户 store，配额缓存首次读取即含占用）。
    prefill(&fixture, "alice", &[b'x'; 150]);

    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    let reply = harness.expect_code(452).await;
    assert!(
        text_of(&reply).starts_with("452 4.2.2 "),
        "配额不足必须在 RCPT 阶段回 452 4.2.2: {reply}"
    );
    harness.quit().await;

    assert_eq!(fixture.metrics().rejected_over_quota, 1);
    assert_eq!(fixture.metrics().local_delivered, 0);
}

#[tokio::test]
async fn quota_precheck_honours_declared_mail_size() {
    let fixture = Fixture::new(
        FixtureOptions {
            quota_limit: 1000,
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new([UserRecord::new("alice")])),
    );
    prefill(&fixture, "alice", &[b'x'; 900]);

    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness
        .send_line("MAIL FROM:<sender@example.org> SIZE=200")
        .await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    // 剩余 100 < 声明 200：RCPT 即拒绝，而不是收下正文再失败。
    harness.send_line("RCPT TO:<alice@example.com>").await;
    let reply = harness.expect_code(452).await;
    assert!(text_of(&reply).starts_with("452 4.2.2 "), "{reply}");
    harness.quit().await;
    assert_eq!(fixture.metrics().rejected_over_quota, 1);
}

#[tokio::test]
async fn oversize_message_gets_552_and_leaves_no_partial_file() {
    let fixture = Fixture::with_users([UserRecord::new("alice")]);
    let mut harness = Harness::start(&fixture, mta_config(200)).await;

    begin_transaction(&mut harness, "sender@example.org", "alice@example.com").await;
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));
    let big = format!("Subject: big\r\n\r\n{}\r\n", "A".repeat(400));
    harness.send(big.as_bytes()).await;
    harness.send(b".\r\n").await;
    let reply = harness.expect_code(552).await;
    assert!(
        text_of(&reply).starts_with("552 5.3.4 "),
        "超尺寸必须回 552 5.3.4（RFC 1870 §6.1）: {reply}"
    );
    harness.quit().await;

    assert!(
        fixture.new_files("alice").is_empty(),
        "超尺寸邮件不得落盘半截文件"
    );
    assert_eq!(fixture.metrics().aborted, 1);
    assert_eq!(fixture.metrics().local_delivered, 0);
}

#[tokio::test]
async fn submission_requires_auth_before_mail() {
    let fixture = Fixture::with_users([alice_record()]);
    let mut harness = Harness::start(&fixture, submissions_config()).await;

    let ehlo = harness.ehlo().await;
    assert!(
        ehlo.contains("AUTH PLAIN LOGIN"),
        "TLS 会话必须通告 AUTH: {ehlo}"
    );
    assert!(!ehlo.contains("STARTTLS"), "465 不得通告 STARTTLS: {ehlo}");

    harness.send_line("MAIL FROM:<alice@example.com>").await;
    let reply = harness.expect_code(530).await;
    assert!(
        text_of(&reply).starts_with("530 5.7.0 "),
        "未认证 MAIL 必须回 530 5.7.0（RFC 6409 §4.3）: {reply}"
    );
    harness.quit().await;
    assert_eq!(fixture.metrics().auth_success, 0);
}

#[tokio::test]
async fn submission_authenticated_send_uses_esmtpsa_and_delivers_locally() {
    let fixture = Fixture::with_users([alice_record(), UserRecord::new("bob")]);
    let mut harness = Harness::start(&fixture, submissions_config()).await;

    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;
    harness.send_line("MAIL FROM:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<bob@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    let reply = send_data(
        &mut harness,
        "From: alice@example.com\r\nSubject: from alice\r\n\r\nhi bob\r\n",
    )
    .await;
    assert!(reply.starts_with("250 2.0.0"), "{reply}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("bob");
    let text = String::from_utf8(bytes).unwrap();
    assert!(
        text.contains(" with ESMTPSA "),
        "TLS + AUTH 会话的 Received 必须用 ESMTPSA（RFC 3848 §1）: {text}"
    );
    assert!(text.contains("Return-Path: <alice@example.com>\r\n"));
    assert_eq!(fixture.metrics().auth_success, 1);
    assert_eq!(fixture.metrics().local_delivered, 1);
}

#[tokio::test]
async fn submission_rejects_sender_not_owned_by_account_but_allows_alias_domains() {
    let fixture = Fixture::with_users([alice_record(), UserRecord::new("bob")]);
    let mut harness = Harness::start(&fixture, submissions_config()).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;

    harness.send_line("MAIL FROM:<bob@example.com>").await;
    let denied = harness.expect_code(550).await;
    assert!(
        text_of(&denied).starts_with("550 5.7.1 "),
        "发件人不属于该用户必须 550 5.7.1: {denied}"
    );

    // 拒绝后会话仍可用：别名域（D18/D19）作为发件人必须被接受。
    harness
        .send_line("MAIL FROM:<sales@mail.example.com>")
        .await;
    assert!(
        harness.expect_code(250).await.starts_with("250 2.1.0"),
        "别名域发件人必须被接受"
    );
    harness.send_line("RCPT TO:<bob@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    let reply = send_data(
        &mut harness,
        "From: sales@mail.example.com\r\nSubject: alias\r\n\r\nx\r\n",
    )
    .await;
    assert!(reply.starts_with("250 2.0.0"));
    harness.quit().await;

    let (_, bytes) = fixture.only_message("bob");
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("Return-Path: <sales@mail.example.com>\r\n"));
    assert_eq!(fixture.metrics().rejected_sender, 1);
}

#[tokio::test]
async fn submission_external_recipient_is_enqueued_to_spool_with_meta() {
    let fixture = Fixture::with_users([alice_record()]);
    let mut harness = Harness::start(&fixture, submissions_config()).await;

    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;
    harness.send_line("MAIL FROM:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<friend@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    let reply = send_data(
        &mut harness,
        "From: alice@example.com\r\nSubject: outbound\r\n\r\nexternal body\r\n",
    )
    .await;
    assert!(
        reply.starts_with("250 2.0.0 Ok: queued as "),
        "外部收件人成功必须返回队列 ID: {reply}"
    );
    harness.quit().await;

    let files = fixture.queue_files();
    assert_eq!(files.len(), 2, "queue/ 应只有 .eml + .meta.json: {files:?}");
    let eml_path = files
        .iter()
        .find(|path| path.extension().is_some_and(|ext| ext == "eml"))
        .expect("缺少 .eml");
    let meta_path = files
        .iter()
        .find(|path| path.to_string_lossy().ends_with(".meta.json"))
        .expect("缺少 .meta.json");
    let eml = std::fs::read(eml_path).unwrap();
    let eml_text = String::from_utf8(eml.clone()).unwrap();
    assert!(
        eml_text.starts_with("Received: "),
        "队列正文必须已含 Received: {eml_text:?}"
    );
    assert!(
        !eml_text.contains("Return-Path:"),
        "中继/入队不写 Return-Path（RFC 5321 §4.4 仅最终投递）: {eml_text:?}"
    );
    assert!(eml_text.contains(" with ESMTPSA "));

    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(meta_path).unwrap()).unwrap();
    assert_eq!(meta["mail_from"], "<alice@example.com>");
    assert_eq!(meta["rcpt_to"][0], "friend@example.org");
    assert_eq!(meta["size"], eml.len() as u64);
    assert_eq!(meta["attempts"], 0);
    assert_eq!(meta["bounce_depth"], 0);
    assert!(meta["created_at"].as_i64().unwrap() > 0);
    assert_eq!(
        meta["id"].as_str().unwrap(),
        eml_path.file_stem().unwrap().to_str().unwrap()
    );

    assert_eq!(fixture.metrics().queued, 1);
    assert_eq!(fixture.metrics().local_delivered, 0);
    assert!(
        fixture.new_files("alice").is_empty(),
        "不得本地投递到发件人"
    );
}

#[tokio::test]
async fn starttls_resets_session_state_and_switches_capabilities() {
    let fixture = Fixture::with_users([alice_record()]);
    let mut harness = Harness::start_with(&fixture, submission_starttls_config(), EchoTls).await;

    let plain = harness.ehlo().await;
    assert!(
        plain.contains("STARTTLS"),
        "明文 EHLO 必须通告 STARTTLS: {plain}"
    );
    assert!(
        !plain.contains("AUTH PLAIN LOGIN"),
        "明文不得通告 AUTH: {plain}"
    );

    harness.send_line("STARTTLS").await;
    let ready = harness.expect_code(220).await;
    assert!(ready.starts_with("220 2.0.0 "), "{ready}");

    // RFC 3207 §4.2：握手后协议状态回到 S1，未重新 EHLO 的 MAIL 必须 503。
    harness.send_line("MAIL FROM:<alice@example.com>").await;
    let reset = harness.expect_code(503).await;
    assert!(
        text_of(&reset).starts_with("503 5.5.1 "),
        "STARTTLS 后状态必须重置: {reset}"
    );

    let encrypted = harness.ehlo().await;
    assert!(
        !encrypted.contains("STARTTLS"),
        "TLS 后不得再通告 STARTTLS: {encrypted}"
    );
    assert!(
        encrypted.contains("AUTH PLAIN LOGIN"),
        "TLS 后必须通告 AUTH: {encrypted}"
    );

    harness.auth_plain(AUTH_ALICE).await;
    harness.send_line("MAIL FROM:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.quit().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_concurrent_connections_deliver_without_cross_contamination() {
    let users: Vec<UserRecord> = (0..20)
        .map(|index| UserRecord::new(format!("user{index:02}")))
        .collect();
    let fixture = Arc::new(Fixture::with_users(users));

    let mut tasks = Vec::new();
    for index in 0..20 {
        let fixture = Arc::clone(&fixture);
        tasks.push(tokio::spawn(async move {
            let user = format!("user{index:02}");
            let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
            begin_transaction(
                &mut harness,
                &format!("sender{index:02}@example.org"),
                &format!("{user}@example.com"),
            )
            .await;
            let body = format!("Subject: msg-{index:02}\r\n\r\nunique-marker-{index:02}\r\n");
            let reply = send_data(&mut harness, &body).await;
            assert!(reply.starts_with("250 2.0.0"), "{reply}");
            assert_eq!(harness.quit().await, SessionOutcome::Quit);
        }));
    }
    for task in tasks {
        task.await.expect("并发投递任务失败");
    }

    for index in 0..20 {
        let user = format!("user{index:02}");
        let (path, bytes) = fixture.only_message(&user);
        let text = String::from_utf8(bytes).unwrap();
        let marker = format!("unique-marker-{index:02}");
        assert!(text.contains(&marker), "{user} 收到了别人的内容: {text}");
        assert_eq!(
            text.matches("unique-marker-").count(),
            1,
            "{user} 内容被污染"
        );
        assert!(text.contains(&format!("Return-Path: <sender{index:02}@example.org>\r\n")));
        assert_eq!(declared_size(&path), text.len() as u64);
    }
    assert_eq!(fixture.metrics().local_delivered, 20);
    assert_eq!(fixture.metrics().messages, 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_message_is_streamed_to_disk_with_constant_buffers() {
    let limit = 4 * 1024 * 1024;
    let fixture = Fixture::new(
        FixtureOptions {
            max_message_size: limit,
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new([UserRecord::new("alice")])),
    );
    let mut harness = Harness::start(&fixture, mta_config(limit)).await;

    begin_transaction(&mut harness, "sender@example.org", "alice@example.com").await;
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));

    // 约 2 MiB 正文：按 SMTP 行（≤998 octets）流式发送，服务端不得整封入内存。
    harness.send(b"Subject: large\r\n\r\n").await;
    let line = "0123456789abcdef".repeat(56); // 896 octets
    let mut body = String::new();
    for _ in 0..2400 {
        harness.send(format!("{line}\r\n").as_bytes()).await;
        body.push_str(&line);
        body.push_str("\r\n");
    }
    harness.send(b".\r\n").await;
    let reply = harness.expect_code(250).await;
    assert!(reply.starts_with("250 2.0.0"), "{reply}");
    harness.quit().await;

    let (path, bytes) = fixture.only_message("alice");
    assert!(bytes.len() > 2 * 1024 * 1024, "落盘大小 {}", bytes.len());
    assert!(
        bytes.ends_with(body.as_bytes()),
        "正文必须完整（流式写入不截断）"
    );
    assert_eq!(
        declared_size(&path),
        bytes.len() as u64,
        "流式落盘后 ,S= 必须等于真实大小"
    );
    assert_eq!(fixture.metrics().local_delivered, 1);
}

#[tokio::test]
async fn mixed_local_and_external_recipients_deliver_and_queue() {
    let fixture = Fixture::with_users([alice_record(), UserRecord::new("bob")]);
    let mut harness = Harness::start(&fixture, submissions_config()).await;

    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;
    harness.send_line("MAIL FROM:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<bob@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    harness.send_line("RCPT TO:<friend@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));

    let reply = send_data(
        &mut harness,
        "From: alice@example.com\r\nSubject: mixed\r\n\r\nboth\r\n",
    )
    .await;
    assert!(reply.starts_with("250 2.0.0 Ok: queued as "), "{reply}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("bob");
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("Return-Path: <alice@example.com>\r\n"));
    assert!(text.contains("mixed"));
    assert_eq!(fixture.queue_files().len(), 2);
    assert_eq!(fixture.metrics().local_delivered, 1);
    assert_eq!(fixture.metrics().queued, 1);
}

/// 握手必定失败的升级器：验证「220 之后握手失败 → 直接断开，不再发 SMTP 应答」。
struct FailingTls;

#[async_trait]
impl TlsUpgrader for FailingTls {
    async fn upgrade(&mut self, _io: BoxStream) -> Result<BoxStream, TlsUpgradeError> {
        Err(TlsUpgradeError::new("模拟 TLS 握手失败"))
    }
}

#[tokio::test]
async fn starttls_handshake_failure_closes_connection_without_smtp_reply() {
    let fixture = Fixture::with_users([alice_record()]);
    let mut harness = Harness::start_with(&fixture, submission_starttls_config(), FailingTls).await;

    harness.ehlo().await;
    harness.send_line("STARTTLS").await;
    assert!(harness.expect_code(220).await.starts_with("220 2.0.0 "));

    // 已回 220 之后不能再发 SMTP 应答；连接直接被关闭（RFC 3207 §4）。
    let mut leftover = Vec::new();
    let read = tokio::time::timeout(
        READ_TIMEOUT,
        tokio::io::AsyncReadExt::read_to_end(harness.client.get_mut(), &mut leftover),
    )
    .await
    .expect("握手失败后连接应被关闭")
    .expect("读失败");
    assert_eq!(read, 0, "握手失败后不得再写任何字节: {leftover:?}");
    assert!(leftover.is_empty());

    let result = harness.finish_result().await;
    assert!(
        matches!(result, Err(rustmail_smtp::SessionError::Tls(_))),
        "握手错误必须以 SessionError::Tls 结束: {result:?}"
    );
    assert_eq!(fixture.metrics().messages, 0);
    assert_eq!(fixture.metrics().local_delivered, 0);
}
