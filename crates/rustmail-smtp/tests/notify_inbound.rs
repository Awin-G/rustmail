//! 入站拒收通知的端到端测试（协议级：`serve_connection` + 裸字节断言）。
//!
//! 覆盖 `docs/architecture/notifications.md` 的验收点：
//! - 各触发点各生成 1 封（DATA 超限 / 单行超限 / RCPT 配额 / 投递阶段失败 / SPF 拒绝 / 未知收件人）；
//! - 内容字段齐全：主题（RFC 2047）、阶段、原因、应答码+增强码、对端、MAIL FROM/RCPT TO、日志指引，
//!   且不含堆栈与内部路径；
//! - 防环：空反向路径、`Auto-Submitted`/`X-Rustmail-*` 一律不发；
//! - 限流与冷却：每收件人每小时上限、`(peer, from, reason)` 冷却窗口、超限指标；
//! - `enabled = false` 不生成；**SMTP 应答逐字节不变**；
//! - 通知投递失败不产生二次通知、不 panic；
//! - 与投递期过滤器隔离（通知不被用户规则搬走）。

mod common;

use std::sync::Arc;

use common::*;
use rustmail_filters::rule::{Action, Condition, Field, Op, Rule};
use rustmail_mailauth::MockResolver;
use rustmail_smtp::SessionOutcome;
use rustmail_smtp::UserRecord;
use rustmail_smtp::mailauth::{MailAuth, MailAuthSettings};
use rustmail_smtp::{NotifyConfig, NotifyMetricsSnapshot};

/// 默认通知配置（与 `[notify]` 缺省值一致）。
fn notify() -> NotifyConfig {
    NotifyConfig {
        enabled: true,
        max_per_hour: 10,
        cooldown_secs: 60,
        notify_admin: false,
        notify_temp_failures: false,
        admin_account: "postmaster".to_string(),
    }
}

fn with_temp_failures() -> NotifyConfig {
    NotifyConfig {
        notify_temp_failures: true,
        ..notify()
    }
}

fn fixture(options: FixtureOptions, users: Vec<UserRecord>) -> Fixture {
    Fixture::new(options, Arc::new(MemoryUsers::new(users)))
}

fn notify_fixture(options: FixtureOptions, users: Vec<UserRecord>) -> Fixture {
    fixture(
        FixtureOptions {
            notify: Some(notify()),
            ..options
        },
        users,
    )
}

/// 断言通知邮件的通用不变量。
fn assert_notification_shape(raw: &[u8], expected_subject: &str) {
    let head = String::from_utf8_lossy(raw);
    let header_block = head
        .split("\r\n\r\n")
        .next()
        .unwrap_or_default()
        .to_string();
    assert!(
        header_block.starts_with("Return-Path: <postmaster@mail.example.test>\r\n"),
        "通知必须由 postmaster@<hostname> 发出: {header_block:?}"
    );
    assert!(
        header_block.contains("From: postmaster@mail.example.test\r\n"),
        "From 必须是 postmaster: {header_block:?}"
    );
    assert!(header_block.contains("Auto-Submitted: auto-generated\r\n"));
    assert!(header_block.contains("X-Rustmail-Notification: inbound-reject\r\n"));
    assert!(
        header_block.contains("Message-ID: <"),
        "必须有唯一 Message-ID: {header_block:?}"
    );
    assert_eq!(subject_of(raw), expected_subject);
    // 只允许 CRLF：不允许裸 LF/CR（RFC 5321 §2.3.8）。
    let stripped = head.replace("\r\n", "");
    assert!(!stripped.contains('\n') && !stripped.contains('\r'));
    // 不含堆栈与内部路径。
    for forbidden in [
        "panicked",
        "Backtrace",
        " at src/",
        "crates/rustmail-smtp",
        "/var/spool",
        "/etc/rustmail",
    ] {
        assert!(
            !head.contains(forbidden),
            "通知不得包含 {forbidden:?}:\n{head}"
        );
    }
}

/// 断言正文里的“排查入口”。
fn assert_log_hint(raw: &[u8]) {
    let body = body_of(raw);
    assert!(
        body.contains("查看详细日志：\r\n  journalctl -u rustmail --since '"),
        "必须给出 journalctl 指引: {body}"
    );
    assert!(
        body.contains("| grep '") && body.contains("'\r\n"),
        "journalctl 指引必须带消息 ID grep: {body}"
    );
    assert!(
        body.contains("或在管理面板「审计日志」按时间筛选：https://mail.example.test/ （登录后）"),
        "必须给出审计面板指引: {body}"
    );
}

// ---- 触发点 1：DATA 超过单封上限 ----

#[tokio::test]
async fn data_too_big_notifies_recipient_with_full_facts() {
    let fixture = notify_fixture(
        FixtureOptions {
            max_message_size: 2048,
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(2048)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));
    harness.send(b"Subject: big\r\n\r\n").await;
    let line = format!("{}\r\n", "a".repeat(500));
    for _ in 0..10 {
        harness.send(line.as_bytes()).await;
    }
    harness.send(b".\r\n").await;
    let reply = harness.expect_code(552).await;
    assert!(reply.starts_with("552 5.3.4"), "超大邮件应答: {reply}");
    assert_eq!(harness.quit().await, SessionOutcome::Quit);

    let messages = fixture.wait_inbox_messages("alice", 1).await;
    assert_eq!(messages.len(), 1, "拒收必须留下恰好一封通知");
    let raw = &messages[0];
    assert_notification_shape(raw, "[rustmail] 投递被拒：邮件超过本站允许的单封大小上限");
    let body = body_of(raw);
    assert!(body.contains("阶段：DATA（正文接收与内容检查）"));
    assert!(body.contains("原因：邮件超过本站允许的单封大小上限"));
    assert!(body.contains("SMTP 应答：552 5.3.4"));
    assert!(body.contains("对端 HELO：client.example"));
    assert!(body.contains("MAIL FROM：<sender@example.org>"));
    assert!(body.contains("RCPT TO：<alice@example.com>"));
    assert_log_hint(raw);

    let metrics = fixture.wait_notify_sent(1).await;
    assert_eq!(metrics.sent, 1);
    assert_eq!(metrics.failed, 0);
    assert_eq!(metrics.suppressed_total(), 0);
}

// ---- 触发点 2：DATA 单行超长（内容语法不合法） ----

#[tokio::test]
async fn data_line_too_long_notifies_recipient() {
    let fixture = notify_fixture(
        FixtureOptions {
            max_message_size: 64 * 1024,
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(64 * 1024)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));
    let long_line = format!("Subject: x\r\n\r\n{}\r\n", "b".repeat(1200));
    harness.send(long_line.as_bytes()).await;
    harness.send(b".\r\n").await;
    let reply = harness.expect_code(500).await;
    assert!(reply.starts_with("500 5.5.2"), "单行超长应答: {reply}");
    assert_eq!(harness.quit().await, SessionOutcome::Quit);

    let messages = fixture.wait_inbox_messages("alice", 1).await;
    let body = body_of(&messages[0]);
    assert!(body.contains("阶段：DATA（正文接收与内容检查）"));
    assert!(body.contains("原因：邮件内容超出协议单行上限（格式不合法）"));
    assert!(body.contains("SMTP 应答：500 5.5.2"));
    assert_eq!(fixture.wait_notify_sent(1).await.sent, 1);
}

// ---- 触发点 3：RCPT 阶段配额不足（4xx，需显式开关） ----

/// 配额 1 MiB，预置 900 KiB：`remaining ≈ 100 KiB`，可用 `SIZE=` 触发 452 且留够空间放通知。
fn quota_fixture(notify: NotifyConfig) -> Fixture {
    let fixture = fixture(
        FixtureOptions {
            max_message_size: 1024 * 1024,
            quota_limit: 1024 * 1024,
            notify: Some(notify),
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice")],
    );
    prefill(&fixture, "alice", &vec![b'x'; 900 * 1024]);
    fixture
}

#[tokio::test]
async fn rcpt_quota_rejection_notifies_recipient_when_temp_failures_enabled() {
    let fixture = quota_fixture(with_temp_failures());
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness
        .send_line("MAIL FROM:<sender@example.org> SIZE=200000")
        .await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    let reply = harness.expect_code(452).await;
    assert!(reply.starts_with("452 4.2.2"), "配额不足应答: {reply}");
    harness.quit().await;

    let raw = fixture.wait_notification("alice").await;
    let body = body_of(&raw);
    assert!(body.contains("阶段：RCPT（收件人检查）"));
    assert!(body.contains("原因：收件箱配额不足"));
    assert!(body.contains("SMTP 应答：452 4.2.2"));
    assert!(body.contains("RCPT TO：<alice@example.com>"));
    assert_log_hint(&raw);
    assert_eq!(fixture.wait_notify_sent(1).await.sent, 1);
}

#[tokio::test]
async fn rcpt_quota_rejection_is_suppressed_by_default() {
    // 默认 notify_temp_failures = false：4xx 不通知（避免与 DSN delayed 重复）。
    let fixture = quota_fixture(notify());
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness
        .send_line("MAIL FROM:<sender@example.org> SIZE=200000")
        .await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(452).await.starts_with("452 4.2.2"));
    harness.quit().await;
    fixture.settle().await;

    assert!(
        fixture.mailbox_files("alice", "INBOX").len() == 1,
        "只有预置邮件"
    );
    let metrics = fixture.notify_metrics();
    assert_eq!(metrics.sent, 0);
    assert_eq!(metrics.suppressed_temp_failure, 1);
}

// ---- 触发点 4：未知收件人（管理员兜底） ----

#[tokio::test]
async fn unknown_recipient_is_not_notified_without_admin_fallback() {
    let fixture = notify_fixture(FixtureOptions::default(), vec![UserRecord::new("alice")]);
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<ghost@example.com>").await;
    let reply = harness.expect_code(550).await;
    assert!(reply.starts_with("550 5.1.1"), "未知用户应答: {reply}");
    harness.quit().await;
    fixture.settle().await;

    assert!(fixture.mailbox_files("alice", "INBOX").is_empty());
    let metrics = fixture.notify_metrics();
    assert_eq!(metrics.sent, 0);
    assert_eq!(metrics.suppressed_no_recipient, 1);
}

#[tokio::test]
async fn unknown_recipient_notifies_admin_when_enabled() {
    let fixture = fixture(
        FixtureOptions {
            notify: Some(NotifyConfig {
                notify_admin: true,
                ..notify()
            }),
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice"), UserRecord::new("postmaster")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<ghost@example.com>").await;
    assert!(harness.expect_code(550).await.starts_with("550 5.1.1"));
    harness.quit().await;

    let messages = fixture.wait_inbox_messages("postmaster", 1).await;
    let raw = &messages[0];
    let body = body_of(raw);
    assert!(body.contains("阶段：RCPT（收件人检查）"));
    assert!(body.contains("原因：收件人邮箱不存在或已不可用"));
    assert!(body.contains("SMTP 应答：550 5.1.1"));
    assert!(
        body.contains("本通知投递给管理员：拒收发生在确定收件人之前，或收件人邮箱不可用。"),
        "管理员兜底必须说明原因: {body}"
    );
    assert_eq!(
        header_value(raw, "To").as_deref(),
        Some("<postmaster@mail.example.test>")
    );
    assert!(fixture.mailbox_files("alice", "INBOX").is_empty());
}

// ---- 触发点 5：SPF 强制拒绝（MAIL 阶段，只能走管理员兜底） ----

fn spf_fixture(notify: NotifyConfig, with_postmaster: bool) -> Fixture {
    let resolver = Arc::new(MockResolver::default());
    resolver.set_txt("example.org", "v=spf1 -all");
    let mailauth = Arc::new(
        MailAuth::open(
            MailAuthSettings {
                enabled: true,
                spf_enforce: true,
                dmarc_enforce: false,
                dkim_verify: false,
                max_verify_bytes: 25 * 1024 * 1024,
                dkim_keys: Vec::new(),
            },
            resolver as Arc<dyn rustmail_mailauth::DnsResolver>,
        )
        .expect("初始化 MailAuth"),
    );
    let mut users = vec![UserRecord::new("alice")];
    if with_postmaster {
        users.push(UserRecord::new("postmaster"));
    }
    fixture(
        FixtureOptions {
            mailauth: Some(mailauth),
            notify: Some(notify),
            ..FixtureOptions::default()
        },
        users,
    )
}

async fn spf_start(fixture: &Fixture) -> Harness {
    let peer = "192.0.2.10:40000".parse().expect("测试对端地址");
    let mut harness = Harness::start_with_peer(fixture, mta_config(1024 * 1024), peer).await;
    harness.ehlo().await;
    harness
}

#[tokio::test]
async fn spf_rejection_notifies_admin_when_enabled() {
    let fixture = spf_fixture(
        NotifyConfig {
            notify_admin: true,
            ..notify()
        },
        true,
    );
    let mut harness = spf_start(&fixture).await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    let reply = harness.expect_code(550).await;
    assert!(reply.starts_with("550 5.7.23"), "SPF 拒绝应答: {reply}");
    harness.quit().await;

    let messages = fixture.wait_inbox_messages("postmaster", 1).await;
    let raw = &messages[0];
    let body = body_of(raw);
    assert!(body.contains("阶段：MAIL（信封发件人检查）"));
    assert!(body.contains("原因：SPF 校验失败（发件服务器不在发件域授权列表内）"));
    assert!(body.contains("SMTP 应答：550 5.7.23"));
    assert!(body.contains("对端 IP：192.0.2.10"));
    assert!(body.contains("MAIL FROM：<sender@example.org>"));
    assert!(body.contains("RCPT TO：（无：拒收发生在收件人被确认之前）"));
    assert_log_hint(raw);
    assert_eq!(fixture.wait_notify_sent(1).await.sent, 1);
}

#[tokio::test]
async fn spf_rejection_without_postmaster_records_failure_without_cascade() {
    // notify_admin 打开但本地没有 postmaster：只记指标，不 panic、不再发通知。
    let fixture = spf_fixture(
        NotifyConfig {
            notify_admin: true,
            ..notify()
        },
        false,
    );
    let mut harness = spf_start(&fixture).await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(550).await.starts_with("550 5.7.23"));
    harness.quit().await;
    fixture.settle().await;

    let metrics = fixture.wait_notify_failed(1).await;
    assert_eq!(metrics.sent, 0);
    assert_eq!(metrics.failed, 1, "缺 postmaster 属于投递失败");
    assert!(fixture.mailbox_files("alice", "INBOX").is_empty());
}

// ---- 防环：空反向路径 / 自动生成物 ----

#[tokio::test]
async fn null_sender_rejection_is_suppressed_as_loop() {
    let fixture = quota_fixture(with_temp_failures());
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    // 退信/MDN 的空反向路径：RFC 5321 §4.5.5 规定不得回复。
    harness.send_line("MAIL FROM:<> SIZE=200000").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(452).await.starts_with("452 4.2.2"));
    harness.quit().await;
    fixture.settle().await;

    assert_eq!(
        fixture.mailbox_files("alice", "INBOX").len(),
        1,
        "只有预置邮件"
    );
    let metrics = fixture.notify_metrics();
    assert_eq!(metrics.sent, 0);
    assert_eq!(metrics.suppressed_loop, 1);
}

#[tokio::test]
async fn auto_submitted_original_is_suppressed_as_loop() {
    let fixture = notify_fixture(
        FixtureOptions {
            max_message_size: 2048,
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(2048)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));
    // 自动生成的邮件（DSN/自动回复）被拒时不再回通知。
    harness
        .send(b"Subject: delivery status\r\nAuto-Submitted: auto-generated\r\n\r\n")
        .await;
    let line = format!("{}\r\n", "c".repeat(500));
    for _ in 0..10 {
        harness.send(line.as_bytes()).await;
    }
    harness.send(b".\r\n").await;
    assert!(harness.expect_code(552).await.starts_with("552 5.3.4"));
    harness.quit().await;
    fixture.settle().await;

    assert!(fixture.mailbox_files("alice", "INBOX").is_empty());
    let metrics = fixture.notify_metrics();
    assert_eq!(metrics.sent, 0);
    assert_eq!(metrics.suppressed_loop, 1);
}

// ---- 限流与冷却 ----

#[tokio::test]
async fn cooldown_deduplicates_repeated_rejections() {
    let fixture = quota_fixture(with_temp_failures());
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness
        .send_line("MAIL FROM:<sender@example.org> SIZE=200000")
        .await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    for _ in 0..2 {
        harness.send_line("RCPT TO:<alice@example.com>").await;
        assert!(harness.expect_code(452).await.starts_with("452 4.2.2"));
    }
    harness.quit().await;

    let raw = fixture.wait_notification("alice").await;
    assert!(body_of(&raw).contains("原因：收件箱配额不足"));
    // 1 封预置邮件 + 1 封通知：同一冷却窗口内的第二封被去重。
    assert_eq!(
        fixture.mailbox_files("alice", "INBOX").len(),
        2,
        "同一 (peer, from, reason) 在冷却窗口内只发一封"
    );
    let metrics = fixture.wait_notify_sent(1).await;
    assert_eq!(metrics.sent, 1);
    assert_eq!(metrics.suppressed_cooldown, 1);
}

#[tokio::test]
async fn per_recipient_hourly_limit_caps_notifications() {
    let fixture = quota_fixture(NotifyConfig {
        cooldown_secs: 0,
        max_per_hour: 2,
        notify_temp_failures: true,
        ..notify()
    });
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness
        .send_line("MAIL FROM:<sender@example.org> SIZE=200000")
        .await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    for _ in 0..3 {
        harness.send_line("RCPT TO:<alice@example.com>").await;
        assert!(harness.expect_code(452).await.starts_with("452 4.2.2"));
    }
    harness.quit().await;

    let messages = fixture.wait_inbox_messages("alice", 3).await;
    assert_eq!(messages.len(), 3, "1 封预置 + 2 封通知（每小时上限 2）");
    let metrics = fixture.wait_notify_sent(2).await;
    assert_eq!(metrics.sent, 2);
    assert_eq!(metrics.suppressed_rate_limit, 1);
    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains("notify_suppressed_total{reason=\"rate_limit\"} 1"),
        "指标必须带 reason 标签: {rendered}"
    );
}

// ---- 开关与“应答不变” ----

#[tokio::test]
async fn notifications_disabled_generates_nothing() {
    let fixture = fixture(
        FixtureOptions {
            max_message_size: 2048,
            notify: Some(NotifyConfig {
                enabled: false,
                ..notify()
            }),
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice")],
    );
    assert!(!fixture.service.has_notify(), "enabled=false 不建通知状态");
    let mut harness = Harness::start(&fixture, mta_config(2048)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));
    let line = format!("{}\r\n", "d".repeat(500));
    for _ in 0..10 {
        harness.send(line.as_bytes()).await;
    }
    harness.send(b".\r\n").await;
    assert!(harness.expect_code(552).await.starts_with("552 5.3.4"));
    harness.quit().await;
    fixture.settle().await;

    assert!(fixture.mailbox_files("alice", "INBOX").is_empty());
    assert_eq!(fixture.notify_metrics(), NotifyMetricsSnapshot::default());
}

/// 同一拒绝场景跑一遍，返回 `DATA` 结束时的**原始应答字节**。
async fn too_big_reply_bytes(notify: Option<NotifyConfig>) -> Vec<u8> {
    let expect_notification = notify.is_some();
    let fixture = fixture(
        FixtureOptions {
            max_message_size: 2048,
            notify,
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(2048)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));
    let line = format!("{}\r\n", "e".repeat(500));
    for _ in 0..10 {
        harness.send(line.as_bytes()).await;
    }
    harness.send(b".\r\n").await;
    let (_, raw) = harness.reply().await;
    harness.quit().await;
    if expect_notification {
        // 通知确实生成了（否则“应答不变”这条断言没有意义）。
        fixture.wait_inbox_messages("alice", 1).await;
    }
    raw
}

#[tokio::test]
async fn smtp_reply_bytes_are_identical_with_and_without_notification() {
    let without = too_big_reply_bytes(None).await;
    let with = too_big_reply_bytes(Some(notify())).await;
    assert_eq!(
        with,
        without,
        "通知绝不允许改变客户端看到的应答字节：with={:?} without={:?}",
        String::from_utf8_lossy(&with),
        String::from_utf8_lossy(&without)
    );
    assert!(without.starts_with(b"552 5.3.4 "));
}

// ---- 通知投递失败：不级联、不 panic ----

#[tokio::test]
async fn notification_delivery_failure_does_not_cascade() {
    // 配额 900 B：原邮件（3000 B）在投递阶段失败；通知（≈1.3 KiB）也放不下。
    let fixture = fixture(
        FixtureOptions {
            max_message_size: 4096,
            quota_limit: 900,
            notify: Some(with_temp_failures()),
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(4096)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));
    harness.send(b"Subject: too big for quota\r\n\r\n").await;
    let line = format!("{}\r\n", "f".repeat(500));
    for _ in 0..6 {
        harness.send(line.as_bytes()).await;
    }
    harness.send(b".\r\n").await;
    // 投递阶段配额不足 → 452；通知投递失败不得改变这个应答。
    let reply = harness.expect_code(452).await;
    assert!(reply.starts_with("452 4.2.2"), "投递阶段配额应答: {reply}");
    // 连接仍可正常关闭（没有 panic 打断会话）。
    assert_eq!(harness.quit().await, SessionOutcome::Quit);
    fixture.settle().await;

    assert!(fixture.mailbox_files("alice", "INBOX").is_empty());
    let metrics = fixture.wait_notify_failed(1).await;
    assert_eq!(metrics.sent, 0);
    assert_eq!(metrics.failed, 1, "通知投递失败必须只记失败指标");
    assert_eq!(metrics.suppressed_total(), 0, "不得因失败再产生通知");
}

// ---- 触发点 6：投递阶段失败（RCPT 已接受） ----

#[tokio::test]
async fn delivery_stage_failure_notifies_recipient() {
    // 配额 2048 B > 0：RCPT 预检通过（无 SIZE），但 3000 B 的邮件在 append 时超配额。
    let fixture = fixture(
        FixtureOptions {
            max_message_size: 8192,
            quota_limit: 2048,
            notify: Some(with_temp_failures()),
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(8192)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));
    harness.send(b"Subject: quota at append\r\n\r\n").await;
    let line = format!("{}\r\n", "g".repeat(500));
    for _ in 0..6 {
        harness.send(line.as_bytes()).await;
    }
    harness.send(b".\r\n").await;
    let reply = harness.expect_code(452).await;
    assert!(reply.starts_with("452 4.2.2"), "投递阶段配额应答: {reply}");
    harness.quit().await;

    let messages = fixture.wait_inbox_messages("alice", 1).await;
    let body = body_of(&messages[0]);
    assert!(body.contains("阶段：DELIVERY（本地投递）"));
    assert!(body.contains("原因：收件箱配额不足"));
    assert!(body.contains("SMTP 应答：452 4.2.2"));
    assert!(body.contains("MAIL FROM：<sender@example.org>"));
    assert_log_hint(&messages[0]);
    assert_eq!(fixture.wait_notify_sent(1).await.sent, 1);
}

// ---- 与过滤器隔离 ----

fn move_rustmail_subject_rule() -> Rule {
    Rule::new(
        "move-notify",
        "alice",
        10,
        Condition::new(Field::Subject, Op::Contains, "rustmail"),
        Action::Move("Junk".to_string()),
    )
}

#[tokio::test]
async fn notifications_bypass_user_filters() {
    let fixture = fixture(
        FixtureOptions {
            max_message_size: 2048,
            notify: Some(notify()),
            filters: Some(FilterOptions::new(vec![move_rustmail_subject_rule()])),
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(2048)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));
    let line = format!("{}\r\n", "h".repeat(500));
    for _ in 0..10 {
        harness.send(line.as_bytes()).await;
    }
    harness.send(b".\r\n").await;
    assert!(harness.expect_code(552).await.starts_with("552 5.3.4"));
    harness.quit().await;

    let inbox = fixture.wait_inbox_messages("alice", 1).await;
    assert!(
        String::from_utf8_lossy(&inbox[0]).contains("X-Rustmail-Notification: inbound-reject"),
        "通知必须留在 INBOX"
    );
    assert!(
        fixture.mailbox_files("alice", "Junk").is_empty(),
        "通知不得被用户规则（Subject contains rustmail）搬走"
    );
    // 证据：过滤器根本没被调用（通知绕过整条过滤管线）。
    assert_eq!(fixture.metrics().filtered, 0);
    assert_eq!(fixture.metrics().filter_matched, 0);
}

// ---- BDAT 路径同样触发（hook 覆盖 BDAT） ----

#[tokio::test]
async fn bdat_too_big_notifies_recipient() {
    let fixture = notify_fixture(
        FixtureOptions {
            max_message_size: 2048,
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(2048)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    harness.send_line("BDAT 4096").await;
    harness.send(&vec![b'i'; 4096]).await;
    let reply = harness.expect_code(552).await;
    assert!(reply.starts_with("552 5.3.4"), "BDAT 超限应答: {reply}");
    harness.send_line("RSET").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.0.0"));
    harness.quit().await;

    let messages = fixture.wait_inbox_messages("alice", 1).await;
    let body = body_of(&messages[0]);
    assert!(body.contains("原因：邮件超过本站允许的单封大小上限"));
    assert!(body.contains("SMTP 应答：552 5.3.4"));
    assert_eq!(fixture.wait_notify_sent(1).await.sent, 1);
}
