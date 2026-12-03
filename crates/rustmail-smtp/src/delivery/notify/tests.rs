//! 通知模块的单元测试：原因映射、限流/去重决策、通知正文渲染。
//!
//! 协议级（裸 TCP + 裸字节应答）的端到端覆盖在 `tests/notify_inbound.rs`。

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use time::OffsetDateTime;

use crate::error::SmtpError;

use super::message::{self, MessageInput};
use super::state::{NotifyState, SuppressReason};
use super::{NotifyConfig, NotifyReason, RejectionNotice, Stage};

fn config() -> NotifyConfig {
    NotifyConfig {
        enabled: true,
        max_per_hour: 10,
        cooldown_secs: 60,
        notify_admin: false,
        notify_temp_failures: false,
        admin_account: "postmaster".to_string(),
    }
}

fn state(config: NotifyConfig) -> std::sync::Arc<NotifyState> {
    NotifyState::new(config, "mail.example.test".to_string())
}

fn recipient(user: &str, address: &str) -> (String, String) {
    (user.to_string(), address.to_string())
}

fn notice(reason: NotifyReason, stage: Stage) -> RejectionNotice {
    RejectionNotice {
        reason,
        stage,
        conversation_id: "20261202T003000Z-000123-000004".to_string(),
        reverse_path: "sender@example.org".to_string(),
        recipients: vec![recipient("alice", "alice@example.com")],
        helo: Some("mx.example.org".to_string()),
        peer: Some("192.0.2.10:40000".parse::<SocketAddr>().unwrap()),
        reply_code: 552,
        enhanced: Some("5.3.4".to_string()),
        auto_generated: false,
    }
}

fn assert_suppressed(
    result: Result<super::state::NotifyPlan, SuppressReason>,
    expected: SuppressReason,
) {
    assert_eq!(result.err(), Some(expected));
}

// ---- 原因映射 ----

#[test]
fn reason_maps_notifiable_smtp_errors() {
    for (error, reason) in [
        (SmtpError::SpfRejected, NotifyReason::SpfRejected),
        (SmtpError::SpfTemporaryFailure, NotifyReason::SpfTemporary),
        (
            SmtpError::DmarcRejected("example.com".into()),
            NotifyReason::DmarcRejected,
        ),
        (
            SmtpError::MailboxUnavailable,
            NotifyReason::UnknownRecipient,
        ),
        (SmtpError::MailboxFull, NotifyReason::OverQuota),
        (SmtpError::RelayDenied, NotifyReason::RelayDenied),
        (SmtpError::MessageTooBig, NotifyReason::MessageTooBig),
        (SmtpError::LineTooLong, NotifyReason::LineTooLong),
        (SmtpError::ContentRejected, NotifyReason::ContentRejected),
        (SmtpError::Internal, NotifyReason::InternalFailure),
    ] {
        assert_eq!(
            NotifyReason::from_error(&error),
            Some(reason),
            "映射错误: {error:?}"
        );
    }
}

#[test]
fn reason_ignores_non_delivery_errors() {
    for error in [
        SmtpError::BadSequence,
        SmtpError::AuthRequired,
        SmtpError::AuthenticationFailed,
        SmtpError::TooManyRecipients,
        SmtpError::UnknownCommand,
        SmtpError::ServiceUnavailable,
        SmtpError::NoValidRecipients,
    ] {
        assert_eq!(
            NotifyReason::from_error(&error),
            None,
            "不该为 {error:?} 生成通知"
        );
    }
}

#[test]
fn only_4xx_reasons_are_temporary() {
    assert!(NotifyReason::SpfTemporary.is_temporary());
    assert!(NotifyReason::OverQuota.is_temporary());
    assert!(NotifyReason::InternalFailure.is_temporary());
    for reason in [
        NotifyReason::SpfRejected,
        NotifyReason::DmarcRejected,
        NotifyReason::UnknownRecipient,
        NotifyReason::RelayDenied,
        NotifyReason::MessageTooBig,
        NotifyReason::LineTooLong,
        NotifyReason::ContentRejected,
    ] {
        assert!(!reason.is_temporary(), "{reason:?} 是 5xx");
    }
}

#[test]
fn reason_keys_are_unique_and_stable() {
    let reasons = [
        NotifyReason::SpfRejected,
        NotifyReason::SpfTemporary,
        NotifyReason::DmarcRejected,
        NotifyReason::UnknownRecipient,
        NotifyReason::OverQuota,
        NotifyReason::RelayDenied,
        NotifyReason::MessageTooBig,
        NotifyReason::LineTooLong,
        NotifyReason::ContentRejected,
        NotifyReason::InternalFailure,
    ];
    let mut keys: Vec<&'static str> = reasons.iter().map(|reason| reason.key()).collect();
    keys.sort_unstable();
    let count = keys.len();
    keys.dedup();
    assert_eq!(keys.len(), count, "指标标签必须唯一");
    assert_eq!(NotifyReason::OverQuota.key(), "over_quota");
}

// ---- 决策：临时失败开关 ----

#[test]
fn temporary_failures_are_suppressed_by_default() {
    let state = state(config());
    let mut notice = notice(NotifyReason::OverQuota, Stage::Rcpt);
    notice.reply_code = 452;
    notice.enhanced = Some("4.2.2".to_string());
    assert_suppressed(
        state.plan(&notice, Instant::now()),
        SuppressReason::TempFailure,
    );
    let metrics = state.metrics_snapshot();
    assert_eq!(metrics.suppressed_temp_failure, 1);
    assert_eq!(metrics.sent, 0);
}

#[test]
fn temporary_failures_notify_when_enabled() {
    let state = state(NotifyConfig {
        notify_temp_failures: true,
        ..config()
    });
    let mut notice = notice(NotifyReason::OverQuota, Stage::Rcpt);
    notice.reply_code = 452;
    notice.enhanced = Some("4.2.2".to_string());
    let plan = state
        .plan(&notice, Instant::now())
        .expect("临时失败开关打开后应通知");
    assert_eq!(plan.targets.len(), 1);
    assert!(!plan.admin);
}

// ---- 决策：防环 ----

#[test]
fn null_sender_never_triggers_a_notification() {
    let state = state(NotifyConfig {
        notify_temp_failures: true,
        ..config()
    });
    let mut notice = notice(NotifyReason::OverQuota, Stage::Rcpt);
    notice.reverse_path = String::new();
    assert_suppressed(state.plan(&notice, Instant::now()), SuppressReason::Loop);
    assert_eq!(state.metrics_snapshot().suppressed_loop, 1);
}

#[test]
fn auto_generated_originals_never_trigger_a_notification() {
    let state = state(config());
    let mut notice = notice(NotifyReason::MessageTooBig, Stage::Data);
    notice.auto_generated = true;
    assert_suppressed(state.plan(&notice, Instant::now()), SuppressReason::Loop);
}

// ---- 决策：收件人解析与管理员兜底 ----

#[test]
fn missing_recipient_is_suppressed_without_admin_fallback() {
    let state = state(config());
    let mut notice = notice(NotifyReason::UnknownRecipient, Stage::Rcpt);
    notice.recipients.clear();
    assert_suppressed(
        state.plan(&notice, Instant::now()),
        SuppressReason::NoRecipient,
    );
    assert_eq!(state.metrics_snapshot().suppressed_no_recipient, 1);
}

#[test]
fn missing_recipient_goes_to_admin_when_enabled() {
    let state = state(NotifyConfig {
        notify_admin: true,
        ..config()
    });
    let mut notice = notice(NotifyReason::SpfRejected, Stage::Mail);
    notice.recipients.clear();
    let plan = state.plan(&notice, Instant::now()).expect("应走管理员兜底");
    assert!(plan.admin);
    assert!(plan.targets.is_empty());
}

#[test]
fn missing_mailbox_at_delivery_stage_falls_back_to_admin() {
    // 投递阶段才发现收件箱不可用：不往不存在的收件箱里写，改走管理员兜底。
    let state = state(NotifyConfig {
        notify_admin: true,
        ..config()
    });
    let mut notice = notice(NotifyReason::UnknownRecipient, Stage::Delivery);
    notice.reply_code = 550;
    notice.enhanced = Some("5.1.1".to_string());
    let plan = state.plan(&notice, Instant::now()).expect("应走管理员兜底");
    assert!(plan.admin);
    assert!(plan.targets.is_empty(), "不得向不存在的收件箱投递");
}

#[test]
fn recipients_are_deduplicated_by_account() {
    let state = state(config());
    let mut notice = notice(NotifyReason::MessageTooBig, Stage::Data);
    notice.recipients = vec![
        recipient("alice", "alice@example.com"),
        recipient("alice", "sales@mail.example.com"),
        recipient("bob", "bob@example.com"),
    ];
    let plan = state.plan(&notice, Instant::now()).expect("应可通知");
    assert_eq!(plan.targets.len(), 2, "同一账号的多个别名只发一封");
}

// ---- 决策：限流与冷却 ----

#[test]
fn per_recipient_hourly_limit_suppresses_extra_notifications() {
    let state = state(NotifyConfig {
        max_per_hour: 2,
        cooldown_secs: 0,
        ..config()
    });
    let now = Instant::now();
    for _ in 0..2 {
        state
            .plan(&notice(NotifyReason::MessageTooBig, Stage::Data), now)
            .expect("前两封应放行");
    }
    assert_suppressed(
        state.plan(&notice(NotifyReason::MessageTooBig, Stage::Data), now),
        SuppressReason::RateLimit,
    );
    assert_eq!(state.metrics_snapshot().suppressed_rate_limit, 1);
}

#[test]
fn cooldown_deduplicates_same_peer_from_and_reason() {
    let state = state(NotifyConfig {
        cooldown_secs: 60,
        ..config()
    });
    let now = Instant::now();
    state
        .plan(&notice(NotifyReason::MessageTooBig, Stage::Data), now)
        .expect("第一封应放行");
    assert_suppressed(
        state.plan(&notice(NotifyReason::MessageTooBig, Stage::Data), now),
        SuppressReason::Cooldown,
    );
    assert_eq!(state.metrics_snapshot().suppressed_cooldown, 1);
    // 冷却窗口过后可再次通知。
    state
        .plan(
            &notice(NotifyReason::MessageTooBig, Stage::Data),
            now + Duration::from_secs(61),
        )
        .expect("冷却过后应放行");
}

#[test]
fn cooldown_does_not_block_other_reasons_or_peers() {
    let state = state(NotifyConfig {
        cooldown_secs: 60,
        ..config()
    });
    let now = Instant::now();
    state
        .plan(&notice(NotifyReason::MessageTooBig, Stage::Data), now)
        .expect("第一封应放行");
    state
        .plan(&notice(NotifyReason::DmarcRejected, Stage::Data), now)
        .expect("不同原因类别不应被同一冷却窗口拦住");
    let mut other_peer = notice(NotifyReason::MessageTooBig, Stage::Data);
    other_peer.peer = Some("198.51.100.7:25".parse().unwrap());
    state
        .plan(&other_peer, now)
        .expect("不同对端 IP 不应被同一冷却窗口拦住");
}

// ---- 渲染 ----

fn input<'a>(notice: &'a RejectionNotice, local_offset_secs: Option<i32>) -> MessageInput<'a> {
    MessageInput {
        hostname: "mail.example.test",
        to: "alice@example.com",
        id: "20261202T003000Z-000999-000001",
        notice,
        now: OffsetDateTime::from_unix_timestamp(1_796_171_400).unwrap(),
        local_offset_secs,
        admin: false,
    }
}

fn render(notice: &RejectionNotice) -> String {
    String::from_utf8(message::render(&input(notice, Some(28_800)))).expect("通知必须是 UTF-8")
}

#[test]
fn rendered_notification_has_all_required_facts() {
    let notice = notice(NotifyReason::MessageTooBig, Stage::Data);
    let text = render(&notice);
    let headers = text.split("\r\n\r\n").next().unwrap();
    assert!(
        headers.starts_with("Return-Path: <postmaster@mail.example.test>\r\n"),
        "本地投递必须带 Return-Path: {headers:?}"
    );
    assert!(headers.contains("Received: by mail.example.test with ESMTP id "));
    assert!(headers.contains("From: postmaster@mail.example.test\r\n"));
    assert!(headers.contains("To: <alice@example.com>\r\n"));
    assert!(
        headers.contains("Subject: [rustmail] =?UTF-8?B?"),
        "非 ASCII 主题按 RFC 2047 编码: {headers:?}"
    );
    assert!(headers.contains("Message-ID: <20261202T003000Z-000999-000001@mail.example.test>"));
    assert!(headers.contains("Auto-Submitted: auto-generated\r\n"));
    assert!(headers.contains("X-Rustmail-Notification: inbound-reject\r\n"));
    assert!(headers.contains("Content-Type: text/plain; charset=\"UTF-8\"\r\n"));

    let body = text.split_once("\r\n\r\n").expect("必须有头/正文分隔").1;
    assert!(
        body.contains("时间：2026-12-02 08:30:00 +08:00（UTC 2026-12-02T00:30:00Z）"),
        "正文必须同时给本地与 UTC 时间: {body}"
    );
    assert!(body.contains("阶段：DATA（正文接收与内容检查）"));
    assert!(body.contains("原因：邮件超过本站允许的单封大小上限"));
    assert!(body.contains("SMTP 应答：552 5.3.4"));
    assert!(body.contains("对端 IP：192.0.2.10"));
    assert!(body.contains("对端 HELO：mx.example.org"));
    assert!(body.contains("MAIL FROM：<sender@example.org>"));
    assert!(body.contains("RCPT TO：<alice@example.com>"));
    assert!(body.contains("消息 ID：20261202T003000Z-000123-000004"));
    assert!(
        body.contains(
            "journalctl -u rustmail --since '2026-12-02T00:30:00Z' | grep '20261202T003000Z-000123-000004'"
        ),
        "必须给出可复制粘贴的日志指引: {body}"
    );
    assert!(
        body.contains("或在管理面板「审计日志」按时间筛选：https://mail.example.test/ （登录后）")
    );
    assert!(body.ends_with("rustmail 自动通知（inbound-reject）\r\n"));
}

#[test]
fn rendered_notification_excludes_stack_and_internal_paths() {
    let text = render(&notice(NotifyReason::DmarcRejected, Stage::Data));
    for forbidden in [
        "panicked",
        "stack backtrace",
        "Backtrace",
        " at src/",
        "crates/rustmail-smtp",
        "/var/spool",
        "/var/mail",
        "/etc/rustmail",
    ] {
        assert!(
            !text.contains(forbidden),
            "通知正文不得包含 {forbidden:?}:\n{text}"
        );
    }
}

#[test]
fn rendered_notification_uses_strict_crlf() {
    let text = render(&notice(NotifyReason::LineTooLong, Stage::Data));
    let without_crlf = text.replace("\r\n", "");
    assert!(
        !without_crlf.contains('\n'),
        "不允许出现裸 LF（RFC 5321 §2.3.8）"
    );
    assert!(!without_crlf.contains('\r'), "不允许出现裸 CR");
}

#[test]
fn rendered_notification_without_timezone_falls_back_to_utc() {
    let notice = notice(NotifyReason::OverQuota, Stage::Rcpt);
    let text = String::from_utf8(message::render(&input(&notice, None))).unwrap();
    assert!(
        text.contains("时间：2026-12-02T00:30:00Z（UTC；服务器本地时区不可用）"),
        "拿不到本地时区时必须明说，而不是编一个: {text}"
    );
}

#[test]
fn rendered_admin_notification_explains_fallback() {
    let notice = notice(NotifyReason::UnknownRecipient, Stage::Rcpt);
    let text = String::from_utf8(message::render(&MessageInput {
        admin: true,
        ..input(&notice, Some(0))
    }))
    .unwrap();
    assert!(
        text.contains("本通知投递给管理员：拒收发生在确定收件人之前，或收件人邮箱不可用。"),
        "管理员兜底必须在正文里说明: {text}"
    );
}

#[test]
fn rendered_notification_caps_subject_and_escapes_control_chars() {
    let mut notice = notice(NotifyReason::MessageTooBig, Stage::Data);
    notice.helo = Some("evil\r\nX-Injected: yes".to_string());
    notice.reverse_path = "sender@example.org\r\nX-Injected: yes".to_string();
    let text = render(&notice);
    let header_block = text.split("\r\n\r\n").next().unwrap();
    assert!(
        !header_block.contains("X-Injected"),
        "外部输入不得注入头部: {header_block:?}"
    );
    assert_eq!(
        header_block.matches("Subject:").count(),
        1,
        "主题只能出现一次"
    );
}
