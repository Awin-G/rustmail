//! 管理员兜底账号可配置（`[notify] admin_account`）的协议级测试。
//!
//! 覆盖：默认 `postmaster` 不变、配成 `admin` 时兜底投到 admin 收件箱、
//! 配置账号不存在时静默（只记 `notify_total{result="failed"}`，不建 Maildir）。
//! 触发矩阵/限流/防环等通用行为在 `tests/notify_inbound.rs`。

mod common;

use std::sync::Arc;

use common::*;
use rustmail_smtp::NotifyConfig;
use rustmail_smtp::SessionOutcome;
use rustmail_smtp::UserRecord;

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

fn fixture(options: FixtureOptions, users: Vec<UserRecord>) -> Fixture {
    Fixture::new(options, Arc::new(MemoryUsers::new(users)))
}

// ---- 管理员兜底账号可配置（默认 postmaster，生产可指向已有账号如 admin） ----

#[tokio::test]
async fn admin_account_routes_fallback_to_configured_mailbox() {
    let fixture = fixture(
        FixtureOptions {
            notify: Some(NotifyConfig {
                notify_admin: true,
                admin_account: "admin".to_string(),
                ..notify()
            }),
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice"), UserRecord::new("admin")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<ghost@example.com>").await;
    assert!(harness.expect_code(550).await.starts_with("550 5.1.1"));
    harness.quit().await;

    let raw = fixture.wait_notification("admin").await;
    assert_eq!(
        header_value(&raw, "To").as_deref(),
        Some("<admin@mail.example.test>"),
        "兜底目标必须是配置的 admin_account"
    );
    let body = body_of(&raw);
    assert!(body.contains("本通知投递给管理员"));
    assert!(body.contains("阶段：RCPT（收件人检查）"));
    assert!(
        fixture.mailbox_files("postmaster", "INBOX").is_empty(),
        "配置了 admin_account 后不得再投给默认 postmaster（也不应创建该目录）"
    );
    assert_eq!(fixture.wait_notify_sent(1).await.sent, 1);
}

#[tokio::test]
async fn missing_configured_admin_account_is_silent() {
    // 配置的兜底账号不存在：只记 failed 指标 + WARN 日志，不投递、不 panic、不级联。
    let fixture = fixture(
        FixtureOptions {
            notify: Some(NotifyConfig {
                notify_admin: true,
                admin_account: "ops".to_string(),
                ..notify()
            }),
            ..FixtureOptions::default()
        },
        vec![UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<ghost@example.com>").await;
    assert!(harness.expect_code(550).await.starts_with("550 5.1.1"));
    assert_eq!(harness.quit().await, SessionOutcome::Quit);

    let metrics = fixture.wait_notify_failed(1).await;
    assert_eq!(metrics.sent, 0);
    assert!(fixture.mailbox_files("alice", "INBOX").is_empty());
    assert!(
        fixture.mailbox_files("ops", "INBOX").is_empty(),
        "账号不存在时不得凭空创建 Maildir"
    );
}
