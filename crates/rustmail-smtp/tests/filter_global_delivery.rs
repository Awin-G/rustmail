//! 全局过滤器规则（`scope = 'global'`）的投递期**协议级**测试：
//! 用 `serve_connection` 走裸 `EHLO/MAIL/RCPT/DATA`，断言真实 Maildir/队列效果。
//!
//! 覆盖：全局 `move` 对任意账号生效、全局 `discard` 短路用户规则、全局 `forward`
//! 不短路（用户 `move` 继续执行）、以及全局规则与用户规则共存时的执行顺序。
//!
//! 夹具复用 `tests/common`（与 `filter_delivery.rs` 相同），这里只复制少量路径/投递
//! 辅助函数，不改共享夹具。

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::*;
use rustmail_filters::rule::{Action, Condition, Field, Op, Rule};
use rustmail_smtp::{SessionOutcome, UserRecord};

/// 构造全局规则（无归属账号、对所有用户生效）。
fn global_rule(id: &str, priority: u16, field: Field, op: Op, value: &str, action: Action) -> Rule {
    Rule::global(id, priority, Condition::new(field, op, value), action)
}

/// 构造普通用户规则。
fn user_rule(
    id: &str,
    user: &str,
    priority: u16,
    field: Field,
    op: Op,
    value: &str,
    action: Action,
) -> Rule {
    Rule::new(id, user, priority, Condition::new(field, op, value), action)
}

fn fixture_with(rules: Vec<Rule>, users: impl IntoIterator<Item = UserRecord>) -> Fixture {
    Fixture::new(
        FixtureOptions {
            filters: Some(FilterOptions::new(rules)),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new(users)),
    )
}

/// 某邮箱的 `new/` + `cur/` 文件（按路径排序）；INBOX 用裸 Maildir 根。
fn message_files(fixture: &Fixture, user: &str, mailbox: &str) -> Vec<PathBuf> {
    let root = if mailbox == "INBOX" {
        fixture.maildir(user)
    } else {
        fixture.maildir(user).join(format!(".{mailbox}"))
    };
    let mut files = Vec::new();
    for dir in [root.join("new"), root.join("cur")] {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            files.extend(
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.path())
                    .filter(|path| path.is_file()),
            );
        }
    }
    files.sort();
    files
}

fn queue_meta_files(fixture: &Fixture) -> Vec<PathBuf> {
    fixture
        .queue_files()
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect()
}

fn read_meta(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// 一次完整的 `EHLO/MAIL/RCPT/DATA` 事务，返回 `250` 应答。
async fn deliver(harness: &mut Harness, rcpt: &str, body: &str) -> String {
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(
        harness.expect_code(250).await.starts_with("250 2.1.0"),
        "MAIL FROM 应答"
    );
    harness.send_line(&format!("RCPT TO:<{rcpt}>")).await;
    assert!(
        harness.expect_code(250).await.starts_with("250 2.1.5"),
        "RCPT 应答"
    );
    harness.send_line("DATA").await;
    assert!(
        harness.expect_code(354).await.starts_with("354 "),
        "DATA 应答"
    );
    harness.send(body.as_bytes()).await;
    harness.send(b".\r\n").await;
    harness.expect_code(250).await
}

fn spam_body(to: &str) -> String {
    format!("Subject: cheap spam\r\nFrom: sender@example.org\r\nTo: {to}\r\n\r\nbuy\r\n")
}

#[tokio::test]
async fn global_move_rule_relocates_messages_for_any_user() {
    let fixture = fixture_with(
        vec![global_rule(
            "g-move",
            10,
            Field::Subject,
            Op::Contains,
            "spam",
            Action::Move("Junk".to_string()),
        )],
        [UserRecord::new("alice"), UserRecord::new("bob")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;

    for rcpt in ["alice@example.com", "bob@example.com"] {
        let reply = deliver(&mut harness, rcpt, &spam_body(rcpt)).await;
        assert!(reply.starts_with("250 2.0.0"), "应答: {reply}");
    }
    assert_eq!(harness.quit().await, SessionOutcome::Quit);

    for user in ["alice", "bob"] {
        assert!(
            message_files(&fixture, user, "INBOX").is_empty(),
            "{user} 的 INBOX 不应留邮件（全局 move 对任意账号生效）"
        );
        assert_eq!(
            message_files(&fixture, user, "Junk").len(),
            1,
            "{user} 的目标文件夹必须收到邮件"
        );
    }
    let metrics = fixture.metrics();
    assert_eq!(metrics.messages, 2);
    assert_eq!(metrics.filtered, 2);
    assert_eq!(metrics.filter_matched, 2);
    assert_eq!(metrics.filter_errors, 0);
}

#[tokio::test]
async fn global_discard_short_circuits_user_rules() {
    let fixture = fixture_with(
        vec![
            global_rule(
                "g-discard",
                10,
                Field::Subject,
                Op::Contains,
                "virus",
                Action::Discard,
            ),
            // 用户规则在全局规则之后；若全局 discard 不短路，它会执行并把邮件搬走。
            user_rule(
                "u-move",
                "alice",
                20,
                Field::Subject,
                Op::Contains,
                "virus",
                Action::Move("Junk".to_string()),
            ),
        ],
        [UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    let body = "Subject: virus detected\r\nFrom: sender@example.org\r\n\r\nx\r\n";
    let reply = deliver(&mut harness, "alice@example.com", body).await;
    assert!(
        reply.starts_with("250 2.0.0"),
        "discard 必须仍回 250（不触发上游重试）: {reply}"
    );
    assert_eq!(harness.quit().await, SessionOutcome::Quit);

    assert!(
        message_files(&fixture, "alice", "INBOX").is_empty(),
        "全局 discard 后本地副本必须删除"
    );
    assert!(
        message_files(&fixture, "alice", "Junk").is_empty(),
        "全局 discard 短路后用户 move 规则不得执行"
    );
    let metrics = fixture.metrics();
    assert_eq!(metrics.filter_discarded, 1);
    assert_eq!(metrics.filter_matched, 1, "只应命中短路前的全局规则");
    assert_eq!(metrics.filter_errors, 0);
}

#[tokio::test]
async fn global_forward_does_not_short_circuit_user_rules() {
    let fixture = fixture_with(
        vec![
            global_rule(
                "g-forward",
                10,
                Field::Subject,
                Op::Contains,
                "alert",
                Action::Forward("ops@example.net".to_string()),
            ),
            user_rule(
                "u-move",
                "alice",
                20,
                Field::Subject,
                Op::Contains,
                "alert",
                Action::Move("Junk".to_string()),
            ),
        ],
        [UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    let body = "Subject: alert: disk full\r\nFrom: sender@example.org\r\n\r\nx\r\n";
    let reply = deliver(&mut harness, "alice@example.com", body).await;
    assert!(reply.starts_with("250 2.0.0"), "应答: {reply}");
    assert_eq!(harness.quit().await, SessionOutcome::Quit);

    assert!(
        message_files(&fixture, "alice", "INBOX").is_empty(),
        "全局 forward 不短路，用户 move 仍须执行"
    );
    assert_eq!(
        message_files(&fixture, "alice", "Junk").len(),
        1,
        "用户 move 规则必须在全局 forward 之后执行"
    );
    let metas = queue_meta_files(&fixture);
    assert_eq!(metas.len(), 1, "全局 forward 必须入队: {metas:?}");
    let meta = read_meta(&metas[0]);
    assert_eq!(meta["rcpt_to"][0], "ops@example.net");
    assert_eq!(meta["mail_from"], "<sender@example.org>");
    let metrics = fixture.metrics();
    assert_eq!(metrics.filter_forwarded, 1);
    // `filter_matched` 按"邮件是否命中过规则"计数（每封最多 +1）。
    assert_eq!(metrics.filter_matched, 1);
}

#[tokio::test]
async fn global_rule_applies_even_when_user_has_no_rules() {
    let fixture = fixture_with(
        vec![global_rule(
            "g-tag",
            10,
            Field::Subject,
            Op::Contains,
            "flagme",
            Action::AddFlag("\\Flagged".to_string()),
        )],
        [UserRecord::new("bob")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    let body = "Subject: flagme\r\nFrom: sender@example.org\r\n\r\nx\r\n";
    deliver(&mut harness, "bob@example.com", body).await;
    assert_eq!(harness.quit().await, SessionOutcome::Quit);

    assert_eq!(message_files(&fixture, "bob", "INBOX").len(), 1);
    let store = rustmail_store::Store::open_with(
        fixture.dir.path().join("mail"),
        "bob",
        fixture.service.config().store_options.clone(),
    )
    .unwrap();
    let inbox = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    let messages = store.index().messages(inbox.id).unwrap();
    assert_eq!(messages.len(), 1);
    assert!(
        messages[0].flags.contains(rustmail_store::Flags::FLAGGED),
        "全局 add-flag 必须落到没有用户规则的账号"
    );
}
