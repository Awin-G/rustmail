//! 投递期过滤器端到端测试（协议级：`serve_connection` + 裸字节断言）。
//!
//! 覆盖：`move` / `copy` / `mark-read` / `discard` / `forward` / `redirect` 的真实投递效果、
//! 正文与头字段规则、按用户隔离、规则集为空时的零成本路径、规则来源故障时的 fail-open、
//! 以及 `enabled = false` 时与接入前行为一致。

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::*;
use rustmail_filters::FiltersConfig;
use rustmail_filters::rule::{Action, Field, Op, Rule};
use rustmail_filters::store::{RuleSource, RuleStoreError};
use rustmail_smtp::SessionOutcome;
use rustmail_smtp::UserRecord;
use rustmail_store::{Flags, Store};

fn rule(
    id: &str,
    user: &str,
    priority: u16,
    field: Field,
    op: Op,
    value: &str,
    action: Action,
) -> Rule {
    Rule::new(
        id,
        user,
        priority,
        rustmail_filters::rule::Condition::new(field, op, value),
        action,
    )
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

const SIMPLE_BODY: &str =
    "Subject: hello\r\nFrom: sender@example.org\r\nTo: alice@example.com\r\n\r\nbody line\r\n";

#[tokio::test]
async fn move_rule_relocates_inbound_message_to_target_mailbox() {
    let fixture = fixture_with(
        vec![rule(
            "move-spam",
            "alice",
            10,
            Field::Subject,
            Op::Contains,
            "spam",
            Action::Move("Junk".to_string()),
        )],
        [UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    let body =
        "Subject: cheap spam\r\nFrom: sender@example.org\r\nTo: alice@example.com\r\n\r\nbuy\r\n";
    let reply = deliver(&mut harness, "alice@example.com", body).await;
    assert!(reply.starts_with("250 2.0.0"), "应答: {reply}");
    assert_eq!(harness.quit().await, SessionOutcome::Quit);

    assert!(
        message_files(&fixture, "alice", "INBOX").is_empty(),
        "命中 move 后 INBOX 不能再留邮件"
    );
    assert_eq!(
        message_files(&fixture, "alice", "Junk").len(),
        1,
        "目标邮箱必须自动创建并收到邮件"
    );
    let metrics = fixture.metrics();
    assert_eq!(metrics.messages, 1);
    assert_eq!(metrics.filtered, 1);
    assert_eq!(metrics.filter_matched, 1);
    assert_eq!(metrics.filter_errors, 0);
}

#[tokio::test]
async fn copy_rule_keeps_inbox_and_creates_archive_copy() {
    let fixture = fixture_with(
        vec![rule(
            "copy-archive",
            "alice",
            10,
            Field::Subject,
            Op::Contains,
            "hello",
            Action::Copy("Archive".to_string()),
        )],
        [UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    deliver(&mut harness, "alice@example.com", SIMPLE_BODY).await;
    harness.quit().await;

    assert_eq!(message_files(&fixture, "alice", "INBOX").len(), 1);
    assert_eq!(message_files(&fixture, "alice", "Archive").len(), 1);
    assert_eq!(fixture.metrics().filter_matched, 1);
}

#[tokio::test]
async fn mark_read_rule_sets_seen_flag_in_place() {
    let fixture = fixture_with(
        vec![rule(
            "seen",
            "alice",
            10,
            Field::From,
            Op::Contains,
            "sender@example.org",
            Action::MarkRead,
        )],
        [UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    deliver(&mut harness, "alice@example.com", SIMPLE_BODY).await;
    harness.quit().await;

    let files = message_files(&fixture, "alice", "INBOX");
    assert_eq!(files.len(), 1, "mark-read 不能搬走邮件");
    // `new/` 里的 Maildir 文件名不带 info 段，\Seen 记录在索引里（标准 Maildir 语义）；
    // 因此这里从索引断言 flag，而不是看文件名。
    let store = Store::open_with(
        fixture.dir.path().join("mail"),
        "alice",
        fixture.service.config().store_options.clone(),
    )
    .unwrap();
    let inbox = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    let messages = store.index().messages(inbox.id).unwrap();
    assert_eq!(messages.len(), 1);
    assert!(
        messages[0].flags.contains(Flags::SEEN),
        "mark-read 必须写入 \\Seen: {:?}",
        messages[0].flags
    );
}

#[tokio::test]
async fn discard_rule_removes_local_copy_and_still_answers_250() {
    let fixture = fixture_with(
        vec![rule(
            "drop",
            "alice",
            10,
            Field::Subject,
            Op::Contains,
            "virus",
            Action::Discard,
        )],
        [UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    let body = "Subject: virus detected\r\nFrom: sender@example.org\r\n\r\nx\r\n";
    let reply = deliver(&mut harness, "alice@example.com", body).await;
    assert!(
        reply.starts_with("250 2.0.0"),
        "discard 必须仍回 250（不触发上游重试）: {reply}"
    );
    harness.quit().await;

    assert!(
        message_files(&fixture, "alice", "INBOX").is_empty(),
        "discard 后本地副本必须删除"
    );
    let metrics = fixture.metrics();
    assert_eq!(metrics.filter_discarded, 1);
    assert_eq!(metrics.filter_matched, 1);
    assert_eq!(metrics.filter_errors, 0);
}

#[tokio::test]
async fn forward_rule_keeps_local_copy_and_enqueues_to_spool() {
    let fixture = fixture_with(
        vec![rule(
            "fwd",
            "alice",
            10,
            Field::Subject,
            Op::Contains,
            "alert",
            Action::Forward("ops@example.net".to_string()),
        )],
        [UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    let body = "Subject: alert\r\nFrom: sender@example.org\r\n\r\nx\r\n";
    deliver(&mut harness, "alice@example.com", body).await;
    harness.quit().await;

    assert_eq!(
        message_files(&fixture, "alice", "INBOX").len(),
        1,
        "forward 保留本地副本"
    );
    let metas = queue_meta_files(&fixture);
    assert_eq!(metas.len(), 1, "转发必须入队一个队列项: {metas:?}");
    let meta = read_meta(&metas[0]);
    assert_eq!(meta["rcpt_to"][0], "ops@example.net");
    assert_eq!(meta["mail_from"], "<sender@example.org>");
    assert_eq!(meta["attempts"], 0);
    let metrics = fixture.metrics();
    assert_eq!(metrics.filter_forwarded, 1);
    assert_eq!(metrics.filter_matched, 1);
}

#[tokio::test]
async fn redirect_rule_removes_local_copy_and_enqueues() {
    let fixture = fixture_with(
        vec![rule(
            "redirect",
            "alice",
            10,
            Field::Subject,
            Op::Contains,
            "redirect-me",
            Action::Redirect("ops@example.net".to_string()),
        )],
        [UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    let body = "Subject: redirect-me\r\nFrom: sender@example.org\r\n\r\nx\r\n";
    let reply = deliver(&mut harness, "alice@example.com", body).await;
    assert!(reply.starts_with("250 2.0.0"), "redirect 也回 250: {reply}");
    harness.quit().await;

    assert!(
        message_files(&fixture, "alice", "INBOX").is_empty(),
        "redirect 语义是不投本地"
    );
    let metas = queue_meta_files(&fixture);
    assert_eq!(metas.len(), 1);
    assert_eq!(read_meta(&metas[0])["rcpt_to"][0], "ops@example.net");
    assert_eq!(fixture.metrics().filter_redirected, 1);
}

#[tokio::test]
async fn body_rule_streams_spool_after_headers() {
    let fixture = fixture_with(
        vec![rule(
            "body-invoice",
            "alice",
            10,
            Field::Body,
            Op::Contains,
            "invoice",
            Action::Move("Billing".to_string()),
        )],
        [UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    let body = "Subject: monthly\r\nFrom: sender@example.org\r\n\r\nplease pay this invoice\r\n";
    deliver(&mut harness, "alice@example.com", body).await;
    harness.quit().await;

    assert!(message_files(&fixture, "alice", "INBOX").is_empty());
    assert_eq!(
        message_files(&fixture, "alice", "Billing").len(),
        1,
        "正文流式扫描必须命中 spool 里的 body"
    );
}

#[tokio::test]
async fn header_rule_matches_named_header() {
    let fixture = fixture_with(
        vec![rule(
            "header-spam",
            "alice",
            10,
            Field::Header("x-spam".to_string()),
            Op::Contains,
            "yes",
            Action::Move("Junk".to_string()),
        )],
        [UserRecord::new("alice")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    let body = "Subject: hi\r\nX-Spam: yes\r\nFrom: sender@example.org\r\n\r\nx\r\n";
    deliver(&mut harness, "alice@example.com", body).await;
    harness.quit().await;

    assert!(message_files(&fixture, "alice", "INBOX").is_empty());
    assert_eq!(message_files(&fixture, "alice", "Junk").len(), 1);
}

#[tokio::test]
async fn rules_are_isolated_per_recipient_account() {
    let fixture = fixture_with(
        vec![rule(
            "bob-only",
            "bob",
            10,
            Field::Subject,
            Op::Contains,
            "hello",
            Action::Move("Junk".to_string()),
        )],
        [UserRecord::new("alice"), UserRecord::new("bob")],
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    for rcpt in ["alice@example.com", "bob@example.com"] {
        harness.send_line(&format!("RCPT TO:<{rcpt}>")).await;
        assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    }
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));
    harness.send(SIMPLE_BODY.as_bytes()).await;
    harness.send(b".\r\n").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.0.0"));
    harness.quit().await;

    assert_eq!(
        message_files(&fixture, "alice", "INBOX").len(),
        1,
        "alice 没有规则，必须留在 INBOX"
    );
    assert!(
        message_files(&fixture, "alice", "Junk").is_empty(),
        "bob 的规则不能作用到 alice"
    );
    assert!(message_files(&fixture, "bob", "INBOX").is_empty());
    assert_eq!(message_files(&fixture, "bob", "Junk").len(), 1);
    assert_eq!(fixture.metrics().filter_matched, 1, "只有 bob 命中");
}

#[tokio::test]
async fn empty_rule_set_is_zero_cost_and_delivers_normally() {
    let fixture = fixture_with(Vec::new(), [UserRecord::new("alice")]);
    assert!(fixture.service.has_filters(), "过滤器已注入");
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    for _ in 0..2 {
        deliver(&mut harness, "alice@example.com", SIMPLE_BODY).await;
    }
    harness.quit().await;

    assert_eq!(message_files(&fixture, "alice", "INBOX").len(), 2);
    let metrics = fixture.metrics();
    assert_eq!(metrics.filtered, 0, "无规则时引擎不应被求值");
    assert_eq!(metrics.filter_matched, 0);
    assert_eq!(metrics.filter_forwarded, 0);
    assert_eq!(metrics.filter_errors, 0);
    assert_eq!(metrics.local_delivered, 2);
}

#[tokio::test]
async fn failing_rule_source_is_fail_open() {
    struct FailingSource;
    impl RuleSource for FailingSource {
        fn load_rules(&self, _user: &str) -> Result<Vec<Rule>, RuleStoreError> {
            Err(RuleStoreError::load("模拟 admin.db 不可读"))
        }
    }

    let fixture = Fixture::new(
        FixtureOptions {
            filters: Some(FilterOptions::from_source(Arc::new(FailingSource))),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new([UserRecord::new("alice")])),
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    let reply = deliver(&mut harness, "alice@example.com", SIMPLE_BODY).await;
    assert!(
        reply.starts_with("250 2.0.0"),
        "规则加载失败绝不能拒信: {reply}"
    );
    harness.quit().await;

    assert_eq!(
        message_files(&fixture, "alice", "INBOX").len(),
        1,
        "邮件必须照常投递"
    );
    let metrics = fixture.metrics();
    assert_eq!(metrics.filter_errors, 1);
    assert_eq!(metrics.filtered, 0);
    assert_eq!(metrics.local_delivered, 1);
}

#[tokio::test]
async fn disabled_filters_behave_like_unwired_service() {
    let fixture = Fixture::new(
        FixtureOptions {
            filters: Some(FilterOptions {
                config: FiltersConfig::disabled(),
                rules: vec![rule(
                    "drop",
                    "alice",
                    10,
                    Field::Subject,
                    Op::Contains,
                    "hello",
                    Action::Discard,
                )],
                source: None,
            }),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new([UserRecord::new("alice")])),
    );
    assert!(!fixture.service.has_filters(), "enabled=false 时等同未注入");
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    deliver(&mut harness, "alice@example.com", SIMPLE_BODY).await;
    harness.quit().await;

    assert_eq!(
        message_files(&fixture, "alice", "INBOX").len(),
        1,
        "关闭过滤器后 discard 规则不得生效"
    );
    assert_eq!(fixture.metrics().filtered, 0);
}
