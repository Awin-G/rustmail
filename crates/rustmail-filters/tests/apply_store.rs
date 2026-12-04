//! 动作落地测试：真实临时 store 上的 move/copy/flag/discard 与回滚策略。

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rustmail_filters::apply::{self, ActionPlan, ApplyOptions, ApplyReport};
use rustmail_filters::engine::{Engine, FilterOutcome, RuleAction};
use rustmail_filters::rule::{Action, ActionKind};
use rustmail_store::{Flags, Store, StoredMessage};

use common::{TestMessage, compile_ok, open_store, rule};

fn setup() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().expect("建临时目录");
    let store = open_store(dir.path(), "alice");
    (dir, store)
}

fn append(store: &Store, mailbox: &str, bytes: &[u8]) -> StoredMessage {
    store.append(mailbox, bytes).expect("追加邮件")
}

fn count(store: &Store, mailbox: &str) -> u32 {
    match store.index().mailbox_by_name(mailbox) {
        Ok(Some(meta)) => store
            .index()
            .stats(meta.id)
            .map(|stats| stats.messages)
            .unwrap_or(0),
        _ => 0,
    }
}

fn mailbox_id(store: &Store, mailbox: &str) -> i64 {
    store
        .index()
        .mailbox_by_name(mailbox)
        .expect("查询邮箱")
        .expect("邮箱存在")
        .id
}

fn flags_of(store: &Store, mailbox: &str, uid: u32) -> Flags {
    store
        .index()
        .message(mailbox_id(store, mailbox), uid)
        .expect("查询邮件")
        .expect("邮件存在")
        .flags
}

fn keywords_of(store: &Store, mailbox: &str, uid: u32) -> Vec<String> {
    store
        .index()
        .keyword_set(mailbox_id(store, mailbox), uid)
        .expect("查询 keyword")
        .as_slice()
        .to_vec()
}

fn outcome_for(
    message: &mut TestMessage,
    rules: Vec<rustmail_filters::rule::Rule>,
) -> FilterOutcome {
    let engine: Engine = compile_ok(rules);
    message.evaluate(&engine)
}

#[test]
fn move_actually_moves_message() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: hire me\r\n\r\nbody");
    let mut message = TestMessage::new().subject("hire me");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "m",
            "alice",
            10,
            "subject",
            "contains",
            "hire",
            "move:Junk",
        )],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert_eq!(report.moved.as_ref().expect("应移动").mailbox, "Junk");
    assert_eq!(count(&store, "INBOX"), 0);
    assert_eq!(count(&store, "Junk"), 1);
    assert!(store.message_path("INBOX", stored.uid).unwrap().is_none());
    // 真实落盘：目标邮箱里有文件，不是只改了索引。
    let moved = report.moved.expect("应移动");
    let path = store
        .message_path("Junk", moved.uid)
        .unwrap()
        .expect("目标邮件文件存在");
    assert!(path.is_file());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"Subject: hire me\r\n\r\nbody"
    );
}

#[test]
fn copy_keeps_source_and_preserves_flags() {
    let (_dir, store) = setup();
    let stored = store
        .append_with(
            "INBOX",
            b"Subject: invoice\r\n\r\nbody",
            Flags::FLAGGED,
            1_700_000_000,
            None,
        )
        .expect("追加邮件");
    let mut message = TestMessage::new().subject("invoice");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "c",
            "alice",
            10,
            "subject",
            "contains",
            "invoice",
            "copy:Billing",
        )],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert_eq!(report.copies.len(), 1);
    assert_eq!(report.copies[0].mailbox, "Billing");
    assert_eq!(count(&store, "INBOX"), 1, "复制不删源邮件");
    assert_eq!(count(&store, "Billing"), 1);
    assert!(flags_of(&store, "Billing", report.copies[0].uid).contains(Flags::FLAGGED));
    let copied_path = store
        .message_path("Billing", report.copies[0].uid)
        .unwrap()
        .expect("副本文件存在");
    assert!(copied_path.is_file());
    assert_eq!(
        std::fs::read(&copied_path).unwrap(),
        b"Subject: invoice\r\n\r\nbody"
    );
}

#[test]
fn move_preserves_keywords_and_flags() {
    let (_dir, store) = setup();
    let stored = store
        .append_with_keywords(
            "INBOX",
            b"Subject: tag me\r\n\r\nbody",
            Flags::SEEN | Flags::FLAGGED,
            &["$Junk".to_string()],
            1_700_000_001,
            None,
        )
        .expect("追加邮件");
    let mut message = TestMessage::new().subject("tag me");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "m",
            "alice",
            10,
            "subject",
            "contains",
            "tag",
            "move:Junk",
        )],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    let moved = report.moved.expect("应移动");
    assert_eq!(
        flags_of(&store, "Junk", moved.uid),
        Flags::SEEN | Flags::FLAGGED
    );
    assert_eq!(
        keywords_of(&store, "Junk", moved.uid),
        vec!["$Junk".to_string()]
    );
    assert_eq!(count(&store, "INBOX"), 0);
}

#[test]
fn mark_read_sets_seen_on_source() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: read\r\n\r\nbody");
    assert!(!flags_of(&store, "INBOX", stored.uid).contains(Flags::SEEN));
    let mut message = TestMessage::new().subject("read");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "r",
            "alice",
            10,
            "subject",
            "contains",
            "read",
            "mark-read",
        )],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert!(flags_of(&store, "INBOX", stored.uid).contains(Flags::SEEN));
    assert!(report.flags.contains(Flags::SEEN));
    assert_eq!(count(&store, "INBOX"), 1);
}

#[test]
fn add_flag_adds_system_flag_and_keyword() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: flag\r\n\r\nbody");
    let mut message = TestMessage::new().subject("flag");
    let outcome = outcome_for(
        &mut message,
        vec![
            rule(
                "f1",
                "alice",
                10,
                "subject",
                "contains",
                "flag",
                "add-flag:\\Flagged",
            ),
            rule(
                "f2",
                "alice",
                20,
                "subject",
                "contains",
                "flag",
                "add-flag:$Junk",
            ),
        ],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert!(flags_of(&store, "INBOX", stored.uid).contains(Flags::FLAGGED));
    assert_eq!(
        keywords_of(&store, "INBOX", stored.uid),
        vec!["$Junk".to_string()]
    );
    assert_eq!(report.keywords, vec!["$Junk".to_string()]);
}

#[test]
fn keyword_only_change_is_written() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: kw\r\n\r\nbody");
    let mut message = TestMessage::new().subject("kw");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "k",
            "alice",
            10,
            "subject",
            "contains",
            "kw",
            "add-flag:$Label1",
        )],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert!(!report.applied.is_empty(), "keyword 变化应记录成功动作");
    assert_eq!(
        keywords_of(&store, "INBOX", stored.uid),
        vec!["$Label1".to_string()]
    );
}

#[test]
fn mark_read_is_visible_in_copy() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: x\r\n\r\nbody");
    let mut message = TestMessage::new().subject("x");
    let outcome = outcome_for(
        &mut message,
        vec![
            rule("r", "alice", 10, "subject", "contains", "x", "mark-read"),
            rule("c", "alice", 20, "subject", "contains", "x", "copy:Archive"),
        ],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    let copy = report.copies.first().expect("应有副本");
    assert!(
        flags_of(&store, "Archive", copy.uid).contains(Flags::SEEN),
        "复制继承写回后的 flag"
    );
}

#[test]
fn copy_targets_are_capped_by_options() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: x\r\n\r\nbody");
    let mut message = TestMessage::new().subject("x");
    let outcome = outcome_for(
        &mut message,
        // 直接构造多个 copy 动作（规则层已保证邮箱名合法）。
        vec![
            rule("c1", "alice", 1, "subject", "contains", "x", "copy:Junk"),
            rule("c2", "alice", 2, "subject", "contains", "x", "copy:Archive"),
            rule("c3", "alice", 3, "subject", "contains", "x", "copy:Trash"),
        ],
    );
    let options = ApplyOptions {
        max_copy_targets: 1,
        ..ApplyOptions::default()
    };
    let report = apply::apply(&store, "INBOX", stored.uid, &outcome, &options);
    assert_eq!(report.copies.len(), 1);
    assert!(report.warnings.iter().any(|w| w.contains("上限")));
    assert_eq!(count(&store, "Junk"), 1);
    assert_eq!(count(&store, "Archive"), 0);
}

#[test]
fn move_to_missing_mailbox_creates_it() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: new box\r\n\r\nbody");
    let mut message = TestMessage::new().subject("new box");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "m",
            "alice",
            10,
            "subject",
            "contains",
            "new",
            "move:Filtered",
        )],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert_eq!(count(&store, "Filtered"), 1);
    assert_eq!(count(&store, "INBOX"), 0);
}

#[test]
fn copy_to_missing_mailbox_can_be_disabled() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: x\r\n\r\nbody");
    let mut message = TestMessage::new().subject("x");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "c",
            "alice",
            10,
            "subject",
            "contains",
            "x",
            "copy:NoSuchBox",
        )],
    );
    let options = ApplyOptions {
        create_missing_mailboxes: false,
        ..ApplyOptions::default()
    };
    let report = apply::apply(&store, "INBOX", stored.uid, &outcome, &options);
    assert_eq!(report.copies.len(), 0);
    assert!(!report.failures.is_empty());
    assert_eq!(count(&store, "INBOX"), 1, "复制失败源邮件不动");
    assert_eq!(count(&store, "NoSuchBox"), 0);
}

#[test]
fn copy_failure_reports_failure_and_keeps_source() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: x\r\n\r\nbody");
    // 在目标邮箱目录位置放一个普通文件，让 create_dir_all 失败（不可创建的目标）。
    let blocked = store.mailbox_paths("Blocked").expect("路径计算");
    std::fs::write(&blocked.root, b"not a directory").expect("占位文件");
    let mut message = TestMessage::new().subject("x");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "c",
            "alice",
            10,
            "subject",
            "contains",
            "x",
            "copy:Blocked",
        )],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert_eq!(report.copies.len(), 0);
    assert!(
        report
            .failures
            .iter()
            .any(|failure| failure.action.starts_with("copy:")),
        "{:?}",
        report.failures
    );
    assert_eq!(count(&store, "INBOX"), 1);
}

#[test]
fn move_to_same_mailbox_is_noop() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: x\r\n\r\nbody");
    let mut message = TestMessage::new().subject("x");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "m",
            "alice",
            10,
            "subject",
            "contains",
            "x",
            "move:INBOX",
        )],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert!(report.moved.is_none());
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("no-op"))
    );
    assert_eq!(count(&store, "INBOX"), 1);
}

#[test]
fn discard_does_not_touch_store() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: spam\r\n\r\nbody");
    let mut message = TestMessage::new().subject("spam");
    let outcome = outcome_for(
        &mut message,
        vec![
            rule(
                "drop", "alice", 10, "subject", "contains", "spam", "discard",
            ),
            rule(
                "copy",
                "alice",
                20,
                "subject",
                "contains",
                "spam",
                "copy:Junk",
            ),
        ],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert!(report.discard);
    assert!(report.copies.is_empty());
    assert!(report.moved.is_none());
    assert_eq!(report.flags, Flags::empty());
    assert_eq!(
        count(&store, "INBOX"),
        1,
        "apply 不删源邮件（由管线决定不落盘）"
    );
    assert_eq!(count(&store, "Junk"), 0);
}

#[test]
fn duplicate_copy_targets_are_deduplicated() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: x\r\n\r\nbody");
    let mut message = TestMessage::new().subject("x");
    let outcome = outcome_for(
        &mut message,
        vec![
            rule(
                "c1",
                "alice",
                10,
                "subject",
                "contains",
                "x",
                "copy:Archive",
            ),
            rule(
                "c2",
                "alice",
                20,
                "subject",
                "contains",
                "x",
                "copy:Archive",
            ),
        ],
    );
    let plan = ActionPlan::from_outcome(&outcome);
    assert_eq!(plan.copies, vec!["Archive".to_string()]);
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert_eq!(report.copies.len(), 1);
    assert_eq!(count(&store, "Archive"), 1);
}

#[test]
fn multiple_moves_first_wins_with_warning() {
    let outcome = FilterOutcome {
        actions_applied: vec![
            RuleAction {
                rule_id: "m1".to_string(),
                action: Action::Move("Junk".to_string()),
            },
            RuleAction {
                rule_id: "m2".to_string(),
                action: Action::Move("Archive".to_string()),
            },
        ],
        matched_rules: vec!["m1".to_string(), "m2".to_string()],
        ..FilterOutcome::default()
    };
    let plan = ActionPlan::from_outcome(&outcome);
    assert_eq!(plan.move_to, Some("Junk".to_string()));
    assert_eq!(plan.ignored.len(), 1);
    assert!(plan.ignored[0].contains("Archive"));
}

#[test]
fn forward_targets_are_reported_without_local_side_effects() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: x\r\n\r\nbody");
    let mut message = TestMessage::new().subject("x");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "f",
            "alice",
            10,
            "subject",
            "contains",
            "x",
            "forward:ops@example.org",
        )],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert_eq!(report.forward_targets, vec!["ops@example.org".to_string()]);
    assert!(!report.discard);
    assert!(report.copies.is_empty());
    assert_eq!(count(&store, "INBOX"), 1);
}

#[test]
fn expunge_failure_keeps_copy_and_source() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: x\r\n\r\nbody");
    let paths = store.mailbox_paths("INBOX").expect("路径");
    let original_new = std::fs::metadata(&paths.new).expect("meta").permissions();
    let original_cur = std::fs::metadata(&paths.cur).expect("meta").permissions();
    std::fs::set_permissions(&paths.new, std::fs::Permissions::from_mode(0o500))
        .expect("chmod new");
    std::fs::set_permissions(&paths.cur, std::fs::Permissions::from_mode(0o500))
        .expect("chmod cur");
    // 特权用户（root）不受目录权限限制，跳过该用例避免假阳性。
    if probe_writable(&paths.new) {
        restore_permissions(&paths.new, &original_new);
        restore_permissions(&paths.cur, &original_cur);
        return;
    }
    let mut message = TestMessage::new().subject("x");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "m",
            "alice",
            10,
            "subject",
            "contains",
            "x",
            "move:Junk",
        )],
    );
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    restore_permissions(&paths.new, &original_new);
    restore_permissions(&paths.cur, &original_cur);

    assert!(report.moved.is_none(), "expunge 失败不应报告 moved");
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("expunge 失败")),
        "{:?}",
        report.warnings
    );
    assert!(
        report
            .failures
            .iter()
            .any(|failure| failure.action == "move:Junk"),
        "{:?}",
        report.failures
    );
    assert_eq!(count(&store, "Junk"), 1, "副本必须保留");
    assert_eq!(count(&store, "INBOX"), 1, "源邮件必须保留");
}

fn probe_writable(dir: &Path) -> bool {
    let probe = dir.join("rustmail-filters-probe");
    match std::fs::write(&probe, b"x") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn restore_permissions(path: &Path, permissions: &std::fs::Permissions) {
    let _ = std::fs::set_permissions(path, permissions.clone());
}

#[test]
fn action_plan_merges_actions() {
    let outcome = FilterOutcome {
        actions_applied: vec![
            RuleAction {
                rule_id: "a".to_string(),
                action: Action::MarkRead,
            },
            RuleAction {
                rule_id: "b".to_string(),
                action: Action::AddFlag("\\Seen".to_string()),
            },
            RuleAction {
                rule_id: "c".to_string(),
                action: Action::AddFlag("\\Seen".to_string()),
            },
            RuleAction {
                rule_id: "d".to_string(),
                action: Action::Copy("Archive".to_string()),
            },
            RuleAction {
                rule_id: "e".to_string(),
                action: Action::Keep,
            },
        ],
        forward_targets: vec!["ops@example.org".to_string()],
        discard: false,
        ..FilterOutcome::default()
    };
    let plan = apply::plan(&outcome);
    assert!(plan.mark_read);
    assert_eq!(plan.add_flags, vec!["\\Seen".to_string()]);
    assert_eq!(plan.copies, vec!["Archive".to_string()]);
    assert_eq!(plan.forward_targets, vec!["ops@example.org".to_string()]);
    assert!(plan.keep);
    assert!(plan.has_local_effects());
    assert_eq!(
        outcome.action_kinds(),
        vec![
            ActionKind::MarkRead,
            ActionKind::AddFlag,
            ActionKind::AddFlag,
            ActionKind::Copy,
            ActionKind::Keep
        ]
    );
}

#[test]
fn apply_on_missing_message_reports_failure() {
    let (_dir, store) = setup();
    let mut message = TestMessage::new().subject("x");
    let outcome = outcome_for(
        &mut message,
        vec![rule(
            "m",
            "alice",
            10,
            "subject",
            "contains",
            "x",
            "move:Junk",
        )],
    );
    let report = apply::apply(&store, "INBOX", 9999, &outcome, &ApplyOptions::default());
    assert!(report.moved.is_none());
    assert!(!report.failures.is_empty());
    assert_eq!(count(&store, "Junk"), 0);
}

#[test]
fn discard_report_flags_are_empty_and_no_copy() {
    let (_dir, store) = setup();
    let stored = append(&store, "INBOX", b"Subject: x\r\n\r\nbody");
    let outcome = FilterOutcome {
        discard: true,
        ..FilterOutcome::default()
    };
    let report: ApplyReport = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert!(report.discard);
    assert!(report.flags == Flags::empty());
    assert!(report.copies.is_empty());
    assert_eq!(count(&store, "Junk"), 0);
}
