//! 匹配语义测试：字段 × 操作符、优先级、短路、Unicode、正文流式扫描。

mod common;

use rustmail_filters::engine::BODY_CHUNK_BYTES;
use rustmail_filters::rule::{Action, ActionKind, CaseSensitivity, Rule};

use common::{TestMessage, compile, compile_ok, rule};

fn one_rule(rule: Rule) -> rustmail_filters::engine::Engine {
    compile_ok(vec![rule])
}

#[test]
fn subject_contains_is_case_insensitive_by_default() {
    let engine = one_rule(rule(
        "r", "alice", 10, "subject", "contains", "spam", "discard",
    ));
    let outcome = TestMessage::new().subject("Buy SPAM now").evaluate(&engine);
    assert!(outcome.discard);
    assert_eq!(outcome.matched_rules, vec!["r"]);
}

#[test]
fn subject_contains_respects_case_sensitive_condition() {
    let mut rule = rule("r", "alice", 10, "subject", "contains", "spam", "discard");
    rule.condition.case = CaseSensitivity::Sensitive;
    let engine = one_rule(rule);
    let mut message = TestMessage::new().subject("Buy SPAM now");
    assert!(!message.evaluate(&engine).discard);
    let mut message = TestMessage::new().subject("buy spam now");
    assert!(message.evaluate(&engine).discard);
}

#[test]
fn from_to_equals_prefix_suffix() {
    let from_eq = one_rule(rule(
        "eq",
        "alice",
        1,
        "from",
        "equals",
        "Sender@Example.org",
        "add-flag:\\Flagged",
    ));
    let mut message = TestMessage::new().from("sender@example.org");
    assert_eq!(
        message.evaluate(&from_eq).action_kinds(),
        vec![ActionKind::AddFlag]
    );

    let to_prefix = one_rule(rule("p", "alice", 1, "to", "prefix", "alice@", "keep"));
    let mut message = TestMessage::new().to("alice@example.org");
    assert_eq!(
        message.evaluate(&to_prefix).action_kinds(),
        vec![ActionKind::Keep]
    );

    let to_suffix = one_rule(rule(
        "s",
        "alice",
        1,
        "to",
        "suffix",
        "@example.org",
        "keep",
    ));
    let mut message = TestMessage::new().to("bob@example.org");
    assert_eq!(message.evaluate(&to_suffix).matched_rules, vec!["s"]);
    let mut message = TestMessage::new().to("bob@example.net");
    assert!(message.evaluate(&to_suffix).matched_rules.is_empty());
}

#[test]
fn regex_operator_matches_and_ignores_case() {
    let engine = one_rule(rule(
        "re",
        "alice",
        10,
        "subject",
        "regex",
        "^\\[SPAM\\]",
        "discard",
    ));
    assert!(
        TestMessage::new()
            .subject("[spam] cheap")
            .evaluate(&engine)
            .discard
    );
    assert!(
        !TestMessage::new()
            .subject("re: [spam]")
            .evaluate(&engine)
            .discard
    );
}

#[test]
fn glob_operator_matches_attachments() {
    let engine = one_rule(rule(
        "g",
        "alice",
        10,
        "attachment-name",
        "matches-glob",
        "*.pdf",
        "move:Archive",
    ));
    let mut message = TestMessage::new().attachment("Invoice-2026.pdf");
    assert_eq!(
        message.evaluate(&engine).actions_applied[0].action,
        Action::Move("Archive".to_string())
    );
    let mut message = TestMessage::new().attachment("Invoice-2026.docx");
    assert!(message.evaluate(&engine).actions_applied.is_empty());
}

#[test]
fn header_field_matches_any_value() {
    let engine = one_rule(rule(
        "h",
        "alice",
        10,
        "header:X-Spam",
        "equals",
        "yes",
        "discard",
    ));
    let mut message = TestMessage::new()
        .header("X-Spam", "no")
        .header("x-spam", "YES");
    assert!(message.evaluate(&engine).discard);
    let mut message = TestMessage::new().header("X-Spam", "no");
    assert!(!message.evaluate(&engine).discard);
    // 没有该头 → 不匹配
    let mut message = TestMessage::new().header("X-Other", "yes");
    assert!(!message.evaluate(&engine).discard);
}

#[test]
fn attachment_name_contains_and_no_match() {
    let engine = one_rule(rule(
        "a",
        "alice",
        10,
        "attachment-name",
        "contains",
        "invoice",
        "copy:Billing",
    ));
    let mut message = TestMessage::new()
        .attachment("notes.txt")
        .attachment("Invoice-42.pdf");
    assert_eq!(
        message.evaluate(&engine).action_kinds(),
        vec![ActionKind::Copy]
    );
    let mut message = TestMessage::new().attachment("notes.txt");
    assert!(message.evaluate(&engine).actions_applied.is_empty());
}

#[test]
fn size_comparisons() {
    for (op, size, expected) in [
        ("gt", 1001, true),
        ("gt", 1000, false),
        ("lt", 999, true),
        ("lt", 1000, false),
        ("ge", 1000, true),
        ("le", 1000, true),
        ("equals", 1000, true),
        ("equals", 1001, false),
    ] {
        let engine = one_rule(rule("sz", "alice", 1, "size", op, "1000", "discard"));
        let outcome = TestMessage::new().size(size).evaluate(&engine);
        assert_eq!(outcome.discard, expected, "size {op} {size}");
    }
}

#[test]
fn body_contains_matches_across_chunk_boundary() {
    let mut body = vec![b'a'; BODY_CHUNK_BYTES + 512];
    let marker = b"NEEDLE-IN-BODY";
    let start = BODY_CHUNK_BYTES - 5;
    body[start..start + marker.len()].copy_from_slice(marker);
    let engine = one_rule(rule(
        "b",
        "alice",
        10,
        "body",
        "contains",
        "needle-in-body",
        "move:Junk",
    ));
    let outcome = TestMessage::new().body(body).evaluate(&engine);
    assert_eq!(outcome.matched_rules, vec!["b"]);
    assert!(outcome.body_scanned);
    assert!(outcome.body_bytes_read > BODY_CHUNK_BYTES as u64);
    assert!(!outcome.timed_out);
}

#[test]
fn body_prefix_equals_suffix() {
    let prefix = one_rule(rule("p", "alice", 1, "body", "prefix", "Hello", "discard"));
    assert!(
        TestMessage::new()
            .body("hello world")
            .evaluate(&prefix)
            .discard
    );
    let mut message = TestMessage::new().body("well hello world");
    assert!(!message.evaluate(&prefix).discard);

    let equals = one_rule(rule(
        "e",
        "alice",
        1,
        "body",
        "equals",
        "exact body",
        "discard",
    ));
    let mut message = TestMessage::new().body("exact body");
    assert!(message.evaluate(&equals).discard);
    let mut message = TestMessage::new().body("exact body!");
    assert!(!message.evaluate(&equals).discard);

    let suffix = one_rule(rule("s", "alice", 1, "body", "suffix", "-- END", "discard"));
    let mut message = TestMessage::new().body("long body ... -- end");
    assert!(message.evaluate(&suffix).discard);
    let mut message = TestMessage::new().body("long body ... -- ending");
    assert!(!message.evaluate(&suffix).discard);
}

#[test]
fn body_regex_matches_inside_window() {
    let engine = one_rule(rule(
        "re",
        "alice",
        1,
        "body",
        "regex",
        r"invoice\s+[0-9]{4}",
        "copy:Billing",
    ));
    let mut message = TestMessage::new().body("please pay INVOICE   2026 today");
    assert_eq!(
        message.evaluate(&engine).action_kinds(),
        vec![ActionKind::Copy]
    );
}

#[test]
fn body_scan_early_exits_after_first_match() {
    let mut body = Vec::with_capacity(2 * 1024 * 1024);
    body.extend_from_slice(b"MARKER at the top");
    body.resize(2 * 1024 * 1024, b'x');
    let engine = one_rule(rule(
        "b",
        "alice",
        1,
        "body",
        "contains",
        "marker at the top",
        "discard",
    ));
    let mut message = TestMessage::new().body(body);
    let outcome = message.evaluate(&engine);
    assert!(outcome.discard);
    assert_eq!(outcome.body_bytes_read, BODY_CHUNK_BYTES as u64);
}

#[test]
fn body_absent_never_matches() {
    let engine = one_rule(rule("b", "alice", 1, "body", "contains", "x", "discard"));
    let mut message = TestMessage::new();
    let outcome = message.evaluate(&engine);
    assert!(!outcome.discard);
    assert!(!outcome.body_scanned);
    assert_eq!(outcome.body_bytes_read, 0);
}

#[test]
fn multiple_body_rules_share_one_scan() {
    let engine = compile_ok(vec![
        rule(
            "b1",
            "alice",
            10,
            "body",
            "contains",
            "alpha",
            "add-flag:\\Flagged",
        ),
        rule(
            "b2",
            "alice",
            20,
            "body",
            "contains",
            "beta",
            "add-flag:\\Seen",
        ),
    ]);
    let mut message = TestMessage::new().body("alpha and beta together");
    let outcome = message.evaluate(&engine);
    assert_eq!(outcome.matched_rules, vec!["b1", "b2"]);
    assert!(outcome.body_scanned);
}

#[test]
fn unicode_case_folding_in_subject() {
    let engine = one_rule(rule(
        "u", "alice", 1, "subject", "contains", "café", "discard",
    ));
    assert!(
        TestMessage::new()
            .subject("CAFÉ MÜNCHEN")
            .evaluate(&engine)
            .discard
    );
    assert!(
        !TestMessage::new()
            .subject("tea time")
            .evaluate(&engine)
            .discard
    );
}

#[test]
fn rules_run_in_priority_order_then_id() {
    let engine = compile_ok(vec![
        rule(
            "b",
            "alice",
            30,
            "subject",
            "contains",
            "x",
            "add-flag:\\Flagged",
        ),
        rule(
            "a",
            "alice",
            10,
            "subject",
            "contains",
            "x",
            "add-flag:\\Seen",
        ),
        rule(
            "c",
            "alice",
            10,
            "subject",
            "contains",
            "x",
            "add-flag:\\Draft",
        ),
    ]);
    let mut message = TestMessage::new().subject("x marks the spot");
    let outcome = message.evaluate(&engine);
    assert_eq!(outcome.matched_rules, vec!["a", "c", "b"]);
}

#[test]
fn discard_short_circuits_following_rules() {
    let engine = compile_ok(vec![
        rule(
            "drop", "alice", 10, "subject", "contains", "spam", "discard",
        ),
        rule(
            "move",
            "alice",
            20,
            "subject",
            "contains",
            "spam",
            "move:Junk",
        ),
    ]);
    let mut message = TestMessage::new().subject("spam");
    let outcome = message.evaluate(&engine);
    assert!(outcome.discard);
    assert_eq!(outcome.stopped_by.as_deref(), Some("drop"));
    assert_eq!(outcome.matched_rules, vec!["drop"]);
}

#[test]
fn redirect_short_circuits_and_records_forward_target() {
    let engine = compile_ok(vec![
        rule(
            "redir",
            "alice",
            10,
            "from",
            "contains",
            "@spam.example",
            "redirect:security@example.org",
        ),
        rule(
            "later",
            "alice",
            20,
            "from",
            "contains",
            "@spam.example",
            "discard",
        ),
    ]);
    let mut message = TestMessage::new().from("bad@spam.example");
    let outcome = message.evaluate(&engine);
    assert!(outcome.redirected);
    assert!(!outcome.discard);
    assert_eq!(outcome.forward_targets, vec!["security@example.org"]);
    assert_eq!(outcome.stopped_by.as_deref(), Some("redir"));
    assert_eq!(outcome.matched_rules, vec!["redir"]);
}

#[test]
fn forward_does_not_short_circuit() {
    let engine = compile_ok(vec![
        rule(
            "fwd",
            "alice",
            10,
            "subject",
            "contains",
            "invoice",
            "forward:ops@example.org",
        ),
        rule(
            "tag",
            "alice",
            20,
            "subject",
            "contains",
            "invoice",
            "add-flag:\\Flagged",
        ),
    ]);
    let mut message = TestMessage::new().subject("invoice 42");
    let outcome = message.evaluate(&engine);
    assert_eq!(outcome.forward_targets, vec!["ops@example.org"]);
    assert!(!outcome.redirected);
    assert_eq!(outcome.matched_rules, vec!["fwd", "tag"]);
    assert_eq!(
        outcome.action_kinds(),
        vec![ActionKind::Forward, ActionKind::AddFlag]
    );
}

#[test]
fn keep_is_recorded_but_not_terminal() {
    let engine = compile_ok(vec![
        rule("keep", "alice", 10, "subject", "contains", "hi", "keep"),
        rule(
            "tag",
            "alice",
            20,
            "subject",
            "contains",
            "hi",
            "add-flag:\\Seen",
        ),
    ]);
    let mut message = TestMessage::new().subject("hi");
    let outcome = message.evaluate(&engine);
    assert_eq!(outcome.matched_rules, vec!["keep", "tag"]);
    assert_eq!(outcome.stopped_by, None);
}

#[test]
fn disabled_rules_are_not_compiled() {
    let rule = rule("r", "alice", 1, "subject", "contains", "x", "discard").with_enabled(false);
    let engine = compile_ok(vec![rule]);
    assert!(engine.is_empty());
    assert!(TestMessage::new().subject("x").evaluate(&engine).is_noop());
}

#[test]
fn rules_of_other_users_are_ignored() {
    let engine = compile_ok(vec![rule(
        "r", "bob", 1, "subject", "contains", "x", "discard",
    )]);
    assert!(
        !TestMessage::new()
            .user("alice")
            .subject("x")
            .evaluate(&engine)
            .discard
    );
    assert!(
        TestMessage::new()
            .user("bob")
            .subject("x")
            .evaluate(&engine)
            .discard
    );
}

#[test]
fn empty_rule_set_is_noop() {
    let outcome = compile(Vec::new()).engine;
    assert!(outcome.is_empty());
    let mut message = TestMessage::new().subject("anything").size(999);
    let result = message.evaluate(&outcome);
    assert!(result.is_noop());
    assert!(!result.body_scanned);
}

#[test]
fn body_rules_after_discard_are_not_scanned() {
    let engine = compile_ok(vec![
        rule(
            "drop", "alice", 10, "subject", "contains", "spam", "discard",
        ),
        rule(
            "body",
            "alice",
            20,
            "body",
            "contains",
            "anything",
            "move:Junk",
        ),
    ]);
    let mut message = TestMessage::new()
        .subject("spam")
        .body(vec![b'a'; BODY_CHUNK_BYTES * 2]);
    let outcome = message.evaluate(&engine);
    assert!(outcome.discard);
    assert!(!outcome.body_scanned, "短路后不应读正文");
    assert_eq!(outcome.body_bytes_read, 0);
}

#[test]
fn condition_uses_header_field_kind_mapping() {
    // 编译期字段/操作符相容性：size + contains 被跳过，正常的 header 规则继续跑。
    let bad = rule("bad", "alice", 1, "size", "contains", "100", "discard");
    let good = rule(
        "good",
        "alice",
        2,
        "header:X-Tag",
        "contains",
        "bulk",
        "move:Junk",
    );
    let outcome = compile(vec![bad, good]);
    assert_eq!(outcome.skipped.len(), 1);
    assert_eq!(outcome.skipped[0].rule_id, "bad");
    assert_eq!(outcome.engine.len(), 1);

    let engine = outcome.engine;
    let mut message = TestMessage::new().header("X-Tag", "bulk-mail");
    assert_eq!(
        message.evaluate(&engine).action_kinds(),
        vec![ActionKind::Move]
    );
}
