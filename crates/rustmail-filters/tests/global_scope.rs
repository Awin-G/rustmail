//! 全局规则（`RuleScope::Global`）的引擎语义：
//!
//! - 全局规则先于用户规则执行（与 priority 无关的分组顺序）；
//! - 全局规则对**任意账号**的邮件生效；
//! - `discard` / `redirect` 短路后用户规则不再执行，`forward` 不短路；
//! - 用户规则的隔离语义不变（回归）。

mod common;

use rustmail_filters::rule::{Action, Condition, Field, Op, Rule, RuleScope, validate_address};
use rustmail_filters::store::rules_from_rows;
use rustmail_filters::store::{RuleRow, RuleSource, StaticRules};
use std::sync::Arc;

use common::{TestMessage, compile, compile_ok, rule};

fn global(id: &str, priority: u16, field: Field, op: Op, value: &str, action: Action) -> Rule {
    Rule::global(id, priority, Condition::new(field, op, value), action)
}

#[test]
fn global_rules_run_before_user_rules_even_with_worse_priority() {
    // 全局 priority 远大于用户 priority：执行顺序仍按"全局分组在前"。
    let rules = vec![
        rule(
            "user",
            "alice",
            1,
            "subject",
            "contains",
            "x",
            "add-flag:\\Seen",
        ),
        global(
            "global",
            1000,
            Field::Subject,
            Op::Contains,
            "x",
            Action::Move("GlobalBox".to_string()),
        ),
    ];
    let engine = compile_ok(rules);
    let mut message = TestMessage::new().user("alice").subject("x");
    let outcome = message.evaluate(&engine);
    assert_eq!(
        outcome.matched_rules,
        vec!["global".to_string(), "user".to_string()],
        "全局规则必须先执行"
    );
}

#[test]
fn same_priority_global_runs_first() {
    let rules = vec![
        rule(
            "user",
            "alice",
            10,
            "subject",
            "contains",
            "x",
            "add-flag:\\Seen",
        ),
        global(
            "global",
            10,
            Field::Subject,
            Op::Contains,
            "x",
            Action::Move("GlobalBox".to_string()),
        ),
    ];
    let engine = compile_ok(rules);
    let mut message = TestMessage::new().user("alice").subject("x");
    let outcome = message.evaluate(&engine);
    assert_eq!(outcome.matched_rules, vec!["global", "user"]);
}

#[test]
fn global_rules_apply_to_every_user() {
    let source = Arc::new(StaticRules::new(vec![global(
        "g-move",
        10,
        Field::Subject,
        Op::Contains,
        "invoice",
        Action::Move("Invoices".to_string()),
    )]));
    let engine = compile_ok(source.load_rules("alice").unwrap());
    assert_eq!(engine.len(), 1, "全局规则进入每个账号的引擎");

    for user in ["alice", "bob", "carol"] {
        let mut message = TestMessage::new().user(user).subject("invoice 42");
        let outcome = message.evaluate(&engine);
        assert_eq!(
            outcome.matched_rules,
            vec!["g-move".to_string()],
            "全局规则必须对 {user} 生效"
        );
    }
}

#[test]
fn global_discard_short_circuits_user_rules() {
    let rules = vec![
        global(
            "g-discard",
            10,
            Field::Subject,
            Op::Contains,
            "virus",
            Action::Discard,
        ),
        rule(
            "user-move",
            "alice",
            20,
            "subject",
            "contains",
            "virus",
            "move:Junk",
        ),
    ];
    let engine = compile_ok(rules);
    let mut message = TestMessage::new().user("alice").subject("virus found");
    let outcome = message.evaluate(&engine);
    assert!(outcome.discard);
    assert_eq!(outcome.stopped_by.as_deref(), Some("g-discard"));
    assert_eq!(
        outcome.matched_rules,
        vec!["g-discard"],
        "全局 discard 短路后用户规则不得执行"
    );
}

#[test]
fn global_forward_does_not_short_circuit_user_rules() {
    let rules = vec![
        global(
            "g-forward",
            10,
            Field::Subject,
            Op::Contains,
            "alert",
            Action::Forward("ops@example.org".to_string()),
        ),
        rule(
            "user-move",
            "alice",
            20,
            "subject",
            "contains",
            "alert",
            "move:Junk",
        ),
    ];
    let engine = compile_ok(rules);
    let mut message = TestMessage::new().user("alice").subject("alert: disk full");
    let outcome = message.evaluate(&engine);
    assert_eq!(outcome.matched_rules, vec!["g-forward", "user-move"]);
    assert_eq!(
        outcome.forward_targets,
        vec!["ops@example.org".to_string()],
        "forward 必须保留转发目标且不短路"
    );
    assert!(!outcome.discard);
    assert!(outcome.stopped_by.is_none());
}

#[test]
fn user_rules_remain_isolated() {
    // 回归：用户规则不因全局规则改造而串号。
    let rules = vec![
        rule(
            "alice-only",
            "alice",
            10,
            "subject",
            "contains",
            "x",
            "discard",
        ),
        global(
            "g-keep",
            20,
            Field::Subject,
            Op::Contains,
            "x",
            Action::Keep,
        ),
    ];
    let engine = compile_ok(rules);
    let mut alice = TestMessage::new().user("alice").subject("x");
    let outcome = alice.evaluate(&engine);
    assert_eq!(outcome.matched_rules, vec!["g-keep", "alice-only"]);

    // 同一引擎对 bob 求值：只有全局规则命中（用户规则被隔离）。
    let mut bob = TestMessage::new().user("bob").subject("x");
    let outcome = bob.evaluate(&engine);
    assert_eq!(outcome.matched_rules, vec!["g-keep"]);
    assert!(!outcome.discard);
}

#[test]
fn disabled_global_rule_is_not_compiled() {
    let rule = global(
        "g-off",
        10,
        Field::Subject,
        Op::Contains,
        "x",
        Action::Discard,
    )
    .with_enabled(false);
    let outcome = compile(vec![rule]);
    assert!(outcome.skipped.is_empty(), "{:?}", outcome.skipped);
    assert!(outcome.engine.is_empty());
}

#[test]
fn rule_scope_parse_round_trip() {
    for scope in [RuleScope::Global, RuleScope::User] {
        assert_eq!(RuleScope::parse(scope.as_str()), Some(scope));
    }
    assert_eq!(RuleScope::parse(" GLOBAL "), Some(RuleScope::Global));
    assert_eq!(RuleScope::parse("bogus"), None);
    assert!(RuleScope::Global.is_global());
    assert!(!RuleScope::User.is_global());
    assert!(RuleScope::Global < RuleScope::User, "全局分组排在用户之前");
}

#[test]
fn global_rule_does_not_require_owner() {
    let rule = global(
        "g",
        10,
        Field::Subject,
        Op::Contains,
        "x",
        Action::Move("Junk".to_string()),
    );
    assert_eq!(rule.user, "");
    assert!(rule.validate().is_ok(), "全局规则不校验 user");

    // 用户规则仍然要求合法归属用户。
    let broken = Rule::new(
        "u",
        "",
        10,
        Condition::new(Field::Subject, Op::Contains, "x"),
        Action::Discard,
    );
    assert!(broken.validate().is_err());
}

#[test]
fn rule_row_maps_global_scope_to_ownerless_rule() {
    let row = RuleRow::new(
        "f_g",
        10,
        "subject",
        "contains",
        "spam",
        "move",
        Some("Junk".to_string()),
    )
    .with_scope(RuleScope::Global);
    let rule = row.into_rule("alice").expect("全局行映射");
    assert_eq!(rule.scope, RuleScope::Global);
    assert_eq!(rule.user, "", "全局规则不归属任何账号");
    assert!(rule.validate().is_ok());

    // 批量映射：全局行对所有账号返回同一个无主规则。
    let rows = vec![
        RuleRow::new("g", 10, "subject", "contains", "x", "discard", None)
            .with_scope(RuleScope::Global),
        RuleRow::new("u", 20, "subject", "contains", "y", "discard", None),
    ];
    let (global_rules, rejected) = rules_from_rows("alice", rows);
    assert!(rejected.is_empty());
    assert_eq!(global_rules.len(), 2);
    assert_eq!(global_rules[0].scope, RuleScope::Global);
    assert_eq!(global_rules[1].scope, RuleScope::User);
}

#[test]
fn global_redirect_short_circuits_but_keeps_forward_target() {
    let rules = vec![
        global(
            "g-redirect",
            10,
            Field::From,
            Op::Contains,
            "blocked@example.org",
            Action::Redirect("security@example.org".to_string()),
        ),
        rule(
            "user-tag",
            "alice",
            20,
            "from",
            "contains",
            "blocked@example.org",
            "add-flag:\\Flagged",
        ),
    ];
    let engine = compile_ok(rules);
    let mut message = TestMessage::new().user("alice").from("blocked@example.org");
    let outcome = message.evaluate(&engine);
    assert!(outcome.redirected);
    assert_eq!(outcome.stopped_by.as_deref(), Some("g-redirect"));
    assert_eq!(outcome.matched_rules, vec!["g-redirect"]);
    assert_eq!(outcome.forward_targets, vec!["security@example.org"]);
    // 顺带覆盖 `validate_address` 的公开入口，避免 import 变成死代码。
    assert!(validate_address("security@example.org").is_ok());
}
