//! 规则持久化适配（RuleRow / RuleSource / RuleCache）与"投递管线"端到端测试。

mod common;

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use rustmail_filters::apply::{self, ApplyOptions};
use rustmail_filters::engine::Limits;
use rustmail_filters::message::{BodySource, MessageContext};
use rustmail_filters::rule::{Action, Condition, Field, Op, Rule, RuleScope};
use rustmail_filters::store::{
    RuleCache, RuleRow, RuleSource, RuleStoreError, StaticRules, rules_from_rows,
};
use rustmail_store::Store;

use common::{FailingSource, TestMessage, compile_ok, open_store, rule};

#[test]
fn rule_row_maps_admin_db_row() {
    let row = RuleRow::new(
        "f_1",
        10,
        "subject",
        "contains",
        "spam",
        "move",
        Some("Junk".to_string()),
    );
    let rule = row.into_rule("alice").expect("映射成功");
    assert_eq!(rule.id, "f_1");
    assert_eq!(rule.user, "alice");
    assert_eq!(rule.condition.field, Field::Subject);
    assert_eq!(rule.condition.op, Op::Contains);
    assert_eq!(rule.action, Action::Move("Junk".to_string()));
    assert!(rule.enabled);
    assert!(rule.validate().is_ok());
}

#[test]
fn rule_row_maps_web_api_tag_and_forward() {
    let tag = RuleRow::new(
        "f_2",
        20,
        "from",
        "contains",
        "@example.org",
        "tag",
        Some("\\Flagged".to_string()),
    )
    .into_rule("alice")
    .expect("tag 映射");
    assert_eq!(tag.action, Action::AddFlag("\\Flagged".to_string()));

    let forward = RuleRow::new(
        "f_3",
        30,
        "to",
        "equals",
        "alice@example.org",
        "forward",
        Some("ops@example.org".to_string()),
    )
    .into_rule("alice")
    .expect("forward 映射");
    assert_eq!(
        forward.action,
        Action::Forward("ops@example.org".to_string())
    );

    let discard = RuleRow::new("f_4", 40, "size", "gt", "1000", "discard", None)
        .into_rule("alice")
        .expect("discard 映射");
    assert_eq!(discard.action, Action::Discard);
    assert_eq!(discard.condition.op, Op::Gt);
}

#[test]
fn rule_row_rejects_unknown_field_and_plain_header() {
    let err = RuleRow::new("f", 1, "bogus", "contains", "x", "discard", None)
        .into_rule("alice")
        .unwrap_err();
    assert!(err.to_string().contains("未知匹配字段"), "{err}");

    // 管理库 schema 只有 field='header'，没有头名 —— 已知缺口，按坏规则跳过。
    let err = RuleRow::new("f", 1, "header", "contains", "x", "discard", None)
        .into_rule("alice")
        .unwrap_err();
    assert!(err.to_string().contains("header"), "{err}");

    // 扩展写法 header:<name> 可用
    let rule = RuleRow::new("f", 1, "header:X-Spam", "contains", "yes", "discard", None)
        .into_rule("alice")
        .expect("header:<name> 应支持");
    assert_eq!(rule.condition.field, Field::Header("x-spam".to_string()));
}

#[test]
fn rule_row_supports_extended_fields_and_case_column() {
    let body = RuleRow::new("f", 1, "body", "contains", "invoice", "copy:Billing", None)
        .into_rule("alice")
        .expect("body 映射");
    assert_eq!(body.condition.field, Field::Body);

    let attachment = RuleRow::new(
        "f",
        1,
        "attachment-name",
        "suffix",
        ".pdf",
        "move:Archive",
        None,
    )
    .into_rule("alice")
    .expect("attachment-name 映射");
    assert_eq!(attachment.condition.field, Field::AttachmentName);

    let mut row = RuleRow::new("f", 1, "subject", "equals", "Important", "discard", None);
    row.case = Some("sensitive".to_string());
    assert!(
        !row.into_rule("alice")
            .expect("case 映射")
            .condition
            .case
            .is_insensitive()
    );

    let mut row = RuleRow::new("f", 1, "subject", "equals", "Important", "discard", None);
    row.case = Some("weird".to_string());
    let err = row.into_rule("alice").unwrap_err();
    assert!(err.to_string().contains("大小写策略"), "{err}");
}

#[test]
fn rules_from_rows_skips_bad_rows() {
    let rows = vec![
        RuleRow::new("ok", 1, "subject", "contains", "x", "discard", None),
        RuleRow::new("bad-field", 2, "nope", "contains", "x", "discard", None),
        RuleRow::new("bad-op", 3, "subject", "nope", "x", "discard", None),
        RuleRow::new("bad-action", 4, "subject", "contains", "x", "nope", None),
        RuleRow::new(
            "missing-target",
            5,
            "subject",
            "contains",
            "x",
            "move",
            None,
        ),
    ];
    let (rules, rejected) = rules_from_rows("alice", rows);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, "ok");
    assert_eq!(rejected.len(), 4);
    let ids: Vec<&str> = rejected
        .iter()
        .map(|entry| entry.rule_id.as_str())
        .collect();
    for expected in ["bad-field", "bad-op", "bad-action", "missing-target"] {
        assert!(ids.contains(&expected), "{ids:?}");
    }
}

#[test]
fn static_rules_are_user_scoped_and_replaceable() {
    let source = StaticRules::new(vec![
        rule("a", "alice", 1, "subject", "contains", "x", "discard"),
        rule("b", "bob", 1, "subject", "contains", "x", "discard"),
    ]);
    assert_eq!(source.load_rules("alice").unwrap().len(), 1);
    assert_eq!(source.load_rules("bob").unwrap().len(), 1);
    assert_eq!(source.load_rules("carol").unwrap().len(), 0);

    source.replace(vec![rule(
        "c", "alice", 1, "subject", "contains", "y", "keep",
    )]);
    assert_eq!(source.len(), 1);
    assert_eq!(source.load_rules("alice").unwrap()[0].id, "c");
    source.push(rule("d", "alice", 2, "subject", "contains", "z", "keep"));
    assert_eq!(source.len(), 2);
    assert!(!source.is_empty());
}

#[test]
fn cache_loads_and_reuses_engine() {
    let source = Arc::new(StaticRules::new(vec![rule(
        "r", "alice", 1, "subject", "contains", "x", "discard",
    )]));
    let cache = RuleCache::new(source, Limits::default(), 8);
    assert!(cache.cached("alice").is_none());
    let engine = cache.engine_for("alice").expect("加载成功");
    assert_eq!(engine.len(), 1);
    assert!(cache.cached("alice").is_some());
    assert_eq!(cache.len(), 1);
    let again = cache.engine_for("alice").expect("命中缓存");
    assert!(Arc::ptr_eq(&engine, &again), "应复用同一 Engine");
    assert!(cache.skipped_for("alice").is_empty());
}

#[test]
fn cache_reports_skipped_rules() {
    let source = Arc::new(StaticRules::new(vec![
        rule("bad", "alice", 1, "subject", "regex", "[", "discard"),
        rule("good", "alice", 2, "subject", "contains", "x", "discard"),
    ]));
    let cache = RuleCache::new(source, Limits::default(), 8);
    let engine = cache.engine_for("alice").expect("加载成功");
    assert_eq!(engine.len(), 1);
    let skipped = cache.skipped_for("alice");
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].rule_id, "bad");
}

#[test]
fn cache_is_bounded_and_evicts_oldest() {
    let source = Arc::new(StaticRules::new(vec![
        rule("a", "alice", 1, "subject", "contains", "x", "discard"),
        rule("b", "bob", 1, "subject", "contains", "x", "discard"),
    ]));
    let cache = RuleCache::new(source, Limits::default(), 1);
    cache.engine_for("alice").expect("alice");
    assert!(cache.cached("alice").is_some());
    cache.engine_for("bob").expect("bob");
    assert_eq!(cache.len(), 1);
    assert!(cache.cached("alice").is_none(), "应淘汰最久未用的用户");
    assert!(cache.cached("bob").is_some());
}

#[test]
fn cache_invalidate_and_clear() {
    let source = Arc::new(StaticRules::new(vec![rule(
        "r", "alice", 1, "subject", "contains", "x", "discard",
    )]));
    let cache = RuleCache::new(source, Limits::default(), 8);
    cache.engine_for("alice").expect("加载");
    cache.invalidate("alice");
    assert!(cache.cached("alice").is_none());
    cache.engine_for("alice").expect("重新加载");
    cache.clear();
    assert!(cache.is_empty());
}

#[test]
fn cache_propagates_load_errors() {
    let cache = RuleCache::new(Arc::new(FailingSource), Limits::default(), 8);
    let err = cache.engine_for("alice").unwrap_err();
    assert!(matches!(err, RuleStoreError::Load(_)));
    assert!(cache.cached("alice").is_none());
}

#[test]
fn cache_is_safe_under_concurrency() {
    let source = Arc::new(StaticRules::new(vec![rule(
        "r", "alice", 1, "subject", "contains", "x", "discard",
    )]));
    let cache = Arc::new(RuleCache::new(source, Limits::default(), 8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let cache = Arc::clone(&cache);
        handles.push(thread::spawn(move || {
            for _ in 0..100 {
                let engine = cache.engine_for("alice").expect("并发加载");
                assert_eq!(engine.len(), 1);
            }
        }));
    }
    for handle in handles {
        handle.join().expect("并发线程不应 panic");
    }
    assert_eq!(cache.len(), 1);
}

#[test]
fn pipeline_end_to_end_move_via_file_body() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(dir.path(), "alice");
    let stored = store
        .append("INBOX", b"Subject: invoice\r\n\r\nmessage body")
        .expect("追加");

    // 正文来自 spool 文件，验证流式来源的真实用法。
    let spool = dir.path().join("spool.eml");
    {
        let mut file = std::fs::File::create(&spool).expect("写 spool");
        file.write_all(b"Subject: invoice\r\n\r\nmessage body")
            .expect("写 spool");
    }
    let rules = vec![rule(
        "body",
        "alice",
        10,
        "body",
        "contains",
        "message body",
        "move:Junk",
    )];
    let cache = RuleCache::new(Arc::new(StaticRules::new(rules)), Limits::default(), 8);
    let engine = cache.engine_for("alice").expect("engine");

    let mut ctx = MessageContext {
        user: "alice",
        from: "sender@example.org",
        to: "alice@example.org",
        subject: "invoice",
        headers: &[],
        size: 34,
        attachment_names: &[],
        body: BodySource::path(&spool),
    };
    let outcome = engine.evaluate(&mut ctx);
    assert_eq!(outcome.matched_rules, vec!["body"]);

    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert_eq!(
        report.moved.as_ref().map(|entry| entry.mailbox.as_str()),
        Some("Junk")
    );
    let inbox = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    assert_eq!(store.index().stats(inbox.id).unwrap().messages, 0);
}

#[test]
fn pipeline_discard_writes_nothing_to_store() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store: Store = open_store(dir.path(), "alice");
    let stored = store
        .append("INBOX", b"Subject: spam\r\n\r\nbody")
        .expect("追加");
    let rules = vec![rule(
        "drop", "alice", 10, "subject", "contains", "spam", "discard",
    )];
    let cache = RuleCache::new(Arc::new(StaticRules::new(rules)), Limits::default(), 8);
    let engine = cache.engine_for("alice").expect("engine");
    let mut message = TestMessage::new().subject("spam");
    let outcome = message.evaluate(&engine);
    assert!(outcome.discard);

    // discard 后管线不落盘：apply 不做任何本地动作。
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert!(report.discard);
    let inbox = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    assert_eq!(store.index().stats(inbox.id).unwrap().messages, 1);
    assert_eq!(
        store.index().stats(inbox.id).unwrap().total_size,
        b"Subject: spam\r\n\r\nbody".len() as u64
    );
    assert_eq!(store.index().mailboxes().unwrap().len(), 6, "不应新建邮箱");
}

#[test]
fn pipeline_forward_targets_are_extracted_for_queueing() {
    let dir = tempfile::tempdir().expect("临时目录");
    let store = open_store(dir.path(), "alice");
    let stored = store
        .append("INBOX", b"Subject: alert\r\n\r\nbody")
        .expect("追加");
    let rules = vec![
        rule(
            "fwd",
            "alice",
            10,
            "subject",
            "contains",
            "alert",
            "forward:ops@example.org",
        ),
        rule(
            "tag",
            "alice",
            20,
            "subject",
            "contains",
            "alert",
            "add-flag:\\Flagged",
        ),
    ];
    let cache = RuleCache::new(Arc::new(StaticRules::new(rules)), Limits::default(), 8);
    let engine = cache.engine_for("alice").expect("engine");
    let mut message = TestMessage::new().subject("alert");
    let outcome = message.evaluate(&engine);
    let report = apply::apply(
        &store,
        "INBOX",
        stored.uid,
        &outcome,
        &ApplyOptions::default(),
    );
    assert_eq!(report.forward_targets, vec!["ops@example.org".to_string()]);
    assert!(!report.discard);
    let inbox = store.index().mailbox_by_name("INBOX").unwrap().unwrap();
    let meta = store
        .index()
        .message(inbox.id, stored.uid)
        .unwrap()
        .unwrap();
    assert!(meta.flags.contains(rustmail_store::Flags::FLAGGED));
}

#[test]
fn rows_to_engine_to_outcome() {
    let rows = vec![
        RuleRow::new(
            "f_1",
            10,
            "header:X-Spam",
            "equals",
            "yes",
            "move",
            Some("Junk".to_string()),
        ),
        RuleRow::new("f_2", 20, "size", "gt", "1024", "add-flag:\\Seen", None),
    ];
    let (rules, rejected) = rules_from_rows("alice", rows);
    assert!(rejected.is_empty(), "{rejected:?}");
    let engine = compile_ok(rules);
    let mut message = TestMessage::new().header("X-Spam", "yes").size(2048);
    let outcome = message.evaluate(&engine);
    assert_eq!(outcome.matched_rules, vec!["f_1", "f_2"]);
    assert_eq!(
        outcome.action_kinds(),
        vec![
            rustmail_filters::ActionKind::Move,
            rustmail_filters::ActionKind::AddFlag
        ]
    );
}

// ---------------------------------------------------------------------------
// 全局规则（RuleScope::Global）的缓存失效
// ---------------------------------------------------------------------------

fn global_rule(id: &str) -> Rule {
    Rule::global(
        id,
        10,
        Condition::new(Field::Subject, Op::Contains, "invoice"),
        Action::Move("Invoices".to_string()),
    )
}

#[test]
fn global_rule_reaches_every_users_engine() {
    let source = Arc::new(StaticRules::new(vec![global_rule("g")]));
    let cache = RuleCache::new(source, Limits::default(), 8);
    assert_eq!(cache.engine_for("alice").unwrap().len(), 1);
    assert_eq!(cache.engine_for("bob").unwrap().len(), 1);
}

#[test]
fn invalidate_all_reloads_every_user_after_global_rule_change() {
    // alice 有自己的规则，bob 没有；全局规则后加，二者都必须立刻看到。
    let source = Arc::new(StaticRules::new(vec![rule(
        "u", "alice", 10, "subject", "contains", "x", "discard",
    )]));
    let cache = RuleCache::new(
        Arc::clone(&source) as Arc<dyn RuleSource>,
        Limits::default(),
        8,
    );
    assert_eq!(cache.engine_for("alice").unwrap().len(), 1);
    assert_eq!(cache.engine_for("bob").unwrap().len(), 0);
    assert_eq!(cache.len(), 2, "两个用户都已缓存（含空规则集）");
    let before = cache.generation();

    // 模拟管理侧 create_global_filter：写库后调用 invalidate_all。
    source.push(global_rule("g"));
    cache.invalidate_all();

    assert!(cache.generation() > before, "全局变更必须提升代际");
    assert!(cache.cached("alice").is_none(), "失效后不能命中旧引擎");
    assert!(cache.cached("bob").is_none());
    assert_eq!(cache.engine_for("alice").unwrap().len(), 2);
    assert_eq!(
        cache.engine_for("bob").unwrap().len(),
        1,
        "原本没有规则的账号也必须重新加载并看到全局规则"
    );
}

#[test]
fn per_user_invalidate_does_not_touch_other_users() {
    let source = Arc::new(StaticRules::new(vec![
        rule("a", "alice", 10, "subject", "contains", "x", "discard"),
        rule("b", "bob", 10, "subject", "contains", "x", "discard"),
    ]));
    let cache = RuleCache::new(source, Limits::default(), 8);
    assert_eq!(cache.engine_for("alice").unwrap().len(), 1);
    assert_eq!(cache.engine_for("bob").unwrap().len(), 1);
    let bob = cache.cached("bob").expect("bob 已缓存");

    cache.invalidate("alice");
    assert!(cache.cached("alice").is_none());
    assert!(
        Arc::ptr_eq(&bob, &cache.cached("bob").expect("bob 仍在缓存")),
        "用户规则失效不得影响其他账号"
    );
    assert_eq!(cache.generation(), 0, "用户级失效不改变全局代际");
}

/// 在 `load_rules` 内部模拟"加载期间全局规则被改"的竞态。
struct BumpingSource {
    rules: Vec<Rule>,
    cache: Mutex<Option<std::sync::Weak<RuleCache>>>,
    bump_once: AtomicBool,
}

impl RuleSource for BumpingSource {
    fn load_rules(&self, user: &str) -> Result<Vec<Rule>, RuleStoreError> {
        if self.bump_once.swap(false, Ordering::SeqCst)
            && let Some(cache) = self
                .cache
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|w| w.upgrade())
        {
            cache.invalidate_all();
        }
        Ok(self
            .rules
            .iter()
            .filter(|rule| rule.scope == RuleScope::Global || rule.user == user)
            .cloned()
            .collect())
    }
}

#[test]
fn engine_loaded_during_global_bump_is_not_cached_as_fresh() {
    let source = Arc::new(BumpingSource {
        rules: vec![rule(
            "a", "alice", 10, "subject", "contains", "x", "discard",
        )],
        cache: Mutex::new(None),
        bump_once: AtomicBool::new(true),
    });
    let cache = Arc::new(RuleCache::new(
        Arc::clone(&source) as Arc<dyn RuleSource>,
        Limits::default(),
        8,
    ));
    *source.cache.lock().unwrap() = Some(Arc::downgrade(&cache));

    // 第一次加载期间代际被提升：返回的引擎仍然可用，但不得被标记为当前代际。
    let engine = cache.engine_for("alice").unwrap();
    assert_eq!(engine.len(), 1);
    assert_eq!(cache.generation(), 1);
    assert!(
        cache.cached("alice").is_none(),
        "加载期间失效的条目不能写回缓存"
    );
    assert_eq!(cache.len(), 0);

    // 下一次调用重新加载并正常缓存。
    assert_eq!(cache.engine_for("alice").unwrap().len(), 1);
    assert!(cache.cached("alice").is_some());
    assert_eq!(cache.len(), 1);
}
