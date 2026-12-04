//! 全局过滤器规则（`scope='global'`）的集成测试：管理侧 CRUD、用户侧不可见、
//! 规则来源合并加载、缓存整体失效（改全局规则立即生效）以及并发无死锁。
//!
//! 用户规则自身的 CRUD/隔离测试见 `filters.rs`。

mod common;

use std::sync::Arc;

use common::Env;
use rustmail_web::backend::types::{
    FilterAction, FilterField, FilterOp, FilterPatch, NewFilter, Paging,
};
use rustmail_web::backend::{BackendError, FilterAdmin};

/// 测试里统一用 admin 作为登录身份（env 没有 auth 用户，默认归属账号也是 admin）。
const ACTOR: &str = "admin";

fn paging() -> Paging {
    Paging {
        page: 1,
        per_page: 50,
    }
}

fn new_filter(name: &str, priority: u16) -> NewFilter {
    NewFilter {
        name: name.to_string(),
        field: FilterField::Subject,
        op: FilterOp::Contains,
        value: "spam".to_string(),
        action: FilterAction::Move,
        target: Some("Junk".to_string()),
        header_name: None,
        case_sensitive: None,
        priority: Some(priority),
        enabled: None,
    }
}

// ---------------------------------------------------------------------------
// 全局规则（scope='global'）：管理侧 CRUD、用户侧不可见、缓存整体失效
// ---------------------------------------------------------------------------

/// 全局规则在 `filters."user"` 上使用空占位（该列 NOT NULL）。
fn global_filter(name: &str, priority: u16) -> NewFilter {
    NewFilter {
        name: name.to_string(),
        ..new_filter(name, priority)
    }
}

#[tokio::test]
async fn global_filter_crud_is_isolated_from_user_views() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    let user_rule = filters
        .create_filter(ACTOR, new_filter("用户规则", 20))
        .await
        .unwrap();
    let global = filters
        .create_global_filter(global_filter("全局拦截", 10))
        .await
        .unwrap();

    assert_eq!(global.name, "全局拦截");
    assert_eq!(global.user, "", "全局规则不归属任何账号");
    assert!(!global.id.is_empty());

    let global_page = filters.list_global_filters(paging()).await.unwrap();
    assert_eq!(global_page.total, 1, "全局列表只含全局规则");
    assert_eq!(global_page.items[0].id, global.id);

    // 用户侧列表看不到全局规则（任何 actor 都一样）。
    for actor in [ACTOR, "alice", "bob"] {
        let page = filters.list_filters(actor, paging()).await.unwrap();
        assert!(
            page.items.iter().all(|filter| filter.id != global.id),
            "用户 {actor} 的列表泄露了全局规则"
        );
    }
    assert_eq!(
        filters.list_filters(ACTOR, paging()).await.unwrap().total,
        1,
        "ACTOR 自己仍有 1 条用户规则"
    );

    // 用户接口读/改/删全局规则 → 403；全局规则保持不变。
    assert!(matches!(
        filters.get_filter(ACTOR, &global.id).await.unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        filters
            .update_filter(
                ACTOR,
                &global.id,
                FilterPatch {
                    name: Some("篡改".to_string()),
                    ..FilterPatch::default()
                }
            )
            .await
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        filters.delete_filter(ACTOR, &global.id).await.unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert_eq!(
        filters.list_global_filters(paging()).await.unwrap().items[0].name,
        "全局拦截"
    );

    // 管理接口改全局规则（合入语义）。
    let updated = filters
        .update_global_filter(
            &global.id,
            FilterPatch {
                enabled: Some(false),
                priority: Some(5),
                ..FilterPatch::default()
            },
        )
        .await
        .unwrap();
    assert!(!updated.enabled);
    assert_eq!(updated.priority, 5);

    // 用户规则仍在，且用户规则 ID 不能通过全局接口操作。
    assert!(matches!(
        filters
            .update_global_filter(
                &user_rule.id,
                FilterPatch {
                    enabled: Some(false),
                    ..FilterPatch::default()
                }
            )
            .await
            .unwrap_err(),
        BackendError::NotFound(_)
    ));
    assert!(matches!(
        filters
            .delete_global_filter(&user_rule.id)
            .await
            .unwrap_err(),
        BackendError::NotFound(_)
    ));

    filters.delete_global_filter(&global.id).await.unwrap();
    assert_eq!(
        filters.list_global_filters(paging()).await.unwrap().total,
        0
    );
    assert!(matches!(
        filters.delete_global_filter(&global.id).await.unwrap_err(),
        BackendError::NotFound(_)
    ));
    assert_eq!(
        filters.list_filters(ACTOR, paging()).await.unwrap().total,
        1,
        "删除全局规则不影响用户规则"
    );
}

#[tokio::test]
async fn global_filter_uses_the_same_validation() {
    let env = Env::new();
    let filters = env.admin.filters().clone();

    // move 缺 target → 400。
    let mut req = global_filter("缺 target", 10);
    req.action = FilterAction::Move;
    req.target = None;
    assert!(matches!(
        filters.create_global_filter(req).await.unwrap_err(),
        BackendError::Invalid(_)
    ));

    // priority 上限不变。
    let mut req = global_filter("优先级过高", 10);
    req.priority = Some(1_001);
    assert!(matches!(
        filters.create_global_filter(req).await.unwrap_err(),
        BackendError::Invalid(_)
    ));

    // 空 patch → 400；缺失 ID → 404。
    assert!(matches!(
        filters
            .update_global_filter("ghost", FilterPatch::default())
            .await
            .unwrap_err(),
        BackendError::Invalid(_)
    ));
    assert!(matches!(
        filters
            .update_global_filter(
                "ghost",
                FilterPatch {
                    enabled: Some(true),
                    ..FilterPatch::default()
                }
            )
            .await
            .unwrap_err(),
        BackendError::NotFound(_)
    ));
    assert_eq!(
        filters.list_global_filters(paging()).await.unwrap().total,
        0,
        "非法请求不能落库"
    );
}

#[tokio::test]
async fn global_rules_reach_the_delivery_source_for_every_user() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    filters
        .create_filter("alice", new_filter("alice 用户规则", 20))
        .await
        .unwrap();
    let global = filters
        .create_global_filter(global_filter("全局规则", 10))
        .await
        .unwrap();

    let source = rustmail_admin::AdminRuleSource::new(
        rustmail_admin::AdminDb::open(env.path().join("admin.db")).unwrap(),
    );
    use rustmail_filters::store::RuleSource;

    let alice_rules = source.load_rules("alice").unwrap();
    assert_eq!(alice_rules.len(), 2);
    assert_eq!(alice_rules[0].id, global.id, "全局规则排在最前");
    assert_eq!(
        alice_rules[0].scope,
        rustmail_filters::rule::RuleScope::Global
    );
    assert_eq!(alice_rules[0].user, "");
    assert_eq!(
        alice_rules[1].scope,
        rustmail_filters::rule::RuleScope::User,
        "用户规则保持 user 作用域"
    );

    // 没有任何用户规则的账号也能拿到全局规则。
    let bob_rules = source.load_rules("bob").unwrap();
    assert_eq!(bob_rules.len(), 1);
    assert_eq!(bob_rules[0].id, global.id);
}

#[tokio::test]
async fn global_filter_changes_invalidate_all_delivery_caches() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    let cache = env.admin.rule_cache().expect("规则缓存").clone();

    // 先让 alice / bob 的引擎进入缓存（空规则集也会缓存）。
    assert!(cache.engine_for("alice").unwrap().is_empty());
    assert!(cache.engine_for("bob").unwrap().is_empty());
    assert!(cache.cached("alice").is_some());
    let generation = cache.generation();

    // 新建全局规则 → 两个账号的缓存都失效，且无需重启立即生效。
    let global = filters
        .create_global_filter(global_filter("全局 move", 10))
        .await
        .unwrap();
    assert!(cache.generation() > generation, "全局变更必须提升代际");
    assert!(cache.cached("alice").is_none());
    assert_eq!(cache.engine_for("alice").unwrap().len(), 1);
    assert_eq!(cache.engine_for("bob").unwrap().len(), 1);

    // 禁用全局规则 → 立即失效。
    filters
        .update_global_filter(
            &global.id,
            FilterPatch {
                enabled: Some(false),
                ..FilterPatch::default()
            },
        )
        .await
        .unwrap();
    assert!(cache.engine_for("alice").unwrap().is_empty());
    assert!(cache.engine_for("bob").unwrap().is_empty());

    // 重新启用 → 回来；删除 → 再次清空。
    filters
        .update_global_filter(
            &global.id,
            FilterPatch {
                enabled: Some(true),
                ..FilterPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(cache.engine_for("bob").unwrap().len(), 1);
    filters.delete_global_filter(&global.id).await.unwrap();
    assert!(cache.engine_for("alice").unwrap().is_empty());
    assert!(cache.engine_for("bob").unwrap().is_empty());
}

#[tokio::test]
async fn global_and_user_rules_with_same_priority_execute_global_first() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    let cache = env.admin.rule_cache().expect("规则缓存").clone();
    // 用户规则先建，全局规则后建（顺序不能影响执行顺序）。
    filters
        .create_filter("alice", new_filter("用户规则", 10))
        .await
        .unwrap();
    filters
        .create_global_filter(global_filter("全局规则", 10))
        .await
        .unwrap();

    let engine = cache.engine_for("alice").unwrap();
    assert_eq!(engine.len(), 2);
    let scopes: Vec<_> = engine
        .rules()
        .iter()
        .map(|compiled| compiled.rule().scope)
        .collect();
    assert_eq!(
        scopes,
        vec![
            rustmail_filters::rule::RuleScope::Global,
            rustmail_filters::rule::RuleScope::User,
        ],
        "同 priority 时全局规则必须排在用户规则之前"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_global_rule_churn_and_cache_reads_do_not_deadlock() {
    use std::time::Duration;

    let env = Env::new();
    let filters = env.admin.filters().clone();
    let cache = env.admin.rule_cache().expect("规则缓存").clone();

    let mut readers = Vec::new();
    for index in 0..4 {
        let cache = Arc::clone(&cache);
        readers.push(tokio::task::spawn_blocking(move || {
            let user = if index % 2 == 0 { "alice" } else { "bob" };
            for _ in 0..200 {
                let engine = cache.engine_for(user).expect("并发读取规则");
                // 规则可能被并发增删，不假设具体条数，只要求求值稳定。
                assert!(engine.len() <= 2, "最多 1 条全局 + 1 条用户规则");
            }
        }));
    }
    let writer = tokio::spawn(async move {
        for index in 0..40 {
            let created = filters
                .create_global_filter(global_filter(&format!("g-{index}"), 10))
                .await
                .expect("并发创建全局规则");
            if index % 2 == 0 {
                filters
                    .update_global_filter(
                        &created.id,
                        FilterPatch {
                            enabled: Some(false),
                            ..FilterPatch::default()
                        },
                    )
                    .await
                    .expect("并发修改全局规则");
            }
            filters
                .delete_global_filter(&created.id)
                .await
                .expect("并发删除全局规则");
        }
    });

    let joined = tokio::time::timeout(Duration::from_secs(30), async {
        for reader in readers {
            reader.await.expect("读取任务不应 panic");
        }
        writer.await.expect("写入任务不应 panic");
    })
    .await;
    assert!(joined.is_ok(), "规则变更与投递读取并发时不得死锁/超时");
}
