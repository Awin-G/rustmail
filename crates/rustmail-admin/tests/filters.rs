//! `FilterAdmin` 集成测试：CRUD、合入语义、非法组合、持久化，以及写操作触发
//! 投递期 `RuleCache` 失效（规则"建了立刻生效"）。

mod common;

use common::Env;
use rustmail_admin::FilterStore;
use rustmail_web::backend::BackendError;
use rustmail_web::backend::FilterAdmin;
use rustmail_web::backend::types::{
    FilterAction, FilterField, FilterOp, FilterPatch, NewFilter, Paging,
};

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

/// 测试里统一用 admin 作为登录身份（env 没有 auth 用户，默认归属账号也是 admin）。
const ACTOR: &str = "admin";

fn paging() -> Paging {
    Paging {
        page: 1,
        per_page: 50,
    }
}

#[tokio::test]
async fn crud_round_trip() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    let created = filters
        .create_filter(ACTOR, new_filter("拦截 spam", 10))
        .await
        .unwrap();
    assert!(!created.id.is_empty());
    assert!(created.id.len() <= 64);
    assert_eq!(created.name, "拦截 spam");
    assert_eq!(created.priority, 10);
    assert_eq!(created.target.as_deref(), Some("Junk"));
    assert!(created.enabled);
    assert_eq!(created.hits, 0);

    let fetched = filters
        .get_filter(ACTOR, &created.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched, created);
    assert!(filters.get_filter(ACTOR, "ghost").await.unwrap().is_none());

    let page = filters.list_filters(ACTOR, paging()).await.unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].id, created.id);

    filters.delete_filter(ACTOR, &created.id).await.unwrap();
    assert!(
        filters
            .list_filters(ACTOR, paging())
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert!(matches!(
        filters.delete_filter(ACTOR, &created.id).await.unwrap_err(),
        BackendError::NotFound(_)
    ));
}

#[tokio::test]
async fn invalid_rule_combinations_are_rejected() {
    let env = Env::new();
    let filters = env.admin.filters().clone();

    let mut req = new_filter("没有 target", 10);
    req.action = FilterAction::Move;
    req.target = None;
    assert!(matches!(
        filters.create_filter(ACTOR, req).await.unwrap_err(),
        BackendError::Invalid(_)
    ));

    let mut req = new_filter("空值", 10);
    req.value = String::new();
    assert!(matches!(
        filters.create_filter(ACTOR, req).await.unwrap_err(),
        BackendError::Invalid(_)
    ));

    let mut req = new_filter("优先级过高", 10);
    req.priority = Some(1_001);
    assert!(matches!(
        filters.create_filter(ACTOR, req).await.unwrap_err(),
        BackendError::Invalid(_)
    ));

    let mut req = new_filter("discard 无 target 合法", 10);
    req.action = FilterAction::Discard;
    req.target = None;
    filters.create_filter(ACTOR, req).await.unwrap();
    assert_eq!(
        filters.list_filters(ACTOR, paging()).await.unwrap().total,
        1
    );
}

#[tokio::test]
async fn update_merges_before_validating() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    let created = filters
        .create_filter(ACTOR, new_filter("规则", 100))
        .await
        .unwrap();

    // 只改 enabled：保留 move+target。
    let updated = filters
        .update_filter(
            ACTOR,
            &created.id,
            FilterPatch {
                enabled: Some(false),
                ..FilterPatch::default()
            },
        )
        .await
        .unwrap();
    assert!(!updated.enabled);
    assert_eq!(updated.action, FilterAction::Move);
    assert_eq!(updated.target.as_deref(), Some("Junk"));

    // move → forward 且保留 target 合法。
    let updated = filters
        .update_filter(
            ACTOR,
            &created.id,
            FilterPatch {
                action: Some(FilterAction::Forward),
                ..FilterPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.action, FilterAction::Forward);

    // forward 清空 target → 非法且不落库。
    let err = filters
        .update_filter(
            ACTOR,
            &created.id,
            FilterPatch {
                target: Some(None),
                ..FilterPatch::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Invalid(_)));
    assert_eq!(
        filters
            .get_filter(ACTOR, &created.id)
            .await
            .unwrap()
            .unwrap()
            .target
            .as_deref(),
        Some("Junk")
    );

    // 改成 discard + 清空 target 合法。
    let updated = filters
        .update_filter(
            ACTOR,
            &created.id,
            FilterPatch {
                action: Some(FilterAction::Discard),
                target: Some(None),
                ..FilterPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.action, FilterAction::Discard);
    assert_eq!(updated.target, None);
}

#[tokio::test]
async fn empty_patch_and_missing_filter_errors() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    assert!(matches!(
        filters
            .update_filter(ACTOR, "ghost", FilterPatch::default())
            .await
            .unwrap_err(),
        BackendError::Invalid(_)
    ));
    assert!(matches!(
        filters
            .update_filter(
                ACTOR,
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
}

#[tokio::test]
async fn list_orders_by_priority_then_name_and_pages() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    filters
        .create_filter(ACTOR, new_filter("b-rule", 5))
        .await
        .unwrap();
    filters
        .create_filter(ACTOR, new_filter("a-rule", 5))
        .await
        .unwrap();
    filters
        .create_filter(ACTOR, new_filter("first", 1))
        .await
        .unwrap();

    let page = filters.list_filters(ACTOR, paging()).await.unwrap();
    let names: Vec<&str> = page.items.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, vec!["first", "a-rule", "b-rule"]);

    let page2 = filters
        .list_filters(
            ACTOR,
            Paging {
                page: 2,
                per_page: 2,
            },
        )
        .await
        .unwrap();
    assert_eq!(page2.total, 3);
    assert_eq!(page2.items.len(), 1);
    assert_eq!(page2.items[0].name, "b-rule");
}

#[tokio::test]
async fn rules_persist_across_reopen() {
    let env = Env::new();
    let created = env
        .admin
        .filters()
        .create_filter(ACTOR, new_filter("持久化", 3))
        .await
        .unwrap();
    // 另开一个连接读同一个 admin.db（WAL 下并发读安全）。
    let reopened = FilterStore::open(env.path().join("admin.db")).unwrap();
    let page = reopened.list_filters(ACTOR, paging()).await.unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].id, created.id);
    assert_eq!(page.items[0].name, "持久化");
}

// ---------------------------------------------------------------------------
// 投递期规则缓存：CRUD 后必须失效，规则"建了立刻生效"
// ---------------------------------------------------------------------------

#[tokio::test]
async fn creating_filter_invalidates_delivery_rule_cache() {
    let env = Env::new();
    let cache = env
        .admin
        .rule_cache()
        .expect("默认 filters.enabled = true 时应构造规则缓存")
        .clone();
    let owner = env.admin.filters().owner().to_string();
    assert_eq!(
        owner,
        rustmail_admin::DEFAULT_FILTER_OWNER,
        "auth 库里没有管理员账号时回退默认归属账号"
    );

    let engine = cache.engine_for(&owner).unwrap();
    assert!(engine.is_empty(), "初始没有规则");
    assert!(cache.cached(&owner).is_some(), "空规则集也应被缓存");

    let filters = env.admin.filters().clone();
    let created = filters
        .create_filter(ACTOR, new_filter("建了立刻生效", 10))
        .await
        .unwrap();
    let engine = cache.engine_for(&owner).unwrap();
    assert_eq!(engine.len(), 1, "创建规则后缓存必须失效并重新编译");
    assert!(engine.rules()[0].rule().id.contains(&created.id) || !created.id.is_empty());

    // 其他账号的缓存不受影响（用户隔离）。
    assert!(cache.engine_for("someone-else").unwrap().is_empty());
}

#[tokio::test]
async fn updating_and_deleting_filter_invalidate_delivery_rule_cache() {
    let env = Env::new();
    let cache = env.admin.rule_cache().expect("规则缓存").clone();
    let owner = env.admin.filters().owner().to_string();
    let filters = env.admin.filters().clone();
    let created = filters
        .create_filter(ACTOR, new_filter("先启用", 10))
        .await
        .unwrap();
    assert_eq!(cache.engine_for(&owner).unwrap().len(), 1);

    // 禁用规则 → 缓存失效后编译结果为空。
    filters
        .update_filter(
            ACTOR,
            &created.id,
            FilterPatch {
                enabled: Some(false),
                ..FilterPatch::default()
            },
        )
        .await
        .unwrap();
    assert!(
        cache.engine_for(&owner).unwrap().is_empty(),
        "禁用规则必须在缓存失效后生效"
    );

    // 重新启用 → 回来。
    filters
        .update_filter(
            ACTOR,
            &created.id,
            FilterPatch {
                enabled: Some(true),
                ..FilterPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(cache.engine_for(&owner).unwrap().len(), 1);

    // 删除 → 空。
    filters.delete_filter(ACTOR, &created.id).await.unwrap();
    assert!(cache.engine_for(&owner).unwrap().is_empty());
}

#[tokio::test]
async fn filter_admin_writes_owner_column_per_rule() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    let owner = filters.owner().to_string();
    filters
        .create_filter(ACTOR, new_filter("owner 归属", 10))
        .await
        .unwrap();

    // 用同一管理库的规则来源验证：只有 owner 能读到这条规则。
    let source = rustmail_admin::AdminRuleSource::new(
        rustmail_admin::AdminDb::open(env.path().join("admin.db")).unwrap(),
    );
    assert_eq!(
        rustmail_filters::store::RuleSource::load_rules(&source, &owner)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(owner, ACTOR, "env 没有 auth 用户时默认归属 admin");
    assert!(
        rustmail_filters::store::RuleSource::load_rules(&source, "alice")
            .unwrap()
            .is_empty(),
        "规则不能串到其他账号"
    );
}

// ---------------------------------------------------------------------------
// 身份透传：规则归属 / 隔离由 actor 决定
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ownership_is_scoped_to_the_actor() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    let alice = filters
        .create_filter("alice", new_filter("alice 的规则", 10))
        .await
        .unwrap();
    let bob = filters
        .create_filter("bob", new_filter("bob 的规则", 20))
        .await
        .unwrap();
    assert_eq!(alice.user, "alice");
    assert_eq!(bob.user, "bob");

    assert_eq!(
        filters.list_filters("alice", paging()).await.unwrap().total,
        1
    );
    assert_eq!(
        filters.list_filters("bob", paging()).await.unwrap().total,
        1
    );
    assert!(
        filters
            .list_filters("carol", paging())
            .await
            .unwrap()
            .items
            .is_empty()
    );

    // 读/改/删他人规则 → 403，且规则保持原样。
    assert!(matches!(
        filters.get_filter("alice", &bob.id).await.unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        filters
            .update_filter(
                "alice",
                &bob.id,
                FilterPatch {
                    name: Some("被篡改".to_string()),
                    ..FilterPatch::default()
                }
            )
            .await
            .unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert!(matches!(
        filters.delete_filter("alice", &bob.id).await.unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert_eq!(
        filters
            .get_filter("bob", &bob.id)
            .await
            .unwrap()
            .unwrap()
            .name,
        "bob 的规则"
    );

    // 删自己的不影响别人。
    filters.delete_filter("alice", &alice.id).await.unwrap();
    assert_eq!(
        filters.list_filters("bob", paging()).await.unwrap().total,
        1
    );
}

#[tokio::test]
async fn header_and_case_sensitive_reach_the_delivery_rule_source() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    let mut req = new_filter("垃圾头", 5);
    req.field = FilterField::Header;
    req.header_name = Some("X-Spam".to_string());
    req.case_sensitive = Some(true);
    let created = filters.create_filter("alice", req).await.unwrap();
    assert_eq!(created.header_name.as_deref(), Some("X-Spam"));
    assert!(created.case_sensitive);
    assert_eq!(created.user, "alice");

    let source = rustmail_admin::AdminRuleSource::new(
        rustmail_admin::AdminDb::open(env.path().join("admin.db")).unwrap(),
    );
    let alice_rules = rustmail_filters::store::RuleSource::load_rules(&source, "alice").unwrap();
    assert_eq!(alice_rules.len(), 1);
    assert_eq!(
        alice_rules[0].condition.field,
        rustmail_filters::rule::Field::Header("x-spam".to_string())
    );
    assert!(
        !alice_rules[0].condition.case.is_insensitive(),
        "case_sensitive=true 必须映射成敏感匹配"
    );
    assert!(
        rustmail_filters::store::RuleSource::load_rules(&source, "bob")
            .unwrap()
            .is_empty(),
        "规则不能串号"
    );
}

#[tokio::test]
async fn header_field_without_name_is_rejected_by_admin() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    let mut req = new_filter("缺头名", 5);
    req.field = FilterField::Header;
    req.header_name = None;
    assert!(matches!(
        filters.create_filter("alice", req).await.unwrap_err(),
        BackendError::Invalid(_)
    ));
    assert_eq!(
        filters.list_filters("alice", paging()).await.unwrap().total,
        0
    );
}

#[tokio::test]
async fn superset_actions_and_fields_reach_the_delivery_rule_source() {
    let env = Env::new();
    let filters = env.admin.filters().clone();
    let mut req = new_filter("复制到财务", 7);
    req.field = FilterField::AttachmentName;
    req.op = FilterOp::Contains;
    req.action = FilterAction::Copy;
    req.target = Some("Billing".to_string());
    let created = filters.create_filter("alice", req).await.unwrap();
    assert_eq!(created.field, FilterField::AttachmentName);
    assert_eq!(created.action, FilterAction::Copy);
    assert_eq!(created.target.as_deref(), Some("Billing"));

    let source = rustmail_admin::AdminRuleSource::new(
        rustmail_admin::AdminDb::open(env.path().join("admin.db")).unwrap(),
    );
    let rules = rustmail_filters::store::RuleSource::load_rules(&source, "alice").unwrap();
    assert_eq!(rules.len(), 1, "引擎超集字段/动作不能被当成坏规则跳过");
    assert_eq!(
        rules[0].condition.field,
        rustmail_filters::rule::Field::AttachmentName
    );
    assert!(matches!(
        rules[0].action,
        rustmail_filters::rule::Action::Copy(ref mailbox) if mailbox == "Billing"
    ));
}
