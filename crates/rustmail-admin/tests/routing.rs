//! `RoutingAdmin` 集成测试：内置域只读语义 + auth 别名表（含 catch-all）。

mod common;

use common::Env;
use rustmail_web::backend::BackendError;
use rustmail_web::backend::types::{AliasListQuery, NewAlias, NewUser, Paging};

fn new_user(username: &str) -> NewUser {
    NewUser {
        username: username.to_string(),
        password: "password 1234".to_string(),
        display_name: None,
        quota_mib: Some(64),
        is_admin: Some(false),
        enabled: Some(true),
    }
}

fn new_alias(address: &str, target: &str, enabled: Option<bool>) -> NewAlias {
    NewAlias {
        address: address.to_string(),
        target: target.to_string(),
        enabled,
    }
}

async fn setup() -> Env {
    let env = Env::new();
    let backends = env.backends();
    backends.users.create_user(new_user("alice")).await.unwrap();
    backends.users.create_user(new_user("bob")).await.unwrap();
    env
}

#[tokio::test]
async fn domains_come_from_config_and_are_read_only() {
    let env = Env::new();
    let backends = env.backends();
    let domains = backends.routing.list_domains().await.unwrap();
    assert_eq!(domains.len(), 2);
    assert_eq!(domains[0].name, "example.org");
    assert!(domains[0].is_primary);
    assert!(!domains[1].is_primary);
    assert_eq!(
        domains[0].kind,
        rustmail_web::backend::types::DomainKind::Builtin
    );
    assert_eq!(
        domains[0].status,
        rustmail_web::backend::types::DomainStatus::Active
    );
    assert_eq!(domains[0].dkim_selector.as_deref(), Some("default"));
    assert!(!domains[0].dkim_present);

    assert!(matches!(
        backends
            .routing
            .create_domain("custom.example".to_string())
            .await
            .unwrap_err(),
        BackendError::Unsupported(_)
    ));
    assert!(matches!(
        backends
            .routing
            .delete_domain("example.org")
            .await
            .unwrap_err(),
        BackendError::ReadOnly(_)
    ));
}

#[tokio::test]
async fn alias_crud_round_trip() {
    let env = setup().await;
    let backends = env.backends();
    let alias = backends
        .routing
        .create_alias(new_alias("sales@example.org", "alice", None))
        .await
        .unwrap();
    assert_eq!(alias.id, "sales@example.org");
    assert_eq!(alias.address, "sales@example.org");
    assert_eq!(alias.target, "alice");
    assert!(alias.enabled);

    let page = backends
        .routing
        .list_aliases(&AliasListQuery {
            search: None,
            paging: Some(Paging {
                page: 1,
                per_page: 10,
            }),
        })
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].id, alias.id);

    backends.routing.delete_alias(&alias.id).await.unwrap();
    let after = backends
        .routing
        .list_aliases(&AliasListQuery::default())
        .await
        .unwrap();
    assert_eq!(after.total, 0);
}

#[tokio::test]
async fn alias_target_can_be_full_address() {
    let env = setup().await;
    let backends = env.backends();
    let alias = backends
        .routing
        .create_alias(new_alias("contact@example.org", "bob@example.net", None))
        .await
        .unwrap();
    assert_eq!(alias.target, "bob@example.net");
    let page = backends
        .routing
        .list_aliases(&AliasListQuery::default())
        .await
        .unwrap();
    assert_eq!(page.items[0].target, "bob@example.net");
}

#[tokio::test]
async fn duplicate_alias_conflicts() {
    let env = setup().await;
    let backends = env.backends();
    let req = new_alias("dup@example.org", "alice", None);
    backends.routing.create_alias(req).await.unwrap();
    let err = backends
        .routing
        .create_alias(new_alias("DUP@example.org", "bob", None))
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Conflict(_)), "{err:?}");
}

#[tokio::test]
async fn alias_validation_rejects_bad_domain_target_and_address() {
    let env = setup().await;
    let backends = env.backends();

    let err = backends
        .routing
        .create_alias(new_alias("x@not-local.example", "alice", None))
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Invalid(_)));

    let err = backends
        .routing
        .create_alias(new_alias("x@example.org", "ghost", None))
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Invalid(_)));

    let err = backends
        .routing
        .create_alias(new_alias("not-an-address", "alice", None))
        .await
        .unwrap_err();
    assert!(matches!(err, BackendError::Invalid(_)));
}

#[tokio::test]
async fn alias_enabled_false_is_persisted() {
    let env = setup().await;
    let backends = env.backends();
    backends
        .routing
        .create_alias(new_alias("off@example.org", "alice", Some(false)))
        .await
        .unwrap();
    let page = backends
        .routing
        .list_aliases(&AliasListQuery::default())
        .await
        .unwrap();
    assert!(!page.items[0].enabled);

    backends
        .routing
        .create_alias(new_alias("on@example.org", "alice", Some(true)))
        .await
        .unwrap();
    let page = backends
        .routing
        .list_aliases(&AliasListQuery::default())
        .await
        .unwrap();
    let on = page
        .items
        .iter()
        .find(|a| a.address == "on@example.org")
        .unwrap();
    assert!(on.enabled);
}

#[tokio::test]
async fn catch_all_alias_is_listed_and_deletable() {
    let env = setup().await;
    let backends = env.backends();
    let catch_all = backends
        .routing
        .create_alias(new_alias("*@example.org", "alice", None))
        .await
        .unwrap();
    assert_eq!(catch_all.id, "*@example.org");
    assert_eq!(catch_all.target, "alice");

    let page = backends
        .routing
        .list_aliases(&AliasListQuery {
            search: Some("catch".to_string()),
            paging: None,
        })
        .await
        .unwrap();
    assert_eq!(page.total, 0, "搜索只匹配 address/target");

    backends
        .routing
        .delete_alias("*@example.org")
        .await
        .unwrap();
    let page = backends
        .routing
        .list_aliases(&AliasListQuery::default())
        .await
        .unwrap();
    assert_eq!(page.total, 0);
}

#[tokio::test]
async fn alias_search_and_pagination() {
    let env = setup().await;
    let backends = env.backends();
    for (index, address) in ["a1@example.org", "a2@example.org", "b1@example.org"]
        .iter()
        .enumerate()
    {
        let target = if index == 2 { "bob" } else { "alice" };
        backends
            .routing
            .create_alias(new_alias(address, target, None))
            .await
            .unwrap();
    }
    let page = backends
        .routing
        .list_aliases(&AliasListQuery {
            search: Some("example.org".to_string()),
            paging: Some(Paging {
                page: 1,
                per_page: 2,
            }),
        })
        .await
        .unwrap();
    assert_eq!(page.total, 3);
    assert_eq!(page.items.len(), 2);

    let by_target = backends
        .routing
        .list_aliases(&AliasListQuery {
            search: Some("bob".to_string()),
            paging: None,
        })
        .await
        .unwrap();
    assert_eq!(by_target.total, 1);
    assert_eq!(by_target.items[0].address, "b1@example.org");
}

#[tokio::test]
async fn delete_unknown_or_unsafe_alias_maps_errors() {
    let env = setup().await;
    let backends = env.backends();
    assert!(matches!(
        backends
            .routing
            .delete_alias("ghost@example.org")
            .await
            .unwrap_err(),
        BackendError::NotFound(_)
    ));
    assert!(matches!(
        backends
            .routing
            .delete_alias("../etc/passwd")
            .await
            .unwrap_err(),
        BackendError::Invalid(_)
    ));
}
