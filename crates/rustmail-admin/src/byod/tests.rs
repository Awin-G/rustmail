//! `ByodStore` 单元测试（从 `byod.rs` 拆出，保持单文件 ≤900 行）。
//!
//! 覆盖 `docs/architecture/byod.md` §7 的存储侧验收点：格式/重复/上限/内置域、
//! 状态机迁移、并发验证、缓存失效、迁移幂等、私钥读取边界。

use std::sync::Arc;

use rustmail_web::backend::{ByodError, ByodStatus};

use super::*;

/// 测试用存储：启用、上限 2、内置域 `example.com`/`mail.example.com`、1024 位密钥提速。
fn store() -> (tempfile::TempDir, Arc<ByodStore>) {
    let dir = tempfile::tempdir().unwrap();
    let db = AdminDb::open(dir.path().join("admin.db")).unwrap();
    let store = ByodStore::new(
        db,
        ByodSettings {
            enabled: true,
            max_domains_per_user: 2,
            verify_txt_prefix: "_rustmail-verify".to_string(),
            reserved_domains: vec!["example.com".to_string(), "mail.example.com".to_string()],
            dkim_key_bits: 1024,
        },
    );
    (dir, store)
}

fn add(store: &ByodStore, user: &str, domain: &str) -> StoredDomain {
    store.add(user, domain).expect("新增自有域名")
}

#[test]
fn add_creates_pending_record_with_token_and_independent_key() {
    let (_dir, store) = store();
    let a = add(&store, "alice", "Example.ORG.");
    assert_eq!(a.domain, "example.org", "域名必须规范化（小写、去末尾点）");
    assert_eq!(a.user, "alice");
    assert_eq!(a.status, ByodStatus::PendingVerify);
    assert_eq!(a.verify_token.len(), VERIFY_TOKEN_BYTES * 2);
    assert!(a.verify_token.chars().all(|ch| ch.is_ascii_hexdigit()));
    assert!(!a.dkim_public_b64.is_empty());
    assert!(a.dkim_private_pem_is_none(&store), "未生效域不得可用于签名");

    // 每个域一把独立密钥：两个域的公钥必须不同。
    let b = add(&store, "bob", "example.net");
    assert_ne!(a.dkim_public_b64, b.dkim_public_b64);
    assert_ne!(a.id, b.id);
}

impl StoredDomain {
    fn dkim_private_pem_is_none(&self, store: &ByodStore) -> bool {
        store.dkim_private_pem(&self.domain).unwrap().is_none()
    }
}

#[test]
fn domain_format_is_strictly_validated() {
    let (_dir, store) = store();
    for bad in [
        "",
        "   ",
        "example",
        "foo..example.org",
        "-foo.example.org",
        "foo-.example.org",
        "foo bar.example.org",
        "under_score.example.org",
        "exämple.org",
        &format!("{}.example.org", "a".repeat(64)),
    ] {
        let err = store.add("alice", bad).expect_err("应拒绝非法域名");
        assert!(
            matches!(err, ByodError::InvalidDomain(_)),
            "{bad:?} 期望 InvalidDomain，实际 {err:?}"
        );
    }
    assert!(store.list_for_user("alice").unwrap().is_empty());
}

#[test]
fn reserved_builtin_domains_and_subdomains_are_rejected() {
    let (_dir, store) = store();
    for reserved in [
        "example.com",
        "EXAMPLE.COM.",
        "mail.example.com",
        "sub.example.com",
    ] {
        let err = store.add("alice", reserved).unwrap_err();
        assert!(
            matches!(err, ByodError::InvalidDomain(_)),
            "{reserved} 必须因属于内置域被拒绝: {err:?}"
        );
    }
}

#[test]
fn duplicate_domain_is_rejected_across_users() {
    let (_dir, store) = store();
    add(&store, "alice", "example.org");
    let err = store.add("bob", "EXAMPLE.ORG").unwrap_err();
    assert_eq!(err, ByodError::DomainTaken("example.org".to_string()));
}

#[test]
fn per_user_limit_counts_pending_records() {
    let (_dir, store) = store();
    add(&store, "alice", "one.example.org");
    add(&store, "alice", "two.example.org");
    let err = store.add("alice", "three.example.org").unwrap_err();
    assert_eq!(err, ByodError::Limit { max: 2 });
    // 其他账号不受影响。
    add(&store, "bob", "three.example.org");
}

#[test]
fn state_machine_verify_approve_and_reject() {
    let (_dir, store) = store();
    let domain = add(&store, "alice", "example.org");

    let verified = store.mark_verified("alice", &domain.id).unwrap();
    assert_eq!(verified.status, ByodStatus::PendingApproval);
    // 重复验证：状态已变，必须失败（并发/重放的第一道闸）。
    assert!(matches!(
        store.mark_verified("alice", &domain.id).unwrap_err(),
        ByodError::InvalidState {
            status: ByodStatus::PendingApproval
        }
    ));

    let active = store.approve(&domain.id).unwrap();
    assert_eq!(active.status, ByodStatus::Active);
    // 已生效不能被再次批准、也不能被用户删除。
    assert!(matches!(
        store.approve(&domain.id).unwrap_err(),
        ByodError::InvalidState { .. }
    ));
    assert!(matches!(
        store.delete_for_user("alice", &domain.id).unwrap_err(),
        ByodError::InvalidState {
            status: ByodStatus::Active
        }
    ));

    // 已生效域才可读取私钥（签名路径）。
    let pem = store
        .dkim_private_pem("EXAMPLE.ORG")
        .unwrap()
        .expect("生效后必须能读到私钥");
    assert!(pem.contains("PRIVATE KEY"), "必须是 PKCS#8 PEM");
}

#[test]
fn reject_requires_reason_and_blocks_routing() {
    let (_dir, store) = store();
    let domain = add(&store, "alice", "example.org");
    store.mark_verified("alice", &domain.id).unwrap();
    let rejected = store.reject(&domain.id, "  域名与账号不匹配  ").unwrap();
    assert_eq!(rejected.status, ByodStatus::Rejected);
    assert_eq!(rejected.reject_reason.as_deref(), Some("域名与账号不匹配"));
    // rejected 可被用户删除后重新提交。
    store.delete_for_user("alice", &domain.id).unwrap();
    assert!(store.list_for_user("alice").unwrap().is_empty());
    assert!(store.dkim_private_pem("example.org").unwrap().is_none());
}

#[test]
fn delete_allowed_only_before_active() {
    let (_dir, store) = store();
    let domain = add(&store, "alice", "example.org");
    store.delete_for_user("alice", &domain.id).unwrap();
    assert!(matches!(
        store.get_by_id(&domain.id).unwrap_err(),
        ByodError::NotFound
    ));
    // 删除后同名域可被其他账号重新认领（UNIQUE 已释放）。
    add(&store, "bob", "example.org");
}

#[test]
fn users_can_only_see_and_touch_their_own_domains() {
    let (_dir, store) = store();
    let domain = add(&store, "alice", "example.org");
    assert!(matches!(
        store.get_for_user("bob", &domain.id).unwrap_err(),
        ByodError::NotFound
    ));
    assert!(matches!(
        store.mark_verified("bob", &domain.id).unwrap_err(),
        ByodError::NotFound
    ));
    assert!(matches!(
        store.delete_for_user("bob", &domain.id).unwrap_err(),
        ByodError::NotFound
    ));
}

#[test]
fn routing_snapshot_reflects_changes_immediately() {
    let (_dir, store) = store();
    let domain = add(&store, "alice", "example.org");
    // 未生效：路由可见但状态不是 active（SMTP 据此 550）。
    let route = store.routing("Example.ORG.").unwrap().expect("应有记录");
    assert_eq!(route.user, "alice");
    assert!(!route.status.is_active());
    assert!(store.active_domains_for("alice").unwrap().is_empty());

    store.mark_verified("alice", &domain.id).unwrap();
    store.approve(&domain.id).unwrap();
    let route = store.routing("example.org").unwrap().unwrap();
    assert!(route.status.is_active());
    assert_eq!(
        store.active_domains_for("alice").unwrap(),
        vec!["example.org".to_string()]
    );
    assert!(store.routing("not-ours.org").unwrap().is_none());
}

#[test]
fn concurrent_verify_only_one_wins() {
    let (_dir, store) = store();
    let domain = add(&store, "alice", "example.org");
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let store = Arc::clone(&store);
        let id = domain.id.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            store.mark_verified("alice", &id)
        }));
    }
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("线程不应 panic"))
        .collect();
    let ok = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(ok, 1, "并发验证必须恰好一个成功: {results:?}");
    assert!(
        results.iter().any(|result| matches!(
            result,
            Err(ByodError::InvalidState {
                status: ByodStatus::PendingApproval
            })
        )),
        "失败方必须看到 pending_approval: {results:?}"
    );
}

#[test]
fn migration_is_idempotent_and_keeps_user_version() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("admin.db");
    let domain = {
        let db = AdminDb::open(&path).unwrap();
        let store = ByodStore::new(
            db,
            ByodSettings {
                enabled: true,
                dkim_key_bits: 1024,
                ..ByodSettings::default()
            },
        );
        add(&store, "alice", "example.org")
    };
    // 重复打开（模拟重启）：表已存在、数据保留、`user_version` 不因增量表而变化。
    let db = AdminDb::open(&path).unwrap();
    let version: i64 = db
        .lock()
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, crate::db::SCHEMA_VERSION);
    let store = ByodStore::new(
        db,
        ByodSettings {
            enabled: true,
            dkim_key_bits: 1024,
            ..ByodSettings::default()
        },
    );
    let rows = store.list_for_user("alice").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, domain.id);
    // 第三次打开也不报错（`CREATE TABLE IF NOT EXISTS`）。
    AdminDb::open(&path).unwrap();
}

#[test]
fn disabled_store_rejects_every_write_and_hides_data() {
    let dir = tempfile::tempdir().unwrap();
    let db = AdminDb::open(dir.path().join("admin.db")).unwrap();
    let store = ByodStore::new(
        db,
        ByodSettings {
            enabled: false,
            ..ByodSettings::default()
        },
    );
    assert_eq!(
        store.add("alice", "example.org").unwrap_err(),
        ByodError::Disabled
    );
    assert_eq!(
        store.mark_verified("alice", "d_1").unwrap_err(),
        ByodError::Disabled
    );
    assert_eq!(store.approve("d_1").unwrap_err(), ByodError::Disabled);
    assert_eq!(store.reject("d_1", "x").unwrap_err(), ByodError::Disabled);
    assert_eq!(
        store.delete_for_user("alice", "d_1").unwrap_err(),
        ByodError::Disabled
    );
    // 只读的路由投影在关闭时返回空（不加载缓存、不暴露历史数据）。
    assert!(store.routing("example.org").unwrap().is_none());
}

#[test]
fn remove_for_user_cascades() {
    let (_dir, store) = store();
    add(&store, "alice", "one.example.org");
    add(&store, "alice", "two.example.org");
    add(&store, "bob", "three.example.org");
    store.remove_for_user("alice").unwrap();
    assert!(store.list_for_user("alice").unwrap().is_empty());
    assert_eq!(store.list_for_user("bob").unwrap().len(), 1);
    // 释放的域名可以重新认领。
    add(&store, "bob", "one.example.org");
}

#[test]
fn pending_listing_contains_only_pending_approval() {
    let (_dir, store) = store();
    let first = add(&store, "alice", "one.example.org");
    let second = add(&store, "bob", "two.example.org");
    assert!(store.list_pending_approval().unwrap().is_empty());
    store.mark_verified("alice", &first.id).unwrap();
    store.mark_verified("bob", &second.id).unwrap();
    let pending = store.list_pending_approval().unwrap();
    assert_eq!(pending.len(), 2);
    assert!(pending.iter().all(|row| row.status.is_pending_approval()));
    store.reject(&second.id, "whois 信息不符").unwrap();
    let pending = store.list_pending_approval().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].domain, "one.example.org");
}

#[test]
fn public_key_matches_private_key_material() {
    use rustmail_mailauth::PrivateKey;
    let (_dir, store) = store();
    let domain = add(&store, "alice", "example.org");
    store.mark_verified("alice", &domain.id).unwrap();
    store.approve(&domain.id).unwrap();
    let pem = store.dkim_private_pem("example.org").unwrap().unwrap();
    let key = PrivateKey::from_pkcs8_pem(&pem).expect("私钥必须可解析");
    let txt = key.dns_txt_record().unwrap();
    assert_eq!(txt, format!("v=DKIM1; k=rsa; p={}", domain.dkim_public_b64));
}

#[test]
fn random_ids_and_tokens_do_not_collide() {
    let (_dir, store) = store();
    let a = add(&store, "alice", "one.example.org");
    let b = add(&store, "alice", "two.example.org");
    assert_ne!(a.id, b.id);
    assert_ne!(a.verify_token, b.verify_token);
    assert!(a.id.starts_with("d_"));
    assert!(a.id.len() <= 64, "资源 id 必须 ≤64 字节（web 契约）");
}

#[test]
fn normalize_domain_accepts_valid_and_strips_trailing_dot() {
    assert_eq!(normalize_domain(" Example.ORG. ").unwrap(), "example.org");
    assert_eq!(
        normalize_domain("a-b.example.org").unwrap(),
        "a-b.example.org"
    );
    assert!(normalize_domain("example.org..").is_err());
}

#[test]
fn concurrent_adds_do_not_exceed_per_user_limit() {
    // 上限 2：3 个并发 add 必须只有 2 个成功（上限判定与 INSERT 在同一条语句里）。
    let (_dir, store) = store();
    let mut handles = Vec::new();
    for index in 0..3 {
        let store = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            store.add("alice", &format!("d{index}.example.org"))
        }));
    }
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("线程不应 panic"))
        .collect();
    let ok = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(ok, 2, "并发 add 不得突破上限: {results:?}");
    assert!(
        results
            .iter()
            .any(|result| matches!(result, Err(ByodError::Limit { max: 2 }))),
        "失败方必须拿到 Limit: {results:?}"
    );
    assert_eq!(store.list_for_user("alice").unwrap().len(), 2);
}
