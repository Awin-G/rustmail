//! BYOD 二进制层装配测试（`docs/architecture/byod.md` §4/§5）。
//!
//! 覆盖 web 层看不到的一段：`ByodApi`（真实 `ByodStore` + `DnsResolver`）的 TXT 校验
//! 与审批流、`MailAuth` 动态密钥源的取密钥路径、以及 `Accounts::lookup` 给
//! `MAIL FROM` 授权补上的自有域地址。

use std::sync::Arc;

use rustmail_mailauth::MockResolver;

use super::*;
use rustmail_web::backend::{ByodAdmin, ByodDnsContext, ByodStatus};

const CUSTOM: &str = "custom.example";
const PREFIX: &str = "_rustmail-verify";
const SELECTOR: &str = "byod";

fn byod_settings() -> rustmail_admin::ByodSettings {
    rustmail_admin::ByodSettings {
        enabled: true,
        max_domains_per_user: 1,
        verify_txt_prefix: PREFIX.to_string(),
        reserved_domains: vec!["example.com".to_string(), "mail.example.com".to_string()],
        dkim_key_bits: 1024,
    }
}

fn store(dir: &std::path::Path) -> Arc<rustmail_admin::ByodStore> {
    let db = rustmail_admin::AdminDb::open(dir.join("admin.db")).unwrap();
    rustmail_admin::ByodStore::new(db, byod_settings())
}

fn api(store: Arc<rustmail_admin::ByodStore>, resolver: Arc<MockResolver>) -> ByodApi {
    ByodApi {
        store,
        resolver,
        dns: ByodDnsContext {
            mx_host: "mail.example.com".to_string(),
            spf_ip: Some("192.0.2.10".to_string()),
            selector: SELECTOR.to_string(),
            verify_prefix: PREFIX.to_string(),
        },
        mailauth: None,
    }
}

/// 全流程：新增 → TXT 校验（从失败到成功）→ 待审批列表 → 批准生效。
#[tokio::test]
async fn verify_approve_flow_reads_real_dns_and_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let resolver = Arc::new(MockResolver::new());
    let api = api(Arc::clone(&store), Arc::clone(&resolver));

    let created = api.add_domain("alice", "Custom.Example.").await.unwrap();
    assert_eq!(created.domain, CUSTOM);
    assert_eq!(created.status, ByodStatus::PendingVerify);
    let id = created.id.clone();
    assert_eq!(
        created.verify_name,
        format!("{PREFIX}.{CUSTOM}"),
        "验证记录名必须用配置前缀"
    );
    // 契约结构里没有私钥字段（`StoredDomain`/`ByodDomain` 都不含 PEM）。
    let debug = format!("{created:?}");
    assert!(
        !debug.contains("PRIVATE KEY"),
        "响应结构不得含私钥: {debug}"
    );

    // DNS 还没有记录 → 明确失败原因（带记录名与期望 token）。
    let error = api.verify_domain("alice", &id).await.unwrap_err();
    let message = error.to_string();
    assert!(matches!(error, ByodError::VerifyFailed(_)));
    assert!(message.contains(PREFIX), "错误里要有记录名: {message}");

    // 配上错误值 → 仍然失败。
    resolver.set_txt(&format!("{PREFIX}.{CUSTOM}"), "wrong");
    let error = api.verify_domain("alice", &id).await.unwrap_err();
    assert!(matches!(error, ByodError::VerifyFailed(_)));

    // 配成 token → pending_approval。
    resolver.set_txt(&format!("{PREFIX}.{CUSTOM}"), &created.verify_token);
    let verified = api.verify_domain("alice", &id).await.unwrap();
    assert_eq!(verified.status, ByodStatus::PendingApproval);
    assert!(verified.verified);

    // 管理员待审批列表可见，且包含验证记录信息。
    let pending = api.list_pending_approval().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].username, "alice");
    assert_eq!(pending[0].verify_token, created.verify_token);

    // 批准 → active，且该域私钥可读取（签名路径）。
    let active = api.approve_domain("admin", &id).await.unwrap();
    assert_eq!(active.status, ByodStatus::Active);
    let pem = store
        .dkim_private_pem(CUSTOM)
        .unwrap()
        .expect("生效后应能读到私钥");
    assert!(pem.contains("PRIVATE KEY"));
    assert!(api.list_pending_approval().await.unwrap().is_empty());
    // 用户列表状态同步。
    let list = api.list_domains("alice").await.unwrap();
    assert_eq!(list[0].status, ByodStatus::Active);

    // 已生效不可删；未生效的可以删。
    let error = api.delete_domain("alice", &id).await.unwrap_err();
    assert!(matches!(error, ByodError::InvalidState { .. }));
}

/// 驳回带原因，用户随后可以删除记录。
#[tokio::test]
async fn reject_carries_reason_and_allows_delete() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let api = api(store, Arc::new(MockResolver::new()));
    let created = api.add_domain("alice", CUSTOM).await.unwrap();
    let rejected = api
        .reject_domain("admin", &created.id, "  归属存疑  ")
        .await
        .unwrap();
    assert_eq!(rejected.status, ByodStatus::Rejected);
    assert_eq!(rejected.reject_reason.as_deref(), Some("归属存疑"));
    api.delete_domain("alice", &created.id).await.unwrap();
    assert!(api.list_domains("alice").await.unwrap().is_empty());
    // 删除后路由缓存失效：不再是自有域。
    assert!(api.store.routing(CUSTOM).unwrap().is_none());
}

/// 空驳回原因在二进制层就被拒绝（web 层映射为 400）。
#[tokio::test]
async fn reject_with_blank_reason_is_invalid() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let api = api(store, Arc::new(MockResolver::new()));
    let created = api.add_domain("alice", CUSTOM).await.unwrap();
    let error = api
        .reject_domain("admin", &created.id, "   ")
        .await
        .unwrap_err();
    assert!(matches!(error, ByodError::InvalidDomain(_)));
}

/// `MailAuth` 的动态密钥源：只对**已生效**的自有域返回密钥，selector 固定。
#[tokio::test]
async fn dkim_source_returns_key_only_for_active_domains() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let source = ByodDkimSource {
        store: Arc::clone(&store),
    };
    let created = source.store.add("alice", CUSTOM).expect("新增自有域");
    // 未生效：签名器拿不到密钥。
    assert!(source.load(CUSTOM).unwrap().is_none());
    source.store.mark_verified("alice", &created.id).unwrap();
    source.store.approve(&created.id).unwrap();
    let key = source.load(CUSTOM).unwrap().expect("生效后必须能取到密钥");
    assert_eq!(key.selector, rustmail_admin::BYOD_DKIM_SELECTOR);
    assert!(key.pem.contains("PRIVATE KEY"));
    let debug = format!("{key:?}");
    assert!(!debug.contains("PRIVATE KEY"), "Debug 必须脱敏: {debug}");
}

/// `Accounts::lookup` 只把**已生效**的自有域地址补进 `MAIL FROM` 授权。
#[test]
fn accounts_lookup_adds_only_active_byod_senders() {
    let dir = tempfile::tempdir().unwrap();
    let auth = rustmail_core::AuthConfig {
        argon2_memory_kib: 1024,
        argon2_iterations: 1,
        argon2_parallelism: 1,
        ..rustmail_core::AuthConfig::default()
    };
    let accounts = Accounts::new(
        dir.path().join("rustmail.db"),
        &auth,
        vec!["example.com".to_string()],
    )
    .unwrap();
    accounts
        .store
        .create_user("alice", "alice-password-1")
        .unwrap();
    accounts.store.create_user("bob", "bob-password-1").unwrap();

    let store = store(dir.path());
    let active = store.add("alice", CUSTOM).unwrap();
    store.mark_verified("alice", &active.id).unwrap();
    store.approve(&active.id).unwrap();
    let pending = store.add("bob", "bob.example").unwrap();
    assert_eq!(pending.status, ByodStatus::PendingVerify);

    let accounts = accounts.with_byod(store);
    let alice = accounts.lookup("alice").unwrap().expect("alice 存在");
    assert_eq!(alice.byod_senders, vec![format!("alice@{CUSTOM}")]);
    let domains = vec!["example.com".to_string()];
    assert!(
        alice.allows_sender(&mailbox(&format!("alice@{CUSTOM}")), &domains),
        "已生效自有域必须允许发信"
    );
    // 大小写不敏感（DNS 语义）。
    assert!(alice.allows_sender(
        &mailbox(&format!("ALICE@{}", CUSTOM.to_uppercase())),
        &domains
    ));
    assert!(
        !alice.allows_sender(&mailbox("bob@bob.example"), &domains),
        "他人的自有域不能作为发件人"
    );

    let bob = accounts.lookup("bob").unwrap().expect("bob 存在");
    assert!(
        bob.byod_senders.is_empty(),
        "pending 域不得进入发件人白名单"
    );
}

/// 用协议解析器构造 `Mailbox`（与线上路径同一套语法，避免手工拼装）。
fn mailbox(address: &str) -> rustmail_smtp::Mailbox {
    // `parse_command` 接收的是**去掉 CRLF** 的命令行（与 `Session` 的调用形态一致）。
    let command = rustmail_smtp::parse_command(format!("RCPT TO:<{address}>").as_bytes())
        .expect("测试地址必须可解析");
    match command {
        rustmail_smtp::Command::Rcpt { path, .. } => {
            path.as_mailbox().cloned().expect("RCPT 路径必须是 mailbox")
        }
        other => panic!("期望 RCPT，实际 {other:?}"),
    }
}
