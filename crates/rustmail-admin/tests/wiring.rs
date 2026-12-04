//! 二进制层装配路径：`rustmail-core::Config → AdminConfig::from_core → AdminBackends`。
//!
//! 这条路径是 `crates/rustmail` 接入真实面板时唯一要写的代码，测试它等于测试
//! `docs/architecture/web-api.md` §13 的注入契约（字段名/单位/回环约束全部对齐）。

mod common;

use std::sync::Arc;

use rustmail_admin::{AdminBackends, AdminConfig, ConnectionCounters};
use rustmail_web::backend::AuthDecision;

fn config_toml(dir: &std::path::Path) -> String {
    format!(
        r#"
[server]
hostname = "mail.example.org"
domains = ["example.org", "mail.example.org"]
data_dir = "{}"
maildir_base = "{}"
spool_dir = "{}"

[listen]
smtp = "127.0.0.1:0"
submission = "127.0.0.1:0"
submissions = "127.0.0.1:0"
imaps = "127.0.0.1:0"
pop3s = "127.0.0.1:0"
admin = "127.0.0.1:0"

[tls]
cert = "{}"
key = "{}"

[auth]
argon2_memory_kib = 8192
argon2_iterations = 1
"#,
        dir.join("data").display(),
        dir.join("mail").display(),
        dir.join("spool").display(),
        dir.join("cert.pem").display(),
        dir.join("key.pem").display(),
    )
}

#[tokio::test]
async fn from_core_config_builds_all_six_backends() {
    let dir = tempfile::tempdir().unwrap();
    let core = rustmail_core::Config::from_toml(&config_toml(dir.path())).unwrap();
    let connections = ConnectionCounters::new();
    let mut config = AdminConfig::from_core(&core, Arc::clone(&connections));
    // 生产参数 19MiB/t=2 只影响哈希耗时；测试改成低参数，其余完全走 from_core。
    config.auth = common::fast_auth();
    config.audit_path = dir.path().join("audit.jsonl");

    let admin = AdminBackends::open(config).unwrap();
    assert_eq!(admin.connections().snapshot().total, 0);
    let backends = admin.into_backends();

    let domains = backends.routing.list_domains().await.unwrap();
    assert_eq!(domains.len(), 2);
    assert_eq!(domains[0].name, "example.org");
    assert!(domains[0].is_primary, "默认第一个域为主域");

    assert!(matches!(
        backends
            .users
            .authenticate("nobody", "password 1234")
            .await
            .unwrap(),
        AuthDecision::Rejected
    ));
    assert_eq!(
        backends
            .queue
            .list_queue(&Default::default())
            .await
            .unwrap()
            .total,
        0
    );
    let filters = backends
        .filters
        .list_filters(
            "admin",
            rustmail_web::backend::Paging {
                page: 1,
                per_page: 10,
            },
        )
        .await
        .unwrap();
    assert_eq!(filters.total, 0);
    let audit = backends
        .audit
        .list_audit(&Default::default())
        .await
        .unwrap();
    assert_eq!(audit.total, 0);
    let snapshot = backends.stats.snapshot().await.unwrap();
    assert_eq!(snapshot.storage.messages, 0);

    // 注入契约的最后一环：6 个后端可直接交给 rustmail-web 构造路由。
    let state = rustmail_web::AppState::new(
        rustmail_web::WebConfig {
            hostname: "mail.example.org".to_string(),
            cookie_secure: true,
            ..rustmail_web::WebConfig::default()
        },
        backends,
    );
    let _router = rustmail_web::router(state);
}
