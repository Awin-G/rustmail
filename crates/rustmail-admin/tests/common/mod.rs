//! 集成测试公共设施：临时目录 + 真 SQLite + 独立 spool。
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustmail_admin::{AdminBackends, AdminConfig, ConnectionCounters, DeliveryCounters};
use rustmail_core::AuthConfig;
use rustmail_filters::FiltersConfig;
use rustmail_web::timefmt::Ts;

/// 一份完整的管理后端环境（每个测试独立临时目录）。
pub struct Env {
    pub dir: tempfile::TempDir,
    pub admin: AdminBackends,
    pub connections: Arc<ConnectionCounters>,
    pub delivery: Arc<DeliveryCounters>,
}

impl Env {
    pub fn new() -> Self {
        Self::with_domains(vec![
            "example.org".to_string(),
            "mail.example.org".to_string(),
        ])
    }

    pub fn with_domains(domains: Vec<String>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let connections = ConnectionCounters::new();
        let delivery = DeliveryCounters::new();
        let config = AdminConfig {
            auth_db: dir.path().join("rustmail.db"),
            auth: fast_auth(),
            admin_db: dir.path().join("admin.db"),
            maildir_base: dir.path().join("mail"),
            spool_dir: dir.path().join("spool"),
            audit_path: dir.path().join("audit.jsonl"),
            domains,
            primary_domain: None,
            dkim_selector: Some("default".to_string()),
            dkim_present: false,
            default_quota_mib: 1024,
            // 0 = 每次都重新读索引，测试里刚写入的邮件立刻可见。
            quota_ttl_secs: 0,
            memory_soft_limit_bytes: 100 * 1024 * 1024,
            memory_hard_limit_bytes: 140 * 1024 * 1024,
            per_connection_bytes: 256 * 1024,
            connections: Arc::clone(&connections),
            delivery: Arc::clone(&delivery),
            filters: FiltersConfig::default(),
            byod: rustmail_admin::ByodSettings::default(),
            filters_owner: None,
            started_at: Ts::now(),
        };
        let admin = AdminBackends::open(config).unwrap();
        Self {
            dir,
            admin,
            connections,
            delivery,
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn maildir_base(&self) -> PathBuf {
        self.dir.path().join("mail")
    }

    pub fn spool_dir(&self) -> PathBuf {
        self.dir.path().join("spool")
    }

    pub fn backends(&self) -> rustmail_web::backend::Backends {
        self.admin.backends()
    }
}

/// 测试用低参数 argon2（约 1ms/次）。
pub fn fast_auth() -> AuthConfig {
    AuthConfig {
        argon2_memory_kib: 1024,
        argon2_iterations: 1,
        argon2_parallelism: 1,
        legacy_bcrypt: true,
        ..AuthConfig::default()
    }
}

/// 写一个 `<id>.meta.json`（字段与 `docs/architecture/queue.md` §2 一致）。
pub fn write_queue_meta(dir: &Path, id: &str, created_at: i64, last_error: Option<&str>) {
    std::fs::create_dir_all(dir).unwrap();
    let value = serde_json::json!({
        "id": id,
        "mail_from": "<alice@example.org>",
        "rcpt_to": ["bob@example.net"],
        "attempts": 2,
        "first_attempt_at": created_at,
        "next_attempt_at": created_at + 300,
        "last_error": last_error,
        "bounce_depth": 0,
        "created_at": created_at,
        "size": 2048
    });
    std::fs::write(
        dir.join(format!("{id}.meta.json")),
        serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();
}

/// 写一个最小的 `.eml`（带主题头）。
pub fn write_eml(dir: &Path, id: &str, subject: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join(format!("{id}.eml")),
        format!("From: alice@example.org\r\nSubject: {subject}\r\n\r\nbody\r\n"),
    )
    .unwrap();
}

/// 创建 Maildir 存储并追加一封邮件（用于验证 `quota_used_bytes` / `storage`）。
pub fn append_mail(base: &Path, user: &str, body: &[u8]) {
    let store = rustmail_store::Store::open(base, user).unwrap();
    store.append("INBOX", body).unwrap();
}
