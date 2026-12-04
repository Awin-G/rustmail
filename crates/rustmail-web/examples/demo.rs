//! 本地演示：内存后端 + 内嵌前端，起一个完整的管理面板（UI 冒烟 / 二进制接入手感）。
//!
//! ```bash
//! cargo run -p rustmail-web --example demo          # http://127.0.0.1:8443
//! cargo run -p rustmail-web --example demo 127.0.0.1:9000
//! ```
//!
//! 演示账号见 `MemoryBackend::{DEMO_ADMIN, DEMO_PASSWORD}`。⚠️ 密码明文保存在内存，**仅用于开发演示**，
//! 生产必须注入基于 argon2id 的 `UserAdmin` 实现（见 `docs/architecture/web-api.md` §13）。

use std::sync::Arc;

use rustmail_web::backend::Backends;
use rustmail_web::backend::mem::{DEMO_ADMIN, DEMO_PASSWORD, MemoryBackend};
use rustmail_web::{AppState, MailClientConfig, VERSION, WebConfig};

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8443".to_string());
    let backend = Arc::new(MemoryBackend::demo());
    let state = AppState::new(
        WebConfig {
            hostname: "mail.demo.test".to_string(),
            // 演示走 http 回环，关闭 Secure 便于浏览器保存 Cookie；生产必须 true。
            cookie_secure: false,
            mail_client: MailClientConfig {
                domains: vec!["demo.test".to_string(), "mail.demo.test".to_string()],
                server_ip: Some("192.0.2.10".to_string()),
                dkim_public_key: Some("v=DKIM1; k=rsa; p=DEMOONLY".to_string()),
                ..MailClientConfig::default()
            },
            ..WebConfig::default()
        },
        Backends {
            users: backend.clone(),
            routing: backend.clone(),
            queue: backend.clone(),
            stats: backend.clone(),
            audit: backend.clone(),
            filters: backend.clone(),
        },
    )
    .with_login_names(backend.clone())
    .with_global_filters(backend);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    let local = listener.local_addr()?;
    println!(
        "rustmail 管理面板演示：http://{local} （{DEMO_ADMIN} / {DEMO_PASSWORD}，v{VERSION}）"
    );
    rustmail_web::serve_listener(state, listener, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}
