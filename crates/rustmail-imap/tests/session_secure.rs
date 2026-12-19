//! 993 隐式 TLS 会话（`serve_secure_connection`）：能力串、`STARTTLS` 拒绝与
//! 明文登录开关不再适用（`RFC 2595 §4`、安全审计 M-1）。
//!
//! 所有断言对着裸字节行做（协议级）；会话初始即 `tls_active = true`，因此
//! `tls_upgrader` 为 `None`（993 的独立上下文）或 `Some`（监听器复用
//! 同一 `ConnectionContext`）都必须表现一致。

mod support;

use std::sync::Arc;

use rustmail_imap::session::ServerConfig;
use support::{NoopTlsUpgrader, PASSWORD, TestServer, USER};

/// PLAIN 初始应答：`\0alice\0secret` 的 base64。
const PLAIN_INITIAL_RESPONSE: &str = "AGFsaWNlAHNlY3JldA==";

/// 隐式 TLS 会话的能力断言：既不含 `STARTTLS`/`LOGINDISABLED`，又含 `AUTH=PLAIN`。
fn assert_secure_capabilities(line: &str) {
    assert!(
        !line.contains("STARTTLS"),
        "隐式 TLS 会话不得宣告 STARTTLS: {line:?}"
    );
    assert!(
        !line.contains("LOGINDISABLED"),
        "隐式 TLS 会话不得宣告 LOGINDISABLED: {line:?}"
    );
    assert!(
        line.contains("AUTH=PLAIN"),
        "隐式 TLS 会话必须宣告 AUTH=PLAIN: {line:?}"
    );
}

#[tokio::test]
async fn implicit_tls_session_without_upgrader_allows_login_and_rejects_starttls() {
    // 与 993 相同的姿态：TLS 已由监听器完成，会话没有 STARTTLS 升级器；
    // 即使 allow_plaintext_login=false，会话内也不存在明文阶段。
    let server = TestServer::with_config(ServerConfig {
        allow_plaintext_login: false,
        ..ServerConfig::default()
    });
    assert!(server.tls.is_none(), "本用例不应注入升级器");
    let mut client = server.connect_secure().await;

    // 问候（greeting）与 CAPABILITY 的命令应答都不得宣告 STARTTLS/LOGINDISABLED，
    // 且必须宣告 AUTH=PLAIN。
    assert_secure_capabilities(&client.greeting);
    let capability = client.command("a1", "CAPABILITY").await;
    capability.assert_tagged("a1 OK");
    assert_secure_capabilities(&capability.text());

    // STARTTLS 必须回 tagged BAD（不是 OK/NO），且不得进入二层 TLS：之后同一连接
    // 仍可正常 NOOP 与 LOGIN。
    let starttls = client.command("a2", "STARTTLS").await;
    starttls.assert_tagged("a2 BAD");
    assert!(
        starttls.tagged.contains("not valid in this state"),
        "隐式 TLS 下 STARTTLS 应为状态错误: {starttls:?}"
    );
    client.command("a3", "NOOP").await.assert_tagged("a3 OK");
    client
        .command("a4", &format!("LOGIN {USER} {PASSWORD}"))
        .await
        .assert_tagged("a4 OK");
}

#[tokio::test]
async fn implicit_tls_session_with_upgrader_still_rejects_starttls_and_allows_auth_plain() {
    // 监听器复用同一 ConnectionContext 时 tls_upgrader 仍为 Some：能力串与
    // STARTTLS 行为必须与 None 时完全一致，不能因升级器存在而宣告 STARTTLS。
    let server = TestServer::with_config(ServerConfig {
        allow_plaintext_login: false,
        ..ServerConfig::default()
    })
    .with_tls(Arc::new(NoopTlsUpgrader));
    let mut client = server.connect_secure().await;
    assert_secure_capabilities(&client.greeting);

    let capability = client.command("a1", "CAPABILITY").await;
    capability.assert_tagged("a1 OK");
    assert_secure_capabilities(&capability.text());

    let starttls = client.command("a2", "STARTTLS").await;
    starttls.assert_tagged("a2 BAD");
    assert!(
        starttls.tagged.contains("not valid in this state"),
        "{starttls:?}"
    );

    // 即使 allow_plaintext_login=false，secure 会话的 AUTH=PLAIN 必须可用。
    client.command("a3", "NOOP").await.assert_tagged("a3 OK");
    client
        .command(
            "a4",
            &format!("AUTHENTICATE PLAIN {PLAIN_INITIAL_RESPONSE}"),
        )
        .await
        .assert_tagged("a4 OK");
}
