//! `STARTTLS` 注入接口与能力串变化（`RFC 2595 §3.1`、`imap-extensions.md` §2.1.1）。

mod support;

use std::sync::Arc;

use rustmail_imap::session::ServerConfig;
use support::{NoopTlsUpgrader, PASSWORD, TestServer, USER};

#[tokio::test]
async fn starttls_upgrades_and_capability_changes() {
    let server = TestServer::new().with_tls(Arc::new(NoopTlsUpgrader));
    let mut client = server.connect().await;
    let before = client.command("a1", "CAPABILITY").await;
    assert!(
        before.text().contains("STARTTLS"),
        "TLS 前应宣告 STARTTLS: {before:?}"
    );
    let upgrade = client.command("a2", "STARTTLS").await;
    upgrade.assert_tagged("a2 OK");
    let after = client.command("a3", "CAPABILITY").await;
    assert!(
        !after.text().contains("STARTTLS"),
        "TLS 后不应再宣告 STARTTLS: {after:?}"
    );
    client
        .command("a4", &format!("LOGIN {USER} {PASSWORD}"))
        .await
        .assert_tagged("a4 OK");
}

#[tokio::test]
async fn starttls_removes_logindisabled_after_upgrade() {
    let server = TestServer::with_config(ServerConfig {
        allow_plaintext_login: false,
        ..ServerConfig::default()
    })
    .with_tls(Arc::new(NoopTlsUpgrader));
    let mut client = server.connect().await;
    let before = client.command("a1", "CAPABILITY").await;
    assert!(before.text().contains("LOGINDISABLED"), "{before:?}");
    client
        .command("a2", "STARTTLS")
        .await
        .assert_tagged("a2 OK");
    let after = client.command("a3", "CAPABILITY").await;
    assert!(
        !after.text().contains("LOGINDISABLED"),
        "TLS 后必须移除 LOGINDISABLED: {after:?}"
    );
    client
        .command("a4", &format!("LOGIN {USER} {PASSWORD}"))
        .await
        .assert_tagged("a4 OK");
}

#[tokio::test]
async fn starttls_in_authenticated_state_is_bad() {
    let server = TestServer::new().with_tls(Arc::new(NoopTlsUpgrader));
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "STARTTLS").await;
    output.assert_tagged("a1 BAD");
    assert!(
        output.tagged.contains("not valid in this state"),
        "{output:?}"
    );
}
