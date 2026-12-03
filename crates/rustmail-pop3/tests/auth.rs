//! `pop3_auth`：`USER`/`PASS`、`AUTH PLAIN`、失败限速、`STLS`（`docs/protocol/pop3.md` §5.1–§5.3）。
//!
//! 全部断言裸字节应答；认证失败必须是 `-ERR [AUTH]` 且连接保持（未达上限时）。

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rustmail_pop3::session::ServerConfig;

fn base64_plain(user: &str, password: &str) -> String {
    let raw = format!("\0{user}\0{password}");
    base64(raw.as_bytes())
}

/// 极简 base64 编码（测试侧用，避免引依赖）。
fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(TABLE[(first >> 2) as usize] as char);
        output.push(TABLE[(((first & 0b11) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[(((second & 0b1111) << 2) | (third >> 6)) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(third & 0b111111) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

#[tokio::test]
async fn user_then_pass_enters_transaction() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    server.append(b"Subject: two\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    assert_eq!(client.command("USER alice").await, "+OK send PASS");
    let pass = client.command("PASS secret").await;
    assert!(
        pass.starts_with("+OK maildrop has 2 messages ("),
        "PASS 应答: {pass:?}"
    );
    assert!(pass.ends_with(" octets)"), "PASS 应答: {pass:?}");
    assert!(client.command("STAT").await.starts_with("+OK 2 "));
}

#[tokio::test]
async fn wrong_password_returns_auth_err_and_stays_in_authorization() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    assert_eq!(client.command("USER alice").await, "+OK send PASS");
    let line = client.command("PASS wrong").await;
    assert!(
        line.starts_with("-ERR [AUTH] authentication failed"),
        "认证失败应答: {line:?}"
    );
    // 仍在 AUTHORIZATION：TRANSACTION 命令不可用，但可以重试。
    assert!(
        client
            .expect_err("STAT")
            .await
            .contains("not valid in this state")
    );
    assert_eq!(client.command("USER alice").await, "+OK send PASS");
    assert!(
        client
            .command("PASS secret")
            .await
            .starts_with("+OK maildrop has ")
    );
}

#[tokio::test]
async fn pass_without_user_is_rejected() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let line = client.command("PASS secret").await;
    assert!(
        line.starts_with("-ERR"),
        "PASS 先于 USER 必须失败: {line:?}"
    );
    assert!(line.contains("no USER given"), "{line:?}");
    assert_eq!(client.command("USER alice").await, "+OK send PASS");
    assert!(
        client
            .command("PASS secret")
            .await
            .starts_with("+OK maildrop has ")
    );
}

#[tokio::test]
async fn oversized_user_name_is_rejected() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let name = "u".repeat(41);
    let line = client.command(&format!("USER {name}")).await;
    assert!(line.starts_with("-ERR"), "超长用户名必须 -ERR: {line:?}");
    // 连接保持。
    assert_eq!(client.command("USER alice").await, "+OK send PASS");
}

#[tokio::test]
async fn auth_plain_with_initial_response_enters_transaction() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    let payload = base64_plain(USER, PASSWORD);
    let line = client.command(&format!("AUTH PLAIN {payload}")).await;
    assert!(
        line.starts_with("+OK maildrop has 1 messages"),
        "AUTH PLAIN 初始应答: {line:?}"
    );
    assert!(client.command("STAT").await.starts_with("+OK 1 "));
}

#[tokio::test]
async fn auth_plain_challenge_flow_enters_transaction() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.send_line("AUTH PLAIN").await;
    assert_eq!(client.read_line().await, "+ ");
    client.send_line(&base64_plain(USER, PASSWORD)).await;
    let line = client.read_line().await;
    assert!(line.starts_with("+OK maildrop has 1 messages"), "{line:?}");
    assert!(client.command("STAT").await.starts_with("+OK 1 "));
}

#[tokio::test]
async fn auth_plain_wrong_password_counts_as_failure() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let payload = base64_plain(USER, "nope");
    let line = client.command(&format!("AUTH PLAIN {payload}")).await;
    assert!(line.starts_with("-ERR [AUTH]"), "{line:?}");
    assert!(
        client
            .expect_err("STAT")
            .await
            .contains("not valid in this state")
    );
}

#[tokio::test]
async fn unsupported_auth_mechanism_is_rejected() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let line = client.command("AUTH FOO").await;
    assert!(line.starts_with("-ERR"), "{line:?}");
    assert!(line.contains("PLAIN"), "应提示仅支持 PLAIN: {line:?}");
    // 仍可用 USER/PASS。
    assert_eq!(client.command("USER alice").await, "+OK send PASS");
}

#[tokio::test]
async fn auth_cancel_star_then_user_pass_still_works() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.send_line("AUTH PLAIN").await;
    assert_eq!(client.read_line().await, "+ ");
    client.send_line("*").await;
    let line = client.read_line().await;
    assert!(line.starts_with("-ERR"), "取消认证应 -ERR: {line:?}");
    assert_eq!(client.command("USER alice").await, "+OK send PASS");
    assert!(
        client
            .command("PASS secret")
            .await
            .starts_with("+OK maildrop has ")
    );
}

#[tokio::test]
async fn repeated_auth_failures_disconnect_after_limit() {
    let server = TestServer::with_config(ServerConfig {
        auth_delay: Duration::ZERO,
        max_auth_failures: 3,
        ..ServerConfig::default()
    });
    let mut client = server.connect().await;
    for _ in 0..2 {
        assert_eq!(client.command("USER alice").await, "+OK send PASS");
        let line = client.command("PASS bad").await;
        assert!(
            line.starts_with("-ERR [AUTH] authentication failed"),
            "{line:?}"
        );
    }
    assert_eq!(client.command("USER alice").await, "+OK send PASS");
    let line = client.command("PASS bad").await;
    assert!(
        line.starts_with("-ERR [AUTH] too many failed authentication attempts"),
        "第 3 次失败应答: {line:?}"
    );
    client.expect_closed().await;
}

#[tokio::test]
async fn stls_upgrades_connection_and_stays_in_authorization() {
    let server = TestServer::new().with_tls(Arc::new(NoopTlsUpgrader));
    let mut client = server.connect().await;
    let capabilities = client.command_multiline("CAPA").await;
    assert!(capabilities.iter().any(|capability| capability == "STLS"));

    assert_eq!(client.expect_ok("STLS").await, "+OK Begin TLS negotiation");
    // 升级后仍在 AUTHORIZATION：CAPA 可用且不再宣告 STLS。
    let capabilities = client.command_multiline("CAPA").await;
    assert!(
        !capabilities.iter().any(|capability| capability == "STLS"),
        "TLS 后不得再宣告 STLS: {capabilities:?}"
    );
    client.login().await;
    assert!(client.command("STAT").await.starts_with("+OK 0 0"));
}

#[tokio::test]
async fn stls_resets_plaintext_pending_user() {
    let server = TestServer::new().with_tls(Arc::new(NoopTlsUpgrader));
    let mut client = server.connect().await;
    assert_eq!(client.command("USER alice").await, "+OK send PASS");
    assert_eq!(client.expect_ok("STLS").await, "+OK Begin TLS negotiation");
    // 明文阶段的 USER 记录不得带入 TLS 之后（RFC 2595 §4：客户端需重新认证）。
    let line = client.command("PASS secret").await;
    assert!(line.contains("no USER given"), "{line:?}");
    assert_eq!(client.command("USER alice").await, "+OK send PASS");
    assert!(
        client
            .command("PASS secret")
            .await
            .starts_with("+OK maildrop has ")
    );
}

#[tokio::test]
async fn stls_on_already_secure_or_transaction_connection_is_rejected() {
    let server = TestServer::new().with_tls(Arc::new(NoopTlsUpgrader));
    let mut client = server.connect_secure().await;
    let capabilities = client.command_multiline("CAPA").await;
    assert!(!capabilities.iter().any(|capability| capability == "STLS"));
    assert!(client.expect_err("STLS").await.starts_with("-ERR"));

    let mut plain = server.connect().await;
    plain.login().await;
    assert!(
        plain
            .expect_err("STLS")
            .await
            .contains("not valid in this state")
    );
}

#[tokio::test]
async fn auth_failure_delay_is_applied_but_bounded() {
    let server = TestServer::with_config(ServerConfig {
        auth_delay: Duration::from_millis(20),
        max_auth_failures: 5,
        ..ServerConfig::default()
    });
    let mut client = server.connect().await;
    let started = std::time::Instant::now();
    assert_eq!(client.command("USER alice").await, "+OK send PASS");
    let line = client.command("PASS bad").await;
    assert!(line.starts_with("-ERR [AUTH]"), "{line:?}");
    assert!(
        started.elapsed() >= Duration::from_millis(20),
        "认证失败应有恒定延迟: {:?}",
        started.elapsed()
    );
}
