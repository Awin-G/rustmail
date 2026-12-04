//! `pop3_basic`：greeting、`CAPA`、状态守卫、未知命令、`QUIT`（AUTHORIZATION）。
//!
//! 对应 `docs/protocol/pop3.md` §12.1 的 `pop3_basic` 组与 T-LINK-1。

mod common;

use common::*;

#[tokio::test]
async fn greeting_is_single_ok_line_without_apop_timestamp() {
    let server = TestServer::new();
    let mut client = server.connect_raw().await;
    let greeting = client.read_line().await;
    assert_eq!(greeting, "+OK rustmail POP3 server ready");
    assert!(
        !greeting.contains('<') && !greeting.contains('>'),
        "banner 不得带 APOP 时间戳: {greeting:?}"
    );
    // greeting 只有一行：下一条命令的应答不能被 banner 吞掉。
    assert_eq!(client.command("CAPA").await, "+OK Capability list follows");
}

#[tokio::test]
async fn capa_in_authorization_lists_expected_capabilities() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let capabilities = client.command_multiline("CAPA").await;
    for expected in [
        "TOP",
        "USER",
        "UIDL",
        "RESP-CODES",
        "PIPELINING",
        "IMPLEMENTATION rustmail",
        "SASL PLAIN",
    ] {
        assert!(
            capabilities.iter().any(|capability| capability == expected),
            "CAPA 缺少 {expected}: {capabilities:?}"
        );
    }
    assert!(
        !capabilities.iter().any(|capability| capability == "STLS"),
        "未注入 TLS 时不得宣告 STLS: {capabilities:?}"
    );
}

#[tokio::test]
async fn capa_in_transaction_does_not_advertise_authentication() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let capabilities = client.command_multiline("CAPA").await;
    assert!(capabilities.iter().any(|capability| capability == "TOP"));
    assert!(
        !capabilities
            .iter()
            .any(|capability| capability == "SASL PLAIN"),
        "TRANSACTION 下不应宣告 SASL: {capabilities:?}"
    );
}

#[tokio::test]
async fn transaction_commands_are_rejected_before_login() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    for command in [
        "STAT", "LIST", "UIDL", "RETR 1", "TOP 1 0", "DELE 1", "RSET",
    ] {
        let line = client.expect_err(command).await;
        assert!(
            line.contains("not valid in this state"),
            "{command} 的错状态应答应说明原因: {line:?}"
        );
    }
    // 连接必须保持可用。
    assert_eq!(client.command("CAPA").await, "+OK Capability list follows");
}

#[tokio::test]
async fn authentication_commands_are_rejected_after_login() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    for command in ["USER alice", "PASS secret", "AUTH PLAIN", "STLS"] {
        let line = client.expect_err(command).await;
        assert!(line.contains("not valid in this state"), "{line:?}");
    }
    assert!(client.expect_ok("STAT").await.starts_with("+OK 1 "));
}

#[tokio::test]
async fn unknown_and_empty_commands_return_err_and_keep_connection() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    assert!(client.expect_err("FOO bar").await.starts_with("-ERR"));
    assert!(
        client
            .expect_err("APOP alice deadbeef")
            .await
            .starts_with("-ERR")
    );
    assert!(client.expect_err("").await.starts_with("-ERR"));
    assert!(client.expect_err("   ").await.starts_with("-ERR"));
    assert_eq!(client.command("CAPA").await, "+OK Capability list follows");
}

#[tokio::test]
async fn command_keywords_are_case_insensitive() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    assert_eq!(client.command("capa").await, "+OK Capability list follows");
    // 读完 CAPA 的剩余行，避免污染下一条应答。
    while client.read_line().await != "." {}
    assert_eq!(client.command("user alice").await, "+OK send PASS");
    let pass = client.command("PaSs secret").await;
    assert!(pass.starts_with("+OK maildrop has 1 messages"));
    assert!(client.command("sTaT").await.starts_with("+OK 1 "));
    assert!(client.command("LiSt 1").await.starts_with("+OK 1 "));
    assert_eq!(client.command("nOoP").await, "+OK OK");
    assert!(client.command("QuIt").await.starts_with("+OK "));
}

#[tokio::test]
async fn quit_in_authorization_closes_without_update() {
    let server = TestServer::new();
    let message: &[u8] = b"Subject: one\r\n\r\nbody\r\n";
    server.append(message);
    let mut client = server.connect().await;
    let line = client.expect_ok("QUIT").await;
    assert_eq!(line, "+OK rustmail POP3 server signing off");
    client.expect_closed().await;
    // AUTH 状态的 QUIT 不进 UPDATE：邮件仍在。
    let mut second = server.connect().await;
    second.login().await;
    assert_eq!(
        second.command("STAT").await,
        format!("+OK 1 {}", message.len())
    );
}

#[tokio::test]
async fn stat_arguments_are_validated() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.expect_err("STAT extra").await.starts_with("-ERR"));
    assert!(client.expect_err("NOOP extra").await.starts_with("-ERR"));
    assert!(client.expect_err("RETR").await.starts_with("-ERR"));
    assert!(client.expect_err("TOP 1").await.starts_with("-ERR"));
    assert!(client.expect_err("TOP 1 2 3").await.starts_with("-ERR"));
    assert!(client.expect_err("RETR zero").await.starts_with("-ERR"));
    assert!(client.expect_err("RETR 0").await.starts_with("-ERR"));
}
