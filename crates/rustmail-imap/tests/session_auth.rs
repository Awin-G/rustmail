//! 认证：`LOGIN` / `AUTHENTICATE PLAIN` / 失败语义 / 限速（`imap-core.md` §7.5–§7.6）。

mod support;

use std::time::Duration;

use rustmail_imap::session::ServerConfig;
use support::{PASSWORD, TestServer, USER};

const PLAIN_OK: &str = "AGFsaWNlAHNlY3JldA==";
const PLAIN_BAD: &str = "AGFsaWNlAHdyb25n";

#[tokio::test]
async fn login_success_moves_to_authenticated() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let output = client
        .command("a1", &format!("LOGIN {USER} {PASSWORD}"))
        .await;
    output.assert_tagged("a1 OK");
    // 认证后 SELECT 可用（进入 Authenticated 的证据）。
    client
        .command("a2", "SELECT INBOX")
        .await
        .assert_tagged("a2 OK");
}

#[tokio::test]
async fn login_failure_returns_no_and_does_not_echo_password() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let output = client.command("a1", "LOGIN alice totally-wrong").await;
    output.assert_tagged("a1 NO");
    assert!(
        output.tagged.contains("[AUTHENTICATIONFAILED]"),
        "必须带 AUTHENTICATIONFAILED: {output:?}"
    );
    assert!(
        !output.joined().contains("totally-wrong"),
        "不得回显密码: {output:?}"
    );
}

#[tokio::test]
async fn unknown_user_and_wrong_password_are_indistinguishable() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let wrong_password = client.command("a1", "LOGIN alice nope").await;
    let unknown_user = client.command("a2", "LOGIN bob nope").await;
    let strip_tag = |tagged: &str| {
        tagged
            .split_once(' ')
            .map(|(_, rest)| rest.to_string())
            .unwrap_or_default()
    };
    assert_eq!(
        strip_tag(&wrong_password.tagged),
        strip_tag(&unknown_user.tagged),
        "两类失败必须同一应答文本"
    );
}

#[tokio::test]
async fn login_failures_are_rate_limited_and_then_bye() {
    let server = TestServer::with_config(ServerConfig {
        max_auth_failures: 3,
        ..ServerConfig::default()
    });
    let mut client = server.connect().await;
    for attempt in 1..=2 {
        let output = client
            .command(&format!("a{attempt}"), "LOGIN alice wrong")
            .await;
        output.assert_tagged(&format!("a{attempt} NO"));
    }
    let third = client.command("a3", "LOGIN alice wrong").await;
    third.assert_tagged("a3 NO");
    let bye = client.read_line().await;
    assert!(bye.starts_with("* BYE"), "达到上限后必须 BYE: {bye:?}");
    client.expect_closed().await;
}

#[tokio::test]
async fn login_accepts_literal_credentials() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.send_raw(b"a1 LOGIN {5}\r\n").await;
    let continuation = client.read_line().await;
    assert!(continuation.starts_with("+ "), "{continuation:?}");
    client.send_raw(b"alice {6}\r\n").await;
    let continuation = client.read_line().await;
    assert!(continuation.starts_with("+ "), "{continuation:?}");
    client.send_raw(b"secret\r\n").await;
    let output = client.read_until_tagged("a1").await;
    output.assert_tagged("a1 OK");
}

#[tokio::test]
async fn authenticate_plain_two_step() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.send_line("a1 AUTHENTICATE PLAIN").await;
    let challenge = client.read_line().await;
    assert!(challenge.starts_with("+ "), "{challenge:?}");
    client.send_line(PLAIN_OK).await;
    let output = client.read_until_tagged("a1").await;
    output.assert_tagged("a1 OK");
    client
        .command("a2", "SELECT INBOX")
        .await
        .assert_tagged("a2 OK");
}

#[tokio::test]
async fn authenticate_plain_with_initial_response() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let output = client
        .command("a1", &format!("AUTHENTICATE PLAIN {PLAIN_OK}"))
        .await;
    output.assert_tagged("a1 OK");
    assert!(
        !output.lines.iter().any(|line| line.starts_with('+')),
        "SASL-IR 不应再有挑战: {output:?}"
    );
}

#[tokio::test]
async fn authenticate_wrong_credentials_returns_no() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let output = client
        .command("a1", &format!("AUTHENTICATE PLAIN {PLAIN_BAD}"))
        .await;
    output.assert_tagged("a1 NO");
    assert!(
        output.tagged.contains("[AUTHENTICATIONFAILED]"),
        "{output:?}"
    );
}

#[tokio::test]
async fn authenticate_unknown_mechanism_returns_no() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let output = client.command("a1", "AUTHENTICATE SCRAM-SHA-256").await;
    output.assert_tagged("a1 NO");
    client.command("a2", "NOOP").await.assert_tagged("a2 OK");
}

#[tokio::test]
async fn authenticate_cancel_returns_bad_and_stays_unauthenticated() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.send_line("a1 AUTHENTICATE PLAIN").await;
    assert!(client.read_line().await.starts_with("+ "));
    client.send_line("*").await;
    let output = client.read_until_tagged("a1").await;
    output.assert_tagged("a1 BAD");
    // 取消后仍可 LOGIN（RFC 3501 §6.2.2）。
    client
        .command("a2", &format!("LOGIN {USER} {PASSWORD}"))
        .await
        .assert_tagged("a2 OK");
}

#[tokio::test]
async fn authenticate_bad_base64_returns_bad() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let output = client.command("a1", "AUTHENTICATE PLAIN !!!!").await;
    output.assert_tagged("a1 BAD");
}

#[tokio::test]
async fn logindisabled_when_plaintext_login_is_forbidden() {
    let server = TestServer::with_config(ServerConfig {
        allow_plaintext_login: false,
        ..ServerConfig::default()
    });
    let mut client = server.connect().await;
    let capability = client.command("a1", "CAPABILITY").await;
    let line = capability
        .lines
        .iter()
        .find(|line| line.starts_with("* CAPABILITY "))
        .expect("CAPABILITY");
    assert!(line.contains("LOGINDISABLED"), "{line}");
    let output = client
        .command("a2", &format!("LOGIN {USER} {PASSWORD}"))
        .await;
    output.assert_tagged("a2 NO");
    assert!(output.tagged.contains("[CANNOT]"), "{output:?}");
}

#[tokio::test]
async fn auth_delay_is_configurable_and_off_in_tests() {
    let server = TestServer::new();
    assert_eq!(server.config().auth_delay, Duration::ZERO);
}
