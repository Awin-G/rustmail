//! `pop3_basic` 的传输层验收：行长度上限、裸 `LF`、PIPELINING、空闲超时、优雅关闭
//! （`docs/protocol/pop3.md` §1 T-LINK-2/3、§9 PIPELINING、§12.1）。

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rustmail_pop3::session::{ServerConfig, Shutdown};

#[tokio::test]
async fn overlong_command_is_rejected_and_connection_survives() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    // 512 octets 是上限（含 CRLF）：载荷 600 字节必然超限。
    let long = "X".repeat(600);
    client.send_line(&long).await;
    let line = client.read_line().await;
    assert!(line.starts_with("-ERR"), "超长命令必须 -ERR: {line:?}");
    assert!(line.contains("too long"), "{line:?}");
    // POP3 无失步风险：连接保持，后续命令正常。
    assert_eq!(client.command("CAPA").await, "+OK Capability list follows");
}

#[tokio::test]
async fn command_at_512_octet_limit_is_accepted() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    // "AUTH PLAIN " + 499 字节 = 510 字节载荷 + CRLF = 512 octets（正好在上限）。
    let payload = "A".repeat(499);
    let line = client.command(&format!("AUTH PLAIN {payload}")).await;
    // 语法合法 → 走 SASL 解析（PLAY 凭据非法），而不是"行过长"。
    assert!(line.starts_with("-ERR"), "{line:?}");
    assert!(
        !line.contains("command line too long"),
        "512 octets 不应被判超长: {line:?}"
    );
    assert_eq!(client.command("CAPA").await, "+OK Capability list follows");
}

#[tokio::test]
async fn bare_lf_line_ending_is_rejected() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.send_bytes(b"NOOP\n").await;
    let line = client.read_line().await;
    assert!(line.starts_with("-ERR"), "裸 LF 必须 -ERR: {line:?}");
    assert!(line.contains("CRLF"), "{line:?}");
    assert_eq!(client.command("CAPA").await, "+OK Capability list follows");
}

#[tokio::test]
async fn pipelined_commands_are_answered_in_order() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client
        .send_bytes(b"USER alice\r\nPASS secret\r\nSTAT\r\nNOOP\r\n")
        .await;
    assert_eq!(client.read_line().await, "+OK send PASS");
    assert!(
        client
            .read_line()
            .await
            .starts_with("+OK maildrop has 1 messages"),
        "pipelining 必须有序应答"
    );
    assert_eq!(client.read_line().await, "+OK 1 22");
    assert_eq!(client.read_line().await, "+OK OK");
}

#[tokio::test]
async fn idle_timeout_closes_connection_without_deleting() {
    let server = TestServer::with_config(ServerConfig {
        auth_delay: Duration::ZERO,
        idle_timeout: Duration::from_millis(150),
        ..ServerConfig::default()
    });
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("DELE 1").await.starts_with("+OK "));
    // 空闲超时：服务器回 -ERR 后关闭，**不提交** UPDATE。
    let line = client.read_line().await;
    assert!(
        line.starts_with("-ERR") && line.contains("idle timeout"),
        "空闲超时应答: {line:?}"
    );
    client.expect_closed().await;
    server.wait_unlocked().await;

    let mut second = server.connect().await;
    second.login().await;
    assert_eq!(
        second.command("STAT").await,
        "+OK 1 22",
        "超时路径不得删除邮件（RFC 1939 §3）"
    );
}

#[tokio::test]
async fn shutdown_notifies_session_with_err_and_keeps_mail() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let shutdown = Arc::new(Shutdown::new());
    let mut client = server.connect_with_shutdown(shutdown.clone()).await;
    client.login().await;
    assert!(client.command("DELE 1").await.starts_with("+OK "));

    shutdown.trigger();
    let line = client.read_line().await;
    assert!(
        line.starts_with("-ERR") && line.contains("server shutting down"),
        "关闭中的会话应收到 -ERR: {line:?}"
    );
    client.expect_closed().await;
    server.wait_unlocked().await;

    let mut second = server.connect().await;
    second.login().await;
    assert!(second.command("STAT").await.starts_with("+OK 1 "));
}

#[tokio::test]
async fn shutdown_flag_is_visible_before_trigger() {
    let shutdown = Shutdown::new();
    assert!(!shutdown.is_triggered());
    shutdown.trigger();
    assert!(shutdown.is_triggered());
}
