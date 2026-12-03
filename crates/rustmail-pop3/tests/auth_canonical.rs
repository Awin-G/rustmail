//! 完整邮箱登录名的身份归一（生产回归：Maildir 错位）。
//!
//! 客户端用 `alice@mail.example.com` 登录 POP3 时，会话必须用认证后端返回的
//! **规范用户名**打开 maildrop；否则会打开/新建 `alice@mail.example.com` 目录，
//! 而真实邮件在 `alice` 下。
//!
//! 断言一律对着裸字节应答（`AGENTS.md` §5.2）。

mod common;

use common::*;

#[tokio::test]
async fn user_pass_with_email_login_opens_canonical_maildrop() {
    let server = TestServer::new();
    // 真实邮件在规范账号 alice 的 Maildir 里（模拟旧系统遗留）。
    server.append(b"Subject: legacy 1\r\n\r\nbody\r\n");
    server.append(b"Subject: legacy 2\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    assert_eq!(
        client.command(&format!("USER {USER_EMAIL}")).await,
        "+OK send PASS"
    );
    let pass = client.command(&format!("PASS {PASSWORD}")).await;
    assert!(
        pass.starts_with("+OK maildrop has 2 messages ("),
        "完整邮箱登录应看到真实邮件: {pass:?}"
    );
    assert!(client.command("STAT").await.starts_with("+OK 2 "));
    assert_eq!(client.command_multiline("LIST").await.len(), 2);
    // 不得为原始登录名创建错位 Maildir。
    let stray = server.dir.path().join(USER_EMAIL);
    assert!(!stray.exists(), "不得创建错位目录 {}", stray.display());
}

#[tokio::test]
async fn auth_plain_with_email_login_opens_canonical_maildrop() {
    let server = TestServer::new();
    server.append(b"Subject: legacy 1\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    let payload = base64_plain(USER_EMAIL, PASSWORD);
    let line = client.command(&format!("AUTH PLAIN {payload}")).await;
    assert!(
        line.starts_with("+OK maildrop has 1 messages"),
        "AUTH PLAIN 完整邮箱登录: {line:?}"
    );
    assert!(client.command("STAT").await.starts_with("+OK 1 "));
    assert!(
        !server.dir.path().join(USER_EMAIL).exists(),
        "不得创建错位目录"
    );
}

#[tokio::test]
async fn uppercase_email_login_is_normalized() {
    let server = TestServer::new();
    server.append(b"Subject: legacy 1\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    assert_eq!(
        client.command("USER Alice@MAIL.Example.COM").await,
        "+OK send PASS"
    );
    let pass = client.command(&format!("PASS {PASSWORD}")).await;
    assert!(
        pass.starts_with("+OK maildrop has 1 messages"),
        "大小写不敏感: {pass:?}"
    );
    assert!(
        !server.dir.path().join("Alice@MAIL.Example.COM").exists(),
        "不得创建错位目录"
    );
}

#[tokio::test]
async fn bare_login_still_works() {
    let server = TestServer::new();
    server.append(b"Subject: legacy 1\r\n\r\nbody\r\n");
    let mut client = server.connect().await;
    assert_eq!(
        client.command(&format!("USER {USER}")).await,
        "+OK send PASS"
    );
    let pass = client.command(&format!("PASS {PASSWORD}")).await;
    assert!(pass.starts_with("+OK maildrop has 1 messages"), "{pass:?}");
}

/// 极简 base64 编码（与 `tests/auth.rs` 同实现，避免引依赖）。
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

fn base64_plain(user: &str, password: &str) -> String {
    let raw = format!("\0{user}\0{password}");
    base64(raw.as_bytes())
}
