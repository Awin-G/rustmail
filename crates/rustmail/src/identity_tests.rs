//! 登录名 → store 身份的归一（生产回归：完整邮箱登录导致 Maildir 错位）。
//!
//! 协议级断言：裸字节 `LOGIN admin@mail.example.com` 后 `SELECT INBOX` 必须看到
//! 规范账号 `admin` 的真实邮件，且不得创建 `admin@mail.example.com` 目录。

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

use rustmail_imap::transport::PlainStream;

use super::*;

fn test_accounts(dir: &std::path::Path) -> Accounts {
    let config = rustmail_core::AuthConfig {
        argon2_memory_kib: 1024,
        argon2_iterations: 1,
        argon2_parallelism: 1,
        legacy_bcrypt: true,
        ..rustmail_core::AuthConfig::default()
    };
    let accounts = Accounts::new(
        dir.join("rustmail.db"),
        &config,
        vec!["example.com".to_string(), "mail.example.com".to_string()],
    )
    .unwrap();
    accounts
        .store
        .create_user("admin", "admin password")
        .unwrap();
    accounts
}

fn seed_inbox(
    dir: &std::path::Path,
    user: &str,
    count: usize,
) -> Arc<rustmail_store::StoreRegistry> {
    let registry = Arc::new(rustmail_store::StoreRegistry::new(
        dir.join("mail"),
        rustmail_store::StoreOptions::default(),
    ));
    let store = registry.get(user).unwrap();
    for index in 1..=count {
        store
            .append(
                "INBOX",
                format!("Subject: legacy {index}\r\n\r\nbody {index}\r\n").as_bytes(),
            )
            .unwrap();
    }
    registry
}

fn credentials<'a>(user: &'a [u8], password: &'a [u8]) -> rustmail_imap::auth::Credentials<'a> {
    rustmail_imap::auth::Credentials {
        mechanism: rustmail_imap::auth::AuthMechanism::Login,
        authzid: None,
        user,
        password,
    }
}

#[test]
fn imap_authenticator_returns_canonical_username() {
    let dir = tempfile::tempdir().unwrap();
    let accounts = test_accounts(dir.path());
    for login in [
        "admin",
        "admin@example.com",
        "admin@mail.example.com",
        "Admin@MAIL.Example.COM",
    ] {
        let identity = <Accounts as rustmail_imap::Authenticator>::authenticate(
            &accounts,
            credentials(login.as_bytes(), b"admin password"),
        )
        .unwrap_or_else(|error| panic!("{login} 应认证成功: {error:?}"));
        assert_eq!(
            identity.username, "admin",
            "{login} 必须返回库里的规范用户名"
        );
    }
}

#[test]
fn imap_authenticator_rejects_bad_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let accounts = test_accounts(dir.path());
    assert!(
        <Accounts as rustmail_imap::Authenticator>::authenticate(
            &accounts,
            credentials(b"admin@example.com", b"wrong password"),
        )
        .is_err()
    );
    assert!(
        <Accounts as rustmail_imap::Authenticator>::authenticate(
            &accounts,
            credentials(b"nobody@example.com", b"admin password"),
        )
        .is_err()
    );
}

/// 起一个真实 IMAP 会话（duplex 流，裸字节收发）。
fn spawn_imap(
    registry: Arc<rustmail_store::StoreRegistry>,
    accounts: Accounts,
) -> BufReader<DuplexStream> {
    let config = Arc::new(ImapConfig {
        auth_delay: Duration::ZERO,
        ..ImapConfig::default()
    });
    let context = rustmail_imap::ConnectionContext::new(config, registry, Arc::new(accounts));
    let (server_side, client_side) = tokio::io::duplex(64 * 1024);
    let shutdown = Arc::new(rustmail_imap::session::Shutdown::new());
    tokio::spawn(async move {
        let stream: Box<dyn PlainStream> = Box::new(server_side);
        let _ =
            rustmail_imap::serve_connection(stream, context, "127.0.0.1:0".to_string(), shutdown)
                .await;
    });
    BufReader::new(client_side)
}

async fn read_line(reader: &mut BufReader<DuplexStream>) -> String {
    let mut line = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), reader.read_until(b'\n', &mut line))
        .await
        .expect("等待 IMAP 应答超时")
        .expect("读取 IMAP 应答失败");
    assert!(read > 0, "服务端在应答完成前关闭连接");
    String::from_utf8_lossy(&line).trim_end().to_string()
}

/// 发一条命令，读到 tagged 应答为止，返回全部行。
async fn command(reader: &mut BufReader<DuplexStream>, tag: &str, line: &str) -> Vec<String> {
    reader
        .get_mut()
        .write_all(format!("{tag} {line}\r\n").as_bytes())
        .await
        .unwrap();
    let mut lines = Vec::new();
    loop {
        let line = read_line(reader).await;
        let tagged = line.starts_with(&format!("{tag} "));
        lines.push(line);
        if tagged {
            return lines;
        }
    }
}

async fn login(reader: &mut BufReader<DuplexStream>, user: &str) {
    let mut greeting = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        reader.read_until(b'\n', &mut greeting),
    )
    .await
    .expect("等待 IMAP greeting 超时")
    .expect("读取 greeting 失败");
    assert!(
        String::from_utf8_lossy(&greeting).starts_with("* OK"),
        "greeting: {:?}",
        String::from_utf8_lossy(&greeting)
    );
    let lines = command(reader, "a1", &format!("LOGIN {user} \"admin password\"")).await;
    assert!(
        lines.last().unwrap().starts_with("a1 OK"),
        "LOGIN {user} 失败: {lines:?}"
    );
}

#[tokio::test]
async fn imap_login_with_full_email_sees_canonical_inbox() {
    let dir = tempfile::tempdir().unwrap();
    let accounts = test_accounts(dir.path());
    let registry = seed_inbox(dir.path(), "admin", 5);
    let mut reader = spawn_imap(registry, accounts);
    login(&mut reader, "admin@mail.example.com").await;
    let lines = command(&mut reader, "a2", "SELECT INBOX").await;
    assert!(
        lines.iter().any(|line| line == "* 5 EXISTS"),
        "完整邮箱登录必须看到规范账号 admin 的 5 封邮件: {lines:?}"
    );
    assert!(
        lines.last().unwrap().starts_with("a2 OK"),
        "SELECT INBOX: {lines:?}"
    );
    // 不得创建错位 Maildir。
    let stray = dir.path().join("mail").join("admin@mail.example.com");
    assert!(!stray.exists(), "不得创建错位目录 {}", stray.display());
}

#[test]
fn smtp_submission_sender_check_lands_on_canonical_user() {
    let dir = tempfile::tempdir().unwrap();
    let accounts = test_accounts(dir.path());
    // SMTP 侧 `AuthVerifier::verify` 不返回身份；`mail_from` 用 `account_key()`
    // 剥掉 `@domain` 再查库，因此完整邮箱登录后发件人校验仍落在规范账号上。
    let record = <Accounts as UserLookup>::lookup(&accounts, "admin")
        .unwrap()
        .expect("规范账号应能查到");
    assert_eq!(record.user, "admin");
    let domains = vec!["example.com".to_string(), "mail.example.com".to_string()];
    let (allowed, _) =
        rustmail_smtp::protocol::split_path_and_rest("admin@example.com", false).unwrap();
    assert!(record.allows_sender(allowed.as_mailbox().unwrap(), &domains));
    let (denied, _) =
        rustmail_smtp::protocol::split_path_and_rest("someone-else@example.com", false).unwrap();
    assert!(!record.allows_sender(denied.as_mailbox().unwrap(), &domains));
}

#[tokio::test]
async fn imap_login_with_bare_username_sees_same_inbox() {
    let dir = tempfile::tempdir().unwrap();
    let accounts = test_accounts(dir.path());
    let registry = seed_inbox(dir.path(), "admin", 5);
    let mut reader = spawn_imap(registry, accounts);
    login(&mut reader, "admin").await;
    let lines = command(&mut reader, "a2", "SELECT INBOX").await;
    assert!(
        lines.iter().any(|line| line == "* 5 EXISTS"),
        "裸账号登录必须仍看到 5 封: {lines:?}"
    );
}

#[tokio::test]
async fn imap_login_with_uppercase_email_sees_canonical_inbox() {
    let dir = tempfile::tempdir().unwrap();
    let accounts = test_accounts(dir.path());
    let registry = seed_inbox(dir.path(), "admin", 3);
    let mut reader = spawn_imap(registry, accounts);
    login(&mut reader, "Admin@MAIL.Example.COM").await;
    let lines = command(&mut reader, "a2", "SELECT INBOX").await;
    assert!(
        lines.iter().any(|line| line == "* 3 EXISTS"),
        "混合大小写也必须归一: {lines:?}"
    );
}
