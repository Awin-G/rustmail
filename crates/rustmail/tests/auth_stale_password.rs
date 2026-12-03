//! 协议级回归（裸字节）：**改密后客户端仍在用旧密码**时，IMAP `LOGIN` /
//! SMTP `AUTH PLAIN` 的线上应答必须与普通凭据错误**逐字节一致**，
//! 且账号级 `failed_attempts` / `locked_until` 完全不变。
//!
//! 背景（2026-12-02 用户痛点）：管理面板改密后，手机 / Thunderbird 继续用旧密码
//! 重试，旧实现把它当普通失败计数 → 账号锁 15 分钟、fail2ban 封 IP。
//! 现在的实现：
//! - `rustmail-auth` 命中历史密码 → [`AuthOutcome::StalePassword`]（不计失败、不锁号）；
//! - 协议层把它映射成各自的 `AuthError::StalePassword`，
//!   会话层只换日志 message（`IMAP/POP3/SMTP 认证使用旧密码`），wire 应答不变；
//! - fail2ban 规则只匹配 `"IMAP|POP3|SMTP 认证失败"`，因此这类流量不会封 IP。
//!
//! 本文件用真实 `UserStore` + `tokio::io::duplex` 驱动完整会话，断言应答字节与库状态
//! （`AGENTS.md` §5.2：协议改动必须有协议级测试）。

use std::sync::Arc;
use std::time::Duration;

use rustmail_auth::{AuthOutcome, UserStore};
use rustmail_core::AuthConfig;
use rustmail_imap::auth::{
    AuthError as ImapAuthError, AuthIdentity, Authenticator as ImapAuthenticator, Credentials,
};
use rustmail_imap::transport::PlainStream;
use rustmail_smtp::{
    AuthError as SmtpAuthError, AuthVerifier, BoxStream, DeliveryConfig, DeliveryService,
    LookupError, NoTlsUpgrader, PortRole, SessionConfig, TlsStatus, UserLookup, UserRecord,
    serve_connection,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

const HOST: &str = "mail.example.test";
const DOMAIN: &str = "example.com";
const USER: &str = "alice";
const OLD_PASSWORD: &str = "old password 1234";
const NEW_PASSWORD: &str = "new password 5678";
const READ_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------- 公共夹具

fn fast_config() -> AuthConfig {
    AuthConfig {
        argon2_memory_kib: 1024,
        argon2_iterations: 1,
        argon2_parallelism: 1,
        legacy_bcrypt: false,
        ..AuthConfig::default()
    }
}

/// 临时 `rustmail.db` + 已改密账号（旧密码进入 `password_history`）。
fn store_with_changed_password(dir: &std::path::Path) -> UserStore {
    let store = UserStore::open_with(dir.join("rustmail.db"), &fast_config()).unwrap();
    store.create_user(USER, OLD_PASSWORD).unwrap();
    store.set_password(USER, NEW_PASSWORD).unwrap();
    store
}

/// 读库里的 `(failed_attempts, locked_until)`（协议级断言"没有计数/没有锁号"）。
///
/// 通过 `UserStore::find` 读，避免给二进制 crate 增加 rusqlite 依赖。
fn lock_state(store: &UserStore) -> (u32, Option<i64>) {
    let user = store.find(USER).expect("查用户失败").expect("账号应存在");
    (user.failed_attempts, user.locked_until)
}

// ---------------------------------------------------------------- IMAP

/// 与二进制层 `Accounts` 等价的 IMAP 认证适配器（真实 `UserStore`）。
struct StoreImapAuth(UserStore);

impl ImapAuthenticator for StoreImapAuth {
    fn authenticate(&self, credentials: Credentials<'_>) -> Result<AuthIdentity, ImapAuthError> {
        let user = std::str::from_utf8(credentials.user)
            .map_err(|_| ImapAuthError::Rejected)?
            .to_string();
        let password =
            std::str::from_utf8(credentials.password).map_err(|_| ImapAuthError::Rejected)?;
        match self.0.authenticate(&user, password) {
            Ok(AuthOutcome::Ok { username, .. }) => Ok(AuthIdentity { username }),
            // 旧密码：与二进制层的映射完全一致（会话层据此换日志，不应答不变）。
            Ok(AuthOutcome::StalePassword) => Err(ImapAuthError::StalePassword),
            Ok(_) => Err(ImapAuthError::Rejected),
            Err(e) => Err(ImapAuthError::Unavailable(e.to_string())),
        }
    }
}

/// 起一条真实 IMAP 会话（duplex 流），返回客户端端（未读 greeting）。
fn spawn_imap(store: UserStore, dir: &std::path::Path) -> BufReader<DuplexStream> {
    let config = Arc::new(rustmail_imap::session::ServerConfig {
        auth_delay: Duration::ZERO,
        // 单连接失败上限调高：本测试要在同一条连接上做 10 次旧密码尝试。
        max_auth_failures: 100,
        allow_plaintext_login: true,
        ..rustmail_imap::session::ServerConfig::default()
    });
    let registry = Arc::new(rustmail_store::StoreRegistry::new(
        dir.join("mail"),
        rustmail_store::StoreOptions::default(),
    ));
    let context =
        rustmail_imap::ConnectionContext::new(config, registry, Arc::new(StoreImapAuth(store)));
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

async fn read_imap_line(reader: &mut BufReader<DuplexStream>) -> String {
    let mut line = Vec::new();
    let read = tokio::time::timeout(READ_TIMEOUT, reader.read_until(b'\n', &mut line))
        .await
        .expect("等待 IMAP 应答超时")
        .expect("读取 IMAP 应答失败");
    assert!(read > 0, "服务端在应答完成前关闭连接");
    String::from_utf8_lossy(&line).trim_end().to_string()
}

async fn imap_greeting(reader: &mut BufReader<DuplexStream>) {
    let greeting = read_imap_line(reader).await;
    assert!(greeting.starts_with("* OK"), "greeting: {greeting:?}");
}

/// 发 `LOGIN`，返回到 tagged 应答为止的全部行。
async fn imap_login(
    reader: &mut BufReader<DuplexStream>,
    tag: &str,
    password: &str,
) -> Vec<String> {
    reader
        .get_mut()
        .write_all(format!("{tag} LOGIN {USER} \"{password}\"\r\n").as_bytes())
        .await
        .unwrap();
    let mut lines = Vec::new();
    loop {
        let line = read_imap_line(reader).await;
        let tagged = line.starts_with(&format!("{tag} "));
        lines.push(line);
        if tagged {
            return lines;
        }
    }
}

#[tokio::test]
async fn imap_old_password_gets_same_no_authenticationfailed_and_no_failure_counting() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_with_changed_password(dir.path());
    let probe = store.clone();
    let mut reader = spawn_imap(store, dir.path());
    imap_greeting(&mut reader).await;

    // 1) 旧密码：线上应答必须是 `a1 NO [AUTHENTICATIONFAILED] ...`。
    let stale = imap_login(&mut reader, "a1", OLD_PASSWORD).await;
    let stale_line = stale.last().expect("IMAP 应答为空").clone();
    assert!(
        stale_line.starts_with("a1 NO [AUTHENTICATIONFAILED]"),
        "旧密码必须回 NO [AUTHENTICATIONFAILED]: {stale:?}"
    );
    assert!(
        stale.iter().all(|line| !line.contains(OLD_PASSWORD)),
        "应答不得回显密码: {stale:?}"
    );

    // 2) 连续 10 次旧密码：不计数、不锁号。
    for attempt in 1..=10 {
        let lines = imap_login(&mut reader, &format!("n{attempt}"), OLD_PASSWORD).await;
        assert!(
            lines.last().unwrap().contains("[AUTHENTICATIONFAILED]"),
            "第 {attempt} 次旧密码必须仍回 NO [AUTHENTICATIONFAILED]: {lines:?}"
        );
        assert_eq!(
            lock_state(&probe),
            (0, None),
            "第 {attempt} 次旧密码尝试不得计数/上锁"
        );
    }

    // 3) 同一条连接上，新密码立即可用（没有 BYE / 没有被锁）。
    let ok = imap_login(&mut reader, "b1", NEW_PASSWORD).await;
    assert!(
        ok.last().unwrap().starts_with("b1 OK"),
        "新密码必须登录成功: {ok:?}"
    );
    // 登录成功后计数清零。
    assert_eq!(lock_state(&probe), (0, None));
}

#[tokio::test]
async fn imap_stale_and_wrong_password_responses_are_byte_identical() {
    let dir = tempfile::tempdir().unwrap();

    let store = store_with_changed_password(dir.path());
    let mut stale_reader = spawn_imap(store, dir.path());
    imap_greeting(&mut stale_reader).await;
    let stale = imap_login(&mut stale_reader, "a1", OLD_PASSWORD).await;
    let stale_line = stale.last().unwrap().clone();

    let store = UserStore::open_with(dir.path().join("rustmail.db"), &fast_config()).unwrap();
    let mut wrong_reader = spawn_imap(store, dir.path());
    imap_greeting(&mut wrong_reader).await;
    // 真正输错的密码（与历史无关）：同 tag、同文本。
    let wrong = imap_login(&mut wrong_reader, "a1", "totally wrong password").await;
    let wrong_line = wrong.last().unwrap().clone();

    assert_eq!(
        stale_line, wrong_line,
        "旧密码与普通错误密码的线上应答必须逐字节一致（防凭据枚举）"
    );
}

// ---------------------------------------------------------------- SMTP

/// 真实 `UserStore` 的 SMTP AUTH 适配器（与二进制层 `Accounts::check` 等价）。
struct StoreSmtpAuth(UserStore);

impl AuthVerifier for StoreSmtpAuth {
    fn verify(&self, user: &str, password: &str) -> Result<(), SmtpAuthError> {
        match self.0.authenticate(user, password) {
            Ok(AuthOutcome::Ok { .. }) => Ok(()),
            Ok(AuthOutcome::StalePassword) => Err(SmtpAuthError::StalePassword),
            Ok(_) => Err(SmtpAuthError::InvalidCredentials),
            Err(_) => Err(SmtpAuthError::TemporarilyUnavailable),
        }
    }
}

/// AUTH 测试不投递邮件，只需要一个空账号表。
struct NoUsers;

impl UserLookup for NoUsers {
    fn lookup(&self, _local_part: &str) -> Result<Option<UserRecord>, LookupError> {
        Ok(None)
    }
}

/// 起一条真实 SMTP 会话（duplex 流；TLS 状态标记为上游已终结，等价 ADR-0001）。
fn spawn_smtp(store: UserStore, dir: &std::path::Path) -> BufReader<DuplexStream> {
    let delivery_config = DeliveryConfig::new(HOST, [DOMAIN], dir.join("mail"), dir.join("spool"))
        .with_max_message_size(1024 * 1024);
    let service = Arc::new(
        DeliveryService::open(
            delivery_config,
            Arc::new(NoUsers),
            Arc::new(StoreSmtpAuth(store)),
        )
        .expect("投递服务初始化"),
    );
    let session_config = Arc::new(
        SessionConfig::new(HOST, PortRole::Submission).with_tls(TlsStatus::TerminatedUpstream),
    );
    let (server_side, client_side) = tokio::io::duplex(64 * 1024);
    let handler = service.handler();
    tokio::spawn(async move {
        let stream: BoxStream = Box::new(server_side);
        let _ = serve_connection(
            stream,
            Some("127.0.0.1:12345".parse().unwrap()),
            session_config,
            handler,
            NoTlsUpgrader,
            None,
        )
        .await;
    });
    BufReader::new(client_side)
}

async fn smtp_read_line(reader: &mut BufReader<DuplexStream>) -> String {
    let mut line = String::new();
    let read = tokio::time::timeout(READ_TIMEOUT, reader.read_line(&mut line))
        .await
        .expect("等待 SMTP 应答超时")
        .expect("读取 SMTP 应答失败");
    assert!(read > 0, "服务端在应答完成前关闭连接");
    line.trim_end().to_string()
}

/// 读多行应答（EHLO），返回全部行。
async fn smtp_read_multiline(reader: &mut BufReader<DuplexStream>) -> Vec<String> {
    let mut lines = Vec::new();
    loop {
        let line = smtp_read_line(reader).await;
        let last = !line.starts_with("250-");
        lines.push(line);
        if last {
            return lines;
        }
    }
}

/// 极简 base64（测试用，避免为一行编码引入依赖）。
fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn auth_plain_payload(password: &str) -> String {
    let mut raw = Vec::new();
    raw.push(0u8);
    raw.extend_from_slice(USER.as_bytes());
    raw.push(0u8);
    raw.extend_from_slice(password.as_bytes());
    base64(&raw)
}

/// 发 `AUTH PLAIN`，返回服务端应答行。
async fn smtp_auth_plain(reader: &mut BufReader<DuplexStream>, password: &str) -> String {
    let payload = auth_plain_payload(password);
    reader
        .get_mut()
        .write_all(format!("AUTH PLAIN {payload}\r\n").as_bytes())
        .await
        .unwrap();
    smtp_read_line(reader).await
}

async fn smtp_greeting_and_ehlo(reader: &mut BufReader<DuplexStream>) {
    let greeting = smtp_read_line(reader).await;
    assert!(greeting.starts_with("220 "), "greeting: {greeting:?}");
    reader
        .get_mut()
        .write_all(b"EHLO client.example\r\n")
        .await
        .unwrap();
    let ehlo = smtp_read_multiline(reader).await;
    assert!(
        ehlo.iter().any(|line| line.contains("AUTH PLAIN LOGIN")),
        "提交端口必须通告 AUTH: {ehlo:?}"
    );
}

/// 一条新连接上做一次 `AUTH PLAIN`，返回应答行。
///
/// SMTP 会话层对**单连接**仍有失败上限（`MAX_AUTH_ATTEMPTS`，3 次后 454），
/// 这是防 argon2 暴力重试的会话级限速；账号级不计数由 `rustmail-auth` 保证，
/// 所以模拟客户端"断线重连继续用旧密码"时要每次新建连接。
async fn smtp_auth_once(store: &UserStore, dir: &std::path::Path, password: &str) -> String {
    let mut reader = spawn_smtp(store.clone(), dir);
    smtp_greeting_and_ehlo(&mut reader).await;
    smtp_auth_plain(&mut reader, password).await
}

#[tokio::test]
async fn smtp_old_password_gets_same_535_and_no_failure_counting() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_with_changed_password(dir.path());

    // 1) 旧密码：535 5.7.8（与普通凭据错误一致），不得回显密码。
    let stale = smtp_auth_once(&store, dir.path(), OLD_PASSWORD).await;
    assert!(
        stale.starts_with("535 5.7.8"),
        "旧密码必须回 535 5.7.8: {stale:?}"
    );
    assert!(!stale.contains(OLD_PASSWORD), "应答不得回显密码");

    // 2) 客户端断线重连、连续 10 次旧密码：账号不计数、不锁号。
    for attempt in 1..=10 {
        let reply = smtp_auth_once(&store, dir.path(), OLD_PASSWORD).await;
        assert!(
            reply.starts_with("535 5.7.8"),
            "第 {attempt} 次旧密码仍应 535: {reply:?}"
        );
        assert_eq!(
            lock_state(&store),
            (0, None),
            "第 {attempt} 次旧密码尝试不得计数/上锁"
        );
    }

    // 3) 新密码立即可用（235 2.7.0）。
    let ok = smtp_auth_once(&store, dir.path(), NEW_PASSWORD).await;
    assert!(ok.starts_with("235 2.7.0"), "新密码必须成功: {ok:?}");
    assert_eq!(lock_state(&store), (0, None));
}

#[tokio::test]
async fn smtp_stale_and_wrong_password_replies_are_byte_identical() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_with_changed_password(dir.path());
    let mut stale_reader = spawn_smtp(store, dir.path());
    smtp_greeting_and_ehlo(&mut stale_reader).await;
    let stale = smtp_auth_plain(&mut stale_reader, OLD_PASSWORD).await;

    let store = UserStore::open_with(dir.path().join("rustmail.db"), &fast_config()).unwrap();
    let mut wrong_reader = spawn_smtp(store, dir.path());
    smtp_greeting_and_ehlo(&mut wrong_reader).await;
    let wrong = smtp_auth_plain(&mut wrong_reader, "totally wrong password").await;

    assert_eq!(
        stale, wrong,
        "旧密码与普通错误密码的 AUTH 应答必须逐字节一致（防凭据枚举）"
    );
}
