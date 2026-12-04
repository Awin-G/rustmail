use super::*;
use crate::config::{PortRole, TlsStatus};
use crate::delivery::{AuthError, AuthVerifier, DeliveryConfig, UserLookup};

use std::net::SocketAddr;
use std::sync::Mutex;

use tracing_subscriber::fmt::MakeWriter;

fn mailbox(address: &str) -> Mailbox {
    let (path, _) = crate::protocol::split_path_and_rest(&format!("<{address}>"), false)
        .expect("测试地址必须合法");
    path.as_mailbox().cloned().expect("测试地址必须是 mailbox")
}

fn ctx(role: PortRole, tls: TlsStatus, authenticated: bool) -> SessionContext {
    SessionContext {
        peer: None,
        hostname: "mail.example.test".into(),
        role,
        tls,
        helo: Some("client.example".into()),
        authenticated: authenticated.then(|| AuthIdentity {
            authcid: "alice".into(),
            authzid: None,
        }),
    }
}

#[test]
fn sender_must_match_account_or_alias() {
    let domains = vec!["example.com".to_string(), "mail.example.com".to_string()];
    let record = UserRecord::new("alice")
        .with_sender("alice@example.com")
        .with_sender("sales@mail.example.com");
    assert!(record.allows_sender(&mailbox("alice@example.com"), &domains));
    assert!(
        record.allows_sender(&mailbox("sales@MAIL.example.com"), &domains),
        "别名域 + 大小写不敏感"
    );
    assert!(
        !record.allows_sender(&mailbox("alice@example.org"), &domains),
        "非本地域不能作为发件人"
    );
    assert!(!record.allows_sender(&mailbox("bob@example.com"), &domains));
}

#[test]
fn default_sender_identity_is_canonical_user_at_local_domain() {
    let domains = vec!["example.com".to_string()];
    let record = UserRecord::new("alice");
    assert!(record.allows_sender(&mailbox("alice@example.com"), &domains));
    assert!(!record.allows_sender(&mailbox("bob@example.com"), &domains));
}

#[test]
fn with_clause_follows_rfc3848_matrix() {
    assert_eq!(
        with_clause(&ctx(PortRole::Mta, TlsStatus::Plaintext, false), false),
        "ESMTP"
    );
    assert_eq!(
        with_clause(&ctx(PortRole::Mta, TlsStatus::Plaintext, true), false),
        "ESMTPA"
    );
    assert_eq!(
        with_clause(&ctx(PortRole::Submission, TlsStatus::Active, false), false),
        "ESMTPS"
    );
    assert_eq!(
        with_clause(&ctx(PortRole::Submission, TlsStatus::Active, true), false),
        "ESMTPSA"
    );
    assert_eq!(
        with_clause(
            &ctx(PortRole::Submission, TlsStatus::TerminatedUpstream, true),
            true
        ),
        "UTF8SMTPSA"
    );
}

#[test]
fn relay_is_only_allowed_for_authenticated_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let config = DeliveryConfig::new(
        "mail.example.test",
        ["example.com"],
        dir.path().join("mail"),
        dir.path().join("spool"),
    );
    assert!(!config.relay_authenticated);
    let service = DeliveryService::open(config, Arc::new(EmptyUsers), Arc::new(RejectAuth))
        .expect("服务初始化");
    assert!(!service.may_relay(&ctx(PortRole::Mta, TlsStatus::Plaintext, false)));
    assert!(!service.may_relay(&ctx(PortRole::Mta, TlsStatus::Active, true)));

    let relay = DeliveryConfig::new(
        "mail.example.test",
        ["example.com"],
        dir.path().join("mail"),
        dir.path().join("spool"),
    )
    .with_relay_authenticated(true);
    let service = DeliveryService::open(relay, Arc::new(EmptyUsers), Arc::new(RejectAuth))
        .expect("服务初始化");
    assert!(service.may_relay(&ctx(PortRole::Mta, TlsStatus::Active, true)));
}

struct EmptyUsers;
impl UserLookup for EmptyUsers {
    fn lookup(&self, _local_part: &str) -> Result<Option<UserRecord>, LookupError> {
        Ok(None)
    }
}

struct RejectAuth;
impl AuthVerifier for RejectAuth {
    fn verify(&self, _user: &str, _password: &str) -> Result<(), AuthError> {
        Err(AuthError::InvalidCredentials)
    }
}

// ---------------------------------------------------------------------------
// AUTH 失败日志的字段断言（安全审计 #1：fail2ban 需要从 SMTP 失败行取客户端 IP）
// ---------------------------------------------------------------------------

/// 按生产格式（`tracing_subscriber::fmt().json()`）捕获日志行。
#[derive(Clone, Default)]
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("日志缓冲锁").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for CaptureWriter {
    type Writer = CaptureWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// 安装一个只捕获当前线程的 JSON 订阅者；返回缓冲与 guard（drop 后停止捕获）。
fn install_json_capture() -> (Arc<Mutex<Vec<u8>>>, tracing::subscriber::DefaultGuard) {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .with_writer(CaptureWriter(Arc::clone(&buffer)))
        .finish();
    (buffer, tracing::subscriber::set_default(subscriber))
}

fn raw_log(buffer: &Arc<Mutex<Vec<u8>>>) -> String {
    let raw = buffer.lock().expect("日志缓冲锁");
    String::from_utf8_lossy(&raw).into_owned()
}

fn parse_events(raw: &str) -> Vec<serde_json::Value> {
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("tracing JSON 行必须可解析"))
        .collect()
}

fn find_event<'a>(events: &'a [serde_json::Value], message: &str) -> &'a serde_json::Value {
    events
        .iter()
        .find(|event| event["fields"]["message"].as_str() == Some(message))
        .unwrap_or_else(|| panic!("必须产生 message={message:?} 的日志；实际: {events:#?}"))
}

/// 认证会被拒绝的服务（spool 目录随 `tempdir` 删除；认证路径不读写 spool）。
fn rejecting_service() -> Arc<DeliveryService> {
    let dir = tempfile::tempdir().expect("临时目录");
    let config = DeliveryConfig::new(
        "mail.example.test",
        ["example.com"],
        dir.path().join("mail"),
        dir.path().join("spool"),
    );
    Arc::new(
        DeliveryService::open(config, Arc::new(EmptyUsers), Arc::new(RejectAuth))
            .expect("服务初始化"),
    )
}

fn ctx_with_peer(peer: SocketAddr) -> SessionContext {
    SessionContext {
        peer: Some(peer),
        ..ctx(PortRole::Submission, TlsStatus::Active, false)
    }
}

fn plain_credentials(user: &str, password: &str) -> AuthCredentials {
    AuthCredentials::Plain {
        authzid: None,
        authcid: user.to_string(),
        password: password.to_string(),
    }
}

#[tokio::test]
async fn smtp_auth_failure_logs_peer_and_session() {
    let service = rejecting_service();
    let mut handler = service.handler();
    let session = handler.session().to_string();
    assert!(
        session.starts_with("s-"),
        "连接标识应有可辨识前缀: {session:?}"
    );
    let peer: SocketAddr = "203.0.113.7:54321".parse().unwrap();

    let (buffer, guard) = install_json_capture();
    let result = handler
        .authenticate(
            &ctx_with_peer(peer),
            AuthMechanism::Plain,
            plain_credentials("alice", "definitely-wrong"),
        )
        .await;
    drop(guard);

    assert_eq!(result.unwrap_err(), SmtpError::AuthenticationFailed);
    let raw = raw_log(&buffer);
    // 给 deploy/fail2ban/tests/test_rustmail_filter.py --real-line 用的真实日志行
    // （`cargo test ... -- --nocapture | grep RUSTMAIL_SMTP_AUTH_LINE`）。
    println!("RUSTMAIL_SMTP_AUTH_LINE={raw}");
    let events = parse_events(&raw);
    let failure = find_event(&events, "SMTP 认证失败");
    let fields = &failure["fields"];

    assert_eq!(fields["event"], "auth_failure");
    assert_eq!(
        fields["peer"], "203.0.113.7",
        "peer 必须是客户端 IP（与 IMAP 一致，不带端口）"
    );
    assert_eq!(fields["session"], session, "同一次会话的失败共享 session");
    assert_eq!(fields["user"], "alice");
    assert_eq!(fields["attempts"].as_u64(), Some(1));
    assert_eq!(
        failure["target"], "rustmail_smtp::delivery::handler",
        "target 必须能定位到 SMTP handler"
    );
    // 生产日志里 message 与 peer 的先后顺序依赖 tracing-subscriber 版本，
    // fail2ban filter 两种顺序都要覆盖；这里至少断言两种形态都是当前输出的子串。
    assert!(raw.contains("\"message\":\"SMTP 认证失败\""), "{raw}");
    assert!(raw.contains("\"peer\":\"203.0.113.7\""), "{raw}");
    assert!(
        !raw.contains("54321"),
        "日志里不应出现源端口（IMAP 只记 IP）: {raw}"
    );
    // 失败行必须能被生产 filter 的 SMTP 分支命中：message 与 peer 在同一 fields 对象内，
    // 中间不能出现 `}`（生产 failregex 用 `[^}]*` 连接两个字段）。
    let message_at = raw
        .find("\"message\":\"SMTP 认证失败\"")
        .expect("message 字段");
    let peer_at = raw.find("\"peer\":\"203.0.113.7\"").expect("peer 字段");
    let (start, end) = if message_at < peer_at {
        (message_at, peer_at)
    } else {
        (peer_at, message_at)
    };
    assert!(
        !raw[start..end].contains('}'),
        "message 与 peer 之间不能有字段对象结束符: {raw}"
    );
}

#[tokio::test]
async fn smtp_login_failure_logs_peer_and_keeps_ipv6_literal() {
    let service = rejecting_service();
    let mut handler = service.handler();
    let peer: SocketAddr = "[2001:db8::7]:587".parse().unwrap();

    let (buffer, guard) = install_json_capture();
    let result = handler
        .authenticate(
            &ctx_with_peer(peer),
            AuthMechanism::Login,
            AuthCredentials::Login {
                username: "bob".into(),
                password: "nope".into(),
            },
        )
        .await;
    drop(guard);

    assert_eq!(result.unwrap_err(), SmtpError::AuthenticationFailed);
    let events = parse_events(&raw_log(&buffer));
    let failure = find_event(&events, "SMTP 认证失败");
    assert_eq!(failure["fields"]["peer"], "2001:db8::7");
    assert_eq!(failure["fields"]["user"], "bob");
}

#[tokio::test]
async fn smtp_auth_failure_session_is_stable_and_rate_limit_logs_peer() {
    let service = rejecting_service();
    let mut handler = service.handler();
    let session = handler.session().to_string();
    let peer: SocketAddr = "198.51.100.23:465".parse().unwrap();
    let peer_ip = "198.51.100.23";

    let (buffer, guard) = install_json_capture();
    for attempt in 1..=MAX_AUTH_ATTEMPTS {
        let err = handler
            .authenticate(
                &ctx_with_peer(peer),
                AuthMechanism::Plain,
                plain_credentials("alice", "wrong"),
            )
            .await
            .unwrap_err();
        assert_eq!(err, SmtpError::AuthenticationFailed, "第 {attempt} 次失败");
    }
    // 超过上限后不再校验凭据，直接 454；这条日志同样必须带 peer/session。
    let err = handler
        .authenticate(
            &ctx_with_peer(peer),
            AuthMechanism::Plain,
            plain_credentials("alice", "wrong"),
        )
        .await
        .unwrap_err();
    drop(guard);
    assert_eq!(err, SmtpError::AuthTemporaryFailure);

    let events = parse_events(&raw_log(&buffer));
    let failures: Vec<_> = events
        .iter()
        .filter(|event| event["fields"]["message"].as_str() == Some("SMTP 认证失败"))
        .collect();
    assert_eq!(failures.len(), MAX_AUTH_ATTEMPTS);
    for failure in &failures {
        assert_eq!(failure["fields"]["peer"], peer_ip);
        assert_eq!(
            failure["fields"]["session"], session,
            "同一连接的多次失败必须共享 session"
        );
    }
    let limited = find_event(&events, "同一连接认证失败次数超限，按临时故障拒绝");
    assert_eq!(limited["fields"]["peer"], peer_ip);
    assert_eq!(limited["fields"]["session"], session);
    assert_eq!(
        limited["fields"]["attempts"].as_u64(),
        Some(MAX_AUTH_ATTEMPTS as u64)
    );
}

struct AcceptAuth;
impl AuthVerifier for AcceptAuth {
    fn verify(&self, _user: &str, _password: &str) -> Result<(), AuthError> {
        Ok(())
    }
}

#[tokio::test]
async fn smtp_auth_success_logs_peer_and_session() {
    let dir = tempfile::tempdir().expect("临时目录");
    let config = DeliveryConfig::new(
        "mail.example.test",
        ["example.com"],
        dir.path().join("mail"),
        dir.path().join("spool"),
    );
    let service = Arc::new(
        DeliveryService::open(config, Arc::new(EmptyUsers), Arc::new(AcceptAuth))
            .expect("服务初始化"),
    );
    let mut handler = service.handler();
    let session = handler.session().to_string();
    let peer: SocketAddr = "203.0.113.8:2525".parse().unwrap();

    let (buffer, guard) = install_json_capture();
    let identity = handler
        .authenticate(
            &ctx_with_peer(peer),
            AuthMechanism::Plain,
            plain_credentials("alice", "correct"),
        )
        .await
        .expect("认证应成功");
    drop(guard);
    assert_eq!(identity.authcid, "alice");

    let events = parse_events(&raw_log(&buffer));
    let success = find_event(&events, "SMTP 认证成功");
    assert_eq!(success["fields"]["event"], "auth_success");
    assert_eq!(success["fields"]["peer"], "203.0.113.8");
    assert_eq!(success["fields"]["session"], session);
}
