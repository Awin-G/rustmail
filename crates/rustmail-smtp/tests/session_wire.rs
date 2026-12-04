//! SMTP 协议级测试：用 `tokio::io::duplex` 驱动完整会话，断言**线上字节**，
//! 而不是只测内部函数（AGENTS.md §5.2、smtp-core §12）。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rustmail_smtp::{
    AuthCredentials, AuthIdentity, BoxStream, Envelope, MailParams, MailPath, PortRole, RcptParams,
    Session, SessionConfig, SessionContext, SessionError, SessionOutcome, SmtpError, SmtpHandler,
    TlsUpgradeError, TlsUpgrader,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const HOST: &str = "mail.example.test";
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// 一次会话中由业务层观察到的所有事件。
#[derive(Default)]
struct Record {
    mail: Vec<Option<String>>,
    rcpt: Vec<String>,
    data: Vec<u8>,
    data_starts: usize,
    aborts: usize,
    resets: usize,
    auth_attempts: usize,
}

#[derive(Clone, Default)]
struct TestHandler {
    record: Arc<Mutex<Record>>,
    reject_rcpt: bool,
}

impl TestHandler {
    fn new() -> Self {
        Self::default()
    }

    fn rejecting_rcpt() -> Self {
        Self {
            reject_rcpt: true,
            ..Self::default()
        }
    }

    fn record(&self) -> std::sync::MutexGuard<'_, Record> {
        self.record.lock().expect("record mutex")
    }
}

#[async_trait]
impl SmtpHandler for TestHandler {
    async fn mail_from(
        &mut self,
        _ctx: &SessionContext,
        path: &MailPath,
        _params: &MailParams,
    ) -> Result<(), SmtpError> {
        self.record()
            .mail
            .push(path.as_mailbox().map(|mailbox| mailbox.canonical()));
        Ok(())
    }

    async fn rcpt_to(
        &mut self,
        _ctx: &SessionContext,
        path: &MailPath,
        _params: &RcptParams,
    ) -> Result<(), SmtpError> {
        if self.reject_rcpt {
            return Err(SmtpError::MailboxUnavailable);
        }
        self.record()
            .rcpt
            .push(path.as_mailbox().expect("RCPT 非空").canonical());
        Ok(())
    }

    async fn data_start(
        &mut self,
        _ctx: &SessionContext,
        _envelope: &Envelope,
    ) -> Result<(), SmtpError> {
        self.record().data_starts += 1;
        Ok(())
    }

    async fn data_chunk(&mut self, chunk: &[u8]) -> Result<(), SmtpError> {
        self.record().data.extend_from_slice(chunk);
        Ok(())
    }

    async fn data_end(
        &mut self,
        _ctx: &SessionContext,
        _envelope: &Envelope,
    ) -> Result<String, SmtpError> {
        Ok("TESTID".to_string())
    }

    async fn data_abort(&mut self) {
        self.record().aborts += 1;
    }

    async fn reset(&mut self) {
        self.record().resets += 1;
    }

    async fn authenticate(
        &mut self,
        _ctx: &SessionContext,
        _mechanism: rustmail_smtp::AuthMechanism,
        credentials: AuthCredentials,
    ) -> Result<AuthIdentity, SmtpError> {
        self.record().auth_attempts += 1;
        let (authcid, password) = match credentials {
            AuthCredentials::Plain {
                authcid, password, ..
            } => (authcid, password),
            AuthCredentials::Login { username, password } => (username, password),
        };
        if authcid == "user" && password == "pass" {
            Ok(AuthIdentity {
                authcid,
                authzid: None,
            })
        } else {
            Err(SmtpError::AuthenticationFailed)
        }
    }
}

/// STARTTLS 测试用的直通升级器：只验证协议状态重置，不做真实 TLS。
struct EchoTls;

#[async_trait]
impl TlsUpgrader for EchoTls {
    async fn upgrade(&mut self, io: BoxStream) -> Result<BoxStream, TlsUpgradeError> {
        Ok(io)
    }
}

struct Harness {
    client: BufReader<DuplexStream>,
    task: JoinHandle<Result<SessionOutcome, SessionError>>,
    handler: TestHandler,
}

impl Harness {
    async fn start(config: SessionConfig, handler: TestHandler) -> Self {
        let (client, server) = tokio::io::duplex(256 * 1024);
        let config = Arc::new(config);
        let session_handler = handler.clone();
        let task = tokio::spawn(async move {
            Session::new(server, config, session_handler, EchoTls)
                .run()
                .await
        });
        let mut harness = Self {
            client: BufReader::new(client),
            task,
            handler,
        };
        let (code, raw) = harness.reply().await;
        assert_eq!(code, 220, "首包必须是 220 问候");
        assert!(String::from_utf8_lossy(&raw).starts_with(&format!("220 {HOST} ")));
        harness
    }

    async fn send(&mut self, bytes: &[u8]) {
        self.client
            .get_mut()
            .write_all(bytes)
            .await
            .expect("写客户端失败");
    }

    async fn send_line(&mut self, line: &str) {
        let mut bytes = line.as_bytes().to_vec();
        bytes.extend_from_slice(b"\r\n");
        self.send(&bytes).await;
    }

    /// 读一个完整应答（多行时读到 `<code> ` 终止行），并断言每行都是 CRLF。
    async fn reply(&mut self) -> (u16, Vec<u8>) {
        let mut raw = Vec::new();
        loop {
            let mut line = Vec::new();
            let read = timeout(READ_TIMEOUT, self.client.read_until(b'\n', &mut line))
                .await
                .expect("等待应答超时（客户端可能挂死）")
                .expect("读应答失败");
            assert!(read > 0, "连接在应答中途关闭");
            assert!(
                line.ends_with(b"\r\n"),
                "应答行必须以 CRLF 结尾: {:?}",
                String::from_utf8_lossy(&line)
            );
            assert!(line.len() >= 5, "应答行过短: {line:?}");
            let code: u16 = std::str::from_utf8(&line[..3])
                .expect("应答码必须是 ASCII")
                .parse()
                .expect("应答码必须是数字");
            raw.extend_from_slice(&line);
            match line[3] {
                b' ' => return (code, raw),
                b'-' => continue,
                other => panic!(
                    "非法应答分隔符 {other:?}: {:?}",
                    String::from_utf8_lossy(&line)
                ),
            }
        }
    }

    async fn reply_text(&mut self) -> (u16, String) {
        let (code, raw) = self.reply().await;
        (code, String::from_utf8(raw).expect("应答必须是 UTF-8"))
    }

    async fn expect_code(&mut self, expected: u16) -> String {
        let (code, text) = self.reply_text().await;
        assert_eq!(code, expected, "应答码不符，实际响应: {text}");
        text
    }

    async fn ehlo(&mut self) {
        self.send_line("EHLO client.example").await;
        self.expect_code(250).await;
    }

    async fn begin_transaction(&mut self, mail: &str) {
        self.ehlo().await;
        self.send_line(mail).await;
        self.expect_code(250).await;
        self.send_line("RCPT TO:<rcpt@example.test>").await;
        self.expect_code(250).await;
        self.send_line("DATA").await;
        self.expect_code(354).await;
    }

    async fn quit(mut self) -> SessionOutcome {
        self.send_line("QUIT").await;
        let text = self.expect_code(221).await;
        assert!(text.starts_with("221 2.0.0 "), "QUIT 应答: {text}");
        self.finish().await
    }

    async fn finish(self) -> SessionOutcome {
        timeout(READ_TIMEOUT, self.task)
            .await
            .expect("会话未在超时内结束")
            .expect("会话任务 panic")
            .expect("会话返回错误")
    }
}

fn mta_config() -> SessionConfig {
    SessionConfig::new(HOST, PortRole::Mta)
}

fn submission_config() -> SessionConfig {
    SessionConfig::new(HOST, PortRole::Submission).with_starttls(true)
}

fn expect_multiline(text: &str) -> Vec<&str> {
    let lines: Vec<&str> = text.trim_end_matches("\r\n").split("\r\n").collect();
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.len() > 3 && line.as_bytes()[3] == b' ')
            .count(),
        1,
        "多行应答必须恰好一个空格终止行: {lines:?}"
    );
    assert!(
        lines.last().expect("至少一行").as_bytes()[3] == b' ',
        "终止行必须是 `xxx ` 形式: {lines:?}"
    );
    for line in &lines[..lines.len() - 1] {
        assert_eq!(line.as_bytes()[3], b'-', "非终止行必须是 `xxx-`: {line:?}");
    }
    lines
}

#[tokio::test]
async fn greeting_and_quit_are_byte_exact() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.send_line("QUIT").await;
    let outcome = harness.quit_after_reply().await;
    assert_eq!(outcome, SessionOutcome::Quit);
}

#[tokio::test]
async fn ehlo_multiline_terminates_with_space() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.send_line("EHLO client.example").await;
    let text = harness.expect_code(250).await;
    let lines = expect_multiline(&text);
    assert!(lines[0].starts_with("250-"), "首行应为 250-: {lines:?}");
    for capability in [
        "PIPELINING",
        "SIZE 52428800",
        "8BITMIME",
        "SMTPUTF8",
        "CHUNKING",
        "ENHANCEDSTATUSCODES",
        "DSN",
    ] {
        assert!(
            lines.iter().any(|line| line.contains(capability)),
            "EHLO 通告缺少 {capability}: {lines:?}"
        );
    }
    assert!(!text.contains("STARTTLS"), "未配置 TLS 不得通告 STARTTLS");
    assert!(!text.contains("AUTH"), "明文/未认证不得通告 AUTH");
    harness.quit().await;
}

#[tokio::test]
async fn pipelining_replies_in_command_order() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.ehlo().await;
    harness
        .send(
            b"MAIL FROM:<a@b.c>\r\n\
              RCPT TO:<c@d.e>\r\n\
              DATA\r\n",
        )
        .await;
    let mail = harness.expect_code(250).await;
    assert!(mail.starts_with("250 2.1.0 "), "MAIL 应答: {mail}");
    let rcpt = harness.expect_code(250).await;
    assert!(rcpt.starts_with("250 2.1.5 "), "RCPT 应答: {rcpt}");
    let data = harness.expect_code(354).await;
    assert!(data.starts_with("354 "), "DATA 应答: {data}");
    assert!(!data.contains("2.0.0"), "3xx 不得带增强码: {data}");

    harness.send(b"..hello\r\n.\r\n").await;
    let queued = harness.expect_code(250).await;
    assert!(
        queued.starts_with("250 2.0.0 Ok: queued as TESTID"),
        "DATA 结束应答: {queued}"
    );
    assert_eq!(harness.handler.record().data, b".hello\r\n");
    harness.quit().await;
}

#[tokio::test]
async fn empty_reverse_path_is_accepted() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<>").await;
    let reply = harness.expect_code(250).await;
    assert!(reply.starts_with("250 2.1.0 "));
    assert_eq!(harness.handler.record().mail, vec![None]);

    harness.send_line("RCPT TO:<postmaster>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5 "));
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness.send(b"Subject: test\r\n\r\nbody\r\n.\r\n").await;
    harness.expect_code(250).await;
    assert_eq!(
        harness.handler.record().data,
        b"Subject: test\r\n\r\nbody\r\n"
    );
    harness.quit().await;
}

#[tokio::test]
async fn data_dot_stuffing_only_removes_one_dot() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.begin_transaction("MAIL FROM:<a@b.c>").await;
    harness.send(b"..hello\r\n...world\r\n.\r\n").await;
    harness.expect_code(250).await;
    assert_eq!(harness.handler.record().data, b".hello\r\n..world\r\n");
    harness.quit().await;
}

#[tokio::test]
async fn bare_lf_dot_does_not_end_data_and_is_dropped() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.begin_transaction("MAIL FROM:<a@b.c>").await;
    // smtp-core 验收点 1.1.5：`\n.\n` 不结束，也不进入正文。
    harness.send(b"a\n.\nb\r\n.\r\n").await;
    let reply = harness.expect_code(250).await;
    assert!(reply.starts_with("250 2.0.0"), "DATA 结束应答: {reply}");
    assert_eq!(harness.handler.record().data, b"a\r\nb\r\n");
    harness.quit().await;
}

#[tokio::test]
async fn overlong_command_line_gets_500_and_connection_survives() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    let mut line = vec![b'A'; 1001];
    line.extend_from_slice(b"\r\n");
    harness.send(&line).await;
    let text = harness.expect_code(500).await;
    assert!(text.starts_with("500 5.5.2 "), "超长命令行应答: {text}");
    assert!(text.contains("Line too long"), "超长命令行应答: {text}");

    harness.send_line("NOOP").await;
    let noop = harness.expect_code(250).await;
    assert!(noop.starts_with("250 2.0.0 "), "连接必须保持可用: {noop}");
    harness.quit().await;
}

#[tokio::test]
async fn overlong_data_line_rejected_after_data_and_connection_survives() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.begin_transaction("MAIL FROM:<a@b.c>").await;
    let mut line = vec![b'a'; 1001];
    line.extend_from_slice(b"\r\n.\r\n");
    harness.send(&line).await;
    let text = harness.expect_code(500).await;
    assert!(text.starts_with("500 5.5.2 "), "超长数据行应答: {text}");
    assert!(harness.handler.record().data.is_empty(), "超长行不得落盘");
    assert!(harness.handler.record().aborts >= 1, "应通知业务丢弃");

    harness.send_line("NOOP").await;
    harness.expect_code(250).await;
    harness.quit().await;
}

#[tokio::test]
async fn bad_sequence_returns_503() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;

    harness.send_line("MAIL FROM:<a@b.c>").await;
    assert!(harness.expect_code(503).await.starts_with("503 5.5.1 "));

    harness.send_line("RCPT TO:<x@y.z>").await;
    assert!(harness.expect_code(503).await.starts_with("503 5.5.1 "));

    harness.send_line("DATA").await;
    assert!(harness.expect_code(503).await.starts_with("503 5.5.1 "));

    harness.ehlo().await;
    harness.send_line("DATA").await;
    assert!(harness.expect_code(503).await.starts_with("503 5.5.1 "));

    harness.send_line("MAIL FROM:<a@b.c>").await;
    harness.expect_code(250).await;
    harness.send_line("DATA").await;
    assert!(harness.expect_code(503).await.starts_with("503 5.5.1 "));

    harness.send_line("RCPT TO:<x@y.z>").await;
    harness.expect_code(250).await;
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness.send(b".\r\n").await;
    harness.expect_code(250).await;
    harness.quit().await;
}

#[tokio::test]
async fn starttls_resets_state_and_changes_capabilities() {
    let mut harness = Harness::start(submission_config(), TestHandler::new()).await;
    harness.send_line("EHLO client.example").await;
    let before = harness.expect_code(250).await;
    assert!(before.contains("STARTTLS"), "明文 EHLO 应通告 STARTTLS");
    assert!(!before.contains("AUTH"), "TLS 前不得通告 AUTH");

    harness.send_line("STARTTLS").await;
    let ready = harness.expect_code(220).await;
    assert!(
        ready.starts_with("220 2.0.0 Ready to start TLS"),
        "STARTTLS 应答: {ready}"
    );

    // 握手（直通）后协议状态重置：未重新 EHLO 前 MAIL 必须 503。
    harness.send_line("MAIL FROM:<a@b.c>").await;
    assert!(harness.expect_code(503).await.starts_with("503 5.5.1 "));

    harness.send_line("EHLO client.example").await;
    let after = harness.expect_code(250).await;
    assert!(!after.contains("STARTTLS"), "TLS 后不得再通告 STARTTLS");
    assert!(after.contains("AUTH PLAIN LOGIN"), "TLS 后应通告 AUTH");

    harness.send_line("AUTH PLAIN AHVzZXIAcGFzcw==").await;
    let auth = harness.expect_code(235).await;
    assert!(auth.starts_with("235 2.7.0 "), "AUTH 应答: {auth}");

    harness.send_line("MAIL FROM:<a@b.c>").await;
    harness.expect_code(250).await;
    harness.quit().await;
}

#[tokio::test]
async fn auth_before_tls_is_rejected_and_mail_requires_auth() {
    let mut harness = Harness::start(submission_config(), TestHandler::new()).await;
    harness.ehlo().await;
    harness.send_line("AUTH PLAIN AHVzZXIAcGFzcw==").await;
    let text = harness.expect_code(504).await;
    assert!(
        text.starts_with("504 5.5.4 "),
        "AUTH 在 TLS 前应按 RFC 4954 §4 回 504: {text}"
    );
    assert_eq!(harness.handler.record().auth_attempts, 0);

    harness.send_line("MAIL FROM:<a@b.c>").await;
    let mail = harness.expect_code(530).await;
    assert!(
        mail.starts_with("530 5.7.0 "),
        "提交端口未认证 MAIL 应 530: {mail}"
    );
    harness.quit().await;
}

#[tokio::test]
async fn auth_login_challenge_flow_works_after_tls() {
    let mut harness = Harness::start(submission_config(), TestHandler::new()).await;
    harness.ehlo().await;
    harness.send_line("STARTTLS").await;
    harness.expect_code(220).await;
    harness.ehlo().await;

    harness.send_line("AUTH LOGIN").await;
    let challenge = harness.expect_code(334).await;
    assert!(
        challenge.starts_with("334 VXNlcm5hbWU6"),
        "LOGIN 用户名挑战: {challenge}"
    );
    harness.send(b"dXNlcg==\r\n").await;
    let challenge = harness.expect_code(334).await;
    assert!(
        challenge.starts_with("334 UGFzc3dvcmQ6"),
        "LOGIN 密码挑战: {challenge}"
    );
    harness.send(b"cGFzcw==\r\n").await;
    let ok = harness.expect_code(235).await;
    assert!(ok.starts_with("235 2.7.0 "), "LOGIN 成功应答: {ok}");

    // 已认证后再 AUTH 必须 503（RFC 4954 §4）。
    harness.send_line("AUTH PLAIN AHVzZXIAcGFzcw==").await;
    assert!(harness.expect_code(503).await.starts_with("503 5.5.1 "));
    harness.quit().await;
}

#[tokio::test]
async fn rset_keeps_authentication_but_clears_transaction() {
    let mut harness = Harness::start(submission_config(), TestHandler::new()).await;
    harness.ehlo().await;
    harness.send_line("STARTTLS").await;
    harness.expect_code(220).await;
    harness.ehlo().await;
    harness.send_line("AUTH PLAIN AHVzZXIAcGFzcw==").await;
    harness.expect_code(235).await;

    harness.send_line("MAIL FROM:<a@b.c>").await;
    harness.expect_code(250).await;
    harness.send_line("RSET").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.0.0 "));

    harness.send_line("RCPT TO:<x@y.z>").await;
    assert!(harness.expect_code(503).await.starts_with("503 5.5.1 "));
    // 认证未被 RSET 清除：可以直接开新事务。
    harness.send_line("MAIL FROM:<d@e.f>").await;
    harness.expect_code(250).await;
    harness.quit().await;
}

#[tokio::test]
async fn recipient_limit_returns_452_and_keeps_prior_recipients() {
    let mut config = mta_config();
    config.max_recipients = 2;
    let mut harness = Harness::start(config, TestHandler::new()).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<a@b.c>").await;
    harness.expect_code(250).await;
    for rcpt in ["<one@example.test>", "<two@example.test>"] {
        harness.send_line(&format!("RCPT TO:{rcpt}")).await;
        harness.expect_code(250).await;
    }
    harness.send_line("RCPT TO:<three@example.test>").await;
    let text = harness.expect_code(452).await;
    assert!(text.starts_with("452 4.5.3 "), "收件人超限应答: {text}");
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness.send(b".\r\n").await;
    harness.expect_code(250).await;
    assert_eq!(harness.handler.record().rcpt.len(), 2);
    harness.quit().await;
}

#[tokio::test]
async fn all_recipients_rejected_then_data_returns_554() {
    let mut harness = Harness::start(mta_config(), TestHandler::rejecting_rcpt()).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<a@b.c>").await;
    harness.expect_code(250).await;
    for rcpt in ["<one@example.test>", "<two@example.test>"] {
        harness.send_line(&format!("RCPT TO:{rcpt}")).await;
        let text = harness.expect_code(550).await;
        assert!(text.starts_with("550 5.1.1 "), "拒绝收件人应答: {text}");
    }
    harness.send_line("DATA").await;
    let text = harness.expect_code(554).await;
    assert!(text.starts_with("554 5.5.1 "), "无有效收件人应答: {text}");
    assert_eq!(harness.handler.record().data_starts, 0);
    harness.quit().await;
}

#[tokio::test]
async fn message_too_big_returns_552_without_writing() {
    let mut config = mta_config();
    config.max_message_size = 10;
    let mut harness = Harness::start(config, TestHandler::new()).await;
    harness.begin_transaction("MAIL FROM:<a@b.c>").await;
    harness.send(b"0123456789ABCDEFGHIJ\r\n.\r\n").await;
    let text = harness.expect_code(552).await;
    assert!(text.starts_with("552 5.3.4 "), "超尺寸应答: {text}");
    assert!(harness.handler.record().data.is_empty());

    harness.send_line("NOOP").await;
    harness.expect_code(250).await;
    harness.quit().await;
}

#[tokio::test]
async fn bdat_chunks_are_streamed_without_dot_unstuffing() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<a@b.c>").await;
    harness.expect_code(250).await;
    harness.send_line("RCPT TO:<rcpt@example.test>").await;
    harness.expect_code(250).await;

    harness.send(b"BDAT 7\r\n..hello").await;
    let chunk = harness.expect_code(250).await;
    assert!(chunk.starts_with("250 2.0.0 "), "BDAT 块应答: {chunk}");
    harness.send_line("BDAT 0 LAST").await;
    let done = harness.expect_code(250).await;
    assert!(
        done.starts_with("250 2.0.0 Ok: queued as TESTID"),
        "BDAT LAST 应答: {done}"
    );
    // BDAT 是二进制通道：不做 dot-unstuffing，7 字节必须原样保留。
    assert_eq!(harness.handler.record().data, b"..hello");
    harness.quit().await;
}

#[tokio::test]
async fn help_is_multiline_and_terminates_correctly() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.send_line("HELP").await;
    let text = harness.expect_code(214).await;
    let lines = expect_multiline(&text);
    assert!(lines[0].starts_with("214-2.0.0 "), "HELP 首行: {lines:?}");
    assert!(
        lines.last().unwrap().starts_with("214 2.0.0 "),
        "HELP 末行: {lines:?}"
    );
    harness.quit().await;
}

#[tokio::test]
async fn pipelined_100_rcpt_get_100_replies_in_order() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.ehlo().await;
    let mut batch = String::from("MAIL FROM:<a@b.c>\r\n");
    for index in 0..100 {
        batch.push_str(&format!("RCPT TO:<user{index}@example.test>\r\n"));
    }
    harness.send(batch.as_bytes()).await;
    harness.expect_code(250).await;
    for _ in 0..100 {
        let text = harness.expect_code(250).await;
        assert!(text.starts_with("250 2.1.5 "), "RCPT 应答: {text}");
    }
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness.send(b".\r\n").await;
    harness.expect_code(250).await;
    assert_eq!(harness.handler.record().rcpt.len(), 100);
    harness.quit().await;
}

impl Harness {
    /// 已发送 QUIT 后调用：只读取 221 并等待任务结束。
    async fn quit_after_reply(mut self) -> SessionOutcome {
        let text = self.expect_code(221).await;
        assert!(text.starts_with("221 2.0.0 "), "QUIT 应答: {text}");
        self.finish().await
    }
}

#[tokio::test]
async fn oversized_bdat_chunk_returns_500_then_closes() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.send_line("BDAT 107374183").await;
    let text = harness.expect_code(500).await;
    assert!(text.starts_with("500 5.5.2 "), "BDAT 块过大应答: {text}");
    let outcome = harness.finish().await;
    assert_eq!(
        outcome,
        SessionOutcome::Closed,
        "无法安全同步时必须 close（smtp-core §10.4.11）"
    );
}

#[tokio::test]
async fn vrfy_is_252_and_expn_is_502() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.send_line("VRFY user").await;
    let text = harness.expect_code(252).await;
    assert!(text.starts_with("252 2.0.0 "), "VRFY 应答: {text}");
    assert!(!text.contains('@'), "VRFY 不得泄露账号: {text}");

    harness.send_line("EXPN staff").await;
    let text = harness.expect_code(502).await;
    assert!(text.starts_with("502 5.5.1 "), "EXPN 应答: {text}");

    harness.send_line("NOOP").await;
    harness.expect_code(250).await;
    harness.quit().await;
}

#[tokio::test]
async fn mail_parameters_map_to_555_and_552() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    harness.ehlo().await;

    harness.send_line("MAIL FROM:<a@b.c> FOO=BAR").await;
    let text = harness.expect_code(555).await;
    assert!(text.starts_with("555 5.5.4 "), "未知参数应答: {text}");

    harness.send_line("MAIL FROM:<a@b.c> SIZE=52428801").await;
    let text = harness.expect_code(552).await;
    assert!(text.starts_with("552 5.3.4 "), "SIZE 超限应答: {text}");

    // 失败不得改变状态，仍可正常开事务。
    harness
        .send_line("MAIL FROM:<a@b.c> SIZE=100 SMTPUTF8")
        .await;
    harness.expect_code(250).await;
    harness.quit().await;
}

#[tokio::test]
async fn pipelined_data_body_in_same_write_is_not_parsed_as_command() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    // RFC 2920 §3.1：上一封的正文可以紧跟 DATA 出现在同一组里。
    harness
        .send(
            b"EHLO client.example\r\n\
              MAIL FROM:<a@b.c>\r\n\
              RCPT TO:<rcpt@example.test>\r\n\
              DATA\r\n\
              Subject: pipelined\r\n\
              \r\n\
              MAIL FROM:<evil@example.test>\r\n\
              ..dot\r\n\
              .\r\n",
        )
        .await;
    harness.expect_code(250).await; // EHLO
    harness.expect_code(250).await; // MAIL
    harness.expect_code(250).await; // RCPT
    let data = harness.expect_code(354).await;
    assert!(data.starts_with("354 "));
    let done = harness.expect_code(250).await;
    assert!(done.starts_with("250 2.0.0 Ok: queued as TESTID"));
    // 正文里的 `MAIL FROM:` 行必须原样作为正文，不能被解析成命令。
    assert_eq!(
        harness.handler.record().data,
        b"Subject: pipelined\r\n\r\nMAIL FROM:<evil@example.test>\r\n.dot\r\n"
    );
    // 只有一个 MAIL 事件（流水线里的正文行没有触发第二封信）。
    assert_eq!(harness.handler.record().mail.len(), 1);
    harness.quit().await;
}

#[tokio::test]
async fn partial_pipelined_line_does_not_deadlock_pending_replies() {
    let mut harness = Harness::start(mta_config(), TestHandler::new()).await;
    // 第二条命令只有半行：服务端必须先把已处理的 MAIL 应答 flush 出去，不能等换行。
    harness
        .send(b"EHLO client.example\r\nMAIL FROM:<a@b.c>\r\nRCPT")
        .await;
    harness.expect_code(250).await; // EHLO
    harness.expect_code(250).await; // MAIL（必须已经 flush）
    harness.send(b" TO:<rcpt@example.test>\r\n").await;
    harness.expect_code(250).await; // RCPT
    harness.quit().await;
}
