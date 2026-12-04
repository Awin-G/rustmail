//! 邮件认证接入的端到端测试（协议级：`serve_connection` + 裸字节断言）。
//!
//! 覆盖 `docs/protocol/mail-security.md` 的验收点：
//! - SPF：`pass` / `fail` / `softfail` / `temperror` 对应的应答码与 `Received-SPF`；
//! - DKIM：自签邮件验签 `pass`、篡改 `fail`、无签名 `none`；
//! - DMARC：对齐 `pass` / 不对齐 `fail`、`p=reject` 的 `550 5.7.1` 与 `enforce=false` 只记录；
//! - 头顺序（§0.5）：`Return-Path` → `Authentication-Results` → `Received-SPF` → `Received`；
//! - 出站签名：587 提交入队前签名，读回队列文件自验通过；
//! - 降级：无 DNS、无密钥、未启用时都不影响投递。
//!
//! DNS 全部走 [`MockResolver`]，测试不依赖网络。

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use common::*;
use rustmail_mailauth::dns::{DnsError, MockQueryKind};
use rustmail_mailauth::{DkimSigner, DkimVerifier, MockResolver, PrivateKey, SigningConfig};
use rustmail_smtp::UserRecord;
use rustmail_smtp::mailauth::{DkimKeySetting, MailAuth, MailAuthSettings};

/// SPF 只看 socket 对端；192.0.2.10 是文档里的示例源地址。
const PEER: &str = "192.0.2.10:40000";

const SIGNED_FROM: &str = "From: Alice <alice@example.com>\r\n";

/// 测试私钥 + 对应 DNS TXT（整个测试进程生成一次，RSA 1024 仅测试用途）。
fn key_material() -> &'static (String, String) {
    static KEY: OnceLock<(String, String)> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = PrivateKey::generate_rsa(1024).expect("生成测试 RSA 密钥");
        let pem = key.to_pkcs8_pem().expect("导出 PEM").to_string();
        let txt = key.dns_txt_record().expect("生成 DKIM DNS TXT");
        (pem, txt)
    })
}

/// 私钥文件（0600，`load_private_key` 会校验权限）。
fn key_path() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let dir =
            std::env::temp_dir().join(format!("rustmail-mailauth-e2e-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("创建测试密钥目录");
        let path = dir.join("example.com.default.pem");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .expect("创建测试私钥文件");
        file.write_all(key_material().0.as_bytes())
            .expect("写测试私钥");
        file.sync_all().expect("fsync 测试私钥");
        path
    })
    .clone()
}

fn settings(
    spf_enforce: bool,
    dmarc_enforce: bool,
    dkim_verify: bool,
    signing: bool,
) -> MailAuthSettings {
    MailAuthSettings {
        enabled: true,
        spf_enforce,
        dmarc_enforce,
        dkim_verify,
        max_verify_bytes: 25 * 1024 * 1024,
        dkim_keys: signing
            .then(|| DkimKeySetting {
                domain: "example.com".to_string(),
                selector: "default".to_string(),
                private_key_path: key_path(),
            })
            .into_iter()
            .collect(),
    }
}

fn fixture_with_auth(resolver: &Arc<MockResolver>, settings: MailAuthSettings) -> Fixture {
    let resolver: Arc<dyn rustmail_mailauth::DnsResolver> = resolver.clone();
    let mailauth = Arc::new(MailAuth::open(settings, resolver).expect("MailAuth 初始化"));
    let options = FixtureOptions {
        mailauth: Some(mailauth),
        ..FixtureOptions::default()
    };
    Fixture::new(
        options,
        Arc::new(MemoryUsers::new([
            UserRecord::new("alice").with_sender("alice@example.com")
        ])),
    )
}

fn dkim_txt(resolver: &MockResolver) {
    resolver.set_txt("default._domainkey.example.com", &key_material().1);
}

fn sign(raw: &str) -> Vec<u8> {
    let key = PrivateKey::from_pkcs8_pem(&key_material().0).expect("解析测试私钥");
    let signer =
        DkimSigner::new(SigningConfig::new("example.com", "default"), key).expect("构造签名器");
    signer.sign(raw.as_bytes()).expect("签名测试邮件")
}

async fn start_mta(fixture: &Fixture) -> Harness {
    let peer: SocketAddr = PEER.parse().expect("测试对端地址");
    let mut harness = Harness::start_with_peer(fixture, mta_config(1024 * 1024), peer).await;
    harness.ehlo().await;
    harness
}

/// 只发 `MAIL FROM`，返回应答（SPF 测试要在 MAIL 阶段断言）。
async fn mail_only(harness: &mut Harness, from: &str) -> (u16, String) {
    harness.send_line(&format!("MAIL FROM:<{from}>")).await;
    harness.reply_text().await
}

/// `MAIL`（断言 250）→ `RCPT`（断言 250）→ `DATA` → 完整正文。
async fn deliver(harness: &mut Harness, from: &str, rcpt: &str, body: &[u8]) -> (u16, String) {
    let (code, text) = mail_only(harness, from).await;
    assert_eq!(code, 250, "MAIL 应答: {text}");
    harness.send_line(&format!("RCPT TO:<{rcpt}>")).await;
    harness.expect_code(250).await;
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness.send(body).await;
    harness.send(b".\r\n").await;
    harness.reply_text().await
}

fn header_block(bytes: &[u8]) -> String {
    let end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("落盘内容必须含头/体分隔");
    String::from_utf8(bytes[..end].to_vec()).expect("头块必须是 UTF-8")
}

fn assert_before(header: &str, first: &str, second: &str) {
    let first_index = header
        .find(first)
        .unwrap_or_else(|| panic!("头块缺少 {first}: {header}"));
    let second_index = header
        .find(second)
        .unwrap_or_else(|| panic!("头块缺少 {second}: {header}"));
    assert!(
        first_index < second_index,
        "{first} 必须在 {second} 之前（§0.5）:\n{header}"
    );
}

fn unsigned_message(from: &str) -> String {
    format!(
        "From: {from}\r\nTo: alice@example.com\r\nSubject: hello\r\n\
         Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <m1@example>\r\n\r\nbody line\r\n"
    )
}

// ---------------- SPF ----------------

#[tokio::test]
async fn spf_pass_is_accepted_and_writes_received_spf() {
    let resolver = Arc::new(MockResolver::new());
    resolver.set_txt("example.org", "v=spf1 ip4:192.0.2.10 -all");
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, false));
    let mut harness = start_mta(&fixture).await;

    let (code, text) = mail_only(&mut harness, "sender@example.org").await;
    assert_eq!(code, 250, "SPF pass 必须继续: {text}");
    harness.send_line("RCPT TO:<alice@example.com>").await;
    harness.expect_code(250).await;
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness
        .send(unsigned_message("sender@example.org").as_bytes())
        .await;
    harness.send(b".\r\n").await;
    let reply = harness.expect_code(250).await;
    assert!(reply.starts_with("250 2.0.0"), "投递成功应答: {reply}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(header.contains("Received-SPF: pass"), "头块: {header}");
    assert!(header.contains("client-ip=192.0.2.10;"), "头块: {header}");
    assert!(
        header.contains("spf=pass"),
        "Authentication-Results: {header}"
    );
    assert_eq!(fixture.metrics().rejected_spf, 0);
}

#[tokio::test]
async fn spf_fail_is_rejected_at_mail_with_550_5_7_23() {
    let resolver = Arc::new(MockResolver::new());
    resolver.set_txt("example.org", "v=spf1 -all");
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, false));
    let mut harness = start_mta(&fixture).await;

    let (code, text) = mail_only(&mut harness, "sender@example.org").await;
    assert_eq!(code, 550, "SPF fail 必须在 MAIL 阶段拒绝: {text}");
    assert!(
        text.starts_with("550 5.7.23"),
        "应答必须是 550 5.7.23（RFC 7372 §3）: {text}"
    );
    assert!(
        fixture.new_files("alice").is_empty(),
        "被 SPF 拒绝的邮件不得落盘"
    );
    assert_eq!(fixture.metrics().rejected_spf, 1);
}

#[tokio::test]
async fn spf_softfail_is_accepted_and_recorded() {
    let resolver = Arc::new(MockResolver::new());
    resolver.set_txt("example.org", "v=spf1 ~all");
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, false));
    let mut harness = start_mta(&fixture).await;

    let (code, text) = mail_only(&mut harness, "sender@example.org").await;
    assert_eq!(code, 250, "softfail 必须继续（RFC 7208 §8.5）: {text}");
    harness.send_line("RCPT TO:<alice@example.com>").await;
    harness.expect_code(250).await;
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness
        .send(unsigned_message("sender@example.org").as_bytes())
        .await;
    harness.send(b".\r\n").await;
    harness.expect_code(250).await;
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(header.contains("Received-SPF: softfail"), "头块: {header}");
    assert!(header.contains("spf=softfail"), "头块: {header}");
}

#[tokio::test]
async fn spf_temperror_returns_451_4_7_24() {
    let resolver = Arc::new(MockResolver::new());
    resolver.set_error("example.org", MockQueryKind::Txt, DnsError::Servfail);
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, false));
    let mut harness = start_mta(&fixture).await;

    let (code, text) = mail_only(&mut harness, "sender@example.org").await;
    assert_eq!(code, 451, "SPF temperror 必须临时失败: {text}");
    assert!(
        text.starts_with("451 4.7.24"),
        "应答必须是 451 4.7.24（RFC 7208 §8.6）: {text}"
    );
    assert_eq!(fixture.metrics().rejected_spf_temporary, 1);
}

#[tokio::test]
async fn spf_fail_with_enforce_off_is_recorded_but_accepted() {
    let resolver = Arc::new(MockResolver::new());
    resolver.set_txt("example.org", "v=spf1 -all");
    let fixture = fixture_with_auth(&resolver, settings(false, false, true, false));
    let mut harness = start_mta(&fixture).await;

    let reply = deliver(
        &mut harness,
        "sender@example.org",
        "alice@example.com",
        unsigned_message("sender@example.org").as_bytes(),
    )
    .await
    .1;
    assert!(reply.starts_with("250"), "enforce=false 必须收下: {reply}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(header.contains("Received-SPF: fail"), "头块: {header}");
    assert!(header.contains("spf=fail"), "头块: {header}");
    assert_eq!(fixture.metrics().rejected_spf, 0);
}

#[tokio::test]
async fn null_reverse_path_is_never_spf_rejected() {
    let resolver = Arc::new(MockResolver::new());
    // 空反向路径时身份是 postmaster@<HELO>，这里让 HELO 域必然 fail。
    resolver.set_txt("client.example", "v=spf1 -all");
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, false));
    let mut harness = start_mta(&fixture).await;

    let (code, text) = mail_only(&mut harness, "").await;
    assert_eq!(code, 250, "退信空路径不得因 SPF 被拒（§0.1）: {text}");
    harness.send_line("RCPT TO:<alice@example.com>").await;
    harness.expect_code(250).await;
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness
        .send(unsigned_message("sender@example.org").as_bytes())
        .await;
    harness.send(b".\r\n").await;
    harness.expect_code(250).await;
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(header.contains("Return-Path: <>"), "头块: {header}");
    assert!(header.contains("Received-SPF: fail"), "头块: {header}");
}

// ---------------- DKIM ----------------

#[tokio::test]
async fn dkim_signed_message_passes_and_writes_authentication_results() {
    let resolver = Arc::new(MockResolver::new());
    dkim_txt(&resolver);
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, false));
    let mut harness = start_mta(&fixture).await;

    let signed = sign(&format!(
        "{SIGNED_FROM}To: alice@example.com\r\nSubject: signed\r\n\
         Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <signed@example.com>\r\n\r\nsigned body\r\n"
    ));
    let reply = deliver(
        &mut harness,
        "alice@example.com",
        "alice@example.com",
        &signed,
    )
    .await;
    assert!(reply.0 == 250, "验签结果不影响应答码: {reply:?}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(
        header.contains("dkim=pass"),
        "Authentication-Results 必须含 dkim=pass:\n{header}"
    );
    assert!(
        header.contains("Authentication-Results: mail.example.test;"),
        "authserv-id 必须是配置 hostname:\n{header}"
    );
    assert!(header.contains("header.d=example.com"), "头块:\n{header}");
}

#[tokio::test]
async fn tampered_dkim_message_fails_but_is_still_accepted() {
    let resolver = Arc::new(MockResolver::new());
    dkim_txt(&resolver);
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, false));
    let mut harness = start_mta(&fixture).await;

    let signed = sign(&format!(
        "{SIGNED_FROM}To: alice@example.com\r\nSubject: tamper\r\n\
         Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <tamper@example.com>\r\n\r\noriginal body\r\n"
    ));
    let mut tampered = String::from_utf8(signed).unwrap();
    tampered = tampered.replace("original body", "tampered body");
    let reply = deliver(
        &mut harness,
        "alice@example.com",
        "alice@example.com",
        tampered.as_bytes(),
    )
    .await;
    assert_eq!(
        reply.0, 250,
        "DKIM fail 不得改变 SMTP 应答（RFC 6376 §6.3）"
    );
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(header.contains("dkim=fail"), "头块:\n{header}");
}

#[tokio::test]
async fn unsigned_message_records_dkim_none() {
    let resolver = Arc::new(MockResolver::new());
    dkim_txt(&resolver);
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, false));
    let mut harness = start_mta(&fixture).await;

    deliver(
        &mut harness,
        "sender@example.org",
        "alice@example.com",
        unsigned_message("sender@example.org").as_bytes(),
    )
    .await;
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    assert!(header_block(&bytes).contains("dkim=none"));
}

#[tokio::test]
async fn dkim_verify_disabled_omits_dkim_result() {
    let resolver = Arc::new(MockResolver::new());
    dkim_txt(&resolver);
    let fixture = fixture_with_auth(&resolver, settings(true, false, false, false));
    let mut harness = start_mta(&fixture).await;

    let signed = sign(&format!(
        "{SIGNED_FROM}To: alice@example.com\r\nSubject: x\r\n\
         Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <x@example.com>\r\n\r\nx\r\n"
    ));
    deliver(
        &mut harness,
        "alice@example.com",
        "alice@example.com",
        &signed,
    )
    .await;
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(
        !header.contains("dkim="),
        "关闭验签时不得写 dkim= 项:\n{header}"
    );
    assert!(header.contains("spf="), "SPF 结果仍要写:\n{header}");
}

// ---------------- DMARC ----------------

#[tokio::test]
async fn dmarc_aligned_signature_passes() {
    let resolver = Arc::new(MockResolver::new());
    dkim_txt(&resolver);
    resolver.set_txt("example.com", "v=spf1 ip4:192.0.2.10 -all");
    resolver.set_txt("_dmarc.example.com", "v=DMARC1; p=reject");
    let fixture = fixture_with_auth(&resolver, settings(true, true, true, false));
    let mut harness = start_mta(&fixture).await;

    let signed = sign(&format!(
        "{SIGNED_FROM}To: alice@example.com\r\nSubject: dmarc\r\n\
         Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <dmarc@example.com>\r\n\r\nbody\r\n"
    ));
    let reply = deliver(
        &mut harness,
        "alice@example.com",
        "alice@example.com",
        &signed,
    )
    .await;
    assert_eq!(reply.0, 250, "DMARC pass 必须收下: {reply:?}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(header.contains("dmarc=pass"), "头块:\n{header}");
}

#[tokio::test]
async fn dmarc_misaligned_fail_is_recorded_when_not_enforcing() {
    let resolver = Arc::new(MockResolver::new());
    resolver.set_txt("_dmarc.other.test", "v=DMARC1; p=reject");
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, false));
    let mut harness = start_mta(&fixture).await;

    let body = "From: Bob <bob@other.test>\r\nTo: alice@example.com\r\nSubject: f\r\n\
                Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <f@other.test>\r\n\r\nbody\r\n";
    let reply = deliver(
        &mut harness,
        "bob@other.test",
        "alice@example.com",
        body.as_bytes(),
    )
    .await;
    assert_eq!(reply.0, 250, "enforce=false 时只记录: {reply:?}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(header.contains("dmarc=fail"), "头块:\n{header}");
    assert!(header.contains("header.from=other.test"), "头块:\n{header}");
    assert_eq!(fixture.metrics().rejected_dmarc, 0);
}

#[tokio::test]
async fn dmarc_reject_enforced_returns_550_5_7_1() {
    let resolver = Arc::new(MockResolver::new());
    resolver.set_txt("_dmarc.other.test", "v=DMARC1; p=reject");
    let fixture = fixture_with_auth(&resolver, settings(true, true, true, false));
    let mut harness = start_mta(&fixture).await;

    let body = "From: Bob <bob@other.test>\r\nTo: alice@example.com\r\nSubject: f\r\n\
                Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <f@other.test>\r\n\r\nbody\r\n";
    let (code, text) = deliver(
        &mut harness,
        "bob@other.test",
        "alice@example.com",
        body.as_bytes(),
    )
    .await;
    assert_eq!(
        code, 550,
        "DMARC p=reject 必须在 end-of-data 后拒绝: {text}"
    );
    assert!(
        text.starts_with("550 5.7.1"),
        "应答必须是 550 5.7.1（RFC 7489 §6.3）: {text}"
    );
    assert!(
        fixture.new_files("alice").is_empty(),
        "被 DMARC 拒绝的邮件不得落盘"
    );
    assert_eq!(fixture.metrics().rejected_dmarc, 1);
}

#[tokio::test]
async fn dmarc_p_none_is_accepted_even_when_enforcing() {
    let resolver = Arc::new(MockResolver::new());
    resolver.set_txt("_dmarc.other.test", "v=DMARC1; p=none");
    let fixture = fixture_with_auth(&resolver, settings(true, true, true, false));
    let mut harness = start_mta(&fixture).await;

    let body = "From: Bob <bob@other.test>\r\nTo: alice@example.com\r\nSubject: f\r\n\
                Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <f2@other.test>\r\n\r\nbody\r\n";
    let reply = deliver(
        &mut harness,
        "bob@other.test",
        "alice@example.com",
        body.as_bytes(),
    )
    .await;
    assert_eq!(reply.0, 250, "p=none 不得拒绝: {reply:?}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    assert!(header_block(&bytes).contains("dmarc=fail"));
}

#[tokio::test]
async fn dmarc_temperror_fails_open() {
    let resolver = Arc::new(MockResolver::new());
    resolver.set_error("_dmarc.other.test", MockQueryKind::Txt, DnsError::Servfail);
    let fixture = fixture_with_auth(&resolver, settings(true, true, true, false));
    let mut harness = start_mta(&fixture).await;

    let body = "From: Bob <bob@other.test>\r\nTo: alice@example.com\r\nSubject: t\r\n\
                Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <t@other.test>\r\n\r\nbody\r\n";
    let reply = deliver(
        &mut harness,
        "bob@other.test",
        "alice@example.com",
        body.as_bytes(),
    )
    .await;
    assert_eq!(
        reply.0, 250,
        "DMARC temperror 必须 fail-open（§0.3）: {reply:?}"
    );
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    assert!(header_block(&bytes).contains("dmarc=temperror"));
}

// ---------------- 头顺序与降级 ----------------

#[tokio::test]
async fn auth_headers_follow_documented_order() {
    let resolver = Arc::new(MockResolver::new());
    resolver.set_txt("example.org", "v=spf1 ip4:192.0.2.10 -all");
    dkim_txt(&resolver);
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, false));
    let mut harness = start_mta(&fixture).await;

    let signed = sign(&format!(
        "{SIGNED_FROM}To: alice@example.com\r\nSubject: order\r\n\
         Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <order@example.com>\r\n\r\nbody\r\n"
    ));
    deliver(
        &mut harness,
        "alice@example.com",
        "alice@example.com",
        &signed,
    )
    .await;
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(
        header.starts_with("Return-Path: <alice@example.com>\r\n"),
        "Return-Path 必须在最顶（RFC 5321 §4.4）:\n{header}"
    );
    assert_before(&header, "Authentication-Results:", "Received-SPF:");
    assert_before(&header, "Received-SPF:", "Received:");
    assert_eq!(
        header.matches("\r\nReceived:").count(),
        1,
        "本站只前插一条 Received:\n{header}"
    );
}

#[tokio::test]
async fn missing_dns_and_missing_keys_do_not_break_delivery() {
    let resolver = Arc::new(MockResolver::new());
    // 空 mock：所有查询 NXDOMAIN；且不配任何签名密钥。
    let fixture = fixture_with_auth(&resolver, settings(true, true, true, false));
    let mut harness = start_mta(&fixture).await;

    let reply = deliver(
        &mut harness,
        "sender@example.org",
        "alice@example.com",
        unsigned_message("sender@example.org").as_bytes(),
    )
    .await;
    assert_eq!(reply.0, 250, "无 DNS 记录时不得崩/拒收: {reply:?}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(header.contains("spf=none"), "头块:\n{header}");
    assert!(header.contains("dmarc=none"), "头块:\n{header}");
}

#[tokio::test]
async fn disabled_mailauth_writes_no_auth_headers() {
    let fixture = Fixture::with_users([UserRecord::new("alice")]);
    let mut harness = start_mta(&fixture).await;

    deliver(
        &mut harness,
        "sender@example.org",
        "alice@example.com",
        unsigned_message("sender@example.org").as_bytes(),
    )
    .await;
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let header = header_block(&bytes);
    assert!(
        !header.contains("Authentication-Results:"),
        "头块:\n{header}"
    );
    assert!(!header.contains("Received-SPF:"), "头块:\n{header}");
}

// ---------------- 出站签名 ----------------

#[tokio::test]
async fn submission_message_is_signed_before_queue_enqueue() {
    let resolver = Arc::new(MockResolver::new());
    dkim_txt(&resolver);
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, true));
    let mut harness =
        Harness::start_with(&fixture, submissions_config(), rustmail_smtp::NoTlsUpgrader).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;

    let body = "From: Alice <alice@example.com>\r\nTo: bob@example.org\r\nSubject: out\r\n\
                Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <out@example.com>\r\n\r\nbody\r\n";
    let reply = deliver(
        &mut harness,
        "alice@example.com",
        "bob@example.org",
        body.as_bytes(),
    )
    .await;
    assert_eq!(reply.0, 250, "提交入队必须成功: {reply:?}");
    harness.quit().await;

    let eml = fixture
        .queue_files()
        .into_iter()
        .find(|path| path.extension().is_some_and(|ext| ext == "eml"))
        .expect("外部收件人必须进入出站队列");
    let queued = std::fs::read(&eml).expect("读队列文件");
    let text = String::from_utf8_lossy(&queued);
    assert!(
        text.starts_with("DKIM-Signature:"),
        "签名头必须最前:\n{text}"
    );
    assert!(text.contains("d=example.com"), "签名域: {text}");
    assert_eq!(fixture.metrics().signed_outbound, 1);

    let results = DkimVerifier::new(resolver.as_ref()).verify(&queued).await;
    assert_eq!(results.len(), 1);
    assert!(results[0].is_pass(), "出站签名必须自验通过: {results:?}");
}

#[tokio::test]
async fn submission_without_signing_key_stays_unsigned() {
    let resolver = Arc::new(MockResolver::new());
    let fixture = fixture_with_auth(&resolver, settings(true, false, true, false));
    let mut harness =
        Harness::start_with(&fixture, submissions_config(), rustmail_smtp::NoTlsUpgrader).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;

    let body = "From: Alice <alice@example.com>\r\nTo: bob@example.org\r\nSubject: out\r\n\
                Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <out2@example.com>\r\n\r\nbody\r\n";
    deliver(
        &mut harness,
        "alice@example.com",
        "bob@example.org",
        body.as_bytes(),
    )
    .await;
    harness.quit().await;

    let eml = fixture
        .queue_files()
        .into_iter()
        .find(|path| path.extension().is_some_and(|ext| ext == "eml"))
        .expect("外部收件人必须进入出站队列");
    let queued = std::fs::read(&eml).expect("读队列文件");
    assert!(
        !String::from_utf8_lossy(&queued).contains("DKIM-Signature:"),
        "无匹配密钥时不得伪造签名"
    );
    assert_eq!(fixture.metrics().signed_outbound, 0);
}

#[tokio::test]
async fn submission_does_not_run_spf_or_write_auth_headers() {
    let resolver = Arc::new(MockResolver::new());
    // 让 example.com 的 SPF 必然 fail：587 上仍不得拒绝（§0.3）。
    resolver.set_txt("example.com", "v=spf1 -all");
    let fixture = fixture_with_auth(&resolver, settings(true, true, true, false));
    let mut harness =
        Harness::start_with(&fixture, submissions_config(), rustmail_smtp::NoTlsUpgrader).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;

    let body = "From: Alice <alice@example.com>\r\nTo: bob@example.org\r\nSubject: out\r\n\
                Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <out3@example.com>\r\n\r\nbody\r\n";
    let reply = deliver(
        &mut harness,
        "alice@example.com",
        "bob@example.org",
        body.as_bytes(),
    )
    .await;
    assert_eq!(reply.0, 250, "提交端口不跑 SPF: {reply:?}");
    harness.quit().await;

    let eml = fixture
        .queue_files()
        .into_iter()
        .find(|path| path.extension().is_some_and(|ext| ext == "eml"))
        .expect("外部收件人必须进入出站队列");
    let queued = String::from_utf8_lossy(&std::fs::read(&eml).unwrap()).to_string();
    assert!(
        !queued.contains("Authentication-Results:"),
        "提交会话不写 A-R（§0.3）:\n{queued}"
    );
    assert!(
        !queued.contains("Received-SPF:"),
        "提交会话不写 Received-SPF"
    );
}
