//! 自带域名（BYOD）的协议级测试（`serve_connection` + 裸字节断言）。
//!
//! 覆盖 `docs/architecture/byod.md` §7 的验收点：
//!
//! - 入站：`pending_*` / `rejected` 的 `RCPT` 一律 `550 5.7.1`；`active` 投递到归属账号
//!   INBOX；同域其它 local-part `550 5.1.1`；非自有域仍按中继判定；
//! - 提交：`MAIL FROM` 只有**已生效且属于该账号**的自有域地址才允许；
//! - DKIM：出站用该域独立私钥签名（`d=` 自有域、`s=byod`），公钥可验签；
//! - 未注入（`[byod] enabled = false`）时行为与接入前完全一致。

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use common::*;
use rustmail_mailauth::{DkimVerifier, MockResolver, PrivateKey};
use rustmail_smtp::mailauth::{ByodDkimKey, ByodDkimKeys, MailAuth, MailAuthSettings};
use rustmail_smtp::{DomainRecord, DomainStatus, UserRecord};

const CUSTOM: &str = "custom.example";
const CUSTOM_PENDING: &str = "pending.example";
const BOB_DOMAIN: &str = "bob.example";

/// 自有域名的 DKIM selector（与 `rustmail_admin::BYOD_DKIM_SELECTOR` 一致）。
const BYOD_SELECTOR: &str = "byod";

fn alice_with_active_domain() -> UserRecord {
    UserRecord::new("alice").with_byod_sender(format!("alice@{CUSTOM}"))
}

fn alice_without_domain() -> UserRecord {
    UserRecord::new("alice")
}

fn bob_with_domain() -> UserRecord {
    UserRecord::new("bob").with_byod_sender(format!("bob@{BOB_DOMAIN}"))
}

fn fixture_with_domains(domains: Arc<MemoryDomains>, users: Vec<UserRecord>) -> Fixture {
    Fixture::new(
        FixtureOptions {
            domains: Some(domains),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new(users)),
    )
}

fn record(user: &str, status: DomainStatus) -> DomainRecord {
    DomainRecord {
        user: user.to_string(),
        status,
    }
}

// ---------------------------------------------------------------------------
// 入站 RCPT
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pending_domain_rcpt_is_rejected_with_550_policy_rejection() {
    for status in [
        DomainStatus::PendingVerify,
        DomainStatus::PendingApproval,
        DomainStatus::Rejected,
    ] {
        let domains = Arc::new(MemoryDomains::new([(
            CUSTOM_PENDING,
            record("alice", status),
        )]));
        let fixture = fixture_with_domains(domains, vec![alice_without_domain()]);
        let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
        harness.ehlo().await;
        harness.send_line("MAIL FROM:<sender@example.org>").await;
        harness.expect_code(250).await;
        harness
            .send_line(&format!("RCPT TO:<alice@{CUSTOM_PENDING}>"))
            .await;
        let text = harness.expect_code(550).await;
        assert!(
            text.starts_with("550 5.7.1 "),
            "必须明确 5.7.1（域未生效），实际: {text}"
        );
        assert!(
            text.contains(status.as_str()),
            "应答要带上未生效状态便于运维排查: {text}"
        );
        harness.quit().await;
        assert_eq!(fixture.metrics().rejected_domain_pending, 1, "指标必须记录");
        assert!(fixture.new_files("alice").is_empty(), "pending 域不得收信");
    }
}

#[tokio::test]
async fn active_domain_rcpt_delivers_to_owner_inbox() {
    let domains = Arc::new(MemoryDomains::new([(
        CUSTOM,
        record("alice", DomainStatus::Active),
    )]));
    let fixture = fixture_with_domains(domains, vec![alice_with_active_domain()]);
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;

    harness.send_line("MAIL FROM:<sender@example.org>").await;
    harness.expect_code(250).await;
    harness
        .send_line(&format!("RCPT TO:<alice@{CUSTOM}>"))
        .await;
    let text = harness.expect_code(250).await;
    assert!(text.starts_with("250 2.1.5 "), "RCPT 应答: {text}");
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness
        .send(b"From: sender@example.org\r\nTo: alice@custom.example\r\nSubject: byod\r\n\r\nbody\r\n")
        .await;
    harness.send(b".\r\n").await;
    let text = harness.expect_code(250).await;
    assert!(text.starts_with("250 2.0.0 "), "DATA 应答: {text}");
    harness.quit().await;

    let (_path, bytes) = fixture.only_message("alice");
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains("To: alice@custom.example"),
        "原始收件地址必须保留:\n{text}"
    );
    assert!(
        text.contains("Return-Path: <sender@example.org>"),
        "本地投递必须写 Return-Path:\n{text}"
    );
    assert_eq!(fixture.metrics().local_delivered, 1);
}

#[tokio::test]
async fn active_domain_other_local_part_is_550_no_such_user() {
    let domains = Arc::new(MemoryDomains::new([(
        CUSTOM,
        record("alice", DomainStatus::Active),
    )]));
    let fixture = fixture_with_domains(domains, vec![alice_with_active_domain()]);
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    harness.expect_code(250).await;
    harness.send_line(&format!("RCPT TO:<bob@{CUSTOM}>")).await;
    let text = harness.expect_code(550).await;
    assert!(
        text.starts_with("550 5.1.1 "),
        "一个自有域只开通归属账号一个地址，实际: {text}"
    );
    harness.quit().await;
    assert_eq!(fixture.metrics().rejected_unknown_recipient, 1);
}

#[tokio::test]
async fn active_domain_with_missing_owner_account_is_550_no_such_user() {
    let domains = Arc::new(MemoryDomains::new([(
        CUSTOM,
        record("ghost", DomainStatus::Active),
    )]));
    // ghost 不是有效账号（账号已删但域名行残留）：必须 550，不能收下再退信。
    let fixture = fixture_with_domains(domains, vec![alice_with_active_domain()]);
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    harness.expect_code(250).await;
    harness
        .send_line(&format!("RCPT TO:<ghost@{CUSTOM}>"))
        .await;
    let text = harness.expect_code(550).await;
    assert!(text.starts_with("550 5.1.1 "), "实际: {text}");
    harness.quit().await;
}

#[tokio::test]
async fn foreign_domain_without_byod_record_stays_relay_denied() {
    let domains = Arc::new(MemoryDomains::new([(
        CUSTOM,
        record("alice", DomainStatus::Active),
    )]));
    let fixture = fixture_with_domains(domains, vec![alice_with_active_domain()]);
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    harness.expect_code(250).await;
    harness
        .send_line("RCPT TO:<someone@elsewhere.example>")
        .await;
    let text = harness.expect_code(550).await;
    assert!(
        text.starts_with("550 5.7.1 ") && text.contains("Relay"),
        "非自有域必须仍是中继拒绝: {text}"
    );
    harness.quit().await;
    assert_eq!(fixture.metrics().rejected_relay, 1);
}

// ---------------------------------------------------------------------------
// 提交（MAIL FROM 授权）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn submission_allows_sender_on_own_active_domain() {
    let domains = Arc::new(MemoryDomains::new([(
        CUSTOM,
        record("alice", DomainStatus::Active),
    )]));
    let fixture = fixture_with_domains(domains, vec![alice_with_active_domain()]);
    let mut harness =
        Harness::start_with(&fixture, submissions_config(), rustmail_smtp::NoTlsUpgrader).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;

    harness
        .send_line(&format!("MAIL FROM:<alice@{CUSTOM}>"))
        .await;
    let text = harness.expect_code(250).await;
    assert!(text.starts_with("250 2.1.0 "), "自有域发件必须放行: {text}");
    harness.send_line("RCPT TO:<alice@example.com>").await;
    harness.expect_code(250).await;
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness
        .send(b"From: alice@custom.example\r\nTo: alice@example.com\r\nSubject: byod send\r\n\r\nbody\r\n")
        .await;
    harness.send(b".\r\n").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.0.0 "));
    harness.quit().await;
    assert_eq!(fixture.metrics().local_delivered, 1);
}

#[tokio::test]
async fn submission_denies_sender_on_pending_domain() {
    let domains = Arc::new(MemoryDomains::new([(
        CUSTOM_PENDING,
        record("alice", DomainStatus::PendingApproval),
    )]));
    // 未生效：UserRecord 不该带 byod sender（生产同样由 active 过滤）。
    let fixture = fixture_with_domains(domains, vec![alice_without_domain()]);
    let mut harness =
        Harness::start_with(&fixture, submissions_config(), rustmail_smtp::NoTlsUpgrader).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;
    harness
        .send_line(&format!("MAIL FROM:<alice@{CUSTOM_PENDING}>"))
        .await;
    let text = harness.expect_code(550).await;
    assert!(text.starts_with("550 5.7.1 "), "未生效域不得发信: {text}");
    harness.quit().await;
    assert_eq!(fixture.metrics().rejected_sender, 1);
}

#[tokio::test]
async fn submission_denies_other_users_active_domain() {
    let domains = Arc::new(MemoryDomains::new([
        (CUSTOM, record("alice", DomainStatus::Active)),
        (BOB_DOMAIN, record("bob", DomainStatus::Active)),
    ]));
    let fixture =
        fixture_with_domains(domains, vec![alice_with_active_domain(), bob_with_domain()]);
    let mut harness =
        Harness::start_with(&fixture, submissions_config(), rustmail_smtp::NoTlsUpgrader).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;
    // alice 试图用 bob 的自有域发信（该域虽然 active，但不属于 alice）。
    harness
        .send_line(&format!("MAIL FROM:<alice@{BOB_DOMAIN}>"))
        .await;
    let text = harness.expect_code(550).await;
    assert!(text.starts_with("550 5.7.1 "), "实际: {text}");
    harness.quit().await;
}

#[tokio::test]
async fn submission_pending_domain_rcpt_is_not_relayed() {
    // 已认证提交也不能把「未生效自有域」当外部域中继出去。
    let domains = Arc::new(MemoryDomains::new([(
        CUSTOM_PENDING,
        record("alice", DomainStatus::PendingVerify),
    )]));
    let fixture = fixture_with_domains(domains, vec![alice_without_domain()]);
    let mut harness =
        Harness::start_with(&fixture, submissions_config(), rustmail_smtp::NoTlsUpgrader).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;
    harness.send_line("MAIL FROM:<alice@example.com>").await;
    harness.expect_code(250).await;
    harness
        .send_line(&format!("RCPT TO:<alice@{CUSTOM_PENDING}>"))
        .await;
    let text = harness.expect_code(550).await;
    assert!(text.starts_with("550 5.7.1 "), "实际: {text}");
    harness.quit().await;
    assert!(
        fixture.queue_files().is_empty(),
        "未生效自有域不得进入出站队列"
    );
}

// ---------------------------------------------------------------------------
// 出站 DKIM：自有域独立密钥
// ---------------------------------------------------------------------------

/// 测试用动态密钥源：内存 map（模拟 `admin.db.user_domains` 的已生效密钥）。
struct MemoryByodKeys {
    keys: Mutex<HashMap<String, (String, String)>>,
    loads: Mutex<u32>,
}

impl MemoryByodKeys {
    fn new(domain: &str, selector: &str, pem: &str) -> Self {
        let mut map = HashMap::new();
        map.insert(domain.to_string(), (selector.to_string(), pem.to_string()));
        Self {
            keys: Mutex::new(map),
            loads: Mutex::new(0),
        }
    }

    fn loads(&self) -> u32 {
        *self.loads.lock().unwrap()
    }
}

impl ByodDkimKeys for MemoryByodKeys {
    fn load(&self, domain: &str) -> Result<Option<ByodDkimKey>, String> {
        *self.loads.lock().unwrap() += 1;
        Ok(self
            .keys
            .lock()
            .unwrap()
            .get(domain)
            .map(|(selector, pem)| ByodDkimKey {
                selector: selector.clone(),
                pem: pem.clone(),
            }))
    }
}

/// 自有域名的测试密钥（进程内生成一次，RSA 1024 仅测试用途）。
fn byod_key() -> &'static (String, String) {
    static KEY: OnceLock<(String, String)> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = PrivateKey::generate_rsa(1024).expect("生成测试 RSA 密钥");
        let pem = key.to_pkcs8_pem().expect("导出 PEM").to_string();
        let txt = key.dns_txt_record().expect("生成 DKIM DNS TXT");
        (pem, txt)
    })
}

#[tokio::test]
async fn outbound_message_on_own_domain_is_signed_with_its_own_key() {
    let resolver = Arc::new(MockResolver::new());
    resolver.set_txt(
        &format!("{BYOD_SELECTOR}._domainkey.{CUSTOM}"),
        &byod_key().1,
    );

    let keys = Arc::new(MemoryByodKeys::new(CUSTOM, BYOD_SELECTOR, &byod_key().0));
    let mailauth = MailAuth::open(
        MailAuthSettings {
            enabled: true,
            dkim_keys: Vec::new(),
            ..MailAuthSettings::default()
        },
        resolver.clone(),
    )
    .expect("构造 MailAuth")
    .with_dynamic_keys(keys.clone());

    let domains = Arc::new(MemoryDomains::new([(
        CUSTOM,
        record("alice", DomainStatus::Active),
    )]));
    let fixture = Fixture::new(
        FixtureOptions {
            mailauth: Some(Arc::new(mailauth)),
            domains: Some(domains),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new(vec![alice_with_active_domain()])),
    );
    let mut harness =
        Harness::start_with(&fixture, submissions_config(), rustmail_smtp::NoTlsUpgrader).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;

    let body = format!(
        "From: Alice <alice@{CUSTOM}>\r\nTo: bob@example.org\r\nSubject: byod signed\r\n\
         Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <byod@{CUSTOM}>\r\n\r\nbody\r\n"
    );
    harness
        .send_line(&format!("MAIL FROM:<alice@{CUSTOM}>"))
        .await;
    harness.expect_code(250).await;
    harness.send_line("RCPT TO:<bob@example.org>").await;
    harness.expect_code(250).await;
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness.send(body.as_bytes()).await;
    harness.send(b".\r\n").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.0.0 "));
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
    assert!(
        text.contains(&format!("d={CUSTOM}")) && text.contains(&format!("s={BYOD_SELECTOR}")),
        "必须用该域自己的密钥签名（d=自有域）:\n{text}"
    );
    assert_eq!(fixture.metrics().signed_outbound, 1);
    assert_eq!(keys.loads(), 1, "每封邮件最多读一次密钥（有缓存）");

    let results = DkimVerifier::new(resolver.as_ref()).verify(&queued).await;
    assert_eq!(results.len(), 1);
    assert!(
        results[0].is_pass(),
        "自有域签名必须能用其公钥验证通过: {results:?}"
    );
}

#[tokio::test]
async fn outbound_message_without_dynamic_key_stays_unsigned() {
    let resolver = Arc::new(MockResolver::new());
    // 密钥源里没有这个域（模拟：域被删除 / 账号未生效）。
    let keys = Arc::new(MemoryByodKeys::new(
        "other.example",
        BYOD_SELECTOR,
        &byod_key().0,
    ));
    let mailauth = MailAuth::open(
        MailAuthSettings {
            enabled: true,
            dkim_keys: Vec::new(),
            ..MailAuthSettings::default()
        },
        resolver.clone(),
    )
    .expect("构造 MailAuth")
    .with_dynamic_keys(keys);
    let fixture = Fixture::new(
        FixtureOptions {
            mailauth: Some(Arc::new(mailauth)),
            domains: Some(Arc::new(MemoryDomains::new([(
                CUSTOM,
                record("alice", DomainStatus::Active),
            )]))),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new(vec![alice_with_active_domain()])),
    );
    let mut harness =
        Harness::start_with(&fixture, submissions_config(), rustmail_smtp::NoTlsUpgrader).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;
    harness
        .send_line(&format!("MAIL FROM:<alice@{CUSTOM}>"))
        .await;
    harness.expect_code(250).await;
    harness.send_line("RCPT TO:<bob@example.org>").await;
    harness.expect_code(250).await;
    harness.send_line("DATA").await;
    harness.expect_code(354).await;
    harness
        .send(
            format!(
                "From: Alice <alice@{CUSTOM}>\r\nTo: bob@example.org\r\nSubject: unsigned\r\n\
                 Date: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <x@{CUSTOM}>\r\n\r\nbody\r\n"
            )
            .as_bytes(),
        )
        .await;
    harness.send(b".\r\n").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.0.0 "));
    harness.quit().await;

    let eml = fixture
        .queue_files()
        .into_iter()
        .find(|path| path.extension().is_some_and(|ext| ext == "eml"))
        .expect("外部收件人必须进入出站队列");
    let queued = std::fs::read(&eml).unwrap();
    let text = String::from_utf8_lossy(&queued);
    assert!(
        !text.contains("DKIM-Signature:"),
        "没有密钥时不得签名，但邮件必须照常发出:\n{text}"
    );
    assert_eq!(fixture.metrics().signed_outbound, 0);
}

#[tokio::test]
async fn byod_disabled_keeps_legacy_routing_behaviour() {
    // 不注入 DomainLookup（`[byod] enabled = false` 的装配形态）。
    let fixture = Fixture::new(
        FixtureOptions::default(),
        Arc::new(MemoryUsers::new(vec![alice_with_active_domain()])),
    );
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    harness.expect_code(250).await;
    harness
        .send_line(&format!("RCPT TO:<alice@{CUSTOM}>"))
        .await;
    let text = harness.expect_code(550).await;
    assert!(
        text.starts_with("550 5.7.1 ") && text.contains("Relay"),
        "关闭 BYOD 时自有域按普通外部域处理: {text}"
    );
    harness.quit().await;
    assert_eq!(fixture.metrics().rejected_domain_pending, 0);
}
