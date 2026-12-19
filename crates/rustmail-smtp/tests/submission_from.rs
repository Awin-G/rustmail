//! 认证提交会话 `From` 头归属校验（安全审计 M-9）的协议级测试。
//!
//! 全部走 `serve_connection` + 裸字节断言（`AGENTS.md` §5.2），覆盖：
//!
//! - 认证用户发本域非本账号 `From` → `550 5.7.1`，不本地投递、不入队、不污染会话；
//! - 主地址 / 多域同账号 / 别名 / 附加登录名 / 自有域 active 地址放行；
//! - 自有域其它 local-part、其它账号的自有域、未生效自有域拒绝；
//! - 外部域 From 不拦截；
//! - 缺失 / 多 From 头 / 多地址 / group / 畸形 From → `550 5.6.0`；
//! - 未认证 25 入站行为不变（`From: ceo@example.com` 照收）；
//! - 拒绝日志事件（`submission_from_denied` / `submission_from_invalid`）字段由
//!   `delivery::handler::tests` 的单元测试断言。

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use common::*;
use rustmail_smtp::{DomainRecord, DomainStatus, LookupError, UserLookup, UserRecord};

const CUSTOM: &str = "custom.example";
const BOB_DOMAIN: &str = "bob.example";
const PENDING_DOMAIN: &str = "pending.example";

fn alice_with_senders() -> UserRecord {
    UserRecord::new("alice")
        .with_sender("alice@example.com")
        .with_sender("sales@mail.example.com")
}

fn alice_with_byod() -> UserRecord {
    UserRecord::new("alice").with_byod_sender(format!("alice@{CUSTOM}"))
}

fn bob_record() -> UserRecord {
    UserRecord::new("bob")
}

fn bob_with_byod() -> UserRecord {
    UserRecord::new("bob").with_byod_sender(format!("bob@{BOB_DOMAIN}"))
}

/// 走完 `MAIL`/`RCPT`/`DATA`，返回 `DATA` 结束时的应答（不假定一定是 250）。
async fn send_transaction(
    harness: &mut Harness,
    mail_from: &str,
    rcpt_to: &str,
    body: &str,
) -> (u16, String) {
    harness.send_line(&format!("MAIL FROM:<{mail_from}>")).await;
    assert!(
        harness.expect_code(250).await.starts_with("250 2.1.0"),
        "MAIL FROM 必须 250"
    );
    harness.send_line(&format!("RCPT TO:<{rcpt_to}>")).await;
    assert!(
        harness.expect_code(250).await.starts_with("250 2.1.5"),
        "RCPT TO 必须 250"
    );
    harness.send_line("DATA").await;
    assert!(
        harness.expect_code(354).await.starts_with("354 "),
        "DATA 必须 354"
    );
    harness.send(body.as_bytes()).await;
    harness.send(b".\r\n").await;
    harness.reply_text().await
}

async fn authenticated_submission(fixture: &Fixture) -> Harness {
    let mut harness = Harness::start(fixture, submissions_config()).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;
    harness
}

fn byod_fixture(domains: Arc<MemoryDomains>, users: Vec<UserRecord>) -> Fixture {
    Fixture::new(
        FixtureOptions {
            domains: Some(domains),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new(users)),
    )
}

/// `spool/tmp/` 下残留的未投递/未入队文件（M-9 拒绝路径必须清干净）。
fn spool_tmp_files(fixture: &Fixture) -> Vec<std::path::PathBuf> {
    match std::fs::read_dir(fixture.dir.path().join("spool/tmp")) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| path.is_file())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// 测试用账号后端：在 `records` 之外支持别名 / 附加登录名映射回主账号。
///
/// 生产 [`Accounts::lookup`] 会把附加登录名、别名、catch-all 都解析回主账号的
/// [`UserRecord`]；这里用最小实现模拟同一种可观察行为。
struct AliasUsers {
    records: HashMap<String, UserRecord>,
    aliases: HashMap<String, String>,
}

impl AliasUsers {
    fn new(
        records: impl IntoIterator<Item = UserRecord>,
        aliases: impl IntoIterator<Item = (&'static str, &'static str)>,
    ) -> Self {
        Self {
            records: records
                .into_iter()
                .map(|record| (record.user.to_ascii_lowercase(), record))
                .collect(),
            aliases: aliases
                .into_iter()
                .map(|(alias, primary)| (alias.to_ascii_lowercase(), primary.to_ascii_lowercase()))
                .collect(),
        }
    }
}

impl UserLookup for AliasUsers {
    fn lookup(&self, local_part: &str) -> Result<Option<UserRecord>, LookupError> {
        let local = local_part.to_ascii_lowercase();
        let primary = self
            .aliases
            .get(&local)
            .map(String::as_str)
            .unwrap_or(local.as_str());
        Ok(self.records.get(primary).cloned())
    }
}

fn lookup_fixture(aliases: impl IntoIterator<Item = (&'static str, &'static str)>) -> Fixture {
    let users = AliasUsers::new([UserRecord::new("alice"), UserRecord::new("bob")], aliases);
    let lookup: Arc<dyn UserLookup> = Arc::new(users);
    Fixture::with_lookup(FixtureOptions::default(), lookup)
}

// ---------------------------------------------------------------------------
// 拒绝：本域非本账号
// ---------------------------------------------------------------------------

#[tokio::test]
async fn submission_from_other_account_is_rejected_without_delivery_and_session_stays_usable() {
    let fixture = Fixture::with_users([alice_with_senders(), bob_record()]);
    let mut harness = authenticated_submission(&fixture).await;

    let (code, text) = send_transaction(
        &mut harness,
        "alice@example.com",
        "bob@example.com",
        "From: ceo@example.com\r\nTo: bob@example.com\r\nSubject: spoof\r\n\r\nspoofed\r\n",
    )
    .await;
    assert_eq!(code, 550, "本域非本账号 From 必须拒绝: {text}");
    assert!(
        text.starts_with("550 5.7.1 "),
        "From 归属拒绝必须是 550 5.7.1: {text}"
    );
    assert!(!text.contains("spoofed"), "应答不得回显邮件内容: {text}");
    assert!(fixture.new_files("bob").is_empty(), "被拒邮件不得本地投递");
    assert!(fixture.queue_files().is_empty(), "被拒邮件不得入队");
    assert!(
        spool_tmp_files(&fixture).is_empty(),
        "被拒邮件的 spool 临时文件必须删除"
    );
    assert_eq!(fixture.metrics().local_delivered, 0);
    assert_eq!(fixture.metrics().messages, 0);

    // 同一条连接、同一个已认证会话继续发合法 From：必须正常投递（会话未毒化）。
    let (code, text) = send_transaction(
        &mut harness,
        "alice@example.com",
        "bob@example.com",
        "From: Alice <alice@example.com>\r\nTo: bob@example.com\r\nSubject: ok\r\n\r\nok\r\n",
    )
    .await;
    assert_eq!(code, 250, "拒绝后会话必须仍可投递合法邮件: {text}");
    assert!(text.starts_with("250 2.0.0"), "{text}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("bob");
    let stored = String::from_utf8(bytes).unwrap();
    assert!(stored.contains("Subject: ok"), "{stored}");
    assert!(!stored.contains("spoofed"), "被拒内容不得落盘: {stored}");
    assert_eq!(fixture.metrics().local_delivered, 1);
    assert_eq!(fixture.metrics().messages, 1);
}

// ---------------------------------------------------------------------------
// 放行：主地址 / 多域 / 别名 / 登录名
// ---------------------------------------------------------------------------

#[tokio::test]
async fn submission_from_primary_address_is_delivered_locally() {
    let fixture = Fixture::with_users([UserRecord::new("alice"), bob_record()]);
    let mut harness = authenticated_submission(&fixture).await;

    let (code, text) = send_transaction(
        &mut harness,
        "alice@example.com",
        "bob@example.com",
        "From: alice@example.com\r\nTo: bob@example.com\r\nSubject: primary\r\n\r\nhi\r\n",
    )
    .await;
    assert_eq!(code, 250, "主地址 From 必须放行: {text}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("bob");
    let stored = String::from_utf8(bytes).unwrap();
    assert!(stored.contains("Return-Path: <alice@example.com>\r\n"));
    assert_eq!(fixture.metrics().local_delivered, 1);
}

#[tokio::test]
async fn submission_from_other_local_domain_of_same_account_is_allowed() {
    // 多域同一账号（D18/D19）：alice@mail.example.com 也是 alice。
    let fixture = Fixture::with_users([UserRecord::new("alice"), bob_record()]);
    let mut harness = authenticated_submission(&fixture).await;

    let (code, text) = send_transaction(
        &mut harness,
        "alice@example.com",
        "bob@example.com",
        "From: alice@mail.example.com\r\nTo: bob@example.com\r\nSubject: multidomain\r\n\r\nhi\r\n",
    )
    .await;
    assert_eq!(code, 250, "多域同账号 From 必须放行: {text}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("bob");
    let stored = String::from_utf8(bytes).unwrap();
    assert!(stored.contains("From: alice@mail.example.com\r\n"));
    assert_eq!(fixture.metrics().local_delivered, 1);
}

#[tokio::test]
async fn submission_local_alias_resolving_to_account_is_allowed() {
    // 账号记录里没有 sales（senders 为空），只能靠 lookup("sales") → alice 放行。
    let fixture = lookup_fixture([("sales", "alice")]);
    let mut harness = authenticated_submission(&fixture).await;

    let (code, text) = send_transaction(
        &mut harness,
        "alice@example.com",
        "bob@example.com",
        "From: sales@mail.example.com\r\nTo: bob@example.com\r\nSubject: alias\r\n\r\nhi\r\n",
    )
    .await;
    assert_eq!(code, 250, "别名→主账号的 From 必须放行: {text}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("bob");
    let stored = String::from_utf8(bytes).unwrap();
    assert!(stored.contains("From: sales@mail.example.com\r\n"));
    assert_eq!(fixture.metrics().local_delivered, 1);
}

#[tokio::test]
async fn submission_login_name_resolving_to_account_is_allowed() {
    // 附加登录名 alice-alt 解析回主账号 alice（与消费端同一 lookup 语义）。
    let fixture = lookup_fixture([("alice-alt", "alice")]);
    let mut harness = authenticated_submission(&fixture).await;

    let (code, text) = send_transaction(
        &mut harness,
        "alice@example.com",
        "bob@example.com",
        "From: alice-alt@example.com\r\nTo: bob@example.com\r\nSubject: login\r\n\r\nhi\r\n",
    )
    .await;
    assert_eq!(code, 250, "附加登录名 From 必须放行: {text}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("bob");
    let stored = String::from_utf8(bytes).unwrap();
    assert!(stored.contains("From: alice-alt@example.com\r\n"));
    assert_eq!(fixture.metrics().local_delivered, 1);
}

// ---------------------------------------------------------------------------
// 自有域名（BYOD）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn submission_from_own_active_byod_address_is_allowed() {
    let fixture = byod_fixture(
        Arc::new(MemoryDomains::active("alice", CUSTOM)),
        vec![alice_with_byod(), bob_record()],
    );
    let mut harness = authenticated_submission(&fixture).await;

    let (code, text) = send_transaction(
        &mut harness,
        "alice@example.com",
        "bob@example.com",
        "From: alice@custom.example\r\nTo: bob@example.com\r\nSubject: byod\r\n\r\nhi\r\n",
    )
    .await;
    assert_eq!(code, 250, "自有域 active 地址 From 必须放行: {text}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("bob");
    let stored = String::from_utf8(bytes).unwrap();
    assert!(stored.contains("From: alice@custom.example\r\n"));
    assert_eq!(fixture.metrics().local_delivered, 1);
}

#[tokio::test]
async fn submission_from_other_local_part_on_own_byod_domain_is_rejected() {
    let fixture = byod_fixture(
        Arc::new(MemoryDomains::active("alice", CUSTOM)),
        vec![alice_with_byod(), bob_record()],
    );
    let mut harness = authenticated_submission(&fixture).await;

    let (code, text) = send_transaction(
        &mut harness,
        "alice@example.com",
        "bob@example.com",
        "From: bob@custom.example\r\nTo: bob@example.com\r\nSubject: byod spoof\r\n\r\nhi\r\n",
    )
    .await;
    assert_eq!(code, 550, "自有域其它 local-part 必须拒绝: {text}");
    assert!(
        text.starts_with("550 5.7.1 "),
        "自有域归属拒绝必须是 550 5.7.1: {text}"
    );
    harness.quit().await;

    assert!(fixture.new_files("bob").is_empty());
    assert!(fixture.queue_files().is_empty());
    assert_eq!(fixture.metrics().local_delivered, 0);
}

#[tokio::test]
async fn submission_from_other_account_byod_domain_is_rejected() {
    // 同平台两个自有域：alice 不能借别名/主地址放行规则冒用 bob 的域。
    let domains = Arc::new(MemoryDomains::new([
        (
            CUSTOM,
            DomainRecord {
                user: "alice".to_string(),
                status: DomainStatus::Active,
            },
        ),
        (
            BOB_DOMAIN,
            DomainRecord {
                user: "bob".to_string(),
                status: DomainStatus::Active,
            },
        ),
    ]));
    let fixture = byod_fixture(domains, vec![alice_with_byod(), bob_with_byod()]);
    let mut harness = authenticated_submission(&fixture).await;

    let (code, text) = send_transaction(
        &mut harness,
        "alice@example.com",
        "bob@example.com",
        "From: alice@bob.example\r\nTo: bob@example.com\r\nSubject: other byod\r\n\r\nhi\r\n",
    )
    .await;
    assert_eq!(code, 550, "其它账号自有域必须拒绝: {text}");
    assert!(text.starts_with("550 5.7.1 "), "{text}");
    harness.quit().await;

    assert!(fixture.new_files("bob").is_empty());
    assert_eq!(fixture.metrics().local_delivered, 0);
}

#[tokio::test]
async fn submission_from_pending_byod_domain_is_rejected() {
    // 未生效的自有域同样视为平台域：即使域尚未 active 也不能被借来冒名。
    let domains = Arc::new(MemoryDomains::new([(
        PENDING_DOMAIN,
        DomainRecord {
            user: "alice".to_string(),
            status: DomainStatus::PendingApproval,
        },
    )]));
    let fixture = byod_fixture(domains, vec![UserRecord::new("alice"), bob_record()]);
    let mut harness = authenticated_submission(&fixture).await;

    let (code, text) = send_transaction(
        &mut harness,
        "alice@example.com",
        "bob@example.com",
        "From: alice@pending.example\r\nTo: bob@example.com\r\nSubject: pending byod\r\n\r\nhi\r\n",
    )
    .await;
    assert_eq!(code, 550, "未生效自有域 From 必须拒绝: {text}");
    assert!(text.starts_with("550 5.7.1 "), "{text}");
    harness.quit().await;

    assert!(fixture.new_files("bob").is_empty());
    assert_eq!(fixture.metrics().local_delivered, 0);
}

// ---------------------------------------------------------------------------
// 外部域不拦截
// ---------------------------------------------------------------------------

#[tokio::test]
async fn submission_from_external_domain_is_not_intercepted() {
    let fixture = Fixture::with_users([alice_with_senders(), bob_record()]);
    let mut harness = authenticated_submission(&fixture).await;

    let (code, text) = send_transaction(
        &mut harness,
        "alice@example.com",
        "bob@example.com",
        "From: news@external.org\r\nTo: bob@example.com\r\nSubject: external from\r\n\r\nhi\r\n",
    )
    .await;
    assert_eq!(code, 250, "外部域 From 不得被本项拦截: {text}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("bob");
    let stored = String::from_utf8(bytes).unwrap();
    assert!(stored.contains("From: news@external.org\r\n"));
    assert_eq!(fixture.metrics().local_delivered, 1);
}

// ---------------------------------------------------------------------------
// 缺失 / 重复 / 多地址 / group / 畸形 → 550 5.6.0
// ---------------------------------------------------------------------------

#[tokio::test]
async fn invalid_from_headers_are_rejected_with_550_5_6_0() {
    let fixture = Fixture::with_users([alice_with_senders(), bob_record()]);
    let mut harness = authenticated_submission(&fixture).await;

    let cases: [(&str, &str); 6] = [
        ("缺失 From", "Subject: no from\r\n\r\nbody\r\n"),
        (
            "多个 From 头",
            "From: alice@example.com\r\nFrom: ceo@example.com\r\nSubject: two\r\n\r\nbody\r\n",
        ),
        (
            "单 From 多地址",
            "From: attacker@evil.test, ceo@example.com\r\nSubject: multi\r\n\r\nbody\r\n",
        ),
        (
            "group 语法",
            "From: undisclosed-recipients:;\r\nSubject: group\r\n\r\nbody\r\n",
        ),
        (
            "畸形地址",
            "From: Not An Address\r\nSubject: bad\r\n\r\nbody\r\n",
        ),
        (
            "显示名含未引号 @",
            "From: alice@example.com <alice@example.com>\r\nSubject: ambiguous\r\n\r\nbody\r\n",
        ),
    ];
    for (name, body) in cases {
        let (code, text) =
            send_transaction(&mut harness, "alice@example.com", "bob@example.com", body).await;
        assert_eq!(code, 550, "{name} 必须拒绝: {text}");
        assert!(
            text.starts_with("550 5.6.0 "),
            "{name} 必须回 550 5.6.0（FromHeaderInvalid）: {text}"
        );
    }
    harness.quit().await;

    assert!(fixture.new_files("bob").is_empty(), "非法 From 不得投递");
    assert!(fixture.queue_files().is_empty(), "非法 From 不得入队");
    assert!(
        spool_tmp_files(&fixture).is_empty(),
        "非法 From 的 spool 临时文件必须删除"
    );
    assert_eq!(fixture.metrics().local_delivered, 0);
    assert_eq!(fixture.metrics().messages, 0);
}

// ---------------------------------------------------------------------------
// 未认证入站（25）行为不变
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unauthenticated_inbound_from_local_domain_is_still_accepted() {
    let fixture = Fixture::with_users([UserRecord::new("alice"), bob_record()]);
    let mut harness = Harness::start(&fixture, mta_config(1024 * 1024)).await;
    harness.ehlo().await;

    let (code, text) = send_transaction(
        &mut harness,
        "sender@example.org",
        "alice@example.com",
        "From: ceo@example.com\r\nTo: alice@example.com\r\nSubject: inbound\r\n\r\nhi\r\n",
    )
    .await;
    assert_eq!(code, 250, "未认证入站不得因 From 校验被拒: {text}");
    harness.quit().await;

    let (_, bytes) = fixture.only_message("alice");
    let stored = String::from_utf8(bytes).unwrap();
    assert!(
        stored.contains("From: ceo@example.com\r\n"),
        "入站邮件原文必须保留: {stored}"
    );
    assert_eq!(fixture.metrics().local_delivered, 1);
}
