//! [`super::dsn_delayed`]（延迟警告）的测试：判定、生成、worker 行为与元数据持久化。
//!
//! 全部进程内完成：假 DNS（MX → localhost）+ 关闭端口模拟“临时失败”，
//! 本域发件人走捕获式本域投递，不依赖外网。

use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::outbound::client::{ClientConfig, Timeouts};
use crate::outbound::config::{
    Clock, DEFAULT_DELAYED_NOTIFY_AFTER_SECS, DEFAULT_DELAYED_NOTIFY_MAX_PER_MESSAGE,
    LocalDelivery, LocalDeliveryError, OutboundConfig, OutboundDeps,
};
use crate::outbound::mx::{DnsError, DnsResolver, MxRecord};
use crate::outbound::queue::{FailureKind, QueueEntry, QueueError, QueueState, QueueStore};
use crate::outbound::{OutboundWorker, tls};

const NOW: i64 = 1_000_000;

fn message(subject: &str) -> Vec<u8> {
    format!(
        "From: <alice@example.com>\r\nTo: <bob@example.net>\r\nSubject: {subject}\r\n\
         Message-ID: <test@mail.example.test>\r\n\r\nhello {subject}\r\n"
    )
    .into_bytes()
}

fn original() -> QueueEntry {
    QueueEntry::new(
        "20261202T000000Z-0001-dead",
        "<alice@example.com>",
        ["bob@example.net"],
        4096,
        NOW,
    )
}

fn record(status: &str) -> BounceRecipient {
    BounceRecipient {
        final_recipient: "bob@example.net".to_string(),
        status: status.to_string(),
        diagnostic: "451 4.7.1 try later".to_string(),
        remote_mta: Some("mx.example.net".to_string()),
        original_recipient: None,
    }
}

// ---------------------------------------------------------------------------
// 判定与生成（纯逻辑）
// ---------------------------------------------------------------------------

#[test]
fn notice_due_requires_elapsed_threshold() {
    let mut entry = original();
    entry.first_failure_at = Some(NOW);
    assert!(!notice_due(&entry, NOW + 3_599, 3_600, 1), "未到阈值不发");
    assert!(notice_due(&entry, NOW + 3_600, 3_600, 1), "到阈值发一次");
    assert!(!notice_due(&entry, NOW + 10_000, 0, 1), "0 = 关闭");
    assert!(!notice_due(&entry, NOW + 10_000, 3_600, 0), "上限 0 = 关闭");
    entry.first_failure_at = None;
    assert!(
        !notice_due(&entry, NOW + 10_000, 3_600, 1),
        "没有首次失败时间不发"
    );
}

#[test]
fn notice_due_is_persisted_count_limited() {
    let mut entry = original();
    entry.first_failure_at = Some(NOW);
    entry.delayed_notified_at = Some(NOW + 3_600);
    entry.delayed_notified_count = 1;
    assert!(!notice_due(&entry, NOW + 10_000, 3_600, 1), "已发过不再发");
    // 上限 2 时允许再发一次（`delayed_notify_max_per_message` 可调）。
    assert!(notice_due(&entry, NOW + 10_000, 3_600, 2));
    entry.delayed_notified_count = 2;
    assert!(!notice_due(&entry, NOW + 10_000, 3_600, 2));
}

#[test]
fn notice_due_skips_dsn_and_null_sender() {
    let mut entry = original();
    entry.first_failure_at = Some(NOW);
    entry.is_dsn = true;
    assert!(
        !notice_due(&entry, NOW + 10_000, 3_600, 1),
        "DSN 自身不发警告"
    );
    entry.is_dsn = false;
    entry.mail_from = "<>".into();
    assert!(
        !notice_due(&entry, NOW + 10_000, 3_600, 1),
        "空反向路径不得回复"
    );
}

#[test]
fn headers_mark_dsn_detects_our_markers() {
    assert!(headers_mark_dsn(
        b"Subject: x\r\nX-Rustmail-DSN: delayed; original-id=a\r\n\r\nbody\r\n"
    ));
    assert!(headers_mark_dsn(
        b"Subject: x\r\nX-Rustmail-Bounce: v=1; depth=1\r\n\r\n"
    ));
    assert!(headers_mark_dsn(
        b"Content-Type: multipart/report; report-type=delivery-status; boundary=\"b\"\r\n\r\n"
    ));
    assert!(
        !headers_mark_dsn(b"Subject: x\r\nContent-Type: multipart/mixed\r\n\r\n"),
        "普通 multipart 不是 DSN"
    );
    // 头块之后的正文里出现同样字符串不算（只看头部区）。
    assert!(!headers_mark_dsn(
        b"Subject: x\r\n\r\nX-Rustmail-DSN: delayed\r\n"
    ));
}

#[test]
fn suppression_orders_null_sender_before_dsn() {
    let mut entry = original();
    entry.mail_from = "<>".into();
    entry.is_dsn = true;
    assert_eq!(
        suppression(&entry, b"").unwrap_err(),
        DelayedSuppressed::NullSender
    );
    let mut entry = original();
    entry.is_dsn = true;
    assert_eq!(
        suppression(&entry, b"").unwrap_err(),
        DelayedSuppressed::DsnOrigin
    );
    assert_eq!(
        suppression(&original(), b"X-Rustmail-DSN: delayed\r\n\r\n").unwrap_err(),
        DelayedSuppressed::DsnOrigin
    );
    assert_eq!(suppression(&original(), b"Subject: x\r\n\r\n"), Ok(()));
}

#[test]
fn normalize_status_keeps_4xx_and_falls_back() {
    assert_eq!(normalize_status("4.7.1"), "4.7.1");
    assert_eq!(normalize_status(" 4.4.1 "), "4.4.1");
    assert_eq!(normalize_status("5.1.1"), DEFAULT_DELAYED_STATUS);
    assert_eq!(normalize_status("4.4"), DEFAULT_DELAYED_STATUS);
    assert_eq!(normalize_status(""), DEFAULT_DELAYED_STATUS);
}

#[test]
fn delayed_recipients_use_last_smtp_status_and_orcpt() {
    let mut entry = original();
    entry.dsn_params = Some(crate::outbound::queue::DsnParams {
        ret: Some("HDRS".into()),
        envid: None,
        notify: vec!["DELAY".into()],
        orcpt: vec!["rfc822;bob@example.net".into()],
    });
    let failure = RecipientFailure {
        recipient: "bob@example.net".to_string(),
        code: 451,
        status: Some("4.7.1".into()),
        text: "try later".to_string(),
    };
    let records = delayed_recipients(&entry, &[failure], Some("mx.example.net"));
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].status, "4.7.1");
    assert_eq!(
        records[0].original_recipient.as_deref(),
        Some("rfc822;bob@example.net")
    );
    assert_eq!(records[0].remote_mta.as_deref(), Some("mx.example.net"));

    // 没有增强码时按应答码族取 4.0.0（RFC 3463）。
    let failure = RecipientFailure {
        recipient: "bob@example.net".to_string(),
        code: 451,
        status: None,
        text: "try later".to_string(),
    };
    let records = delayed_recipients(&original(), &[failure], None);
    assert_eq!(records[0].status, "4.0.0");
    assert!(
        records[0].original_recipient.is_none(),
        "无 ORCPT 不出现该字段"
    );
}

#[test]
fn generate_produces_delayed_dsn_with_required_fields() {
    let config = BounceConfig::new("mail.example.com");
    let mut entry = original();
    entry.dsn_params = Some(crate::outbound::queue::DsnParams {
        ret: None,
        envid: None,
        notify: Vec::new(),
        orcpt: vec!["rfc822;bob@example.net".into()],
    });
    let failure = RecipientFailure {
        recipient: "bob@example.net".to_string(),
        code: 451,
        status: Some("4.7.1".into()),
        text: "try later".to_string(),
    };
    let records = delayed_recipients(&entry, &[failure], Some("mx.example.net"));
    let notice = generate(
        &config,
        &entry,
        &records,
        b"From: alice@example.com\r\nSubject: hi\r\n\r\nbody\r\n",
        NOW,
    )
    .expect("应生成延迟通知");

    assert_eq!(notice.envelope_from, "<>", "信封发件人必须是空路径");
    assert_eq!(notice.recipient, "alice@example.com");
    assert_eq!(notice.original_id, entry.id);
    let text = String::from_utf8(notice.body.clone()).expect("DSN 必须是 ASCII/UTF-8");
    assert!(text.contains("multipart/report; report-type=delivery-status"));
    assert!(text.contains("Content-Type: message/delivery-status"));
    assert!(text.contains("Content-Type: text/rfc822-headers"));
    assert!(text.contains("Content-Type: text/plain; charset=utf-8"));
    assert!(text.contains("Reporting-MTA: dns; mail.example.com"));
    assert!(text.contains("Original-Recipient: rfc822;bob@example.net"));
    assert!(text.contains("Final-Recipient: rfc822; bob@example.net"));
    assert!(text.contains("Action: delayed"));
    assert!(!text.contains("Action: failed"));
    assert!(text.contains("Status: 4.7.1"));
    assert!(text.contains("Remote-MTA: dns; mx.example.net"));
    assert!(text.contains("Diagnostic-Code: smtp; 451 try later"));
    assert!(text.contains("Last-Attempt-Date: "));
    assert!(text.contains("X-Rustmail-DSN: delayed"));
    assert!(text.contains("Subject: Delayed Mail (Still Being Delivered)"));
    assert!(
        text.contains("Content-Type: text/rfc822-headers\r\n\r\nFrom: alice@example.com\r\n"),
        "必须回附原消息头部"
    );
    // 严格 CRLF：任何裸 LF 前面必须紧跟 CR。
    let bytes = notice.body.as_slice();
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == b'\n' {
            assert!(
                index > 0 && bytes[index - 1] == b'\r',
                "第 {index} 字节是裸 LF"
            );
        }
    }
    assert!(text.ends_with("--\r\n"));
}

#[test]
fn generate_requires_recipients_and_suppresses_dsn_origin() {
    let config = BounceConfig::new("mail.example.com");
    let mut dsn = original();
    dsn.is_dsn = true;
    assert_eq!(
        generate(&config, &dsn, &[record("4.7.1")], b"", NOW).unwrap_err(),
        DelayedSuppressed::DsnOrigin
    );
    assert_eq!(
        generate(&config, &original(), &[], b"", NOW).unwrap_err(),
        DelayedSuppressed::NoRecipients
    );
}

#[test]
fn notice_queue_entry_is_dsn_with_null_sender_and_no_bounce_depth() {
    let notice = DelayedNotice {
        recipient: "alice@example.org".to_string(),
        envelope_from: "<>".to_string(),
        original_id: "msg-1".to_string(),
        body: b"body\r\n".to_vec(),
    };
    let entry = notice.queue_entry("d1", NOW, 6);
    assert_eq!(entry.mail_from, "<>");
    assert!(entry.is_null_sender());
    assert!(entry.is_dsn, "delayed 通知自身也标记为 DSN（防环）");
    assert_eq!(entry.bounce_depth, 0, "delayed 不是退信，不推进退信深度链");
    assert_eq!(entry.rcpt_to, vec!["alice@example.org".to_string()]);
}

// ---------------------------------------------------------------------------
// worker 行为（真实 spool + 假 DNS + 关闭端口）
// ---------------------------------------------------------------------------

struct TestClock(AtomicI64);

impl TestClock {
    fn new(now: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(now)))
    }

    fn advance(&self, secs: i64) -> i64 {
        self.0.fetch_add(secs, Ordering::SeqCst) + secs
    }
}

impl Clock for TestClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// MX 指向 `localhost` → `127.0.0.1`；配合关闭端口得到“连接被拒 = 临时失败”。
struct RefusingDns;

#[async_trait::async_trait]
impl DnsResolver for RefusingDns {
    async fn lookup_mx(&self, _domain: &str) -> Result<Vec<MxRecord>, DnsError> {
        Ok(vec![MxRecord {
            preference: 10,
            host: "localhost".to_string(),
        }])
    }
    async fn lookup_ipv4(&self, _host: &str) -> Result<Vec<std::net::Ipv4Addr>, DnsError> {
        Ok(vec![std::net::Ipv4Addr::LOCALHOST])
    }
    async fn lookup_ipv6(&self, _host: &str) -> Result<Vec<std::net::Ipv6Addr>, DnsError> {
        Err(DnsError::NoRecords)
    }
}

/// 捕获式本域投递（`(user, envelope_from, body)`）。
#[derive(Default)]
struct CapturingLocal {
    delivered: Mutex<Vec<(String, String, Vec<u8>)>>,
}

impl CapturingLocal {
    fn bodies(&self) -> Vec<String> {
        self.delivered
            .lock()
            .unwrap()
            .iter()
            .map(|(_, _, body)| String::from_utf8_lossy(body).into_owned())
            .collect()
    }
}

impl LocalDelivery for CapturingLocal {
    fn deliver(
        &self,
        user: &str,
        envelope_from: &str,
        message_path: &Path,
        _size: u64,
    ) -> Result<(), LocalDeliveryError> {
        let body = std::fs::read(message_path)
            .map_err(|err| LocalDeliveryError::Temporary(err.to_string()))?;
        self.delivered
            .lock()
            .unwrap()
            .push((user.to_string(), envelope_from.to_string(), body));
        Ok(())
    }
}

fn fast_timeouts() -> Timeouts {
    Timeouts {
        connect: Duration::from_millis(500),
        greeting: Duration::from_millis(200),
        command: Duration::from_millis(500),
        data_accept: Duration::from_millis(500),
        data_block: Duration::from_millis(500),
        final_reply: Duration::from_millis(500),
        overall: Duration::from_secs(5),
    }
}

fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn test_tls() -> Arc<rustls::ClientConfig> {
    tls::client_config(tls::TlsTrust::Only(vec![
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .unwrap()
            .cert
            .der()
            .clone(),
    ]))
    .unwrap()
}

struct Env {
    worker: Arc<OutboundWorker>,
    local: Arc<CapturingLocal>,
    store: QueueStore,
}

impl Env {
    fn new(
        spool: &Path,
        clock: Arc<TestClock>,
        local: Arc<CapturingLocal>,
        mutate: impl FnOnce(&mut OutboundConfig),
    ) -> Self {
        let mut config = OutboundConfig::new("mail.example.test", spool.to_path_buf());
        config.local_domains = vec!["example.com".to_string()];
        config.scan_interval = Duration::from_millis(10);
        mutate(&mut config);
        let mut client = ClientConfig::new("mail.example.test", test_tls());
        client.port = closed_port();
        client.timeouts = fast_timeouts();
        let mut deps = OutboundDeps::new(Arc::new(RefusingDns), client);
        deps.clock = clock.clone();
        deps.local = local.clone();
        let worker = Arc::new(OutboundWorker::open(config, deps).expect("worker 初始化失败"));
        let store = worker.store().clone();
        Self {
            worker,
            local,
            store,
        }
    }

    fn publish(&self, entry: &QueueEntry) -> &Self {
        self.store
            .publish(entry, &message(&entry.id))
            .expect("发布队列项失败");
        self
    }

    fn deferred(&self) -> Vec<crate::outbound::queue::StoredItem> {
        self.store.list(QueueState::Deferred).unwrap()
    }

    fn in_state(&self, state: QueueState) -> Vec<String> {
        self.store
            .list(state)
            .unwrap()
            .into_iter()
            .filter_map(|item| {
                let body = std::fs::read_to_string(&item.eml_path).ok()?;
                (body.contains("X-Rustmail-DSN: delayed") && body.contains("Action: delayed"))
                    .then_some(body)
            })
            .collect()
    }

    /// `queue/`+`deferred/`+`failed/` 里所有 delayed 通知正文。
    fn delayed_everywhere(&self) -> Vec<String> {
        let mut all = self.in_state(QueueState::Queue);
        all.extend(self.in_state(QueueState::Deferred));
        all.extend(self.in_state(QueueState::Failed));
        all
    }

    fn local_delayed(&self) -> Vec<String> {
        self.local
            .bodies()
            .into_iter()
            .filter(|body| body.contains("X-Rustmail-DSN: delayed"))
            .collect()
    }

    fn metrics(&self) -> crate::outbound::OutboundMetricsSnapshot {
        self.worker.metrics()
    }
}

/// 一条“已 deferred 很久、本次仍会 4xx”的原消息。
fn overdue_entry(id: &str, mail_from: &str, rcpt: &str) -> QueueEntry {
    let mut entry = QueueEntry::new(id, mail_from, [rcpt], 128, NOW);
    entry.attempts = 2;
    entry.first_failure_at = Some(NOW - 20_000);
    entry.next_attempt_at = NOW;
    entry.last_error = Some(QueueError::with_reply(
        FailureKind::Deferred,
        451,
        Some("4.7.1".into()),
        "try later",
    ));
    entry
}

#[tokio::test]
async fn worker_does_not_notify_before_threshold() {
    let spool = tempfile::tempdir().unwrap();
    let clock = TestClock::new(NOW);
    let env = Env::new(
        spool.path(),
        clock,
        Arc::new(CapturingLocal::default()),
        |_| {},
    );
    env.publish(&QueueEntry::new(
        "fresh-1",
        "<alice@example.org>",
        ["bob@example.net"],
        128,
        NOW,
    ));
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.deferred, 1);
    assert_eq!(report.delayed, 0);
    let deferred = env.deferred();
    assert_eq!(deferred.len(), 1);
    assert_eq!(
        deferred[0].entry.first_failure_at,
        Some(NOW),
        "首次临时失败必须记录计时起点"
    );
    assert_eq!(deferred[0].entry.delayed_notified_at, None);
    assert_eq!(deferred[0].entry.delayed_notified_count, 0);
    assert!(env.delayed_everywhere().is_empty(), "未到阈值不得发通知");
    assert_eq!(env.metrics().dsn_delayed_generated, 0);
}

#[tokio::test]
async fn worker_notifies_once_when_threshold_reached_for_local_sender() {
    let spool = tempfile::tempdir().unwrap();
    let clock = TestClock::new(NOW);
    let local = Arc::new(CapturingLocal::default());
    let env = Env::new(spool.path(), clock, local.clone(), |_| {});
    env.publish(&overdue_entry(
        "overdue-1",
        "<alice@example.com>",
        "bob@example.net",
    ));
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.deferred, 1);
    assert_eq!(report.delayed, 1);
    let bodies = local.bodies();
    assert_eq!(bodies.len(), 1, "本域发件人的 delayed 通知直接本地投递");
    assert!(bodies[0].contains("Action: delayed"));
    // 连接被拒按 RFC 3463 §3.5 映射为 4.4.2（沿用本次失败的状态码，而不是 meta 里的旧值）。
    assert!(
        bodies[0].contains("Status: 4.4.2"),
        "Status 必须来自最后一次失败: {}",
        bodies[0]
    );
    assert_eq!(
        local.delivered.lock().unwrap()[0].1,
        "<>",
        "DSN 信封发件人必须是空路径"
    );
    let deferred = env.deferred();
    assert_eq!(deferred[0].entry.delayed_notified_at, Some(NOW));
    assert_eq!(deferred[0].entry.delayed_notified_count, 1);
    assert_eq!(env.metrics().dsn_delayed_generated, 1);
}

#[tokio::test]
async fn worker_enqueues_delayed_notification_with_marker_header() {
    let spool = tempfile::tempdir().unwrap();
    let clock = TestClock::new(NOW);
    let env = Env::new(
        spool.path(),
        clock,
        Arc::new(CapturingLocal::default()),
        |_| {},
    );
    env.publish(&overdue_entry(
        "overdue-2",
        "<alice@example.org>",
        "bob@example.net",
    ));
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delayed, 1);
    let notices = env.in_state(QueueState::Queue);
    assert_eq!(notices.len(), 1, "外部发件人的 delayed 通知入队");
    assert!(notices[0].contains("X-Rustmail-DSN: delayed"));
    assert!(notices[0].contains("Reporting-MTA: dns; mail.example.test"));
    assert!(notices[0].contains("Final-Recipient: rfc822; bob@example.net"));
    let queued = env.store.list(QueueState::Queue).unwrap();
    let notice = queued
        .iter()
        .find(|item| item.entry.is_dsn)
        .expect("delayed 通知队列项必须标记 is_dsn");
    assert_eq!(notice.entry.mail_from, "<>");
    assert_eq!(notice.entry.rcpt_to, vec!["alice@example.org".to_string()]);
    assert_eq!(notice.entry.bounce_depth, 0);
}

#[tokio::test]
async fn worker_does_not_repeat_delayed_notification() {
    let spool = tempfile::tempdir().unwrap();
    let clock = TestClock::new(NOW);
    let local = Arc::new(CapturingLocal::default());
    let env = Env::new(spool.path(), clock.clone(), local.clone(), |_| {});
    env.publish(&overdue_entry(
        "repeat-1",
        "<alice@example.com>",
        "bob@example.net",
    ));
    env.worker.tick().await.unwrap();
    assert_eq!(local.bodies().len(), 1);

    // 第二次仍 4xx：不再重复通知（计数已持久化在 meta）。
    let deferred = env.deferred();
    let next_attempt_at = deferred[0].entry.next_attempt_at;
    clock.advance(next_attempt_at - clock.now_unix());
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.deferred, 1);
    assert_eq!(report.delayed, 0);
    assert_eq!(local.bodies().len(), 1, "重复 deferral 不得重复通知");
    assert_eq!(
        env.deferred()[0].entry.delayed_notified_count,
        1,
        "计数不得被后续 deferral 改写"
    );
}

#[tokio::test]
async fn restart_after_notification_does_not_duplicate() {
    let spool = tempfile::tempdir().unwrap();
    let clock = TestClock::new(NOW);
    let local = Arc::new(CapturingLocal::default());
    {
        let env = Env::new(spool.path(), clock.clone(), local.clone(), |_| {});
        env.publish(&overdue_entry(
            "restart-1",
            "<alice@example.com>",
            "bob@example.net",
        ));
        env.worker.tick().await.unwrap();
        assert_eq!(local.bodies().len(), 1);
    }
    // “重启”：同一 spool 重新装配 worker，时间推进很远。
    clock.advance(100_000);
    let env = Env::new(spool.path(), clock.clone(), local.clone(), |_| {});
    env.worker.tick().await.unwrap();
    assert_eq!(local.bodies().len(), 1, "重启后凭 meta 里的时间戳不重复发");
    let deferred = env.deferred();
    assert_eq!(deferred[0].entry.delayed_notified_count, 1);
}

#[tokio::test]
async fn worker_skips_delayed_notification_for_dsn_origin() {
    let spool = tempfile::tempdir().unwrap();
    let clock = TestClock::new(NOW);
    let env = Env::new(
        spool.path(),
        clock,
        Arc::new(CapturingLocal::default()),
        |_| {},
    );
    // 空反向路径（本系统 DSN / 任何 NDN）。
    let mut null_sender = overdue_entry("dsn-null", "<>", "bob@example.net");
    null_sender.is_dsn = true;
    env.publish(&null_sender);
    // meta 标记为 DSN 的普通发件人消息（如转发的 NDN）。
    let mut dsn_meta = overdue_entry("dsn-meta", "<alice@example.org>", "bob@example.net");
    dsn_meta.is_dsn = true;
    env.publish(&dsn_meta);

    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.deferred, 2);
    assert_eq!(report.delayed, 0, "DSN 自身不得产生 delayed 通知");
    assert!(env.delayed_everywhere().is_empty());
    assert!(
        env.deferred()
            .iter()
            .all(|item| item.entry.delayed_notified_at.is_none()
                && item.entry.delayed_notified_count == 0)
    );
}

#[tokio::test]
async fn worker_skips_delayed_notification_when_headers_mark_dsn() {
    let spool = tempfile::tempdir().unwrap();
    let clock = TestClock::new(NOW);
    let env = Env::new(
        spool.path(),
        clock,
        Arc::new(CapturingLocal::default()),
        |_| {},
    );
    let mut entry = overdue_entry("dsn-header", "<alice@example.org>", "bob@example.net");
    entry.is_dsn = false;
    env.store
        .publish(
            &entry,
            b"X-Rustmail-DSN: delayed; original-id=old\r\nSubject: rebounced\r\n\r\nbody\r\n",
        )
        .unwrap();
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.deferred, 1);
    assert_eq!(report.delayed, 0);
    assert!(
        env.delayed_everywhere().is_empty(),
        "头里已有 DSN 标记不得再发"
    );
    assert_eq!(env.metrics().dsn_delayed_suppressed, 1);
    // 抑制发生在落 meta 之前：不标记已发，避免误吞真实通知。
    assert_eq!(env.deferred()[0].entry.delayed_notified_at, None);
}

#[tokio::test]
async fn delayed_notifications_are_per_message_bounded() {
    let spool = tempfile::tempdir().unwrap();
    let clock = TestClock::new(NOW);
    let local = Arc::new(CapturingLocal::default());
    let env = Env::new(spool.path(), clock.clone(), local.clone(), |config| {
        config.max_queue_items = 200;
    });
    for index in 0..100 {
        env.publish(&overdue_entry(
            &format!("batch-{index}"),
            "<alice@example.com>",
            "bob@example.net",
        ));
    }
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.claimed, 100);
    assert_eq!(report.deferred, 100);
    assert_eq!(report.delayed, 100);
    assert_eq!(
        local.bodies().len(),
        100,
        "100 条 deferred 各产生 1 条通知，不放大"
    );
    // 再跑一轮（推进到下次重试）：通知数不增长。
    let next = env
        .deferred()
        .iter()
        .map(|item| item.entry.next_attempt_at)
        .min()
        .unwrap();
    clock.advance(next - clock.now_unix());
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delayed, 0);
    assert_eq!(
        local.bodies().len(),
        100,
        "每封原邮件最多 1 条 delayed 通知"
    );
}

#[tokio::test]
async fn bounce_still_generated_after_delayed_notification() {
    let spool = tempfile::tempdir().unwrap();
    let clock = TestClock::new(NOW);
    let local = Arc::new(CapturingLocal::default());
    let env = Env::new(spool.path(), clock.clone(), local.clone(), |_| {});
    env.publish(&overdue_entry(
        "after-delay",
        "<alice@example.com>",
        "bob@example.net",
    ));
    env.worker.tick().await.unwrap();
    assert_eq!(env.local_delayed().len(), 1);

    // 模拟重试窗口耗尽：把 deferred 条目改成 attempts > 计划长度。
    let deferred = env.deferred();
    let claimed = env.store.claim(&deferred[0]).unwrap().unwrap();
    let mut entry = claimed.entry.clone();
    entry.attempts = 6;
    entry.next_attempt_at = clock.now_unix();
    env.store
        .commit(claimed, &entry, QueueState::Deferred)
        .unwrap();

    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.expired, 1);
    assert_eq!(report.bounced, 1, "delayed 之后仍必须能正常退信");
    let bodies = local.bodies();
    assert_eq!(bodies.len(), 2);
    let bounce = bodies
        .iter()
        .find(|body| body.contains("Action: failed"))
        .expect("必须生成最终失败退信");
    assert!(bounce.contains("Status: 4.4.7"), "过期放弃用 4.4.7");
    assert!(
        !bounce.contains("X-Rustmail-DSN: delayed"),
        "退信不是 delayed 通知"
    );
    assert_eq!(env.metrics().bounce_generated, 1);
}

#[tokio::test]
async fn zero_threshold_disables_delayed_notifications() {
    let spool = tempfile::tempdir().unwrap();
    let clock = TestClock::new(NOW);
    let local = Arc::new(CapturingLocal::default());
    let env = Env::new(spool.path(), clock, local.clone(), |config| {
        config.delayed_notify_after_secs = 0;
    });
    env.publish(&overdue_entry(
        "disabled-1",
        "<alice@example.com>",
        "bob@example.net",
    ));
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.deferred, 1);
    assert_eq!(report.delayed, 0);
    assert!(local.bodies().is_empty());
    assert_eq!(env.deferred()[0].entry.delayed_notified_at, None);
}

#[tokio::test]
async fn zero_max_per_message_disables_delayed_notifications() {
    let spool = tempfile::tempdir().unwrap();
    let clock = TestClock::new(NOW);
    let local = Arc::new(CapturingLocal::default());
    let env = Env::new(spool.path(), clock, local.clone(), |config| {
        config.delayed_notify_max_per_message = 0;
    });
    env.publish(&overdue_entry(
        "disabled-2",
        "<alice@example.com>",
        "bob@example.net",
    ));
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delayed, 0);
    assert!(local.bodies().is_empty());
}

#[test]
fn negative_delayed_threshold_is_rejected_at_open_time() {
    let mut config = OutboundConfig::new("mail.example.test", "/tmp/unused-spool");
    config.delayed_notify_after_secs = -1;
    assert!(
        matches!(
            config.validate(),
            Err(crate::outbound::OutboundError::Config(_))
        ),
        "负阈值必须被拒绝（0 才是关闭）"
    );
}

#[test]
fn config_defaults_expose_delayed_notification_settings() {
    let config = OutboundConfig::new("mail.example.test", "/tmp/unused-spool");
    assert_eq!(config.delayed_notify_after_secs, 14_400);
    assert_eq!(config.delayed_notify_max_per_message, 1);
    assert_eq!(DEFAULT_DELAYED_NOTIFY_AFTER_SECS, 14_400);
    assert_eq!(DEFAULT_DELAYED_NOTIFY_MAX_PER_MESSAGE, 1);
}
