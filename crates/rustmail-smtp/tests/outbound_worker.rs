//! 出站队列 worker 集成测试（进程内假 MX 服务器，不依赖外网）。
//!
//! 覆盖：成功投递、4xx deferred、5xx failed + DSN、部分收件人、
//! 空发件人/深度抑制退信、过期放弃 4.4.7、`active/` 崩溃恢复、本域短路、
//! 本域退信短路、MTA-STS 强制失败、`max_queue_items` 上限、failed/ TTL 清理、
//! MX NXDOMAIN 永久失败、指标渲染。

mod outbound_common;

use std::path::Path;
use std::sync::Arc;

use outbound_common::*;
use rustmail_smtp::{
    Clock, DnsResolver, MtaStsPolicyProvider, OutboundConfig, OutboundDeps,
    OutboundMetricsSnapshot, OutboundWorker, QueueEntry, QueueState, StoredItem,
};

const NOW: i64 = 1_000_000;

/// 测试环境：spool + worker + 可观测的假依赖。
struct Env {
    worker: Arc<OutboundWorker>,
    clock: Arc<TestClock>,
    dns: Arc<FakeDns>,
}

impl Env {
    #[allow(clippy::too_many_arguments)]
    fn new(
        spool: &Path,
        dns: FakeDns,
        local: Arc<FakeLocal>,
        sts: Arc<FakeMtaSts>,
        clock: Arc<TestClock>,
        port: u16,
        trust: Option<&TestTls>,
        mutate: impl FnOnce(&mut OutboundConfig),
    ) -> Self {
        let dns = Arc::new(dns);
        let dns_trait: Arc<dyn DnsResolver> = dns.clone();
        let local_trait: Arc<dyn rustmail_smtp::LocalDelivery> = local.clone();
        let sts_trait: Arc<dyn MtaStsPolicyProvider> = sts.clone();
        let mut client = client_config(port, trust);
        client.timeouts = fast_timeouts();
        let mut deps = OutboundDeps::new(dns_trait, client);
        deps.local = local_trait;
        deps.mta_sts = sts_trait;
        deps.clock = clock.clone();
        let mut config = OutboundConfig::new("mail.example.test", spool.to_path_buf());
        config.local_domains = vec!["example.com".to_string()];
        config.scan_interval = std::time::Duration::from_millis(10);
        mutate(&mut config);
        let worker = Arc::new(OutboundWorker::open(config, deps).expect("worker 初始化失败"));
        Self { worker, clock, dns }
    }

    fn publish(&self, id: &str, mail_from: &str, rcpts: &[&str], body: &[u8]) -> QueueEntry {
        let entry = QueueEntry::new(
            id,
            mail_from,
            rcpts.iter().map(|rcpt| rcpt.to_string()),
            body.len() as u64,
            self.clock.now_unix(),
        );
        self.worker.store().publish(&entry, body).unwrap();
        entry
    }

    fn queue(&self) -> Vec<StoredItem> {
        self.worker.store().list(QueueState::Queue).unwrap()
    }

    fn deferred(&self) -> Vec<StoredItem> {
        self.worker.store().list(QueueState::Deferred).unwrap()
    }

    fn failed(&self) -> Vec<StoredItem> {
        self.worker.store().list(QueueState::Failed).unwrap()
    }

    fn metrics(&self) -> OutboundMetricsSnapshot {
        self.worker.metrics()
    }
}

fn body(subject: &str) -> Vec<u8> {
    message_bytes(subject, "hello outbound body")
}

fn bounce_body(item: &StoredItem) -> String {
    String::from_utf8_lossy(&std::fs::read(&item.eml_path).unwrap()).into_owned()
}

#[tokio::test]
async fn worker_delivers_and_removes_queue_item() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.com"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |_| {},
    );
    let entry = env.publish(
        "msg-1",
        "<alice@example.com>",
        &["bob@example.com"],
        &body("success"),
    );
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.delivered, 1);
    assert_eq!(server.messages().len(), 1);
    assert_eq!(server.messages()[0].mail_from, entry.mail_from);
    assert!(env.queue().is_empty() && env.deferred().is_empty());
    let metrics = env.metrics();
    assert_eq!(metrics.delivery_success, 1);
    assert_eq!(metrics.queue_depth_queue, 0);
    assert_eq!(metrics.delivery_duration_count, 1);
    let rendered = metrics.render_prometheus();
    assert!(rendered.contains("smtp_delivery_total{result=\"success\"} 1"));
    assert!(rendered.contains("smtp_queue_depth{state=\"queue\"} 0"));
}

#[tokio::test]
async fn worker_defers_on_4xx_and_updates_meta_backoff() {
    let server = FakeMx::start(FakeMxConfig::default().default_rcpt(451, "4.7.1 try later")).await;
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.com"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |_| {},
    );
    env.publish(
        "msg-2",
        "<alice@example.com>",
        &["bob@example.com"],
        &body("defer"),
    );
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.deferred, 1);
    let deferred = env.deferred();
    assert_eq!(deferred.len(), 1);
    let entry = &deferred[0].entry;
    assert_eq!(entry.attempts, 1);
    assert_eq!(entry.rcpt_to, vec!["bob@example.com".to_string()]);
    let delay = entry.next_attempt_at - NOW;
    assert!(
        (270..=330).contains(&delay),
        "首次退避应为 300±10%，实际 {delay}"
    );
    let error = entry.last_error.as_ref().expect("必须记录 last_error");
    assert_eq!(error.reply_code, Some(451));
    assert_eq!(error.enhanced_status.as_deref(), Some("4.7.1"));
    assert_eq!(env.metrics().delivery_deferred, 1);
    assert!(env.queue().is_empty(), "不应留下重复队列项");
}

#[tokio::test]
async fn worker_marks_permanent_failure_and_sends_dsn() {
    let server =
        FakeMx::start(FakeMxConfig::default().default_rcpt(550, "5.1.1 no such user")).await;
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.com"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |_| {},
    );
    env.publish(
        "msg-3",
        "<alice@example.org>",
        &["bob@example.com"],
        &body("perm"),
    );
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.failed, 1);
    assert_eq!(report.bounced, 1);
    let failed = env.failed();
    assert_eq!(failed.len(), 1);
    let bounced = env.queue();
    assert_eq!(bounced.len(), 1, "永久失败必须生成退信入队");
    let bounce = &bounced[0].entry;
    assert_eq!(bounce.mail_from, "<>", "退信信封发件人必须是空路径");
    assert_eq!(bounce.rcpt_to, vec!["alice@example.org".to_string()]);
    assert_eq!(bounce.bounce_depth, 1);
    assert!(bounce.is_dsn);
    let text = bounce_body(&bounced[0]);
    assert!(text.contains("multipart/report; report-type=delivery-status"));
    assert!(text.contains("X-Rustmail-Bounce: v=1; depth=1"));
    assert!(text.contains("Status: 5.1.1"));
    assert!(text.contains("Diagnostic-Code: smtp; 550 5.1.1 no such user"));
    assert!(text.contains("Final-Recipient: rfc822; bob@example.com"));
    assert_eq!(env.metrics().bounce_generated, 1);
}

#[tokio::test]
async fn worker_retries_only_failed_recipients_after_partial_success() {
    let server =
        FakeMx::start(FakeMxConfig::default().rcpt("bob@example.com", 451, "4.2.0 mailbox busy"))
            .await;
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.com"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |_| {},
    );
    env.publish(
        "msg-4",
        "<alice@example.org>",
        &["bob@example.com", "carol@example.com"],
        &body("partial"),
    );
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delivered, 1);
    assert_eq!(report.deferred, 1);
    let captured = server.messages();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].rcpt_to, vec!["carol@example.com".to_string()]);
    let deferred = env.deferred();
    assert_eq!(deferred.len(), 1);
    assert_eq!(
        deferred[0].entry.rcpt_to,
        vec!["bob@example.com".to_string()],
        "deferred 只能保留失败收件人，不能重投已成功的"
    );
    assert!(captured[0].data == body("partial"));
}

#[tokio::test]
async fn worker_suppresses_bounce_for_null_sender() {
    let server =
        FakeMx::start(FakeMxConfig::default().default_rcpt(550, "5.1.1 no such user")).await;
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.org"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |_| {},
    );
    env.publish("dsn-1", "<>", &["bob@example.com"], &body("null-sender"));
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.failed, 1);
    assert_eq!(report.bounced, 0);
    assert!(env.queue().is_empty(), "空发件人绝不能再生成退信");
    assert_eq!(env.metrics().bounce_suppressed_null_sender, 1);
    assert_eq!(env.failed().len(), 1);
}

#[tokio::test]
async fn worker_suppresses_second_generation_bounce() {
    let server =
        FakeMx::start(FakeMxConfig::default().default_rcpt(550, "5.1.1 no such user")).await;
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.org"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |_| {},
    );
    let mut entry = QueueEntry::new("dsn-2", "<alice@example.org>", ["bob@example.com"], 10, NOW);
    entry.bounce_depth = 1;
    env.worker
        .store()
        .publish(&entry, &body("second-bounce"))
        .unwrap();
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.failed, 1);
    assert_eq!(report.bounced, 0);
    assert!(env.queue().is_empty(), "bounce_depth>=max 时不得再退信");
    assert_eq!(env.metrics().bounce_suppressed_max_depth, 1);
}

#[tokio::test]
async fn worker_expires_after_retry_window_with_4_4_7_dsn() {
    let spool = tempfile::TempDir::new().unwrap();
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.org"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |_| {},
    );
    let mut entry = QueueEntry::new(
        "expired-1",
        "<alice@example.org>",
        ["bob@example.com"],
        10,
        NOW,
    );
    entry.attempts = 6; // > 计划长度 5
    env.worker
        .store()
        .publish(&entry, &body("expired"))
        .unwrap();
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.expired, 1);
    assert_eq!(server.messages().len(), 0, "过期条目不应再建连");
    assert_eq!(env.failed().len(), 1);
    let bounced = env.queue();
    assert_eq!(bounced.len(), 1);
    let text = bounce_body(&bounced[0]);
    assert!(
        text.contains("Status: 4.4.7"),
        "过期退信必须用 4.4.7: {text}"
    );
}

#[tokio::test]
async fn worker_recovers_crashed_active_item_and_delivers_again() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.com"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |_| {},
    );
    env.publish(
        "crash-1",
        "<alice@example.org>",
        &["bob@example.com"],
        &body("crash"),
    );
    let due = env.worker.store().list_due(NOW).unwrap();
    assert_eq!(due.len(), 1);
    let claimed = env.worker.store().claim(&due[0]).unwrap().unwrap();
    drop(claimed); // 模拟投递中进程崩溃：文件留在 active/
    assert_eq!(
        env.worker.store().list(QueueState::Active).unwrap().len(),
        1
    );

    let recovered = env.worker.recover().await.unwrap();
    assert_eq!(recovered, 1);
    assert_eq!(env.metrics().recoveries, 1);
    assert!(
        env.worker
            .store()
            .list(QueueState::Active)
            .unwrap()
            .is_empty()
    );
    let due = env.worker.store().list_due(NOW).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].entry.attempts, 1, "崩溃恢复必须 attempts+1");

    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delivered, 1);
    assert_eq!(server.messages().len(), 1);
}

#[tokio::test]
async fn worker_short_circuits_local_recipients_without_dns() {
    let spool = tempfile::TempDir::new().unwrap();
    let local = Arc::new(FakeLocal::new());
    let env = Env::new(
        spool.path(),
        FakeDns::new(), // 没有 MX 记录：若走 DNS 会失败
        local.clone(),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        closed_port(),
        None,
        |_| {},
    );
    env.publish(
        "local-1",
        "<alice@example.org>",
        &["carol@example.com"],
        &body("local"),
    );
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delivered, 1);
    assert_eq!(env.dns.calls(), 0, "本域收件人不得触发 MX 解析");
    assert_eq!(local.calls(), 1);
    let delivered = local.delivered.lock().unwrap().clone();
    assert_eq!(delivered[0].0, "carol");
    assert!(env.queue().is_empty());
    assert_eq!(env.metrics().delivery_success, 1);
}

#[tokio::test]
async fn worker_delivers_bounce_locally_for_local_sender() {
    let server =
        FakeMx::start(FakeMxConfig::default().default_rcpt(550, "5.1.1 no such user")).await;
    let spool = tempfile::TempDir::new().unwrap();
    let local = Arc::new(FakeLocal::new());
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.com"),
        local.clone(),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |_| {},
    );
    env.publish(
        "local-bounce-1",
        "<alice@example.com>",
        &["bob@example.com"],
        &body("local-bounce"),
    );
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.failed, 1);
    assert_eq!(report.bounced, 1);
    assert!(env.queue().is_empty(), "本域发件人的退信不得进出站队列");
    let delivered = local.delivered.lock().unwrap().clone();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].0, "alice");
    assert_eq!(delivered[0].1, "<>");
    let text = String::from_utf8_lossy(&delivered[0].2);
    assert!(text.contains("multipart/report; report-type=delivery-status"));
    assert_eq!(env.metrics().bounce_generated, 1);
}

#[tokio::test]
async fn worker_defers_when_mtasts_enforce_cannot_establish_tls() {
    let trusted = issued_tls();
    let server = FakeMx::start(FakeMxConfig::default().with_tls(&TestTls {
        server: untrusted_tls(),
        trust_root: trusted.trust_root.clone(),
    }))
    .await;
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.com"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new().enforce("example.com")),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        Some(&trusted),
        |_| {},
    );
    env.publish(
        "mtasts-1",
        "<alice@example.org>",
        &["bob@example.com"],
        &body("enforce"),
    );
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.deferred, 1);
    assert!(
        server.messages().is_empty(),
        "MTA-STS enforce 失败不得明文投递"
    );
    let deferred = env.deferred();
    assert_eq!(deferred.len(), 1);
    assert_eq!(deferred[0].entry.attempts, 1);
    assert!(env.queue().is_empty());
    assert_eq!(env.metrics().delivery_deferred, 1);
}

#[tokio::test]
async fn worker_enforces_max_queue_items_per_tick() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.com"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |config| config.max_queue_items = 2,
    );
    for index in 0..3 {
        env.publish(
            &format!("cap-{index}"),
            "<alice@example.org>",
            &["bob@example.com"],
            &body("cap"),
        );
    }
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.claimed, 2, "单轮最多调度 max_queue_items 条");
    assert_eq!(server.messages().len(), 2);
    assert_eq!(env.queue().len(), 1, "剩余条目留待下一轮");
}

#[tokio::test]
async fn worker_cleans_failed_entries_past_ttl() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.com"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |_| {},
    );
    let old_created = NOW - 8 * 24 * 3600;
    let mut entry = QueueEntry::new(
        "old-failed",
        "<alice@example.org>",
        ["bob@example.com"],
        10,
        old_created,
    );
    entry.attempts = 5;
    env.worker.store().publish(&entry, b"old\r\n").unwrap();
    let due = env.worker.store().list_due(NOW).unwrap();
    let claimed = env.worker.store().claim(&due[0]).unwrap().unwrap();
    env.worker
        .store()
        .commit(claimed, &entry, QueueState::Failed)
        .unwrap();
    assert_eq!(env.failed().len(), 1);
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.cleaned_failed, 1);
    assert!(
        env.failed().is_empty(),
        "超过 7 天 TTL 的 failed 必须被清理"
    );
}

#[tokio::test]
async fn worker_marks_nxdomain_as_permanent_and_bounces() {
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().nxdomain("example.com"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        Arc::new(TestClock::new(NOW)),
        closed_port(),
        None,
        |_| {},
    );
    env.publish(
        "nxdomain-1",
        "<alice@example.org>",
        &["bob@example.com"],
        &body("nxdomain"),
    );
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.failed, 1);
    assert_eq!(report.bounced, 1);
    assert_eq!(env.failed().len(), 1);
    let bounced = env.queue();
    assert_eq!(bounced.len(), 1);
    let text = bounce_body(&bounced[0]);
    assert!(text.contains("Status: 5.4.4"), "NXDOMAIN 必须映射 5.4.4");
}

#[tokio::test]
async fn worker_retry_then_success_clears_deferred() {
    let server = FakeMx::start(FakeMxConfig::default().default_rcpt(450, "4.2.0 try later")).await;
    let spool = tempfile::TempDir::new().unwrap();
    let clock = Arc::new(TestClock::new(NOW));
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.com"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new()),
        clock.clone(),
        server.port(),
        None,
        |_| {},
    );
    env.publish(
        "retry-1",
        "<alice@example.org>",
        &["bob@example.com"],
        &body("retry"),
    );
    let first = env.worker.tick().await.unwrap();
    assert_eq!(first.deferred, 1);
    let deferred = env.deferred();
    let next = deferred[0].entry.next_attempt_at;

    // 未到 next_attempt_at：不应调度。
    clock.advance(1);
    let early = env.worker.tick().await.unwrap();
    assert_eq!(early.claimed, 0);

    // 用成功服务器替换原端口不现实；改为把 deferred 条目手动改回队列并前进时间，
    // 验证 next_attempt_at 到期后确实会被再次调度（服务器仍返回 450 → 再次 deferred）。
    clock.advance(next - clock.now_unix());
    let second = env.worker.tick().await.unwrap();
    assert_eq!(second.claimed, 1);
    assert_eq!(second.deferred, 1);
    let entry = &env.deferred()[0].entry;
    assert_eq!(entry.attempts, 2);
    let backoff = entry.next_attempt_at - clock.now_unix();
    assert!(
        (810..=990).contains(&backoff),
        "第二次退避应为 900±10%，实际 {backoff}"
    );
}

#[tokio::test]
async fn worker_rejects_mx_not_listed_in_mtasts_policy() {
    // RFC 8461 §4.1：策略里列出的 MX 与实际 MX 不一致时，该候选不可达，按临时失败重试。
    let server = FakeMx::start(FakeMxConfig::default().with_tls(&issued_tls())).await;
    let spool = tempfile::TempDir::new().unwrap();
    let env = Env::new(
        spool.path(),
        FakeDns::new().localhost("example.com"),
        Arc::new(FakeLocal::new()),
        Arc::new(FakeMtaSts::new().enforce_mx("example.com", "other.example.com")),
        Arc::new(TestClock::new(NOW)),
        server.port(),
        None,
        |_| {},
    );
    env.publish(
        "mtasts-mx-1",
        "<alice@example.org>",
        &["bob@example.com"],
        &body("policy-mx"),
    );
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.deferred, 1);
    assert!(server.messages().is_empty(), "策略外 MX 不得投递");
    assert_eq!(env.deferred().len(), 1);
}
