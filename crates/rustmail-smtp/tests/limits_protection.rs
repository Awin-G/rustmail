//! 0.2.0 安全收口协议级测试：RCPT 探测限速（M-3）与 spool 磁盘上限（M-8）。
//!
//! 全部走 `serve_connection` + 裸字节断言（`AGENTS.md` §5.2），不直接调 handler 内部函数。

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use rustmail_smtp::UserRecord;
use tracing_subscriber::fmt::MakeWriter;

fn alice_record() -> UserRecord {
    UserRecord::new("alice")
        .with_sender("alice@example.com")
        .with_sender("sales@mail.example.com")
}

fn users() -> Vec<UserRecord> {
    vec![alice_record(), UserRecord::new("bob")]
}

// ---------------------------------------------------------------------------
// 日志捕获（JSON，与生产 `tracing_subscriber::fmt().json()` 同格式）
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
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

fn install_json_capture() -> (Arc<Mutex<Vec<u8>>>, tracing::subscriber::DefaultGuard) {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = CaptureWriter(Arc::clone(&buffer));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(writer)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (buffer, guard)
}

fn parsed_events(buffer: &Arc<Mutex<Vec<u8>>>) -> Vec<serde_json::Value> {
    let raw = String::from_utf8_lossy(&buffer.lock().unwrap()).into_owned();
    raw.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .collect()
}

fn rcpt_probe_events(events: &[serde_json::Value]) -> Vec<serde_json::Value> {
    events
        .iter()
        .filter(|event| event["fields"]["event"] == "rcpt_probe")
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// M-3：RCPT 未知收件人探测限速
// ---------------------------------------------------------------------------

/// 同一 IP 连续枚举未知本地收件人达到阈值后，窗口内该 IP 的**所有** RCPT 回
/// `450 4.7.1`（含真实收件人），其它 IP 不受影响；日志 `event=rcpt_probe`。
#[tokio::test]
async fn rcpt_probe_blocks_all_rcpt_after_threshold_for_that_ip_only() {
    let fixture = Fixture::new(
        FixtureOptions {
            rcpt_probe: Some((3, 60)),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new(users())),
    );
    let attacker: std::net::SocketAddr = "203.0.113.10:2525".parse().unwrap();
    let innocent: std::net::SocketAddr = "203.0.113.20:2525".parse().unwrap();

    let (buffer, guard) = install_json_capture();
    let mut harness = Harness::start_with_peer(&fixture, mta_config(1024 * 1024), attacker).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));

    // 阈值内：未知仍 550 5.1.1（不改变正常语义）。
    for index in 1..=3 {
        harness
            .send_line(&format!("RCPT TO:<ghost{index}@example.com>"))
            .await;
        let text = harness.expect_code(550).await;
        assert!(
            text.starts_with("550 5.1.1 "),
            "第 {index} 个未知收件人仍应 550 5.1.1: {text}"
        );
    }

    // 达到阈值后：真实收件人也回 450 4.7.1（该 IP 被临时限速）。
    harness.send_line("RCPT TO:<alice@example.com>").await;
    let limited = harness.expect_code(450).await;
    assert!(
        limited.starts_with("450 4.7.1 ") && limited.contains("Too many unknown recipients"),
        "超阈值后的 RCPT 必须 450 4.7.1: {limited}"
    );
    // 继续探测也直接 450（不再查后端、不再区分存在与否）。
    harness.send_line("RCPT TO:<ghost4@example.com>").await;
    let again = harness.expect_code(450).await;
    assert!(
        again.starts_with("450 4.7.1 "),
        "限速期内后续 RCPT 仍 450: {again}"
    );

    // 另一个 IP（共享同一服务）不受影响。
    let mut innocent_harness =
        Harness::start_with_peer(&fixture, mta_config(1024 * 1024), innocent).await;
    innocent_harness.ehlo().await;
    innocent_harness
        .send_line("MAIL FROM:<sender@example.org>")
        .await;
    assert!(
        innocent_harness
            .expect_code(250)
            .await
            .starts_with("250 2.1.0")
    );
    innocent_harness
        .send_line("RCPT TO:<alice@example.com>")
        .await;
    assert!(
        innocent_harness
            .expect_code(250)
            .await
            .starts_with("250 2.1.5"),
        "其它 IP 的 RCPT 必须不受影响"
    );
    innocent_harness.quit().await;
    harness.quit().await;

    drop(guard);
    let events = parsed_events(&buffer);
    let probes = rcpt_probe_events(&events);
    assert!(
        probes.len() >= 5,
        "应至少捕获 5 条 event=rcpt_probe（3 未知 + 2 限速）: {probes:?}"
    );
    assert!(
        probes
            .iter()
            .all(|event| event["fields"]["peer"] == "203.0.113.10"),
        "攻击者日志必须只带其来源 IP: {probes:?}"
    );
    assert!(
        probes
            .iter()
            .filter(|event| event["fields"]["action"] == "limited")
            .count()
            >= 2,
        "应有限速拒绝日志 action=limited: {probes:?}"
    );
    assert!(
        probes
            .iter()
            .any(|event| event["fields"]["unknown"] == 3 && event["fields"]["limited"] == true),
        "第 3 个未知探测应记录 unknown=3/limited=true: {probes:?}"
    );
}

/// 另一 IP 不受攻击者计数影响；未知收件人本身不会误伤阈值内的真实收件人；
/// 窗口滚动后自动恢复。
#[tokio::test]
async fn rcpt_probe_below_threshold_keeps_semantics_and_window_rolls_over() {
    let fixture = Fixture::new(
        FixtureOptions {
            rcpt_probe: Some((2, 1)),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new(users())),
    );
    let client: std::net::SocketAddr = "203.0.113.30:2525".parse().unwrap();
    let other: std::net::SocketAddr = "203.0.113.40:2525".parse().unwrap();

    let (buffer, guard) = install_json_capture();
    let mut harness = Harness::start_with_peer(&fixture, mta_config(1024 * 1024), client).await;
    harness.ehlo().await;
    harness.send_line("MAIL FROM:<sender@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));

    // 第 1 个未知（计数 1/2）→ 550；紧接着真实收件人仍 250。
    harness.send_line("RCPT TO:<ghost1@example.com>").await;
    assert!(harness.expect_code(550).await.starts_with("550 5.1.1 "));
    harness.send_line("RCPT TO:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));

    // 第 2 个未知（计数 2/2，达阈值）本身仍 550；随后所有 RCPT 被限速。
    harness.send_line("RCPT TO:<ghost2@example.com>").await;
    assert!(harness.expect_code(550).await.starts_with("550 5.1.1 "));
    harness.send_line("RCPT TO:<bob@example.com>").await;
    let limited = harness.expect_code(450).await;
    assert!(
        limited.starts_with("450 4.7.1 "),
        "达阈值后真实收件人也 450: {limited}"
    );

    // 另一 IP 不受影响（共享同一服务/同一 tracker）。
    let mut other_harness =
        Harness::start_with_peer(&fixture, mta_config(1024 * 1024), other).await;
    other_harness.ehlo().await;
    other_harness
        .send_line("MAIL FROM:<sender@example.org>")
        .await;
    assert!(
        other_harness
            .expect_code(250)
            .await
            .starts_with("250 2.1.0")
    );
    other_harness.send_line("RCPT TO:<bob@example.com>").await;
    assert!(
        other_harness
            .expect_code(250)
            .await
            .starts_with("250 2.1.5"),
        "其它 IP 必须不受攻击者计数影响"
    );
    other_harness.quit().await;

    // 窗口（1s）滚动后，同 IP 自动恢复。
    tokio::time::sleep(Duration::from_millis(1150)).await;
    harness.send_line("RCPT TO:<bob@example.com>").await;
    let recovered = harness.expect_code(250).await;
    assert!(
        recovered.starts_with("250 2.1.5"),
        "窗口滚动后必须恢复: {recovered}"
    );
    harness.quit().await;

    drop(guard);
    let events = parsed_events(&buffer);
    let probes = rcpt_probe_events(&events);
    assert!(
        probes.len() >= 3,
        "应至少捕获 3 条 event=rcpt_probe（2 次未知 + 1 次限速拒绝）: {probes:?}"
    );
    assert!(
        probes
            .iter()
            .all(|event| event["fields"]["peer"] == "203.0.113.30"),
        "每 Ip 计数与限速日志必须带来源 IP: {probes:?}"
    );
    assert!(
        probes
            .iter()
            .any(|event| event["fields"]["action"] == "limited"),
        "应有限速拒绝日志 action=limited: {probes:?}"
    );
    assert!(
        probes.iter().any(|event| event["fields"]["unknown"] == 2),
        "未知探测计数日志应记录 unknown=2: {probes:?}"
    );
}

// ---------------------------------------------------------------------------
// M-8：spool 磁盘上限
// ---------------------------------------------------------------------------

/// 认证提交到外部域：返回 DATA 结束应答（不断言成功，由调用方判断）。
async fn send_external(fixture: &Fixture, body: &str) -> String {
    let mut harness = Harness::start(fixture, submissions_config()).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;
    harness.send_line("MAIL FROM:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<friend@example.org>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.5"));
    harness.send_line("DATA").await;
    assert!(harness.expect_code(354).await.starts_with("354 "));
    harness.send(body.as_bytes()).await;
    harness.send(b".\r\n").await;
    let (code, text) = harness.reply_text().await;
    let _ = harness.quit().await;
    assert!(text.starts_with(&format!("{code} ")));
    text
}

fn body_with_from(lines: usize, fill: char) -> String {
    let mut body = String::from("From: alice@example.com\r\nSubject: spool budget\r\n\r\n");
    let line = format!("{}\r\n", fill.to_string().repeat(100));
    for _ in 0..lines {
        body.push_str(&line);
    }
    body
}

fn queued_size(fixture: &Fixture, extension: &str) -> u64 {
    let file = fixture
        .queue_files()
        .into_iter()
        .find(|path| path.extension().is_some_and(|ext| ext == extension))
        .unwrap_or_else(|| panic!("队列里应有 .{extension}"));
    std::fs::metadata(&file).expect("stat 队列文件").len()
}

/// DATA 阶段超限：第二个事务在写入过程中被拒 `452 4.3.1`，临时文件清理干净；
/// 释放队列后自动恢复。
#[tokio::test]
async fn spool_limit_rejects_data_with_452_and_recovers_after_release() {
    let fixture = Fixture::new(
        FixtureOptions {
            max_spool_bytes: Some(3_500),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new(users())),
    );

    // 第一封：约 1.2 KiB 正文 + Received + meta，正常入队。
    let first = send_external(&fixture, &body_with_from(10, 'a')).await;
    assert!(first.starts_with("250 2.0.0"), "第一封应入队成功: {first}");
    assert_eq!(fixture.queue_files().len(), 2, "1 个 .eml + 1 个 meta");
    let used_after_first = queued_size(&fixture, "eml") + queued_size(&fixture, "json");

    // 第二封：正文约 3.1 KiB，写入过程中累计超过 3500 字节 → `452 4.3.1` 临时失败。
    let second = send_external(&fixture, &body_with_from(30, 'b')).await;
    assert!(
        second.starts_with("452 4.3.1 "),
        "超限 DATA 必须回 452 4.3.1: {second}"
    );
    assert_eq!(fixture.queue_files().len(), 2, "被拒邮件不得入队");
    let tmp = fixture.dir.path().join("spool/tmp");
    let leftovers: Vec<_> = std::fs::read_dir(&tmp)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .collect();
    assert!(
        leftovers.is_empty(),
        "失败事务不得留下 tmp 临时文件: {leftovers:?}"
    );
    let metrics = fixture.metrics();
    assert_eq!(metrics.rejected_spool_full, 1);
    assert_eq!(metrics.queued, 1);

    // 模拟队列 worker 消费/删除队列项 → 磁盘释放；再次提交自动重扫并恢复。
    for path in fixture.queue_files() {
        std::fs::remove_file(path).unwrap();
    }
    let recovery = send_external(&fixture, &body_with_from(15, 'c')).await;
    assert!(
        recovery.starts_with("250 2.0.0"),
        "队列释放后必须恢复入队: {recovery}（首封约 {used_after_first} 字节）"
    );
    assert_eq!(fixture.queue_files().len(), 2);
}

/// spool 恰好占满（含 enqueue 的 meta.json 后实际超限）：RCPT 预检回 `452 4.3.1`；
/// 删除队列项后恢复接收。
#[tokio::test]
async fn spool_limit_blocks_rcpt_when_full_and_recovers_after_release() {
    let body = body_with_from(6, 'x');
    // 阶段 1：测量首封入队后 `.eml` 的精确大小（Received 头固定长度）。
    let probe = Fixture::new(
        FixtureOptions {
            max_spool_bytes: Some(1024 * 1024),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new(users())),
    );
    let first_reply = send_external(&probe, &body).await;
    assert!(first_reply.starts_with("250 2.0.0"), "{first_reply}");
    let eml_len = queued_size(&probe, "eml");
    let meta_len = queued_size(&probe, "json");
    drop(probe);

    // 阶段 2：预算 = 首封 `.eml` + `.meta.json` 的精确大小。首封刚好放得下（等号允许）；
    // 预算已占满，下一 RCPT 预检重扫后回 452 4.3.1。
    let eml_len = eml_len + meta_len;
    let fixture = Fixture::new(
        FixtureOptions {
            max_spool_bytes: Some(eml_len),
            ..FixtureOptions::default()
        },
        Arc::new(MemoryUsers::new(users())),
    );
    let first_reply = send_external(&fixture, &body).await;
    assert!(
        first_reply.starts_with("250 2.0.0"),
        "预算恰好等于 .eml 大小时应能入队: {first_reply}（eml={eml_len}）"
    );

    let mut harness = Harness::start(&fixture, submissions_config()).await;
    harness.ehlo().await;
    harness.auth_plain(AUTH_ALICE).await;
    harness.send_line("MAIL FROM:<alice@example.com>").await;
    assert!(harness.expect_code(250).await.starts_with("250 2.1.0"));
    harness.send_line("RCPT TO:<friend@example.org>").await;
    let (code, text) = harness.reply_text().await;
    assert_eq!(code, 452, "spool 满时 RCPT 必须 452: {text}");
    assert!(
        text.starts_with("452 4.3.1 "),
        "spool 满必须回 452 4.3.1: {text}"
    );
    assert!(fixture.metrics().rejected_spool_full >= 1);
    harness.quit().await;

    // 释放队列后恢复：同一 IP 可再次 RCPT + DATA 入队。
    for path in fixture.queue_files() {
        std::fs::remove_file(path).unwrap();
    }
    let recovered = send_external(&fixture, &body).await;
    assert!(
        recovered.starts_with("250 2.0.0"),
        "释放后必须恢复: {recovered}"
    );
    assert_eq!(fixture.queue_files().len(), 2);
}
