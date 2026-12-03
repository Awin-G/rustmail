//! 出站队列**并发投递**集成测试（进程内假 MX 服务器，不依赖外网）。
//!
//! 覆盖：配置默认值/校验、同域并发上限、全局并发上限、混合域并行、
//! `global_concurrency=1` 串行回归、失败条目隔离、`active/` 崩溃恢复不重投、
//! 三项新指标（`outbound_in_flight` / `outbound_destination_slots_used` /
//! `outbound_claim_total`）、BDAT 分块缓冲预算、大正文流式并发。
//!
//! 末尾 `benchmark_outbound_serial_vs_concurrent` 是 `#[ignore]` 的基准测试，
//! 数据写进 `docs/reports/benchmark.md` §出站并发对比（见该文件里的命令）。

mod outbound_common;

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use outbound_common::*;
use rustmail_smtp::outbound::MAX_IN_FLIGHT_BUFFER;
use rustmail_smtp::{OutboundConfig, OutboundDeps, OutboundWorker, QueueEntry, QueueState};

/// 测试时钟固定值（`next_attempt_at` 等字段用它，TLS/时间无关）。
const NOW: i64 = 1_000_000;

/// 打开一个指向假服务器的 worker；`mutate` 用来调并发上限。
fn open_worker(
    spool: &Path,
    port: u16,
    dns: FakeDns,
    mutate: impl FnOnce(&mut OutboundConfig),
) -> Arc<OutboundWorker> {
    let mut client = client_config(port, None);
    client.timeouts = fast_timeouts();
    let deps = OutboundDeps::new(Arc::new(dns), client);
    let mut config = OutboundConfig::new("mail.example.test", spool.to_path_buf());
    config.scan_interval = Duration::from_millis(5);
    mutate(&mut config);
    Arc::new(OutboundWorker::open(config, deps).expect("worker 初始化失败"))
}

/// 三个目标域都指向同一个假 MX（`localhost`）。
fn three_domains() -> FakeDns {
    FakeDns::new()
        .localhost("a.example")
        .localhost("b.example")
        .localhost("c.example")
        .localhost("example.com")
}

fn publish(worker: &OutboundWorker, id: &str, from: &str, rcpts: &[&str], body: &[u8]) {
    let entry = QueueEntry::new(
        id,
        from,
        rcpts.iter().map(|rcpt| rcpt.to_string()),
        body.len() as u64,
        NOW,
    );
    worker.store().publish(&entry, body).expect("入队失败");
}

fn body(subject: &str) -> Vec<u8> {
    message_bytes(subject, "concurrency test body")
}

fn spool() -> tempfile::TempDir {
    tempfile::TempDir::new().expect("创建 spool 临时目录失败")
}

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

#[tokio::test]
async fn default_config_has_expected_concurrency_limits() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |_| {});
    assert_eq!(worker.config().per_destination_concurrency, 4);
    assert_eq!(worker.config().global_concurrency, 16);
    // 默认 BDAT 分块（1 MiB）必须被钳到在飞单元预算内。
    assert_eq!(worker.client_config().bdat_chunk_size, MAX_IN_FLIGHT_BUFFER);
}

#[tokio::test]
async fn worker_clamps_bdat_chunk_to_in_flight_budget() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let dir = spool();
    let mut client = client_config(server.port(), None);
    client.timeouts = fast_timeouts();
    client.bdat_chunk_size = 4 * 1024 * 1024;
    let deps = OutboundDeps::new(Arc::new(three_domains()), client);
    let config = OutboundConfig::new("mail.example.test", dir.path());
    let worker = OutboundWorker::open(config, deps).unwrap();
    assert_eq!(
        worker.client_config().bdat_chunk_size,
        MAX_IN_FLIGHT_BUFFER,
        "超过 64 KiB 的 BDAT 分块必须被钳制"
    );
}

// ---------------------------------------------------------------------------
// 同域 / 全局并发上限
// ---------------------------------------------------------------------------

#[tokio::test]
async fn same_domain_concurrency_never_exceeds_per_destination_limit() {
    let server =
        FakeMx::start(FakeMxConfig::default().with_data_delay(Duration::from_millis(120))).await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |config| {
        config.per_destination_concurrency = 2;
        config.global_concurrency = 8;
    });
    for index in 0..8 {
        publish(
            &worker,
            &format!("same-{index}"),
            "<alice@example.com>",
            &["bob@example.com"],
            &body(&format!("same-{index}")),
        );
    }
    let report = worker.tick().await.unwrap();
    assert_eq!(report.claimed, 8);
    assert_eq!(report.delivered, 8);
    assert_eq!(server.messages().len(), 8);
    let peak = server.peak_connections();
    assert!(
        peak <= 2,
        "同域并发不得超过 per_destination_concurrency=2，实际峰值 {peak}"
    );
    assert!(peak >= 2, "延时足够长时同域应真的并发（峰值 {peak}）");
}

#[tokio::test]
async fn per_destination_one_serializes_same_domain() {
    let server =
        FakeMx::start(FakeMxConfig::default().with_data_delay(Duration::from_millis(60))).await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |config| {
        config.per_destination_concurrency = 1;
        config.global_concurrency = 4;
    });
    for index in 0..4 {
        publish(
            &worker,
            &format!("serial-{index}"),
            "<alice@example.com>",
            &["bob@example.com"],
            &body("serial"),
        );
    }
    let report = worker.tick().await.unwrap();
    assert_eq!(report.delivered, 4);
    assert_eq!(
        server.peak_connections(),
        1,
        "per_destination_concurrency=1 时同域必须严格串行"
    );
}

#[tokio::test]
async fn global_concurrency_caps_mixed_domains() {
    let server =
        FakeMx::start(FakeMxConfig::default().with_data_delay(Duration::from_millis(100))).await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |config| {
        config.per_destination_concurrency = 4;
        config.global_concurrency = 3;
    });
    let domains = ["a.example", "b.example", "c.example"];
    for domain in domains {
        for index in 0..4 {
            publish(
                &worker,
                &format!("{domain}-{index}"),
                "<alice@example.com>",
                &[&format!("bob@{domain}")],
                &body(domain),
            );
        }
    }
    let report = worker.tick().await.unwrap();
    assert_eq!(report.claimed, 12);
    assert_eq!(report.delivered, 12);
    assert_eq!(server.messages().len(), 12);
    let peak = server.peak_connections();
    assert!(
        peak <= 3,
        "全局并发不得超过 global_concurrency=3，实际峰值 {peak}"
    );
    assert!(peak >= 3, "混合域应能填满全局并发窗口（峰值 {peak}）");
}

#[tokio::test]
async fn mixed_domains_deliver_in_parallel_not_serial() {
    let delay = Duration::from_millis(250);
    let server = FakeMx::start(FakeMxConfig::default().with_data_delay(delay)).await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |_| {});
    for domain in ["a.example", "b.example", "c.example"] {
        publish(
            &worker,
            domain,
            "<alice@example.com>",
            &[&format!("bob@{domain}")],
            &body(domain),
        );
    }
    let started = Instant::now();
    let report = worker.tick().await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(report.delivered, 3);
    assert_eq!(server.messages().len(), 3);
    assert!(elapsed >= delay, "每封至少有对端延时，实际耗时 {elapsed:?}");
    assert!(
        elapsed < delay * 2,
        "三个域应并行（≈max 而非 sum），实际耗时 {elapsed:?}，串行会是 {:?}",
        delay * 3
    );
    assert!(
        server.peak_connections() >= 2,
        "混合域必须真的并发，峰值 {}",
        server.peak_connections()
    );
}

#[tokio::test]
async fn global_concurrency_one_falls_back_to_serial() {
    let delay = Duration::from_millis(100);
    let server = FakeMx::start(FakeMxConfig::default().with_data_delay(delay)).await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |config| {
        config.per_destination_concurrency = 4;
        config.global_concurrency = 1;
    });
    for domain in ["a.example", "b.example", "c.example"] {
        publish(
            &worker,
            domain,
            "<alice@example.com>",
            &[&format!("bob@{domain}")],
            &body(domain),
        );
    }
    let started = Instant::now();
    let report = worker.tick().await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(report.delivered, 3);
    assert_eq!(server.peak_connections(), 1, "global=1 必须退化为串行");
    assert!(
        elapsed >= delay * 5 / 2,
        "串行耗时应接近 3×delay（{:?}），实际 {elapsed:?}",
        delay * 3
    );
}

// ---------------------------------------------------------------------------
// 失败隔离 / 崩溃恢复 / 指标
// ---------------------------------------------------------------------------

#[tokio::test]
async fn failure_does_not_block_concurrent_successes() {
    let server = FakeMx::start(
        FakeMxConfig::default()
            .with_data_delay(Duration::from_millis(80))
            .rcpt("nobody@b.example", 550, "5.1.1 no such user"),
    )
    .await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |_| {});
    for index in 0..3 {
        publish(
            &worker,
            &format!("ok-{index}"),
            "<alice@example.org>",
            &["bob@a.example"],
            &body("ok"),
        );
    }
    publish(
        &worker,
        "bad-1",
        "<alice@example.org>",
        &["nobody@b.example"],
        &body("bad"),
    );
    let report = worker.tick().await.unwrap();
    assert_eq!(report.claimed, 4);
    assert_eq!(report.delivered, 3, "失败条目不得影响其它并发条目");
    assert_eq!(report.failed, 1);
    assert_eq!(report.bounced, 1);
    assert_eq!(server.messages().len(), 3);
    assert_eq!(
        worker.store().list(QueueState::Failed).unwrap().len(),
        1,
        "永久失败条目必须落 failed/"
    );
    assert_eq!(
        worker.store().list(QueueState::Queue).unwrap().len(),
        1,
        "退信应入队（发件人非本域）"
    );
}

#[tokio::test]
async fn crash_recovery_reclaims_all_active_entries_without_loss() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let dir = spool();
    let first = open_worker(dir.path(), server.port(), three_domains(), |_| {});
    for index in 0..6 {
        publish(
            &first,
            &format!("crash-{index}"),
            "<alice@example.com>",
            &["bob@a.example"],
            &body(&format!("crash-{index}")),
        );
    }
    // 模拟投递中崩溃：全部 rename 进 active/ 后不投递、不清理。
    let due = first.store().list_due(NOW).unwrap();
    for item in &due {
        first.store().claim(item).unwrap().expect("认领失败");
    }
    assert_eq!(first.store().list(QueueState::Active).unwrap().len(), 6);
    drop(first);

    // “重启”：同一 spool 重新打开 worker，先恢复 active/ 残留。
    let second = open_worker(dir.path(), server.port(), three_domains(), |_| {});
    assert_eq!(
        second.recover().await.unwrap(),
        6,
        "active/ 条目必须全部被重新认领"
    );
    assert!(
        second.store().list(QueueState::Active).unwrap().is_empty(),
        "恢复后 active/ 必须清空"
    );
    let report = second.tick().await.unwrap();
    assert_eq!(report.claimed, 6);
    assert_eq!(report.delivered, 6);
    let messages = server.messages();
    assert_eq!(messages.len(), 6, "崩溃恢复不得丢条目");
    assert_eq!(
        second.store().list(QueueState::Queue).unwrap().len(),
        0,
        "恢复后队列应清空"
    );
}

#[tokio::test]
async fn crash_recovery_does_not_duplicate_delivery() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let dir = spool();
    let first = open_worker(dir.path(), server.port(), three_domains(), |_| {});
    for index in 0..3 {
        publish(
            &first,
            &format!("dup-{index}"),
            "<alice@example.com>",
            &["bob@a.example"],
            &body(&format!("dup-{index}")),
        );
    }
    let due = first.store().list_due(NOW).unwrap();
    for item in &due {
        first.store().claim(item).unwrap().expect("认领失败");
    }
    drop(first);

    let second = open_worker(dir.path(), server.port(), three_domains(), |_| {});
    assert_eq!(second.recover().await.unwrap(), 3);
    let first_tick = second.tick().await.unwrap();
    assert_eq!(first_tick.delivered, 3);
    // 再跑一轮：不得重复投递已成功的条目。
    let second_tick = second.tick().await.unwrap();
    assert_eq!(second_tick.claimed, 0);
    assert_eq!(second_tick.delivered, 0);

    let messages = server.messages();
    assert_eq!(messages.len(), 3, "同一封不得被投递两次");
    let bodies: HashSet<Vec<u8>> = messages
        .iter()
        .map(|message| message.data.clone())
        .collect();
    assert_eq!(bodies.len(), 3, "三个不同条目各投一次");
}

#[tokio::test]
async fn claim_total_metric_counts_claims_and_in_flight_returns_to_zero() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |_| {});
    for index in 0..5 {
        publish(
            &worker,
            &format!("metric-{index}"),
            "<alice@example.com>",
            &["bob@a.example"],
            &body("metric"),
        );
    }
    let report = worker.tick().await.unwrap();
    assert_eq!(report.delivered, 5);
    let metrics = worker.metrics();
    assert_eq!(
        metrics.outbound_claim_total, 5,
        "claim_total 必须等于认领条目数"
    );
    assert_eq!(metrics.outbound_in_flight, 0, "tick 结束后在飞必须归零");
    assert_eq!(
        metrics.outbound_destination_slots_used, 0,
        "tick 结束后目标域槽位必须全部归还"
    );
    let rendered = metrics.render_prometheus();
    assert!(rendered.contains("outbound_claim_total 5"));
    assert!(rendered.contains("outbound_in_flight 0"));
    assert!(rendered.contains("outbound_destination_slots_used 0"));
}

#[tokio::test]
async fn in_flight_gauges_are_visible_while_delivery_runs() {
    let server =
        FakeMx::start(FakeMxConfig::default().with_data_delay(Duration::from_millis(300))).await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |config| {
        config.per_destination_concurrency = 4;
        config.global_concurrency = 4;
    });
    for index in 0..2 {
        publish(
            &worker,
            &format!("gauge-{index}"),
            "<alice@example.com>",
            &["bob@a.example"],
            &body("gauge"),
        );
    }
    let running = Arc::clone(&worker);
    let handle = tokio::spawn(async move { running.tick().await });
    tokio::time::sleep(Duration::from_millis(120)).await;
    let during = worker.metrics();
    assert!(
        during.outbound_in_flight >= 1,
        "投递过程中 outbound_in_flight 必须 > 0，实际 {}",
        during.outbound_in_flight
    );
    assert!(
        during.outbound_destination_slots_used >= 1,
        "投递过程中目标域槽位必须被占用，实际 {}",
        during.outbound_destination_slots_used
    );
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.delivered, 2);
    let after = worker.metrics();
    assert_eq!(after.outbound_in_flight, 0);
    assert_eq!(after.outbound_destination_slots_used, 0);
}

#[tokio::test]
async fn bounded_tasks_process_all_due_entries() {
    let server =
        FakeMx::start(FakeMxConfig::default().with_data_delay(Duration::from_millis(30))).await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |config| {
        config.per_destination_concurrency = 2;
        config.global_concurrency = 4;
    });
    for index in 0..20 {
        publish(
            &worker,
            &format!("bulk-{index}"),
            "<alice@example.com>",
            &["bob@a.example"],
            &body("bulk"),
        );
    }
    let report = worker.tick().await.unwrap();
    assert_eq!(report.claimed, 20, "滚动窗口必须把到期条目全部处理完");
    assert_eq!(report.delivered, 20);
    assert_eq!(server.messages().len(), 20);
    let peak = server.peak_connections();
    assert!(
        peak <= 2,
        "任务数受 global/per-destination 双重约束，峰值应 ≤2，实际 {peak}"
    );
}

// ---------------------------------------------------------------------------
// 流式与 BDAT 缓冲预算
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bdat_chunks_respect_in_flight_buffer_budget() {
    let server = FakeMx::start(FakeMxConfig::default().with_bdat()).await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |_| {});
    let payload = vec![b'x'; 300 * 1024];
    publish(
        &worker,
        "bdat-1",
        "<alice@example.com>",
        &["bob@a.example"],
        &payload,
    );
    let report = worker.tick().await.unwrap();
    assert_eq!(report.delivered, 1);
    let commands = server.commands.lock().unwrap().clone();
    let mut sizes = Vec::new();
    for command in &commands {
        if let Some(rest) = command.strip_prefix("BDAT ") {
            let size: usize = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok())
                .expect("BDAT 命令必须带长度");
            assert!(
                size <= MAX_IN_FLIGHT_BUFFER,
                "BDAT 分块 {size} 超过在飞单元缓冲预算 {MAX_IN_FLIGHT_BUFFER}"
            );
            sizes.push(size);
        }
    }
    assert!(sizes.len() >= 2, "300 KiB / 64 KiB 至少要分两块：{sizes:?}");
    assert_eq!(sizes.iter().sum::<usize>(), payload.len());
    let messages = server.messages();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].data, payload, "BDAT 正文必须完整");
}

#[tokio::test]
async fn large_messages_stream_concurrently() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let dir = spool();
    let worker = open_worker(dir.path(), server.port(), three_domains(), |config| {
        config.per_destination_concurrency = 4;
        config.global_concurrency = 4;
    });
    // 正文以 CRLF 结尾：SMTP DATA 只在末尾缺行结束符时补 CRLF，这样对端收到的字节可精确比对。
    let mut payload = vec![b'y'; 2 * 1024 * 1024 - 2];
    payload.extend_from_slice(b"\r\n");
    for index in 0..4 {
        publish(
            &worker,
            &format!("large-{index}"),
            "<alice@example.com>",
            &["bob@a.example"],
            &payload,
        );
    }
    let report = worker.tick().await.unwrap();
    assert_eq!(
        report.delivered, 4,
        "大正文并发投递必须全部成功（流式，不整封驻留）"
    );
    let messages = server.messages();
    assert_eq!(messages.len(), 4);
    for message in &messages {
        assert_eq!(message.data, payload, "大正文必须逐字节完整");
    }
}

// ---------------------------------------------------------------------------
// 基准（手动跑，结果写进 docs/reports/benchmark.md）
// ---------------------------------------------------------------------------

/// 500 封到假 MX：串行（1/1）vs 默认并发（4/16，单域与四域两种排布）。
///
/// ```text
/// cargo test --release -p rustmail-smtp --test outbound_concurrency \
///   -- --ignored --nocapture benchmark_outbound_serial_vs_concurrent
/// ```
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "基准测试：需 --release --ignored --nocapture 手动运行"]
async fn benchmark_outbound_serial_vs_concurrent() {
    const COUNT: usize = 500;
    let modes: [(&str, usize, usize, &[&str]); 3] = [
        ("serial(1/1) 单域", 1, 1, &["a.example"]),
        ("default(4/16) 单域", 4, 16, &["a.example"]),
        (
            "default(4/16) 四域",
            4,
            16,
            &["a.example", "b.example", "c.example", "d.example"],
        ),
    ];
    for (label, per_destination, global, domains) in modes {
        let delay = Duration::from_millis(10);
        let server = FakeMx::start(FakeMxConfig::default().with_data_delay(delay)).await;
        let dir = spool();
        let mut dns = FakeDns::new();
        for domain in domains {
            dns = dns.localhost(domain);
        }
        let worker = open_worker(dir.path(), server.port(), dns, |config| {
            config.per_destination_concurrency = per_destination;
            config.global_concurrency = global;
        });
        for index in 0..COUNT {
            let rcpt = format!("bob@{}", domains[index % domains.len()]);
            publish(
                &worker,
                &format!("bench-{index}"),
                "<alice@example.com>",
                &[&rcpt],
                &body("bench"),
            );
        }
        let started = Instant::now();
        let report = worker.tick().await.unwrap();
        let elapsed = started.elapsed();
        let mut latencies: Vec<Duration> = server
            .completed_at()
            .into_iter()
            .map(|at| at.saturating_duration_since(started))
            .collect();
        latencies.sort();
        let p50 = latencies
            .get(latencies.len() / 2)
            .copied()
            .unwrap_or_default();
        assert_eq!(report.delivered as usize, COUNT);
        println!(
            "BENCH outbound {label}: n={COUNT} elapsed={:.3}s throughput={:.1} msg/s p50={:.1}ms peak_conns={}",
            elapsed.as_secs_f64(),
            COUNT as f64 / elapsed.as_secs_f64(),
            p50.as_secs_f64() * 1000.0,
            server.peak_connections()
        );
    }
}
