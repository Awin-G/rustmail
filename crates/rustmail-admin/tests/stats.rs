//! `StatsSource` 集成测试：快照聚合 + 环形历史。

mod common;

use common::{Env, append_mail, write_queue_meta};
use rustmail_web::backend::StatsSource;
use rustmail_web::backend::types::StatsPoint;
use rustmail_web::timefmt::Ts;

const MIB: u64 = 1024 * 1024;

#[tokio::test]
async fn snapshot_aggregates_all_runtime_sources() {
    let env = Env::new();
    let now = Ts::now().0;
    write_queue_meta(&env.spool_dir().join("queue"), "q1", now - 120, None);
    write_queue_meta(
        &env.spool_dir().join("deferred"),
        "d1",
        now - 60,
        Some("451 timeout"),
    );
    write_queue_meta(
        &env.spool_dir().join("failed"),
        "f1",
        now - 30,
        Some("550 rejected"),
    );

    env.connections.set_smtp(2, 3);
    env.connections.set_imap(1);
    env.connections.set_pop3(4);
    env.delivery.record_attempt(true, 100);
    env.delivery.record_attempt(false, 300);
    append_mail(&env.maildir_base(), "alice", b"Subject: hi\r\n\r\nbody");

    let snapshot = env.backends().stats.snapshot().await.unwrap();
    assert_eq!(snapshot.queue.depth, 1);
    assert_eq!(snapshot.queue.deferred, 1);
    assert_eq!(snapshot.queue.failed, 1);
    assert!(snapshot.queue.oldest_secs >= 100);

    assert_eq!(snapshot.connections.smtp_active, 2);
    assert_eq!(snapshot.connections.smtp_idle, 3);
    assert_eq!(snapshot.connections.imap_active, 1);
    assert_eq!(snapshot.connections.pop3_active, 4);
    assert_eq!(snapshot.connections.total, 10);

    assert_eq!(snapshot.memory.soft_limit_bytes, 100 * MIB);
    assert_eq!(snapshot.memory.hard_limit_bytes, 140 * MIB);
    assert_eq!(snapshot.memory.accounted_bytes, 10 * 256 * 1024);
    if cfg!(target_os = "linux") {
        assert!(snapshot.memory.rss_bytes > 0);
    }

    assert_eq!(snapshot.delivery.attempts_total, 2);
    assert_eq!(snapshot.delivery.success_total, 1);
    assert_eq!(snapshot.delivery.failure_total, 1);
    assert!((snapshot.delivery.success_rate - 0.5).abs() < f64::EPSILON);
    assert_eq!(snapshot.delivery.latency_p50_ms, 300);
    assert_eq!(snapshot.delivery.latency_p95_ms, 300);

    assert_eq!(snapshot.storage.messages, 1);
    assert!(snapshot.storage.bytes > 0);

    let disks: Vec<&str> = snapshot.counters.iter().map(|c| c.name.as_str()).collect();
    assert!(disks.contains(&"rustmail_disk_maildir_bytes"));
    assert!(disks.contains(&"rustmail_disk_spool_bytes"));
    assert!(snapshot.sampled_at.0 >= now);
}

#[tokio::test]
async fn empty_system_snapshot_is_zero_but_valid() {
    let env = Env::new();
    let snapshot = env.backends().stats.snapshot().await.unwrap();
    assert_eq!(snapshot.connections.total, 0);
    assert_eq!(snapshot.queue.depth, 0);
    assert_eq!(snapshot.delivery.attempts_total, 0);
    assert_eq!(snapshot.delivery.success_rate, 0.0);
    assert_eq!(snapshot.storage.messages, 0);
    assert!(snapshot.uptime_secs < 60);
}

#[tokio::test]
async fn snapshot_records_throttled_history_sample() {
    let env = Env::new();
    let stats = env.admin.stats().clone();
    assert_eq!(stats.history_len(), 0);
    let _ = stats.snapshot().await.unwrap();
    assert_eq!(stats.history_len(), 1, "首次快照应采样");
    let _ = stats.snapshot().await.unwrap();
    assert_eq!(stats.history_len(), 1, "同一采样间隔内只记一次");
}

#[tokio::test]
async fn history_query_returns_recent_points_with_step_and_cap() {
    let env = Env::new();
    let stats = env.admin.stats().clone();
    let now = Ts::now();
    for index in 0..10 {
        stats.push_sample(StatsPoint {
            ts: Ts(now.0 - (9 - index) * 30),
            memory_rss_bytes: 1_000 + index as u64,
            memory_accounted_bytes: 0,
            connections_total: index as u32,
            queue_depth: index as u64,
            delivery_success_rate: 0.5,
        });
    }
    let points = stats.history(Ts(now.0 - 3_600), now, 60, 62).await.unwrap();
    assert!(!points.is_empty());
    assert!(points.len() <= 62);
    assert!(
        points.windows(2).all(|pair| pair[0].ts <= pair[1].ts),
        "必须按时间升序"
    );

    let capped = stats.history(Ts(now.0 - 3_600), now, 1, 3).await.unwrap();
    assert_eq!(capped.len(), 3);

    let out_of_range = stats
        .history(Ts(now.0 + 60), Ts(now.0 + 120), 60, 62)
        .await
        .unwrap();
    assert!(out_of_range.is_empty());
}

#[tokio::test]
async fn empty_history_returns_empty_vec() {
    let env = Env::new();
    let points = env
        .backends()
        .stats
        .history(Ts(0), Ts::now(), 60, 62)
        .await
        .unwrap();
    assert!(points.is_empty());
}

#[tokio::test]
async fn connection_counters_normalize_total() {
    let env = Env::new();
    env.connections.set_smtp(1, 1);
    let snapshot = env.backends().stats.snapshot().await.unwrap();
    assert_eq!(snapshot.connections.total, 2);
    // 只更新 IMAP 时其他项保持不变。
    env.connections.set_imap(5);
    let snapshot = env.backends().stats.snapshot().await.unwrap();
    assert_eq!(snapshot.connections.total, 7);
}
