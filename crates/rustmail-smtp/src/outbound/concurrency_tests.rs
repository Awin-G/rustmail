//! [`super`] 的单元测试：目标域槽位语义、内存预算常量（拆文件保持单文件 ≤900 行）。

use super::*;

use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn same_domain_slots_are_capped_and_reported() {
    let limiter = Arc::new(DestinationLimiter::new(2));
    let first = limiter.acquire("example.com").await;
    let second = limiter.acquire("example.com").await;
    assert_eq!(limiter.in_flight("example.com"), 2);
    assert_eq!(limiter.used_slots(), 2);

    // 同域第 3 个槽位必须等待前一个释放。
    let third = tokio::spawn({
        let limiter = Arc::clone(&limiter);
        async move { limiter.acquire("example.com").await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!third.is_finished(), "同域槽位已满时必须阻塞等待");
    assert_eq!(limiter.used_slots(), 2);

    drop(first);
    let third = third.await.expect("取槽位任务不应 panic");
    assert_eq!(limiter.used_slots(), 2, "释放一个后第 3 个才能进入");
    drop((second, third));
    assert_eq!(limiter.used_slots(), 0);
    assert_eq!(limiter.in_flight("example.com"), 0);
}

#[tokio::test]
async fn domains_get_independent_slots() {
    let limiter = DestinationLimiter::new(1);
    let a = limiter.acquire("a.example").await;
    // 不同域互不阻塞：`per_destination` 是域内上限，不是全局上限。
    let b = limiter.acquire("b.example").await;
    assert_eq!(limiter.used_slots(), 2);
    assert_eq!(limiter.tracked_destinations(), 2);
    drop((a, b));
    assert_eq!(limiter.used_slots(), 0);
}

#[tokio::test]
async fn acquire_all_takes_every_domain_and_prune_drops_idle_ones() {
    let limiter = DestinationLimiter::new(1);
    let domains = vec!["a.example".to_string(), "b.example".to_string()];
    let slots = limiter.acquire_all(&domains).await;
    assert_eq!(slots.len(), 2, "跨域条目必须同时占住所有目标域槽位");
    assert_eq!(limiter.used_slots(), 2);
    drop(slots);
    assert_eq!(limiter.used_slots(), 0);
    assert_eq!(
        limiter.tracked_destinations(),
        2,
        "空闲域保留到 prune_idle，避免同域重复插入信号量"
    );
    limiter.prune_idle();
    assert_eq!(
        limiter.tracked_destinations(),
        0,
        "空闲域必须被丢弃（内存有界）"
    );
}

#[tokio::test]
async fn prune_idle_keeps_domains_with_in_flight_slots() {
    let limiter = DestinationLimiter::new(2);
    let _busy = limiter.acquire("busy.example").await;
    let _idle = limiter.acquire("idle.example").await;
    drop(_idle);
    limiter.prune_idle();
    assert_eq!(limiter.tracked_destinations(), 1, "在飞的域不能被丢弃");
    assert_eq!(limiter.used_slots(), 1);
}

#[test]
fn clamp_in_flight_buffer_caps_bdat_chunk() {
    let mut size = 1024 * 1024;
    assert!(clamp_in_flight_buffer(&mut size));
    assert_eq!(size, MAX_IN_FLIGHT_BUFFER);
    let mut at_limit = MAX_IN_FLIGHT_BUFFER;
    assert!(!clamp_in_flight_buffer(&mut at_limit));
    assert_eq!(at_limit, MAX_IN_FLIGHT_BUFFER);
    let mut disabled = 0;
    assert!(!clamp_in_flight_buffer(&mut disabled));
    assert_eq!(disabled, 0, "0 表示禁用 BDAT，不能被改写");
}

#[test]
fn zero_per_destination_degrades_to_one() {
    assert_eq!(DestinationLimiter::new(0).per_destination(), 1);
}
