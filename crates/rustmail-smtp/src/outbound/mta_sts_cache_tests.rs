//! [`super::tests`] 的缓存行为测试（RFC 8461 §5.1），独立文件保持单文件 ≤900 行。
//!
//! 依赖 `mta_sts_tests.rs` 里的假 DNS / 假 HTTPS 客户端 / 假时钟，不依赖公网。

use super::*;

// ---------------------------------------------------------------------------
// 缓存行为（RFC 8461 §5.1）
// ---------------------------------------------------------------------------

fn envelope(id: &str) -> String {
    // RFC 8461 §3.1：id 只能是 1–32 个 ALPHA/DIGIT，测试里把域名等字符过滤掉。
    let id: String = id.chars().filter(char::is_ascii_alphanumeric).collect();
    format!("v=STSv1; id={id};")
}

#[tokio::test]
async fn cache_fetches_policy_and_provider_returns_it() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(Arc::clone(&dns), Arc::clone(&fetcher), clock.clone());
    let outcome = cache.refresh_domain("example.com").await;
    assert_eq!(
        outcome,
        RefreshOutcome::Fetched {
            id: "id1".to_string(),
            mode: MtaStsMode::Enforce
        }
    );
    assert_eq!(dns.txt_names(), vec!["_mta-sts.example.com".to_string()]);
    assert_eq!(
        fetcher.urls(),
        vec!["https://mta-sts.example.com/.well-known/mta-sts.txt".to_string()]
    );
    let policy = MtaStsPolicyProvider::policy(&*cache, "EXAMPLE.com.").unwrap();
    assert_eq!(policy.id, "id1");
    assert_eq!(policy.mode, MtaStsMode::Enforce);
    assert_eq!(policy.mx, vec!["mx.example.com"]);
    assert_eq!(cache.metrics().fetch_ok, 1);
}

#[tokio::test]
async fn cache_skips_https_when_id_unchanged_and_fresh() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(Arc::clone(&dns), Arc::clone(&fetcher), clock.clone());
    cache.refresh_domain("example.com").await;
    clock.advance(10);
    dns.push_txt(&[&envelope("id1")]);
    assert_eq!(
        cache.refresh_domain("example.com").await,
        RefreshOutcome::Unchanged
    );
    assert_eq!(fetcher.calls(), 1, "id 未变且未过期不得重复取策略");
    assert_eq!(cache.metrics().fetch_not_modified, 1);
}

#[tokio::test]
async fn cache_refetches_when_txt_id_changes() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    fetcher.push_body(&policy_text("testing", &["mx.example.com"], 86_400));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(Arc::clone(&dns), Arc::clone(&fetcher), clock.clone());
    cache.refresh_domain("example.com").await;
    clock.advance(10);
    dns.push_txt(&[&envelope("id2")]);
    let outcome = cache.refresh_domain("example.com").await;
    assert_eq!(
        outcome,
        RefreshOutcome::Fetched {
            id: "id2".to_string(),
            mode: MtaStsMode::Testing
        }
    );
    assert_eq!(fetcher.calls(), 2);
    assert_eq!(cache.cached("example.com").unwrap().id, "id2");
}

#[tokio::test]
async fn cache_refetches_when_max_age_expired_even_if_id_unchanged() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(Arc::clone(&dns), Arc::clone(&fetcher), clock.clone());
    cache.refresh_domain("example.com").await;
    clock.advance(86_401);
    dns.push_txt(&[&envelope("id1")]);
    assert!(matches!(
        cache.refresh_domain("example.com").await,
        RefreshOutcome::Fetched { .. }
    ));
    assert_eq!(fetcher.calls(), 2, "max_age 过期后必须重新取策略");
}

#[tokio::test]
async fn cache_keeps_old_policy_when_fetch_fails_before_expiry() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    fetcher.push_error(StsFetchError::Status(503));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(Arc::clone(&dns), Arc::clone(&fetcher), clock.clone());
    cache.refresh_domain("example.com").await;
    clock.advance(60);
    dns.push_txt(&[&envelope("id2")]);
    assert_eq!(
        cache.refresh_domain("example.com").await,
        RefreshOutcome::FetchFailed { kept_policy: true }
    );
    assert!(
        cache
            .cached("example.com")
            .unwrap()
            .is_fresh(clock.now_unix()),
        "未过期的旧策略必须继续用（RFC 8461 §3.3）"
    );
    assert_eq!(
        MtaStsPolicyProvider::policy(&*cache, "example.com")
            .unwrap()
            .id,
        "id1"
    );
    assert_eq!(cache.metrics().fetch_error, 1);
}

#[tokio::test]
async fn cache_returns_no_policy_when_expired_and_fetch_fails() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    fetcher.push_error(StsFetchError::Connect("refused".to_string()));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(Arc::clone(&dns), Arc::clone(&fetcher), clock.clone());
    cache.refresh_domain("example.com").await;
    clock.advance(86_401);
    dns.push_txt(&[&envelope("id2")]);
    assert_eq!(
        cache.refresh_domain("example.com").await,
        RefreshOutcome::FetchFailed { kept_policy: false }
    );
    assert!(
        MtaStsPolicyProvider::policy(&*cache, "example.com").is_none(),
        "缓存过期且取不到新策略时按无策略处理"
    );
}

#[tokio::test]
async fn cache_keeps_policy_when_txt_disappears() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(dns, Arc::clone(&fetcher), clock.clone());
    cache.refresh_domain("example.com").await;
    clock.advance(60);
    assert_eq!(
        cache.refresh_domain("example.com").await,
        RefreshOutcome::NoPolicy
    );
    assert!(
        MtaStsPolicyProvider::policy(&*cache, "example.com").is_some(),
        "TXT 消失不清除缓存（RFC 8461 §5.1）"
    );
    assert_eq!(cache.metrics().fetch_no_policy, 1);
}

#[tokio::test]
async fn cache_keeps_policy_when_dns_query_fails() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(Arc::clone(&dns), Arc::clone(&fetcher), clock.clone());
    cache.refresh_domain("example.com").await;
    clock.advance(60);
    dns.push_error(DnsError::Timeout);
    assert_eq!(
        cache.refresh_domain("example.com").await,
        RefreshOutcome::FetchFailed { kept_policy: true }
    );
    assert!(
        MtaStsPolicyProvider::policy(&*cache, "example.com").is_some(),
        "DNS 临时失败必须保留旧策略（RFC 8461 §5.1）"
    );
    assert_eq!(cache.metrics().fetch_error, 1);
}

#[tokio::test]
async fn cache_rate_limits_repeated_failures_per_id() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_error(StsFetchError::Status(500));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(Arc::clone(&dns), Arc::clone(&fetcher), clock.clone());
    assert!(matches!(
        cache.refresh_domain("example.com").await,
        RefreshOutcome::FetchFailed { kept_policy: false }
    ));
    clock.advance(60);
    dns.push_txt(&[&envelope("id1")]);
    assert_eq!(
        cache.refresh_domain("example.com").await,
        RefreshOutcome::RateLimited
    );
    assert_eq!(fetcher.calls(), 1, "5 分钟内同一 id 不得重复尝试");
    assert_eq!(cache.metrics().fetch_rate_limited, 1);
}

#[tokio::test]
async fn cache_evicts_least_recently_used_entry() {
    let dns = Arc::new(MockDns::default());
    let fetcher = Arc::new(MockFetcher::default());
    let clock = TestClock::new(1_000_000);
    let cache = cache_raw(Arc::clone(&dns), Arc::clone(&fetcher), clock).with_capacity(2);
    for domain in ["a.example", "b.example"] {
        dns.push_txt(&[&envelope(domain)]);
        fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
        cache.refresh_domain(domain).await;
    }
    // 重新访问 a，使 b 成为最久未使用项；再写入 c 时淘汰 b。
    assert!(cache.policy_for("a.example").is_some());
    dns.push_txt(&[&envelope("c.example")]);
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    cache.refresh_domain("c.example").await;
    assert_eq!(cache.len(), 2);
    assert!(
        cache.cached("b.example").is_none(),
        "LRU 应淘汰最久未用的域"
    );
    assert!(cache.cached("a.example").is_some());
    assert!(cache.cached("c.example").is_some());
    assert_eq!(cache.metrics().cache_evicted, 1);
}

#[tokio::test]
async fn cache_mode_none_is_not_applied() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("none", &[], 86_400));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(dns, Arc::clone(&fetcher), clock);
    assert!(matches!(
        cache.refresh_domain("example.com").await,
        RefreshOutcome::Fetched {
            mode: MtaStsMode::None,
            ..
        }
    ));
    assert!(cache.cached("example.com").is_some());
    assert!(
        MtaStsPolicyProvider::policy(&*cache, "example.com").is_none(),
        "mode: none 等同无策略（RFC 8461 §5）"
    );
}

#[tokio::test]
async fn cache_invalid_policy_falls_back_to_fresh_cache() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    fetcher.push_body("not a policy file at all");
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(Arc::clone(&dns), Arc::clone(&fetcher), clock.clone());
    cache.refresh_domain("example.com").await;
    clock.advance(60);
    dns.push_txt(&[&envelope("id2")]);
    assert_eq!(
        cache.refresh_domain("example.com").await,
        RefreshOutcome::InvalidPolicy { kept_policy: true }
    );
    assert_eq!(cache.metrics().fetch_invalid_policy, 1);
    assert!(cache.policy_for("example.com").is_some());
}

#[tokio::test]
async fn cache_records_max_age_clamp_metric() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 0));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(dns, Arc::clone(&fetcher), clock);
    cache.refresh_domain("example.com").await;
    assert_eq!(cache.metrics().max_age_clamped, 1);
    assert_eq!(
        cache.cached("example.com").unwrap().max_age,
        MAX_AGE_MIN_SECS
    );
}

#[tokio::test]
async fn refresh_once_is_bounded_by_max_refresh_domains() {
    let dns = Arc::new(MockDns::default());
    let fetcher = Arc::new(MockFetcher::default());
    let clock = TestClock::new(1_000_000);
    let cache =
        cache_raw(Arc::clone(&dns), Arc::clone(&fetcher), clock).with_max_refresh_domains(2);
    for domain in ["a.example", "b.example", "c.example"] {
        dns.push_txt(&[&envelope(domain)]);
        fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
        cache.refresh_domain(domain).await;
    }
    let summary = cache.refresh_once().await;
    assert_eq!(summary.attempted, 2, "每轮刷新域数必须有界");
}

#[tokio::test]
async fn refresh_runs_until_shutdown_is_triggered() {
    use crate::serve::Shutdown;
    let dns = Arc::new(MockDns::default());
    let fetcher = Arc::new(MockFetcher::default());
    let clock = TestClock::new(1_000_000);
    let cache =
        Arc::new(cache_raw(dns, fetcher, clock).with_refresh_interval(Duration::from_millis(5)));
    let shutdown = Shutdown::new();
    let task = tokio::spawn(Arc::clone(&cache).run_refresh(shutdown.clone()));
    tokio::time::sleep(Duration::from_millis(20)).await;
    shutdown.trigger();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("后台刷新必须在关停后退出")
        .unwrap();
}

#[tokio::test]
async fn cache_discovers_new_domain_through_pending_refresh() {
    let dns = MockDns::with_txt(&[&envelope("id1")]);
    let fetcher = Arc::new(MockFetcher::default());
    fetcher.push_body(&policy_text("enforce", &["mx.example.com"], 86_400));
    let clock = TestClock::new(1_000_000);
    let cache = test_cache(Arc::clone(&dns), Arc::clone(&fetcher), clock);
    assert!(
        cache.policy_for("new.example").is_none(),
        "首次投递时缓存为空，只能按无策略处理（不得阻塞拉取）"
    );
    assert_eq!(cache.pending_len(), 1, "空缓存域必须进待刷新队列");
    let summary = cache.refresh_once().await;
    assert_eq!(summary.fetched, 1);
    assert_eq!(cache.pending_len(), 0);
    assert!(
        cache.policy_for("new.example").is_some(),
        "后台刷新后该域策略必须生效"
    );
}

#[test]
fn metrics_render_covers_fetch_and_cache_labels() {
    let snapshot = StsMetricsSnapshot {
        fetch_ok: 3,
        fetch_error: 1,
        fetch_invalid_policy: 2,
        fetch_no_policy: 4,
        fetch_not_modified: 5,
        fetch_rate_limited: 6,
        max_age_clamped: 7,
        cache_evicted: 8,
    };
    let rendered = snapshot.render_prometheus();
    for expected in [
        "mtasts_policy_fetch_total{result=\"ok\"} 3",
        "mtasts_policy_fetch_total{result=\"fetch_error\"} 1",
        "mtasts_policy_fetch_total{result=\"invalid_policy\"} 2",
        "mtasts_policy_fetch_total{result=\"no_policy\"} 4",
        "mtasts_policy_fetch_total{result=\"not_modified\"} 5",
        "mtasts_policy_fetch_total{result=\"rate_limited\"} 6",
        "mtasts_max_age_clamped_total 7",
        "mtasts_cache_evicted_total 8",
    ] {
        assert!(rendered.contains(expected), "缺少 {expected}");
    }
}
