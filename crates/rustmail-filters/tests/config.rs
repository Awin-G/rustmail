//! `FiltersConfig`：默认值、limits 映射与关闭语义。

use std::time::Duration;

use rustmail_filters::FiltersConfig;
use rustmail_filters::engine::DEFAULT_MATCH_TIMEOUT;
use rustmail_filters::rule::MAX_PATTERN_BYTES;

#[test]
fn defaults_enable_filters_with_bounded_budget() {
    let config = FiltersConfig::default();
    assert!(config.enabled, "默认开启");
    assert_eq!(config.timeout_ms, 50);
    assert_eq!(
        config.timeout_ms,
        DEFAULT_MATCH_TIMEOUT.as_millis() as u64,
        "默认预算必须与引擎常量一致"
    );
    assert_eq!(config.max_body_scan_bytes, 1024 * 1024);
    assert_eq!(config.max_cached_users, 16);
    assert!(config.max_rules >= 1);
    assert!(config.max_regex_programs >= 1);
}

#[test]
fn limits_map_timeout_body_scan_and_never_raise_pattern_cap() {
    let config = FiltersConfig {
        max_body_scan_bytes: 4096,
        timeout_ms: 7,
        max_rules: 3,
        max_regex_programs: 2,
        ..FiltersConfig::default()
    };
    let limits = config.limits();
    assert_eq!(limits.match_timeout, Duration::from_millis(7));
    assert_eq!(limits.max_body_scan_bytes, 4096);
    assert_eq!(limits.max_rules, 3);
    assert_eq!(limits.max_regex_programs, 2);
    assert!(
        limits.max_pattern_bytes <= MAX_PATTERN_BYTES,
        "配置不得放宽正则模式上限"
    );
}

#[test]
fn limits_clamp_zero_timeout_and_zero_limits() {
    let config = FiltersConfig {
        timeout_ms: 0,
        max_rules: 0,
        max_regex_programs: 0,
        ..FiltersConfig::default()
    };
    let limits = config.limits();
    assert_eq!(limits.match_timeout, Duration::from_millis(1), "至少 1ms");
    assert_eq!(limits.max_rules, 1);
    assert_eq!(limits.max_regex_programs, 1);
}

#[test]
fn disabled_keeps_other_values() {
    let config = FiltersConfig::disabled();
    assert!(!config.enabled);
    assert_eq!(config.timeout_ms, 50);
    assert_eq!(config.max_body_scan_bytes, 1024 * 1024);
}
