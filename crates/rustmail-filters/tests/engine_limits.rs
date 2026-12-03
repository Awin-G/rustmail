//! 资源上限 / 坏规则跳过 / 超时 / 并发安全测试。

mod common;

use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use rustmail_filters::engine::{
    BODY_CHUNK_BYTES, DEFAULT_MATCH_TIMEOUT, DEFAULT_MAX_BODY_SCAN_BYTES,
    DEFAULT_MAX_REGEX_PROGRAMS, DEFAULT_MAX_RULES, Engine, Limits,
};
use rustmail_filters::message::BodySource;
use rustmail_filters::rule::{MAX_PATTERN_BYTES, Rule};

use common::{TestMessage, compile, compile_ok, rule};

#[test]
fn limits_defaults_match_documented_values() {
    let limits = Limits::default();
    assert_eq!(limits.max_rules, DEFAULT_MAX_RULES);
    assert_eq!(limits.max_regex_programs, DEFAULT_MAX_REGEX_PROGRAMS);
    assert_eq!(limits.max_pattern_bytes, MAX_PATTERN_BYTES);
    assert_eq!(limits.match_timeout, DEFAULT_MATCH_TIMEOUT);
    assert_eq!(limits.match_timeout, Duration::from_millis(50));
    assert_eq!(limits.max_body_scan_bytes, DEFAULT_MAX_BODY_SCAN_BYTES);
    assert_eq!(BODY_CHUNK_BYTES, 64 * 1024);
}

#[test]
fn invalid_regex_is_skipped_and_other_rules_still_run() {
    let bad = rule("bad-regex", "alice", 1, "subject", "regex", "a(", "discard");
    let good = rule("good", "alice", 2, "subject", "contains", "spam", "discard");
    let outcome = compile(vec![bad, good]);
    assert_eq!(outcome.skipped.len(), 1);
    assert_eq!(outcome.skipped[0].rule_id, "bad-regex");
    assert!(
        outcome.skipped[0].reason.contains("正则"),
        "{:?}",
        outcome.skipped
    );
    assert_eq!(outcome.engine.len(), 1);
    let mut message = TestMessage::new().subject("spam");
    assert!(message.evaluate(&outcome.engine).discard);
}

#[test]
fn oversized_regex_pattern_is_rejected_by_limits() {
    let pattern = "a".repeat(MAX_PATTERN_BYTES + 1);
    let bad = rule("huge", "alice", 1, "subject", "regex", &pattern, "discard");
    let outcome = compile(vec![bad]);
    assert_eq!(outcome.skipped.len(), 1);
    assert!(outcome.engine.is_empty());
    assert!(
        outcome.skipped[0].reason.contains("超过上限")
            || outcome.skipped[0].reason.contains("超过")
    );
}

#[test]
fn custom_pattern_limit_is_enforced() {
    let limits = Limits {
        max_pattern_bytes: 8,
        ..Limits::default()
    };
    let rule = rule(
        "g",
        "alice",
        1,
        "subject",
        "matches-glob",
        "*.verylongpattern",
        "discard",
    );
    let outcome = Engine::compile(vec![rule], limits);
    assert_eq!(outcome.skipped.len(), 1);
    assert!(outcome.skipped[0].reason.contains("glob"));
}

#[test]
fn regex_size_limit_rejects_explosive_program() {
    let limits = Limits {
        regex_size_limit: 64,
        ..Limits::default()
    };
    let rule = rule(
        "big",
        "alice",
        1,
        "subject",
        "regex",
        "(a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p){32}",
        "discard",
    );
    let outcome = Engine::compile(vec![rule], limits);
    assert_eq!(
        outcome.skipped.len(),
        1,
        "编译体积超限应被跳过：{:?}",
        outcome.skipped
    );
    assert!(outcome.skipped[0].reason.contains("正则编译失败"));
}

#[test]
fn max_rules_limit_is_enforced() {
    let rules: Vec<Rule> = (0..5)
        .map(|index| {
            rule(
                &format!("r{index}"),
                "alice",
                index as u16,
                "subject",
                "contains",
                "x",
                "discard",
            )
        })
        .collect();
    let limits = Limits {
        max_rules: 2,
        ..Limits::default()
    };
    let outcome = Engine::compile(rules, limits);
    assert_eq!(outcome.engine.len(), 2);
    assert_eq!(outcome.skipped.len(), 3);
    assert!(
        outcome
            .skipped
            .iter()
            .all(|s| s.reason.contains("规则数上限"))
    );
}

#[test]
fn max_regex_programs_limit_is_enforced() {
    let rules: Vec<Rule> = (0..3)
        .map(|index| {
            rule(
                &format!("r{index}"),
                "alice",
                index as u16,
                "subject",
                "regex",
                "^a+$",
                "discard",
            )
        })
        .collect();
    let limits = Limits {
        max_regex_programs: 1,
        ..Limits::default()
    };
    let outcome = Engine::compile(rules, limits);
    assert_eq!(outcome.engine.len(), 1);
    assert_eq!(outcome.skipped.len(), 2);
    assert!(
        outcome
            .skipped
            .iter()
            .all(|s| s.reason.contains("正则程序数"))
    );
}

#[test]
fn body_contains_counts_as_regex_program() {
    let rules = vec![
        rule("b1", "alice", 1, "body", "contains", "x", "discard"),
        rule("b2", "alice", 2, "body", "contains", "y", "discard"),
    ];
    let limits = Limits {
        max_regex_programs: 1,
        ..Limits::default()
    };
    let outcome = Engine::compile(rules, limits);
    assert_eq!(outcome.engine.len(), 1);
    assert_eq!(outcome.skipped.len(), 1);
}

#[test]
fn bad_rules_of_several_kinds_are_all_skipped() {
    let rules = vec![
        rule("ok", "alice", 1, "subject", "contains", "x", "discard"),
        rule("bad-size", "alice", 2, "size", "gt", "abc", "discard"),
        rule("bad-regex", "alice", 3, "subject", "regex", "[", "discard"),
        rule(
            "bad-glob",
            "alice",
            4,
            "body",
            "matches-glob",
            "*",
            "discard",
        ),
        Rule::new(
            "bad-action",
            "alice",
            5,
            rustmail_filters::Condition::new(
                rustmail_filters::Field::Subject,
                rustmail_filters::Op::Contains,
                "x",
            ),
            rustmail_filters::Action::Move("bad/name".to_string()),
        ),
    ];
    let outcome = compile(rules);
    assert_eq!(outcome.engine.len(), 1, "只有 ok 规则可用");
    assert_eq!(outcome.skipped.len(), 4);
    let ids: Vec<&str> = outcome.skipped.iter().map(|s| s.rule_id.as_str()).collect();
    for expected in ["bad-size", "bad-regex", "bad-glob", "bad-action"] {
        assert!(ids.contains(&expected), "缺少 {expected}: {ids:?}");
    }
}

#[test]
fn zero_timeout_marks_timed_out_without_actions() {
    let limits = Limits {
        match_timeout: Duration::ZERO,
        ..Limits::default()
    };
    let outcome = Engine::compile(
        vec![rule("r", "alice", 1, "subject", "contains", "x", "discard")],
        limits,
    );
    let mut message = TestMessage::new().subject("x");
    let result = message.evaluate(&outcome.engine);
    assert!(result.timed_out);
    assert!(result.is_noop());
}

#[test]
fn slow_body_reader_times_out() {
    let limits = Limits {
        match_timeout: Duration::from_millis(5),
        ..Limits::default()
    };
    let outcome = Engine::compile(
        vec![rule("b", "alice", 1, "body", "suffix", "zzz", "discard")],
        limits,
    );
    let mut message = TestMessage::new();
    message.body = BodySource::reader(SlowReader::new(Duration::from_millis(20), 64));
    let result = message.evaluate(&outcome.engine);
    assert!(result.timed_out, "慢速正文读取应触发匹配超时");
    assert!(!result.discard);
    assert!(result.body_bytes_read > 0);
}

#[test]
fn timeout_keeps_matches_resolved_before_body_scan() {
    let limits = Limits {
        match_timeout: Duration::from_millis(5),
        ..Limits::default()
    };
    let rules = vec![
        rule(
            "tag",
            "alice",
            1,
            "subject",
            "contains",
            "x",
            "add-flag:\\Seen",
        ),
        rule("body", "alice", 2, "body", "suffix", "zzz", "discard"),
    ];
    let outcome = Engine::compile(rules, limits);
    let mut message = TestMessage::new().subject("x");
    message.body = BodySource::reader(SlowReader::new(Duration::from_millis(20), 64));
    let result = message.evaluate(&outcome.engine);
    assert!(result.timed_out);
    assert_eq!(result.matched_rules, vec!["tag"]);
    assert!(!result.discard, "未判定的正文规则按不匹配处理");
}

#[test]
fn body_scan_does_not_wait_for_slow_reader_once_settled() {
    let engine = compile_ok(vec![rule(
        "b",
        "alice",
        1,
        "body",
        "contains",
        "early marker",
        "discard",
    )]);
    let mut message = TestMessage::new();
    message.body = BodySource::reader(SlowReader::with_data(
        Duration::from_millis(30),
        4096,
        b"an early marker at the top of the body".to_vec(),
    ));
    let result = message.evaluate(&engine);
    assert!(result.discard);
    assert!(!result.timed_out, "命中后应立即停止读取");
    assert_eq!(result.body_bytes_read, 38);
}

#[test]
fn body_scan_byte_cap_truncates() {
    let limits = Limits {
        max_body_scan_bytes: 128,
        ..Limits::default()
    };
    let outcome = Engine::compile(
        vec![rule("b", "alice", 1, "body", "suffix", "never", "discard")],
        limits,
    );
    let mut message = TestMessage::new().body(vec![b'a'; 4096]);
    let result = message.evaluate(&outcome.engine);
    assert!(result.body_truncated);
    assert!(!result.discard);
    assert!(result.body_bytes_read <= 4096);
}

#[test]
fn body_read_error_is_isolated() {
    let engine = compile_ok(vec![rule(
        "b", "alice", 1, "body", "contains", "x", "discard",
    )]);
    let mut message = TestMessage::new();
    message.body = BodySource::reader(FailingReader);
    let result = message.evaluate(&engine);
    assert!(result.body_error);
    assert!(!result.discard);
}

#[test]
fn streaming_reader_never_sees_whole_message_buffer() {
    let total = 4 * 1024 * 1024;
    let max_request = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new(AtomicUsize::new(0));
    let mut body = b"header-ish marker\n".to_vec();
    body.resize(total, b'.');
    let reader = CountingReader {
        data: body,
        position: 0,
        max_request: Arc::clone(&max_request),
        reads: Arc::clone(&reads),
    };
    let engine = compile_ok(vec![rule(
        "b",
        "alice",
        1,
        "body",
        "suffix",
        "never-appears",
        "discard",
    )]);
    let mut message = TestMessage::new();
    message.body = BodySource::reader(reader);
    let result = message.evaluate(&engine);
    assert!(
        result.body_bytes_read as usize == total,
        "suffix 规则需读到底"
    );
    assert_eq!(
        max_request.load(Ordering::Relaxed),
        BODY_CHUNK_BYTES,
        "单次 read 的缓冲不得随邮件增长"
    );
    assert!(reads.load(Ordering::Relaxed) >= total / BODY_CHUNK_BYTES);
}

#[test]
fn engine_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Engine>();
    assert_send_sync::<rustmail_filters::store::RuleCache>();
    assert_send_sync::<rustmail_filters::store::StaticRules>();
}

#[test]
fn concurrent_evaluation_is_consistent() {
    let engine = Arc::new(compile_ok(vec![
        rule("drop", "alice", 1, "subject", "contains", "spam", "discard"),
        rule(
            "tag",
            "alice",
            2,
            "subject",
            "contains",
            "invoice",
            "add-flag:\\Flagged",
        ),
    ]));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let engine = Arc::clone(&engine);
        handles.push(thread::spawn(move || {
            for _ in 0..100 {
                let mut spam = TestMessage::new().subject("spam");
                assert!(spam.evaluate(&engine).discard);
                let mut invoice = TestMessage::new().subject("invoice");
                let outcome = invoice.evaluate(&engine);
                assert_eq!(outcome.matched_rules, vec!["tag"]);
            }
        }));
    }
    for handle in handles {
        handle.join().expect("并发求值线程不应 panic");
    }
}

/// 每次 `read` 都先 sleep 的正文源（模拟慢速 spool / 超时场景）。
struct SlowReader {
    delay: Duration,
    chunk: usize,
    data: Vec<u8>,
    position: usize,
}

impl SlowReader {
    fn new(delay: Duration, chunk: usize) -> Self {
        Self::with_data(delay, chunk, vec![b'a'; chunk * 4])
    }

    fn with_data(delay: Duration, chunk: usize, data: Vec<u8>) -> Self {
        Self {
            delay,
            chunk,
            data,
            position: 0,
        }
    }
}

impl Read for SlowReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        thread::sleep(self.delay);
        if self.position >= self.data.len() {
            return Ok(0);
        }
        let size = buf
            .len()
            .min(self.chunk)
            .min(self.data.len() - self.position);
        buf[..size].copy_from_slice(&self.data[self.position..self.position + size]);
        self.position += size;
        Ok(size)
    }
}

/// 第一次读取就报错的正文源。
struct FailingReader;

impl Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("模拟 spool 读取失败"))
    }
}

/// 记录单次 read 请求缓冲大小与读取次数的正文源。
struct CountingReader {
    data: Vec<u8>,
    position: usize,
    max_request: Arc<AtomicUsize>,
    reads: Arc<AtomicUsize>,
}

impl Read for CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.max_request.fetch_max(buf.len(), Ordering::Relaxed);
        self.reads.fetch_add(1, Ordering::Relaxed);
        if self.position >= self.data.len() {
            return Ok(0);
        }
        let size = buf.len().min(self.data.len() - self.position);
        buf[..size].copy_from_slice(&self.data[self.position..self.position + size]);
        self.position += size;
        Ok(size)
    }
}
