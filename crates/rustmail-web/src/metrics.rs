//! Prometheus 文本格式渲染（`/metrics`，仅本机）。
//!
//! 指标名与 `docs/architecture/overview.md` §6 对齐，前缀统一 `rustmail_`。
//! 自定义计数器（`StatsSnapshot::counters`）由协议 crate 后续注入；名称/标签非法
//! 的一律跳过，避免生成解析不了的文本。

use std::sync::atomic::{AtomicU64, Ordering};

use crate::backend::types::StatsSnapshot;

/// 渲染 Prometheus 文本（`text/plain; version=0.0.4`）。
pub fn render(snapshot: &StatsSnapshot, hostname: &str, version: &str) -> String {
    let mut out = String::with_capacity(2048);
    let m = &snapshot.memory;
    let c = snapshot.connections.normalized();
    let q = &snapshot.queue;
    let d = &snapshot.delivery;
    let s = &snapshot.storage;

    help(&mut out, "rustmail_build_info", "构建信息", "gauge");
    format_line(
        &mut out,
        "rustmail_build_info",
        &[("version", version), ("hostname", hostname)],
        1.0,
    );

    help(
        &mut out,
        "rustmail_uptime_seconds",
        "进程运行时长（秒）",
        "gauge",
    );
    format_line(
        &mut out,
        "rustmail_uptime_seconds",
        &[],
        snapshot.uptime_secs as f64,
    );

    help(
        &mut out,
        "rustmail_memory_rss_bytes",
        "常驻内存（RSS，字节）",
        "gauge",
    );
    format_line(
        &mut out,
        "rustmail_memory_rss_bytes",
        &[],
        m.rss_bytes as f64,
    );
    help(
        &mut out,
        "rustmail_memory_accounted_bytes",
        "记账内存（连接缓冲等，字节）",
        "gauge",
    );
    format_line(
        &mut out,
        "rustmail_memory_accounted_bytes",
        &[],
        m.accounted_bytes as f64,
    );
    help(
        &mut out,
        "rustmail_memory_soft_limit_bytes",
        "内存软上限",
        "gauge",
    );
    format_line(
        &mut out,
        "rustmail_memory_soft_limit_bytes",
        &[],
        m.soft_limit_bytes as f64,
    );
    help(
        &mut out,
        "rustmail_memory_hard_limit_bytes",
        "内存硬上限",
        "gauge",
    );
    format_line(
        &mut out,
        "rustmail_memory_hard_limit_bytes",
        &[],
        m.hard_limit_bytes as f64,
    );

    help(
        &mut out,
        "rustmail_connections",
        "各协议活动连接数",
        "gauge",
    );
    for (kind, value) in [
        ("smtp_active", c.smtp_active),
        ("smtp_idle", c.smtp_idle),
        ("imap_active", c.imap_active),
        ("pop3_active", c.pop3_active),
    ] {
        format_line(
            &mut out,
            "rustmail_connections",
            &[("type", kind)],
            value as f64,
        );
    }

    help(&mut out, "rustmail_queue_depth", "待投递队列深度", "gauge");
    format_line(&mut out, "rustmail_queue_depth", &[], q.depth as f64);
    help(&mut out, "rustmail_queue_deferred", "延迟队列条数", "gauge");
    format_line(&mut out, "rustmail_queue_deferred", &[], q.deferred as f64);
    help(&mut out, "rustmail_queue_failed", "失败队列条数", "gauge");
    format_line(&mut out, "rustmail_queue_failed", &[], q.failed as f64);
    help(
        &mut out,
        "rustmail_queue_oldest_seconds",
        "最老队列项等待秒数",
        "gauge",
    );
    format_line(
        &mut out,
        "rustmail_queue_oldest_seconds",
        &[],
        q.oldest_secs as f64,
    );

    help(
        &mut out,
        "rustmail_delivery_attempts_total",
        "投递尝试次数",
        "counter",
    );
    format_line(
        &mut out,
        "rustmail_delivery_attempts_total",
        &[],
        d.attempts_total as f64,
    );
    help(
        &mut out,
        "rustmail_delivery_success_total",
        "投递成功次数",
        "counter",
    );
    format_line(
        &mut out,
        "rustmail_delivery_success_total",
        &[],
        d.success_total as f64,
    );
    help(
        &mut out,
        "rustmail_delivery_failure_total",
        "投递失败次数",
        "counter",
    );
    format_line(
        &mut out,
        "rustmail_delivery_failure_total",
        &[],
        d.failure_total as f64,
    );
    help(
        &mut out,
        "rustmail_delivery_success_rate",
        "投递成功率（0..1）",
        "gauge",
    );
    format_line(
        &mut out,
        "rustmail_delivery_success_rate",
        &[],
        d.success_rate,
    );
    help(
        &mut out,
        "rustmail_delivery_latency_seconds",
        "投递延迟分位（秒）",
        "gauge",
    );
    format_line(
        &mut out,
        "rustmail_delivery_latency_seconds",
        &[("quantile", "0.5")],
        d.latency_p50_ms as f64 / 1000.0,
    );
    format_line(
        &mut out,
        "rustmail_delivery_latency_seconds",
        &[("quantile", "0.95")],
        d.latency_p95_ms as f64 / 1000.0,
    );

    help(
        &mut out,
        "rustmail_storage_messages",
        "已存储邮件数",
        "gauge",
    );
    format_line(
        &mut out,
        "rustmail_storage_messages",
        &[],
        s.messages as f64,
    );
    help(
        &mut out,
        "rustmail_storage_bytes",
        "已存储邮件字节数",
        "gauge",
    );
    format_line(&mut out, "rustmail_storage_bytes", &[], s.bytes as f64);

    help(
        &mut out,
        "rustmail_scrape_timestamp_seconds",
        "本次采集时间戳（Unix 秒）",
        "gauge",
    );
    format_line(
        &mut out,
        "rustmail_scrape_timestamp_seconds",
        &[],
        snapshot.sampled_at.0 as f64,
    );

    for counter in &snapshot.counters {
        if !valid_metric_name(&counter.name) {
            continue;
        }
        let labels: Vec<(&str, &str)> = counter
            .labels
            .iter()
            .filter(|(k, _)| valid_label_name(k))
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        format_line(&mut out, &counter.name, &labels, counter.value);
    }
    out
}

fn help(out: &mut String, name: &str, help: &str, kind: &str) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
}

fn format_line(out: &mut String, name: &str, labels: &[(&str, &str)], value: f64) {
    out.push_str(name);
    if !labels.is_empty() {
        out.push('{');
        for (i, (k, v)) in labels.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(k);
            out.push_str("=\"");
            escape_label(out, v);
            out.push('"');
        }
        out.push('}');
    }
    out.push(' ');
    // 避免 `inf`/`NaN` 以外的奇怪格式；Prometheus 接受标准浮点。
    if value.is_finite() {
        out.push_str(&format!("{value}"));
    } else {
        out.push('0');
    }
    out.push('\n');
}

fn escape_label(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
}

fn valid_metric_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == ':')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':'))
}

fn valid_label_name(name: &str) -> bool {
    valid_metric_name(name) && !name.starts_with("__")
}

// ---------------------------------------------------------------------------
// 面板认证防护计数器（安全审计 A-1 / A-3）
// ---------------------------------------------------------------------------
//
// 这三个计数器只描述**面板**这条路径（协议侧 SMTP/IMAP/POP3 的认证计数在
// 各自的指标里），用于回答"是不是有人在打登录接口"：
//
// - `stale`：命中历史密码（客户端还没更新密码）——**不计账号失败**，但已经花掉
//   per-IP token，因此洪泛会被 429 拦住（A-3）；
// - `ip_limited`：per-IP 令牌桶拒绝次数（未知用户名的洪水主要在这里）；
// - `busy`：并发闸门排队超时（503），说明 argon2id 槽位被占满。

static AUTH_STALE_TOTAL: AtomicU64 = AtomicU64::new(0);
static AUTH_IP_LIMITED_TOTAL: AtomicU64 = AtomicU64::new(0);
static AUTH_BUSY_TOTAL: AtomicU64 = AtomicU64::new(0);

/// 面板登录命中历史密码（旧密码）。
pub fn record_auth_stale() {
    AUTH_STALE_TOTAL.fetch_add(1, Ordering::Relaxed);
}

/// 面板登录被 per-IP 令牌桶拒绝。
pub fn record_auth_ip_limited() {
    AUTH_IP_LIMITED_TOTAL.fetch_add(1, Ordering::Relaxed);
}

/// 面板认证并发闸门排队超时。
pub fn record_auth_busy() {
    AUTH_BUSY_TOTAL.fetch_add(1, Ordering::Relaxed);
}

/// 追加面板认证防护计数器（`/metrics` 末尾）。
pub fn append_auth_metrics(out: &mut String) {
    help(
        out,
        "rustmail_web_auth_stale_password_total",
        "面板登录命中历史密码的次数（不计账号失败，但计入 per-IP 限速）",
        "counter",
    );
    format_line(
        out,
        "rustmail_web_auth_stale_password_total",
        &[],
        AUTH_STALE_TOTAL.load(Ordering::Relaxed) as f64,
    );
    help(
        out,
        "rustmail_web_auth_ip_limited_total",
        "面板登录被 per-IP 令牌桶拒绝的次数（HTTP 429）",
        "counter",
    );
    format_line(
        out,
        "rustmail_web_auth_ip_limited_total",
        &[],
        AUTH_IP_LIMITED_TOTAL.load(Ordering::Relaxed) as f64,
    );
    help(
        out,
        "rustmail_web_auth_busy_total",
        "面板认证并发闸门排队超时的次数（HTTP 503）",
        "counter",
    );
    format_line(
        out,
        "rustmail_web_auth_busy_total",
        &[],
        AUTH_BUSY_TOTAL.load(Ordering::Relaxed) as f64,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::types::{
        ConnectionStats, DeliveryStats, MemoryStats, MetricCounter, QueueStats, StorageStats,
    };
    use crate::timefmt::Ts;

    fn sample() -> StatsSnapshot {
        StatsSnapshot {
            sampled_at: Ts(1_796_174_625),
            uptime_secs: 3661,
            memory: MemoryStats {
                rss_bytes: 44_040_192,
                ..MemoryStats::default()
            },
            connections: ConnectionStats {
                smtp_active: 2,
                smtp_idle: 3,
                imap_active: 4,
                pop3_active: 1,
                total: 0,
            },
            queue: QueueStats {
                depth: 7,
                ..QueueStats::default()
            },
            delivery: DeliveryStats {
                success_rate: 0.98,
                latency_p95_ms: 1500,
                ..DeliveryStats::default()
            },
            storage: StorageStats {
                messages: 99,
                ..StorageStats::default()
            },
            counters: vec![
                MetricCounter {
                    name: "smtp_sessions_total".to_string(),
                    labels: vec![("state".to_string(), "ok".to_string())],
                    value: 12.0,
                },
                MetricCounter {
                    name: "bad name".to_string(),
                    labels: vec![],
                    value: 1.0,
                },
            ],
        }
    }

    #[test]
    fn renders_core_metrics() {
        let text = render(&sample(), "mail.example.org", "0.1.0");
        assert!(
            text.contains("rustmail_build_info{version=\"0.1.0\",hostname=\"mail.example.org\"} 1")
        );
        assert!(text.contains("rustmail_memory_rss_bytes 44040192"));
        assert!(text.contains("rustmail_connections{type=\"smtp_idle\"} 3"));
        assert!(text.contains("rustmail_queue_depth 7"));
        assert!(text.contains("rustmail_delivery_latency_seconds{quantile=\"0.95\"} 1.5"));
        assert!(text.contains("rustmail_delivery_success_rate 0.98"));
        assert!(text.contains("smtp_sessions_total{state=\"ok\"} 12"));
        assert!(!text.contains("bad name"));
    }

    #[test]
    fn escapes_label_values() {
        let snapshot = StatsSnapshot {
            counters: vec![MetricCounter {
                name: "x_total".to_string(),
                labels: vec![("path".to_string(), "a\"b\\c\nd".to_string())],
                value: 1.0,
            }],
            ..StatsSnapshot::default()
        };
        let text = render(&snapshot, "h", "v");
        assert!(text.contains(r#"x_total{path="a\"b\\c\nd"} 1"#));
    }
}
