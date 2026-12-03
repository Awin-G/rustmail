//! 出站队列指标（`docs/architecture/queue.md` §8）。
//!
//! 计数器由 worker 在状态迁移处写入；[`OutboundMetricsSnapshot`] 提供
//! Prometheus 文本渲染，`/metrics` 直接拼接即可。

use std::sync::atomic::AtomicU64;

/// 指标计数器（`docs/architecture/queue.md` §8）。
#[derive(Debug, Default)]
pub struct OutboundMetrics {
    pub(super) queue_queue: AtomicU64,
    pub(super) queue_active: AtomicU64,
    pub(super) queue_deferred: AtomicU64,
    pub(super) queue_failed: AtomicU64,
    pub(super) delivery_success: AtomicU64,
    pub(super) delivery_deferred: AtomicU64,
    pub(super) delivery_failed: AtomicU64,
    pub(super) delivery_duration_micros_sum: AtomicU64,
    pub(super) delivery_duration_count: AtomicU64,
    pub(super) bounce_generated: AtomicU64,
    pub(super) bounce_suppressed_null_sender: AtomicU64,
    pub(super) bounce_suppressed_max_depth: AtomicU64,
    pub(super) bounce_suppressed_no_failures: AtomicU64,
    pub(super) bounce_local_delivery_failed: AtomicU64,
    /// 已发出的延迟警告（`Action: delayed`）数。
    pub(super) dsn_delayed_generated: AtomicU64,
    /// 延迟警告被抑制（原消息是 DSN / 空反向路径 / 无失败收件人）数。
    pub(super) dsn_delayed_suppressed: AtomicU64,
    pub(super) recoveries: AtomicU64,
    /// 从 `queue/`/`deferred/` `rename` 到 `active/` 的累计认领条目数。
    pub(super) claim_total: AtomicU64,
    /// MTA-STS `enforce`：策略满足且投递成功（TLS 已由 client 强制校验）。
    pub(super) mtasts_enforced_ok: AtomicU64,
    /// MTA-STS `enforce`：所有候选都因策略（MX 不匹配 / TLS 不可用）被拦下，条目进 deferred。
    pub(super) mtasts_enforced_blocked: AtomicU64,
    /// MTA-STS `testing`：策略不匹配但按机会式放行（RFC 8461 §5 第 2 条）。
    pub(super) mtasts_testing_allowed: AtomicU64,
    /// MTA-STS `testing`：放行但实际没走成 TLS（TLS-RPT 可报告事件，RFC 8461 §6）。
    pub(super) mtasts_testing_tls_failure: AtomicU64,
}

/// 指标快照（`/metrics` 渲染 / 测试断言）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboundMetricsSnapshot {
    pub queue_depth_queue: u64,
    pub queue_depth_active: u64,
    pub queue_depth_deferred: u64,
    pub queue_depth_failed: u64,
    pub delivery_success: u64,
    pub delivery_deferred: u64,
    pub delivery_failed: u64,
    pub delivery_duration_micros: u64,
    pub delivery_duration_count: u64,
    pub bounce_generated: u64,
    pub bounce_suppressed_null_sender: u64,
    pub bounce_suppressed_max_depth: u64,
    pub bounce_suppressed_no_failures: u64,
    pub bounce_local_delivery_failed: u64,
    /// 延迟警告（`Action: delayed`）生成数。
    pub dsn_delayed_generated: u64,
    /// 延迟警告被抑制数（防环）。
    pub dsn_delayed_suppressed: u64,
    pub recoveries: u64,
    /// 当前在飞投递单元数（gauge）。
    pub outbound_in_flight: u64,
    /// 已占用的目标域槽位总数（gauge，各域之和）。
    pub outbound_destination_slots_used: u64,
    /// 累计认领条目数（counter）。
    pub outbound_claim_total: u64,
    pub mtasts_enforced_ok: u64,
    pub mtasts_enforced_blocked: u64,
    pub mtasts_testing_allowed: u64,
    pub mtasts_testing_tls_failure: u64,
}

impl OutboundMetricsSnapshot {
    /// Prometheus 文本格式（每行一个样本，标签值固定）。
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP smtp_queue_depth 出站队列深度（按状态）\n");
        out.push_str("# TYPE smtp_queue_depth gauge\n");
        out.push_str(&format!(
            "smtp_queue_depth{{state=\"queue\"}} {}\n",
            self.queue_depth_queue
        ));
        out.push_str(&format!(
            "smtp_queue_depth{{state=\"active\"}} {}\n",
            self.queue_depth_active
        ));
        out.push_str(&format!(
            "smtp_queue_depth{{state=\"deferred\"}} {}\n",
            self.queue_depth_deferred
        ));
        out.push_str(&format!(
            "smtp_queue_depth{{state=\"failed\"}} {}\n",
            self.queue_depth_failed
        ));
        out.push_str("# HELP smtp_delivery_total 投递结果计数\n");
        out.push_str("# TYPE smtp_delivery_total counter\n");
        out.push_str(&format!(
            "smtp_delivery_total{{result=\"success\"}} {}\n",
            self.delivery_success
        ));
        out.push_str(&format!(
            "smtp_delivery_total{{result=\"deferred\"}} {}\n",
            self.delivery_deferred
        ));
        out.push_str(&format!(
            "smtp_delivery_total{{result=\"failed\"}} {}\n",
            self.delivery_failed
        ));
        out.push_str("# HELP smtp_delivery_duration_seconds 单封出站投递耗时\n");
        out.push_str("# TYPE smtp_delivery_duration_seconds summary\n");
        out.push_str(&format!(
            "smtp_delivery_duration_seconds_sum {:.6}\n",
            self.delivery_duration_micros as f64 / 1_000_000.0
        ));
        out.push_str(&format!(
            "smtp_delivery_duration_seconds_count {}\n",
            self.delivery_duration_count
        ));
        out.push_str("# HELP smtp_bounce_total 退信计数（按原因）\n");
        out.push_str("# TYPE smtp_bounce_total counter\n");
        out.push_str(&format!(
            "smtp_bounce_total{{reason=\"generated\"}} {}\n",
            self.bounce_generated
        ));
        out.push_str(&format!(
            "smtp_bounce_total{{reason=\"null_sender\"}} {}\n",
            self.bounce_suppressed_null_sender
        ));
        out.push_str(&format!(
            "smtp_bounce_total{{reason=\"max_depth\"}} {}\n",
            self.bounce_suppressed_max_depth
        ));
        out.push_str(&format!(
            "smtp_bounce_total{{reason=\"no_failures\"}} {}\n",
            self.bounce_suppressed_no_failures
        ));
        out.push_str(&format!(
            "smtp_bounce_total{{reason=\"local_delivery_failed\"}} {}\n",
            self.bounce_local_delivery_failed
        ));
        out.push_str("# HELP smtp_dsn_delayed_total 延迟警告（Action: delayed）计数\n");
        out.push_str("# TYPE smtp_dsn_delayed_total counter\n");
        out.push_str(&format!(
            "smtp_dsn_delayed_total{{result=\"generated\"}} {}\n",
            self.dsn_delayed_generated
        ));
        out.push_str(&format!(
            "smtp_dsn_delayed_total{{result=\"suppressed\"}} {}\n",
            self.dsn_delayed_suppressed
        ));
        out.push_str("# HELP mtasts_enforced_total MTA-STS 策略应用结果（enforce/testing）\n");
        out.push_str("# TYPE mtasts_enforced_total counter\n");
        out.push_str(&format!(
            "mtasts_enforced_total{{result=\"ok\"}} {}\n",
            self.mtasts_enforced_ok
        ));
        out.push_str(&format!(
            "mtasts_enforced_total{{result=\"blocked\"}} {}\n",
            self.mtasts_enforced_blocked
        ));
        out.push_str(&format!(
            "mtasts_enforced_total{{result=\"testing\"}} {}\n",
            self.mtasts_testing_allowed
        ));
        out.push_str(&format!(
            "mtasts_enforced_total{{result=\"testing_tls_failure\"}} {}\n",
            self.mtasts_testing_tls_failure
        ));
        out.push_str("# HELP outbound_in_flight 当前在飞投递单元数（上限 global_concurrency）\n");
        out.push_str("# TYPE outbound_in_flight gauge\n");
        out.push_str(&format!("outbound_in_flight {}\n", self.outbound_in_flight));
        out.push_str("# HELP outbound_destination_slots_used 已占用的目标域槽位总数（各域之和，每域上限 per_destination_concurrency）\n");
        out.push_str("# TYPE outbound_destination_slots_used gauge\n");
        out.push_str(&format!(
            "outbound_destination_slots_used {}\n",
            self.outbound_destination_slots_used
        ));
        out.push_str("# HELP outbound_claim_total 从 queue/deferred 认领到 active 的累计条目数\n");
        out.push_str("# TYPE outbound_claim_total counter\n");
        out.push_str(&format!(
            "outbound_claim_total {}\n",
            self.outbound_claim_total
        ));
        out
    }
}

/// 单个队列条目的处理结果（并发投递下由各任务返回，主循环汇总进 [`TickReport`]）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryOutcome {
    pub delivered: u64,
    pub deferred: u64,
    pub failed: u64,
    pub expired: u64,
    pub bounced: u64,
    /// 本轮发出的 delayed 通知数。
    pub delayed: u64,
}

impl DeliveryOutcome {
    /// 汇总进一轮 tick 的统计。
    pub fn merge_into(self, report: &mut TickReport) {
        report.delivered += self.delivered;
        report.deferred += self.deferred;
        report.failed += self.failed;
        report.expired += self.expired;
        report.bounced += self.bounced;
        report.delayed += self.delayed;
    }
}

/// 一轮 tick 的统计（测试/日志用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TickReport {
    pub due: usize,
    pub claimed: usize,
    pub delivered: u64,
    pub deferred: u64,
    pub failed: u64,
    pub expired: u64,
    pub bounced: u64,
    pub delayed: u64,
    pub cleaned_failed: usize,
}
