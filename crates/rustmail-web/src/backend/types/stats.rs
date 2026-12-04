//! 运行统计与时间序列模型（web-api.md §6.6）。

use serde::{Deserialize, Serialize};

use crate::timefmt::Ts;

// ---------------------------------------------------------------------------
// 统计
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryStats {
    pub rss_bytes: u64,
    pub accounted_bytes: u64,
    pub soft_limit_bytes: u64,
    pub hard_limit_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionStats {
    pub smtp_active: u32,
    pub smtp_idle: u32,
    pub imap_active: u32,
    pub pop3_active: u32,
    /// 由 handler 归一化（= 四个字段之和），后端可不填。
    pub total: u32,
}

impl ConnectionStats {
    pub fn sum(&self) -> u32 {
        self.smtp_active + self.smtp_idle + self.imap_active + self.pop3_active
    }

    pub fn normalized(mut self) -> Self {
        self.total = self.total.max(self.sum());
        self
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct QueueStats {
    pub depth: u64,
    pub deferred: u64,
    pub failed: u64,
    pub oldest_secs: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct DeliveryStats {
    pub attempts_total: u64,
    pub success_total: u64,
    pub failure_total: u64,
    /// 0.0..=1.0；无投递记录时为 0。
    pub success_rate: f64,
    pub latency_p50_ms: u64,
    pub latency_p95_ms: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageStats {
    pub messages: u64,
    pub bytes: u64,
}

/// 自定义计数器（Prometheus 透传，供协议 crate 后续接入）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MetricCounter {
    pub name: String,
    pub labels: Vec<(String, String)>,
    pub value: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StatsSnapshot {
    pub sampled_at: Ts,
    pub uptime_secs: u64,
    pub memory: MemoryStats,
    pub connections: ConnectionStats,
    pub queue: QueueStats,
    pub delivery: DeliveryStats,
    pub storage: StorageStats,
    #[serde(default)]
    pub counters: Vec<MetricCounter>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct StatsPoint {
    pub ts: Ts,
    pub memory_rss_bytes: u64,
    pub memory_accounted_bytes: u64,
    pub connections_total: u32,
    pub queue_depth: u64,
    pub delivery_success_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StatsHistory {
    pub range: String,
    pub step_secs: u32,
    pub points: Vec<StatsPoint>,
}

/// 仪表盘时间范围（`?range=1h`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsRange {
    M15,
    H1,
    H6,
    D1,
}

impl StatsRange {
    pub fn parse(raw: Option<&str>) -> Option<Self> {
        match raw.unwrap_or("1h") {
            "15m" => Some(StatsRange::M15),
            "1h" => Some(StatsRange::H1),
            "6h" => Some(StatsRange::H6),
            "24h" => Some(StatsRange::D1),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            StatsRange::M15 => "15m",
            StatsRange::H1 => "1h",
            StatsRange::H6 => "6h",
            StatsRange::D1 => "24h",
        }
    }

    pub fn span_secs(self) -> i64 {
        match self {
            StatsRange::M15 => 15 * 60,
            StatsRange::H1 => 60 * 60,
            StatsRange::H6 => 6 * 60 * 60,
            StatsRange::D1 => 24 * 60 * 60,
        }
    }

    pub fn step_secs(self) -> u32 {
        match self {
            StatsRange::M15 => 30,
            StatsRange::H1 => 60,
            StatsRange::H6 => 300,
            StatsRange::D1 => 900,
        }
    }

    /// 最多点数（防止后端返回无界数组）。
    pub fn max_points(self) -> usize {
        (self.span_secs() / i64::from(self.step_secs())) as usize + 2
    }
}
