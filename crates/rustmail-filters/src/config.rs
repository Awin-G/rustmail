//! 投递期过滤器的运行配置（`FiltersConfig`）：开关、正文扫描上限、匹配预算、缓存上限。
//!
//! 二进制层把它交给两处：
//!
//! - [`crate::store::RuleCache`]（[`FiltersConfig::limits`] 决定编译/匹配预算）；
//! - 投递管线（`rustmail-smtp` 的 `DeliveryService::with_filters`）。
//!
//! # 配置来源
//!
//! 唯一来源是 `rustmail-core` 配置文件的 `[filters]` 段（`FiltersSection`，字段与
//! [`FiltersConfig`] 同名一一对应）；本 crate 不能反向依赖 `rustmail-core`，由二进制层
//! 在 `App::build` 里做一次字段映射（见 `crates/rustmail/src/app.rs` 的
//! `filters_config`）。这里不再提供环境变量兜底，避免出现两个事实来源。
//!
//! # 默认值即"开启但无规则零成本"
//!
//! `enabled = true` 时投递管线只为**已缓存且规则集为空**的用户做一次 `HashMap` 查找，
//! 不读 spool、不进 `spawn_blocking`（见 `rustmail-smtp` 的 `delivery::filters`）。

use std::time::Duration;

use crate::engine::{DEFAULT_MATCH_TIMEOUT, DEFAULT_MAX_REGEX_PROGRAMS, DEFAULT_MAX_RULES, Limits};

/// 默认匹配预算（毫秒，与 [`crate::engine::DEFAULT_MATCH_TIMEOUT`] 一致）。
pub const DEFAULT_TIMEOUT_MS: u64 = DEFAULT_MATCH_TIMEOUT.as_millis() as u64;
/// 默认缓存用户数上限（与 `rustmail-core::FiltersSection` 默认值一致）。
pub const DEFAULT_MAX_CACHED_USERS: usize = 16;

/// 投递期过滤器运行配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiltersConfig {
    /// 是否启用投递期过滤（`false` 时投递管线完全不接触规则缓存）。
    pub enabled: bool,
    /// 单封邮件正文最多扫描的字节数（`0` 表示不扫正文，正文规则一律按不匹配处理）。
    pub max_body_scan_bytes: u64,
    /// 单条消息的匹配总预算（毫秒，至少 1）。
    pub timeout_ms: u64,
    /// [`crate::store::RuleCache`] 最多缓存的用户数。
    pub max_cached_users: usize,
    /// 单用户最多编译的规则数（超出跳过并记日志）。
    pub max_rules: usize,
    /// 单用户最多预编译的正则程序数。
    pub max_regex_programs: usize,
}

impl Default for FiltersConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            // 默认只扫正文前 1 MiB：覆盖"头部之后开头一段"的常见规则需求，
            // 与 `rustmail-core::FiltersSection` 默认值一致；需要更多时可配置到 256 MiB。
            max_body_scan_bytes: 1024 * 1024,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_cached_users: DEFAULT_MAX_CACHED_USERS,
            max_rules: DEFAULT_MAX_RULES,
            max_regex_programs: DEFAULT_MAX_REGEX_PROGRAMS,
        }
    }
}

impl FiltersConfig {
    /// 关闭过滤（投递管线行为与接入前完全一致）。
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// 映射成引擎资源上限：正则/规则数限制不会被配置放宽（仍受
    /// [`crate::rule::MAX_PATTERN_BYTES`] 等硬上限约束）。
    pub fn limits(&self) -> Limits {
        let defaults = Limits::default();
        Limits {
            max_rules: self.max_rules.max(1),
            max_regex_programs: self.max_regex_programs.max(1),
            max_pattern_bytes: defaults
                .max_pattern_bytes
                .min(crate::rule::MAX_PATTERN_BYTES),
            match_timeout: Duration::from_millis(self.timeout_ms.max(1)),
            regex_size_limit: defaults.regex_size_limit,
            max_body_scan_bytes: self.max_body_scan_bytes,
        }
    }
}
