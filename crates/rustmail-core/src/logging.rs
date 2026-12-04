//! 日志初始化。
//!
//! 输出 JSON 行（生产）或人类可读（开发），字段固定，便于 fail2ban / Loki 解析：
//! `event` 字段用于安全事件（`auth_failure`、`authz_denied`、`rate_limited`）。

use tracing_subscriber::EnvFilter;

/// 初始化全局日志。
///
/// - `json=true`：结构化 JSON（生产）
/// - `filter`：EnvFilter 语法，例如 `info,rustmail_smtp=debug`
pub fn init_logging(json: bool, filter: &str) -> Result<(), String> {
    let env_filter = EnvFilter::try_new(filter).map_err(|e| format!("日志过滤器非法: {e}"))?;
    let builder = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(true)
        .with_level(true)
        .with_ansi(!json);
    let result = if json {
        builder.json().try_init()
    } else {
        builder.try_init()
    };
    result.map_err(|e| format!("日志初始化失败: {e}"))
}
