//! 统计与 Prometheus 指标。
//!
//! - `GET /api/stats`：仪表盘瞬时快照（内存/连接/队列/投递/存储）；
//! - `GET /api/stats/history?range=15m|1h|6h|24h`：图表时间序列（后端降采样）；
//! - `GET /metrics`、`GET /api/metrics`：Prometheus 文本，**仅本机回环**可访问
//!   （`docs/architecture/security.md` §5，由 nginx 白名单或本机 scrape）。

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::AppState;
use crate::VERSION;
use crate::backend::types::{StatsHistory, StatsRange, StatsSnapshot};
use crate::error::{ApiError, ApiResult, code};
use crate::extract::ApiQuery;
use crate::guard::AdminSession;
use crate::metrics;
use crate::reqctx::ClientIp;
use crate::timefmt::Ts;

/// `GET /api/stats`
pub async fn snapshot(
    State(state): State<AppState>,
    _session: AdminSession,
) -> ApiResult<Json<StatsSnapshot>> {
    let mut snapshot = state.backends().stats.snapshot().await?;
    snapshot.connections = snapshot.connections.normalized();
    if snapshot.uptime_secs == 0 {
        snapshot.uptime_secs = state.uptime_secs();
    }
    Ok(Json(snapshot))
}

#[derive(Debug, Default, Deserialize)]
pub struct HistoryQuery {
    #[serde(default)]
    pub range: Option<String>,
}

/// `GET /api/stats/history`
pub async fn history(
    State(state): State<AppState>,
    _session: AdminSession,
    ApiQuery(query): ApiQuery<HistoryQuery>,
) -> ApiResult<Json<StatsHistory>> {
    let range = StatsRange::parse(query.range.as_deref())
        .ok_or_else(|| ApiError::bad_request("range 只支持 15m / 1h / 6h / 24h"))?;
    let until = Ts::now();
    let since = Ts(until.0 - range.span_secs());
    let mut points = state
        .backends()
        .stats
        .history(since, until, range.step_secs(), range.max_points())
        .await?;
    if points.len() > range.max_points() {
        points.truncate(range.max_points());
    }
    Ok(Json(StatsHistory {
        range: range.as_str().to_string(),
        step_secs: range.step_secs(),
        points,
    }))
}

/// `GET /metrics`（以及 `/api/metrics` 别名）。
pub async fn metrics(State(state): State<AppState>, ClientIp(ip): ClientIp) -> ApiResult<Response> {
    if !ip.is_some_and(|ip| ip.is_loopback()) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            code::FORBIDDEN,
            "Prometheus 指标只允许本机访问",
        ));
    }
    let mut snapshot = state.backends().stats.snapshot().await?;
    snapshot.connections = snapshot.connections.normalized();
    let mut text = metrics::render(&snapshot, &state.config().hostname, VERSION);
    if let Some(extra) = state.extra_metrics() {
        let appended = extra();
        if !appended.is_empty() {
            text.push_str(&appended);
        }
    }
    // 面板认证防护计数器（per-IP 限流 / 旧密码 / 闸门超时，审计 A-1 / A-3）。
    metrics::append_auth_metrics(&mut text);
    let mut response = text.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(response)
}
