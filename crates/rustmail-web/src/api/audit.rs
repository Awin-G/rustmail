//! 审计日志查询（只读；写入走各 handler 内部调用）。
//!
//! 过滤条件：`actor`、`action`、`result`、`since`、`until`（RFC 3339）。
//! 时间范围颠倒返回 400，避免后端做无意义扫描。

use axum::Json;
use axum::extract::State;

use crate::AppState;
use crate::backend::types::{AuditEntry, AuditListQuery, AuditQuery, Page};
use crate::error::{ApiError, ApiResult};
use crate::extract::ApiQuery;
use crate::guard::AdminSession;

/// `GET /api/audit`
pub async fn list(
    State(state): State<AppState>,
    _session: AdminSession,
    ApiQuery(query): ApiQuery<AuditQuery>,
) -> ApiResult<Json<Page<AuditEntry>>> {
    let actor = clean(query.actor, 64)?;
    let action = clean(query.action, 64)?;
    if let (Some(since), Some(until)) = (query.since, query.until)
        && since > until
    {
        return Err(ApiError::bad_request("since 不能晚于 until"));
    }
    let paging = state.paging(query.page, query.per_page);
    let page = state
        .backends()
        .audit
        .list_audit(&AuditListQuery {
            actor,
            action,
            result: query.result,
            since: query.since,
            until: query.until,
            paging: Some(paging),
        })
        .await?;
    Ok(Json(page))
}

fn clean(raw: Option<String>, max: usize) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect();
    if cleaned.is_empty() {
        Ok(None)
    } else {
        Ok(Some(cleaned))
    }
}
