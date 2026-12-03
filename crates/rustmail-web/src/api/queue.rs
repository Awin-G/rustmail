//! 出站队列：查看、人工重投、删除。
//!
//! 人工操作全部写审计（`docs/architecture/security.md` §5），重投只改变状态机
//! （回到 `queued`），不重建邮件内容。

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;

use crate::AppState;
use crate::backend::types::{AuditResult, Page, QueueItem, QueueListQuery, QueueQuery};
use crate::error::{ApiError, ApiResult};
use crate::extract::ApiQuery;
use crate::guard::{self, AdminSession};
use crate::reqctx::ClientIp;

/// `GET /api/queue`
pub async fn list(
    State(state): State<AppState>,
    _session: AdminSession,
    ApiQuery(query): ApiQuery<QueueQuery>,
) -> ApiResult<Json<Page<QueueItem>>> {
    let paging = state.paging(query.page, query.per_page);
    let search = query.q.and_then(|q| {
        let cleaned: String = q
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    });
    let page = state
        .backends()
        .queue
        .list_queue(&QueueListQuery {
            state: query.state,
            search,
            paging: Some(paging),
        })
        .await?;
    Ok(Json(page))
}

/// `POST /api/queue/{id}/retry`
pub async fn retry(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let id = validate_id(&id)?;
    state.backends().queue.retry_queue_item(&id).await?;
    guard::audit(
        &state,
        &session.user.username,
        "queue.retry",
        Some(id),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some("人工重投".to_string()),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/queue/{id}`
pub async fn delete(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let id = validate_id(&id)?;
    state.backends().queue.delete_queue_item(&id).await?;
    guard::audit(
        &state,
        &session.user.username,
        "queue.delete",
        Some(id),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some("人工删除队列项".to_string()),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

fn validate_id(raw: &str) -> Result<String, ApiError> {
    if raw.is_empty() || raw.len() > 64 {
        return Err(ApiError::bad_request("资源 id 不合法"));
    }
    Ok(raw.to_string())
}
