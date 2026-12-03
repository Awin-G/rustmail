//! 自带域名（BYOD）管理审批：`/api/admin/domains*`（`docs/architecture/byod.md` §4）。
//!
//! 全部 handler 取 `AdminSession`（非管理员 `403`，默认拒绝）：
//!
//! | 方法/路径 | 说明 |
//! |---|---|
//! | `GET /api/admin/domains` | 待审批列表（`pending_approval`，含 TXT 校验记录） |
//! | `POST /api/admin/domains/{id}/approve` | 批准 → `active`（立刻可收信/发信） |
//! | `POST /api/admin/domains/{id}/reject` | 驳回 → `rejected`（附原因，用户可删除重提） |
//!
//! 列表**不含** DKIM 私钥：审批只需要公钥与 TXT 记录（`docs/architecture/byod.md` §5）。
//! `approve` 成功后实现方会失效路由缓存，SMTP 立即按新状态路由。

use axum::Json;
use axum::extract::{Path, State};
use serde::{Deserialize, Serialize};

use super::me_domains::byod_error;
use crate::AppState;
use crate::backend::ByodAdmin;
use crate::backend::types::{AuditResult, ByodDomain};
use crate::error::{ApiError, ApiResult};
use crate::extract::ApiJson;
use crate::guard::{self, AdminSession};
use crate::reqctx::ClientIp;

/// 待审批列表。
#[derive(Debug, Serialize)]
pub struct PendingDomainsPayload {
    pub items: Vec<ByodDomain>,
}

/// `POST /api/admin/domains/{id}/reject` 请求体。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectDomain {
    /// 驳回原因（1..=512 字节，展示给用户）。
    pub reason: String,
}

/// `GET /api/admin/domains`
pub async fn list(
    State(state): State<AppState>,
    _session: AdminSession,
) -> ApiResult<Json<PendingDomainsPayload>> {
    let backend = require_byod(&state)?;
    let items = backend.list_pending_approval().await.map_err(byod_error)?;
    Ok(Json(PendingDomainsPayload { items }))
}

/// `POST /api/admin/domains/{id}/approve`
pub async fn approve(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
) -> ApiResult<Json<ByodDomain>> {
    let backend = require_byod(&state)?;
    let id = validate_id(&id)?;
    let domain = backend
        .approve_domain(&session.user.username, &id)
        .await
        .map_err(byod_error)?;
    guard::audit(
        &state,
        &session.user.username,
        "byod.domain.approve",
        Some(domain.id.clone()),
        ip.map(|value| value.to_string()),
        AuditResult::Success,
        Some(format!(
            "批准域名 {}（归属 {}）",
            domain.domain, domain.username
        )),
    )
    .await;
    Ok(Json(domain))
}

/// `POST /api/admin/domains/{id}/reject`
pub async fn reject(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<RejectDomain>,
) -> ApiResult<Json<ByodDomain>> {
    let backend = require_byod(&state)?;
    let id = validate_id(&id)?;
    let domain = backend
        .reject_domain(&session.user.username, &id, &req.reason)
        .await
        .map_err(byod_error)?;
    guard::audit(
        &state,
        &session.user.username,
        "byod.domain.reject",
        Some(domain.id.clone()),
        ip.map(|value| value.to_string()),
        AuditResult::Success,
        Some(format!(
            "驳回域名 {}（归属 {}）：{}",
            domain.domain, domain.username, req.reason
        )),
    )
    .await;
    Ok(Json(domain))
}

fn require_byod(state: &AppState) -> ApiResult<&dyn ByodAdmin> {
    state.byod_backend().ok_or_else(|| {
        ApiError::not_implemented(
            "自带域名功能未启用：未注入 ByodAdmin 后端（[byod] enabled = false）",
        )
    })
}

fn validate_id(raw: &str) -> Result<String, ApiError> {
    if raw.is_empty() || raw.len() > 64 || !raw.is_ascii() {
        return Err(ApiError::bad_request("资源 id 不合法"));
    }
    Ok(raw.to_string())
}
