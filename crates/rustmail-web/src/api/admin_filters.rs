//! 管理员**全局**过滤器规则（`scope='global'`，对所有账号生效）。
//!
//! 与用户侧 `/api/filters` 的关系见 `docs/architecture/global-filters.md`：
//!
//! - 全局规则的列表/读/改/删只经本模块，**必须先过 `AdminSession`**；
//! - 用户侧 `/api/filters`（`super::filters`）语义不变：只看得到自己的规则；
//! - 全局规则没有归属账号（`Filter::user` 为空串），用户规则 ID 在这套接口里
//!   一律 `404 not_found`（不泄露用户规则是否存在）；
//! - 校验与用户规则完全相同（复用 [`FilterDraft`]），`PATCH` 是合入语义（后端先读
//!   现有规则再整体校验），`{}` → `400`；
//! - 变更由后端整体失效规则缓存，**不需要重启投递服务**。
//!
//! 后端未接线（`AppState` 没有注入 [`crate::backend::GlobalFilterAdmin`]）时返回
//! `501 not_implemented`，而不是静默成功。

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;

use crate::AppState;
use crate::backend::types::{
    AuditResult, Filter, FilterDraft, FilterPatch, NewFilter, Page, ValidationError,
};
use crate::error::{ApiError, ApiResult};
use crate::extract::{ApiJson, ApiQuery};
use crate::guard::{self, AdminSession};
use crate::reqctx::ClientIp;

use super::filters::FilterPageQuery;

/// `GET /api/admin/filters/global`
pub async fn list(
    State(state): State<AppState>,
    _session: AdminSession,
    ApiQuery(query): ApiQuery<FilterPageQuery>,
) -> ApiResult<Json<Page<Filter>>> {
    let backend = require_global(&state)?;
    let paging = state.paging(query.page, query.per_page);
    Ok(Json(backend.list_global_filters(paging).await?))
}

/// `POST /api/admin/filters/global`
pub async fn create(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<NewFilter>,
) -> ApiResult<(StatusCode, Json<Filter>)> {
    let backend = require_global(&state)?;
    let mut draft = FilterDraft::from(&req);
    draft.validate().map_err(validation)?;
    let filter = backend
        .create_global_filter(draft.into_new_filter())
        .await?;
    guard::audit(
        &state,
        &session.user.username,
        "filter.global.create",
        Some(filter.id.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("新增全局过滤器 {}", filter.name)),
    )
    .await;
    Ok((StatusCode::CREATED, Json(filter)))
}

/// `PATCH /api/admin/filters/global/{id}`
pub async fn update(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
    ApiJson(patch): ApiJson<FilterPatch>,
) -> ApiResult<Json<Filter>> {
    let backend = require_global(&state)?;
    let id = validate_id(&id)?;
    if patch.is_empty() {
        return Err(ApiError::bad_request("请求体为空：至少要修改一个字段"));
    }
    let filter = backend.update_global_filter(&id, patch).await?;
    guard::audit(
        &state,
        &session.user.username,
        "filter.global.update",
        Some(filter.id.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("更新全局过滤器 {}", filter.name)),
    )
    .await;
    Ok(Json(filter))
}

/// `DELETE /api/admin/filters/global/{id}`
pub async fn delete(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let backend = require_global(&state)?;
    let id = validate_id(&id)?;
    backend.delete_global_filter(&id).await?;
    guard::audit(
        &state,
        &session.user.username,
        "filter.global.delete",
        Some(id),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some("删除全局过滤器".to_string()),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

fn require_global(state: &AppState) -> ApiResult<&dyn crate::backend::GlobalFilterAdmin> {
    state.global_filters_backend().ok_or_else(|| {
        ApiError::not_implemented("全局过滤器未接线：二进制层未注入 GlobalFilterAdmin 后端")
    })
}

fn validate_id(raw: &str) -> Result<String, ApiError> {
    if raw.is_empty() || raw.len() > 64 {
        return Err(ApiError::bad_request("资源 id 不合法"));
    }
    Ok(raw.to_string())
}

fn validation(err: ValidationError) -> ApiError {
    ApiError::bad_request(format!("{}: {}", err.field, err.message))
}
