//! 服务端邮件过滤器（规则 CRUD）。
//!
//! 执行语义（匹配/动作）由 store/smtp 侧实现；本层只做**契约校验**：
//! - 名称 1..=64 字符、值 1..=512 字节且无控制字符；
//! - `size` 字段只接受 `gt`/`lt` 且值必须是整数；
//! - `field=header` 必须带合法的 `header_name`（可见 ASCII、不含冒号、≤64 字节）；
//! - `move`/`copy`/`tag`/`forward`/`redirect` 必须带 target；
//! - 优先级 0..=1000。
//!
//! **身份隔离**：规则归属账号只取自会话（`AdminSession.user.username`），客户端
//! 不能指定；列表只看自己的规则，修改/删除他人规则由后端返回 `Forbidden`（403）。
//!
//! PATCH 是合入语义：先读现有规则，把 patch 合并后再整体校验，避免出现
//! "改 action 但漏给 target"/"改成 header 但漏给头名"的非法中间态。

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;

use crate::AppState;
use crate::backend::types::{
    AuditResult, Filter, FilterDraft, FilterPatch, NewFilter, Page, ValidationError,
};
use crate::error::{ApiError, ApiResult};
use crate::extract::{ApiJson, ApiQuery};
use crate::guard::{self, Session};
use crate::reqctx::ClientIp;

#[derive(Debug, Default, serde::Deserialize)]
pub struct FilterPageQuery {
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

/// `GET /api/filters`（只返回当前登录账号自己的规则）
pub async fn list(
    State(state): State<AppState>,
    session: Session,
    ApiQuery(query): ApiQuery<FilterPageQuery>,
) -> ApiResult<Json<Page<Filter>>> {
    let paging = state.paging(query.page, query.per_page);
    let page = state
        .backends()
        .filters
        .list_filters(&session.user.username, paging)
        .await?;
    Ok(Json(page))
}

/// `POST /api/filters`（`user` 归属取自会话）
pub async fn create(
    State(state): State<AppState>,
    session: Session,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<NewFilter>,
) -> ApiResult<(StatusCode, Json<Filter>)> {
    let mut draft = FilterDraft::from(&req);
    draft.validate().map_err(validation)?;
    let filter = state
        .backends()
        .filters
        .create_filter(&session.user.username, draft.into_new_filter())
        .await?;
    guard::audit(
        &state,
        &session.user.username,
        "filter.create",
        Some(filter.id.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("新增过滤器 {}", filter.name)),
    )
    .await;
    Ok((StatusCode::CREATED, Json(filter)))
}

/// `PATCH /api/filters/{id}`
pub async fn update(
    State(state): State<AppState>,
    session: Session,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
    ApiJson(patch): ApiJson<FilterPatch>,
) -> ApiResult<Json<Filter>> {
    let id = validate_id(&id)?;
    if patch.is_empty() {
        return Err(ApiError::bad_request("请求体为空：至少要修改一个字段"));
    }
    let actor = session.user.username.as_str();
    let existing = state
        .backends()
        .filters
        .get_filter(actor, &id)
        .await?
        .ok_or_else(|| ApiError::not_found("过滤器不存在"))?;

    let mut draft = FilterDraft::from(&existing);
    draft.apply(&patch);
    draft.validate().map_err(validation)?;

    let filter = state
        .backends()
        .filters
        .update_filter(actor, &id, draft.into_patch())
        .await?;
    guard::audit(
        &state,
        &session.user.username,
        "filter.update",
        Some(filter.id.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("更新过滤器 {}", filter.name)),
    )
    .await;
    Ok(Json(filter))
}

/// `DELETE /api/filters/{id}`
pub async fn delete(
    State(state): State<AppState>,
    session: Session,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let id = validate_id(&id)?;
    state
        .backends()
        .filters
        .delete_filter(&session.user.username, &id)
        .await?;
    guard::audit(
        &state,
        &session.user.username,
        "filter.delete",
        Some(id),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some("删除过滤器".to_string()),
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

fn validation(err: ValidationError) -> ApiError {
    ApiError::bad_request(format!("{}: {}", err.field, err.message))
}
