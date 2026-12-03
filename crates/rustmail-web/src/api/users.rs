//! 用户管理：列表 / 详情 / 创建 / 修改 / 删除 / 改密。

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;

use crate::AppState;
use crate::backend::types::{
    AuditResult, NewUser, Page, PasswordChange, User, UserPatch, UserQuery, ValidationError,
    validate_display_name, validate_password, validate_quota_mib, validate_username,
};
use crate::error::{ApiError, ApiResult, code};
use crate::extract::{ApiJson, ApiQuery};
use crate::guard::{self, AdminSession};
use crate::reqctx::ClientIp;

/// `GET /api/users`
pub async fn list(
    State(state): State<AppState>,
    _session: AdminSession,
    ApiQuery(query): ApiQuery<UserQuery>,
) -> ApiResult<Json<Page<User>>> {
    let paging = state.paging(query.page, query.per_page);
    let search = sanitize_search(query.q);
    let page = state
        .backends()
        .users
        .list_users(&crate::backend::UserListQuery {
            search,
            enabled: query.enabled,
            paging: Some(paging),
        })
        .await?;
    Ok(Json(page))
}

/// `GET /api/users/{id}`
pub async fn get(
    State(state): State<AppState>,
    _session: AdminSession,
    Path(id): Path<String>,
) -> ApiResult<Json<User>> {
    let id = validate_id(&id)?;
    state
        .backends()
        .users
        .get_user(&id)
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::not_found("用户不存在"))
}

/// `POST /api/users`
pub async fn create(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<NewUser>,
) -> ApiResult<(StatusCode, Json<User>)> {
    let username = validate_username(&req.username).map_err(validation)?;
    validate_password(&req.password).map_err(validation)?;
    let display_name = validate_display_name(req.display_name.as_deref()).map_err(validation)?;
    let quota_mib = validate_quota_mib(req.quota_mib.unwrap_or(state.config().default_quota_mib))
        .map_err(validation)?;

    let user = state
        .backends()
        .users
        .create_user(NewUser {
            username,
            password: req.password,
            display_name,
            quota_mib: Some(quota_mib),
            is_admin: req.is_admin,
            enabled: req.enabled,
        })
        .await?;
    guard::audit(
        &state,
        &session.user.username,
        "user.create",
        Some(user.id.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("创建用户 {}", user.username)),
    )
    .await;
    Ok((StatusCode::CREATED, Json(user)))
}

/// `PATCH /api/users/{id}`
pub async fn update(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
    ApiJson(mut patch): ApiJson<UserPatch>,
) -> ApiResult<Json<User>> {
    let id = validate_id(&id)?;
    if patch.is_empty() {
        return Err(ApiError::bad_request("请求体为空：至少要修改一个字段"));
    }
    let normalized_display = patch
        .display_name
        .as_ref()
        .map(|dn| validate_display_name(dn.as_deref()))
        .transpose()
        .map_err(validation)?;
    if let Some(display_name) = normalized_display {
        patch.display_name = Some(display_name);
    }
    if let Some(quota_mib) = patch.quota_mib {
        patch.quota_mib = Some(validate_quota_mib(quota_mib).map_err(validation)?);
    }
    if id == session.user.id && (patch.enabled == Some(false) || patch.is_admin == Some(false)) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            code::CANNOT_MODIFY_SELF,
            "不能禁用或降级当前登录账号",
        ));
    }

    let user = state.backends().users.update_user(&id, patch).await?;
    guard::audit(
        &state,
        &session.user.username,
        "user.update",
        Some(user.id.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("更新用户 {}", user.username)),
    )
    .await;
    Ok(Json(user))
}

/// `DELETE /api/users/{id}`
pub async fn delete(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let id = validate_id(&id)?;
    if id == session.user.id {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            code::CANNOT_MODIFY_SELF,
            "不能删除当前登录账号",
        ));
    }
    let username = state
        .backends()
        .users
        .get_user(&id)
        .await?
        .map(|u| u.username)
        .unwrap_or_else(|| id.clone());
    state.backends().users.delete_user(&id).await?;
    state.sessions().revoke_user(&id);
    guard::audit(
        &state,
        &session.user.username,
        "user.delete",
        Some(id),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("删除用户 {username}")),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/users/{id}/password`
pub async fn change_password(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<PasswordChange>,
) -> ApiResult<StatusCode> {
    let id = validate_id(&id)?;
    validate_password(&req.password).map_err(validation)?;
    state
        .backends()
        .users
        .set_password(&id, &req.password)
        .await?;
    let revoked = state.sessions().revoke_user(&id);
    guard::audit(
        &state,
        &session.user.username,
        "user.password",
        Some(id.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("修改密码（撤销 {revoked} 个会话）")),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// 供列表/审计的搜索词：trim、≤128 字节、去控制字符。
fn sanitize_search(raw: Option<String>) -> Option<String> {
    let raw = raw?;
    let cleaned: String = raw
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
