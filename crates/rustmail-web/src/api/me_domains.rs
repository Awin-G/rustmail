//! 自带域名（BYOD）用户自助：`/api/me/domains*`（`docs/architecture/byod.md` §4）。
//!
//! 角色基线：全部 handler 只取 `Session`（已登录即可），目标账号一律取自会话，
//! 客户端**不能**指定账号——实现方按 `actor` 隔离，他人域名一律 `404`。
//!
//! | 方法/路径 | 说明 |
//! |---|---|
//! | `GET /api/me/domains` | 自己的域名列表（状态 + 拒绝原因 + 待配置 DNS 记录） |
//! | `POST /api/me/domains` | 提交自有域名（生成 token + 独立 DKIM 密钥） |
//! | `POST /api/me/domains/{id}/verify` | 校验 `<prefix>.<domain>` 的 TXT |
//! | `DELETE /api/me/domains/{id}` | 删除未生效记录（`active` 不可删） |
//!
//! 生效（`active`）前该域**不收信、不允许发信**；审批由管理员在
//! `/api/admin/domains*` 完成（[`super::admin_domains`]）。

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::backend::ByodAdmin;
use crate::backend::ByodError;
use crate::backend::types::{AuditResult, ByodDomain};
use crate::error::{ApiError, ApiResult, code};
use crate::extract::ApiJson;
use crate::guard::{self, Session};
use crate::reqctx::ClientIp;

/// 自有域名列表响应。
#[derive(Debug, Serialize)]
pub struct DomainsPayload {
    /// 按创建时间升序。
    pub items: Vec<ByodDomain>,
    /// 每账号上限（含未生效记录）。
    pub max_domains_per_user: u32,
    /// 验证 TXT 前缀（`<prefix>.<domain>`）。
    pub verify_txt_prefix: String,
}

/// `POST /api/me/domains` 请求体。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewDomain {
    /// 自有域名（大小写不敏感，末尾点会被去掉）。
    pub domain: String,
}

/// `GET /api/me/domains`
pub async fn list(
    State(state): State<AppState>,
    session: Session,
) -> ApiResult<Json<DomainsPayload>> {
    let backend = require_byod(&state)?;
    let items = backend
        .list_domains(&session.user.username)
        .await
        .map_err(byod_error)?;
    Ok(Json(DomainsPayload {
        items,
        max_domains_per_user: backend.max_domains_per_user(),
        verify_txt_prefix: backend.verify_txt_prefix().to_string(),
    }))
}

/// `POST /api/me/domains`
///
/// `201` 返回完整记录（含 5 条待配置 DNS 记录）。域名格式非法 `400`、已被占用 `409`、
/// 超上限 `409 domain_limit`、功能未启用 `501`。
pub async fn create(
    State(state): State<AppState>,
    session: Session,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<NewDomain>,
) -> ApiResult<(StatusCode, Json<ByodDomain>)> {
    let backend = require_byod(&state)?;
    let domain = backend
        .add_domain(&session.user.username, &req.domain)
        .await
        .map_err(byod_error)?;
    guard::audit(
        &state,
        &session.user.username,
        "byod.domain.add",
        Some(domain.id.clone()),
        ip.map(|value| value.to_string()),
        AuditResult::Success,
        Some(format!("提交自有域名 {}", domain.domain)),
    )
    .await;
    Ok((StatusCode::CREATED, Json(domain)))
}

/// `POST /api/me/domains/{id}/verify`
///
/// TXT 不匹配 / 未生效 → `400 verify_failed`（message 带明确原因：查不到记录、值不匹配、
/// 临时 DNS 故障可重试）；成功转 `pending_approval`，等待管理员审批。
pub async fn verify(
    State(state): State<AppState>,
    session: Session,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
) -> ApiResult<Json<ByodDomain>> {
    let backend = require_byod(&state)?;
    let id = validate_id(&id)?;
    let domain = backend
        .verify_domain(&session.user.username, &id)
        .await
        .map_err(byod_error)?;
    guard::audit(
        &state,
        &session.user.username,
        "byod.domain.verify",
        Some(domain.id.clone()),
        ip.map(|value| value.to_string()),
        AuditResult::Success,
        Some(format!("自有域名 {} TXT 校验通过", domain.domain)),
    )
    .await;
    Ok(Json(domain))
}

/// `DELETE /api/me/domains/{id}`
pub async fn delete(
    State(state): State<AppState>,
    session: Session,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let backend = require_byod(&state)?;
    let id = validate_id(&id)?;
    backend
        .delete_domain(&session.user.username, &id)
        .await
        .map_err(byod_error)?;
    guard::audit(
        &state,
        &session.user.username,
        "byod.domain.delete",
        Some(id),
        ip.map(|value| value.to_string()),
        AuditResult::Success,
        Some("删除未生效的自有域名".to_string()),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// 内部辅助（管理端点复用同一套错误映射）
// ---------------------------------------------------------------------------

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

/// [`ByodError`] → HTTP 契约（`docs/architecture/byod.md` §4.1 的映射表）。
pub(crate) fn byod_error(err: ByodError) -> ApiError {
    use ByodError as E;
    match err {
        E::Disabled => ApiError::not_implemented("自带域名功能未启用（[byod] enabled = false）"),
        E::InvalidDomain(message) => ApiError::bad_request(format!("domain: {message}")),
        E::DomainTaken(domain) => ApiError::conflict(format!("域名已被使用：{domain}")),
        E::Limit { max } => ApiError::new(
            StatusCode::CONFLICT,
            code::DOMAIN_LIMIT,
            format!("自有域名数量已达上限（{max} 个，含未生效记录）"),
        ),
        E::NotFound => ApiError::not_found("自有域名不存在"),
        E::Forbidden => ApiError::forbidden("无权操作该域名"),
        E::InvalidState { status } => ApiError::new(
            StatusCode::CONFLICT,
            code::INVALID_DOMAIN_STATE,
            format!("当前状态（{}）不允许该操作", status.as_str()),
        ),
        E::VerifyFailed(message) => {
            ApiError::new(StatusCode::BAD_REQUEST, code::VERIFY_FAILED, message)
        }
        E::Internal(detail) => ApiError::internal("服务内部错误").with_internal(detail),
    }
}
