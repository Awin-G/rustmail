//! 域名与别名管理。
//!
//! MVP 语义（`docs/DECISIONS.md` D18–D20）：
//! - 内置域来自 `server.domains`，**只读**：`POST` 走 BYOD 占位（501），`DELETE` 返回 403；
//! - 别名（alias）是本地寻址规则，`address` 必须是本机域，`target` 是本地用户或完整地址。

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;

use crate::AppState;
use crate::backend::types::{
    Alias, AliasQuery, AuditResult, Domain, NewAlias, Page, ValidationError, validate_alias_target,
    validate_domain_name, validate_email_address,
};
use crate::error::{ApiError, ApiResult};
use crate::extract::{ApiJson, ApiQuery};
use crate::guard::{self, AdminSession};
use crate::reqctx::ClientIp;

/// `GET /api/domains`：返回全部域（数量受配置约束，不分页）。
pub async fn list_domains(
    State(state): State<AppState>,
    _session: AdminSession,
) -> ApiResult<Json<Vec<Domain>>> {
    Ok(Json(state.backends().routing.list_domains().await?))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDomain {
    pub name: String,
}

/// `POST /api/domains`：BYOD 占位，MVP 返回 501（契约先定、能力后加）。
pub async fn create_domain(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<CreateDomain>,
) -> ApiResult<(StatusCode, Json<Domain>)> {
    let name = validate_domain_name(&req.name).map_err(validation)?;
    let domain = state.backends().routing.create_domain(name).await?;
    guard::audit(
        &state,
        &session.user.username,
        "domain.create",
        Some(domain.name.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some("新增自定义域".to_string()),
    )
    .await;
    Ok((StatusCode::CREATED, Json(domain)))
}

/// `DELETE /api/domains/{name}`：内置域只读。
pub async fn delete_domain(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    let name = validate_domain_name(&name).map_err(validation)?;
    state.backends().routing.delete_domain(&name).await?;
    guard::audit(
        &state,
        &session.user.username,
        "domain.delete",
        Some(name),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some("删除自定义域".to_string()),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/aliases`
pub async fn list_aliases(
    State(state): State<AppState>,
    _session: AdminSession,
    ApiQuery(query): ApiQuery<AliasQuery>,
) -> ApiResult<Json<Page<Alias>>> {
    let paging = state.paging(query.page, query.per_page);
    let search = sanitize(query.q);
    let page = state
        .backends()
        .routing
        .list_aliases(&crate::backend::AliasListQuery {
            search,
            paging: Some(paging),
        })
        .await?;
    Ok(Json(page))
}

/// `POST /api/aliases`
pub async fn create_alias(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<NewAlias>,
) -> ApiResult<(StatusCode, Json<Alias>)> {
    let address = validate_email_address(&req.address).map_err(validation)?;
    let target = validate_alias_target(&req.target).map_err(validation)?;
    let alias = state
        .backends()
        .routing
        .create_alias(NewAlias {
            address,
            target,
            enabled: req.enabled,
        })
        .await?;
    guard::audit(
        &state,
        &session.user.username,
        "alias.create",
        Some(alias.id.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("{} → {}", alias.address, alias.target)),
    )
    .await;
    Ok((StatusCode::CREATED, Json(alias)))
}

/// `DELETE /api/aliases/{id}`
pub async fn delete_alias(
    State(state): State<AppState>,
    session: AdminSession,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let id = validate_id(&id)?;
    state.backends().routing.delete_alias(&id).await?;
    guard::audit(
        &state,
        &session.user.username,
        "alias.delete",
        Some(id),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some("删除别名".to_string()),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

fn sanitize(raw: Option<String>) -> Option<String> {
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
