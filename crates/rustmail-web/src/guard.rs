//! 会话校验提取器与审计辅助。
//!
//! 认证分两层（安全审计 B-1：面板此前只校验“已登录”，任意邮箱账号都能调用管理 API）：
//! - [`Session`]：已登录即可（`GET /api/me`、`POST /api/logout`）；
//! - [`AdminSession`]：已登录**且**账号是管理员（`/api/users`、`/api/domains`、
//!   `/api/aliases`、`/api/queue`、`/api/stats`、`/api/metrics`、`/api/audit`、
//!   `/api/filters` 等全部管理面）。
//!
//! 管理 handler 一律取 [`AdminSession`]（默认拒绝，新增路由漏写也只会 403 而不是越权）：
//!
//! ```ignore
//! async fn list(State(state): State<AppState>, session: AdminSession) -> ApiResult<...>
//! ```
//!
//! 提取器负责（顺序固定，失败即短路）：
//! 1. Cookie 里的会话 token 存在且未过期 → 否则 `401 unauthenticated`；
//! 2. 会话对应的用户仍存在且启用 → 否则 `401/403`；
//! 3. `AdminSession` 额外要求 `is_admin` → 否则 `403 forbidden`（只记 `authz_denied`）；
//! 4. 对 `POST/PATCH/PUT/DELETE` 校验 `Origin`/`Sec-Fetch-Site` 与 `X-CSRF-Token`
//!    → 否则 `403 origin_mismatch` / `403 csrf_invalid`。

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};

use crate::AppState;
use crate::backend::types::{AuditEvent, AuditResult, User};
use crate::error::{ApiError, code};
use crate::reqctx::{self, is_state_changing};
use crate::session::{COOKIE_NAME, SessionView, cookie_value};
use crate::util::ct_eq;

/// 已认证的会话（不要求管理员：`/api/me`、`/api/logout` 用）。
#[derive(Debug, Clone)]
pub struct Session {
    pub user: User,
    pub session: SessionView,
}

impl FromRequestParts<AppState> for Session {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = session_token(&parts.headers)
            .ok_or_else(|| ApiError::unauthenticated("未登录：缺少会话 Cookie"))?;
        let session = state
            .sessions()
            .get(&token)
            .ok_or_else(|| ApiError::unauthenticated("会话已过期，请重新登录"))?;

        let user = state
            .backends()
            .users
            .get_user(&session.user_id)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::unauthenticated("账号不存在或已被删除"))?;
        if !user.enabled {
            return Err(ApiError::forbidden("账号已被禁用"));
        }

        if is_state_changing(&parts.method) {
            if !reqctx::origin_matches_host(&parts.headers) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    code::ORIGIN_MISMATCH,
                    "跨站请求被拒绝",
                ));
            }
            if !reqctx::fetch_site_is_safe(&parts.headers) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    code::ORIGIN_MISMATCH,
                    "跨站请求被拒绝",
                ));
            }
            let presented = parts
                .headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if !ct_eq(&session.csrf, presented) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    code::CSRF_INVALID,
                    "CSRF token 缺失或不匹配",
                ));
            }
        }

        Ok(Session { user, session })
    }
}

/// 已认证的**管理员**会话。
///
/// 除 [`Session`] 的会话/启用/CSRF 校验外，额外要求 `user.is_admin`：
/// 面板的全部管理接口（用户、域、别名、队列、统计、指标、审计、过滤器）都取这个
/// 提取器；非管理员账号即使知道口令并登录成功，也只能访问 `/api/me`、`/api/logout`。
#[derive(Debug, Clone)]
pub struct AdminSession {
    pub user: User,
    pub session: SessionView,
}

impl FromRequestParts<AppState> for AdminSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = Session::from_request_parts(parts, state).await?;
        if !session.user.is_admin {
            tracing::warn!(
                event = "authz_denied",
                user = %session.user.username,
                target = "web",
                "非管理员账号访问管理 API，已拒绝"
            );
            return Err(ApiError::forbidden("需要管理员权限"));
        }
        Ok(AdminSession {
            user: session.user,
            session: session.session,
        })
    }
}

/// 从 `Cookie` 头里取出会话 token。
pub fn session_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    cookie_value(raw, COOKIE_NAME)
}

/// 写一条审计（失败只记 warn，不影响主流程）。
pub async fn audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: Option<String>,
    peer_ip: Option<String>,
    result: AuditResult,
    detail: Option<String>,
) {
    let event = AuditEvent {
        actor: actor.to_string(),
        action: action.to_string(),
        target,
        peer_ip,
        result,
        detail,
    };
    if let Err(err) = state.backends().audit.record(event).await {
        tracing::warn!(event = "audit_write_failed", action, error = %err, "审计写入失败");
    }
}
