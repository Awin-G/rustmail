//! 认证：登录、登出（当前账号档案/自助接口见 [`super::me`]）。
//!
//! 安全要点（`docs/architecture/security.md` §2、`docs/architecture/web-api.md` §3）：
//! - 登录失败按 `(归一后的主名, 客户端 IP)` 限速，失败日志固定 `event=auth_failure`
//!   （fail2ban 接口）；`alice@任意域` / `ALICE` / 附加登录名共享同一个桶（审计 A-4）；
//! - 认证尝试先过 **per-IP 令牌桶**（与用户名无关，未知用户不能更便宜）与
//!   **并发闸门**（排队超时 503）：未认证的并发请求既不会堆阻塞线程，也不会
//!   无限跑 19MiB argon2id（审计 A-1）；
//! - 失败一律返回 `401 invalid_credentials`，不区分"用户不存在/密码错/账号禁用"；
//! - 成功后签发内存会话 + 独立 CSRF token，Cookie 为 `HttpOnly; SameSite=Strict`；
//! - 登录本身也校验 `Origin`，防 login CSRF。

use std::net::IpAddr;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use super::ServerInfo;
use crate::AppState;
use crate::backend::AuthDecision;
use crate::backend::types::{AuditResult, User};
use crate::error::{ApiError, ApiResult, code};
use crate::extract::ApiJson;
use crate::guard::{self, Session};
use crate::ratelimit::{AuthGateError, IpAuthVerdict};
use crate::reqctx::{ClientIp, fetch_site_is_safe, origin_matches_host};
use crate::session::{COOKIE_NAME, session_cookie};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct AuthPayload {
    pub user: User,
    pub csrf_token: String,
    pub server: ServerInfo,
}

/// `POST /api/login`
pub async fn login(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: axum::http::HeaderMap,
    ApiJson(req): ApiJson<LoginRequest>,
) -> ApiResult<Response> {
    if !origin_matches_host(&headers) || !fetch_site_is_safe(&headers) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            code::ORIGIN_MISMATCH,
            "跨站登录请求被拒绝",
        ));
    }

    let username = req.username.trim();
    if username.is_empty() || username.len() > 64 {
        return Err(ApiError::bad_request("用户名不能为空且不超过 64 字节"));
    }
    if req.password.is_empty() || req.password.len() > 256 {
        return Err(ApiError::bad_request("密码不能为空且不超过 256 字节"));
    }

    let normalized = username.to_ascii_lowercase();

    // 安全审计 A-1/A-3：per-IP 令牌桶**在密码计算之前**扣 token，且与用户名无关 ——
    // 未知用户名、禁用账号、旧密码命中都不能比"正常错密码"更便宜。桶空直接 429。
    if let IpAuthVerdict::Limited { retry_after_secs } = state.ip_auth().check_and_consume(ip) {
        crate::metrics::record_auth_ip_limited();
        tracing::warn!(
            event = "auth_ip_limited",
            peer_ip = %ip_key(ip),
            target = "web",
            "面板登录 per-IP 限流（认证尝试过于频繁）"
        );
        audit_login(
            &state,
            username,
            ip,
            AuditResult::Failure,
            "登录尝试过于频繁（per-IP 限流）",
        )
        .await;
        return Err(ApiError::rate_limited(retry_after_secs));
    }

    // 安全审计 A-4：限速键用归一后的**主名**，`alice` / `alice@域` / `ALICE` / 附加登录名
    // 共享同一个桶；原实现用原始提交串，加个 `@域` 就能分裂限速窗口。
    let key = format!("{}|{}", state.login_rate_key(&normalized).await, ip_key(ip));
    if let crate::session::LoginGate::Blocked { retry_after_secs } = state.limiter().check(&key) {
        audit_login(
            &state,
            username,
            ip,
            AuditResult::Failure,
            "登录被限速（锁定中）",
        )
        .await;
        return Err(ApiError::rate_limited(retry_after_secs));
    }

    // 安全审计 A-1：认证并发闸门。排队是**异步**的（不占 worker 线程），
    // 超过排队上限/超时返回 503，绝不无限堆积 `spawn_blocking` 里的 argon2id 工作集。
    let _gate = match state
        .auth_gate()
        .acquire(state.config().auth_wait_timeout)
        .await
    {
        Ok(permit) => permit,
        Err(AuthGateError::Busy) => {
            crate::metrics::record_auth_busy();
            tracing::warn!(
                event = "auth_busy",
                peer_ip = %ip_key(ip),
                target = "web",
                "面板认证并发闸门排队超时"
            );
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                code::SERVICE_UNAVAILABLE,
                "认证服务繁忙，请稍后重试",
            ));
        }
    };

    match state
        .backends()
        .users
        .authenticate(&normalized, &req.password)
        .await
    {
        Ok(AuthDecision::User(user)) => {
            state.limiter().record_success(&key);
            if let Err(err) = state.backends().users.touch_login(&user).await {
                tracing::warn!(event = "touch_login_failed", error = %err, "更新最近登录时间失败");
            }
            let Some(session) = state.sessions().create(&user.id, &user.username) else {
                return Err(ApiError::internal("生成会话失败").with_internal("RNG 不可用"));
            };
            audit_login(&state, &user.username, ip, AuditResult::Success, "面板登录").await;
            let cookie = cookie_header(&state, &session.token, session.expires_in_secs);
            Ok(with_cookie(
                StatusCode::OK,
                cookie,
                Json(AuthPayload {
                    user,
                    csrf_token: session.csrf,
                    server: ServerInfo::from_state(&state),
                }),
            ))
        }
        // 旧密码：客户端改密后还没更新密码，属于**预期内**的合法重试，
        // 不是爆破。应答与 `Rejected` 完全一致（401 invalid_credentials），
        // 但不累加登录限速、也不写 `"管理面板登录失败"`（fail2ban 规则不命中），
        // 否则几秒内重试就会把来源 IP 送进 fail2ban 黑名单。
        Ok(AuthDecision::StalePassword) => {
            crate::metrics::record_auth_stale();
            let safe_user: String = username
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            tracing::info!(
                event = "auth_stale_password",
                user = %safe_user,
                peer_ip = %ip_key(ip),
                target = "web",
                "面板登录使用旧密码"
            );
            audit_login(
                &state,
                &safe_user,
                ip,
                AuditResult::Failure,
                "密码为历史密码（已改密，客户端待更新）",
            )
            .await;
            Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                code::INVALID_CREDENTIALS,
                "用户名或密码错误",
            ))
        }
        Ok(AuthDecision::Rejected) => {
            state.limiter().record_failure(&key);
            let safe_user: String = username
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            tracing::warn!(
                event = "auth_failure",
                user = %safe_user,
                peer_ip = %ip_key(ip),
                target = "web",
                "管理面板登录失败"
            );
            audit_login(
                &state,
                &safe_user,
                ip,
                AuditResult::Failure,
                "密码错误或账号不可用",
            )
            .await;
            Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                code::INVALID_CREDENTIALS,
                "用户名或密码错误",
            ))
        }
        Err(err) => Err(ApiError::from(err)),
    }
}

/// `POST /api/logout`（需要 CSRF）
pub async fn logout(State(state): State<AppState>, session: Session) -> Response {
    state.sessions().remove(&session.session.token);
    guard::audit(
        &state,
        &session.user.username,
        "logout",
        Some(session.user.username.clone()),
        None,
        AuditResult::Success,
        Some("退出登录".to_string()),
    )
    .await;
    let cookie = cookie_header(&state, "", 0);
    with_cookie(StatusCode::NO_CONTENT, cookie, ())
}

fn cookie_header(state: &AppState, token: &str, max_age_secs: u64) -> HeaderValue {
    let raw = session_cookie(
        COOKIE_NAME,
        token,
        max_age_secs,
        state.config().cookie_secure,
    );
    // 值只由 ASCII hex / 固定属性构成，from_str 不会失败。
    HeaderValue::from_str(&raw).unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn with_cookie(status: StatusCode, cookie: HeaderValue, body: impl IntoResponse) -> Response {
    let mut response = (status, body).into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    response
}

fn ip_key(ip: Option<IpAddr>) -> String {
    match ip {
        Some(ip) => ip.to_string(),
        None => "unknown".to_string(),
    }
}

async fn audit_login(
    state: &AppState,
    actor: &str,
    ip: Option<IpAddr>,
    result: AuditResult,
    detail: &str,
) {
    guard::audit(
        state,
        actor,
        "login",
        None,
        Some(ip_key(ip)),
        result,
        Some(detail.to_string()),
    )
    .await;
}
