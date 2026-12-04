//! `/api` 路由装配与健康检查。

pub mod admin_domains;
pub mod admin_filters;
pub mod audit;
pub mod auth;
pub mod filters;
pub mod me;
pub mod me_domains;
pub mod queue;
pub mod routing;
pub mod stats;
pub mod users;

use axum::extract::State;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::Serialize;

use crate::AppState;
use crate::VERSION;

/// 构造 `/api` 子路由（状态由外层 `with_state` 统一注入）。
pub fn router(_state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/login", post(auth::login))
        .route("/logout", post(auth::logout))
        // ---- 当前账号自助（登录即可，不要求管理员） ----
        .route("/me", get(me::get).patch(me::update))
        .route("/me/password", post(me::change_password))
        .route("/me/client-config", get(me::client_config))
        .route("/me/dns-guide", get(me::dns_guide))
        .route(
            "/me/login-names",
            get(me::list_login_names).post(me::add_login_name),
        )
        .route("/me/login-names/{name}", delete(me::remove_login_name))
        // ---- 自带域名（BYOD）：用户自助 ----
        .route(
            "/me/domains",
            get(me_domains::list).post(me_domains::create),
        )
        .route("/me/domains/{id}", delete(me_domains::delete))
        .route("/me/domains/{id}/verify", post(me_domains::verify))
        // ---- 管理员：用户/域/别名/队列/统计/审计 ----
        .route("/users", get(users::list).post(users::create))
        .route(
            "/users/{id}",
            get(users::get).patch(users::update).delete(users::delete),
        )
        .route("/users/{id}/password", post(users::change_password))
        .route(
            "/domains",
            get(routing::list_domains).post(routing::create_domain),
        )
        .route("/domains/{name}", delete(routing::delete_domain))
        .route(
            "/aliases",
            get(routing::list_aliases).post(routing::create_alias),
        )
        .route("/aliases/{id}", delete(routing::delete_alias))
        .route("/queue", get(queue::list))
        .route("/queue/{id}", delete(queue::delete))
        .route("/queue/{id}/retry", post(queue::retry))
        .route("/stats", get(stats::snapshot))
        .route("/stats/history", get(stats::history))
        .route("/metrics", get(stats::metrics))
        .route("/audit", get(audit::list))
        .route("/filters", get(filters::list).post(filters::create))
        .route(
            "/filters/{id}",
            patch(filters::update).delete(filters::delete),
        )
        // ---- 管理员：自带域名审批 ----
        .route("/admin/domains", get(admin_domains::list))
        .route("/admin/domains/{id}/approve", post(admin_domains::approve))
        .route("/admin/domains/{id}/reject", post(admin_domains::reject))
        // ---- 管理员：全局规则（对所有账号生效，用户不可见） ----
        .route(
            "/admin/filters/global",
            get(admin_filters::list).post(admin_filters::create),
        )
        .route(
            "/admin/filters/global/{id}",
            patch(admin_filters::update).delete(admin_filters::delete),
        )
        .fallback(api_not_found)
}

#[derive(Debug, Serialize)]
pub struct HealthPayload {
    pub status: &'static str,
    pub version: &'static str,
    pub hostname: String,
    pub uptime_secs: u64,
}

/// 健康检查（无需登录；管理 API 只绑回环）。
async fn health(State(state): State<AppState>) -> Json<HealthPayload> {
    Json(HealthPayload {
        status: "ok",
        version: VERSION,
        hostname: state.config().hostname.clone(),
        uptime_secs: state.uptime_secs(),
    })
}

/// `/api/*` 未命中：统一 404 结构（不能落到前端 SPA fallback）。
async fn api_not_found() -> crate::error::ApiError {
    crate::error::ApiError::not_found("接口不存在")
}

/// 服务端信息（`/api/login`、`/api/me` 共用）。
#[derive(Debug, Clone, Serialize)]
pub struct ServerInfo {
    pub hostname: String,
    pub version: &'static str,
}

impl ServerInfo {
    pub fn from_state(state: &AppState) -> Self {
        Self {
            hostname: state.config().hostname.clone(),
            version: VERSION,
        }
    }
}
