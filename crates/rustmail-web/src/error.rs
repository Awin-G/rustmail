//! 统一错误响应。
//!
//! 所有失败响应都是同一个 JSON 结构（`docs/architecture/web-api.md` §3）：
//!
//! ```json
//! {"code": "invalid_credentials", "message": "用户名或密码错误", "request_id": "…"}
//! ```
//!
//! `code` 是稳定契约（前端据此判断），`message` 是给人看的中文说明，
//! `request_id` 与响应头 `X-Request-Id` 相同，用于关联审计/结构化日志。

use axum::Json;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::reqctx;

/// 稳定错误码（新增时同步更新 `docs/architecture/web-api.md` §3.1）。
pub mod code {
    pub const VALIDATION_ERROR: &str = "validation_error";
    pub const INVALID_CREDENTIALS: &str = "invalid_credentials";
    pub const UNAUTHENTICATED: &str = "unauthenticated";
    pub const FORBIDDEN: &str = "forbidden";
    pub const CSRF_INVALID: &str = "csrf_invalid";
    pub const ORIGIN_MISMATCH: &str = "origin_mismatch";
    pub const NOT_FOUND: &str = "not_found";
    pub const CONFLICT: &str = "conflict";
    pub const CANNOT_MODIFY_SELF: &str = "cannot_modify_self";
    /// 附加登录名数量达到 `[auth].max_login_names` 上限。
    pub const LOGIN_NAME_LIMIT: &str = "login_name_limit";
    /// 主登录名（`users.username`）不可删除。
    pub const PRIMARY_NOT_REMOVABLE: &str = "primary_not_removable";
    /// 自有域名数量达到 `[byod] max_domains_per_user` 上限。
    pub const DOMAIN_LIMIT: &str = "domain_limit";
    /// 自有域名当前状态不允许该操作（删除已生效域名、重复验证等）。
    pub const INVALID_DOMAIN_STATE: &str = "invalid_domain_state";
    /// 自有域名 TXT 校验失败（DNS 未生效 / 值不匹配）。
    pub const VERIFY_FAILED: &str = "verify_failed";
    pub const READ_ONLY_RESOURCE: &str = "read_only_resource";
    pub const RATE_LIMITED: &str = "rate_limited";
    pub const PAYLOAD_TOO_LARGE: &str = "payload_too_large";
    pub const UNSUPPORTED_MEDIA_TYPE: &str = "unsupported_media_type";
    pub const INVALID_JSON_PAYLOAD: &str = "invalid_json_payload";
    pub const INVALID_QUERY: &str = "invalid_query";
    pub const METHOD_NOT_ALLOWED: &str = "method_not_allowed";
    pub const NOT_IMPLEMENTED: &str = "not_implemented";
    pub const INTERNAL_ERROR: &str = "internal_error";
    pub const SERVICE_UNAVAILABLE: &str = "service_unavailable";
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    code: &'static str,
    message: String,
    request_id: String,
}

/// API 错误：`Result<T, ApiError>` 即 `ApiResult<T>`。
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retry_after_secs: Option<u64>,
    /// 只写日志、不返回给客户端的内部细节（例如后端错误原文）。
    pub internal: Option<String>,
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after_secs: None,
            internal: None,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code::VALIDATION_ERROR, message)
    }

    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code::UNAUTHENTICATED, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code::FORBIDDEN, message)
    }

    pub fn not_found(what: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code::NOT_FOUND, what)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code::CONFLICT, message)
    }

    pub fn payload_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            code::PAYLOAD_TOO_LARGE,
            "请求体超过上限（64 KiB）",
        )
    }

    pub fn unsupported_media_type() -> Self {
        Self::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            code::UNSUPPORTED_MEDIA_TYPE,
            "请求体必须是 application/json",
        )
    }

    pub fn invalid_json(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code::INVALID_JSON_PAYLOAD, message)
    }

    pub fn invalid_query(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code::INVALID_QUERY, message)
    }

    pub fn rate_limited(retry_after_secs: u64) -> Self {
        let message = format!("操作过于频繁，请 {retry_after_secs} 秒后重试");
        let mut err = Self::new(StatusCode::TOO_MANY_REQUESTS, code::RATE_LIMITED, message);
        err.retry_after_secs = Some(retry_after_secs);
        err
    }

    pub fn not_implemented(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_IMPLEMENTED, code::NOT_IMPLEMENTED, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            code::INTERNAL_ERROR,
            message,
        )
    }

    /// 挂上内部细节（只进日志）。
    pub fn with_internal(mut self, detail: impl Into<String>) -> Self {
        self.internal = Some(detail.into());
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Some(detail) = &self.internal {
            tracing::error!(
                event = "api_error",
                code = self.code,
                status = self.status.as_u16(),
                detail = %detail,
                request_id = %reqctx::current_request_id(),
                "管理 API 内部错误"
            );
        }
        let body = ErrorBody {
            code: self.code,
            message: self.message,
            request_id: reqctx::current_request_id(),
        };
        let mut response = (self.status, Json(body)).into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json; charset=utf-8"),
        );
        headers.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        if let Some(secs) = self.retry_after_secs
            && let Ok(value) = header::HeaderValue::from_str(&secs.to_string())
        {
            headers.insert(header::RETRY_AFTER, value);
        }
        response
    }
}

/// 后端错误 → API 错误。
impl From<crate::backend::BackendError> for ApiError {
    fn from(err: crate::backend::BackendError) -> Self {
        use crate::backend::BackendError as B;
        match err {
            B::NotFound(what) => ApiError::not_found(what),
            B::Conflict(message) => ApiError::conflict(message),
            B::Invalid(message) => ApiError::bad_request(message),
            B::ReadOnly(message) => {
                ApiError::new(StatusCode::FORBIDDEN, code::READ_ONLY_RESOURCE, message)
            }
            B::Unsupported(message) => ApiError::not_implemented(message),
            B::Forbidden(message) => ApiError::forbidden(message),
            B::Internal(detail) => ApiError::internal("服务内部错误").with_internal(detail),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::response::IntoResponse;

    #[tokio::test]
    async fn error_body_has_stable_shape() {
        let err = ApiError::new(StatusCode::CONFLICT, code::CONFLICT, "用户名已存在");
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json; charset=utf-8"
        );
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["code"], "conflict");
        assert_eq!(value["message"], "用户名已存在");
        assert_eq!(value["request_id"], "unknown");
        assert!(value.get("error").is_none());
    }

    #[tokio::test]
    async fn rate_limit_sets_retry_after() {
        let response = ApiError::rate_limited(42).into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers().get(header::RETRY_AFTER).unwrap(), "42");
    }

    #[tokio::test]
    async fn backend_errors_map_to_codes() {
        use crate::backend::BackendError as B;
        let cases = [
            (
                B::NotFound("用户".into()),
                StatusCode::NOT_FOUND,
                "not_found",
            ),
            (B::Conflict("重复".into()), StatusCode::CONFLICT, "conflict"),
            (
                B::Invalid("非法".into()),
                StatusCode::BAD_REQUEST,
                "validation_error",
            ),
            (
                B::ReadOnly("内置域".into()),
                StatusCode::FORBIDDEN,
                "read_only_resource",
            ),
            (
                B::Unsupported("BYOD".into()),
                StatusCode::NOT_IMPLEMENTED,
                "not_implemented",
            ),
            (
                B::Forbidden("不允许".into()),
                StatusCode::FORBIDDEN,
                "forbidden",
            ),
            (
                B::Internal("boom".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
            ),
        ];
        for (input, status, code) in cases {
            let err = ApiError::from(input);
            assert_eq!(err.status, status);
            assert_eq!(err.code, code);
        }
    }
}
