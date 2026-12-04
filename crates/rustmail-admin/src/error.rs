//! 错误类型：构造期错误（[`AdminError`]）与运行时错误映射（→ [`BackendError`]）。
//!
//! trait 方法只向 web 层暴露 [`BackendError`]（契约见 `docs/architecture/web-api.md` §2.3）；
//! 本 crate 自己的「打开数据库 / 读配置」阶段用 [`AdminError`]。
//!
//! 约束：错误链里**不出现**密码明文或哈希（`rustmail-auth` 的错误类型本身不含秘密，
//! 这里额外保证不把 `password` 拼进任何 message）。

use std::path::{Path, PathBuf};

use rustmail_web::backend::BackendError;

/// 本 crate 构造期的统一 `Result`。
pub type AdminResult<T> = Result<T, AdminError>;

/// 构造期错误（打开 auth/admin 库、创建目录、校验配置）。
#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("I/O 错误（{path}）: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("SQLite 错误: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("认证库错误: {0}")]
    Auth(#[from] rustmail_auth::AuthError),

    #[error("存储错误: {0}")]
    Store(#[from] rustmail_store::StoreError),

    #[error("配置不合法: {0}")]
    Config(String),

    #[error("内部错误: {0}")]
    Internal(String),
}

impl AdminError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    pub fn config(message: impl Into<String>) -> Self {
        Self::Config(message.into())
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }

    /// 构造期错误 → 契约错误。启动阶段的所有失败都只对客户端表现为 500。
    pub fn into_backend(self) -> BackendError {
        match self {
            AdminError::Config(message) => BackendError::Internal(message),
            other => BackendError::Internal(other.to_string()),
        }
    }
}

impl From<AdminError> for BackendError {
    fn from(err: AdminError) -> Self {
        err.into_backend()
    }
}

/// `rustmail_auth` 错误 → 契约错误（常见语义逐项映射）。
pub fn auth_error(err: rustmail_auth::AuthError) -> BackendError {
    use rustmail_auth::AuthError as A;
    match err {
        A::UserExists(username) => BackendError::Conflict(format!("用户已存在：{username}")),
        A::UserNotFound(username) => BackendError::NotFound(format!("用户不存在：{username}")),
        A::Username(e) => BackendError::Invalid(e.to_string()),
        A::PasswordLength(len) => BackendError::Invalid(format!(
            "密码长度必须在 {}..={} 字节（实际 {len}）",
            rustmail_auth::MIN_PASSWORD_LEN,
            rustmail_auth::MAX_PASSWORD_LEN
        )),
        A::InvalidAlias(message) => BackendError::Invalid(message),
        A::InvalidParams(message) => BackendError::Invalid(message),
        A::UnsupportedHash | A::Hash(_) => BackendError::Internal("密码哈希不可用".into()),
        A::Db(_) | A::Database(_) | A::Io { .. } => BackendError::Internal("认证库读写失败".into()),
    }
}

/// SQLite 错误 → 内部错误（详情只进日志，符合 `web-api.md` §2.3）。
pub fn db_error(err: rusqlite::Error) -> BackendError {
    BackendError::Internal(format!("SQLite 错误: {err}"))
}

/// 文件 IO 错误 → 内部错误。
pub fn io_error(path: &Path, err: std::io::Error) -> BackendError {
    BackendError::Internal(format!("I/O 错误（{}）: {err}", path.display()))
}

/// 数据损坏 / 格式错误 → 内部错误。
pub fn format_error(message: impl Into<String>) -> BackendError {
    BackendError::Internal(format!("数据格式错误: {}", message.into()))
}

/// 字段校验失败 → 400。
pub fn invalid(message: impl Into<String>) -> BackendError {
    BackendError::Invalid(message.into())
}

/// 资源不存在 → 404。
pub fn not_found(what: impl Into<String>) -> BackendError {
    BackendError::NotFound(what.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustmail_auth::AuthError;

    #[test]
    fn auth_errors_map_to_contract_variants() {
        assert!(matches!(
            auth_error(AuthError::UserExists("bob".into())),
            BackendError::Conflict(_)
        ));
        assert!(matches!(
            auth_error(AuthError::UserNotFound("bob".into())),
            BackendError::NotFound(_)
        ));
        assert!(matches!(
            auth_error(AuthError::PasswordLength(3)),
            BackendError::Invalid(_)
        ));
        assert!(matches!(
            auth_error(AuthError::Hash("boom".into())),
            BackendError::Internal(_)
        ));
    }

    #[test]
    fn auth_error_messages_never_echo_secrets() {
        // 密码长度错误只报长度，回显不了明文。
        let message = auth_error(AuthError::PasswordLength(3)).to_string();
        assert!(message.contains('3'));
        assert!(!message.contains("password="));
    }

    #[test]
    fn admin_error_becomes_internal() {
        let err = AdminError::config("坏配置").into_backend();
        assert!(matches!(err, BackendError::Internal(_)));
    }
}
