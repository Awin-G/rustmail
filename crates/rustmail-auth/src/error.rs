//! 错误类型。
//!
//! 约束：错误链里**不出现**密码明文或哈希（日志会打印 `Display`），
//! 用户不存在 / 密码错误在 [`crate::AuthOutcome`] 里表达，不用错误表示。

use std::path::PathBuf;

use crate::user::UsernameError;

/// 本 crate 的统一 `Result`。
pub type Result<T> = std::result::Result<T, AuthError>;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("SQLite 错误: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("数据库状态异常: {0}")]
    Database(String),

    #[error("数据库文件 I/O 错误（{path}）: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("用户名不合法: {0}")]
    Username(#[from] UsernameError),

    #[error("密码长度必须在 8..=128 字节（实际 {0}）")]
    PasswordLength(usize),

    #[error("用户不存在: {0}")]
    UserNotFound(String),

    #[error("用户已存在: {0}")]
    UserExists(String),

    #[error("密码哈希格式不支持或已损坏")]
    UnsupportedHash,

    #[error("密码哈希计算失败: {0}")]
    Hash(String),

    #[error("argon2 参数不合法: {0}")]
    InvalidParams(String),

    #[error("别名地址不合法: {0}")]
    InvalidAlias(String),
}

/// 登录名管理（`add_login_name` / `remove_login_name`）的错误。
///
/// 为什么不直接扩展 [`AuthError`]：`rustmail-admin::error::auth_error` 对
/// `AuthError` 做了**穷举匹配**，新增变体会让那个 crate 编译失败；而登录名增删
/// 只有 CLI / 管理面消费，单独一个错误类型语义更清晰。数据库等底层错误用
/// [`LoginNameError::Auth`] 透传。
#[derive(Debug, thiserror::Error)]
pub enum LoginNameError {
    #[error("用户不存在: {0}")]
    UserNotFound(String),

    #[error("登录名已存在: {0}")]
    Exists(String),

    #[error("该账号下没有这个登录名: {0}")]
    NotFound(String),

    #[error("登录名数量已达上限（{max} 个，含主名）；可用 [auth] max_login_names 调整")]
    Limit { max: u32 },

    #[error("主登录名不可删除: {0}")]
    PrimaryNotRemovable(String),

    #[error("登录名不合法: {0}")]
    Invalid(#[from] UsernameError),

    #[error(transparent)]
    Auth(#[from] AuthError),
}

/// 登录名管理操作的 `Result`。
pub type LoginNameResult<T = ()> = std::result::Result<T, LoginNameError>;

impl From<rusqlite::Error> for LoginNameError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Auth(AuthError::from(err))
    }
}

impl AuthError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

/// 把 rusqlite 的唯一约束错误映射为"用户已存在"。
///
/// 并发 `create_user` 时先查后插仍有竞态，最终以 UNIQUE 约束为准。
pub(crate) fn map_unique(err: rusqlite::Error, username: &str) -> AuthError {
    if is_unique_violation(&err) {
        return AuthError::UserExists(username.to_owned());
    }
    AuthError::Db(err)
}

/// 把 `login_names` 主键冲突映射为"登录名已存在"。
///
/// 与 [`map_unique`] 同理：并发 `add_login_name` 的最终裁决是主键约束。
pub(crate) fn map_login_name_unique(err: rusqlite::Error, name: &str) -> LoginNameError {
    if is_unique_violation(&err) {
        return LoginNameError::Exists(name.to_owned());
    }
    LoginNameError::Auth(AuthError::Db(err))
}

fn is_unique_violation(err: &rusqlite::Error) -> bool {
    use rusqlite::ErrorCode;
    matches!(
        err,
        rusqlite::Error::SqliteFailure(e, _) if e.code == ErrorCode::ConstraintViolation
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_never_contains_secret_placeholders() {
        // 错误类型本身不接受密码/哈希入参：这里只是回归测试占位，
        // 防止未来有人往变体里塞敏感字段。
        let e = AuthError::PasswordLength(129);
        assert!(e.to_string().contains("129"));
        assert!(!e.to_string().contains("password="));
    }
}
