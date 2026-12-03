//! 用户模型与输入校验。
//!
//! 所有外部输入（命令行、Web 表单、协议层）都不可信：用户名走白名单
//! `[a-z0-9._-]{1,64}`，密码长度 8..=128 字节，且显式禁止 `..`
//! （审计发现旧系统可用 `..` 穿越 maildir 路径，见安全设计 §1）。

use std::fmt;

/// 密码最小长度（字节）。
pub const MIN_PASSWORD_LEN: usize = 8;
/// 密码最大长度（字节）。
pub const MAX_PASSWORD_LEN: usize = 128;
/// 用户名最大长度（字节）。
pub const MAX_USERNAME_LEN: usize = 64;

/// 用户名校验错误。协议层应据此返回认证失败，不向客户端回显具体原因。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UsernameError {
    #[error("用户名为空")]
    Empty,
    #[error("用户名超过 {MAX_USERNAME_LEN} 字节（实际 {0}）")]
    TooLong(usize),
    #[error("用户名含非法字符（位置 {index}: {ch:?}），只允许 [a-z0-9._-]")]
    InvalidCharacter { index: usize, ch: char },
    #[error("用户名禁止包含路径段 `..`")]
    PathTraversal,
    #[error("用户名不得以 `.` 开头（隐藏目录 / 路径穿越风险）")]
    LeadingDot,
}

/// 校验并返回规范化（小写）用户名。
///
/// 只接受 ASCII 小写字母、数字、`.`、`_`、`-`；长度 1..=[`MAX_USERNAME_LEN`]。
/// 输入中的大写字母**不**自动转换（避免 `Admin` 与 `admin` 变成两个账号
/// 却命中同一 mailbox 目录的歧义），直接判非法。
pub fn validate_username(username: &str) -> Result<&str, UsernameError> {
    if username.is_empty() {
        return Err(UsernameError::Empty);
    }
    if username.len() > MAX_USERNAME_LEN {
        return Err(UsernameError::TooLong(username.len()));
    }
    if username.contains("..") {
        return Err(UsernameError::PathTraversal);
    }
    if username.starts_with('.') {
        return Err(UsernameError::LeadingDot);
    }
    for (index, ch) in username.char_indices() {
        if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-')) {
            return Err(UsernameError::InvalidCharacter { index, ch });
        }
    }
    Ok(username)
}

/// 校验密码长度（8..=128 字节）。
pub fn validate_password(password: &str) -> Result<(), crate::AuthError> {
    let len = password.len();
    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&len) {
        return Err(crate::AuthError::PasswordLength(len));
    }
    Ok(())
}

/// 用户账号（**不含**任何明文密码）。
#[derive(Clone, PartialEq, Eq)]
pub struct User {
    pub id: i64,
    pub username: String,
    /// argon2id / 旧 bcrypt 的 PHC 字符串。
    pub password_hash: String,
    /// 邮箱配额（MiB），由 `rustmail-store` 使用。
    pub quota_mib: u64,
    pub is_admin: bool,
    pub disabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_login_at: Option<i64>,
    pub failed_attempts: u32,
    pub locked_until: Option<i64>,
}

impl User {
    /// 账号此刻是否处于锁定窗口内。
    pub fn is_locked_at(&self, now: i64) -> bool {
        self.locked_until.is_some_and(|until| until > now)
    }

    /// 能否登录（未禁用且未锁定）。
    pub fn is_loginable_at(&self, now: i64) -> bool {
        !self.disabled && !self.is_locked_at(now)
    }
}

/// 手写 `Debug`：哈希脱敏，防止 `{:?}` / `tracing` 字段意外落盘。
impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .field("quota_mib", &self.quota_mib)
            .field("is_admin", &self.is_admin)
            .field("disabled", &self.disabled)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("last_login_at", &self.last_login_at)
            .field("failed_attempts", &self.failed_attempts)
            .field("locked_until", &self.locked_until)
            .finish()
    }
}

/// `create_user_full` 的入参。
#[derive(Debug, Clone)]
pub struct NewUser<'a> {
    pub username: &'a str,
    pub password: &'a str,
    /// `None` 表示用 [`crate::UserStore`] 的默认配额。
    pub quota_mib: Option<u64>,
    pub is_admin: bool,
    pub disabled: bool,
}

impl<'a> NewUser<'a> {
    /// 普通用户，默认配额。
    pub fn new(username: &'a str, password: &'a str) -> Self {
        Self {
            username,
            password,
            quota_mib: None,
            is_admin: false,
            disabled: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_whitelist() {
        for name in ["a", "admin", "a.b_c-d", "0", &"x".repeat(MAX_USERNAME_LEN)] {
            assert!(validate_username(name).is_ok(), "{name:?} 应合法");
        }
    }

    #[test]
    fn rejects_out_of_range() {
        assert_eq!(validate_username(""), Err(UsernameError::Empty));
        let long = "y".repeat(MAX_USERNAME_LEN + 1);
        assert!(matches!(
            validate_username(&long),
            Err(UsernameError::TooLong(65))
        ));
    }

    #[test]
    fn rejects_uppercase_and_symbols() {
        for name in ["Admin", "a b", "a@b", "用户", "a/b", "a\\b", "a$b", "a\0b"] {
            assert!(validate_username(name).is_err(), "{name:?} 应非法");
        }
    }

    #[test]
    fn rejects_path_traversal() {
        for name in ["..", "a..b", "...", "a/../b"] {
            assert!(validate_username(name).is_err(), "{name:?} 应非法");
        }
        for name in [".hidden", "."] {
            assert_eq!(validate_username(name), Err(UsernameError::LeadingDot));
        }
        assert_eq!(validate_username("a..b"), Err(UsernameError::PathTraversal));
    }

    #[test]
    fn password_bounds() {
        assert!(validate_password(&"p".repeat(MIN_PASSWORD_LEN)).is_ok());
        assert!(validate_password(&"p".repeat(MAX_PASSWORD_LEN)).is_ok());
        assert!(validate_password(&"p".repeat(MIN_PASSWORD_LEN - 1)).is_err());
        assert!(validate_password(&"p".repeat(MAX_PASSWORD_LEN + 1)).is_err());
    }

    #[test]
    fn debug_redacts_hash() {
        let u = User {
            id: 1,
            username: "admin".into(),
            password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".into(),
            quota_mib: 1024,
            is_admin: false,
            disabled: false,
            created_at: 0,
            updated_at: 0,
            last_login_at: None,
            failed_attempts: 0,
            locked_until: None,
        };
        let dbg = format!("{u:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("$argon2"), "Debug 泄漏哈希: {dbg}");
    }
}
