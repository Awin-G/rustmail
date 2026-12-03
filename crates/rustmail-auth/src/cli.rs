//! CLI 支持：为 `rustmail user add` 等子命令提供"用户名 + 明文密码 → PHC 哈希"。
//!
//! 二进制侧只需把结果写库（或交给 [`crate::UserStore::create_user`]），
//! 明文密码从 stdin 读、不落 `argv`（避免出现在 `ps` / shell history）。

use rustmail_core::AuthConfig;

use crate::error::Result;
use crate::password::PasswordHasher;
use crate::user::{validate_password, validate_username};

/// 用生产默认参数（m=19MiB / t=2 / p=1）生成 argon2id PHC 哈希。
///
/// # 阻塞
///
/// argon2id 计算，CLI 主线程可直接调用；服务端必须 `spawn_blocking`。
///
/// ```
/// let hash = rustmail_auth::create_user_credentials("admin", "correct horse battery").unwrap();
/// assert!(hash.starts_with("$argon2id$"));
/// assert!(!hash.contains("correct horse battery"));
/// ```
pub fn create_user_credentials(username: &str, password: &str) -> Result<String> {
    create_user_credentials_with(&AuthConfig::default(), username, password)
}

/// 同 [`create_user_credentials`]，显式指定 [`AuthConfig`]（测试降参 / 配置生效）。
///
/// # 阻塞
///
/// 同 [`create_user_credentials`]。
pub fn create_user_credentials_with(
    config: &AuthConfig,
    username: &str,
    password: &str,
) -> Result<String> {
    validate_username(username)?;
    validate_password(password)?;
    PasswordHasher::from_config(config)?.hash(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_config() -> AuthConfig {
        AuthConfig {
            argon2_memory_kib: 1024,
            argon2_iterations: 1,
            argon2_parallelism: 1,
            legacy_bcrypt: true,
            ..AuthConfig::default()
        }
    }

    #[test]
    fn produces_argon2id_hash_without_plaintext() {
        let hash = create_user_credentials_with(&fast_config(), "admin", "password 1234").unwrap();
        assert!(hash.starts_with("$argon2id$v=19$"));
        assert!(!hash.contains("password 1234"));
        assert_eq!(hash.matches('$').count(), 5, "PHC 字段数不对: {hash}");
    }

    #[test]
    fn rejects_bad_username_and_password() {
        let cfg = fast_config();
        assert!(create_user_credentials_with(&cfg, "Admin", "password 1234").is_err());
        assert!(create_user_credentials_with(&cfg, "admin", "short").is_err());
    }
}
