//! 密码哈希：argon2id 主用 + 旧 bcrypt 兼容校验。
//!
//! 设计（安全设计 §2、决策 O3）：
//! - 新密码一律 `argon2id`，参数来自 [`rustmail_core::AuthConfig`]；
//! - 每密码独立 16 字节随机盐（PHC 字符串自带）；
//! - `legacy_bcrypt` 打开时可校验旧库 `$2a/$2b/$2y` 哈希；校验成功后由
//!   [`crate::UserStore::authenticate`] 惰性重哈希为 argon2id；
//! - PHC 字符串里记录的参数与当前配置不一致（算法不是 argon2id、版本不是 0x13、
//!   m/t/p 变了）也算 `needs_rehash`，便于以后调参平滑升级。
//!
//! 本模块不会把密码写进日志、错误或 `Debug` 输出。

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher as _, PasswordVerifier as _};
use argon2::{Algorithm, Argon2, Params, Version};
use rustmail_core::AuthConfig;

use crate::error::{AuthError, Result};
use crate::user::validate_password;

/// argon2 PHC 字符串前缀（含算法名）。
const ARGON2_PREFIX: &str = "$argon2";
/// 用户不存在时用于"等时校验"的假密码（长度合法即可，永不用于真实账号）。
const DUMMY_PASSWORD: &str = "rustmail-timing-equalizer";

/// 单次校验的结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// 凭据正确；`needs_rehash` 表示存的是旧参数/旧算法，应写回新哈希。
    Verified { needs_rehash: bool },
    /// 凭据错误（密码不匹配）。
    Mismatch,
}

/// 密码哈希器：持有 argon2 参数与旧哈希兼容开关。
///
/// # 阻塞
///
/// [`PasswordHasher::hash`] / [`PasswordHasher::verify`] 进行一次 argon2id
/// 计算（生产参数单次约 19MiB 内存、几十毫秒 CPU），是**阻塞**操作，
/// 调用方必须放进 `spawn_blocking` 或专用线程池。
#[derive(Debug)]
pub struct PasswordHasher {
    argon2: Argon2<'static>,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    legacy_bcrypt: bool,
    /// 惰性生成的假哈希：用户不存在时也跑一次 argon2，避免用响应时间枚举账号。
    dummy: OnceLock<String>,
    /// 累计执行的密码校验次数（含 dummy 校验）。
    ///
    /// 只用于诊断与测试断言（安全审计 A-2 的"比对条数有界"是行为契约，用计数
    /// 断言比用墙钟时间稳定得多）；不参与任何安全判定。
    verify_calls: AtomicU64,
}

impl PasswordHasher {
    /// 从 [`AuthConfig`] 构造。
    ///
    /// 参数范围交给 `argon2::Params` 校验（m >= 8 KiB、t >= 1、p >= 1、
    /// m >= 8*p）；生产值（19MiB/t=2/p=1）的合法性由
    /// `rustmail_core::Config::validate` 保证。
    ///
    /// # 阻塞
    ///
    /// 只构造参数，不计算哈希；本身很快，但 `Argon2::new` 会按 m 预分配
    /// 一次内存用于后续计算，建议同样在阻塞线程池里构造。
    pub fn from_config(config: &AuthConfig) -> Result<Self> {
        Self::new(
            config.argon2_memory_kib,
            config.argon2_iterations,
            config.argon2_parallelism,
            config.legacy_bcrypt,
        )
    }

    /// 显式指定 argon2id 参数（测试降参用）。
    pub fn new(m_cost: u32, t_cost: u32, p_cost: u32, legacy_bcrypt: bool) -> Result<Self> {
        let params = Params::new(m_cost, t_cost, p_cost, None)
            .map_err(|e| AuthError::InvalidParams(e.to_string()))?;
        Ok(Self {
            argon2: Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
            m_cost,
            t_cost,
            p_cost,
            legacy_bcrypt,
            dummy: OnceLock::new(),
            verify_calls: AtomicU64::new(0),
        })
    }

    /// 当前使用的 argon2id 参数 `(m_kib, t, p)`。
    pub fn params(&self) -> (u32, u32, u32) {
        (self.m_cost, self.t_cost, self.p_cost)
    }

    /// 是否允许校验旧 bcrypt 哈希。
    pub fn legacy_bcrypt(&self) -> bool {
        self.legacy_bcrypt
    }

    /// 计算 PHC 字符串（argon2id）。`password` 需满足 8..=128 字节。
    ///
    /// # 阻塞
    ///
    /// argon2id 内存硬计算，必须 `spawn_blocking`。
    pub fn hash(&self, password: &str) -> Result<String> {
        validate_password(password)?;
        let out = self
            .argon2
            .hash_password(password.as_bytes())
            .map_err(|e| AuthError::Hash(e.to_string()))?;
        Ok(out.to_string())
    }

    /// 校验密码与哈希是否匹配。
    ///
    /// 支持 argon2（任意参数/版本，便于升级期并存）与 `legacy_bcrypt` 打开时的
    /// 旧 bcrypt 哈希；其余格式返回 [`AuthError::UnsupportedHash`]。
    ///
    /// # 阻塞
    ///
    /// argon2/bcrypt 都是内存硬计算，必须 `spawn_blocking`。
    pub fn verify(&self, password: &str, hash: &str) -> Result<VerifyOutcome> {
        self.verify_calls.fetch_add(1, Ordering::Relaxed);
        if hash.starts_with(ARGON2_PREFIX) {
            let parsed = PasswordHash::new(hash).map_err(|_| AuthError::UnsupportedHash)?;
            if self
                .argon2
                .verify_password(password.as_bytes(), &parsed)
                .is_ok()
            {
                return Ok(VerifyOutcome::Verified {
                    needs_rehash: self.argon2_needs_rehash(&parsed),
                });
            }
            return Ok(VerifyOutcome::Mismatch);
        }
        if is_bcrypt_hash(hash) {
            if !self.legacy_bcrypt {
                return Err(AuthError::UnsupportedHash);
            }
            return match bcrypt::verify(password, hash) {
                Ok(true) => Ok(VerifyOutcome::Verified { needs_rehash: true }),
                Ok(false) => Ok(VerifyOutcome::Mismatch),
                Err(e) => {
                    // 不打印哈希本身；旧库损坏时只记录算法层错误。
                    tracing::warn!(error = %e, "bcrypt 校验失败（哈希格式或旧库数据损坏）");
                    Err(AuthError::Hash(e.to_string()))
                }
            };
        }
        Err(AuthError::UnsupportedHash)
    }

    /// 累计密码校验次数（含 `PasswordHasher::verify_dummy`）。
    ///
    /// 诊断/测试用：认证路径的 argon2id 次数是安全审计 A-2 的契约
    /// （每次失败最多 `1 次当前密码 + HISTORY_VERIFY_BUDGET 次历史`）。
    pub fn verify_calls(&self) -> u64 {
        self.verify_calls.load(Ordering::Relaxed)
    }

    /// 该哈希是否应该用当前参数重写（不校验密码）。
    pub fn needs_rehash(&self, hash: &str) -> bool {
        if is_bcrypt_hash(hash) {
            return true;
        }
        match PasswordHash::new(hash) {
            Ok(parsed) => self.argon2_needs_rehash(&parsed),
            Err(_) => true,
        }
    }

    /// 用户不存在时的等时校验：跑一次真实 argon2 计算再丢弃结果。
    ///
    /// # 阻塞
    ///
    /// 同 [`PasswordHasher::verify`]。
    pub(crate) fn verify_dummy(&self, password: &str) -> Result<()> {
        if self.dummy.get().is_none() {
            let h = self.hash(DUMMY_PASSWORD)?;
            // `set` 失败说明并发线程已写入，读回已有的即可。
            let _ = self.dummy.set(h);
        }
        if let Some(hash) = self.dummy.get() {
            let _ = self.verify(password, hash);
        }
        Ok(())
    }

    fn argon2_needs_rehash(&self, parsed: &PasswordHash) -> bool {
        if parsed.algorithm.as_str() != Algorithm::Argon2id.as_str() {
            return true;
        }
        if parsed.version != Some(u32::from(Version::V0x13)) {
            return true;
        }
        let m = parsed.params.get_decimal("m");
        let t = parsed.params.get_decimal("t");
        let p = parsed.params.get_decimal("p");
        m != Some(self.m_cost) || t != Some(self.t_cost) || p != Some(self.p_cost)
    }
}

/// 旧库 bcrypt 哈希识别（`$2a$` / `$2b$` / `$2x$` / `$2y$`）。
pub fn is_legacy_bcrypt_hash(hash: &str) -> bool {
    is_bcrypt_hash(hash)
}

fn is_bcrypt_hash(hash: &str) -> bool {
    matches!(
        hash.as_bytes(),
        [b'$', b'2', b'a' | b'b' | b'x' | b'y', b'$', ..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> PasswordHasher {
        // 测试降参：1 MiB / t=1 / p=1，单次约 1ms。
        PasswordHasher::new(1024, 1, 1, true).unwrap()
    }

    #[test]
    fn argon2_roundtrip() {
        let h = fast();
        let hash = h.hash("correct horse battery").unwrap();
        assert!(hash.starts_with("$argon2id$"), "实际: {hash}");
        assert_eq!(
            h.verify("correct horse battery", &hash).unwrap(),
            VerifyOutcome::Verified {
                needs_rehash: false
            }
        );
        assert_eq!(
            h.verify("wrong password", &hash).unwrap(),
            VerifyOutcome::Mismatch
        );
    }

    #[test]
    fn salt_is_random_per_hash() {
        let h = fast();
        let a = h.hash("same password 123").unwrap();
        let b = h.hash("same password 123").unwrap();
        assert_ne!(a, b, "相同密码必须产生不同盐/哈希");
    }

    #[test]
    fn detects_param_change() {
        let weak = PasswordHasher::new(1024, 1, 1, true).unwrap();
        let strong = PasswordHasher::new(1024, 2, 1, true).unwrap();
        let hash = weak.hash("correct horse battery").unwrap();
        assert!(strong.needs_rehash(&hash));
        assert!(!weak.needs_rehash(&hash));
        // 用新参数打开后校验，应提示需要重哈希。
        assert_eq!(
            strong.verify("correct horse battery", &hash).unwrap(),
            VerifyOutcome::Verified { needs_rehash: true }
        );
    }

    #[test]
    fn bcrypt_legacy_verify() {
        let legacy = bcrypt::hash("legacy password 1", 4).unwrap();
        let h = fast();
        assert_eq!(
            h.verify("legacy password 1", &legacy).unwrap(),
            VerifyOutcome::Verified { needs_rehash: true }
        );
        assert_eq!(h.verify("nope", &legacy).unwrap(), VerifyOutcome::Mismatch);
        assert!(h.needs_rehash(&legacy));
    }

    #[test]
    fn bcrypt_rejected_when_disabled() {
        let legacy = bcrypt::hash("legacy password 1", 4).unwrap();
        let h = PasswordHasher::new(1024, 1, 1, false).unwrap();
        assert!(matches!(
            h.verify("legacy password 1", &legacy),
            Err(AuthError::UnsupportedHash)
        ));
    }

    #[test]
    fn rejects_unknown_hash_formats() {
        let h = fast();
        for bad in ["", "plaintext", "$6$rounds=5000$xyz", "$2z$12$abc"] {
            assert!(
                matches!(h.verify("whatever", bad), Err(AuthError::UnsupportedHash)),
                "{bad:?} 不应被接受"
            );
        }
    }

    #[test]
    fn rejects_out_of_range_password_length() {
        let h = fast();
        assert!(matches!(h.hash("short"), Err(AuthError::PasswordLength(5))));
        assert!(matches!(
            h.hash(&"x".repeat(129)),
            Err(AuthError::PasswordLength(129))
        ));
    }

    #[test]
    fn invalid_argon2_params_rejected() {
        assert!(PasswordHasher::new(1024, 0, 1, true).is_err());
        assert!(PasswordHasher::new(1024, 1, 0, true).is_err());
    }

    #[test]
    fn dummy_verify_is_quiet() {
        let h = fast();
        h.verify_dummy("anything at all").unwrap();
    }
}
