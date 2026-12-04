//! RFC 8617 ARC（Authenticated Received Chain）**接口层**。
//!
//! 本期不实现链验证/封链（`docs/protocol/mail-security.md` §4.4 的 MVP 范围：只验证不
//! sealing；当前投递路径不重写信封/正文，也没有 ARC 流量）。这里只固定：
//!
//! - 结果数据结构（`cv` / `sets_seen` / `highest_instance` / `oldest_pass` / `failed_step`）；
//! - RFC 硬上限常量（50 个 Set、实例号 1–50）；
//! - [`ArcValidator`] trait：未来实现只需填这个接口，`Authentication-Results`/DMARC 调用
//!   方不用改；
//! - 与 DKIM 共享 canonicalization 与验签的约定（实现时复用 `crate::canonicalize` 与
//!   [`crate::dkim`] 的 RSA/Ed25519 验签，不复制密码学代码，§4.4）。
//!
//! **必须保持的语义**（§5.2）：`cv=fail` 与“没有链”同等对待；ARC 结果**不得**写进
//! DMARC 的判定输入；任何 ARC 失败都**不改变 SMTP 应答码**。

use std::fmt;

use thiserror::Error;

/// RFC 8617 §5.2 第 1 步：最多 50 个 ARC Set。
pub const MAX_ARC_SETS: u8 = 50;
/// RFC 8617 §4.2.1：实例号范围 1–50。
pub const MAX_ARC_INSTANCE: u8 = 50;
/// AAR 单头长度上限（`docs/protocol/mail-security.md` §4.4）。
pub const MAX_AAR_BYTES: usize = 64 * 1024;
/// AMS/AS 单头长度上限。
pub const MAX_AMS_OR_AS_BYTES: usize = 16 * 1024;
/// 每封邮件的 ARC 相关 DNS 查询上限（§4.4；同域密钥会走缓存）。
pub const MAX_ARC_DNS_QUERIES: usize = 64;

/// 链状态（RFC 8617 §5.2 的 `cv=`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArcChainStatus {
    /// 没有 ARC 链。
    None,
    /// 链验证通过。
    Pass,
    /// 链验证失败（**必须**按无链处理，§5.2）。
    Fail,
}

impl ArcChainStatus {
    /// `cv=` 值。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
        }
    }
}

impl fmt::Display for ArcChainStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 链失败发生在哪一步（§5.2 的类型化原因）。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ArcFailure {
    /// Set 数超过 50。
    #[error("too many ARC sets")]
    TooManySets,
    /// 实例号不连续 / 重复 / 越界。
    #[error("ARC instance sequence is not continuous")]
    NotContinuous,
    /// 某个 AS 的 `cv=fail`，或 `i>1` 的 `cv` 不是 pass / `i=1` 的 `cv` 不是 none。
    #[error("ARC cv check failed")]
    CvFail,
    /// 最高实例的 AMS 验签失败。
    #[error("ARC AMS verification failed")]
    AmsFail,
    /// AS 验签失败 / AS 非法（如含 `h=`）。
    #[error("ARC seal verification failed")]
    SealFail,
}

/// ARC 验证结果（与 `docs/protocol/mail-security.md` §0.2 的数据结构一致）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArcResult {
    /// 链状态。
    pub cv: ArcChainStatus,
    /// 观察到的 Set 数。
    pub sets_seen: u8,
    /// 最高实例号。
    pub highest_instance: Option<u8>,
    /// 第一个全通过的实例边界（全通过 = `Some(0)`，§5.2 第 5 步）。
    pub oldest_pass: Option<u8>,
    /// 类型化失败点。
    pub failed_step: Option<ArcFailure>,
}

impl Default for ArcResult {
    fn default() -> Self {
        Self {
            cv: ArcChainStatus::None,
            sets_seen: 0,
            highest_instance: None,
            oldest_pass: None,
            failed_step: None,
        }
    }
}

impl ArcResult {
    /// 无链结果。
    pub fn none() -> Self {
        Self::default()
    }

    /// 链失败结果。
    pub fn fail(failed_step: ArcFailure) -> Self {
        Self {
            cv: ArcChainStatus::Fail,
            sets_seen: 0,
            highest_instance: None,
            oldest_pass: None,
            failed_step: Some(failed_step),
        }
    }

    /// 按 §5.2 的规则，本次结果能否作为“上游认证结论”的证据（仅 `cv=pass` 可以）。
    ///
    /// 注意：这**不是** DMARC 的输入（RFC 8617 §7.2.1 的本地策略覆盖属于策略层）。
    pub fn can_attest_upstream(&self) -> bool {
        self.cv == ArcChainStatus::Pass
    }
}

/// ARC 验证器接口。实现者按 RFC 8617 §5.2 返回 [`ArcResult`]。
///
/// 约定：
/// - 任何错误都必须是**永久性**的（§5.2.1：DNS 临时失败也按 `cv=fail` 处理）；
/// - `cv=fail` 的调用方**必须**按无链处理；
/// - 实现禁止把 `h=` 标签的 AS 当作合法签名（§4.1.3：出现即 `cv=fail`）。
pub trait ArcValidator {
    /// 验证一封邮件（头块 + 正文）的 ARC 链。
    fn validate(&self, message: &[u8], remote_ip: Option<std::net::IpAddr>) -> ArcResult;
}

/// 未实现的默认验证器：永远返回“无链”，保证调用方（SMTP）可以先接线。
#[derive(Debug, Clone, Copy, Default)]
pub struct NoArcValidator;

impl ArcValidator for NoArcValidator {
    fn validate(&self, _message: &[u8], _remote_ip: Option<std::net::IpAddr>) -> ArcResult {
        ArcResult::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_result_is_none_chain() {
        let result = ArcResult::default();
        assert_eq!(result.cv, ArcChainStatus::None);
        assert!(!result.can_attest_upstream());
    }

    #[test]
    fn fail_result_carries_typed_step() {
        let result = ArcResult::fail(ArcFailure::TooManySets);
        assert_eq!(result.cv, ArcChainStatus::Fail);
        assert_eq!(result.failed_step, Some(ArcFailure::TooManySets));
        assert!(!result.can_attest_upstream());
    }

    #[test]
    fn oversized_limits_match_rfc8617() {
        assert_eq!(MAX_ARC_SETS, 50);
        assert_eq!(MAX_ARC_INSTANCE, 50);
        assert_eq!(MAX_AAR_BYTES, 64 * 1024);
        assert_eq!(MAX_AMS_OR_AS_BYTES, 16 * 1024);
    }
}
