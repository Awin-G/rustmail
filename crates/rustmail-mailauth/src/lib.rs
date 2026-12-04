//! # rustmail-mailauth
//!
//! 邮件认证库：**纯逻辑 + 可注入 DNS**。不碰 socket、不碰 SMTP 状态机，便于单元测试与
//! 复用（收信侧验证、管理面板诊断、离线压测）。
//!
//! 模块边界：
//!
//! | 模块 | 内容 | 依据 |
//! |---|---|---|
//! | [`dns`] | [`DnsResolver`] 异步 trait、`hickory-resolver` 默认实现、测试用 mock | 各协议共享 |
//! | [`message`] | RFC 5322 头块解析（保留原始字节，供 DKIM 规范化） | RFC 5322 §2 |
//! | [`canonicalize`] | header/body simple/relaxed 规范化与 `bh=` 计算 | RFC 6376 §3.4 |
//! | [`spf`] | RFC 7208 `check_host()`、宏、查询预算、`Received-SPF` | RFC 7208 |
//! | [`dkim`] | RFC 6376 验证、多签名、`l=` 策略（签名器在 `dkim_sign`） | RFC 6376 / RFC 8463 |
//! | [`dmarc`] | RFC 7489 记录解析、组织域、对齐、策略、`pct` | RFC 7489 |
//! | [`mta_sts`] | RFC 8461 策略**发布**：策略文本、`id`、TXT 记录建议（只生成不发布） | RFC 8461 §3 |
//! | [`authres`] | RFC 8601 `Authentication-Results` 生成器 | RFC 8601 |
//! | [`dkim_keys`] | DKIM 密钥生成/加载（PKCS#8 PEM，0600）与 DNS TXT 建议 | RFC 6376 §3.6 |
//! | [`arc`] | RFC 8617 链结果类型与验证器接口（**接口，不实现**） | RFC 8617 §4 |
//!
//! 设计约束（继承 `docs/protocol/mail-security.md` 与仓库 `AGENTS.md`）：
//!
//! - **无 `unsafe`**：crate 根 `#![forbid(unsafe_code)]`。
//! - **错误有类型**：每个子模块都有结构化失败枚举，不靠字符串拼接分类。
//! - **私钥不泄漏**：私钥类型的 `Debug` 手动实现为固定占位串，永不进入日志。
//! - **外部输入不可信**：所有长度/条数/字符集上限写成常量，见各模块 `const`。
//! - **DNS 不阻塞 async**：默认解析器用 `hickory-resolver` 的 tokio 实现（内部异步 + 缓存）。

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod arc;
pub mod authres;
pub mod canonicalize;
pub mod dkim;
pub mod dkim_keys;
pub mod dmarc;
pub mod dns;
pub mod message;
pub mod mta_sts;
pub mod spf;

mod dkim_sign;
mod dkim_tags;
mod spf_eval;
mod spf_macros;
mod spf_record;
mod spf_result;

pub use arc::{ArcChainStatus, ArcFailure, ArcResult};
pub use authres::{AuthMethodResult, AuthenticationResults};
pub use canonicalize::{BodyC14n, DkimAlgorithm, HeaderC14n};
pub use dkim::{DkimConfig, DkimFailure, DkimResult, DkimVerdict, DkimVerifier};
pub use dkim_keys::{KeyKind, PrivateKey, StoredKey};
pub use dkim_sign::{DkimError, DkimSigner, SigningConfig};
pub use dmarc::{
    DmarcAction, DmarcAlignment, DmarcConfig, DmarcDisposition, DmarcEvaluator, DmarcPolicy,
    DmarcProblem, DmarcRecord, DmarcResult, DmarcUri, DmarcVerdict,
};
pub use dns::{DnsError, DnsResolver, HickoryResolver, MockResolver, MxRecord, TxtRecord};
pub use mta_sts::{
    MtaStsConfig, MtaStsError, MtaStsMode, MtaStsPolicy, MtaStsPublication, MtaStsSettings,
    StsVersion,
};
pub use spf::{
    SpfAction, SpfConfig, SpfEvaluator, SpfIdentity, SpfProblem, SpfQuery, SpfResult, SpfVerdict,
};

/// 域名规范化：小写、去掉末尾一个 `.`；不做 IDNA（调用方在进入库前完成 A-label 转换）。
///
/// RFC 5321 §2.3.5 规定域名大小写不敏感；RFC 7208 §7.3 与 RFC 7489 §3.1 都要求比较时
/// 大小写不敏感，因此库内统一用规范化形式做键与比较。
pub(crate) fn normalize_domain(value: &str) -> String {
    let trimmed = value.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    trimmed.to_ascii_lowercase()
}

/// 校验 `<domain>` 是否为可用作 DNS 查询的语法形式（非 IDNA）：
///
/// - 非空，总长 ≤ 253 字节（RFC 1035 §2.3.4 的 presentation 上限）；
/// - 至少两个标签（SPF 要求多标签域，见 RFC 7208 §4.3；单标签在 DNS 里也可能存在，
///   但作为邮件身份无意义）；
/// - 每个标签 1..=63 字节，只含 `A-Z a-z 0-9 - _`（下划线是 SPF/DKIM 服务标签的常态，
///   例如 `_spf`、`_domainkey`），不以 `-` 开头或结尾。
pub(crate) fn is_valid_domain(value: &str) -> bool {
    let domain = normalize_domain(value);
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| is_valid_label(label))
}

fn is_valid_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    if label.starts_with('-') || label.ends_with('-') {
        return false;
    }
    label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_normalization_strips_trailing_dot_and_lowercases() {
        assert_eq!(normalize_domain("Example.ORG."), "example.org");
        assert_eq!(normalize_domain(" example.org "), "example.org");
    }

    #[test]
    fn domain_validation_enforces_label_rules() {
        assert!(is_valid_domain("example.org"));
        assert!(is_valid_domain("_spf.example.org"));
        assert!(is_valid_domain("mail.example.com."));
        assert!(!is_valid_domain("example"), "单标签域不是合法邮件域");
        assert!(!is_valid_domain("foo..example.org"));
        assert!(!is_valid_domain("-foo.example.org"));
        assert!(!is_valid_domain("foo-.example.org"));
        assert!(!is_valid_domain("foo bar.example.org"));
    }
}
