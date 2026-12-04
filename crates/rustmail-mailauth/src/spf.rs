//! RFC 7208 SPF：`check_host()` 实现。
//!
//! 覆盖：
//! - 记录发现与选择（§4.4/§4.5：只收 `v=spf1` 前缀记录，多条 → `permerror`）；
//! - 机制 `all` / `ip4` / `ip6` / `a` / `mx` / `include` / `exists` / `ptr`（§5）；
//! - 修饰符 `redirect` / `exp`（§6）与宏展开（§7，见 `crate::spf_macros`）；
//! - 硬预算（§4.6.4）：DNS-triggering term ≤ 10、void lookup ≤ 2、单 `mx` 地址记录 ≤ 10、
//!   单 `ptr` 地址记录 > 10 忽略、总耗时 ≥ 20s 预算；
//! - `Received-SPF` 头生成（§9.1）。
//!
//! 本期取舍（与 `docs/protocol/mail-security.md` §1.4 一致）：
//! - `ptr` 机制默认**关闭**（[`SpfConfig::allow_ptr`] = false）：命中时按“不匹配”处理且不发
//!   DNS 查询。RFC 语义在打开开关后可用，测试覆盖两种模式。
//! - 记录任意位置语法错误 → 立即 `permerror`，不做部分求值（§4.6）。
//! - 空反向路径由 [`SpfQuery::mail_from`] 合成为 `postmaster@<helo>`、身份标 `helo`，
//!   调用方（SMTP）负责“空反向路径永不因 SPF fail 拒信”（RFC 7208 §2.4 + RFC 5321 §4.5.5）。
//! - `exp` 文本只用于 `fail`，清洗为可打印 ASCII 并截断到 512 字节（§6.2 / §9.1）。
//!
//! 文件拆分：本文件只放公开类型与常量；求值实现在 `spf_eval.rs`，结果与
//! `Received-SPF` 渲染在 `spf_result.rs`，记录语法在 `spf_record.rs`，宏在 `spf_macros.rs`。

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use thiserror::Error;

use crate::dns::DnsResolver;
use crate::normalize_domain;

pub use crate::spf_result::{MAX_EXP_LEN, SpfAction, SpfResult};

/// RFC 7208 §4.6.4：触发 DNS 的 term 总数下限（RFC 硬性 10）。
pub const MAX_DNS_LOOKUPS: u8 = 10;
/// RFC 7208 §4.6.4：void lookup 上限（RFC 建议 2）。
pub const MAX_VOID_LOOKUPS: u8 = 2;
/// RFC 7208 §4.6.4：单次 `mx` 展开的地址记录查询上限。
pub const MAX_MX_ADDRESSES: usize = 10;
/// RFC 7208 §4.6.4：单次 `ptr` 展开的地址记录查询上限（超出忽略）。
pub const MAX_PTR_ADDRESSES: usize = 10;
/// RFC 7208 §4.6.4：整个 `check_host()` 的时间预算（SHOULD allow at least 20 seconds）。
pub const TIME_BUDGET: Duration = Duration::from_secs(20);
/// 接收侧容忍的单条 TXT 记录长度上限（§3.4 发布建议 450，这里放宽到 4096）。
pub const MAX_RECORD_LEN: usize = 4096;
/// include/redirect 递归深度上限（预算 10 已能兜底，这里再兜一层）。
pub(crate) const MAX_RECURSION_DEPTH: u8 = 10;
/// `check_host()` 的七种结果（RFC 7208 §2.6）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpfVerdict {
    /// 没有可用的 SPF 记录 / 域不合法。
    None,
    /// 发布方明确不表态。
    Neutral,
    /// 源 IP 被授权。
    Pass,
    /// 源 IP 未被授权。
    Fail,
    /// 弱失败（SHOULD NOT 仅因此拒信，§8.5）。
    Softfail,
    /// 临时失败（DNS 超时/SERVFAIL），必须可重试。
    TempError,
    /// 记录无法解释，需域名管理员修复。
    PermError,
}

impl SpfVerdict {
    /// 协议名（`Received-SPF` / `Authentication-Results` 用）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Neutral => "neutral",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Softfail => "softfail",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }

    /// 是否 pass（DMARC 对齐只看 pass）。
    pub fn is_pass(self) -> bool {
        self == Self::Pass
    }
}

impl fmt::Display for SpfVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 被检查的身份。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpfIdentity {
    /// `MAIL FROM`（含空反向路径合成的 `postmaster@<helo>`）。
    MailFrom,
    /// `HELO`/`EHLO` 参数。
    Helo,
}

impl SpfIdentity {
    /// RFC 8601 §2.7.2 的属性名（`mailfrom` / `helo`）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MailFrom => "mailfrom",
            Self::Helo => "helo",
        }
    }
}

/// 命中 mechanism 的 qualifier（RFC 7208 §4.6.2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpfQualifier {
    /// `+`。
    Pass,
    /// `-`。
    Fail,
    /// `~`。
    Softfail,
    /// `?`。
    Neutral,
}

impl SpfQualifier {
    pub(crate) fn verdict(self) -> SpfVerdict {
        match self {
            Self::Pass => SpfVerdict::Pass,
            Self::Fail => SpfVerdict::Fail,
            Self::Softfail => SpfVerdict::Softfail,
            Self::Neutral => SpfVerdict::Neutral,
        }
    }
}

/// SPF 失败的类型化原因（`RecordSyntax` 的 detail 只作诊断，不用于分类）。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SpfProblem {
    /// `<domain>` 不是合法的多标签域名（§4.3）。
    #[error("invalid domain for SPF check")]
    InvalidDomain,
    /// DNS 临时错误（超时 / SERVFAIL），对应 §8.6 的 `temperror`。
    #[error("dns temporary failure")]
    DnsTempError,
    /// 同一域发布了多条 `v=spf1` TXT（§4.5）。
    #[error("multiple SPF records published")]
    MultipleRecords,
    /// 记录语法错误（§4.6）。
    #[error("SPF record syntax error: {0}")]
    RecordSyntax(String),
    /// 超过 10 次 DNS-triggering term（§4.6.4）。
    #[error("SPF DNS lookup limit (10) exceeded")]
    TooManyLookups,
    /// 超过 2 次 void lookup（§4.6.4 / §11.1）。
    #[error("SPF void lookup limit (2) exceeded")]
    VoidLookupLimit,
    /// 单个 `mx` 展开超过 10 条地址记录（§4.6.4）。
    #[error("mx mechanism exceeded 10 address records")]
    TooManyMxAddresses,
    /// `check_host()` 超过 20s 预算（§4.6.4）。
    #[error("SPF evaluation time budget exceeded")]
    Timeout,
    /// `include` 目标返回 `permerror` / `none`（§5.2）。
    #[error("include target {0} returned a permanent error")]
    IncludePermError(String),
    /// `redirect` 目标无记录或畸形（§6.1）。
    #[error("redirect target {0} has no usable SPF record")]
    RedirectPermError(String),
    /// `exp` 展开语法错误（§6.2）。
    #[error("exp text syntax error")]
    ExpSyntax,
}

/// 一次 SPF 查询的输入（全部来自 SMTP 会话，不来自邮件内容）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpfQuery {
    /// TCP 对端地址（`check_host()` 的 `<ip>`）。
    pub client_ip: IpAddr,
    pub(crate) identity: SpfIdentity,
    pub(crate) sender: String,
    pub(crate) sender_local: String,
    pub(crate) sender_domain: String,
    pub(crate) domain: String,
    pub(crate) helo: String,
    pub(crate) receiver: String,
}

impl SpfQuery {
    /// MAIL FROM 身份检查。`sender = None` 表示空反向路径（RFC 5321 §4.5.5）：
    /// 按 RFC 7208 §2.4 合成 `postmaster@<helo>`，身份标为 `helo`。
    pub fn mail_from(client_ip: IpAddr, sender: Option<&str>, helo: &str, receiver: &str) -> Self {
        let helo_domain = normalize_domain(helo);
        let (identity, sender) = match sender {
            Some(address) if !address.trim().is_empty() => {
                (SpfIdentity::MailFrom, address.trim().to_string())
            }
            _ => (SpfIdentity::Helo, format!("postmaster@{helo_domain}")),
        };
        let (sender_local, sender_domain, domain) = split_sender(&sender, &helo_domain);
        Self {
            client_ip,
            identity,
            sender,
            sender_local,
            sender_domain,
            domain,
            helo: helo.to_string(),
            receiver: receiver.to_string(),
        }
    }

    /// HELO 身份检查（§2.3）。HELO 为 IP 字面量或非法域名时 `check_host()` 返回 `none`。
    pub fn helo(client_ip: IpAddr, helo: &str, receiver: &str) -> Self {
        let domain = normalize_domain(helo);
        Self {
            client_ip,
            identity: SpfIdentity::Helo,
            sender: format!("postmaster@{domain}"),
            sender_local: "postmaster".to_string(),
            sender_domain: domain.clone(),
            domain,
            helo: helo.to_string(),
            receiver: receiver.to_string(),
        }
    }

    /// 被检身份。
    pub fn identity(&self) -> SpfIdentity {
        self.identity
    }

    /// 被检查的域（已规范化）。
    pub fn domain(&self) -> &str {
        &self.domain
    }
}

/// 拆分 sender 为 (local-part, domain, 被检域)。
fn split_sender(sender: &str, fallback_domain: &str) -> (String, String, String) {
    match sender.rsplit_once('@') {
        Some((local, domain)) if !domain.is_empty() => {
            let domain = normalize_domain(domain);
            (local.to_string(), domain.clone(), domain)
        }
        // 无 local-part：§4.3 规定补 postmaster。
        _ if !fallback_domain.is_empty() => (
            "postmaster".to_string(),
            fallback_domain.to_string(),
            fallback_domain.to_string(),
        ),
        _ => (sender.to_string(), String::new(), String::new()),
    }
}

/// SPF 求值参数。默认值与 RFC 硬上限一致；测试可收紧。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpfConfig {
    /// 是否实现 `ptr` 机制 / `%{p}` 的 PTR 校验。项目默认 false（`mail-security.md` §1.4）。
    pub allow_ptr: bool,
    /// DNS-triggering term 上限（RFC 硬性 10）。
    pub max_lookups: u8,
    /// void lookup 上限（RFC 建议 2）。
    pub max_void_lookups: u8,
    /// 总时间预算（RFC 要求至少 20s）。
    pub time_budget: Duration,
}

impl Default for SpfConfig {
    fn default() -> Self {
        Self {
            allow_ptr: false,
            max_lookups: MAX_DNS_LOOKUPS,
            max_void_lookups: MAX_VOID_LOOKUPS,
            time_budget: TIME_BUDGET,
        }
    }
}

/// SPF 求值器（持有可注入 DNS）。
pub struct SpfEvaluator<'a, R: DnsResolver + ?Sized> {
    pub(crate) resolver: &'a R,
    pub(crate) config: SpfConfig,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_reverse_path_synthesizes_postmaster_at_helo() {
        let query = SpfQuery::mail_from(
            "192.0.2.1".parse().unwrap(),
            None,
            "mx.example.org",
            "mail.example.net",
        );
        assert_eq!(query.identity(), SpfIdentity::Helo);
        assert_eq!(query.domain(), "mx.example.org");
    }

    #[test]
    fn received_spf_header_is_folded_and_has_keys() {
        let query = SpfQuery::mail_from(
            "192.0.2.10".parse().unwrap(),
            Some("alice@example.org"),
            "mx.example.org",
            "mail.example.net",
        );
        let result = SpfResult {
            result: SpfVerdict::Pass,
            identity: query.identity,
            domain: query.domain.clone(),
            sender: query.sender.clone(),
            helo: query.helo.clone(),
            client_ip: query.client_ip,
            receiver: query.receiver.clone(),
            mechanism: Some("ip4:192.0.2.10".to_string()),
            qualifier: Some(SpfQualifier::Pass),
            exp_text: None,
            dns_queries_used: 0,
            void_lookups_used: 0,
            elapsed_ms: 1,
            problem: None,
        };
        let header = result.received_spf_header();
        assert!(header.starts_with(
            "Received-SPF: pass (mail.example.net: domain of alice@example.org designates 192.0.2.10 as permitted sender)"
        ));
        assert!(header.contains("receiver=mail.example.net;"));
        assert!(header.contains("client-ip=192.0.2.10;"));
        assert!(header.contains("envelope-from=\"alice@example.org\";"));
        assert!(header.contains("mechanism=ip4:192.0.2.10;"));
        assert!(header.contains("identity=mailfrom;"));
        assert!(header.ends_with("\r\n"));
        assert!(
            header
                .trim_end()
                .lines()
                .all(|line| !line.starts_with('\r'))
        );
    }

    #[test]
    fn header_injection_is_neutralised() {
        let result = SpfResult {
            result: SpfVerdict::PermError,
            identity: SpfIdentity::MailFrom,
            domain: "evil\r\nX: y".to_string(),
            sender: "a@b\r\nX: y".to_string(),
            helo: "h\r\nX: y".to_string(),
            client_ip: "192.0.2.1".parse().unwrap(),
            receiver: "r\r\nX: y".to_string(),
            mechanism: None,
            qualifier: None,
            exp_text: None,
            dns_queries_used: 0,
            void_lookups_used: 0,
            elapsed_ms: 0,
            problem: None,
        };
        let header = result.received_spf_header();
        let lines: Vec<&str> = header.trim_end_matches("\r\n").split("\r\n").collect();
        for line in &lines {
            assert!(!line.contains('\r') && !line.contains('\n'));
        }
        assert!(lines[0].starts_with("Received-SPF: "));
        for line in &lines[1..] {
            assert!(
                line.starts_with('\t') || line.starts_with(' '),
                "续行必须以 WSP 开头: {line:?}"
            );
        }
    }
}
