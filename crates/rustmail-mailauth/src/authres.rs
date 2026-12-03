//! RFC 8601 `Authentication-Results` 头生成器。
//!
//! 语法要点（RFC 8601 §2.2）：
//!
//! ```text
//! Authentication-Results: authserv-id [authres-version] ";" resinfo *(";" resinfo)
//! resinfo = method "=" result [reason] [properties]
//! ```
//!
//! - `authserv-id` 是**信任边界**：只有本站 id 的结果可被采信（协议文档 §0.5）；
//! - 每个 method 结果之间以 `;` 分隔，行首续行用 `CRLF HTAB` 折叠；
//! - 只写已认证的信息（§4）：reason 只在确实有原因时出现，不编造属性；
//! - 所有外部字符串（域名、sender、reason）在拼接前清洗，禁止 CR/LF 注入。
//!
//! 与 `Received-SPF` 的分工（RFC 7208 §9.2）：A-R 只放结果与“对下游有用”的属性，
//! 可复原的完整参数留在 `Received-SPF`。

use crate::arc::{ArcChainStatus, ArcResult};
use crate::dkim::{DkimResult, DkimVerdict};
use crate::dmarc::{DmarcResult, DmarcVerdict};
use crate::normalize_domain;
use crate::spf::{SpfIdentity, SpfResult, SpfVerdict};

/// `Authentication-Results` 头的 authserv-id 长度上限。
pub const MAX_AUTHSERV_ID_LEN: usize = 255;
/// `reason=` 文本长度上限（防止把整段 DNS 错误塞进头）。
pub const MAX_REASON_LEN: usize = 200;
/// 头折行列宽目标。
const FOLD_WIDTH: usize = 78;

/// 一条 method 结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthMethodResult {
    /// 方法名（`spf` / `dkim` / `dmarc` / `arc`）。
    pub method: String,
    /// 结果码。
    pub result: String,
    /// `(<comment>)`，人类可读补充。
    pub comment: Option<String>,
    /// `reason="..."`。
    pub reason: Option<String>,
    /// `ptype.property=value` 列表（保序）。
    pub properties: Vec<(String, String)>,
}

impl AuthMethodResult {
    /// 新建一条结果。
    pub fn new(method: impl Into<String>, result: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            result: result.into(),
            comment: None,
            reason: None,
            properties: Vec::new(),
        }
    }

    /// 设置注释。
    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }

    /// 设置原因。
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// 追加属性。
    pub fn with_property(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.properties.push((name.into(), value.into()));
        self
    }
}

/// `Authentication-Results` 头构造器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationResults {
    authserv_id: String,
    version: Option<u8>,
    results: Vec<AuthMethodResult>,
}

impl AuthenticationResults {
    /// 以本机 authserv-id 构造（调用方应传 `mail.example.com` 这类 canonical 主机名）。
    pub fn new(authserv_id: impl Into<String>) -> Self {
        let authserv_id = sanitize_token(&authserv_id.into());
        let authserv_id = if authserv_id.is_empty() || authserv_id.len() > MAX_AUTHSERV_ID_LEN {
            "localhost".to_string()
        } else {
            authserv_id
        };
        Self {
            authserv_id,
            version: None,
            results: Vec::new(),
        }
    }

    /// 声明 authres-version（RFC 8601 §2.2；当前唯一已注册值是 `1`）。
    pub fn with_version(mut self, version: u8) -> Self {
        self.version = Some(version);
        self
    }

    /// 追加一条 method 结果。
    pub fn push(&mut self, result: AuthMethodResult) {
        self.results.push(result);
    }

    /// 追加 SPF 结果（RFC 7208 §9.2 + RFC 8601 §2.7.2）。
    pub fn add_spf(&mut self, spf: &SpfResult) {
        let mut method = AuthMethodResult::new("spf", spf.result.as_str());
        if matches!(spf.result, SpfVerdict::TempError | SpfVerdict::PermError)
            && let Some(problem) = &spf.problem
        {
            method = method.with_reason(problem.to_string());
        }
        let (property, value) = match spf.identity {
            SpfIdentity::MailFrom => ("smtp.mailfrom", spf.sender.clone()),
            SpfIdentity::Helo => ("smtp.helo", spf.helo.clone()),
        };
        if !value.is_empty() {
            method = method.with_property(property, value);
        }
        self.results.push(method);
    }

    /// 追加单个 DKIM 结果（RFC 6376 §6.2 + RFC 8601 §2.7.1）。
    pub fn add_dkim(&mut self, dkim: &DkimResult) {
        let mut method = AuthMethodResult::new("dkim", dkim.verdict.as_str());
        if let Some(failure) = &dkim.failure {
            method = method.with_reason(failure.to_string());
        }
        if let Some(domain) = &dkim.domain {
            method = method.with_property("header.d", domain.clone());
        }
        if let Some(selector) = &dkim.selector {
            method = method.with_property("header.s", selector.clone());
        }
        if let Some(identity) = &dkim.identity {
            method = method.with_property("header.i", identity.clone());
        }
        if let Some(algorithm) = dkim.algorithm {
            method = method.with_property("header.a", algorithm.as_str());
        }
        self.results.push(method);
    }

    /// 追加全部 DKIM 结果；没有签名时写一条 `dkim=none`（RFC 8601 §2.7.1）。
    pub fn add_dkim_results(&mut self, results: &[DkimResult]) {
        if results.is_empty() {
            self.results.push(AuthMethodResult::new("dkim", "none"));
            return;
        }
        for result in results {
            // `DkimVerdict::None` 只出现在“该签名无法评估”的占位结果里，同样按 none 写。
            if result.verdict == DkimVerdict::None {
                self.results.push(AuthMethodResult::new("dkim", "none"));
            } else {
                self.add_dkim(result);
            }
        }
    }

    /// 追加 DMARC 结果（RFC 7489 §11.2 + RFC 8601 §2.3）。
    pub fn add_dmarc(&mut self, dmarc: &DmarcResult) {
        let mut method = AuthMethodResult::new("dmarc", dmarc.verdict.as_str());
        if let Some(record) = &dmarc.record {
            let p = record.p.map(|policy| policy.as_str()).unwrap_or("none");
            let sp = record
                .sp
                .or(record.p)
                .map(|policy| policy.as_str())
                .unwrap_or("none");
            method = method.with_comment(format!("p={p} sp={sp}"));
        } else if dmarc.verdict == DmarcVerdict::Pass {
            // pass 但无记录：理论上不会出现（pass 依赖记录），不写注释。
        }
        let reason = match dmarc.verdict {
            DmarcVerdict::Fail => dmarc.record.as_ref().and_then(|record| {
                let policy = if dmarc.from_domain.as_deref() == dmarc.policy_domain.as_deref() {
                    record.p
                } else {
                    record.sp.or(record.p)
                };
                policy.map(|policy| format!("p={}", policy.as_str()))
            }),
            DmarcVerdict::TempError | DmarcVerdict::PermError => {
                dmarc.problem.as_ref().map(ToString::to_string)
            }
            _ => None,
        };
        if let Some(reason) = reason {
            method = method.with_reason(reason);
        }
        if let Some(from_domain) = &dmarc.from_domain {
            method = method.with_property("header.from", from_domain.clone());
        }
        self.results.push(method);
    }

    /// 追加 ARC 链结果（RFC 8617 §6；MVP 只可能产生 `none`/`fail`，见 [`crate::arc`]）。
    pub fn add_arc(&mut self, arc: &ArcResult, remote_ip: Option<&str>) {
        if arc.cv == ArcChainStatus::None {
            self.results.push(AuthMethodResult::new("arc", "none"));
            return;
        }
        let mut method = AuthMethodResult::new("arc", arc.cv.as_str());
        if let Some(instance) = arc.highest_instance {
            method = method.with_comment(format!("i={instance}"));
        }
        if let Some(failure) = &arc.failed_step {
            method = method.with_reason(failure.to_string());
        }
        if let Some(ip) = remote_ip {
            method = method.with_property("smtp.remote-ip", ip.to_string());
        }
        if let Some(oldest_pass) = arc.oldest_pass {
            method = method.with_property("header.oldest-pass", oldest_pass.to_string());
        }
        self.results.push(method);
    }

    /// 只渲染头字段值（`authserv-id; ...`，不含 `Authentication-Results:` 前缀）。
    pub fn to_value(&self) -> String {
        let mut out = self.authserv_id.clone();
        if let Some(version) = self.version {
            out.push_str(&format!(" {version}"));
        }
        out.push(';');
        for (index, result) in self.results.iter().enumerate() {
            let rendered = render_result(result);
            let lines: Vec<String> = render_folded(&rendered).collect();
            let last = lines.len().saturating_sub(1);
            for (line_index, line) in lines.iter().enumerate() {
                out.push_str("\r\n\t");
                out.push_str(line);
                if line_index == last && index + 1 < self.results.len() {
                    out.push(';');
                }
            }
        }
        out
    }

    /// 渲染完整头字段（含 `Authentication-Results:` 与终止 CRLF）。
    pub fn to_header(&self) -> String {
        format!("Authentication-Results: {}\r\n", self.to_value())
    }
}

fn render_result(result: &AuthMethodResult) -> String {
    let mut out = format!("{}={}", result.method, result.result);
    if let Some(comment) = &result.comment {
        out.push_str(&format!(" ({})", sanitize_text(comment)));
    }
    if let Some(reason) = &result.reason {
        out.push_str(&format!(" reason={}", quote_string(&sanitize_text(reason))));
    }
    for (name, value) in &result.properties {
        out.push(' ');
        out.push_str(name);
        out.push('=');
        out.push_str(&render_value(value));
    }
    out
}

/// 在属性边界折叠单条结果行（续行以 HTAB 开始）。
fn render_folded(rendered: &str) -> impl Iterator<Item = String> + '_ {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for part in rendered.split(' ') {
        if current.is_empty() {
            current.push_str(part);
        } else if current.len() + 1 + part.len() > FOLD_WIDTH {
            lines.push(std::mem::take(&mut current));
            current.push_str(part);
        } else {
            current.push(' ');
            current.push_str(part);
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines.into_iter()
}

/// 渲染 property 的 pvalue：安全字符直接写，否则加 quoted-string。
fn render_value(value: &str) -> String {
    let value = sanitize_text(value);
    if value.is_empty() || !value.bytes().all(is_pvalue_char) {
        quote_string(&value)
    } else {
        value
    }
}

fn is_pvalue_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'/'
                | b'='
                | b'?'
                | b'@'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

/// 清洗：控制字符 → 空格，截断到 [`MAX_REASON_LEN`]。
fn sanitize_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(MAX_REASON_LEN));
    for ch in value.chars() {
        if out.len() + ch.len_utf8() > MAX_REASON_LEN {
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out
}

fn sanitize_token(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control() && !ch.is_whitespace())
        .collect()
}

fn quote_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// 规范化 authserv-id 的比较（信任边界判断：只有本站结果可采信）。
pub fn is_trusted_authserv_id(header_value: &str, our_authserv_id: &str) -> bool {
    let Some(first) = header_value.split(';').next() else {
        return false;
    };
    // authserv-id 后面可能跟 authres-version，取第一个 token 再比较。
    let Some(token) = first.split_whitespace().next() else {
        return false;
    };
    normalize_domain(token) == normalize_domain(our_authserv_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arc::ArcChainStatus;

    fn spf_pass() -> SpfResult {
        SpfResult {
            result: SpfVerdict::Pass,
            identity: SpfIdentity::MailFrom,
            domain: "example.org".to_string(),
            sender: "alice@example.org".to_string(),
            helo: "mx.example.org".to_string(),
            client_ip: "192.0.2.10".parse().unwrap(),
            receiver: "mail.example.net".to_string(),
            mechanism: Some("ip4:192.0.2.10".to_string()),
            qualifier: None,
            exp_text: None,
            dns_queries_used: 0,
            void_lookups_used: 0,
            elapsed_ms: 0,
            problem: None,
        }
    }

    #[test]
    fn spf_result_is_rendered_with_mailfrom_property() {
        let mut builder = AuthenticationResults::new("mail.example.net").with_version(1);
        builder.add_spf(&spf_pass());
        let header = builder.to_header();
        assert!(header.starts_with("Authentication-Results: mail.example.net 1;\r\n\tspf=pass "));
        assert!(header.contains("smtp.mailfrom=alice@example.org"));
        assert!(header.ends_with("\r\n"));
    }

    #[test]
    fn reason_is_quoted_and_injection_is_stripped() {
        let mut builder = AuthenticationResults::new("mail.example.net");
        builder.push(
            AuthMethodResult::new("spf", "temperror")
                .with_reason("dns timeout\r\nX-Evil: 1")
                .with_property("smtp.mailfrom", "a@example.org"),
        );
        let header = builder.to_header();
        assert!(header.contains("reason=\"dns timeout  X-Evil: 1\""));
        assert_eq!(header.matches("\r\n").count(), 2, "只有头行与续行的 CRLF");
    }

    #[test]
    fn empty_dkim_list_renders_none() {
        let mut builder = AuthenticationResults::new("mail.example.net");
        builder.add_dkim_results(&[]);
        assert!(builder.to_header().contains("dkim=none"));
    }

    #[test]
    fn arc_none_is_rendered() {
        let mut builder = AuthenticationResults::new("mail.example.net");
        let arc = ArcResult {
            cv: ArcChainStatus::None,
            sets_seen: 0,
            highest_instance: None,
            oldest_pass: None,
            failed_step: None,
        };
        builder.add_arc(&arc, Some("203.0.113.7"));
        let header = builder.to_header();
        assert!(header.contains("arc=none"));
        assert!(!header.contains("smtp.remote-ip"));
    }

    #[test]
    fn authserv_trust_boundary_is_compared() {
        assert!(is_trusted_authserv_id(
            "mail.example.net; spf=pass",
            "mail.example.net"
        ));
        assert!(!is_trusted_authserv_id(
            "other.example.net; spf=pass",
            "mail.example.net"
        ));
    }
}
