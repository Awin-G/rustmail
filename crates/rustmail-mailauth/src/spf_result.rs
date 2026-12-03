//! SPF 结果类型与 `Received-SPF` 头渲染（RFC 7208 §9.1）。
//!
//! 从 `spf.rs` 拆出以控制单文件长度；公开路径仍经 `crate::spf::*` 重导出。

use std::net::IpAddr;

use crate::spf::{SpfIdentity, SpfProblem, SpfQualifier, SpfVerdict};

/// `exp` 文本截断上限（项目文档 §1.4 定为 512 字节）。
pub const MAX_EXP_LEN: usize = 512;

/// 一次 `check_host()` 的全部结论，是 `Received-SPF` / `Authentication-Results` 的唯一输入。
pub struct SpfResult {
    /// 判定结果。
    pub result: SpfVerdict,
    /// 被检身份。
    pub identity: SpfIdentity,
    /// `check_host()` 的 `<domain>`。
    pub domain: String,
    /// `<sender>`（空反向路径时为 `postmaster@<helo>`）。
    pub sender: String,
    /// HELO/EHLO 参数。
    pub helo: String,
    /// TCP 对端地址。
    pub client_ip: IpAddr,
    /// 接收方主机名。
    pub receiver: String,
    /// 命中的 mechanism 文本（如 `ip4:192.0.2.10`）；未命中为 `None`（= `default`）。
    pub mechanism: Option<String>,
    /// 命中 mechanism 的 qualifier；未命中为 `None`。
    pub qualifier: Option<SpfQualifier>,
    /// 仅 `fail` 且 `exp` 展开成功时的解释文本（已清洗/截断）。
    pub exp_text: Option<String>,
    /// 已消耗的 DNS-triggering term 数。
    pub dns_queries_used: u8,
    /// 已消耗的 void lookup 数。
    pub void_lookups_used: u8,
    /// 耗时（毫秒）。
    pub elapsed_ms: u32,
    /// 类型化原因。
    pub problem: Option<SpfProblem>,
}

impl SpfResult {
    /// 是否 pass。
    pub fn is_pass(&self) -> bool {
        self.result.is_pass()
    }

    /// 供 SMTP 层映射应答码（`mail-security.md` §9.2 的 `SpfTemp` / `Policy(SpfFail)`）。
    pub fn action(&self) -> SpfAction {
        match self.result {
            SpfVerdict::Fail => SpfAction::Reject,
            SpfVerdict::TempError => SpfAction::TemporaryFailure,
            _ => SpfAction::Continue,
        }
    }

    /// `Received-SPF` 头（RFC 7208 §9.1，含 CRLF，已按 78 列折叠）。
    pub fn received_spf_header(&self) -> String {
        let comment = self.received_spf_comment();
        let mut parts: Vec<String> = Vec::new();
        parts.push(format!("receiver={};", render_value(&self.receiver)));
        parts.push(format!(
            "client-ip={};",
            render_value(&self.client_ip.to_string())
        ));
        parts.push(format!(
            "envelope-from={};",
            quote_string(&sanitize_text(&self.sender))
        ));
        if !self.helo.is_empty() {
            parts.push(format!("helo={};", render_value(&self.helo)));
        }
        // RFC 7208 §9.1 的示例把 mechanism 原样写出（`mechanism=ip4:192.0.2.1;`），
        // 冒号不是 dot-atom 字符，但这里是库内生成的值，直接拼接不构成注入面。
        let mechanism = self
            .mechanism
            .as_deref()
            .map(sanitize_text)
            .unwrap_or_else(|| "default".to_string());
        parts.push(format!("mechanism={mechanism};"));
        parts.push(format!("identity={};", self.identity.as_str()));
        if let Some(problem) = &self.problem {
            parts.push(format!(
                "problem={};",
                quote_string(&sanitize_text(&problem.to_string()))
            ));
        }
        fold_header(
            &format!("Received-SPF: {} ({})", self.result.as_str(), comment),
            &parts,
        )
    }

    /// 头注释（人类可读，必须是已清洗文本）。
    fn received_spf_comment(&self) -> String {
        let receiver = sanitize_text(&self.receiver);
        let sender = sanitize_text(&self.sender);
        let ip = self.client_ip;
        match self.result {
            SpfVerdict::Pass => {
                format!("{receiver}: domain of {sender} designates {ip} as permitted sender")
            }
            SpfVerdict::Fail | SpfVerdict::Softfail => format!(
                "{receiver}: domain of {sender} does not designate {ip} as permitted sender"
            ),
            SpfVerdict::Neutral => {
                format!("{receiver}: domain of {sender} does not assert whether {ip} is authorized")
            }
            SpfVerdict::None => format!("{receiver}: no SPF record found for {sender}"),
            SpfVerdict::TempError => {
                format!("{receiver}: temporary error while checking SPF for {sender}")
            }
            SpfVerdict::PermError => format!("{receiver}: invalid SPF record for {sender}"),
        }
    }
}

/// SMTP 层的粗粒度动作（应答码映射留给 SMTP crate，库不依赖它）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpfAction {
    /// 继续（pass/neutral/none/softfail/permerror——permerror 按本站策略不拒）。
    Continue,
    /// `550 5.7.23`（fail）。
    Reject,
    /// `451 4.7.24`（temperror）。
    TemporaryFailure,
}

fn sanitize_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(255));
    for ch in value.chars() {
        if out.len() >= 255 {
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out
}

/// 清洗 `exp` 解释文本：只留可打印 ASCII，截断到 [`MAX_EXP_LEN`]。
pub(crate) fn sanitize_explanation(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(MAX_EXP_LEN));
    for ch in value.chars() {
        if out.len() + ch.len_utf8() > MAX_EXP_LEN {
            break;
        }
        out.push(if ch.is_ascii() && !ch.is_ascii_control() {
            ch
        } else {
            '?'
        });
    }
    out
}

/// 渲染 key-value 的 value：dot-atom 直接写，否则加引号（RFC 7208 §9.1 的 quoted-string）。
fn render_value(value: &str) -> String {
    let value = sanitize_text(value);
    if is_dot_atom(&value) {
        value
    } else {
        quote_string(&value)
    }
}

fn is_dot_atom(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let mut previous_dot = true;
    for byte in value.bytes() {
        let atom_char = byte.is_ascii_alphanumeric()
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
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
            );
        if byte == b'.' {
            if previous_dot {
                return false;
            }
            previous_dot = true;
            continue;
        }
        if !atom_char {
            return false;
        }
        previous_dot = false;
    }
    !previous_dot
}

fn quote_string(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// 把 `prefix` + 若干 `key=value;` 折叠为合法头字段（CRLF + HTAB，尽量 ≤78 列）。
fn fold_header(prefix: &str, parts: &[String]) -> String {
    let mut out = prefix.to_string();
    let mut line_len = prefix.chars().count();
    for part in parts {
        let width = part.chars().count();
        if line_len + width + 1 > 78 {
            out.push_str("\r\n\t");
            line_len = 8;
        } else {
            out.push(' ');
            line_len += 1;
        }
        out.push_str(part);
        line_len += width;
    }
    out.push_str("\r\n");
    out
}
