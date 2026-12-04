//! RFC 7208 记录的词法与语法解析（§4.5–§5 / §6.1 / §6.2）。
//!
//! 解析是**全量前置校验**：记录里任意位置有语法错误，`check_host()` 立即 `permerror`，
//! 不做部分求值（§4.6）。所有 domain-spec 都在这里完成宏语法检查（§7），求值时才展开。
//!
//! 说明：未知 modifier（`name=value`，name 不是 redirect/exp）按 §4.6.3/§6 “MUST be
//! ignored” 处理，连同其值一起丢弃；但 name 本身仍需符合 `ALPHA *(ALPHA / DIGIT / "-" /
//! "_" / ".")`。

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::spf::{SpfProblem, SpfQualifier};
use crate::spf_macros::{MacroError, MacroString};

/// 解析后的 mechanism（不含 qualifier）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Mechanism {
    All,
    Ip4 {
        network: Ipv4Addr,
        prefix: u8,
    },
    Ip6 {
        network: Ipv6Addr,
        prefix: u8,
    },
    A {
        domain_spec: Option<MacroString>,
        prefix4: u8,
        prefix6: u8,
    },
    Mx {
        domain_spec: Option<MacroString>,
        prefix4: u8,
        prefix6: u8,
    },
    Include(MacroString),
    Exists(MacroString),
    Ptr {
        domain_spec: Option<MacroString>,
    },
}

/// 一条 directive = qualifier + mechanism。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Directive {
    pub(crate) qualifier: SpfQualifier,
    pub(crate) mechanism: Mechanism,
}

/// 解析后的完整 SPF 记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SpfRecord {
    pub(crate) directives: Vec<Directive>,
    pub(crate) redirect: Option<MacroString>,
    pub(crate) exp: Option<MacroString>,
}

impl SpfRecord {
    /// 是否含 `all` mechanism（含 qualifier 变体）。
    pub(crate) fn has_all(&self) -> bool {
        self.directives
            .iter()
            .any(|directive| matches!(directive.mechanism, Mechanism::All))
    }
}

/// §4.5 的记录选择：version section 必须正好是 `v=spf1`（后接 SP 或结束）。
pub(crate) fn is_spf_record(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.starts_with("v=spf1") && (bytes.len() == 6 || bytes[6] == b' ')
}

/// 解析一条完整的 SPF 记录（已通过 [`is_spf_record`] 选择）。
pub(crate) fn parse(record: &str) -> Result<SpfRecord, SpfProblem> {
    let mut terms = record.split_whitespace();
    let Some(version) = terms.next() else {
        return Err(SpfProblem::RecordSyntax("empty record".to_string()));
    };
    if version != "v=spf1" {
        return Err(SpfProblem::RecordSyntax(format!(
            "unexpected version token {version}"
        )));
    }
    let mut directives = Vec::new();
    let mut redirect: Option<MacroString> = None;
    let mut exp: Option<MacroString> = None;
    for term in terms {
        if let Some((name, value)) = split_modifier(term) {
            match name {
                "redirect" => {
                    if redirect.is_some() {
                        return Err(SpfProblem::RecordSyntax(
                            "duplicate redirect modifier".to_string(),
                        ));
                    }
                    redirect = Some(parse_macro(value, false)?);
                }
                "exp" => {
                    if exp.is_some() {
                        return Err(SpfProblem::RecordSyntax(
                            "duplicate exp modifier".to_string(),
                        ));
                    }
                    exp = Some(parse_macro(value, true)?);
                }
                // 未知 modifier 必须忽略（§4.6.3）。
                _ => {
                    if !is_valid_modifier_name(name) {
                        return Err(SpfProblem::RecordSyntax(format!(
                            "invalid modifier name {name}"
                        )));
                    }
                }
            }
            continue;
        }
        directives.push(parse_directive(term)?);
    }
    Ok(SpfRecord {
        directives,
        redirect,
        exp,
    })
}

/// 识别 `name=value` 形式的 modifier。返回 `None` 表示这是 mechanism。
///
/// RFC 的判定依据是“`=` 紧跟在 modifier name 之后，且在可能属于 domain-spec 的 `:`/`/`
/// 之前”，这里用 name 字符集做等价判定。
fn split_modifier(term: &str) -> Option<(&str, &str)> {
    let mut name_end = 0usize;
    for (index, byte) in term.bytes().enumerate() {
        let is_name = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.');
        if is_name {
            name_end = index + 1;
            continue;
        }
        break;
    }
    if term.as_bytes().get(name_end) != Some(&b'=') {
        return None;
    }
    let name = &term[..name_end];
    if name.is_empty() || !name.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return None;
    }
    Some((name, &term[name_end + 1..]))
}

fn is_valid_modifier_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn parse_macro(value: &str, in_exp: bool) -> Result<MacroString, SpfProblem> {
    if value.is_empty() {
        return Err(SpfProblem::RecordSyntax("empty domain-spec".to_string()));
    }
    MacroString::parse(value, in_exp).map_err(macro_problem)
}

fn macro_problem(error: MacroError) -> SpfProblem {
    SpfProblem::RecordSyntax(error.to_string())
}

fn parse_directive(term: &str) -> Result<Directive, SpfProblem> {
    let (qualifier, body) = match term.as_bytes().first() {
        Some(b'+') => (SpfQualifier::Pass, &term[1..]),
        Some(b'-') => (SpfQualifier::Fail, &term[1..]),
        Some(b'~') => (SpfQualifier::Softfail, &term[1..]),
        Some(b'?') => (SpfQualifier::Neutral, &term[1..]),
        _ => (SpfQualifier::Pass, term),
    };
    if body.is_empty() {
        return Err(SpfProblem::RecordSyntax("empty mechanism".to_string()));
    }
    let mechanism = parse_mechanism(body)?;
    Ok(Directive {
        qualifier,
        mechanism,
    })
}

fn parse_mechanism(body: &str) -> Result<Mechanism, SpfProblem> {
    if body == "all" {
        return Ok(Mechanism::All);
    }
    if let Some(rest) = body.strip_prefix("ip4:") {
        return parse_ip4(rest);
    }
    if let Some(rest) = body.strip_prefix("ip6:") {
        return parse_ip6(rest);
    }
    if let Some(rest) = body.strip_prefix("include:") {
        return Ok(Mechanism::Include(parse_macro(rest, false)?));
    }
    if let Some(rest) = body.strip_prefix("exists:") {
        return Ok(Mechanism::Exists(parse_macro(rest, false)?));
    }
    if body == "a" || body.starts_with("a:") || body.starts_with("a/") {
        return parse_a(body, "a");
    }
    if body == "mx" || body.starts_with("mx:") || body.starts_with("mx/") {
        return parse_mx(body, "mx");
    }
    if body == "ptr" || body.starts_with("ptr:") {
        let domain_spec = match body.strip_prefix("ptr:") {
            Some(rest) => Some(parse_macro(rest, false)?),
            None => None,
        };
        return Ok(Mechanism::Ptr { domain_spec });
    }
    Err(SpfProblem::RecordSyntax(format!(
        "unknown mechanism {body}"
    )))
}

fn parse_ip4(rest: &str) -> Result<Mechanism, SpfProblem> {
    let (address, prefix) = split_cidr(rest, 32)?;
    let network: Ipv4Addr = address
        .parse()
        .map_err(|_| SpfProblem::RecordSyntax(format!("invalid ip4 address {address}")))?;
    Ok(Mechanism::Ip4 { network, prefix })
}

fn parse_ip6(rest: &str) -> Result<Mechanism, SpfProblem> {
    let (address, prefix) = split_cidr(rest, 128)?;
    let network: Ipv6Addr = address
        .parse()
        .map_err(|_| SpfProblem::RecordSyntax(format!("invalid ip6 address {address}")))?;
    Ok(Mechanism::Ip6 { network, prefix })
}

fn split_cidr(value: &str, max_prefix: u8) -> Result<(&str, u8), SpfProblem> {
    match value.split_once('/') {
        Some((address, prefix_text)) => {
            if address.is_empty() {
                return Err(SpfProblem::RecordSyntax("empty address".to_string()));
            }
            let prefix = parse_prefix(prefix_text, max_prefix)?;
            Ok((address, prefix))
        }
        None => {
            if value.is_empty() {
                return Err(SpfProblem::RecordSyntax("empty address".to_string()));
            }
            Ok((value, max_prefix))
        }
    }
}

fn parse_prefix(text: &str, max_prefix: u8) -> Result<u8, SpfProblem> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(SpfProblem::RecordSyntax(format!(
            "invalid CIDR prefix {text}"
        )));
    }
    let prefix: u8 = text
        .parse()
        .map_err(|_| SpfProblem::RecordSyntax(format!("invalid CIDR prefix {text}")))?;
    if prefix > max_prefix {
        return Err(SpfProblem::RecordSyntax(format!(
            "CIDR prefix {prefix} exceeds {max_prefix}"
        )));
    }
    Ok(prefix)
}

fn parse_a(body: &str, name: &str) -> Result<Mechanism, SpfProblem> {
    let rest = &body[name.len()..];
    let (spec, cidr) = split_domain_spec(rest)?;
    let (prefix4, prefix6) = parse_dual_cidr(cidr)?;
    let domain_spec = spec.map(|text| parse_macro(text, false)).transpose()?;
    Ok(Mechanism::A {
        domain_spec,
        prefix4,
        prefix6,
    })
}

fn parse_mx(body: &str, name: &str) -> Result<Mechanism, SpfProblem> {
    let rest = &body[name.len()..];
    let (spec, cidr) = split_domain_spec(rest)?;
    let (prefix4, prefix6) = parse_dual_cidr(cidr)?;
    let domain_spec = spec.map(|text| parse_macro(text, false)).transpose()?;
    Ok(Mechanism::Mx {
        domain_spec,
        prefix4,
        prefix6,
    })
}

/// 拆出 `[:domain-spec][/dual-cidr]` 中的 domain-spec 与 cidr 部分。
fn split_domain_spec(rest: &str) -> Result<(Option<&str>, &str), SpfProblem> {
    let (spec_part, cidr) = if let Some(spec_part) = rest.strip_prefix(':') {
        // 从右向左剥离 `/N` 或 `//N`，其余算 domain-spec。
        match strip_dual_cidr(spec_part) {
            Some((spec, cidr)) => (Some(spec), cidr),
            None => (Some(spec_part), ""),
        }
    } else if rest.is_empty() || rest.starts_with('/') {
        (None, rest)
    } else {
        return Err(SpfProblem::RecordSyntax(format!(
            "unexpected mechanism suffix {rest}"
        )));
    };
    let spec = match spec_part {
        Some("") => {
            return Err(SpfProblem::RecordSyntax("empty domain-spec".to_string()));
        }
        other => other,
    };
    Ok((spec, cidr))
}

/// 从 domain-spec 尾部剥离 `[/ipv4][//ipv6]`。
fn strip_dual_cidr(value: &str) -> Option<(&str, &str)> {
    // 先看 `//N`
    if let Some(index) = value.rfind("//") {
        let (spec, v6) = value.split_at(index);
        let v6_text = &v6[2..];
        if !v6_text.is_empty() && v6_text.bytes().all(|byte| byte.is_ascii_digit()) {
            // 再看 `spec` 尾部是否还有 `/N`
            let v4_split = spec.rfind('/').filter(|index| {
                spec[index + 1..].bytes().all(|byte| byte.is_ascii_digit())
                    && !spec[index + 1..].is_empty()
            });
            return Some(match v4_split {
                Some(index) => (&spec[..index], &value[index..]),
                None => (spec, &value[spec.len()..]),
            });
        }
    }
    if let Some(index) = value.rfind('/') {
        let v4_text = &value[index + 1..];
        if !v4_text.is_empty() && v4_text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Some((&value[..index], &value[index..]));
        }
    }
    None
}

fn parse_dual_cidr(cidr: &str) -> Result<(u8, u8), SpfProblem> {
    if cidr.is_empty() {
        return Ok((32, 128));
    }
    let mut prefix4 = 32u8;
    let mut prefix6 = 128u8;
    let mut rest = cidr;
    if let Some(value) = rest.strip_prefix("//") {
        prefix6 = parse_prefix(value, 128)?;
        return Ok((prefix4, prefix6));
    }
    if let Some(value) = rest.strip_prefix('/') {
        match value.split_once("//") {
            Some((v4, v6)) => {
                prefix4 = parse_prefix(v4, 32)?;
                prefix6 = parse_prefix(v6, 128)?;
            }
            None => {
                prefix4 = parse_prefix(value, 32)?;
            }
        }
        rest = "";
    }
    if !rest.is_empty() {
        return Err(SpfProblem::RecordSyntax(format!(
            "invalid dual-cidr-length {cidr}"
        )));
    }
    Ok((prefix4, prefix6))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_selection_is_exact() {
        assert!(is_spf_record("v=spf1 -all"));
        assert!(is_spf_record("v=spf1"));
        assert!(!is_spf_record("v=spf10 -all"));
        assert!(!is_spf_record("V=SPF1 -all"));
        assert!(!is_spf_record("spf1 -all"));
    }

    #[test]
    fn parses_all_mechanisms_and_modifiers() {
        let record = parse(
            "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a:mail.example.org/24 mx//64 \
             include:_spf.example.net exists:%{ir}.sbl.example.org ptr:_ptr.example.org \
             redirect=_spf.example.com exp=explain.example.org -all",
        )
        .unwrap();
        assert_eq!(record.directives.len(), 8);
        assert!(record.has_all());
        #[cfg(test)]
        assert_eq!(
            record.redirect.as_ref().unwrap().literal_text().as_deref(),
            Some("_spf.example.com")
        );
    }

    #[test]
    fn unknown_modifier_is_ignored() {
        let record = parse("v=spf1 foo=bar ip4:192.0.2.1 -all").unwrap();
        assert_eq!(record.directives.len(), 2);
        assert!(record.redirect.is_none());
    }

    #[test]
    fn duplicate_redirect_is_syntax_error() {
        assert!(matches!(
            parse("v=spf1 redirect=a.example.org redirect=b.example.org"),
            Err(SpfProblem::RecordSyntax(_))
        ));
    }

    #[test]
    fn invalid_prefix_is_syntax_error() {
        assert!(matches!(
            parse("v=spf1 ip4:192.0.2.0/33 -all"),
            Err(SpfProblem::RecordSyntax(_))
        ));
        assert!(matches!(
            parse("v=spf1 a:example.org/33 -all"),
            Err(SpfProblem::RecordSyntax(_))
        ));
    }

    #[test]
    fn invalid_macro_is_syntax_error() {
        assert!(matches!(
            parse("v=spf1 exists:%(ir).sbl.example.org -all"),
            Err(SpfProblem::RecordSyntax(_))
        ));
        assert!(matches!(
            parse("v=spf1 a:%{c}.example.org -all"),
            Err(SpfProblem::RecordSyntax(_))
        ));
    }

    #[test]
    fn ip4_defaults_to_32_and_ip6_to_128() {
        let record = parse("v=spf1 ip4:192.0.2.1 ip6:2001:db8::1 -all").unwrap();
        assert_eq!(
            record.directives[0].mechanism,
            Mechanism::Ip4 {
                network: "192.0.2.1".parse().unwrap(),
                prefix: 32
            }
        );
        assert_eq!(
            record.directives[1].mechanism,
            Mechanism::Ip6 {
                network: "2001:db8::1".parse().unwrap(),
                prefix: 128
            }
        );
    }

    #[test]
    fn dual_cidr_is_parsed() {
        let record = parse("v=spf1 a:example.org/24//64 -all").unwrap();
        let Mechanism::A {
            domain_spec,
            prefix4,
            prefix6,
        } = &record.directives[0].mechanism
        else {
            panic!("expected a mechanism");
        };
        assert_eq!(
            domain_spec.as_ref().unwrap().literal_text().as_deref(),
            Some("example.org")
        );
        assert_eq!((*prefix4, *prefix6), (24, 64));
    }
}
