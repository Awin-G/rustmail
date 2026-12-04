//! `MAIL FROM` / `RCPT TO` 的 ESMTP 参数解析。
//!
//! 依据：RFC 1870（SIZE）、RFC 6152（BODY）、RFC 6531（SMTPUTF8）、
//! RFC 3461（RET/ENVID/ORCPT/NOTIFY）、RFC 4954（AUTH=）。
//! 未知参数按 RFC 5321 §4.1.1.11 回 `555 5.5.4`；语法/重复参数回 `501 5.5.4`。

use crate::error::SmtpError;

/// `MAIL FROM` 参数。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MailParams {
    /// `SIZE=`（RFC 1870 §5，octets，不含终止点与透明点）。
    pub size: Option<u64>,
    /// `BODY=7BIT|8BITMIME`（RFC 6152 §3）。
    pub body: Option<BodyType>,
    /// `SMTPUTF8` 无值参数（RFC 6531 §3.4）。
    pub smtputf8: bool,
    /// `AUTH=`（RFC 4954 §5），值为 xtext 解码后的字符串。
    pub auth: Option<String>,
    /// `RET=FULL|HDRS`（RFC 3461 §4.3）。
    pub ret: Option<RetType>,
    /// `ENVID=`（RFC 3461 §4.4），值为 xtext 解码后的字符串。
    pub envid: Option<String>,
}

impl MailParams {
    /// 是否未携带任何扩展参数（HELO 会话据此回 555，smtp-core §2.2.4）。
    pub fn is_empty(&self) -> bool {
        self.size.is_none()
            && self.body.is_none()
            && !self.smtputf8
            && self.auth.is_none()
            && self.ret.is_none()
            && self.envid.is_none()
    }
}

/// `BODY=` 取值（RFC 6152 §3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyType {
    SevenBit,
    EightBitMime,
}

/// `RET=` 取值（RFC 3461 §4.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetType {
    /// `RET=FULL`：DSN 附原始邮件全文。
    Full,
    /// `RET=HDRS`：DSN 只附原始邮件头。
    Hdrs,
}

/// `RCPT TO` 参数。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RcptParams {
    /// `NOTIFY=`（RFC 3461 §4.1）。
    pub notify: Option<Notify>,
    /// `ORCPT=`（RFC 3461 §4.2）。
    pub orcpt: Option<Orcpt>,
}

impl RcptParams {
    pub fn is_empty(&self) -> bool {
        self.notify.is_none() && self.orcpt.is_none()
    }
}

/// `NOTIFY=` 的四种标记；`NEVER` 必须单独出现。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Notify {
    pub never: bool,
    pub success: bool,
    pub failure: bool,
    pub delay: bool,
}

/// `ORCPT=<addr-type>;<xtext>`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Orcpt {
    pub addr_type: String,
    /// xtext 解码后的原始收件人。
    pub address: String,
}

/// AUTH 机制白名单（smtp-core §10.6：只实现 PLAIN / LOGIN）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMechanism {
    Plain,
    Login,
}

impl AuthMechanism {
    pub fn parse(input: &str) -> Result<Self, SmtpError> {
        if input.eq_ignore_ascii_case("PLAIN") {
            Ok(Self::Plain)
        } else if input.eq_ignore_ascii_case("LOGIN") {
            Ok(Self::Login)
        } else {
            Err(SmtpError::UnsupportedAuthMechanism(
                input.to_ascii_uppercase(),
            ))
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::Login => "LOGIN",
        }
    }
}

/// 解析 `MAIL FROM:<path>` 之后的参数串（可为空）。
pub fn parse_mail_params(input: &str) -> Result<MailParams, SmtpError> {
    let mut params = MailParams::default();
    let mut seen = Vec::new();
    for token in input.split_whitespace() {
        let (key, value) = split_parameter(token)?;
        let upper = key.to_ascii_uppercase();
        if seen.contains(&upper) {
            return Err(SmtpError::DuplicateParameter(upper));
        }
        seen.push(upper.clone());
        match upper.as_str() {
            "SIZE" => params.size = Some(parse_size(value)?),
            "BODY" => params.body = Some(parse_body(value)?),
            "SMTPUTF8" => {
                if value.is_some() {
                    return Err(SmtpError::InvalidParameter("SMTPUTF8 不接受取值"));
                }
                params.smtputf8 = true;
            }
            "AUTH" => {
                let raw = value.ok_or(SmtpError::InvalidParameter("AUTH= 缺少取值"))?;
                if raw.is_empty() || raw == "<>" {
                    return Err(SmtpError::InvalidParameter("AUTH= 取值非法"));
                }
                params.auth = Some(decode_xtext(raw)?);
            }
            "RET" => params.ret = Some(parse_ret(value)?),
            "ENVID" => {
                let raw = value.ok_or(SmtpError::InvalidParameter("ENVID= 缺少取值"))?;
                if raw.is_empty() {
                    return Err(SmtpError::InvalidParameter("ENVID= 取值非法"));
                }
                params.envid = Some(decode_xtext(raw)?);
            }
            _ => return Err(SmtpError::UnsupportedParameter(upper)),
        }
    }
    Ok(params)
}

/// 解析 `RCPT TO:<path>` 之后的参数串（可为空）。
pub fn parse_rcpt_params(input: &str) -> Result<RcptParams, SmtpError> {
    let mut params = RcptParams::default();
    let mut seen = Vec::new();
    for token in input.split_whitespace() {
        let (key, value) = split_parameter(token)?;
        let upper = key.to_ascii_uppercase();
        if seen.contains(&upper) {
            return Err(SmtpError::DuplicateParameter(upper));
        }
        seen.push(upper.clone());
        match upper.as_str() {
            "NOTIFY" => params.notify = Some(parse_notify(value)?),
            "ORCPT" => params.orcpt = Some(parse_orcpt(value)?),
            _ => return Err(SmtpError::UnsupportedParameter(upper)),
        }
    }
    Ok(params)
}

fn split_parameter(token: &str) -> Result<(&str, Option<&str>), SmtpError> {
    match token.split_once('=') {
        Some((key, value)) => {
            if key.is_empty() {
                return Err(SmtpError::InvalidParameter("参数名为空"));
            }
            Ok((key, Some(value)))
        }
        None => {
            if token.is_empty() {
                return Err(SmtpError::InvalidParameter("空参数"));
            }
            Ok((token, None))
        }
    }
}

fn parse_size(value: Option<&str>) -> Result<u64, SmtpError> {
    let raw = value.ok_or(SmtpError::InvalidParameter("SIZE= 缺少取值"))?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SmtpError::InvalidParameter("SIZE= 必须是非负十进制整数"));
    }
    raw.parse::<u64>()
        .map_err(|_| SmtpError::InvalidParameter("SIZE= 数值溢出"))
}

fn parse_body(value: Option<&str>) -> Result<BodyType, SmtpError> {
    let raw = value.ok_or(SmtpError::InvalidParameter("BODY= 缺少取值"))?;
    if raw.eq_ignore_ascii_case("7BIT") {
        Ok(BodyType::SevenBit)
    } else if raw.eq_ignore_ascii_case("8BITMIME") {
        Ok(BodyType::EightBitMime)
    } else {
        Err(SmtpError::InvalidParameter("BODY= 只允许 7BIT 或 8BITMIME"))
    }
}

fn parse_ret(value: Option<&str>) -> Result<RetType, SmtpError> {
    let raw = value.ok_or(SmtpError::InvalidParameter("RET= 缺少取值"))?;
    if raw.eq_ignore_ascii_case("FULL") {
        Ok(RetType::Full)
    } else if raw.eq_ignore_ascii_case("HDRS") {
        Ok(RetType::Hdrs)
    } else {
        Err(SmtpError::InvalidParameter("RET= 只允许 FULL 或 HDRS"))
    }
}

fn parse_notify(value: Option<&str>) -> Result<Notify, SmtpError> {
    let raw = value.ok_or(SmtpError::InvalidParameter("NOTIFY= 缺少取值"))?;
    if raw.is_empty() {
        return Err(SmtpError::InvalidParameter("NOTIFY= 取值为空"));
    }
    let mut notify = Notify::default();
    let mut seen = Vec::new();
    for item in raw.split(',') {
        if item.is_empty() {
            return Err(SmtpError::InvalidParameter("NOTIFY= 含空项"));
        }
        let upper = item.to_ascii_uppercase();
        if seen.contains(&upper) {
            return Err(SmtpError::InvalidParameter("NOTIFY= 取值重复"));
        }
        seen.push(upper.clone());
        match upper.as_str() {
            "NEVER" => notify.never = true,
            "SUCCESS" => notify.success = true,
            "FAILURE" => notify.failure = true,
            "DELAY" => notify.delay = true,
            _ => return Err(SmtpError::InvalidParameter("NOTIFY= 含未知取值")),
        }
    }
    // RFC 3461 §4.1：NEVER 必须单独出现。
    if notify.never && seen.len() > 1 {
        return Err(SmtpError::InvalidParameter("NOTIFY=NEVER 必须单独出现"));
    }
    Ok(notify)
}

fn parse_orcpt(value: Option<&str>) -> Result<Orcpt, SmtpError> {
    let raw = value.ok_or(SmtpError::InvalidParameter("ORCPT= 缺少取值"))?;
    let (addr_type, xtext) = raw
        .split_once(';')
        .ok_or(SmtpError::InvalidParameter("ORCPT= 缺少分号"))?;
    if addr_type.is_empty()
        || !addr_type
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(SmtpError::InvalidParameter("ORCPT= 地址类型非法"));
    }
    if xtext.is_empty() || xtext.len() > 500 {
        return Err(SmtpError::InvalidParameter("ORCPT= 地址长度非法"));
    }
    Ok(Orcpt {
        addr_type: addr_type.to_ascii_lowercase(),
        address: decode_xtext(xtext)?,
    })
}

/// 解码 RFC 3461 §4 的 xtext：`+HH`（大写十六进制），`=` 不允许原样出现。
pub fn decode_xtext(input: &str) -> Result<String, SmtpError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        match bytes[idx] {
            b'+' => {
                let hi = *bytes
                    .get(idx + 1)
                    .ok_or(SmtpError::InvalidParameter("xtext 的 +HH 不完整"))?;
                let lo = *bytes
                    .get(idx + 2)
                    .ok_or(SmtpError::InvalidParameter("xtext 的 +HH 不完整"))?;
                let hi =
                    hex_value(hi).ok_or(SmtpError::InvalidParameter("xtext 只允许大写十六进制"))?;
                let lo =
                    hex_value(lo).ok_or(SmtpError::InvalidParameter("xtext 只允许大写十六进制"))?;
                out.push((hi << 4) | lo);
                idx += 3;
            }
            b'=' => return Err(SmtpError::InvalidParameter("xtext 不允许原样出现 =")),
            byte if (b'!'..=b'~').contains(&byte) => {
                out.push(byte);
                idx += 1;
            }
            _ => return Err(SmtpError::InvalidParameter("xtext 含不可打印字符")),
        }
    }
    String::from_utf8(out).map_err(|_| SmtpError::InvalidParameter("xtext 解码结果不是 UTF-8"))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        // 小写 hex 明确非法（RFC 3461 §4 的 HEXCHAR = "0"-"9" / "A"-"F"）。
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_params_full_set() {
        let p = parse_mail_params(
            "SIZE=52428800 BODY=8BITMIME SMTPUTF8 AUTH=user+40example.com RET=HDRS ENVID=abc",
        )
        .unwrap();
        assert_eq!(p.size, Some(52_428_800));
        assert_eq!(p.body, Some(BodyType::EightBitMime));
        assert!(p.smtputf8);
        assert_eq!(p.auth.as_deref(), Some("user@example.com"));
        assert_eq!(p.ret, Some(RetType::Hdrs));
        assert_eq!(p.envid.as_deref(), Some("abc"));
        assert!(!p.is_empty());
    }

    #[test]
    fn mail_params_reject_bad_values() {
        assert_eq!(
            parse_mail_params("SIZE=abc").unwrap_err(),
            SmtpError::InvalidParameter("SIZE= 必须是非负十进制整数")
        );
        assert_eq!(
            parse_mail_params("BODY=BOGUS").unwrap_err(),
            SmtpError::InvalidParameter("BODY= 只允许 7BIT 或 8BITMIME")
        );
        assert_eq!(
            parse_mail_params("SIZE=1 SIZE=2").unwrap_err(),
            SmtpError::DuplicateParameter("SIZE".into())
        );
        assert_eq!(
            parse_mail_params("FOO=BAR").unwrap_err(),
            SmtpError::UnsupportedParameter("FOO".into())
        );
        assert!(parse_mail_params("SMTPUTF8=1").is_err());
    }

    #[test]
    fn mail_params_empty() {
        assert!(parse_mail_params("").unwrap().is_empty());
        assert!(parse_mail_params("   ").unwrap().is_empty());
    }

    #[test]
    fn rcpt_notify_parsing() {
        let p = parse_rcpt_params("NOTIFY=SUCCESS,FAILURE").unwrap();
        let notify = p.notify.unwrap();
        assert!(notify.success && notify.failure && !notify.delay && !notify.never);
        assert_eq!(
            parse_rcpt_params("NOTIFY=NEVER,SUCCESS").unwrap_err(),
            SmtpError::InvalidParameter("NOTIFY=NEVER 必须单独出现")
        );
        assert!(parse_rcpt_params("NOTIFY=BOGUS").is_err());
        assert!(parse_rcpt_params("ORCPT=bogus").is_err());
    }

    #[test]
    fn orcpt_requires_uppercase_hex() {
        let p = parse_rcpt_params("ORCPT=rfc822;user+40example.com").unwrap();
        let orcpt = p.orcpt.unwrap();
        assert_eq!(orcpt.addr_type, "rfc822");
        assert_eq!(orcpt.address, "user@example.com");
        assert!(parse_rcpt_params("ORCPT=rfc822;user+40example.com;x").is_ok());
        assert!(parse_rcpt_params("ORCPT=rfc822;user+2bexample.com").is_err());
    }

    #[test]
    fn xtext_roundtrip_and_errors() {
        assert_eq!(decode_xtext("abc+20def").unwrap(), "abc def");
        assert_eq!(decode_xtext("a+21b").unwrap(), "a!b");
        assert!(decode_xtext("a=b").is_err());
        assert!(decode_xtext("a+2G").is_err());
        assert!(decode_xtext("a+2").is_err());
        assert!(decode_xtext("a+b2").is_err());
    }

    #[test]
    fn auth_mechanism_whitelist() {
        assert_eq!(AuthMechanism::parse("plain").unwrap(), AuthMechanism::Plain);
        assert_eq!(AuthMechanism::parse("LOGIN").unwrap(), AuthMechanism::Login);
        assert_eq!(
            AuthMechanism::parse("XOAUTH2").unwrap_err(),
            SmtpError::UnsupportedAuthMechanism("XOAUTH2".into())
        );
    }
}
