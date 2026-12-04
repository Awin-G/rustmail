//! 地址与域名规范化。
//!
//! 规则（多域名 D18/D19）：同一账号在不同域下是同一实体，因此域名统一小写；
//! 本地部分按 case-insensitive 处理并规范化为小写（与旧系统一致，避免客户端大小写差异导致找不到账号）。

use std::fmt;

/// 邮箱地址（信封/头部地址）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Mailbox {
    local: String,
    domain: String,
}

/// 地址解析错误。协议层需把每种错误映射到合适的 SMTP 应答码。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    #[error("地址为空")]
    Empty,
    #[error("缺少 @ 或包含多个 @")]
    Malformed,
    #[error("本地部分为空")]
    EmptyLocal,
    #[error("本地部分超过 64 字节")]
    LocalTooLong,
    #[error("地址总长超过 254 字节")]
    TooLong,
    #[error("本地部分包含非法字符")]
    InvalidLocal,
    #[error("域名非法: {0}")]
    InvalidDomain(String),
}

impl Mailbox {
    /// 解析并规范化一个地址。接受 `<addr>` 形式的角括号（信封路径）。
    pub fn parse(input: &str) -> Result<Self, AddressError> {
        let s = input.trim();
        let s = s
            .strip_prefix('<')
            .and_then(|r| r.strip_suffix('>'))
            .unwrap_or(s);
        if s.is_empty() {
            return Err(AddressError::Empty);
        }
        let mut parts = s.splitn(2, '@');
        let local = parts.next().unwrap_or_default();
        let domain = parts.next().ok_or(AddressError::Malformed)?;
        if domain.contains('@') {
            return Err(AddressError::Malformed);
        }
        if local.is_empty() {
            return Err(AddressError::EmptyLocal);
        }
        if local.len() > 64 {
            return Err(AddressError::LocalTooLong);
        }
        if s.len() > 254 {
            return Err(AddressError::TooLong);
        }
        if !local.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_'
                        | b'-'
                        | b'+'
                        | b'='
                        | b'!'
                        | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'/'
                        | b'?'
                        | b'^'
                        | b'`'
                        | b'{'
                        | b'|'
                        | b'}'
                        | b'~'
                )
        }) {
            return Err(AddressError::InvalidLocal);
        }
        if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
            return Err(AddressError::InvalidLocal);
        }
        let domain = normalize_domain(domain)?;
        Ok(Self {
            local: local.to_ascii_lowercase(),
            domain,
        })
    }

    pub fn local(&self) -> &str {
        &self.local
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// 规范化字符串形式 `local@domain`。
    pub fn canonical(&self) -> String {
        format!("{}@{}", self.local, self.domain)
    }

    /// 是否为本地投递域（大小写不敏感比较）。
    pub fn is_local(&self, domains: &[String]) -> bool {
        domains.iter().any(|d| d.eq_ignore_ascii_case(&self.domain))
    }
}

impl fmt::Display for Mailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.local, self.domain)
    }
}

/// 域名规范化：小写、校验标签、禁止空标签与非法字符。
pub fn normalize_domain(input: &str) -> Result<String, AddressError> {
    let d = input.trim().trim_end_matches('.');
    if d.is_empty() || d.len() > 253 {
        return Err(AddressError::InvalidDomain(input.to_string()));
    }
    let lowered = d.to_ascii_lowercase();
    for label in lowered.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(AddressError::InvalidDomain(input.to_string()));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(AddressError::InvalidDomain(input.to_string()));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(AddressError::InvalidDomain(input.to_string()));
        }
    }
    Ok(lowered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes() {
        let m = Mailbox::parse("Admin@Example.COM").unwrap();
        assert_eq!(m.canonical(), "admin@example.com");
        assert!(m.is_local(&["example.com".into(), "mail.example.com".into()]));
    }

    #[test]
    fn accepts_angle_brackets() {
        let m = Mailbox::parse("<bob@mail.example.com>").unwrap();
        assert_eq!(m.domain(), "mail.example.com");
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "",
            "no-at-sign",
            "@domain",
            "a@",
            "a@@b",
            "a b@x.top",
            ".a@x.top",
            "a..b@x.top",
        ] {
            assert!(Mailbox::parse(bad).is_err(), "应当拒绝 {bad:?}");
        }
    }

    #[test]
    fn rejects_overlong() {
        let local = "a".repeat(65);
        assert_eq!(
            Mailbox::parse(&format!("{local}@x.top")).unwrap_err(),
            AddressError::LocalTooLong
        );
        let d = format!("{}@x.top", "b".repeat(60));
        assert!(Mailbox::parse(&d).is_ok());
    }

    #[test]
    fn domain_rules() {
        assert_eq!(
            normalize_domain("Mail.Example.com.").unwrap(),
            "mail.example.com"
        );
        for bad in ["", "-a.top", "a-.top", "a..top", "a_b.top"] {
            assert!(normalize_domain(bad).is_err(), "应当拒绝 {bad:?}");
        }
    }
}
