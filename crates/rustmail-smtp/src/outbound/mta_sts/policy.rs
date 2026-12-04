//! MTA-STS 的 TXT 记录与策略文件解析（RFC 8461 §3.1 / §3.2 / §4.1）。
//!
//! 纯函数、无 IO：输入是 DNS TXT 记录或 HTTPS 取回的字节，输出是有类型的结果或错误。

use super::super::config::MtaStsMode;
use super::super::mx::{DnsError, DnsResolver};

/// TXT 记录名前缀（RFC 8461 §3.1）。
pub const STS_TXT_PREFIX: &str = "_mta-sts.";
/// 策略文件在 `mta-sts.<domain>` 上的固定路径（RFC 8461 §3.2/§3.3，不得跟随重定向）。
pub const POLICY_PATH: &str = "/.well-known/mta-sts.txt";
/// 策略 `id` 最大长度（RFC 8461 §3.1：1–32 个 ALPHA/DIGIT）。
pub const MAX_POLICY_ID_LEN: usize = 32;
/// 单个策略文件里 `mx` 模式条数上限（本地防御性上限）。
pub const MAX_MX_PATTERNS: usize = 64;
/// `max_age` 本地下限（**本地加固**，不是 RFC 要求：RFC 8461 §3.2 只给上限）。
///
/// 取值 86400（一天）与 `mail-security.md` §5.4 的 clamp 下限一致：太短的 `max_age`
/// 会让每个发件方每封信都重取策略，等于把我们变成放大器。
pub const MAX_AGE_MIN_SECS: u64 = 86_400;
/// `max_age` 上限：一年（RFC 8461 §3.2）。
pub const MAX_AGE_MAX_SECS: u64 = 31_557_600;

/// 策略文件解析失败（对应 TLS-RPT 的 `sts-policy-invalid`）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StsPolicyError {
    #[error("策略不是合法 UTF-8")]
    InvalidEncoding,
    #[error("策略为空")]
    Empty,
    #[error("策略行不是 `key: value` 形式: {0:?}")]
    MalformedLine(String),
    #[error("策略缺少必需字段: {0}")]
    MissingField(&'static str),
    #[error("策略 version 不是 STSv1: {0}")]
    InvalidVersion(String),
    #[error("策略 mode 非法: {0}")]
    InvalidMode(String),
    #[error("策略 max_age 非法（0..=31557600）: {0}")]
    InvalidMaxAge(String),
    #[error("策略 mx 非法: {0}")]
    InvalidMx(String),
    #[error("策略 mx 条数超过 {MAX_MX_PATTERNS} 条")]
    TooManyMx,
    #[error("策略域名不合法: {0}")]
    InvalidDomain(String),
}

/// 策略文件内容（RFC 8461 §3.2）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StsPolicyFile {
    pub mode: MtaStsMode,
    /// 已按本地加固 clamp 到 `[86400, 31557600]` 的 `max_age`。
    pub max_age_secs: u64,
    /// 小写、去尾点、保持策略顺序的 `mx` 模式（可含最左 `*.`）。
    pub mx: Vec<String>,
    /// `max_age` 是否被向上 clamp 过（用于 `mtasts_max_age_clamped_total`）。
    pub max_age_clamped: bool,
}

impl StsPolicyFile {
    /// 解析策略文件；`CRLF` 与裸 `LF` 都接受（RFC 8461 §3.2 允许 `*WSP` 容忍）。
    pub fn parse(bytes: &[u8]) -> Result<Self, StsPolicyError> {
        let text = std::str::from_utf8(bytes).map_err(|_| StsPolicyError::InvalidEncoding)?;
        if text.trim().is_empty() {
            return Err(StsPolicyError::Empty);
        }
        let mut version: Option<String> = None;
        let mut mode: Option<MtaStsMode> = None;
        let mut max_age: Option<u64> = None;
        let mut mx_patterns: Vec<String> = Vec::new();
        for line in text.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line).trim();
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once(':') else {
                return Err(StsPolicyError::MalformedLine(line.to_string()));
            };
            let key = key.trim();
            let value = value.trim();
            // RFC 8461 §3.2：非 `mx` 字段重复时只取第一份；未知字段忽略。
            match key {
                "version" => {
                    if version.is_none() {
                        version = Some(value.to_string());
                    }
                }
                "mode" => {
                    if mode.is_none() {
                        mode = Some(parse_mode(value)?);
                    }
                }
                "max_age" => {
                    if max_age.is_none() {
                        max_age = Some(parse_max_age(value)?);
                    }
                }
                "mx" => {
                    if mx_patterns.len() >= MAX_MX_PATTERNS {
                        return Err(StsPolicyError::TooManyMx);
                    }
                    mx_patterns.push(normalize_mx_pattern(value)?);
                }
                _ => {}
            }
        }
        let version = version.ok_or(StsPolicyError::MissingField("version"))?;
        if version != "STSv1" {
            return Err(StsPolicyError::InvalidVersion(version));
        }
        let mode = mode.ok_or(StsPolicyError::MissingField("mode"))?;
        let raw_max_age = max_age.ok_or(StsPolicyError::MissingField("max_age"))?;
        if mode != MtaStsMode::None && mx_patterns.is_empty() {
            return Err(StsPolicyError::MissingField("mx"));
        }
        Ok(Self {
            mode,
            max_age_secs: raw_max_age.max(MAX_AGE_MIN_SECS),
            mx: mx_patterns,
            max_age_clamped: raw_max_age < MAX_AGE_MIN_SECS,
        })
    }
}

fn parse_mode(value: &str) -> Result<MtaStsMode, StsPolicyError> {
    // RFC 8461 §3.2 的 ABNF 字面量按 RFC 5234 §2.3 默认大小写不敏感，与
    // `config::MtaStsMode::parse` 的既有实现保持一致。
    match value.trim().to_ascii_lowercase().as_str() {
        "enforce" => Ok(MtaStsMode::Enforce),
        "testing" => Ok(MtaStsMode::Testing),
        "none" => Ok(MtaStsMode::None),
        other => Err(StsPolicyError::InvalidMode(other.to_string())),
    }
}

fn parse_max_age(value: &str) -> Result<u64, StsPolicyError> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(StsPolicyError::InvalidMaxAge(value.to_string()));
    }
    let secs: u64 = value
        .parse()
        .map_err(|_| StsPolicyError::InvalidMaxAge(value.to_string()))?;
    if secs > MAX_AGE_MAX_SECS {
        return Err(StsPolicyError::InvalidMaxAge(value.to_string()));
    }
    Ok(secs)
}

fn normalize_mx_pattern(raw: &str) -> Result<String, StsPolicyError> {
    let value = raw.trim().trim_end_matches('.');
    let invalid = || StsPolicyError::InvalidMx(raw.to_string());
    let (wildcard, host) = match value.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, value),
    };
    if wildcard && host.starts_with('*') {
        return Err(invalid());
    }
    if !is_valid_hostname(host) || value.len() > 253 {
        return Err(invalid());
    }
    let host = host.to_ascii_lowercase();
    Ok(if wildcard { format!("*.{host}") } else { host })
}

/// RFC 8461 §4.1：`mx` 模式匹配 MX 主机名。
///
/// 通配符只能匹配**最左一个完整标签**：`*.example.com` 匹配 `mail.example.com`，
/// 但**不**匹配 `example.com` 或 `foo.bar.example.com`（RFC 6125 规则 + §4.1 限制）。
pub fn mx_matches_policy(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || pattern.is_empty() {
        return false;
    }
    match pattern.strip_prefix("*.") {
        Some(suffix) => match host.split_once('.') {
            Some((_, rest)) => rest == suffix,
            None => false,
        },
        None => pattern == host,
    }
}

/// 从 `_mta-sts.<domain>` 的 TXT 记录里取出策略 `id`（RFC 8461 §3.1）。
///
/// 规则：
/// - 不以 `v=STSv1;` 开头的记录丢弃；
/// - 过滤后**必须恰好 1 条**，否则返回 `None`（视为无策略）；
/// - 语法错误（缺 `id=`、`id` 非 1–32 个 ALPHA/DIGIT、字段不是 `key=value`）返回 `None`。
pub fn parse_sts_txt(records: &[String]) -> Option<String> {
    let mut ids = Vec::new();
    for record in records {
        let text = record.trim();
        let Some(rest) = text.strip_prefix("v=STSv1;") else {
            continue;
        };
        let mut id: Option<String> = None;
        for field in rest.split(';') {
            let field = field.trim();
            if field.is_empty() {
                continue;
            }
            let (name, value) = field.split_once('=')?;
            if name == "id" && id.is_none() {
                if !is_valid_policy_id(value) {
                    return None;
                }
                id = Some(value.to_string());
            }
        }
        ids.push(id?);
    }
    if ids.len() == 1 { ids.pop() } else { None }
}

fn is_valid_policy_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_POLICY_ID_LEN
        && id.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// 构造策略文件 URL（域名先规范化；不合法返回 `None`）。
pub fn policy_url(domain: &str) -> Option<String> {
    let domain = normalize_domain(domain).ok()?;
    Some(format!("https://mta-sts.{domain}{POLICY_PATH}"))
}

pub(super) fn normalize_domain(raw: &str) -> Result<String, StsPolicyError> {
    let domain = raw.trim().trim_end_matches('.');
    if !is_valid_hostname(domain) {
        return Err(StsPolicyError::InvalidDomain(raw.to_string()));
    }
    Ok(domain.to_ascii_lowercase())
}

/// 校验 DNS 主机名（ASCII、每标签 1–63、首尾字母数字、内部允许 `-`）。
pub(super) fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

/// TXT 发现（`_mta-sts.<domain>`）与策略解析的入口；HTTPS 取策略由调用方注入。
///
/// `NoRecords`/`NXDOMAIN` 视为“没有 MTA-STS”（`Ok(None)`）；其它 DNS 失败是临时错误，
/// 调用方应保留旧缓存（RFC 8461 §5.1）。
pub async fn query_txt_id(dns: &dyn DnsResolver, domain: &str) -> Result<Option<String>, DnsError> {
    let name = format!("{STS_TXT_PREFIX}{domain}");
    match dns.lookup_txt(&name).await {
        Ok(records) => Ok(parse_sts_txt(&records)),
        Err(DnsError::NoRecords | DnsError::NoSuchDomain) => Ok(None),
        Err(err) => Err(err),
    }
}
