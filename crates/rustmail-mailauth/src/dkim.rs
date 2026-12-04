//! RFC 6376 DKIM：签名、验证、多签名、`l=` 策略。
//!
//! 实现范围：
//! - 算法：`rsa-sha256`（必备）与 `ed25519-sha256`（RFC 8463）；`rsa-sha1` 按 RFC 8301 拒绝；
//! - canonicalization：header simple/relaxed × body simple/relaxed 四种组合（§3.4）；
//! - `h=` 头列表与多重头实例选择（§5.4.2：同名头从下往上取实例；缺失按空字段处理）；
//! - `b=`/`bh=` 的生成与校验（§3.7：签名自身哈希时 `b=` 值视为空）；
//! - 密钥查询 `s._domainkey.d` TXT（§3.6.2），多记录 / 挂起 / 位数过短分别处理；
//! - 多签名（§6.1）：最多 8 个，超出记 `neutral(signature limit)`；
//! - `l=`：本项目判 `policy`（§8.2 的“签名可被追加内容而不失效”不可接受），**不参与
//!   DMARC 对齐**。
//!
//! 结果语义：`fail`/`policy`/`neutral`/`temperror` 均**不影响 SMTP 应答码**（§6.3），
//! 由调用方写进 `Authentication-Results` 与打分。

use std::collections::HashMap;

use rsa::pkcs1::DecodeRsaPublicKey as _;
use rsa::pkcs8::DecodePublicKey as _;
use rsa::traits::PublicKeyParts as _;
use rsa::{Pkcs1v15Sign, PublicKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::canonicalize::{self, BodyC14n, DkimAlgorithm, HeaderC14n, base64_decode};
use crate::dkim_tags::{
    parse_canonicalization, parse_signature_tags, parse_signed_headers, parse_tag_values,
};
use crate::dns::{DnsError, DnsResolver};
use crate::message::{HeaderField, MAX_HEADER_BLOCK, MessageError, ParsedMessage};
use crate::{is_valid_domain, normalize_domain};

/// 单封邮件最多验证的签名数（§6.1 允许限制签名数；项目文档 §2.4 定为 8）。
pub const MAX_SIGNATURES: usize = 8;
/// `h=` 列表长度上限（项目文档 §2.4）。
pub const MAX_SIGNED_HEADERS: usize = 100;
/// 单个 `b=` base64 解码后的字节上限（项目文档 §2.4）。
pub const MAX_SIGNATURE_BYTES: usize = 8192;
/// 单个 `bh=` 解码后的字节上限。
pub const MAX_BODY_HASH_BYTES: usize = 512;
/// 每封邮件的 DKIM DNS 查询上限（项目文档 §2.4）。
pub const MAX_KEY_QUERIES: usize = 16;
/// RSA 公钥位数下限：低于此值判 `policy`（§3.3.3 允许 Verifier policy 拒绝短钥）。
pub const MIN_ACCEPTED_RSA_BITS: u16 = 1024;
/// 默认签名头列表（存在则签，缺失则按空字段处理）。
pub const DEFAULT_SIGNED_HEADERS: &[&str] = &[
    "From",
    "To",
    "Subject",
    "Date",
    "Message-ID",
    "MIME-Version",
    "Content-Type",
    "Reply-To",
];
/// 时钟偏移容忍（`x=` 过期判定；0 表示严格）。
pub const CLOCK_SKEW_SECONDS: i64 = 300;

/// DKIM 结果（RFC 7208/8601 的 `dkim=` 结果码）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DkimVerdict {
    /// 没有签名。
    None,
    /// 验签通过。
    Pass,
    /// 签名或正文哈希不匹配 / 签名不可解释（永久失败）。
    Fail,
    /// 签名可用但本项目策略不接受（如 `l=`、RSA 位数过短）。
    Policy,
    /// 签名被忽略（如 `h=` 不含 From、未识别算法）。
    Neutral,
    /// DNS 临时失败，可重试。
    TempError,
    /// 永久性错误（保留给未来扩展；当前主要用 `fail`）。
    PermError,
}

impl DkimVerdict {
    /// `Authentication-Results` 里的结果码。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Policy => "policy",
            Self::Neutral => "neutral",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

/// 类型化失败原因（带 RFC 6376 §6.1 的 PERMFAIL/TEMPFAIL 语义）。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DkimFailure {
    /// 缺少必需 tag（§3.5）。
    #[error("signature missing required tag {0}")]
    MissingTag(String),
    /// `v=` 不是 1。
    #[error("incompatible signature version")]
    UnsupportedVersion,
    /// 算法不支持（如 `rsa-sha1`、未知 `a=`）。
    #[error("unsupported algorithm {0}")]
    UnsupportedAlgorithm(String),
    /// `c=` 语法错。
    #[error("invalid canonicalization {0}")]
    InvalidCanonicalization(String),
    /// `q=` 方法不是 `dns/txt`。
    #[error("unsupported query method {0}")]
    UnsupportedQueryMethod(String),
    /// `d=` 非法。
    #[error("invalid signing domain {0}")]
    InvalidDomain(String),
    /// `i=` 域不是 `d=` 或其子域。
    #[error("domain mismatch between d= and i=")]
    DomainMismatch,
    /// `h=` 不含 From（§6.1.1）。
    #[error("From field not signed")]
    FromNotSigned,
    /// `x=` 已过期。
    #[error("signature expired")]
    SignatureExpired,
    /// `bh=` 不匹配。
    #[error("body hash did not verify")]
    BodyHashMismatch,
    /// `b=` 验签失败。
    #[error("signature did not verify")]
    SignatureMismatch,
    /// 公钥记录不存在（NXDOMAIN / NODATA）。
    #[error("key not found")]
    KeyNotFound,
    /// 同一 `s._domainkey.d` 有多条 TXT（§3.6.2.2）。
    #[error("multiple key records")]
    MultipleKeyRecords,
    /// `p=` 为空 = 密钥已撤销（§3.6.1）。
    #[error("key revoked (empty p=)")]
    KeyRevoked,
    /// 公钥记录无法解析。
    #[error("invalid key record: {0}")]
    InvalidKey(String),
    /// RSA 位数低于策略下限。
    #[error("signing key too short")]
    KeyTooShort,
    /// 公钥类型与 `a=` 不匹配。
    #[error("key type does not match signing algorithm")]
    KeyTypeMismatch,
    /// 公钥 `h=` 不允许 sha256。
    #[error("key does not allow sha256")]
    UnsupportedHash,
    /// 签名数超过上限。
    #[error("signature limit reached")]
    SignatureLimit,
    /// 取公钥时的 DNS 临时失败。
    #[error("temporary DNS failure while fetching key")]
    KeyLookupTemporary,
    /// 头块超过 512KiB。
    #[error("header block too large")]
    HeaderBlockTooLarge,
    /// `l=` 标签不被接受（§8.2）。
    #[error("l= tag not accepted")]
    LTagNotAccepted,
    /// 签名 tag 列表语法错误。
    #[error("malformed signature: {0}")]
    Malformed(String),
}

/// 单个 `DKIM-Signature` 的验证结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimResult {
    /// 结果码。
    pub verdict: DkimVerdict,
    /// `d=`。
    pub domain: Option<String>,
    /// `s=`。
    pub selector: Option<String>,
    /// `i=`（缺省等价 `@d`，§6.1.1）。
    pub identity: Option<String>,
    /// `a=`。
    pub algorithm: Option<DkimAlgorithm>,
    /// `c=`（header/body）。
    pub c14n: Option<(HeaderC14n, BodyC14n)>,
    /// `h=` 列表（小写，保持签名顺序）。
    pub signed_headers: Vec<String>,
    /// `l=` 存在时记录原值。
    pub body_length: Option<u32>,
    /// DNS 公钥位数。
    pub key_bits: Option<u16>,
    /// 该签名在头块中的物理序号（从 1 起）。
    pub header_index: u8,
    /// 类型化失败点。
    pub failure: Option<DkimFailure>,
}

impl DkimResult {
    fn skeleton(header_index: u8) -> Self {
        Self {
            verdict: DkimVerdict::None,
            domain: None,
            selector: None,
            identity: None,
            algorithm: None,
            c14n: None,
            signed_headers: Vec::new(),
            body_length: None,
            key_bits: None,
            header_index,
            failure: None,
        }
    }

    fn failed(mut self, verdict: DkimVerdict, failure: DkimFailure) -> Self {
        self.verdict = verdict;
        self.failure = Some(failure);
        self
    }

    /// 是否 pass（DMARC 对齐只看 pass）。
    pub fn is_pass(&self) -> bool {
        self.verdict == DkimVerdict::Pass
    }

    /// `Authentication-Results` 的 `reason=` 文本。
    pub fn reason(&self) -> Option<String> {
        self.failure.as_ref().map(ToString::to_string)
    }
}

/// 验证参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimConfig {
    /// 最多验证的签名数。
    pub max_signatures: usize,
    /// 头块上限（默认 [`MAX_HEADER_BLOCK`]）。
    pub max_header_block: usize,
    /// 每封邮件的密钥查询上限。
    pub max_key_queries: usize,
    /// 验证时刻（Unix 秒）；`None` 表示用系统时钟。
    pub now: Option<i64>,
    /// RSA 位数下限，低于判 `policy`。
    pub min_rsa_bits: u16,
}

impl Default for DkimConfig {
    fn default() -> Self {
        Self {
            max_signatures: MAX_SIGNATURES,
            max_header_block: MAX_HEADER_BLOCK,
            max_key_queries: MAX_KEY_QUERIES,
            now: None,
            min_rsa_bits: MIN_ACCEPTED_RSA_BITS,
        }
    }
}

/// DKIM 验证器（DNS 可注入）。
pub struct DkimVerifier<'a, R: DnsResolver + ?Sized> {
    resolver: &'a R,
    config: DkimConfig,
}

impl<'a, R: DnsResolver + ?Sized> DkimVerifier<'a, R> {
    /// 默认配置。
    pub fn new(resolver: &'a R) -> Self {
        Self {
            resolver,
            config: DkimConfig::default(),
        }
    }

    /// 自定义配置。
    pub fn with_config(resolver: &'a R, config: DkimConfig) -> Self {
        Self { resolver, config }
    }

    /// 验证整封邮件（头 + 正文），返回每个 `DKIM-Signature` 一条结论。
    pub async fn verify(&self, message: &[u8]) -> Vec<DkimResult> {
        let parsed = match ParsedMessage::parse(message) {
            Ok(parsed) => parsed,
            Err(MessageError::HeaderBlockTooLarge { .. }) => {
                return vec![
                    DkimResult::skeleton(1)
                        .failed(DkimVerdict::Neutral, DkimFailure::HeaderBlockTooLarge),
                ];
            }
            Err(err) => {
                return vec![
                    DkimResult::skeleton(1)
                        .failed(DkimVerdict::Fail, DkimFailure::Malformed(err.to_string())),
                ];
            }
        };
        if parsed.header_block.len() > self.config.max_header_block {
            return vec![
                DkimResult::skeleton(1)
                    .failed(DkimVerdict::Neutral, DkimFailure::HeaderBlockTooLarge),
            ];
        }
        let signatures: Vec<&HeaderField> = parsed.fields_named("DKIM-Signature").collect();
        if signatures.is_empty() {
            return Vec::new();
        }
        let now = self.config.now.unwrap_or_else(time_now);
        let mut cache = KeyCache::default();
        let mut results = Vec::with_capacity(signatures.len());
        for (index, field) in signatures.iter().enumerate() {
            let header_index = u8::try_from(index + 1).unwrap_or(u8::MAX);
            if index >= self.config.max_signatures {
                results.push(
                    DkimResult::skeleton(header_index)
                        .failed(DkimVerdict::Neutral, DkimFailure::SignatureLimit),
                );
                continue;
            }
            let result = self
                .verify_one(&parsed, field, header_index, now, &mut cache)
                .await;
            results.push(result);
        }
        results
    }

    async fn verify_one(
        &self,
        message: &ParsedMessage<'_>,
        field: &HeaderField,
        header_index: u8,
        now: i64,
        cache: &mut KeyCache,
    ) -> DkimResult {
        let mut result = DkimResult::skeleton(header_index);
        let tags = match parse_signature_tags(&field.raw) {
            Ok(tags) => tags,
            Err(failure) => return result.failed(DkimVerdict::Fail, failure),
        };
        if tags.order.first().map(String::as_str) != Some("v") {
            return result.failed(
                DkimVerdict::Fail,
                DkimFailure::Malformed("v= must be the first tag".to_string()),
            );
        }
        if tags.get("v") != Some("1") {
            return result.failed(DkimVerdict::Fail, DkimFailure::UnsupportedVersion);
        }
        for required in ["a", "b", "bh", "d", "h", "s"] {
            if tags.get(required).is_none() {
                return result.failed(
                    DkimVerdict::Fail,
                    DkimFailure::MissingTag(required.to_string()),
                );
            }
        }
        // d=
        let domain = normalize_domain(tags.get("d").unwrap_or_default());
        result.domain = Some(domain.clone());
        if !is_valid_domain(&domain) {
            return result.failed(
                DkimVerdict::Fail,
                DkimFailure::InvalidDomain(domain.clone()),
            );
        }
        // s=
        let selector = tags.get("s").unwrap_or_default().to_string();
        result.selector = Some(selector.clone());
        if selector.is_empty() || selector.len() > 253 {
            return result.failed(
                DkimVerdict::Fail,
                DkimFailure::Malformed("invalid selector".to_string()),
            );
        }
        // a=
        let algorithm_text = tags.get("a").unwrap_or_default();
        let Some(algorithm) = DkimAlgorithm::parse(algorithm_text) else {
            return result.failed(
                DkimVerdict::Neutral,
                DkimFailure::UnsupportedAlgorithm(algorithm_text.to_string()),
            );
        };
        result.algorithm = Some(algorithm);
        // h=
        let signed_headers = match parse_signed_headers(tags.get("h").unwrap_or_default()) {
            Ok(headers) => headers,
            Err(failure) => return result.failed(DkimVerdict::Fail, failure),
        };
        if !signed_headers.iter().any(|name| name == "from") {
            return result.failed(DkimVerdict::Neutral, DkimFailure::FromNotSigned);
        }
        result.signed_headers = signed_headers.clone();
        // c=
        let c14n = match parse_canonicalization(tags.get("c")) {
            Ok(c14n) => c14n,
            Err(failure) => return result.failed(DkimVerdict::Fail, failure),
        };
        result.c14n = Some(c14n);
        // q=
        if let Some(query_methods) = tags.get("q") {
            let first = query_methods.split(':').next().unwrap_or_default().trim();
            if !first.eq_ignore_ascii_case("dns/txt") {
                return result.failed(
                    DkimVerdict::Neutral,
                    DkimFailure::UnsupportedQueryMethod(first.to_string()),
                );
            }
        }
        // i=
        if let Some(identity) = tags.get("i") {
            let identity_domain = identity_domain_part(identity);
            let valid = identity_domain
                .map(|value| value == domain || value.ends_with(&format!(".{domain}")))
                .unwrap_or(false);
            if !valid {
                return result.failed(DkimVerdict::Neutral, DkimFailure::DomainMismatch);
            }
            result.identity = Some(identity.to_string());
        } else {
            result.identity = Some(format!("@{domain}"));
        }
        // l=：本项目不接受（§8.2），直接判 policy，不参与验签与 DMARC 对齐。
        if let Some(length) = tags.get("l") {
            let Ok(body_length) = length.parse::<u32>() else {
                return result.failed(
                    DkimVerdict::Fail,
                    DkimFailure::Malformed("invalid l= value".to_string()),
                );
            };
            result.body_length = Some(body_length);
            return result.failed(DkimVerdict::Policy, DkimFailure::LTagNotAccepted);
        }
        // x=
        if let Some(expiration) = tags.get("x") {
            match expiration.parse::<i64>() {
                Ok(expired_at) => {
                    if expired_at + CLOCK_SKEW_SECONDS < now {
                        return result.failed(DkimVerdict::Fail, DkimFailure::SignatureExpired);
                    }
                }
                Err(_) => {
                    return result.failed(
                        DkimVerdict::Fail,
                        DkimFailure::Malformed("invalid x= value".to_string()),
                    );
                }
            }
        }
        // bh=
        let expected_body_hash = match base64_decode(tags.get("bh").unwrap_or_default()) {
            Some(value) if value.len() <= MAX_BODY_HASH_BYTES => value,
            _ => {
                return result.failed(
                    DkimVerdict::Fail,
                    DkimFailure::Malformed("invalid bh= value".to_string()),
                );
            }
        };
        let signature_bytes = match base64_decode(tags.get("b").unwrap_or_default()) {
            Some(value) if !value.is_empty() && value.len() <= MAX_SIGNATURE_BYTES => value,
            _ => {
                return result.failed(
                    DkimVerdict::Fail,
                    DkimFailure::Malformed("invalid b= value".to_string()),
                );
            }
        };
        // 正文哈希
        let actual_body_hash = Sha256::digest(canonicalize::body(message.body, c14n.1));
        if actual_body_hash.as_slice() != expected_body_hash.as_slice() {
            return result.failed(DkimVerdict::Fail, DkimFailure::BodyHashMismatch);
        }
        // 公钥
        let public_key = match self.lookup_key(cache, &domain, &selector).await {
            Ok(key) => key,
            Err(KeyError::Temporary) => {
                return result.failed(DkimVerdict::TempError, DkimFailure::KeyLookupTemporary);
            }
            Err(KeyError::Permanent(failure)) => {
                return result.failed(DkimVerdict::Fail, failure);
            }
        };
        result.key_bits = public_key.bits();
        if let Some(bits) = result.key_bits
            && bits < self.config.min_rsa_bits
        {
            return result.failed(DkimVerdict::Policy, DkimFailure::KeyTooShort);
        }
        if !public_key.matches(algorithm) {
            return result.failed(DkimVerdict::Neutral, DkimFailure::KeyTypeMismatch);
        }
        // 头哈希
        let header_input = match build_header_hash(message, &signed_headers, &field.raw, c14n.0) {
            Ok(input) => input,
            Err(failure) => return result.failed(DkimVerdict::Fail, failure),
        };
        let verified = match (&public_key, algorithm) {
            (DnsPublicKey::Rsa { key, .. }, DkimAlgorithm::RsaSha256) => {
                let digest = Sha256::digest(&header_input);
                key.verify(
                    Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
                    &digest,
                    &signature_bytes,
                )
                .is_ok()
            }
            (DnsPublicKey::Ed25519 { key }, DkimAlgorithm::Ed25519Sha256) => {
                ed25519_dalek::Signature::from_slice(&signature_bytes)
                    .map(|signature| key.verify_strict(&header_input, &signature).is_ok())
                    .unwrap_or(false)
            }
            _ => false,
        };
        if !verified {
            return result.failed(DkimVerdict::Fail, DkimFailure::SignatureMismatch);
        }
        result.verdict = DkimVerdict::Pass;
        result
    }

    async fn lookup_key(
        &self,
        cache: &mut KeyCache,
        domain: &str,
        selector: &str,
    ) -> Result<DnsPublicKey, KeyError> {
        let key = (domain.to_string(), selector.to_string());
        if let Some(cached) = cache.entries.get(&key) {
            return cached.clone();
        }
        let outcome = if cache.queries >= self.config.max_key_queries {
            Err(KeyError::Temporary)
        } else {
            cache.queries += 1;
            let name = format!("{selector}._domainkey.{domain}");
            self.fetch_key(&name).await
        };
        cache.entries.insert(key, outcome.clone());
        outcome
    }

    async fn fetch_key(&self, name: &str) -> Result<DnsPublicKey, KeyError> {
        let records = match self.resolver.lookup_txt(name).await {
            Ok(records) => records,
            Err(DnsError::NxDomain) => return Err(KeyError::Permanent(DkimFailure::KeyNotFound)),
            Err(err) if err.is_temporary() => return Err(KeyError::Temporary),
            Err(_) => return Err(KeyError::Temporary),
        };
        if records.is_empty() {
            return Err(KeyError::Permanent(DkimFailure::KeyNotFound));
        }
        if records.len() > 1 {
            return Err(KeyError::Permanent(DkimFailure::MultipleKeyRecords));
        }
        let text = records[0].to_lossy_string();
        parse_key_record(&text).map_err(KeyError::Permanent)
    }
}

/// 密钥查询的内部错误分类。
#[derive(Debug, Clone)]
enum KeyError {
    Temporary,
    Permanent(DkimFailure),
}

#[derive(Debug, Default)]
struct KeyCache {
    entries: HashMap<(String, String), Result<DnsPublicKey, KeyError>>,
    queries: usize,
}

/// 解析后的 DKIM 公钥。
#[derive(Debug, Clone)]
enum DnsPublicKey {
    Rsa { key: PublicKey, bits: u16 },
    Ed25519 { key: ed25519_dalek::VerifyingKey },
}

impl DnsPublicKey {
    fn bits(&self) -> Option<u16> {
        match self {
            Self::Rsa { bits, .. } => Some(*bits),
            Self::Ed25519 { .. } => None,
        }
    }

    fn matches(&self, algorithm: DkimAlgorithm) -> bool {
        matches!(
            (self, algorithm),
            (Self::Rsa { .. }, DkimAlgorithm::RsaSha256)
                | (Self::Ed25519 { .. }, DkimAlgorithm::Ed25519Sha256)
        )
    }
}

/// 解析 `_domainkey` TXT 记录（§3.6.1 / §3.6.2）。
fn parse_key_record(text: &str) -> Result<DnsPublicKey, DkimFailure> {
    let tags = parse_tag_values(text.as_bytes(), false)?;
    if let Some(version) = tags.get("v")
        && version != "DKIM1"
    {
        return Err(DkimFailure::InvalidKey(format!(
            "unsupported key version {version}"
        )));
    }
    let key_type = tags.get("k").unwrap_or("rsa");
    // 服务类型：缺省 = "*"；只接受 email 或 *。
    if let Some(services) = tags.get("s") {
        let allowed = services
            .split(':')
            .any(|service| service == "*" || service.eq_ignore_ascii_case("email"));
        if !allowed {
            return Err(DkimFailure::InvalidKey(
                "key not valid for email service".to_string(),
            ));
        }
    }
    if let Some(hashes) = tags.get("h")
        && !hashes
            .split(':')
            .any(|hash| hash.eq_ignore_ascii_case("sha256"))
    {
        return Err(DkimFailure::UnsupportedHash);
    }
    let Some(encoded) = tags.get("p") else {
        return Err(DkimFailure::InvalidKey("missing p=".to_string()));
    };
    if encoded.is_empty() {
        return Err(DkimFailure::KeyRevoked);
    }
    let der = base64_decode(encoded)
        .ok_or_else(|| DkimFailure::InvalidKey("p= is not valid base64".to_string()))?;
    match key_type {
        "rsa" => {
            let key = PublicKey::from_public_key_der(&der)
                .or_else(|_| PublicKey::from_pkcs1_der(&der))
                .map_err(|err| DkimFailure::InvalidKey(err.to_string()))?;
            let bits = u16::try_from(key.n().bit_width()).unwrap_or(u16::MAX);
            Ok(DnsPublicKey::Rsa { key, bits })
        }
        "ed25519" => {
            let bytes: [u8; 32] = der
                .as_slice()
                .try_into()
                .map_err(|_| DkimFailure::InvalidKey("ed25519 key must be 32 bytes".to_string()))?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                .map_err(|err| DkimFailure::InvalidKey(err.to_string()))?;
            Ok(DnsPublicKey::Ed25519 { key })
        }
        other => Err(DkimFailure::InvalidKey(format!(
            "unsupported key type {other}"
        ))),
    }
}

pub(crate) fn identity_domain_part(identity: &str) -> Option<String> {
    let trimmed = identity.trim();
    if let Some(rest) = trimmed.strip_prefix('@') {
        return Some(normalize_domain(rest));
    }
    trimmed
        .rsplit_once('@')
        .map(|(_, domain)| normalize_domain(domain))
}

/// 计算 DKIM 头哈希的输入（§3.7 hash step 2）。
///
/// 结构：`h=` 选中的头字段（每个以 CRLF 结尾，按 h= 顺序）+ 去掉 `b=` 值的签名头（**不带**
/// 末尾 CRLF）。
pub(crate) fn build_header_hash(
    message: &ParsedMessage<'_>,
    signed_headers: &[String],
    signature_raw: &[u8],
    header_mode: HeaderC14n,
) -> Result<Vec<u8>, DkimFailure> {
    let mut selected = select_header_instances(message, signed_headers);
    let mut input = Vec::new();
    for (name, field) in selected.drain(..) {
        let canonical = match field {
            Some(raw) => canonicalize::header(raw, header_mode),
            // §5.4.2：h= 里的名字在消息中不存在时按空字段处理。
            None => canonicalize::header(format!("{name}:\r\n").as_bytes(), header_mode),
        };
        input.extend_from_slice(&canonical);
    }
    let without_b = strip_b_value(signature_raw)?;
    let mut signature_canonical = canonicalize::header(&without_b, header_mode);
    if signature_canonical.ends_with(b"\r\n") {
        signature_canonical.truncate(signature_canonical.len() - 2);
    }
    input.extend_from_slice(&signature_canonical);
    Ok(input)
}

/// 按 h= 顺序、同名头自下而上取实例；缺失返回 `None`。
fn select_header_instances<'m>(
    message: &'m ParsedMessage<'_>,
    signed_headers: &[String],
) -> Vec<(String, Option<&'m [u8]>)> {
    let mut by_name: HashMap<String, Vec<&'m [u8]>> = HashMap::new();
    for field in &message.fields {
        by_name
            .entry(field.name_lower())
            .or_default()
            .push(field.raw.as_slice());
    }
    let mut consumed: HashMap<String, usize> = HashMap::new();
    let mut selected = Vec::with_capacity(signed_headers.len());
    for name in signed_headers {
        let instances = by_name.get(name.as_str()).cloned().unwrap_or_default();
        let used = consumed.entry(name.clone()).or_insert(0);
        let instance = instances
            .len()
            .checked_sub(*used + 1)
            .and_then(|index| instances.get(index).copied());
        *used += 1;
        selected.push((name.clone(), instance));
    }
    selected
}

/// 删除 DKIM-Signature 头里 `b=` 标签的值（§3.7）。
fn strip_b_value(raw: &[u8]) -> Result<Vec<u8>, DkimFailure> {
    let colon = raw
        .iter()
        .position(|byte| *byte == b':')
        .ok_or_else(|| DkimFailure::Malformed("missing colon".to_string()))?;
    let mut segment_start = colon + 1;
    let mut index = colon + 1;
    while index <= raw.len() {
        let at_end = index == raw.len();
        if at_end || raw[index] == b';' {
            let segment = &raw[segment_start..index];
            let trimmed_start = segment.iter().position(|byte| !byte.is_ascii_whitespace());
            if let Some(offset) = trimmed_start {
                let segment_trimmed = &segment[offset..];
                let is_b = segment_trimmed
                    .first()
                    .is_some_and(|byte| byte.eq_ignore_ascii_case(&b'b'));
                if is_b {
                    // b 之后必须（跳过 WSP）紧接 '='，排除 bh=。
                    let after_b = &segment_trimmed[1..];
                    let eq_offset = after_b.iter().position(|byte| !byte.is_ascii_whitespace());
                    if let Some(eq_offset) = eq_offset
                        && after_b[eq_offset] == b'='
                    {
                        let value_start = segment_start + offset + 1 + eq_offset + 1;
                        let mut out = Vec::with_capacity(raw.len());
                        out.extend_from_slice(&raw[..value_start]);
                        out.extend_from_slice(&raw[index..]);
                        return Ok(out);
                    }
                }
            }
            segment_start = index + 1;
        }
        index += 1;
    }
    Err(DkimFailure::Malformed("missing b= tag".to_string()))
}

pub(crate) fn time_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// 便捷函数：用默认配置验证一封邮件（每个签名一条结论）。
pub async fn verify<R: DnsResolver + ?Sized>(resolver: &R, message: &[u8]) -> Vec<DkimResult> {
    DkimVerifier::new(resolver).verify(message).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalization_tag_parsing_defaults_to_simple() {
        assert_eq!(
            parse_canonicalization(None).unwrap(),
            (HeaderC14n::Simple, BodyC14n::Simple)
        );
        assert_eq!(
            parse_canonicalization(Some("relaxed/relaxed")).unwrap(),
            (HeaderC14n::Relaxed, BodyC14n::Relaxed)
        );
        assert!(parse_canonicalization(Some("weird/simple")).is_err());
    }

    #[test]
    fn identity_domain_handles_empty_local_part() {
        assert_eq!(
            identity_domain_part("@example.org").as_deref(),
            Some("example.org")
        );
        assert_eq!(
            identity_domain_part("alice@sub.example.org").as_deref(),
            Some("sub.example.org")
        );
    }

    #[test]
    fn signature_tag_parsing_removes_whitespace_from_b() {
        let raw = b"DKIM-Signature: v=1; a=rsa-sha256; b=AA\r\n BB; bh=CC\r\n\tDD; d=x.org; h=from; s=s\r\n";
        let tags = parse_signature_tags(raw).unwrap();
        assert_eq!(tags.get("b"), Some("AABB"));
        assert_eq!(tags.get("bh"), Some("CCDD"));
    }

    #[test]
    fn strip_b_value_removes_only_b() {
        let raw = b"DKIM-Signature: v=1; bh=AAAA; b=BBBB; d=x\r\n";
        let stripped = strip_b_value(raw).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&stripped),
            "DKIM-Signature: v=1; bh=AAAA; b=; d=x\r\n"
        );
    }

    #[test]
    fn key_record_rejects_revoked_key() {
        assert!(matches!(
            parse_key_record("v=DKIM1; k=rsa; p="),
            Err(DkimFailure::KeyRevoked)
        ));
    }
}
