//! DKIM 签名器（RFC 6376 §5）：canonicalization + `h=` 实例选择 + `b=` 生成。
//!
//! 从 `dkim.rs` 拆出以控制单文件长度；公开路径经 crate 根重导出。
//!
//! 安全约定：签名器持有私钥但不实现 `Debug`；私钥材料的 `Debug` 由
//! [`crate::dkim_keys::PrivateKey`] 脱敏。

use ed25519_dalek::Signer as _;
use rsa::Pkcs1v15Sign;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::canonicalize::{self, BodyC14n, HeaderC14n, base64_encode};
use crate::dkim::{
    DEFAULT_SIGNED_HEADERS, MAX_SIGNED_HEADERS, build_header_hash, identity_domain_part, time_now,
};
use crate::dkim_keys::PrivateKey;
use crate::is_valid_domain;
use crate::message::{MessageError, ParsedMessage};
use crate::normalize_domain;

/// DKIM 签名配置（selector 与私钥从配置注入）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningConfig {
    /// `d=`。
    pub domain: String,
    /// `s=`。
    pub selector: String,
    /// `i=`（完整地址或 `@domain`）；`None` 表示省略。
    pub identity: Option<String>,
    /// header canonicalization（默认 relaxed）。
    pub header_c14n: HeaderC14n,
    /// body canonicalization（默认 relaxed）。
    pub body_c14n: BodyC14n,
    /// `h=` 列表（默认 [`DEFAULT_SIGNED_HEADERS`]）。
    pub signed_headers: Vec<String>,
    /// `t=`（`None` 表示用当前时间）。
    pub timestamp: Option<i64>,
    /// `x=` 绝对过期时间（Unix 秒）。
    pub expiration: Option<i64>,
    /// `l=`（**生产禁用**，仅供测试/清单场景；本库不对出站邮件生成 `l=`）。
    pub body_length: Option<u32>,
    /// 附加的未知 tag（按给定顺序追加，`b=` 仍保持最后）。
    pub extra_tags: Vec<(String, String)>,
}

impl SigningConfig {
    /// 以域 + selector 构造默认配置（relaxed/relaxed、默认头列表）。
    pub fn new(domain: impl Into<String>, selector: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            selector: selector.into(),
            identity: None,
            header_c14n: HeaderC14n::Relaxed,
            body_c14n: BodyC14n::Relaxed,
            signed_headers: DEFAULT_SIGNED_HEADERS
                .iter()
                .map(|name| name.to_string())
                .collect(),
            timestamp: None,
            expiration: None,
            body_length: None,
            extra_tags: Vec::new(),
        }
    }

    fn validate(&self) -> Result<(), DkimError> {
        if !is_valid_domain(&self.domain) {
            return Err(DkimError::Config(format!(
                "invalid signing domain {}",
                self.domain
            )));
        }
        if self.selector.is_empty() || self.selector.len() > 253 {
            return Err(DkimError::Config("invalid selector".to_string()));
        }
        if self.signed_headers.is_empty() {
            return Err(DkimError::Config("empty signed header list".to_string()));
        }
        if self.signed_headers.len() > MAX_SIGNED_HEADERS {
            return Err(DkimError::Config("too many signed headers".to_string()));
        }
        if !self
            .signed_headers
            .iter()
            .any(|name| name.eq_ignore_ascii_case("from"))
        {
            return Err(DkimError::Config("h= must include From".to_string()));
        }
        Ok(())
    }
}

/// 签名错误。
#[derive(Debug, Error)]
pub enum DkimError {
    /// 消息解析失败。
    #[error("message parse error: {0}")]
    Message(#[from] MessageError),
    /// 配置非法。
    #[error("invalid signing config: {0}")]
    Config(String),
    /// 密码学操作失败。
    #[error("crypto failure: {0}")]
    Crypto(String),
}

/// DKIM 签名器。持有私钥，**不实现 `Debug`**（防止日志泄漏；`PrivateKey` 自身也做了脱敏）。
pub struct DkimSigner {
    config: SigningConfig,
    key: PrivateKey,
}

impl DkimSigner {
    /// 构造签名器（校验配置与密钥）。
    pub fn new(config: SigningConfig, key: PrivateKey) -> Result<Self, DkimError> {
        config.validate()?;
        if let Some(identity) = &config.identity
            && let Some(domain) = identity_domain_part(identity)
            && !(domain == normalize_domain(&config.domain)
                || domain.ends_with(&format!(".{}", normalize_domain(&config.domain))))
        {
            return Err(DkimError::Config(
                "i= domain must be d= or its subdomain".to_string(),
            ));
        }
        Ok(Self { config, key })
    }

    /// 签名：返回“插入 DKIM-Signature 后”的完整邮件字节。
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, DkimError> {
        let parsed = ParsedMessage::parse(message)?;
        let body_canonical = canonicalize::body(parsed.body, self.config.body_c14n);
        let body_hash = {
            let hashed = match self.config.body_length {
                Some(length) => {
                    let end = usize::try_from(length)
                        .unwrap_or(usize::MAX)
                        .min(body_canonical.len());
                    &body_canonical[..end]
                }
                None => &body_canonical[..],
            };
            base64_encode(&Sha256::digest(hashed))
        };
        let signed_headers: Vec<String> = self
            .config
            .signed_headers
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        let mut sig_parts: Vec<String> = Vec::new();
        sig_parts.push("v=1".to_string());
        sig_parts.push(format!("a={}", self.key.algorithm().as_str()));
        sig_parts.push(format!(
            "c={}/{}",
            header_name(self.config.header_c14n),
            body_name(self.config.body_c14n)
        ));
        sig_parts.push(format!("d={}", normalize_domain(&self.config.domain)));
        sig_parts.push(format!("s={}", self.config.selector));
        if let Some(identity) = &self.config.identity {
            sig_parts.push(format!("i={identity}"));
        }
        let timestamp = self.config.timestamp.unwrap_or_else(time_now);
        sig_parts.push(format!("t={timestamp}"));
        if let Some(expiration) = self.config.expiration {
            sig_parts.push(format!("x={expiration}"));
        }
        if let Some(length) = self.config.body_length {
            sig_parts.push(format!("l={length}"));
        }
        sig_parts.push(format!("h={}", signed_headers.join(":")));
        sig_parts.push(format!("bh={body_hash}"));
        for (name, value) in &self.config.extra_tags {
            if matches!(name.as_str(), "b" | "bh" | "h" | "v") {
                return Err(DkimError::Config(format!(
                    "extra tag {name} conflicts with required tags"
                )));
            }
            sig_parts.push(format!("{name}={value}"));
        }
        sig_parts.push("b=".to_string());
        let sig_header = fold_signature_header(&sig_parts);
        let header_input = build_header_hash(
            &parsed,
            &signed_headers,
            sig_header.as_bytes(),
            self.config.header_c14n,
        )
        .map_err(|failure| DkimError::Crypto(failure.to_string()))?;
        let signature = self.sign_header_input(&header_input)?;
        let signature_b64 = base64_encode(&signature);
        let b_position = sig_header
            .rfind("b=")
            .ok_or_else(|| DkimError::Crypto("missing b= placeholder".to_string()))?
            + 2;
        let mut out = Vec::with_capacity(sig_header.len() + signature_b64.len() + message.len());
        out.extend_from_slice(&sig_header.as_bytes()[..b_position]);
        out.extend_from_slice(signature_b64.as_bytes());
        out.extend_from_slice(&sig_header.as_bytes()[b_position..]);
        out.extend_from_slice(message);
        Ok(out)
    }

    fn sign_header_input(&self, input: &[u8]) -> Result<Vec<u8>, DkimError> {
        match &self.key {
            PrivateKey::Rsa(key) => {
                let digest = Sha256::digest(input);
                key.sign(Pkcs1v15Sign::new::<rsa::sha2::Sha256>(), &digest)
                    .map_err(|err| DkimError::Crypto(err.to_string()))
            }
            PrivateKey::Ed25519(key) => Ok(key.sign(input).to_bytes().to_vec()),
        }
    }

    /// 签名配置。
    pub fn config(&self) -> &SigningConfig {
        &self.config
    }
}

fn header_name(mode: HeaderC14n) -> &'static str {
    match mode {
        HeaderC14n::Simple => "simple",
        HeaderC14n::Relaxed => "relaxed",
    }
}

fn body_name(mode: BodyC14n) -> &'static str {
    match mode {
        BodyC14n::Simple => "simple",
        BodyC14n::Relaxed => "relaxed",
    }
}

/// 生成 DKIM-Signature 头（不含 b= 值），按 tag 边界折叠。
fn fold_signature_header(parts: &[String]) -> String {
    let mut out = String::from("DKIM-Signature: ");
    let mut line_len = out.len();
    for (index, part) in parts.iter().enumerate() {
        let suffix = if index + 1 == parts.len() { "" } else { ";" };
        let piece = format!("{part}{suffix}");
        if index > 0 {
            if line_len + 1 + piece.len() > 72 {
                out.push_str("\r\n\t");
                line_len = 8;
            } else {
                out.push(' ');
                line_len += 1;
            }
        }
        out.push_str(&piece);
        line_len += piece.len();
    }
    out.push_str("\r\n");
    out
}
