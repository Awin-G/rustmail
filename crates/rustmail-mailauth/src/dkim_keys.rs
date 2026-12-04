//! DKIM 密钥的生成、加载与 DNS 发布建议。
//!
//! 安全要求（`docs/architecture/security.md` §1 + 仓库 `AGENTS.md` §3）：
//!
//! - 私钥文件权限 **0600**：写入时 `create_new` + `mode(0o600)`，加载时校验不允许
//!   group/other 有任何权限位（`mode & 0o077 != 0` 直接拒绝）；
//! - 私钥**不得**出现在 `Debug`/日志里： [`PrivateKey`] 手写 `Debug`，只输出占位串；
//! - 密钥格式统一 PKCS#8 PEM（`-----BEGIN PRIVATE KEY-----`），RSA 与 Ed25519 都支持；
//! - 发布建议按 RFC 6376 §3.6.1 生成 `v=DKIM1; k=rsa; p=<base64 SPKI>`；
//!   Ed25519 按 RFC 8463 用 `k=ed25519; p=<base64 32 字节公钥>`。

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use rand::TryRng as _;
use rand::rngs::SysRng;
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey as _;
use rsa::pkcs8::EncodePrivateKey as _;
use rsa::pkcs8::EncodePublicKey as _;
use rsa::traits::PublicKeyParts as _;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::canonicalize::{DkimAlgorithm, base64_encode};
use crate::{is_valid_domain, normalize_domain};

/// 新生成 RSA 密钥的允许位数（验证侧仍接受更小密钥，见 RFC 6376 §3.3.3）。
pub const MIN_GENERATED_RSA_BITS: usize = 1024;
/// 新生成 RSA 密钥的位数上限（再大只是浪费 CPU；验证侧上限 4096）。
pub const MAX_GENERATED_RSA_BITS: usize = 4096;
/// 私钥文件权限（`0600`）。
pub const PRIVATE_KEY_MODE: u32 = 0o600;

/// 密钥相关错误。
#[derive(Debug, Error)]
pub enum KeyError {
    /// 文件 IO 失败。
    #[error("key file io error at {path}: {source}")]
    Io {
        /// 出错路径。
        path: PathBuf,
        /// 底层错误。
        #[source]
        source: std::io::Error,
    },
    /// PEM 无法解析。
    #[error("invalid PKCS#8 PEM: {0}")]
    InvalidPem(String),
    /// 生成参数非法。
    #[error("invalid key generation parameters: {0}")]
    InvalidParameters(String),
    /// 私钥文件权限过宽（不是 0600）。
    #[error("private key file {path} has insecure mode {mode:o} (expected 600)")]
    InsecurePermissions {
        /// 文件路径。
        path: PathBuf,
        /// 实际权限位。
        mode: u32,
    },
    /// 公钥编码失败。
    #[error("public key encoding failed: {0}")]
    Encoding(String),
    /// selector 或 domain 非法。
    #[error("invalid DKIM selector or domain: {0}")]
    InvalidIdentity(String),
}

/// DKIM 私钥。RSA 用于 `rsa-sha256`，Ed25519 用于 `ed25519-sha256`（RFC 8463）。
///
/// `Debug` 手动实现，**绝不**输出密钥材料。
pub enum PrivateKey {
    /// RSA 私钥（`k=rsa`）。
    Rsa(Box<RsaPrivateKey>),
    /// Ed25519 私钥（`k=ed25519`）。
    Ed25519(Box<SigningKey>),
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("algorithm", &self.algorithm().as_str())
            .field("material", &"<redacted>")
            .finish()
    }
}

impl PrivateKey {
    /// 生成 RSA 私钥（`bits` 必须在 1024..=4096）。
    pub fn generate_rsa(bits: usize) -> Result<Self, KeyError> {
        if !(MIN_GENERATED_RSA_BITS..=MAX_GENERATED_RSA_BITS).contains(&bits) {
            return Err(KeyError::InvalidParameters(format!(
                "rsa bits {bits} outside {MIN_GENERATED_RSA_BITS}..={MAX_GENERATED_RSA_BITS}"
            )));
        }
        let mut rng = SysRng;
        let key = RsaPrivateKey::new(&mut rng, bits)
            .map_err(|err| KeyError::InvalidParameters(err.to_string()))?;
        Ok(Self::Rsa(Box::new(key)))
    }

    /// 生成 Ed25519 私钥（RFC 8463）。
    pub fn generate_ed25519() -> Result<Self, KeyError> {
        let mut seed = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut seed)
            .map_err(|err| KeyError::InvalidParameters(err.to_string()))?;
        Ok(Self::Ed25519(Box::new(SigningKey::from_bytes(&seed))))
    }

    /// 从 PKCS#8 PEM 加载（先按 RSA 解析，失败再按 Ed25519 解析）。
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, KeyError> {
        if let Ok(key) = RsaPrivateKey::from_pkcs8_pem(pem) {
            return Ok(Self::Rsa(Box::new(key)));
        }
        let keypair = ed25519_dalek::pkcs8::KeypairBytes::from_pkcs8_pem(pem)
            .map_err(|err| KeyError::InvalidPem(err.to_string()))?;
        let signing =
            SigningKey::try_from(&keypair).map_err(|err| KeyError::InvalidPem(err.to_string()))?;
        Ok(Self::Ed25519(Box::new(signing)))
    }

    /// 导出 PKCS#8 PEM（返回 `Zeroizing`，drop 时清零）。
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, KeyError> {
        match self {
            Self::Rsa(key) => key
                .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
                .map_err(|err| KeyError::Encoding(err.to_string())),
            Self::Ed25519(key) => key
                .to_pkcs8_pem(pkcs8::LineEnding::LF)
                .map_err(|err| KeyError::Encoding(err.to_string())),
        }
    }

    /// 对应 DKIM `a=` 算法。
    pub fn algorithm(&self) -> DkimAlgorithm {
        match self {
            Self::Rsa(_) => DkimAlgorithm::RsaSha256,
            Self::Ed25519(_) => DkimAlgorithm::Ed25519Sha256,
        }
    }

    /// RSA 位数（Ed25519 返回 `None`）。
    pub fn rsa_bits(&self) -> Option<u16> {
        match self {
            Self::Rsa(key) => u16::try_from(key.n().bit_width()).ok(),
            Self::Ed25519(_) => None,
        }
    }

    /// DNS TXT 记录建议（单条逻辑记录，未做 255 字节分段）。
    pub fn dns_txt_record(&self) -> Result<String, KeyError> {
        match self {
            Self::Rsa(key) => {
                let der = key
                    .to_public_key()
                    .to_public_key_der()
                    .map_err(|err| KeyError::Encoding(err.to_string()))?;
                Ok(format!(
                    "v=DKIM1; k=rsa; p={}",
                    base64_encode(der.as_bytes())
                ))
            }
            Self::Ed25519(key) => Ok(format!(
                "v=DKIM1; k=ed25519; p={}",
                base64_encode(&key.verifying_key().to_bytes())
            )),
        }
    }

    /// DNS TXT 记录建议，按 255 字节切成多个 character-string（zone file 用）。
    pub fn dns_txt_chunks(&self) -> Result<Vec<String>, KeyError> {
        let full = self.dns_txt_record()?;
        Ok(full
            .as_bytes()
            .chunks(255)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect())
    }
}

/// 生成的密钥文件 + 发布建议。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKey {
    /// 私钥文件路径。
    pub path: PathBuf,
    /// `s=` selector。
    pub selector: String,
    /// `d=` 域。
    pub domain: String,
    /// `a=` 算法。
    pub algorithm: DkimAlgorithm,
    /// DNS 记录名：`<selector>._domainkey.<domain>`。
    pub dns_name: String,
    /// DNS TXT 记录内容（未分段）。
    pub dns_txt: String,
}

/// 生成密钥类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// RSA（建议 ≥2048）。
    Rsa {
        /// 位数。
        bits: usize,
    },
    /// Ed25519。
    Ed25519,
}

/// 生成密钥并写入 `path`（**必须不存在**，以 0600 创建），返回发布建议。
pub fn generate_key_file(
    path: &Path,
    kind: KeyKind,
    selector: &str,
    domain: &str,
) -> Result<StoredKey, KeyError> {
    validate_selector(selector)?;
    let domain = normalize_domain(domain);
    if !is_valid_domain(&domain) {
        return Err(KeyError::InvalidIdentity(domain));
    }
    let key = match kind {
        KeyKind::Rsa { bits } => PrivateKey::generate_rsa(bits)?,
        KeyKind::Ed25519 => PrivateKey::generate_ed25519()?,
    };
    let pem = key.to_pkcs8_pem()?;
    store_private_key(path, pem.as_bytes())?;
    Ok(StoredKey {
        path: path.to_path_buf(),
        selector: selector.to_string(),
        domain: domain.clone(),
        algorithm: key.algorithm(),
        dns_name: dns_record_name(selector, &domain),
        dns_txt: key.dns_txt_record()?,
    })
}

/// 以 0600 权限、`create_new` 语义写入私钥（拒绝覆盖既有文件）。
pub fn store_private_key(path: &Path, pem: &[u8]) -> Result<(), KeyError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| KeyError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(PRIVATE_KEY_MODE);
    }
    let mut file = options.open(path).map_err(|source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(pem).map_err(|source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.sync_all().map_err(|source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// 从文件加载私钥，并校验权限（unix 上要求 `mode & 0o077 == 0`）。
pub fn load_private_key(path: &Path) -> Result<PrivateKey, KeyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = fs::metadata(path).map_err(|source| KeyError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mode = metadata.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(KeyError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    let pem = fs::read_to_string(path).map_err(|source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    PrivateKey::from_pkcs8_pem(&pem)
}

/// DKIM DNS 记录名：`<selector>._domainkey.<domain>`（RFC 6376 §3.6.2.1）。
pub fn dns_record_name(selector: &str, domain: &str) -> String {
    format!("{selector}._domainkey.{}", normalize_domain(domain))
}

/// 生成可直接粘贴进 zone file 的建议（含注释与分段）：
///
/// ```text
/// ; DKIM selector "default" for example.org
/// default._domainkey.example.org. IN TXT ( "v=DKIM1; k=rsa; " "p=MIIB..." )
/// ```
pub fn zone_file_suggestion(
    selector: &str,
    domain: &str,
    key: &PrivateKey,
) -> Result<String, KeyError> {
    validate_selector(selector)?;
    let domain = normalize_domain(domain);
    if !is_valid_domain(&domain) {
        return Err(KeyError::InvalidIdentity(domain));
    }
    let chunks = key.dns_txt_chunks()?;
    let quoted = chunks
        .iter()
        .map(|chunk| format!("\"{chunk}\""))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!(
        "; DKIM selector \"{selector}\" for {domain} ({})\n{}._domainkey.{domain}. IN TXT ( {quoted} )\n",
        key.algorithm().as_str(),
        selector
    ))
}

/// selector 校验：非空、≤253 字节、点分标签 1..=63，字符集 `A-Z a-z 0-9 - _`。
fn validate_selector(selector: &str) -> Result<(), KeyError> {
    if selector.is_empty() || selector.len() > 253 {
        return Err(KeyError::InvalidIdentity(format!(
            "selector length {} invalid",
            selector.len()
        )));
    }
    for label in selector.split('.') {
        let valid = !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !valid {
            return Err(KeyError::InvalidIdentity(format!(
                "selector label {label:?} invalid"
            )));
        }
    }
    Ok(())
}

/// 便捷函数：从文件加载私钥并给出 `StoredKey`（不改文件）。
pub fn describe_key(path: &Path, selector: &str, domain: &str) -> Result<StoredKey, KeyError> {
    validate_selector(selector)?;
    let domain = normalize_domain(domain);
    if !is_valid_domain(&domain) {
        return Err(KeyError::InvalidIdentity(domain));
    }
    let key = load_private_key(path)?;
    Ok(StoredKey {
        path: path.to_path_buf(),
        selector: selector.to_string(),
        domain: domain.clone(),
        algorithm: key.algorithm(),
        dns_name: dns_record_name(selector, &domain),
        dns_txt: key.dns_txt_record()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_validation_rejects_bad_values() {
        assert!(validate_selector("default").is_ok());
        assert!(validate_selector("s1.mail").is_ok());
        assert!(validate_selector("").is_err());
        assert!(validate_selector("-bad").is_err());
        assert!(validate_selector("bad-").is_err());
        assert!(validate_selector("bad space").is_err());
    }

    #[test]
    fn dns_record_name_is_lowercased_domain() {
        assert_eq!(
            dns_record_name("default", "Example.ORG."),
            "default._domainkey.example.org"
        );
    }

    #[test]
    fn private_key_debug_never_leaks_material() {
        let key = PrivateKey::generate_ed25519().unwrap();
        let debug = format!("{key:?}");
        assert!(debug.contains("<redacted>"));
        assert!(debug.contains("ed25519-sha256"));
        assert!(!debug.contains("SigningKey"));
        assert!(!debug.contains("Rsa"));
    }
}
