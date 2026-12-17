//! 出站 TLS 信任配置：`rustls` + 系统根证书，**强制校验证书链与主机名**。
//!
//! `docs/architecture/queue.md` §5 明确指出旧系统 `CERT_NONE` 是缺陷来源：
//! 本模块不提供关闭校验的开关。测试通过 [`TlsTrust::Only`] 注入私有 CA，
//! 生产用 [`TlsTrust::System`] 读系统信任库。

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};

/// 根证书来源。
#[derive(Clone)]
pub enum TlsTrust {
    /// 系统信任库（`rustls-native-certs`）。
    System,
    /// 系统信任库 + 额外根（私有 CA / 测试）。
    SystemAnd(Vec<CertificateDer<'static>>),
    /// 只用给定根（测试；仍会做证书链与主机名校验）。
    Only(Vec<CertificateDer<'static>>),
}

impl std::fmt::Debug for TlsTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::System => write!(f, "TlsTrust::System"),
            Self::SystemAnd(extra) => write!(f, "TlsTrust::SystemAnd({} extra)", extra.len()),
            Self::Only(roots) => write!(f, "TlsTrust::Only({} roots)", roots.len()),
        }
    }
}

/// TLS 配置错误（启动期，二进制层直接失败）。
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("系统根证书为空，无法建立可信 TLS")]
    NoSystemRoots,
    #[error("根证书无法解析: {0}")]
    InvalidRoots(String),
    #[error("rustls 配置失败: {0}")]
    Rustls(String),
}

/// 构造 rustls 客户端配置（只启用 TLS 1.2/1.3，符合 RFC 8461 §7.2）。
pub fn client_config(trust: TlsTrust) -> Result<Arc<ClientConfig>, TlsError> {
    let mut store = RootCertStore::empty();
    let mut added = 0usize;
    match trust {
        TlsTrust::System => {
            added += add_system_roots(&mut store)?;
        }
        TlsTrust::SystemAnd(extra) => {
            added += add_system_roots(&mut store)?;
            added += add_roots(&mut store, extra);
        }
        TlsTrust::Only(roots) => {
            added += add_roots(&mut store, roots);
        }
    }
    if added == 0 {
        return Err(TlsError::NoSystemRoots);
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| TlsError::Rustls(err.to_string()))?
        .with_root_certificates(store)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

fn add_system_roots(store: &mut RootCertStore) -> Result<usize, TlsError> {
    let result = rustls_native_certs::load_native_certs();
    if result.certs.is_empty() {
        return Err(TlsError::NoSystemRoots);
    }
    for error in &result.errors {
        tracing::warn!(error = %error, "加载部分系统根证书失败");
    }
    Ok(add_roots(store, result.certs))
}

fn add_roots(store: &mut RootCertStore, roots: Vec<CertificateDer<'static>>) -> usize {
    store.add_parsable_certificates(roots).0
}

/// 把 MX 主机名转成 rustls 的 [`ServerName`]（证书/主机名校验的输入）。
pub fn server_name(host: &str) -> Result<ServerName<'static>, TlsError> {
    ServerName::try_from(host.to_ascii_lowercase())
        .map_err(|err| TlsError::Rustls(format!("非法 TLS 服务器名 `{host}`: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_roots_config_still_builds_a_verifying_client_config() {
        // 用 rcgen 生成的自签根证书：校验逻辑仍是 rustls 默认（证书链 + 主机名）。
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let config = client_config(TlsTrust::Only(vec![ca.cert.der().clone()])).unwrap();
        assert!(config.alpn_protocols.is_empty());
        assert!(Arc::strong_count(&config) == 1);
    }

    #[test]
    fn empty_trust_is_rejected() {
        assert!(matches!(
            client_config(TlsTrust::Only(Vec::new())),
            Err(TlsError::NoSystemRoots)
        ));
    }

    #[test]
    fn server_name_accepts_dns_and_rejects_garbage() {
        assert_eq!(
            server_name("MX.Example.COM").unwrap(),
            ServerName::try_from("mx.example.com").unwrap()
        );
        assert!(server_name("bad host name").is_err());
        assert!(server_name("").is_err());
    }
}
