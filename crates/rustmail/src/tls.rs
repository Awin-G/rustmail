//! TLS 就地终结（ADR-0001）。
//!
//! 职责：
//! - 从 PEM 加载证书链与私钥，构造 `rustls::ServerConfig`；
//! - 多域 SNI：默认证书 + 每域名覆盖证书（内置双域共用一张多 SAN 证书，BYOD 后续可挂独立证书）；
//! - 热加载：`reload()` 重新读盘并原子替换，现有连接不受影响（SIGHUP 调用）。
//!
//! 安全基线（docs/architecture/security.md §3）：只允许 TLS1.3 + TLS1.2(AEAD)，禁用压缩/重协商。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio_rustls::TlsAcceptor;

/// 从 PEM 文件加载的证书+私钥。
pub struct PemPair {
    pub certs: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

/// 读取 PEM 证书链与私钥。
pub fn load_pem_pair(cert_path: &Path, key_path: &Path) -> anyhow::Result<PemPair> {
    let cert_bytes = std::fs::read(cert_path)
        .map_err(|e| anyhow::anyhow!("读取证书失败 {}: {e}", cert_path.display()))?;
    let certs = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("解析证书失败 {}: {e}", cert_path.display()))?;
    if certs.is_empty() {
        anyhow::bail!("证书文件不含任何证书: {}", cert_path.display());
    }

    let key_bytes = std::fs::read(key_path)
        .map_err(|e| anyhow::anyhow!("读取私钥失败 {}: {e}", key_path.display()))?;
    let key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|e| anyhow::anyhow!("解析私钥失败 {}: {e}", key_path.display()))?;

    Ok(PemPair { certs, key })
}

/// 证书集合：默认证书 + 按 SNI 名称覆盖。
#[derive(Default)]
struct CertMap {
    default: Option<Arc<CertifiedKey>>,
    by_name: HashMap<String, Arc<CertifiedKey>>,
}

/// SNI 解析器：命中域名用域名证书，否则回退默认证书。
#[derive(Default)]
struct Resolver {
    state: ArcSwap<CertMap>,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver").finish_non_exhaustive()
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let map = self.state.load();
        if let Some(name) = hello.server_name() {
            let key = name.to_ascii_lowercase();
            if let Some(cert) = map.by_name.get(&key) {
                return Some(cert.clone());
            }
        }
        map.default.clone()
    }
}

/// 一个域名对应的独立证书文件（BYOD 用；MVP 只用默认证书）。
#[derive(Debug, Clone)]
pub struct DomainCertFiles {
    pub domain: String,
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// TLS 上下文：持有可热替换的 ServerConfig。
#[derive(Debug)]
pub struct Tls {
    cert_path: PathBuf,
    key_path: PathBuf,
    extra: Vec<DomainCertFiles>,
    resolver: Arc<Resolver>,
    config: ArcSwap<ServerConfig>,
}

impl Tls {
    /// 加载默认证书与可选的多域证书，构造 TLS 上下文。
    pub fn load(
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
        extra: Vec<DomainCertFiles>,
    ) -> anyhow::Result<Self> {
        let cert_path = cert_path.into();
        let key_path = key_path.into();
        let resolver = Arc::new(Resolver::default());
        let config = Self::build_config(&cert_path, &key_path, &extra, &resolver)?;
        Ok(Self {
            cert_path,
            key_path,
            extra,
            resolver,
            config: ArcSwap::from_pointee(config),
        })
    }

    fn build_config(
        cert_path: &Path,
        key_path: &Path,
        extra: &[DomainCertFiles],
        resolver: &Arc<Resolver>,
    ) -> anyhow::Result<ServerConfig> {
        let default_pair = load_pem_pair(cert_path, key_path)?;
        let default_key = certified_key(default_pair)?;
        let mut map = CertMap {
            default: Some(default_key),
            by_name: HashMap::new(),
        };
        for dc in extra {
            let pair = load_pem_pair(&dc.cert, &dc.key)?;
            map.by_name
                .insert(dc.domain.to_ascii_lowercase(), certified_key(pair)?);
        }
        resolver.state.store(Arc::new(map));

        let mut cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow::anyhow!("rustls 配置失败: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
        // 邮件协议不需要 ALPN；管理面 HTTPS 的 ALPN 由 nginx 协商（ADR-0001）。
        cfg.ignore_client_order = false;
        Ok(cfg)
    }

    /// 重新读盘并原子替换证书（SIGHUP）。
    pub fn reload(&self) -> anyhow::Result<()> {
        let cfg = Self::build_config(&self.cert_path, &self.key_path, &self.extra, &self.resolver)?;
        self.config.store(Arc::new(cfg));
        Ok(())
    }

    /// 当前生效的 ServerConfig（每连接克隆 Arc）。
    #[allow(dead_code)] // M2 监听器接入后使用
    pub fn server_config(&self) -> Arc<ServerConfig> {
        self.config.load_full()
    }

    /// 供 accept 循环使用的 TLS acceptor。
    #[allow(dead_code)] // M2 监听器接入后使用
    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.server_config())
    }
}

fn certified_key(pair: PemPair) -> anyhow::Result<Arc<CertifiedKey>> {
    let key = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(pair.key)
        .map_err(|e| anyhow::anyhow!("私钥不可用: {e}"))?;
    let ck = CertifiedKey::new(pair.certs, key);
    ck.keys_match()
        .map_err(|e| anyhow::anyhow!("证书与私钥不匹配: {e}"))?;
    Ok(Arc::new(ck))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc as StdArc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn write_self_signed(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string(), name.to_string()])
                .expect("生成自签证书");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    #[derive(Debug)]
    struct NoVerify(StdArc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    #[tokio::test]
    async fn loads_cert_and_completes_handshake() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_self_signed(dir.path(), "mail.localhost");
        let tls = Tls::load(&cert, &key, vec![]).expect("加载证书");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tls.acceptor();

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let (_, conn) = stream.get_ref();
            let proto = conn.protocol_version();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(b"pong").await.unwrap();
            proto
        });

        let provider = StdArc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(StdArc::new(NoVerify(provider)))
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from("mail.localhost").unwrap();
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut client = tokio_rustls::TlsConnector::from(StdArc::new(client_cfg))
            .connect(server_name, stream)
            .await
            .expect("客户端握手");
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        let version = srv.await.unwrap();
        assert_eq!(version, Some(rustls::ProtocolVersion::TLSv1_3));
    }

    #[tokio::test]
    async fn reload_swaps_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_self_signed(dir.path(), "mail.localhost");
        let tls = Tls::load(&cert, &key, vec![]).unwrap();
        let before = tls.server_config();
        let (cert2, key2) = write_self_signed(dir.path(), "mail.localhost");
        std::fs::write(&cert, std::fs::read(&cert2).unwrap()).unwrap();
        std::fs::write(&key, std::fs::read(&key2).unwrap()).unwrap();
        tls.reload().unwrap();
        let after = tls.server_config();
        assert!(
            !StdArc::ptr_eq(&before, &after),
            "reload 必须替换 ServerConfig"
        );
    }

    #[test]
    fn rejects_missing_files() {
        let err = Tls::load("/nonexistent/cert.pem", "/nonexistent/key.pem", vec![]).unwrap_err();
        assert!(err.to_string().contains("读取证书失败"));
    }
}
