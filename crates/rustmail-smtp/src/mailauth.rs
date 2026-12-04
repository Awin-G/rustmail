//! 邮件认证接入层：把 `rustmail-mailauth` 的 SPF / DKIM / DMARC 接到投递管线上。
//!
//! # 职责
//!
//! | 阶段 | 方法 | 依据 |
//! |---|---|---|
//! | `MAIL FROM` | [`MailAuth::check_spf`] | RFC 7208 §2.5（判定点在 MAIL 命令时刻） |
//! | end-of-data | [`MailAuth::authenticate`]（DKIM 验签 + DMARC 评估 + A-R/Received-SPF） | RFC 6376 §6、RFC 7489 §6.6.2、RFC 8601 §4 |
//! | 出站入队前 | [`MailAuth::sign`] | RFC 6376 §5 |
//!
//! # 关键约束
//!
//! - **默认关闭**：没有注入 [`MailAuth`] 时投递管线行为与接入前完全一致。
//! - **DNS 不阻塞**：所有查询走 [`rustmail_mailauth::DnsResolver`] 的异步 trait；
//!   私钥读取只发生在 [`MailAuth::open`]（启动期同步调用），运行期不再读密钥文件。
//! - **私钥不泄漏**：本模块不解引用密钥内容、不实现含密钥的 `Debug`；错误只带路径。
//! - **失败不炸管线**：签名失败（缺密钥、无匹配域、签名器错误）只记日志并原样发送，
//!   与 RFC 6376 §6.3 "DKIM 不改变 SMTP 应答" 一致。
//!
//! 头顺序见 `docs/protocol/mail-security.md` §0.5：本模块产出的前缀把
//! `Authentication-Results` 放在 `Received-SPF` 之上，两者整体插到已有 `Received:` 之前。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rustmail_mailauth::dmarc::organizational_domain;
use rustmail_mailauth::message::ParsedMessage;
use rustmail_mailauth::{
    AuthenticationResults, DkimSigner, DkimVerifier, DmarcAction, DmarcEvaluator, DmarcResult,
    SigningConfig, SpfEvaluator,
};

pub use rustmail_mailauth::dns::{DnsResolver, ResolverSettings};
pub use rustmail_mailauth::{DkimResult, HickoryResolver, SpfAction, SpfQuery, SpfResult};

/// 一把出站签名密钥（与 `[mailauth.dkim_keys]` 一一对应）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimKeySetting {
    /// 签名域（`d=`）。
    pub domain: String,
    /// selector（`s=`）。
    pub selector: String,
    /// PKCS#8 PEM 私钥路径（只存路径，运行时不再读取）。
    pub private_key_path: PathBuf,
}

/// 运行期按域加载的出站 DKIM 密钥（自带域名 BYOD，`docs/architecture/byod.md` §5）。
///
/// 与 [`DkimKeySetting`]（启动期从配置静态加载）分开：自有域名是**用户运行期提交**
/// 的，私钥在 `admin.db` 里，每域独立，必须在签名前按 `d=` 域动态取。
///
/// **阻塞语义**：`load` 会读 SQLite，实现方直接同步实现；
/// [`MailAuth::warm_signer`] 会把它放进 `spawn_blocking`。
///
/// **安全**：返回值里的 PEM 只用于构造签名器，不得进入日志/`Debug`/HTTP 响应。
pub trait ByodDkimKeys: Send + Sync + 'static {
    /// 读取域名当前**已生效**的签名密钥；`None` = 该域不是自有域名或未生效。
    fn load(&self, domain: &str) -> Result<Option<ByodDkimKey>, String>;
}

/// 一把动态加载的密钥：selector + PKCS#8 PEM。
pub struct ByodDkimKey {
    /// `s=` selector。
    pub selector: String,
    /// PKCS#8 PEM 私钥（只交给签名器，不打印）。
    pub pem: String,
}

impl std::fmt::Debug for ByodDkimKey {
    /// 永不打印私钥材料（`docs/protocol/mail-security.md` §2.6）。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ByodDkimKey")
            .field("selector", &self.selector)
            .field("pem", &"<redacted>")
            .finish()
    }
}

/// 邮件认证开关（由二进制层从 `rustmail_core::config::MailAuthConfig` 映射而来）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailAuthSettings {
    pub enabled: bool,
    pub spf_enforce: bool,
    pub dmarc_enforce: bool,
    pub dkim_verify: bool,
    pub dkim_keys: Vec<DkimKeySetting>,
    /// 超过该字节数的邮件跳过验签/签名（整封入内存的硬上限）。
    pub max_verify_bytes: u64,
}

impl Default for MailAuthSettings {
    fn default() -> Self {
        // 必须与 core 的 `MailAuthConfig::default()` 保持一致：默认关闭。
        Self {
            enabled: false,
            spf_enforce: true,
            dmarc_enforce: false,
            dkim_verify: true,
            max_verify_bytes: 25 * 1024 * 1024,
            dkim_keys: Vec::new(),
        }
    }
}

impl From<&rustmail_core::config::MailAuthConfig> for MailAuthSettings {
    fn from(config: &rustmail_core::config::MailAuthConfig) -> Self {
        Self {
            enabled: config.enabled,
            spf_enforce: config.spf_enforce,
            dmarc_enforce: config.dmarc_enforce,
            dkim_verify: config.dkim_verify,
            max_verify_bytes: config.max_verify_bytes,
            dkim_keys: config
                .dkim_keys
                .iter()
                .map(|key| DkimKeySetting {
                    domain: key.domain.clone(),
                    selector: key.selector.clone(),
                    private_key_path: key.private_key_path.clone(),
                })
                .collect(),
        }
    }
}

/// [`MailAuth::open`] 的启动期错误。
#[derive(Debug, thiserror::Error)]
pub enum MailAuthError {
    #[error("DKIM 私钥加载失败（{path}）: {source}")]
    Key {
        path: PathBuf,
        #[source]
        source: rustmail_mailauth::dkim_keys::KeyError,
    },
    #[error("DKIM 签名器初始化失败（{domain}/{selector}）: {source}")]
    Signer {
        domain: String,
        selector: String,
        #[source]
        source: rustmail_mailauth::DkimError,
    },
}

/// 一次 end-of-data 认证的产出。
#[derive(Debug, Clone, Default)]
pub struct AuthReport {
    /// 每个 `DKIM-Signature` 一条结论（未启用验签时为空）。
    pub dkim: Vec<DkimResult>,
    /// DMARC 结论（头块无法解析时为 `None`）。
    pub dmarc: Option<DmarcResult>,
    /// 待前插的头块：`Authentication-Results` 在上、`Received-SPF` 在下（§0.5）。
    pub header_prefix: String,
}

impl AuthReport {
    /// DMARC 处置（供 SMTP 层决定 `250` / `550 5.7.1`）。
    pub fn dmarc_action(&self) -> Option<DmarcAction> {
        self.dmarc.as_ref().map(DmarcResult::action)
    }
}

/// 认证依赖：DNS 解析器 + 开关 + 已加载的签名器。
///
/// 构造后不可变，可安全跨任务共享（`Send + Sync`）。
pub struct MailAuth {
    settings: MailAuthSettings,
    resolver: Arc<dyn DnsResolver>,
    /// 限制"整封入内存"的并发数（默认 2）：单封上限 × 并发 = 峰值增量。
    verify_slots: tokio::sync::Semaphore,
    /// `(规范化 d= 域, 签名器)`，保持配置顺序（"最先匹配"语义）。
    signers: Vec<(String, Arc<DkimSigner>)>,
    /// 自带域名的按域密钥源（`[byod] enabled = false` 时为 `None`）。
    dynamic: Option<Arc<dyn ByodDkimKeys>>,
    /// 已加载的自有域签名器缓存（域 → 签名器）；写操作由 `invalidate_dynamic` 失效。
    dynamic_cache: Mutex<HashMap<String, Arc<DkimSigner>>>,
}

impl std::fmt::Debug for MailAuth {
    /// 永远不打印密钥材料：只报告开关与签名域列表（`docs/protocol/mail-security.md` §2.6）。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MailAuth")
            .field("enabled", &self.settings.enabled)
            .field("spf_enforce", &self.settings.spf_enforce)
            .field("dmarc_enforce", &self.settings.dmarc_enforce)
            .field("dkim_verify", &self.settings.dkim_verify)
            .field(
                "signing_domains",
                &self.signing_domains().collect::<Vec<_>>(),
            )
            .field("dynamic_cached", &self.dynamic_cached_domains())
            .finish_non_exhaustive()
    }
}

impl MailAuth {
    /// 加载配置并读取全部出站签名私钥。
    ///
    /// **启动期同步调用一次**：密钥读取是阻塞文件 IO，但只在这里发生。
    /// `enabled = false` 时完全不碰密钥文件（兼容"配置模板里写了路径但还没部署密钥"）。
    pub fn open(
        settings: MailAuthSettings,
        resolver: Arc<dyn DnsResolver>,
    ) -> Result<Self, MailAuthError> {
        if !settings.enabled {
            return Ok(Self {
                settings: MailAuthSettings::default(),
                resolver,
                verify_slots: tokio::sync::Semaphore::new(2),
                signers: Vec::new(),
                dynamic: None,
                dynamic_cache: Mutex::new(HashMap::new()),
            });
        }
        let mut signers = Vec::with_capacity(settings.dkim_keys.len());
        for key in &settings.dkim_keys {
            let private = rustmail_mailauth::dkim_keys::load_private_key(&key.private_key_path)
                .map_err(|source| MailAuthError::Key {
                    path: key.private_key_path.clone(),
                    source,
                })?;
            let domain = normalize_domain(&key.domain);
            let signer = DkimSigner::new(
                SigningConfig::new(domain.clone(), key.selector.clone()),
                private,
            )
            .map_err(|source| MailAuthError::Signer {
                domain: domain.clone(),
                selector: key.selector.clone(),
                source,
            })?;
            signers.push((domain, Arc::new(signer)));
        }
        Ok(Self {
            settings,
            resolver,
            verify_slots: tokio::sync::Semaphore::new(2),
            signers,
            dynamic: None,
            dynamic_cache: Mutex::new(HashMap::new()),
        })
    }

    /// 注入自带域名的动态密钥源（BYOD 出站签名）。
    ///
    /// 未注入时行为与接入前完全一致（只有 `[mailauth.dkim_keys]` 的静态密钥）。
    pub fn with_dynamic_keys(mut self, source: Arc<dyn ByodDkimKeys>) -> Self {
        self.dynamic = Some(source);
        self
    }

    /// 预热某个信封发件域的动态签名器（end-of-data 之前调用）。
    ///
    /// 走 `spawn_blocking` 读 `admin.db`，**不在 async worker 里做阻塞 IO**；
    /// 找不到/已禁用/静态密钥已覆盖/缓存命中时立即返回。签名阶段
    /// （[`MailAuth::sign`]）因此只做内存查表（`docs/architecture/byod.md` §5.3）。
    pub async fn warm_signer(&self, envelope_from: Option<&str>) {
        if !self.settings.enabled {
            return;
        }
        let Some(source) = self.dynamic.as_ref() else {
            return;
        };
        let Some(domain) = envelope_from.and_then(sender_domain) else {
            return;
        };
        // 配置里的静态密钥优先（同一域显式配置时不读库）。
        if self.static_exact(&domain).is_some() {
            return;
        }
        if self
            .dynamic_cache
            .lock()
            .is_ok_and(|cache| cache.contains_key(&domain))
        {
            return;
        }
        let source = Arc::clone(source);
        let lookup = domain.clone();
        let loaded = tokio::task::spawn_blocking(move || source.load(&lookup)).await;
        match loaded {
            Ok(Ok(Some(key))) => match build_signer(&domain, key) {
                Ok(signer) => {
                    if let Ok(mut cache) = self.dynamic_cache.lock() {
                        cache.insert(domain, Arc::new(signer));
                    }
                }
                Err(err) => tracing::warn!(
                    domain = %domain,
                    error = %err,
                    "自有域名 DKIM 私钥无法构造签名器，该邮件将不签名"
                ),
            },
            Ok(Ok(None)) => {
                tracing::debug!(domain = %domain, "该域没有已生效的自有域名密钥，跳过动态签名");
            }
            Ok(Err(message)) => tracing::warn!(
                domain = %domain,
                error = %message,
                "读取自有域名 DKIM 密钥失败，该邮件将不签名"
            ),
            Err(join) => tracing::warn!(
                domain = %domain,
                error = %join,
                "动态密钥加载任务异常退出"
            ),
        }
    }

    /// 失效某个域的动态签名器缓存（域名被删除/重新提交时由二进制层调用）。
    pub fn invalidate_dynamic(&self, domain: &str) {
        let domain = normalize_domain(domain);
        if let Ok(mut cache) = self.dynamic_cache.lock() {
            cache.remove(&domain);
        }
    }

    /// 已缓存的自有域（审计/Debug 用，不含密钥材料）。
    fn dynamic_cached_domains(&self) -> Vec<String> {
        let mut domains: Vec<String> = self
            .dynamic_cache
            .lock()
            .map(|cache| cache.keys().cloned().collect())
            .unwrap_or_default();
        domains.sort();
        domains
    }

    /// 总开关。
    /// 整封入内存的上限（字节）。
    pub fn max_verify_bytes(&self) -> u64 {
        self.settings.max_verify_bytes
    }

    /// 获取"整封验签/签名"的并发许可（默认 2）。
    pub async fn verify_slot(&self) -> tokio::sync::SemaphorePermit<'_> {
        self.verify_slots
            .acquire()
            .await
            .expect("verify_slots 信号量永不被关闭")
    }

    pub fn enabled(&self) -> bool {
        self.settings.enabled
    }

    /// SPF `fail` 是否拒绝（`false` 只记录）。
    pub fn spf_enforce(&self) -> bool {
        self.settings.spf_enforce
    }

    /// DMARC `p=reject` 是否拒绝（MVP 默认只记录）。
    pub fn dmarc_enforce(&self) -> bool {
        self.settings.dmarc_enforce
    }

    /// 已加载的签名域（按配置顺序，审计用）。
    pub fn signing_domains(&self) -> impl Iterator<Item = &str> {
        self.signers.iter().map(|(domain, _)| domain.as_str())
    }

    /// MAIL FROM 阶段的 `check_host()`（RFC 7208 §4）。
    ///
    /// 返回 `None` 表示未启用认证，调用方等同"没有结论"。
    pub async fn check_spf(&self, query: &SpfQuery) -> Option<SpfResult> {
        if !self.settings.enabled {
            return None;
        }
        let result = SpfEvaluator::new(self.resolver.as_ref())
            .check_host(query)
            .await;
        tracing::debug!(
            event = "spf_result",
            domain = %result.domain,
            identity = result.identity.as_str(),
            result = result.result.as_str(),
            elapsed_ms = result.elapsed_ms,
            dns_queries = result.dns_queries_used,
            "SPF 求值完成"
        );
        Some(result)
    }

    /// end-of-data 认证：DKIM 验签 → DMARC 评估 → 生成 A-R / Received-SPF。
    ///
    /// `authserv_id` 必须传本站 canonical 主机名（`DeliveryConfig::hostname`）。
    pub async fn authenticate(
        &self,
        raw: &[u8],
        spf: Option<&SpfResult>,
        authserv_id: &str,
        now: i64,
    ) -> AuthReport {
        let dkim = if self.settings.dkim_verify {
            DkimVerifier::new(self.resolver.as_ref()).verify(raw).await
        } else {
            Vec::new()
        };
        let parsed = ParsedMessage::parse(raw);
        let dmarc = match &parsed {
            Ok(message) => Some(
                DmarcEvaluator::new(self.resolver.as_ref())
                    .evaluate(message, spf, &dkim, now)
                    .await,
            ),
            Err(err) => {
                tracing::debug!(error = %err, "邮件头块解析失败，跳过 DMARC 评估");
                None
            }
        };

        let mut results = AuthenticationResults::new(authserv_id);
        if let Some(spf) = spf {
            results.add_spf(spf);
        }
        if self.settings.dkim_verify {
            results.add_dkim_results(&dkim);
        }
        if let Some(dmarc) = &dmarc {
            results.add_dmarc(dmarc);
        }
        let mut header_prefix = results.to_header();
        if let Some(spf) = spf {
            header_prefix.push_str(&spf.received_spf_header());
        }
        tracing::debug!(
            dkim_pass = dkim.iter().filter(|result| result.is_pass()).count(),
            dkim_total = dkim.len(),
            dmarc = dmarc.as_ref().map(|result| result.verdict.as_str()),
            "end-of-data 认证完成"
        );
        AuthReport {
            dkim,
            dmarc,
            header_prefix,
        }
    }

    /// 出站签名：按信封发件域选密钥。
    ///
    /// 匹配顺序：静态精确域 → 动态（自有域名，需先 [`MailAuth::warm_signer`]）→
    /// 静态组织域（PSL，例如 `alice@mail.example.com` 用 `example.com` 的密钥，
    /// 保证 DMARC relaxed alignment）。无匹配返回 `None` 并记 debug 日志。
    ///
    /// **只读内存**：动态密钥的加载全部发生在 `warm_signer`（`spawn_blocking`），
    /// 本函数不在 async 上下文里做阻塞 IO（`docs/architecture/byod.md` §5.3）。
    pub fn sign(&self, message: &[u8], envelope_from: Option<&str>) -> Option<Vec<u8>> {
        if !self.settings.enabled {
            return None;
        }
        let Some(domain) = envelope_from.and_then(sender_domain) else {
            tracing::debug!("出站签名跳过：信封发件人没有可用域（空反向路径）");
            return None;
        };
        let Some(signer) = self.resolve_signer(&domain) else {
            tracing::debug!(
                domain = %domain,
                "出站签名跳过：静态配置与自有域名都没有该域密钥"
            );
            return None;
        };
        match signer.sign(message) {
            Ok(signed) => {
                tracing::debug!(domain = %domain, "出站 DKIM 签名完成");
                Some(signed)
            }
            Err(err) => {
                // 签名失败不得拒信（RFC 6376 §6.3）：记录后原样发送。
                tracing::warn!(domain = %domain, error = %err, "出站 DKIM 签名失败，按未签名发送");
                None
            }
        }
    }

    /// 签名器优先级：静态精确域 → 动态（自有域）精确域 → 静态组织域（PSL）。
    ///
    /// 动态缓存只在 [`MailAuth::warm_signer`] 之后有值，因此这里纯内存查表，不阻塞。
    fn resolve_signer(&self, domain: &str) -> Option<Arc<DkimSigner>> {
        let domain = normalize_domain(domain);
        if let Some(signer) = self.static_exact(&domain) {
            return Some(signer);
        }
        if let Some(signer) = self
            .dynamic_cache
            .lock()
            .ok()
            .and_then(|cache| cache.get(&domain).cloned())
        {
            return Some(signer);
        }
        let organizational = organizational_domain(&domain);
        if organizational == domain {
            return None;
        }
        self.static_exact(&organizational)
    }

    fn static_exact(&self, domain: &str) -> Option<Arc<DkimSigner>> {
        self.signers
            .iter()
            .find(|(known, _)| known == domain)
            .map(|(_, signer)| Arc::clone(signer))
    }
}

/// 信封地址的域部分（小写）；没有 `@` 时返回 `None`。
fn sender_domain(address: &str) -> Option<String> {
    let address = address.trim().trim_matches(['<', '>']);
    let (_, domain) = address.rsplit_once('@')?;
    if domain.is_empty() {
        return None;
    }
    Some(normalize_domain(domain))
}

/// 匹配用的域名规范化：小写、去掉一个末尾点（RFC 5321 §2.3.5 大小写不敏感）。
fn normalize_domain(value: &str) -> String {
    let trimmed = value.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    trimmed.to_ascii_lowercase()
}

/// 由动态密钥构造签名器（域固定为信封发件域，selector 取该域自己的值）。
fn build_signer(domain: &str, key: ByodDkimKey) -> Result<DkimSigner, MailAuthError> {
    let private =
        rustmail_mailauth::dkim_keys::PrivateKey::from_pkcs8_pem(&key.pem).map_err(|source| {
            MailAuthError::Key {
                path: PathBuf::from(format!("<byod:{domain}>")),
                source,
            }
        })?;
    DkimSigner::new(SigningConfig::new(domain, key.selector.clone()), private).map_err(|source| {
        MailAuthError::Signer {
            domain: domain.to_string(),
            selector: key.selector,
            source,
        }
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::{Path, PathBuf};

    use rustmail_mailauth::{MockResolver, PrivateKey};

    use super::*;

    fn write_key(path: &Path, pem: &str) {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .expect("创建测试私钥文件");
        file.write_all(pem.as_bytes()).expect("写测试私钥");
        file.sync_all().expect("fsync 测试私钥");
    }

    struct TestKey {
        dir: tempfile::TempDir,
        pem: String,
    }

    impl TestKey {
        fn generate() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let key = PrivateKey::generate_rsa(2048).expect("生成测试 RSA 密钥");
            let pem = key.to_pkcs8_pem().expect("导出 PKCS#8 PEM").to_string();
            write_key(&dir.path().join("key.pem"), &pem);
            Self { dir, pem }
        }

        fn path(&self) -> PathBuf {
            self.dir.path().join("key.pem")
        }

        fn dns_txt(&self) -> String {
            PrivateKey::from_pkcs8_pem(&self.pem)
                .unwrap()
                .dns_txt_record()
                .unwrap()
        }
    }

    fn settings(dir: &Path, domain: &str) -> MailAuthSettings {
        MailAuthSettings {
            enabled: true,
            dkim_keys: vec![DkimKeySetting {
                domain: domain.to_string(),
                selector: "default".to_string(),
                private_key_path: dir.join("key.pem"),
            }],
            ..MailAuthSettings::default()
        }
    }

    fn message() -> Vec<u8> {
        b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: hi\r\nDate: Wed, 02 Dec 2026 00:00:00 +0000\r\nMessage-ID: <1@example.com>\r\n\r\nbody\r\n".to_vec()
    }

    #[test]
    fn settings_map_from_core_config() {
        let core = rustmail_core::config::MailAuthConfig {
            enabled: true,
            spf_enforce: false,
            dmarc_enforce: true,
            dkim_verify: false,
            max_verify_bytes: 25 * 1024 * 1024,
            dns_timeout_ms: 2000,
            dkim_keys: vec![rustmail_core::config::DkimKeyConfig {
                domain: "example.com".into(),
                selector: "s1".into(),
                private_key_path: PathBuf::from("/etc/rustmail/dkim.pem"),
            }],
        };
        let mapped = MailAuthSettings::from(&core);
        assert!(mapped.enabled);
        assert!(!mapped.spf_enforce);
        assert!(mapped.dmarc_enforce);
        assert!(!mapped.dkim_verify);
        assert_eq!(mapped.dkim_keys.len(), 1);
        assert_eq!(mapped.dkim_keys[0].selector, "s1");
    }

    /// 二进制层装配面：本模块必须把 `MailAuth` / `MailAuthSettings` / `DnsResolver`
    /// / `HickoryResolver` / `ResolverSettings` 全部重导出，否则 `crates/rustmail`
    /// 还得单独依赖 `rustmail-mailauth`。
    #[test]
    fn binary_wiring_surface_is_exposed() {
        fn build(resolver: Arc<dyn DnsResolver>) -> MailAuth {
            MailAuth::open(MailAuthSettings::default(), resolver).expect("默认配置必须可用")
        }
        let resolver: Arc<dyn DnsResolver> = Arc::new(MockResolver::new());
        let auth = build(resolver);
        assert!(!auth.enabled());
        let _ = MailAuthSettings::from(&rustmail_core::config::MailAuthConfig::default());
        let _settings = ResolverSettings::default();
        // `HickoryResolver` 需要 tokio 运行时，这里只做类型存在性检查。
        let _ctor: fn(ResolverSettings) -> Result<HickoryResolver, _> = HickoryResolver::system;
    }

    #[test]
    fn disabled_mailauth_ignores_missing_keys() {
        let settings = MailAuthSettings {
            enabled: false,
            dkim_keys: vec![DkimKeySetting {
                domain: "example.com".into(),
                selector: "default".into(),
                private_key_path: PathBuf::from("/nonexistent/rustmail/dkim.pem"),
            }],
            ..MailAuthSettings::default()
        };
        let auth =
            MailAuth::open(settings, Arc::new(MockResolver::new())).expect("关闭时不得读密钥");
        assert!(!auth.enabled());
        assert_eq!(auth.signing_domains().count(), 0);
        assert!(auth.sign(&message(), Some("alice@example.com")).is_none());
    }

    #[test]
    fn enabled_mailauth_fails_fast_on_missing_key() {
        let settings = MailAuthSettings {
            enabled: true,
            dkim_keys: vec![DkimKeySetting {
                domain: "example.com".into(),
                selector: "default".into(),
                private_key_path: PathBuf::from("/nonexistent/rustmail/dkim.pem"),
            }],
            ..MailAuthSettings::default()
        };
        let error = MailAuth::open(settings, Arc::new(MockResolver::new())).unwrap_err();
        assert!(error.to_string().contains("/nonexistent/rustmail/dkim.pem"));
    }

    #[test]
    fn signing_skips_unmatched_domain() {
        let key = TestKey::generate();
        let auth = MailAuth::open(
            settings(key.dir.path(), "example.com"),
            Arc::new(MockResolver::new()),
        )
        .unwrap();
        assert!(
            auth.sign(&message(), Some("alice@unrelated.test"))
                .is_none(),
            "无匹配域必须不签名"
        );
        assert!(auth.sign(&message(), None).is_none(), "空反向路径不签名");
    }

    #[tokio::test]
    async fn signed_message_verifies_with_mock_dns() {
        let key = TestKey::generate();
        let mock = Arc::new(MockResolver::new());
        mock.set_txt("default._domainkey.example.com", &key.dns_txt());
        let auth = MailAuth::open(settings(key.dir.path(), "example.com"), mock.clone()).unwrap();
        let signed = auth
            .sign(&message(), Some("alice@example.com"))
            .expect("匹配域必须签名");
        assert!(
            signed.starts_with(b"DKIM-Signature:"),
            "签名必须前插到头部块最上方"
        );
        let results = DkimVerifier::new(mock.as_ref()).verify(&signed).await;
        assert_eq!(results.len(), 1);
        assert!(results[0].is_pass(), "自签自验必须 pass: {results:?}");
    }

    #[test]
    fn org_domain_key_signs_subdomain_sender() {
        let key = TestKey::generate();
        let auth = MailAuth::open(
            settings(key.dir.path(), "example.com"),
            Arc::new(MockResolver::new()),
        )
        .unwrap();
        assert!(
            auth.sign(&message(), Some("sales@mail.example.com"))
                .is_some(),
            "子域发件人应回退到组织域密钥（DMARC relaxed alignment）"
        );
    }

    #[test]
    fn signing_domains_keep_config_order() {
        let first = TestKey::generate();
        let second = TestKey::generate();
        let mut config = settings(first.dir.path(), "example.com");
        config.dkim_keys.push(DkimKeySetting {
            domain: "mail.example.com".into(),
            selector: "default".into(),
            private_key_path: second.path(),
        });
        let auth = MailAuth::open(config, Arc::new(MockResolver::new())).unwrap();
        let domains: Vec<&str> = auth.signing_domains().collect();
        assert_eq!(domains, vec!["example.com", "mail.example.com"]);
    }

    // ---- 自带域名（BYOD）动态密钥 ----

    /// 测试用动态密钥源：按域返回固定密钥，并记录加载次数。
    struct FixedDynamicKeys {
        domain: String,
        pem: String,
        loads: std::sync::atomic::AtomicUsize,
    }

    impl FixedDynamicKeys {
        fn new(domain: &str, pem: &str) -> Arc<Self> {
            Arc::new(Self {
                domain: domain.to_string(),
                pem: pem.to_string(),
                loads: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn loads(&self) -> usize {
            self.loads.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    impl ByodDkimKeys for FixedDynamicKeys {
        fn load(&self, domain: &str) -> Result<Option<ByodDkimKey>, String> {
            self.loads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if domain == self.domain {
                Ok(Some(ByodDkimKey {
                    selector: "byod".to_string(),
                    pem: self.pem.clone(),
                }))
            } else {
                Ok(None)
            }
        }
    }

    #[tokio::test]
    async fn dynamic_key_signs_own_domain_and_caches_load() {
        let key = TestKey::generate();
        let source = FixedDynamicKeys::new("custom.example", &key.pem);
        let mock = Arc::new(MockResolver::new());
        mock.set_txt("byod._domainkey.custom.example", &key.dns_txt());
        let auth = MailAuth::open(
            MailAuthSettings {
                enabled: true,
                dkim_keys: Vec::new(),
                ..MailAuthSettings::default()
            },
            mock.clone(),
        )
        .unwrap()
        .with_dynamic_keys(source.clone());

        auth.warm_signer(Some("alice@custom.example")).await;
        auth.warm_signer(Some("alice@custom.example")).await;
        assert_eq!(source.loads(), 1, "同一域只读一次库（缓存命中）");
        assert_eq!(auth.dynamic_cached_domains(), vec!["custom.example"]);

        let signed = auth
            .sign(&message(), Some("alice@custom.example"))
            .expect("自有域名必须用它自己的密钥签名");
        assert!(signed.starts_with(b"DKIM-Signature:"));
        let results = DkimVerifier::new(mock.as_ref()).verify(&signed).await;
        assert_eq!(results.len(), 1);
        assert!(results[0].is_pass(), "动态密钥自签自验必须 pass");
    }

    #[tokio::test]
    async fn invalidating_dynamic_key_forces_reload() {
        let key = TestKey::generate();
        let source = FixedDynamicKeys::new("custom.example", &key.pem);
        let auth = MailAuth::open(
            MailAuthSettings {
                enabled: true,
                ..MailAuthSettings::default()
            },
            Arc::new(MockResolver::new()),
        )
        .unwrap()
        .with_dynamic_keys(source.clone());
        auth.warm_signer(Some("alice@custom.example")).await;
        assert_eq!(source.loads(), 1);
        auth.invalidate_dynamic("CUSTOM.example");
        assert!(auth.dynamic_cached_domains().is_empty());
        auth.warm_signer(Some("alice@custom.example")).await;
        assert_eq!(source.loads(), 2, "失效后必须重新读取");
    }

    #[tokio::test]
    async fn static_key_takes_precedence_over_dynamic_key() {
        let static_key = TestKey::generate();
        let dynamic_key = TestKey::generate();
        let source = FixedDynamicKeys::new("example.com", &dynamic_key.pem);
        let auth = MailAuth::open(
            settings(static_key.dir.path(), "example.com"),
            Arc::new(MockResolver::new()),
        )
        .unwrap()
        .with_dynamic_keys(source.clone());
        auth.warm_signer(Some("alice@example.com")).await;
        assert_eq!(source.loads(), 0, "静态配置覆盖的域不读库");
        assert!(auth.sign(&message(), Some("alice@example.com")).is_some());
    }

    #[tokio::test]
    async fn dynamic_keys_are_ignored_when_mailauth_disabled() {
        let source = FixedDynamicKeys::new("custom.example", "unused");
        let auth = MailAuth::open(
            MailAuthSettings {
                enabled: false,
                ..MailAuthSettings::default()
            },
            Arc::new(MockResolver::new()),
        )
        .unwrap()
        .with_dynamic_keys(source.clone());
        auth.warm_signer(Some("alice@custom.example")).await;
        assert_eq!(source.loads(), 0);
        assert!(
            auth.sign(&message(), Some("alice@custom.example"))
                .is_none()
        );
    }

    #[test]
    fn dynamic_key_debug_redacts_pem() {
        let key = ByodDkimKey {
            selector: "byod".to_string(),
            pem: "test-only-pem-material".to_string(),
        };
        let text = format!("{key:?}");
        assert!(text.contains("redacted"));
        assert!(
            !text.contains("test-only-pem-material"),
            "私钥材料不得出现在 Debug 里"
        );
    }
}
