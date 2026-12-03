//! RFC 8461 MTA-STS 的**发布侧**：策略文本生成、`id` 计算、DNS 记录建议。
//!
//! 本模块只负责**生成**：把配置变成可发布的 `mta-sts.txt` 文本、`_mta-sts` TXT 的 `id`
//! 以及 `_smtp._tls` 的 TLS-RPT 记录建议。**不写文件、不联网、不改 DNS**——把文本落到
//! `/var/lib/rustmail/mta-sts/mta-sts.txt`、更新 TXT 记录由部署/二进制层完成，
//! 流程见 `docs/architecture/mta-sts.md`。
//!
//! 出站**消费**侧（取对端策略并强制 TLS）在 `rustmail-smtp` 的
//! `outbound::MtaStsPolicyProvider`，不在本 crate；本 crate 之前只有出站校验、没有发布。
//!
//! 依据：
//!
//! - 策略文件格式（CRLF 分隔的 `key: value`、必需字段版本/模式/MX/`max_age`、
//!   `max_age` 上限 31557600）——RFC 8461 §3.2；
//! - `_mta-sts.<domain>` TXT 的 `v=STSv1; id=...`，`id` 为 1–32 个 ALPHA/DIGIT 且策略内容
//!   变化时**必须**变化——RFC 8461 §3.1；
//! - `_smtp._tls.<domain>` 的 `v=TLSRPTv1; rua=...`——RFC 8460 §3；
//! - 本仓库的发布策略与端口约定——`docs/protocol/mail-security.md` §5.3，
//!   `deploy/nginx-web.conf` 的静态文件路径 `/var/lib/rustmail/mta-sts/mta-sts.txt`。
//!
//! 设计取舍：
//!
//! - **`id` 用内容 hash**（SHA-256 前 16 字节的小写 hex）。RFC 只要求"内容变则 id 变"，用
//!   内容 hash 是唯一能做到"确定、可复现、不会忘记换"的方案：时间戳方案在重建/重复生成时
//!   会无意义地换 id，进而让所有对端缓存失效。
//! - **不写文件**：库层不碰路径/权限/原子 rename，避免把"生成"与"发布"耦合；二进制层
//!   拿到[`MtaStsPublication`]后自己原子写盘（0644，rustmail 可写、nginx 可读）。
//! - **默认关闭**：[`MtaStsConfig`] 的 `Default` 是 `enabled = false`，不配 `[mta_sts]`
//!   段时行为与接入前完全一致（不生成、不发布），保证既有部署与测试无回归。
//! - **禁用时忽略其余字段**：与 `rustmail-core` 的 `[mailauth]` 段一致——关闭时配置写错
//!   不得阻止启动（`[mta_sts]` 段可能被模板预置）。

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{is_valid_domain, normalize_domain};

/// 目前唯一的 MTA-STS 版本串（RFC 8461 §3.2）。
pub const STS_VERSION: &str = "STSv1";
/// TLS-RPT 版本串（RFC 8460 §3）。
pub const TLS_RPT_VERSION: &str = "TLSRPTv1";
/// 策略文件在 `mta-sts.<domain>` 上的固定路径（RFC 8461 §3.2/§3.3，不得重定向）。
pub const POLICY_PATH: &str = "/.well-known/mta-sts.txt";
/// `max_age` 上限：一年（RFC 8461 §3.2，31557600 秒）。
pub const MAX_AGE_MAX: u32 = 31_557_600;
/// 本地发布允许的最小 `max_age`：一天（**本地加固**，不是 RFC 要求）。
///
/// 理由：`max_age` 太短会让每个发件方在每封邮件前都重新 fetch 策略，等于把本域变成放大器；
/// 一天是 `docs/protocol/mail-security.md` §5.4 对消费侧 clamp 下限 86400 的同源取值。
pub const MAX_AGE_MIN: u32 = 86_400;
/// 默认 `max_age`：7 天（`docs/protocol/mail-security.md` §5.3 的本站策略）。
pub const DEFAULT_MAX_AGE: u32 = 604_800;
/// 策略里 MX 模式条数上限（**本地防御性上限**，RFC 8461 §3.2 未规定）。
pub const MAX_MX_PATTERNS: usize = 64;
/// 单个 `mx` 模式的最大字节数（DNS presentation 上限 253，RFC 1035 §2.3.4）。
pub const MAX_MX_LEN: usize = 253;
/// 单个 `rua` URI 的最大字节数（项目加固，防超长记录）。
pub const MAX_RUA_LEN: usize = 2_048;
/// 策略 `id` 的最大长度（RFC 8461 §3.1：1–32 个 ALPHA/DIGIT）。
pub const MAX_POLICY_ID_LEN: usize = 32;

/// MTA-STS 策略版本。
///
/// RFC 8461 §3.2 目前只定义 `STSv1`；消费侧遇到其它版本应视为无策略，这里不提供其它变体。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StsVersion {
    /// `STSv1`（RFC 8461）。
    Stsv1,
}

impl StsVersion {
    /// 协议文本。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stsv1 => STS_VERSION,
        }
    }

    /// 解析版本串（大小写敏感：RFC 8461 §3.2 要求精确的 `STSv1`）。
    pub fn parse(value: &str) -> Option<Self> {
        (value == STS_VERSION).then_some(Self::Stsv1)
    }
}

/// 策略模式（RFC 8461 §3.2 的 `mode`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MtaStsMode {
    /// `testing`：允许投递，但要把失败写进 TLS-RPT（RFC 8461 §5）。
    Testing,
    /// `enforce`：策略不满足时**不得**投递（RFC 8461 §5）。
    Enforce,
    /// `none`：等同无策略（RFC 8461 §5）。
    None,
}

impl MtaStsMode {
    /// 协议文本。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Testing => "testing",
            Self::Enforce => "enforce",
            Self::None => "none",
        }
    }

    /// 解析 `mode` 值；按 ABNF 字面量大小写不敏感（RFC 5234 §2.3），因此 `Enforce` 也接受。
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "testing" => Some(Self::Testing),
            "enforce" => Some(Self::Enforce),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// MTA-STS 发布/配置错误。
///
/// 全部是**有类型**的失败（`AGENTS.md` §3）：配置层在启动期直接退出，不需要字符串匹配。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MtaStsError {
    /// `mode` 不是 `enforce` / `testing` / `none`。
    #[error("invalid MTA-STS mode {0:?} (RFC 8461 §3.2: enforce|testing|none)")]
    InvalidMode(String),
    /// RFC 8461 §3.2 要求至少一条 `mx`。
    #[error("MTA-STS policy requires at least one mx pattern (RFC 8461 §3.2)")]
    EmptyMx,
    /// MX 模式条数超过本地上限。
    #[error("too many mx patterns: {count} (local limit {max})")]
    TooManyMx {
        /// 实际条数。
        count: usize,
        /// 上限。
        max: usize,
    },
    /// 单条 `mx` 模式非法（非域名、非 `*.` 前缀、非 ASCII 或超长）。
    #[error("invalid mx pattern #{index}: {pattern:?}")]
    InvalidMx {
        /// 在列表中的下标（从 0 开始）。
        index: usize,
        /// 原始模式。
        pattern: String,
    },
    /// 规范化后重复的 `mx` 模式。
    #[error("duplicate mx pattern {pattern:?}")]
    DuplicateMx {
        /// 规范化后的模式。
        pattern: String,
    },
    /// `max_age` 超过 RFC 上限。
    #[error("max_age {value} exceeds RFC 8461 §3.2 maximum {max}")]
    MaxAgeTooLarge {
        /// 配置值。
        value: u32,
        /// 上限。
        max: u32,
    },
    /// `max_age` 低于本地发布下限。
    #[error("max_age {value} is below local publish minimum {min} (local hardening)")]
    MaxAgeTooSmall {
        /// 配置值。
        value: u32,
        /// 下限。
        min: u32,
    },
    /// 域名非法（用于 TXT 记录建议/策略 URL）。
    #[error("invalid domain {0:?}")]
    InvalidDomain(String),
    /// 策略 `id` 非法（RFC 8461 §3.1：1–32 个 ALPHA/DIGIT）。
    #[error("invalid MTA-STS policy id {0:?} (RFC 8461 §3.1: 1-32 ALPHA/DIGIT)")]
    InvalidPolicyId(String),
    /// TLS-RPT `rua` URI 非法（RFC 8460 §3：`mailto:` 或 `https:`）。
    #[error("invalid TLS-RPT rua URI {0:?} (RFC 8460 §3: mailto: or https:)")]
    InvalidTlsRptUri(String),
}

/// 一份已校验的 MTA-STS 策略。
///
/// 只能通过 [`MtaStsPolicy::new`]（或 [`MtaStsSettings::from_config`]）构造：字段私有，
/// 保证 `mx` 非空、`max_age` 在 RFC 范围内、MX 模式已规范化，因此 [`Self::render`] 与
/// [`Self::policy_id`] 不会产出非法文本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtaStsPolicy {
    version: StsVersion,
    mode: MtaStsMode,
    mx: Vec<String>,
    max_age: u32,
}

impl MtaStsPolicy {
    /// 构造并校验策略。
    ///
    /// - `mx` 至少一条、最多 [`MAX_MX_PATTERNS`] 条，允许 `*.` 前缀通配；
    ///   逐条小写规范化（DNS 大小写不敏感），非 ASCII（IDN 未做 A-label 转换）直接拒绝；
    /// - `max_age` 允许 `0..=MAX_AGE_MAX`（RFC 8461 §3.2 给的是非负整数 + 上限；发布用的
    ///   下限 [`MAX_AGE_MIN`] 在 [`MtaStsSettings`] 上检查）；
    /// - 版本固定 `STSv1`。
    pub fn new(mode: MtaStsMode, mx: Vec<String>, max_age: u32) -> Result<Self, MtaStsError> {
        if max_age > MAX_AGE_MAX {
            return Err(MtaStsError::MaxAgeTooLarge {
                value: max_age,
                max: MAX_AGE_MAX,
            });
        }
        let mx = normalize_mx_patterns(mx)?;
        Ok(Self {
            version: StsVersion::Stsv1,
            mode,
            mx,
            max_age,
        })
    }

    /// 策略版本（当前恒为 `STSv1`）。
    pub fn version(&self) -> StsVersion {
        self.version
    }

    /// 策略模式。
    pub fn mode(&self) -> MtaStsMode {
        self.mode
    }

    /// 规范化后的 `mx` 模式列表（顺序与构造时输入一致，用于稳定 `id`）。
    pub fn mx(&self) -> &[String] {
        &self.mx
    }

    /// `max_age`（秒）。
    pub fn max_age(&self) -> u32 {
        self.max_age
    }

    /// 渲染为可发布的策略文本（RFC 8461 §3.2）。
    ///
    /// 字节级约定：
    ///
    /// - 每行以 **CRLF** 结尾，最后一行也以 CRLF 结尾（§3.2 的字段分隔即 CRLF）；
    /// - 字段顺序固定 `version` → `mode` → `mx`（每行一个，保持构造时的顺序）→ `max_age`，
    ///   同一份策略多次渲染字节完全相同（`id` 才能稳定）；
    /// - 只输出 ASCII，无 BOM、无空行、无注释。
    pub fn render(&self) -> String {
        let mut text = String::with_capacity(64 + self.mx.len() * 32);
        text.push_str("version: ");
        text.push_str(self.version.as_str());
        text.push_str("\r\nmode: ");
        text.push_str(self.mode.as_str());
        for pattern in &self.mx {
            text.push_str("\r\nmx: ");
            text.push_str(pattern);
        }
        text.push_str("\r\nmax_age: ");
        text.push_str(&self.max_age.to_string());
        text.push_str("\r\n");
        text
    }

    /// 策略 `id`：SHA-256(渲染文本) 的前 16 字节，小写 hex，恰好 32 个字符。
    ///
    /// 满足 RFC 8461 §3.1 对 `id` 的两点硬要求：
    ///
    /// 1. 1–32 个 ALPHA/DIGIT——32 个 hex 字符正好在界内；
    /// 2. **策略内容一变，`id` 必变**（hash 的雪崩性）；内容不变则 `id` 不变，避免无意义地
    ///    让对端缓存失效。策略文本是唯一的输入，因此 `id` 与 `render()` 一一对应。
    pub fn policy_id(&self) -> String {
        let digest = Sha256::digest(self.render().as_bytes());
        hex_lower(&digest[..16])
    }
}

/// 一次发布所需的全部产物（由 [`MtaStsSettings::publication`] 生成）。
///
/// 二进制层拿到后：把 [`Self::text`] 原子写入 `mta-sts.<domain>` 的
/// [`POLICY_PATH`] 静态文件，把 [`Self::id`] 填进 `_mta-sts.<domain>` 的 TXT
/// （可用 [`Self::txt_record`] 得到建议串）。本库不落盘、不改 DNS。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtaStsPublication {
    /// 已校验策略。
    pub policy: MtaStsPolicy,
    /// 策略文件精确字节（UTF-8，CRLF）。
    pub text: String,
    /// `_mta-sts.<domain>` TXT 的 `id=` 值。
    pub id: String,
}

impl MtaStsPublication {
    /// 该发布产物的 `_mta-sts.<domain>` TXT 记录建议（见 [`mta_sts_txt_record`]）。
    pub fn txt_record(&self, domain: &str) -> Result<String, MtaStsError> {
        mta_sts_txt_record(domain, &self.id)
    }
}

/// `[mta_sts]` 配置段的原始值（1:1 对应 `rustmail-core` 的配置节）。
///
/// 本 crate 不解析 TOML（`rustmail-core` 用 serde 解析），所以这里只提供与配置节同形的
/// 数据结构：核心层把 `[mta_sts]` 的字段逐个填进来，再交给
/// [`MtaStsSettings::from_config`] 做**启动期校验**。
///
/// 默认值即"关闭"：`enabled = false, mode = "enforce", max_age = 604800, rua = None,
/// mx = []`。关闭时其余字段被忽略（不校验 `mode`/`mx`/`rua`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtaStsConfig {
    /// 总开关。默认 `false`：不生成策略、不发布 TXT。
    pub enabled: bool,
    /// `mode`：`enforce` / `testing` / `none`（大小写不敏感，见 [`MtaStsMode::parse`]）。
    pub mode: String,
    /// 策略缓存时长（秒），`[MAX_AGE_MIN, MAX_AGE_MAX]`。
    pub max_age: u32,
    /// TLS-RPT 上报地址（`mailto:` 或 `https:`）；`None` 表示不发布 `_smtp._tls` 记录。
    pub rua: Option<String>,
    /// 策略允许的 MX 模式；`mail.example.com`、`*.example.com` 这种形式。
    pub mx: Vec<String>,
}

impl Default for MtaStsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "enforce".to_string(),
            max_age: DEFAULT_MAX_AGE,
            rua: None,
            mx: Vec::new(),
        }
    }
}

/// 已校验的 MTA-STS 发布设置（[`MtaStsConfig`] 的信任形态）。
///
/// 不变量：`policy.is_some()` ⇔ `is_enabled()`；禁用时不存在半成品策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtaStsSettings {
    rua: Option<String>,
    policy: Option<MtaStsPolicy>,
}

impl Default for MtaStsSettings {
    fn default() -> Self {
        Self::disabled()
    }
}

impl MtaStsSettings {
    /// 关闭状态：不生成任何东西（缺省值）。
    pub fn disabled() -> Self {
        Self {
            rua: None,
            policy: None,
        }
    }

    /// 从 `[mta_sts]` 配置段构造并校验（启动期调用，失败即退出）。
    ///
    /// 校验顺序：开关 → `mode` → `rua` → `max_age` → `mx`。禁用时**直接返回**
    /// [`Self::disabled`]，其余字段一律不看（与 `rustmail-core` 的 `[mailauth]` 一致：
    /// 关闭时配置写错不得阻止启动）。
    pub fn from_config(config: &MtaStsConfig) -> Result<Self, MtaStsError> {
        if !config.enabled {
            return Ok(Self::disabled());
        }
        let mode = MtaStsMode::parse(&config.mode)
            .ok_or_else(|| MtaStsError::InvalidMode(config.mode.clone()))?;
        let rua = match &config.rua {
            Some(raw) => Some(validate_rua(raw)?),
            None => None,
        };
        if config.max_age < MAX_AGE_MIN {
            return Err(MtaStsError::MaxAgeTooSmall {
                value: config.max_age,
                min: MAX_AGE_MIN,
            });
        }
        let policy = MtaStsPolicy::new(mode, config.mx.clone(), config.max_age)?;
        Ok(Self {
            rua,
            policy: Some(policy),
        })
    }

    /// 是否启用（启用 ⇔ 存在策略）。
    pub fn is_enabled(&self) -> bool {
        self.policy.is_some()
    }

    /// 已校验策略；禁用时 `None`。
    pub fn policy(&self) -> Option<&MtaStsPolicy> {
        self.policy.as_ref()
    }

    /// TLS-RPT 上报地址；未配置时 `None`。
    pub fn rua(&self) -> Option<&str> {
        self.rua.as_deref()
    }

    /// 生成发布产物；**禁用时返回 `None`**（调用方无需再判 `is_enabled()`）。
    pub fn publication(&self) -> Option<MtaStsPublication> {
        self.policy.as_ref().map(|policy| MtaStsPublication {
            policy: policy.clone(),
            text: policy.render(),
            id: policy.policy_id(),
        })
    }

    /// 该域的 `_smtp._tls` TLS-RPT 记录建议；未配置 `rua` 或禁用时 `None`。
    pub fn tls_rpt_record(&self, domain: &str) -> Result<Option<String>, MtaStsError> {
        match &self.rua {
            Some(rua) if self.is_enabled() => tls_rpt_record(domain, rua).map(Some),
            _ => Ok(None),
        }
    }
}

/// `_mta-sts.<domain>` TXT 记录建议（RFC 8461 §3.1）。
///
/// 形如 `_mta-sts.example.com. IN TXT "v=STSv1; id=<id>"`，可直接粘进 zone file。
/// 域名会小写规范化；`policy_id` 按 RFC 8461 §3.1 校验（1–32 个 ALPHA/DIGIT）。
///
/// **注意**：这是"建议串"，本库不写 DNS；两个域名（D14 的 `example.com` 与
/// `mail.example.com`）都要各发一条，且必须与当前策略文件的 `id` 一致。
pub fn mta_sts_txt_record(domain: &str, policy_id: &str) -> Result<String, MtaStsError> {
    let domain = validate_domain(domain)?;
    let policy_id = validate_policy_id(policy_id)?;
    Ok(format!(
        "_mta-sts.{domain}. IN TXT \"v={STS_VERSION}; id={policy_id}\""
    ))
}

/// `_smtp._tls.<domain>` TLS-RPT 记录建议（RFC 8460 §3）。
///
/// 形如 `_smtp._tls.example.com. IN TXT "v=TLSRPTv1; rua=mailto:tlsrpt@example.com"`。
/// `rua` 只接受 `mailto:` 与 `https:`（RFC 8460 §3），且拒绝空白/控制字符与逗号
/// （一条记录一个 URI；多 URI 的聚合发布不在 MVP，见 `mail-security.md` §7.3）。
pub fn tls_rpt_record(domain: &str, rua: &str) -> Result<String, MtaStsError> {
    let domain = validate_domain(domain)?;
    let rua = validate_rua(rua)?;
    Ok(format!(
        "_smtp._tls.{domain}. IN TXT \"v={TLS_RPT_VERSION}; rua={rua}\""
    ))
}

/// `mta-sts.<domain>` 的策略 URL（RFC 8461 §3.3；必须 HTTPS、不得 3xx）。
pub fn policy_url(domain: &str) -> Result<String, MtaStsError> {
    let domain = validate_domain(domain)?;
    Ok(format!("https://mta-sts.{domain}{POLICY_PATH}"))
}

fn validate_domain(domain: &str) -> Result<String, MtaStsError> {
    let domain = normalize_domain(domain);
    if !is_valid_domain(&domain) {
        return Err(MtaStsError::InvalidDomain(domain));
    }
    Ok(domain)
}

fn validate_policy_id(policy_id: &str) -> Result<&str, MtaStsError> {
    if policy_id.is_empty()
        || policy_id.len() > MAX_POLICY_ID_LEN
        || !policy_id.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(MtaStsError::InvalidPolicyId(policy_id.to_string()));
    }
    Ok(policy_id)
}

fn validate_rua(raw: &str) -> Result<String, MtaStsError> {
    let uri = raw.trim();
    let invalid = || MtaStsError::InvalidTlsRptUri(raw.to_string());
    if uri.is_empty()
        || uri.len() > MAX_RUA_LEN
        || uri.contains(',')
        || uri.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(invalid());
    }
    if let Some(rest) = strip_scheme(uri, "mailto:") {
        let address = rest.split('?').next().unwrap_or_default();
        if address.is_empty() || address.starts_with('@') || !address.contains('@') {
            return Err(invalid());
        }
        return Ok(uri.to_string());
    }
    if let Some(rest) = strip_scheme(uri, "https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() {
            return Err(invalid());
        }
        return Ok(uri.to_string());
    }
    Err(invalid())
}

/// 大小写不敏感地剥离 scheme 前缀（RFC 3986 §3.1：scheme 大小写不敏感）。
fn strip_scheme<'a>(uri: &'a str, scheme: &str) -> Option<&'a str> {
    let prefix = uri.get(..scheme.len())?;
    prefix
        .eq_ignore_ascii_case(scheme)
        .then(|| &uri[scheme.len()..])
}

/// 校验并规范化 `mx` 模式：小写、去末尾一个点、`*.` 前缀通配、去重。
fn normalize_mx_patterns(patterns: Vec<String>) -> Result<Vec<String>, MtaStsError> {
    if patterns.is_empty() {
        return Err(MtaStsError::EmptyMx);
    }
    if patterns.len() > MAX_MX_PATTERNS {
        return Err(MtaStsError::TooManyMx {
            count: patterns.len(),
            max: MAX_MX_PATTERNS,
        });
    }
    let mut normalized: Vec<String> = Vec::with_capacity(patterns.len());
    for (index, raw) in patterns.into_iter().enumerate() {
        let pattern = normalize_mx_pattern(index, &raw)?;
        if normalized.contains(&pattern) {
            return Err(MtaStsError::DuplicateMx { pattern });
        }
        normalized.push(pattern);
    }
    Ok(normalized)
}

fn normalize_mx_pattern(index: usize, raw: &str) -> Result<String, MtaStsError> {
    let invalid = || MtaStsError::InvalidMx {
        index,
        pattern: raw.to_string(),
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MX_LEN || !trimmed.is_ascii() {
        return Err(invalid());
    }
    // 只支持最左一个 `*.` 通配（`mail-security.md` §5.2）：`*.` 之后必须是合法域名，
    // 其余位置的 `*` 由 `is_valid_domain` 拒绝。
    let (wildcard, domain) = match trimmed.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };
    if !is_valid_domain(domain) {
        return Err(invalid());
    }
    let domain = normalize_domain(domain);
    Ok(if wildcard {
        format!("*.{domain}")
    } else {
        domain
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
