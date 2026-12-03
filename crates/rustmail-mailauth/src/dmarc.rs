//! RFC 7489 DMARC：记录解析、组织域、对齐判定、策略结果。
//!
//! 负责三件事（§3.1 的定位）：
//!
//! 1. **策略发现**：`_dmarc.<from_domain>`，其次 `_dmarc.<org_domain>`（§6.6.3）；
//! 2. **对齐**：把 SPF（只有 `pass` 算）与 DKIM（只有 `pass` 算，`policy` 不算）绑到
//!    RFC5322.From 域上（§3.1.1/§3.1.2）；relaxed 比较组织域，strict 比较完整域名；
//! 3. **策略结果**：`p` / `sp` / `pct` 决定 `none` / `quarantine` / `reject`（§6.3/§6.6.4）。
//!
//! 硬依赖 Public Suffix List（§3.2）：组织域用内嵌 PSL 计算，`a.b.example.co.uk →
//! example.co.uk`、`foo.github.io → foo.github.io`。没有 PSL 时 `co.uk` 会被当成组织域，
//! 对齐与策略发现都会错。
//!
//! 未实现（见汇报“已知缺口”）：聚合/失败报告生成与发送、`_report._dmarc` 外部目标授权
//! 校验（§7.1）。本库只做“收信侧判定”。

use thiserror::Error;

use crate::dkim::{DkimResult, DkimVerdict};
use crate::dns::{DnsError, DnsResolver};
use crate::message::{FromError, ParsedMessage};
use crate::spf::{SpfIdentity, SpfResult, SpfVerdict};
use crate::{is_valid_domain, normalize_domain};

/// DMARC 最多查询次数（from 域、org 域；`_report._dmarc` 校验留给后续实现）。
pub const MAX_DNS_QUERIES: u8 = 3;
/// `rua`/`ruf` 单条记录最多解析的 URI 数（项目加固，防止被当放大器）。
pub const MAX_REPORT_URIS: usize = 5;
/// 单个报告 URI 长度上限。
pub const MAX_REPORT_URI_LEN: usize = 2048;
/// DMARC 记录长度上限（TXT 记录本身不会很大；防御性上限）。
pub const MAX_RECORD_LEN: usize = 8192;
/// `pct` 缺省值（§6.3）。
pub const DEFAULT_PCT: u8 = 100;
/// `ri` 缺省值（§6.3）。
pub const DEFAULT_RI: u32 = 86400;

/// DMARC 策略值（`p` / `sp`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmarcPolicy {
    /// 不采取动作。
    None,
    /// 隔离。
    Quarantine,
    /// 拒绝。
    Reject,
}

impl DmarcPolicy {
    /// 协议值。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }

    /// 解析 `p=`/`sp=` 值。
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "quarantine" => Some(Self::Quarantine),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }

    /// 严格程度排序（用于“取最严策略”的扩展判断）。
    pub fn strictness(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Quarantine => 1,
            Self::Reject => 2,
        }
    }
}

/// 对齐模式（`adkim` / `aspf`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmarcAlignment {
    /// relaxed：组织域相同即可（默认）。
    Relaxed,
    /// strict：完整域名必须相同。
    Strict,
}

impl DmarcAlignment {
    /// 协议值。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Relaxed => "r",
            Self::Strict => "s",
        }
    }

    /// 解析 `r`/`s`。
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "r" => Some(Self::Relaxed),
            "s" => Some(Self::Strict),
            _ => None,
        }
    }
}

/// `fo=` 选项（RFC 7489 §6.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmarcFailureOption {
    /// 仅当 SPF/DKIM 都失败时报告。
    Zero,
    /// 任一失败即报告。
    One,
    /// DKIM 失败即报告。
    D,
    /// SPF 失败即报告。
    S,
}

/// 报告 URI 的 scheme（只接受 `mailto:` / `https:`，§6.3/§7）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmarcUriScheme {
    /// `mailto:`。
    Mailto,
    /// `https:`。
    Https,
}

/// 解析后的报告目标。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcUri {
    /// scheme。
    pub scheme: DmarcUriScheme,
    /// 原始 URI（长度已校验）。
    pub uri: String,
    /// 目标主机（用于 §7.1 外部目标判断）。
    pub host: Option<String>,
}

/// 解析后的 DMARC 记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcRecord {
    /// 原始记录文本。
    pub raw: String,
    /// `p=`；无效或缺省时为 `None`。
    pub p: Option<DmarcPolicy>,
    /// `sp=`。
    pub sp: Option<DmarcPolicy>,
    /// `adkim=`（默认 relaxed）。
    pub adkim: DmarcAlignment,
    /// `aspf=`（默认 relaxed）。
    pub aspf: DmarcAlignment,
    /// `pct=`（0–100，默认 100）。
    pub pct: u8,
    /// `fo=`（默认 `0`；无 `ruf` 时应忽略）。
    pub fo: Vec<DmarcFailureOption>,
    /// `rf=`（只支持 `afrf`）。
    pub rf: String,
    /// `ri=`（秒，默认 86400）。
    pub ri: u32,
    /// `rua=`（聚合报告目标，最多 [`MAX_REPORT_URIS`] 个）。
    pub rua: Vec<DmarcUri>,
    /// `ruf=`（失败报告目标，本项目只解析不使用）。
    pub ruf: Vec<DmarcUri>,
}

impl DmarcRecord {
    /// 记录是否可用：`p=` 有效，或（`p=` 无效但存在合法 `rua=`）按 `p=none` 处理。
    ///
    /// 依据 RFC 7489 §6.6.3：“If the 'p' tag is missing or has an invalid value, the
    /// record is treated as if p=none if rua is present; otherwise no DMARC processing.”
    pub fn is_usable(&self) -> bool {
        self.p.is_some() || !self.rua.is_empty()
    }

    /// 策略记录是否显式给出 `p=`。
    pub fn has_policy(&self) -> bool {
        self.p.is_some()
    }
}

/// DMARC 判定结果（RFC 7489 §11.2 的 `dmarc=` 结果码）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmarcVerdict {
    /// 没有策略记录（或 From 无法解析）。
    None,
    /// 至少一路对齐通过。
    Pass,
    /// 有策略记录但没有任何对齐。
    Fail,
    /// 策略记录查询临时失败（本站 fail-open）。
    TempError,
    /// 策略记录无法解释 / From 格式非法。
    PermError,
}

impl DmarcVerdict {
    /// `Authentication-Results` 的结果码。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

/// 本地处置动作（`p=` 与 `pct` 应用后的最终结果）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmarcDisposition {
    /// 正常投递。
    None,
    /// 投 Junk。
    Quarantine,
    /// 拒收（DATA 之后回 550 5.7.1）。
    Reject,
}

impl DmarcDisposition {
    /// 协议/策略名。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }
}

/// DMARC 的类型化问题。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DmarcProblem {
    /// 没有 `From` 头（RFC 5322 违规）。
    #[error("missing From header")]
    MissingFrom,
    /// 多个 `From` 头。
    #[error("multiple From headers")]
    MultipleFromHeaders,
    /// 单个 `From` 含多个地址。
    #[error("multiple addresses in From")]
    MultipleFromAddresses,
    /// `From` 域非法。
    #[error("invalid From domain")]
    InvalidFromDomain,
    /// group 语法（跳过 DMARC）。
    #[error("From uses group syntax")]
    GroupSyntax,
    /// `_dmarc` 返回多条有效记录（不应用，§6.6.3）。
    #[error("multiple DMARC records")]
    MultipleRecords,
    /// 策略记录语法错误。
    #[error("DMARC record syntax error: {0}")]
    RecordSyntax(String),
    /// 记录既无有效 `p=` 也无 `rua=`（不应用）。
    #[error("DMARC record has no usable policy")]
    MissingPolicy,
    /// DNS 临时失败（fail-open）。
    #[error("temporary DNS failure while fetching DMARC record")]
    DnsTemporary,
    /// DNS 查询预算耗尽。
    #[error("DMARC DNS query budget exhausted")]
    QueryBudget,
}

/// DMARC 求值参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcConfig {
    /// 最多 DNS 查询次数。
    pub max_queries: u8,
    /// 是否按 `pct` 做确定性采样（测试可关）。
    pub apply_pct: bool,
}

impl Default for DmarcConfig {
    fn default() -> Self {
        Self {
            max_queries: MAX_DNS_QUERIES,
            apply_pct: true,
        }
    }
}

/// 一次 DMARC 判定的全部输出。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcResult {
    /// verdict。
    pub verdict: DmarcVerdict,
    /// RFC5322.From 域（规范化后）。
    pub from_domain: Option<String>,
    /// PSL 组织域。
    pub org_domain: Option<String>,
    /// 策略记录实际发现处。
    pub policy_domain: Option<String>,
    /// 解析后的策略记录。
    pub record: Option<DmarcRecord>,
    /// 命中的 DKIM 结果下标。
    pub aligned_dkim: Option<usize>,
    /// 命中的 SPF 身份。
    pub aligned_spf: Option<SpfIdentity>,
    /// 最终处置。
    pub disposition: DmarcDisposition,
    /// `pct` 采样是否命中。
    pub pct_selected: Option<bool>,
    /// 类型化问题。
    pub problem: Option<DmarcProblem>,
    /// From 解析失败时的原始错误（SMTP 层据此映射 550 5.6.0）。
    pub from_error: Option<FromError>,
    /// 已消耗的 DNS 查询数。
    pub records_queried: u8,
}

impl DmarcResult {
    fn skeleton() -> Self {
        Self {
            verdict: DmarcVerdict::None,
            from_domain: None,
            org_domain: None,
            policy_domain: None,
            record: None,
            aligned_dkim: None,
            aligned_spf: None,
            disposition: DmarcDisposition::None,
            pct_selected: None,
            problem: None,
            from_error: None,
            records_queried: 0,
        }
    }

    /// 是否 pass。
    pub fn is_pass(&self) -> bool {
        self.verdict == DmarcVerdict::Pass
    }

    /// 供 SMTP 层使用的动作（`docs/protocol/mail-security.md` §0.3 的 DMARC 行）。
    pub fn action(&self) -> DmarcAction {
        match self.disposition {
            DmarcDisposition::Reject => DmarcAction::Reject,
            DmarcDisposition::Quarantine => DmarcAction::Quarantine,
            DmarcDisposition::None => DmarcAction::Continue,
        }
    }
}

/// SMTP 层动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmarcAction {
    /// `250`（正常投递）。
    Continue,
    /// `250` + 落 `Junk/`。
    Quarantine,
    /// `550 5.7.1`（`docs/protocol/mail-security.md` §3.4 的应答文本）。
    Reject,
}

/// DMARC 求值器（DNS 可注入）。
pub struct DmarcEvaluator<'a, R: DnsResolver + ?Sized> {
    resolver: &'a R,
    config: DmarcConfig,
}

impl<'a, R: DnsResolver + ?Sized> DmarcEvaluator<'a, R> {
    /// 默认配置。
    pub fn new(resolver: &'a R) -> Self {
        Self {
            resolver,
            config: DmarcConfig::default(),
        }
    }

    /// 自定义配置。
    pub fn with_config(resolver: &'a R, config: DmarcConfig) -> Self {
        Self { resolver, config }
    }

    /// 对一封已解析邮件做 DMARC 评估。
    ///
    /// `spf` 是 MAIL FROM/HELO 阶段的结论，`dkim` 是全部签名的结论（顺序与头块一致）。
    pub async fn evaluate(
        &self,
        message: &ParsedMessage<'_>,
        spf: Option<&SpfResult>,
        dkim: &[DkimResult],
        now: i64,
    ) -> DmarcResult {
        let mut result = DmarcResult::skeleton();
        let from_domain = match message.from_domain() {
            Ok(domain) => domain,
            Err(error) => {
                result.from_error = Some(error.clone());
                result.problem = Some(match error {
                    FromError::Missing => DmarcProblem::MissingFrom,
                    FromError::MultipleHeaders => DmarcProblem::MultipleFromHeaders,
                    FromError::MultipleAddresses => DmarcProblem::MultipleFromAddresses,
                    FromError::GroupSyntax => DmarcProblem::GroupSyntax,
                    FromError::InvalidDomain { .. } => DmarcProblem::InvalidFromDomain,
                });
                // From 缺失/重复：格式错，SMTP 层应回 5.6.0；group/非法域：跳过 DMARC。
                result.verdict = match result.problem {
                    Some(DmarcProblem::MissingFrom)
                    | Some(DmarcProblem::MultipleFromHeaders)
                    | Some(DmarcProblem::MultipleFromAddresses) => DmarcVerdict::PermError,
                    _ => DmarcVerdict::None,
                };
                return result;
            }
        };
        result.from_domain = Some(from_domain.clone());
        let org_domain = organizational_domain(&from_domain);
        result.org_domain = Some(org_domain.clone());

        // §6.6.3 策略发现：先 From 域，再组织域（仅当不同）。
        let mut records_queried = 0u8;
        let mut policy_domain = from_domain.clone();
        let mut texts = match self.fetch_records(&from_domain, &mut records_queried).await {
            Ok(texts) => texts,
            Err(problem) => {
                result.problem = Some(problem.clone());
                result.records_queried = records_queried;
                result.verdict = if problem == DmarcProblem::DnsTemporary {
                    DmarcVerdict::TempError
                } else {
                    DmarcVerdict::None
                };
                return result;
            }
        };
        if texts.is_empty() && org_domain != from_domain {
            policy_domain = org_domain.clone();
            texts = match self.fetch_records(&org_domain, &mut records_queried).await {
                Ok(texts) => texts,
                Err(problem) => {
                    result.problem = Some(problem.clone());
                    result.records_queried = records_queried;
                    result.verdict = if problem == DmarcProblem::DnsTemporary {
                        DmarcVerdict::TempError
                    } else {
                        DmarcVerdict::None
                    };
                    return result;
                }
            };
        }
        result.records_queried = records_queried;
        match texts.len() {
            0 => {
                result.verdict = DmarcVerdict::None;
                return result;
            }
            1 => {}
            _ => {
                // §6.6.3：不是恰好一条 → 不应用 DMARC。
                result.verdict = DmarcVerdict::None;
                result.problem = Some(DmarcProblem::MultipleRecords);
                return result;
            }
        }
        let record = match parse_record(&texts[0]) {
            Ok(record) => record,
            Err(problem) => {
                result.verdict = DmarcVerdict::PermError;
                result.problem = Some(problem);
                return result;
            }
        };
        result.policy_domain = Some(policy_domain.clone());
        if !record.is_usable() {
            result.verdict = DmarcVerdict::PermError;
            result.problem = Some(DmarcProblem::MissingPolicy);
            result.record = Some(record);
            return result;
        }

        // 对齐（§3.1.1/§3.1.2）。
        let aligned_dkim = dkim.iter().position(|candidate| {
            candidate.verdict == DkimVerdict::Pass
                && candidate
                    .domain
                    .as_deref()
                    .is_some_and(|domain| is_aligned(domain, &from_domain, record.adkim))
        });
        let aligned_spf = spf
            .filter(|spf| spf.result == SpfVerdict::Pass)
            .and_then(|spf| {
                is_aligned(&spf.domain, &from_domain, record.aspf).then_some(spf.identity)
            });
        result.aligned_dkim = aligned_dkim;
        result.aligned_spf = aligned_spf;
        result.verdict = if aligned_dkim.is_some() || aligned_spf.is_some() {
            DmarcVerdict::Pass
        } else {
            DmarcVerdict::Fail
        };

        // 有效策略：From 与策略域完全相等用 p，子域用 sp（缺省沿用 p）。
        let policy = if from_domain == policy_domain {
            record.p
        } else {
            record.sp.or(record.p)
        };
        let disposition = match (result.verdict, policy) {
            (DmarcVerdict::Pass, _) | (_, None) | (_, Some(DmarcPolicy::None)) => {
                DmarcDisposition::None
            }
            (DmarcVerdict::Fail, Some(DmarcPolicy::Quarantine)) => DmarcDisposition::Quarantine,
            (DmarcVerdict::Fail, Some(DmarcPolicy::Reject)) => DmarcDisposition::Reject,
            _ => DmarcDisposition::None,
        };
        result.disposition = disposition;
        if result.verdict == DmarcVerdict::Fail && self.config.apply_pct {
            let selected = pct_selected(
                &from_domain,
                message.message_id().as_deref().unwrap_or_default(),
                now,
                record.pct,
            );
            result.pct_selected = Some(selected);
            if !selected {
                result.disposition = DmarcDisposition::None;
            }
        }
        result.record = Some(record);
        result
    }

    async fn fetch_records(
        &self,
        domain: &str,
        queried: &mut u8,
    ) -> Result<Vec<String>, DmarcProblem> {
        if *queried >= self.config.max_queries {
            return Err(DmarcProblem::QueryBudget);
        }
        *queried += 1;
        let name = format!("_dmarc.{domain}");
        match self.resolver.lookup_txt(&name).await {
            Ok(records) => Ok(records
                .iter()
                .map(|record| record.to_lossy_string())
                .filter(|text| is_dmarc_record(text))
                .collect()),
            Err(DnsError::NxDomain) => Ok(Vec::new()),
            Err(err) if err.is_temporary() => Err(DmarcProblem::DnsTemporary),
            Err(_) => Err(DmarcProblem::DnsTemporary),
        }
    }
}

/// 便捷函数：默认配置评估。
pub async fn evaluate<R: DnsResolver + ?Sized>(
    resolver: &R,
    message: &ParsedMessage<'_>,
    spf: Option<&SpfResult>,
    dkim: &[DkimResult],
    now: i64,
) -> DmarcResult {
    DmarcEvaluator::new(resolver)
        .evaluate(message, spf, dkim, now)
        .await
}

/// 域名对齐判定（§3.1.1/§3.1.2）。
pub fn is_aligned(identity_domain: &str, from_domain: &str, mode: DmarcAlignment) -> bool {
    let identity = normalize_domain(identity_domain);
    let from = normalize_domain(from_domain);
    match mode {
        DmarcAlignment::Strict => identity == from,
        DmarcAlignment::Relaxed => organizational_domain(&identity) == organizational_domain(&from),
    }
}

/// PSL 组织域；域名本身是公共后缀或无法匹配时返回自身（保守，不放大作用域）。
pub fn organizational_domain(domain: &str) -> String {
    let normalized = normalize_domain(domain);
    if normalized.is_empty() {
        return normalized;
    }
    psl::domain_str(&normalized)
        .map(|value| value.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or(normalized)
}

/// `pct` 确定性采样：`xxh3(from_domain || message_id || now) % 100 < pct`。
///
/// 确定性是测试与审计的前提（同一天同一封邮件重放结果一致，见协议文档 §3.2）。
pub fn pct_selected(from_domain: &str, message_id: &str, now: i64, pct: u8) -> bool {
    if pct >= 100 {
        return true;
    }
    if pct == 0 {
        return false;
    }
    let mut input = Vec::with_capacity(from_domain.len() + message_id.len() + 24);
    input.extend_from_slice(from_domain.as_bytes());
    input.push(b'|');
    input.extend_from_slice(message_id.as_bytes());
    input.push(b'|');
    input.extend_from_slice(now.to_string().as_bytes());
    xxhash_rust::xxh3::xxh3_64(&input).wrapping_rem(100) < u64::from(pct)
}

/// 记录选择：必须以 `v=DMARC1` 开头，后接 `;`、SP 或结束（§6.6.3）。
pub fn is_dmarc_record(text: &str) -> bool {
    text.starts_with("v=DMARC1")
        && matches!(
            text.as_bytes().get(8).copied(),
            None | Some(b';') | Some(b' ') | Some(b'\t')
        )
}

/// 解析单条 DMARC 记录（§6.3）。
pub fn parse_record(text: &str) -> Result<DmarcRecord, DmarcProblem> {
    let text = text.trim();
    if text.len() > MAX_RECORD_LEN {
        return Err(DmarcProblem::RecordSyntax(format!(
            "record exceeds {MAX_RECORD_LEN} bytes"
        )));
    }
    let mut segments = text
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty());
    let Some(version) = segments.next() else {
        return Err(DmarcProblem::RecordSyntax("empty record".to_string()));
    };
    let (version_name, version_value) = split_tag(version)?;
    if version_name != "v" || version_value != "DMARC1" {
        return Err(DmarcProblem::RecordSyntax(
            "record must begin with v=DMARC1".to_string(),
        ));
    }
    let mut record = DmarcRecord {
        raw: text.to_string(),
        p: None,
        sp: None,
        adkim: DmarcAlignment::Relaxed,
        aspf: DmarcAlignment::Relaxed,
        pct: DEFAULT_PCT,
        fo: vec![DmarcFailureOption::Zero],
        rf: "afrf".to_string(),
        ri: DEFAULT_RI,
        rua: Vec::new(),
        ruf: Vec::new(),
    };
    let mut seen: Vec<String> = vec!["v".to_string()];
    for segment in segments {
        let (name, value) = split_tag(segment)?;
        if name.is_empty() {
            return Err(DmarcProblem::RecordSyntax("empty tag name".to_string()));
        }
        if seen.iter().any(|existing| existing == name) {
            return Err(DmarcProblem::RecordSyntax(format!("duplicate tag {name}")));
        }
        seen.push(name.to_string());
        match name {
            "p" => record.p = DmarcPolicy::parse(value),
            "sp" => record.sp = DmarcPolicy::parse(value),
            "adkim" => {
                if let Some(mode) = DmarcAlignment::parse(value) {
                    record.adkim = mode;
                }
            }
            "aspf" => {
                if let Some(mode) = DmarcAlignment::parse(value) {
                    record.aspf = mode;
                }
            }
            "pct" => {
                if let Ok(parsed) = value.parse::<u8>()
                    && parsed <= 100
                {
                    record.pct = parsed;
                }
            }
            "fo" => {
                let options: Vec<DmarcFailureOption> = value
                    .split(':')
                    .filter_map(|option| match option {
                        "0" => Some(DmarcFailureOption::Zero),
                        "1" => Some(DmarcFailureOption::One),
                        "d" => Some(DmarcFailureOption::D),
                        "s" => Some(DmarcFailureOption::S),
                        _ => None,
                    })
                    .collect();
                if !options.is_empty() {
                    record.fo = options;
                }
            }
            "rf" => {
                if value.eq_ignore_ascii_case("afrf") {
                    record.rf = "afrf".to_string();
                }
            }
            "ri" => {
                if let Ok(parsed) = value.parse::<u32>() {
                    record.ri = parsed;
                }
            }
            "rua" => record.rua = parse_report_uris(value),
            "ruf" => record.ruf = parse_report_uris(value),
            // 未知 tag 忽略（§6.3）。
            _ => {}
        }
    }
    Ok(record)
}

fn split_tag(segment: &str) -> Result<(&str, &str), DmarcProblem> {
    let Some((name, value)) = segment.split_once('=') else {
        return Err(DmarcProblem::RecordSyntax(format!(
            "tag without '=': {segment}"
        )));
    };
    let name = name.trim();
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(DmarcProblem::RecordSyntax(format!(
            "invalid tag name {name:?}"
        )));
    }
    Ok((name, value.trim()))
}

fn parse_report_uris(value: &str) -> Vec<DmarcUri> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .take(MAX_REPORT_URIS)
        .filter_map(parse_uri)
        .collect()
}

fn parse_uri(raw: &str) -> Option<DmarcUri> {
    if raw.len() > MAX_REPORT_URI_LEN {
        return None;
    }
    if let Some(rest) = raw.strip_prefix("mailto:") {
        let address = rest.split(['?', ',']).next()?.trim();
        let (_, host) = address.rsplit_once('@')?;
        if host.is_empty() || !is_valid_domain(host) {
            return None;
        }
        return Some(DmarcUri {
            scheme: DmarcUriScheme::Mailto,
            uri: raw.to_string(),
            host: Some(normalize_domain(host)),
        });
    }
    if let Some(rest) = raw.strip_prefix("https://") {
        let authority = rest.split('/').next()?.split('?').next()?;
        let host = authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host);
        if host.is_empty() || !is_valid_domain(host) {
            return None;
        }
        return Some(DmarcUri {
            scheme: DmarcUriScheme::Https,
            uri: raw.to_string(),
            host: Some(normalize_domain(host)),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_record() {
        let record = parse_record(
            "v=DMARC1; p=reject; sp=quarantine; adkim=s; aspf=r; pct=50; \
             fo=0:1:d:s; rf=afrf; ri=3600; rua=mailto:agg@example.org,https://report.example.org/dmarc; \
             ruf=mailto:forensic@example.org",
        )
        .unwrap();
        assert_eq!(record.p, Some(DmarcPolicy::Reject));
        assert_eq!(record.sp, Some(DmarcPolicy::Quarantine));
        assert_eq!(record.adkim, DmarcAlignment::Strict);
        assert_eq!(record.pct, 50);
        assert_eq!(record.fo.len(), 4);
        assert_eq!(record.ri, 3600);
        assert_eq!(record.rua.len(), 2);
        assert_eq!(record.ruf.len(), 1);
        assert!(record.is_usable());
    }

    #[test]
    fn invalid_p_with_rua_is_treated_as_none_policy() {
        let record = parse_record("v=DMARC1; p=weird; rua=mailto:a@example.org").unwrap();
        assert_eq!(record.p, None);
        assert!(record.is_usable(), "有合法 rua 时按 p=none 继续");
    }

    #[test]
    fn invalid_p_without_rua_is_not_usable() {
        let record = parse_record("v=DMARC1; p=weird").unwrap();
        assert!(!record.is_usable());
    }

    #[test]
    fn version_must_be_first_and_exact() {
        assert!(parse_record("p=reject; v=DMARC1").is_err());
        assert!(parse_record("v=DMARC1x; p=reject").is_err());
    }

    #[test]
    fn duplicate_tag_is_syntax_error() {
        assert!(parse_record("v=DMARC1; p=reject; p=none").is_err());
    }

    #[test]
    fn report_uris_are_capped_and_scheme_checked() {
        let mut value = String::new();
        for index in 0..8 {
            value.push_str(&format!("mailto:agg{index}@example.org,"));
        }
        value.push_str("ftp://evil.example.org/file");
        let record = parse_record(&format!("v=DMARC1; p=none; rua={value}")).unwrap();
        assert_eq!(record.rua.len(), MAX_REPORT_URIS);
        assert_eq!(record.rua[0].scheme, DmarcUriScheme::Mailto);
        assert_eq!(record.rua[0].host.as_deref(), Some("example.org"));
    }

    #[test]
    fn domain_matching_follows_psl() {
        assert_eq!(organizational_domain("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(organizational_domain("x.example.com"), "example.com");
        assert_eq!(
            organizational_domain("foo.github.io"),
            "foo.github.io",
            "PSL 私有段"
        );
        assert!(is_aligned(
            "mail.example.org",
            "example.org",
            DmarcAlignment::Relaxed
        ));
        assert!(!is_aligned(
            "mail.example.org",
            "example.org",
            DmarcAlignment::Strict
        ));
        assert!(!is_aligned(
            "mail.example.org",
            "example.org",
            DmarcAlignment::Strict
        ));
        assert!(is_aligned(
            "example.org",
            "example.org",
            DmarcAlignment::Strict
        ));
    }

    #[test]
    fn pct_sampling_is_deterministic_and_bounded() {
        assert!(pct_selected("example.org", "<id@x>", 1_700_000_000, 100));
        assert!(!pct_selected("example.org", "<id@x>", 1_700_000_000, 0));
        let first = pct_selected("example.org", "<id@x>", 1_700_000_000, 50);
        let second = pct_selected("example.org", "<id@x>", 1_700_000_000, 50);
        assert_eq!(first, second, "同一输入必须给出同一采样结果");
    }
}
