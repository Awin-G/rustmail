//! 配置模型与校验。
//!
//! 设计原则：
//! - 加载即校验：任何结构性错误在启动时失败，不做"运行到一半才发现"。
//! - 敏感信息不进配置：密码哈希放 0600 文件，密钥路径只存路径。
//! - 所有数值上限有显式边界（防配置写错导致内存/磁盘失控，如 D3）。

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

use crate::address::normalize_domain;

/// 硬性内存上限（D3）：RSS 不得超过 150MB。
pub const MEMORY_HARD_CAP_MIB: u64 = 150;
/// 协议层允许的最大邮件尺寸（RFC 1870 SIZE 广告依据，smtp-core 上限表）。
pub const MAX_MESSAGE_SIZE_CAP: u64 = 100 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub listen: ListenConfig,
    pub tls: TlsConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub memory: MemoryConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub queue: QueueConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub mailauth: MailAuthConfig,
    #[serde(default)]
    pub mta_sts: MtaStsSection,
    #[serde(default)]
    pub filters: FiltersSection,
    #[serde(default)]
    pub notify: NotifyConfig,
    /// 自带域名（BYOD，`docs/architecture/byod.md`）。默认关闭，部署时显式打开。
    #[serde(default)]
    pub byod: ByodSection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// 对外主机名（用于 EHLO/Received），不带 `mail.` 前缀的规则由 domains 决定。
    pub hostname: String,
    /// 本地投递域；同一账号在这些域下都可寻址（D18/D19）。
    pub domains: Vec<String>,
    pub data_dir: PathBuf,
    pub maildir_base: PathBuf,
    pub spool_dir: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    pub smtp: SocketAddr,
    pub submission: SocketAddr,
    pub submissions: SocketAddr,
    pub imaps: SocketAddr,
    pub pop3s: SocketAddr,
    /// 管理 API：只允许回环地址（安全设计 §1）。
    pub admin: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct LimitsConfig {
    pub max_message_size: u64,
    pub max_recipients: usize,
    pub max_connections: usize,
    /// 每个来源 IP 的同时连接上限（SMTP/IMAP/POP3 监听器各自独立计数）。
    ///
    /// 全局 `max_connections` 仍是硬上限；本项防止单个 IP 占满全部连接
    /// （安全审计 M-2）。默认 64，范围 `1..=max_connections`。
    pub max_connections_per_ip: usize,
    /// 每来源 IP 在一个窗口内允许的"未知本地收件人"RCPT 次数（安全审计 M-3）。
    ///
    /// 超过后该 IP 在窗口剩余时间内的 RCPT 一律临时拒绝（`450 4.7.1`），
    /// 日志记 `event=rcpt_probe`；不改变未知收件人本身的 `550 5.1.1` 语义。
    /// 默认 10，范围 1..=1000。
    pub rcpt_probe_threshold: u32,
    /// 未知收件人探测计数窗口（秒）。默认 300，范围 1..=86400。
    pub rcpt_probe_window_secs: u64,
    /// spool（出站队列 + DATA 临时文件）磁盘上限（MiB，安全审计 M-8）。
    ///
    /// 入队前按目录实际占用检查；超限时 `DATA`/`RCPT` 返回 `452 4.3.1`
    /// 临时失败，让对端稍后重试。默认 2048，范围 1..=65536。
    pub max_spool_mib: u64,
    pub idle_timeout_secs: u64,
    pub read_timeout_secs: u64,
    pub per_connection_memory_kib: u64,
    /// 全服务器外置字面量（IMAP spill）磁盘预算，单位 MiB；默认 512。
    ///
    /// 超限的字面量在落盘前就被拒（`NO [TOOBIG]`，租约记账，文件删除后归还），
    /// 防止慢速/未认证连接把临时目录写满（安全审计 B-2）。范围 1..=65536。
    pub spill_budget_mib: u64,
    /// 外置字面量临时目录；`None` = `<server.data_dir>/spill`（专用目录，不与系统
    /// `/tmp` 抢空间）。配置为相对路径时按启动进程的当前目录解析。
    pub spill_dir: Option<PathBuf>,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_message_size: 50 * 1024 * 1024,
            max_recipients: 100,
            max_connections: 2048,
            max_connections_per_ip: 64,
            rcpt_probe_threshold: DEFAULT_RCPT_PROBE_THRESHOLD,
            rcpt_probe_window_secs: DEFAULT_RCPT_PROBE_WINDOW_SECS,
            max_spool_mib: DEFAULT_MAX_SPOOL_MIB,
            idle_timeout_secs: 1800,
            read_timeout_secs: 300,
            per_connection_memory_kib: 256,
            spill_budget_mib: 512,
            spill_dir: None,
        }
    }
}

/// `[limits] rcpt_probe_threshold` 默认值（每 IP 每窗口允许的未知收件人数）。
pub const DEFAULT_RCPT_PROBE_THRESHOLD: u32 = 10;
/// `[limits] rcpt_probe_threshold` 上限。
pub const MAX_RCPT_PROBE_THRESHOLD: u32 = 1000;
/// `[limits] rcpt_probe_window_secs` 默认值（5 分钟）。
pub const DEFAULT_RCPT_PROBE_WINDOW_SECS: u64 = 300;
/// `[limits] rcpt_probe_window_secs` 上限（一天）。
pub const MAX_RCPT_PROBE_WINDOW_SECS: u64 = 86_400;
/// `[limits] max_spool_mib` 默认值（2 GiB）。
pub const DEFAULT_MAX_SPOOL_MIB: u64 = 2048;
/// `[limits] max_spool_mib` 上限（64 GiB）。
pub const MAX_SPOOL_MIB_CAP: u64 = 65_536;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct MemoryConfig {
    /// 超过后拒绝新连接（soft）。
    pub soft_limit_mib: u64,
    /// 超过后主动断开最旧空闲连接（hard）。
    pub hard_limit_mib: u64,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            soft_limit_mib: 100,
            hard_limit_mib: 140,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct StorageConfig {
    pub index_flush_interval_ms: u64,
    pub uidvalidity_keep_days: u32,
    pub quota_default_mib: u64,
    /// 落盘持久化策略：`always`（每封两次 fsync，默认）或 `batched`（并发 APPEND 组提交）。
    pub fsync_policy: String,
    /// `batched` 时一批最多合并多少 APPEND。
    pub fsync_max_batch: usize,
    /// `batched` 时 leader 最多等待多久凑批（ack 延迟上界，毫秒）。
    pub fsync_max_delay_ms: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            index_flush_interval_ms: 1000,
            uidvalidity_keep_days: 30,
            quota_default_mib: 1024,
            fsync_policy: "always".to_string(),
            fsync_max_batch: 128,
            fsync_max_delay_ms: 5,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct QueueConfig {
    pub retry_intervals_secs: Vec<u64>,
    pub max_queue_items: usize,
    pub max_bounce_depth: u8,
    /// 临时失败持续多久后发延迟警告（`Action: delayed`，秒；0 = 关闭）。
    pub delayed_notify_after_secs: u64,
    /// 每封原邮件最多发几次延迟警告（0 = 关闭）。
    pub delayed_notify_max_per_message: u32,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            // 3 次重试：30s / 30min / 1h，之后判永久失败（2026-12-02 用户决策）
            retry_intervals_secs: vec![30, 1800, 3600],
            max_queue_items: 100_000,
            max_bounce_depth: 1,
            delayed_notify_after_secs: 1_800,
            delayed_notify_max_per_message: 1,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct AuthConfig {
    pub argon2_memory_kib: u32,
    pub argon2_iterations: u32,
    pub argon2_parallelism: u32,
    /// 迁移期：允许旧库 bcrypt 哈希校验后惰性升级。
    pub legacy_bcrypt: bool,
    /// 密码历史保留条数（0..=20）：命中历史密码视为"旧密码"（不计失败、不锁号、
    /// 日志可区分），但**不允许登录**；`0` = 关闭（不做历史比对）。
    ///
    /// 注意：出于认证成本与时序考虑，单次失败的**比对条数**上限是
    /// `rustmail_auth::HISTORY_VERIFY_BUDGET`（2 条，取最近的两条历史）；更早的
    /// 旧密码按普通错误密码计数（安全审计 A-2）。
    pub password_history_len: u32,
    /// 失败计数窗口内的锁定阈值（1..=[`MAX_FAILED_ATTEMPTS_CAP`]）。
    pub max_failed_attempts: u32,
    /// 锁定时长（秒，1..=[`LOCKOUT_SECS_CAP`]）。
    pub lockout_secs: u64,
    /// 每个账号允许的登录名总数（**含主名**，1..=[`MAX_LOGIN_NAMES_CAP`]）。
    ///
    /// 主名（`users.username`）不可改不可删；其余登录名可增删，都认证到同一主名、
    /// 都投递到主名的 `INBOX`。默认 2 = 主名 + 1 个新增名。
    pub max_login_names: u32,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            argon2_memory_kib: 19_456,
            argon2_iterations: 2,
            argon2_parallelism: 1,
            legacy_bcrypt: true,
            password_history_len: DEFAULT_PASSWORD_HISTORY_LEN,
            max_failed_attempts: DEFAULT_MAX_FAILED_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            max_login_names: DEFAULT_MAX_LOGIN_NAMES,
        }
    }
}

/// `[auth] password_history_len` 默认值（保留最近 10 条历史密码）。
pub const DEFAULT_PASSWORD_HISTORY_LEN: u32 = 10;
/// `[auth] password_history_len` 上限。
///
/// 安全审计 A-2：历史比对会放大每次错误密码的 argon2id 成本（旧值 1000 意味着
/// 单次失败最多 1001 次内存硬计算）。**存**的条数可以很多，但**比对**条数另有
/// 硬上限（`rustmail-auth` 的 `HISTORY_VERIFY_BUDGET`，目前 2 条）；这里把配置
/// 上限收紧到 20，避免误配出"存 1000 条但只比 2 条"的误解空间。
pub const PASSWORD_HISTORY_LEN_CAP: u32 = 20;
/// `[auth] max_failed_attempts` 默认值（与 `rustmail-auth::MAX_FAILED_ATTEMPTS` 一致）。
pub const DEFAULT_MAX_FAILED_ATTEMPTS: u32 = 20;
/// `[auth] max_failed_attempts` 上限。
pub const MAX_FAILED_ATTEMPTS_CAP: u32 = 1000;
/// `[auth] lockout_secs` 默认值（与 `rustmail-auth::LOCKOUT_SECS` 一致）。
pub const DEFAULT_LOCKOUT_SECS: u64 = 900;
/// `[auth] lockout_secs` 上限（30 天）。
pub const LOCKOUT_SECS_CAP: u64 = 30 * 24 * 3600;
/// `[auth] max_login_names` 默认值：每个账号 2 个登录名（主名 + 1 个新增名）。
pub const DEFAULT_MAX_LOGIN_NAMES: u32 = 2;
/// `[auth] max_login_names` 上限（含主名）。
pub const MAX_LOGIN_NAMES_CAP: u32 = 10;

/// MTA-STS 发布配置（`docs/architecture/mta-sts.md`，RFC 8461）。
///
/// core 不依赖 `rustmail-mailauth`，这里只保存原始取值；二进制层启动时做严格校验
/// 并渲染策略文件。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct MtaStsSection {
    /// 是否发布策略（默认关闭）。
    pub enabled: bool,
    /// `enforce` / `testing` / `none`。
    pub mode: String,
    /// 策略缓存时长（秒），最大 31557600。
    pub max_age: u32,
    /// TLS-RPT 上报地址（`mailto:`/`https:`）；留空则不发布 `_smtp._tls`。
    pub rua: Option<String>,
    /// 允许的 MX 模式（如 `mail.example.com`、`*.example.com`）。
    pub mx: Vec<String>,
}

impl Default for MtaStsSection {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "enforce".to_string(),
            max_age: 86_400,
            rua: None,
            mx: Vec::new(),
        }
    }
}

/// 投递期过滤器配置（`rustmail-filters` 的 `FiltersConfig` 的配置形态）。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct FiltersSection {
    /// 是否启用投递期过滤。
    pub enabled: bool,
    /// 单封正文扫描上限（字节；0 = 不扫正文）。
    pub max_body_scan_bytes: u64,
    /// 单条消息匹配总预算（毫秒）。
    pub timeout_ms: u64,
    /// 规则缓存用户数上限。
    pub max_cached_users: usize,
    /// 单用户规则数上限。
    pub max_rules: usize,
    /// 单用户正则程序数上限。
    pub max_regex_programs: usize,
}

impl Default for FiltersSection {
    fn default() -> Self {
        Self {
            enabled: true,
            max_body_scan_bytes: 1024 * 1024,
            timeout_ms: 50,
            max_cached_users: 16,
            max_rules: 128,
            max_regex_programs: 32,
        }
    }
}

/// 入站拒收通知配置（`docs/architecture/notifications.md`）。
///
/// 语义：**入站**邮件在 DATA/投递阶段被拒时，向本地收件人的 INBOX 直接投递一封
/// 由 `postmaster@<hostname>` 发出的纯文本通知（绕过过滤器、后台生成、不改变 SMTP 应答）。
/// 出站失败由 DSN 覆盖，本段不重复（`docs/architecture/queue.md` §4）。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct NotifyConfig {
    /// 总开关；`false` 时完全不生成通知（也不会初始化通知状态）。
    pub enabled: bool,
    /// 每个收件人每小时最多收到几封通知；`0` = 不限。
    pub max_per_hour: u32,
    /// 同一 `(对端 IP, 信封发件人, 原因类别)` 的去重窗口（秒）；`0` = 不去重。
    pub cooldown_secs: u64,
    /// 收件箱不存在/无法确定收件人时，是否把通知投给兜底账号。
    pub notify_admin: bool,
    /// 4xx 临时拒绝是否也通知（默认关闭，避免与 DSN `Action: delayed` 重复）。
    pub notify_temp_failures: bool,
    /// 管理员兜底收件账号（local-part，投到 `<admin_account>@<hostname>`）；默认 `postmaster`。
    ///
    /// 生产部署未必建 `postmaster` 账号，可以改成已有的管理员账号（如 `admin`）。
    pub admin_account: String,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_per_hour: 10,
            cooldown_secs: 60,
            notify_admin: false,
            notify_temp_failures: false,
            admin_account: "postmaster".to_string(),
        }
    }
}

/// 自带域名（BYOD）配置（`docs/architecture/byod.md` §2）。
///
/// 语义：允许普通账号把自己拥有的域名作为**附加邮箱地址**（`<账号名>@<自有域>`），
/// 收信仍由本站 MTA 接（MX 指向 `server.hostname`），证书/STARTTLS/MTA-STS 仍只覆盖
/// `server.hostname`——**不替用户域名签证书**。开启后：
///
/// - 用户可提交域名并拿到待配置的 DNS 记录（MX/SPF/DKIM/DMARC/verify TXT）；
/// - 校验 TXT 通过后进入**管理员审批**，审批通过才 `active`；
/// - `active` 前该域**不收信、不允许发信**（`docs/architecture/byod.md` §3）。
///
/// 关闭时（默认）用户端点返回 `501 not_implemented`，SMTP 路由完全忽略 BYOD 数据。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct ByodSection {
    /// 总开关；默认 `false`（部署时显式打开）。
    pub enabled: bool,
    /// 每账号自有域名上限（含 `pending_*` / `rejected` 行），范围 1..=10。
    pub max_domains_per_user: u32,
    /// 验证 TXT 记录的主机名前缀（`<prefix>.<domain>`），默认 `_rustmail-verify`。
    pub verify_txt_prefix: String,
}

/// 每账号自有域名上限（配置上限，防止把配置当资源放大手段）。
pub const BYOD_MAX_DOMAINS_PER_USER_CAP: u32 = 10;
/// `byod.verify_txt_prefix` 的最大字节数（DNS 标签上限 63）。
pub const BYOD_VERIFY_PREFIX_MAX_BYTES: usize = 63;

impl Default for ByodSection {
    fn default() -> Self {
        Self {
            enabled: false,
            max_domains_per_user: 1,
            verify_txt_prefix: "_rustmail-verify".to_string(),
        }
    }
}

/// `notify.max_per_hour` 上限（防止把配置当限流绕过手段）。
pub const NOTIFY_MAX_PER_HOUR_CAP: u32 = 1000;
/// `notify.cooldown_secs` 上限（一天）。
pub const NOTIFY_COOLDOWN_CAP_SECS: u64 = 86_400;
/// `notify.admin_account` 的最大字节数（local-part 上限，RFC 5321 §4.5.3.1.1 的 64）。
pub const NOTIFY_ADMIN_ACCOUNT_MAX_BYTES: usize = 64;

/// 邮件认证（SPF / DKIM / DMARC）配置。
///
/// **默认整体关闭**：不写 `[mailauth]` 段时收信行为与接入前完全一致（没有 SPF 检查、
/// 没有 DKIM 验签、不写 `Authentication-Results`），保证现有部署与测试无回归。
/// 打开后各开关的语义见 `docs/protocol/mail-security.md` §0.3 / §1 / §2 / §3。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct MailAuthConfig {
    /// 总开关；`false` 时其余字段（含密钥路径）一律忽略，不读文件、不查 DNS。
    pub enabled: bool,
    /// SPF `fail` 是否拒绝（`550 5.7.23`）；`false` 只记录到 `Received-SPF` / `Authentication-Results`。
    pub spf_enforce: bool,
    /// DMARC `p=reject` 且采样命中时是否拒绝（`550 5.7.1`）。MVP 默认只记录。
    pub dmarc_enforce: bool,
    /// 是否对入站邮件做 DKIM 验签（结果只写头，永不影响应答码，RFC 6376 §6.3）。
    pub dkim_verify: bool,
    /// 出站签名密钥表（可多域多 selector）；按配置顺序取**最先匹配**的一项。
    pub dkim_keys: Vec<DkimKeyConfig>,
    /// 超过该字节数的邮件跳过 DKIM 验签/签名（验签 API 需要整封字节，见
    /// `mail-security.md` §2.3；默认 25 MiB，避免并发大邮件把 RSS 顶破 D3 红线）。
    pub max_verify_bytes: u64,
    /// SPF/DKIM/DMARC 单次 DNS 查询超时（毫秒）；默认 2000，范围 200..=10000。
    pub dns_timeout_ms: u64,
}

impl Default for MailAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            spf_enforce: true,
            dmarc_enforce: false,
            dkim_verify: true,
            dkim_keys: Vec::new(),
            max_verify_bytes: 25 * 1024 * 1024,
            dns_timeout_ms: 2000,
        }
    }
}

/// 一把出站 DKIM 签名密钥。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DkimKeyConfig {
    /// 签名域（`d=`），必须是 `server.domains` 里的已知域。
    pub domain: String,
    /// selector（`s=`），对应 DNS 的 `<selector>._domainkey.<domain>`。
    pub selector: String,
    /// PKCS#8 PEM 私钥路径（只存路径，私钥内容不进配置与日志）。
    pub private_key_path: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("读取配置失败: {0}")]
    Io(#[from] std::io::Error),
    #[error("解析配置失败: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("配置不合法: {0}")]
    Invalid(String),
}

impl Config {
    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)?;
        Self::from_toml(&text)
    }

    /// 外置字面量（IMAP spill）落盘目录：未配置时用 `<data_dir>/spill`。
    pub fn spill_dir(&self) -> PathBuf {
        self.limits
            .spill_dir
            .clone()
            .unwrap_or_else(|| self.server.data_dir.join("spill"))
    }

    /// 外置字面量全局磁盘预算（字节），由 `limits.spill_budget_mib` 换算。
    pub fn spill_budget_bytes(&self) -> u64 {
        self.limits.spill_budget_mib.saturating_mul(1024 * 1024)
    }

    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let mut cfg: Config = toml::from_str(text)?;
        cfg.normalize();
        cfg.validate()?;
        Ok(cfg)
    }

    /// 规范化：域名小写去重、路径规范化。
    fn normalize(&mut self) {
        let mut seen = Vec::new();
        let mut out = Vec::new();
        for d in &self.server.domains {
            if let Ok(nd) = normalize_domain(d)
                && !seen.contains(&nd)
            {
                seen.push(nd.clone());
                out.push(nd);
            }
        }
        self.server.domains = out;
        self.server.hostname = self.server.hostname.trim().to_ascii_lowercase();
        // 兜底账号名按 rustmail-auth 的账号规范统一小写（客户端/配置里的大小写不敏感）。
        self.notify.admin_account = self.notify.admin_account.trim().to_ascii_lowercase();
        // BYOD 验证前缀去首尾空白；字符集/长度在 `validate()` 里严格校验。
        self.byod.verify_txt_prefix = self.byod.verify_txt_prefix.trim().to_string();
        // 签名域按 DNS 语义规范化（小写、去末尾点）；selector 保持原样（大小写敏感的是
        // DNS 名，但 selector 习惯上小写，这里只做 trim）。
        for key in &mut self.mailauth.dkim_keys {
            if let Ok(domain) = normalize_domain(&key.domain) {
                key.domain = domain;
            }
            key.selector = key.selector.trim().to_string();
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let s = &self.server;
        if s.hostname.is_empty() {
            return Err(ConfigError::Invalid("server.hostname 不能为空".into()));
        }
        if normalize_domain(&s.hostname).is_err() {
            return Err(ConfigError::Invalid(format!(
                "server.hostname 不是合法域名: {}",
                s.hostname
            )));
        }
        if s.domains.is_empty() {
            return Err(ConfigError::Invalid("server.domains 不能为空".into()));
        }
        for d in &s.domains {
            if normalize_domain(d).is_err() {
                return Err(ConfigError::Invalid(format!(
                    "server.domains 含非法域名: {d}"
                )));
            }
        }
        if !self.listen.admin.ip().is_loopback() {
            return Err(ConfigError::Invalid(
                "listen.admin 必须绑定回环地址（安全设计 §1）".into(),
            ));
        }
        if self.tls.cert.as_os_str().is_empty() || self.tls.key.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("tls.cert / tls.key 不能为空".into()));
        }
        if self.mailauth.enabled && self.mailauth.max_verify_bytes == 0 {
            return Err(ConfigError::Invalid(
                "mailauth.max_verify_bytes 不能为 0".into(),
            ));
        }
        if self.mailauth.dns_timeout_ms < 200 || self.mailauth.dns_timeout_ms > 10_000 {
            return Err(ConfigError::Invalid(
                "mailauth.dns_timeout_ms 必须在 200..=10000".into(),
            ));
        }
        if self.mailauth.max_verify_bytes > MAX_MESSAGE_SIZE_CAP {
            return Err(ConfigError::Invalid(format!(
                "mailauth.max_verify_bytes 不得超过 {MAX_MESSAGE_SIZE_CAP}"
            )));
        }
        let l = &self.limits;
        if l.max_message_size == 0 || l.max_message_size > MAX_MESSAGE_SIZE_CAP {
            return Err(ConfigError::Invalid(format!(
                "limits.max_message_size 必须在 1..={MAX_MESSAGE_SIZE_CAP}"
            )));
        }
        if l.max_recipients == 0 || l.max_recipients > 1000 {
            return Err(ConfigError::Invalid(
                "limits.max_recipients 必须在 1..=1000".into(),
            ));
        }
        if l.max_connections == 0 {
            return Err(ConfigError::Invalid(
                "limits.max_connections 不能为 0".into(),
            ));
        }
        if l.max_connections_per_ip == 0 || l.max_connections_per_ip > l.max_connections {
            return Err(ConfigError::Invalid(format!(
                "limits.max_connections_per_ip 必须在 1..={} 之间（不能超过 limits.max_connections）",
                l.max_connections
            )));
        }
        if l.rcpt_probe_threshold == 0 || l.rcpt_probe_threshold > MAX_RCPT_PROBE_THRESHOLD {
            return Err(ConfigError::Invalid(format!(
                "limits.rcpt_probe_threshold 必须在 1..={MAX_RCPT_PROBE_THRESHOLD}"
            )));
        }
        if l.rcpt_probe_window_secs == 0 || l.rcpt_probe_window_secs > MAX_RCPT_PROBE_WINDOW_SECS {
            return Err(ConfigError::Invalid(format!(
                "limits.rcpt_probe_window_secs 必须在 1..={MAX_RCPT_PROBE_WINDOW_SECS} 秒"
            )));
        }
        if l.max_spool_mib == 0 || l.max_spool_mib > MAX_SPOOL_MIB_CAP {
            return Err(ConfigError::Invalid(format!(
                "limits.max_spool_mib 必须在 1..={MAX_SPOOL_MIB_CAP}"
            )));
        }
        if l.per_connection_memory_kib == 0 || l.per_connection_memory_kib > 64 * 1024 {
            return Err(ConfigError::Invalid(
                "limits.per_connection_memory_kib 必须在 1..=65536".into(),
            ));
        }
        if l.spill_budget_mib == 0 || l.spill_budget_mib > 64 * 1024 {
            return Err(ConfigError::Invalid(
                "limits.spill_budget_mib 必须在 1..=65536".into(),
            ));
        }
        if let Some(dir) = &l.spill_dir
            && dir.as_os_str().is_empty()
        {
            return Err(ConfigError::Invalid("limits.spill_dir 不能为空".into()));
        }
        let m = &self.memory;
        if m.soft_limit_mib >= m.hard_limit_mib {
            return Err(ConfigError::Invalid(format!(
                "memory.soft_limit_mib({}) 必须小于 hard_limit_mib({})",
                m.soft_limit_mib, m.hard_limit_mib
            )));
        }
        if m.hard_limit_mib > MEMORY_HARD_CAP_MIB {
            return Err(ConfigError::Invalid(format!(
                "memory.hard_limit_mib 不得超过 {MEMORY_HARD_CAP_MIB}MB（D3 红线）"
            )));
        }
        let q = &self.queue;
        if q.retry_intervals_secs.is_empty() {
            return Err(ConfigError::Invalid(
                "queue.retry_intervals_secs 不能为空".into(),
            ));
        }
        if q.retry_intervals_secs.windows(2).any(|w| w[0] > w[1]) {
            return Err(ConfigError::Invalid(
                "queue.retry_intervals_secs 必须升序".into(),
            ));
        }
        if self.queue.delayed_notify_after_secs > 30 * 24 * 3600 {
            return Err(ConfigError::Invalid(
                "queue.delayed_notify_after_secs 不得超过 30 天".into(),
            ));
        }
        if self.queue.delayed_notify_max_per_message > 10 {
            return Err(ConfigError::Invalid(
                "queue.delayed_notify_max_per_message 不得超过 10".into(),
            ));
        }
        if self.mailauth.dns_timeout_ms < 200 || self.mailauth.dns_timeout_ms > 10_000 {
            return Err(ConfigError::Invalid(
                "mailauth.dns_timeout_ms 必须在 200..=10000".into(),
            ));
        }
        let st = &self.storage;
        let policy = st.fsync_policy.trim().to_ascii_lowercase();
        if !matches!(policy.as_str(), "always" | "batched") {
            return Err(ConfigError::Invalid(format!(
                "storage.fsync_policy 必须是 always 或 batched，实际: {}",
                st.fsync_policy
            )));
        }
        if policy == "batched" {
            if st.fsync_max_batch == 0 || st.fsync_max_batch > 4096 {
                return Err(ConfigError::Invalid(
                    "storage.fsync_max_batch 必须在 1..=4096".into(),
                ));
            }
            if st.fsync_max_delay_ms == 0 || st.fsync_max_delay_ms > 1000 {
                return Err(ConfigError::Invalid(
                    "storage.fsync_max_delay_ms 必须在 1..=1000".into(),
                ));
            }
        }
        let f = &self.filters;
        if f.timeout_ms == 0 || f.timeout_ms > 5_000 {
            return Err(ConfigError::Invalid(
                "filters.timeout_ms 必须在 1..=5000".into(),
            ));
        }
        if f.max_body_scan_bytes > 256 * 1024 * 1024 {
            return Err(ConfigError::Invalid(
                "filters.max_body_scan_bytes 不得超过 256MiB".into(),
            ));
        }
        if f.max_cached_users == 0 || f.max_cached_users > 1024 {
            return Err(ConfigError::Invalid(
                "filters.max_cached_users 必须在 1..=1024".into(),
            ));
        }
        let n = &self.notify;
        if n.max_per_hour > NOTIFY_MAX_PER_HOUR_CAP {
            return Err(ConfigError::Invalid(format!(
                "notify.max_per_hour 不得超过 {NOTIFY_MAX_PER_HOUR_CAP}（0 = 不限）"
            )));
        }
        if n.cooldown_secs > NOTIFY_COOLDOWN_CAP_SECS {
            return Err(ConfigError::Invalid(format!(
                "notify.cooldown_secs 不得超过 {NOTIFY_COOLDOWN_CAP_SECS}（一天）"
            )));
        }
        if n.admin_account.is_empty() {
            return Err(ConfigError::Invalid("notify.admin_account 不能为空".into()));
        }
        if n.admin_account.len() > NOTIFY_ADMIN_ACCOUNT_MAX_BYTES {
            return Err(ConfigError::Invalid(format!(
                "notify.admin_account 不得超过 {NOTIFY_ADMIN_ACCOUNT_MAX_BYTES} 字节"
            )));
        }
        if !n
            .admin_account
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
        {
            return Err(ConfigError::Invalid(format!(
                "notify.admin_account 只允许字母、数字与 . _ -，实际: {}",
                n.admin_account
            )));
        }
        let sts = &self.mta_sts;
        if sts.enabled {
            let mode = sts.mode.trim().to_ascii_lowercase();
            if !matches!(mode.as_str(), "enforce" | "testing" | "none") {
                return Err(ConfigError::Invalid(format!(
                    "mta_sts.mode 必须是 enforce/testing/none，实际: {}",
                    sts.mode
                )));
            }
            if sts.max_age == 0 || sts.max_age > 31_557_600 {
                return Err(ConfigError::Invalid(
                    "mta_sts.max_age 必须在 1..=31557600 秒".into(),
                ));
            }
            if sts.mx.is_empty() {
                return Err(ConfigError::Invalid(
                    "mta_sts.enabled 时必须配置至少一个 mta_sts.mx".into(),
                ));
            }
        }
        if self.auth.argon2_memory_kib < 8 * 1024 {
            return Err(ConfigError::Invalid(
                "auth.argon2_memory_kib 低于 8MiB 不安全（OWASP 推荐 19MiB）".into(),
            ));
        }
        let auth = &self.auth;
        if auth.password_history_len > PASSWORD_HISTORY_LEN_CAP {
            return Err(ConfigError::Invalid(format!(
                "auth.password_history_len 不得超过 {PASSWORD_HISTORY_LEN_CAP}（0 = 关闭）"
            )));
        }
        if auth.max_failed_attempts == 0 || auth.max_failed_attempts > MAX_FAILED_ATTEMPTS_CAP {
            return Err(ConfigError::Invalid(format!(
                "auth.max_failed_attempts 必须在 1..={MAX_FAILED_ATTEMPTS_CAP}"
            )));
        }
        if auth.lockout_secs == 0 || auth.lockout_secs > LOCKOUT_SECS_CAP {
            return Err(ConfigError::Invalid(format!(
                "auth.lockout_secs 必须在 1..={LOCKOUT_SECS_CAP} 秒"
            )));
        }
        if auth.max_login_names == 0 || auth.max_login_names > MAX_LOGIN_NAMES_CAP {
            return Err(ConfigError::Invalid(format!(
                "auth.max_login_names 必须在 1..={MAX_LOGIN_NAMES_CAP}（1 = 只有主名，含主名计数）"
            )));
        }
        self.validate_mailauth()?;
        self.validate_byod()?;
        Ok(())
    }

    /// `[byod]` 段校验。
    ///
    /// 与其他段一致：**无论 `enabled` 是否打开都校验**（配置写错时 `--check-config`
    /// 立刻报错，不必等到打开开关那天才发现）。关闭时不会读任何域名数据。
    fn validate_byod(&self) -> Result<(), ConfigError> {
        let byod = &self.byod;
        if byod.max_domains_per_user == 0
            || byod.max_domains_per_user > BYOD_MAX_DOMAINS_PER_USER_CAP
        {
            return Err(ConfigError::Invalid(format!(
                "byod.max_domains_per_user 必须在 1..={BYOD_MAX_DOMAINS_PER_USER_CAP}"
            )));
        }
        let prefix = &byod.verify_txt_prefix;
        if prefix.is_empty() || prefix.len() > BYOD_VERIFY_PREFIX_MAX_BYTES {
            return Err(ConfigError::Invalid(format!(
                "byod.verify_txt_prefix 长度必须在 1..={BYOD_VERIFY_PREFIX_MAX_BYTES} 字节"
            )));
        }
        if !prefix
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
        {
            return Err(ConfigError::Invalid(format!(
                "byod.verify_txt_prefix 只允许字母、数字与 _ -，实际: {prefix}"
            )));
        }
        Ok(())
    }

    /// `[mailauth]` 段校验。
    ///
    /// 关闭时（默认）**完全忽略**该段内容：不校验域、不读密钥文件，兼容既有配置模板
    /// 与测试（`docs/protocol/mail-security.md` §0.1 的接入是渐进式的）。
    /// 打开后密钥文件缺失属于启动期致命错误（"加载即校验"，见本文件头）。
    fn validate_mailauth(&self) -> Result<(), ConfigError> {
        let mailauth = &self.mailauth;
        if !mailauth.enabled {
            return Ok(());
        }
        let mut seen: Vec<(String, String)> = Vec::new();
        for (index, key) in mailauth.dkim_keys.iter().enumerate() {
            let domain = normalize_domain(&key.domain).map_err(|_| {
                ConfigError::Invalid(format!(
                    "mailauth.dkim_keys[{index}].domain 不是合法域名: {}",
                    key.domain
                ))
            })?;
            if !self.server.domains.iter().any(|known| known == &domain) {
                return Err(ConfigError::Invalid(format!(
                    "mailauth.dkim_keys[{index}].domain 不在 server.domains 中: {domain}"
                )));
            }
            if key.selector.is_empty()
                || key.selector.len() > 253
                || key
                    .selector
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace())
            {
                return Err(ConfigError::Invalid(format!(
                    "mailauth.dkim_keys[{index}].selector 不合法"
                )));
            }
            if key.private_key_path.as_os_str().is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "mailauth.dkim_keys[{index}].private_key_path 不能为空"
                )));
            }
            if !key.private_key_path.exists() {
                return Err(ConfigError::Invalid(format!(
                    "mailauth.dkim_keys[{index}] 私钥文件不存在: {}",
                    key.private_key_path.display()
                )));
            }
            let identity = (domain, key.selector.to_ascii_lowercase());
            if seen.contains(&identity) {
                return Err(ConfigError::Invalid(format!(
                    "mailauth.dkim_keys[{index}] 与前面的项重复（domain + selector 必须唯一）"
                )));
            }
            seen.push(identity);
        }
        Ok(())
    }

    /// 检查 TLS 文件与目录是否存在（--check-config 的深度模式）。
    pub fn verify_paths(&self) -> Result<(), ConfigError> {
        if !self.tls.cert.exists() {
            return Err(ConfigError::Invalid(format!(
                "证书不存在: {}",
                self.tls.cert.display()
            )));
        }
        if !self.tls.key.exists() {
            return Err(ConfigError::Invalid(format!(
                "私钥不存在: {}",
                self.tls.key.display()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
