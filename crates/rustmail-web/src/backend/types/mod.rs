//! 管理 API 的数据模型（前后端契约的唯一 Rust 定义）。
//!
//! 这些类型是 `docs/architecture/web-api.md` 的代码化版本：字段名、枚举取值、
//! 时间格式（RFC 3339）都以本文件为准。后端实现（store/smtp/审计）通过
//! [`crate::backend`] 的 trait 适配，本 crate 不直接依赖任何内部存储结构。

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::timefmt::Ts;

// ---------------------------------------------------------------------------
// 分页
// ---------------------------------------------------------------------------

/// 分页响应信封：`{items, page, per_page, total}`。
#[derive(Debug, Clone, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub page: u32,
    pub per_page: u32,
    pub total: u64,
}

impl<T> Page<T> {
    pub fn new(items: Vec<T>, page: u32, per_page: u32, total: u64) -> Self {
        Self {
            items,
            page,
            per_page,
            total,
        }
    }
}

/// 已归一化的分页参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Paging {
    pub page: u32,
    pub per_page: u32,
}

impl Paging {
    pub fn offset(&self) -> usize {
        (self.page.saturating_sub(1) as usize) * self.per_page as usize
    }

    pub fn limit(&self) -> usize {
        self.per_page as usize
    }
}

/// 归一化 `page`/`per_page`：page ≥ 1，per_page ∈ `[1, max]`。
pub fn resolve_paging(page: Option<u32>, per_page: Option<u32>, default: u32, max: u32) -> Paging {
    Paging {
        page: page.unwrap_or(1).max(1),
        per_page: per_page.unwrap_or(default).clamp(1, max.max(1)),
    }
}

#[cfg(test)]
mod page_tests {
    use super::*;

    #[test]
    fn paging_is_clamped() {
        assert_eq!(
            resolve_paging(None, None, 50, 200),
            Paging {
                page: 1,
                per_page: 50
            }
        );
        assert_eq!(
            resolve_paging(Some(0), Some(10_000), 50, 200),
            Paging {
                page: 1,
                per_page: 200
            }
        );
        let p = resolve_paging(Some(3), Some(20), 50, 200);
        assert_eq!(p.offset(), 40);
        assert_eq!(p.limit(), 20);
    }
}

// ---------------------------------------------------------------------------
// 校验
// ---------------------------------------------------------------------------

/// 字段级校验失败（handler 统一转成 `validation_error`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub field: &'static str,
    pub message: String,
}

impl ValidationError {
    pub fn new(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for ValidationError {}

pub const USERNAME_MAX: usize = 64;
pub const PASSWORD_MIN: usize = 8;
pub const PASSWORD_MAX: usize = 256;
pub const DISPLAY_NAME_MAX: usize = 128;
pub const QUOTA_MIB_MAX: u64 = 1_048_576; // 1 TiB
pub const FILTER_VALUE_MAX: usize = 512;
pub const FILTER_TARGET_MAX: usize = 256;

/// 用户名规则（与 `rustmail-store::maildir::validate_user` 对齐并对齐邮箱地址语义）：
/// 1..=64 字节、`[a-z0-9._+-]`、以字母数字开头、不允许 `..`、不允许首尾 `.`。
pub fn validate_username(raw: &str) -> Result<String, ValidationError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(ValidationError::new("username", "不能为空"));
    }
    if name.len() > USERNAME_MAX {
        return Err(ValidationError::new(
            "username",
            format!("长度不能超过 {USERNAME_MAX} 字节"),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(ValidationError::new(
            "username",
            "只允许字母、数字与 . _ - +",
        ));
    }
    if !name
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
    {
        return Err(ValidationError::new("username", "必须以字母或数字开头"));
    }
    if name.ends_with('.') || name.contains("..") {
        return Err(ValidationError::new("username", "不允许以 . 结尾或包含 .."));
    }
    Ok(name.to_ascii_lowercase())
}

/// 密码策略：8..=256 字节，必须是可见 ASCII（拒绝控制字符与前后空白）。
pub fn validate_password(password: &str) -> Result<(), ValidationError> {
    if password.len() < PASSWORD_MIN {
        return Err(ValidationError::new(
            "password",
            format!("至少 {PASSWORD_MIN} 个字符"),
        ));
    }
    if password.len() > PASSWORD_MAX {
        return Err(ValidationError::new(
            "password",
            format!("不能超过 {PASSWORD_MAX} 个字符"),
        ));
    }
    if password.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ValidationError::new("password", "不能包含控制字符"));
    }
    if password.trim() != password {
        return Err(ValidationError::new("password", "首尾不能有空白字符"));
    }
    Ok(())
}

/// 展示名：≤128 字符，不含控制字符；空白会被折叠为单个空格。
pub fn validate_display_name(raw: Option<&str>) -> Result<Option<String>, ValidationError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return Ok(None);
    }
    if collapsed.chars().count() > DISPLAY_NAME_MAX {
        return Err(ValidationError::new(
            "display_name",
            format!("不能超过 {DISPLAY_NAME_MAX} 个字符"),
        ));
    }
    Ok(Some(collapsed))
}

/// 配额：1 MiB..=1 TiB（0 表示禁用账号请用 `enabled=false`）。
pub fn validate_quota_mib(quota_mib: u64) -> Result<u64, ValidationError> {
    if quota_mib == 0 {
        return Err(ValidationError::new("quota_mib", "必须大于 0"));
    }
    if quota_mib > QUOTA_MIB_MAX {
        return Err(ValidationError::new(
            "quota_mib",
            format!("不能超过 {QUOTA_MIB_MAX} MiB"),
        ));
    }
    Ok(quota_mib)
}

/// DNS 域名规则（用于内置域与 BYOD 校验）：总长 ≤253，标签 1..=63。
pub fn validate_domain_name(raw: &str) -> Result<String, ValidationError> {
    let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return Err(ValidationError::new("domain", "不能为空"));
    }
    if name.len() > 253 {
        return Err(ValidationError::new("domain", "长度不能超过 253 字节"));
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ValidationError::new("domain", "每一段必须为 1..=63 字节"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ValidationError::new("domain", "只允许字母、数字与连字符"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ValidationError::new("domain", "每段不能以连字符开头或结尾"));
        }
    }
    Ok(name)
}

/// 邮件地址（本地部分 + 域名），域名部分同样按 DNS 规则校验。
pub fn validate_email_address(raw: &str) -> Result<String, ValidationError> {
    let addr = raw.trim();
    let (local, domain) = addr
        .split_once('@')
        .ok_or_else(|| ValidationError::new("address", "必须是 user@domain 形式"))?;
    if local.contains('@') {
        return Err(ValidationError::new("address", "只能有一个 @"));
    }
    let local = validate_username(local)?;
    let domain = validate_domain_name(domain)?;
    Ok(format!("{local}@{domain}"))
}

/// 别名目标：本地用户名或完整邮件地址（MVP 不做外部转发语义校验）。
pub fn validate_alias_target(raw: &str) -> Result<String, ValidationError> {
    let target = raw.trim();
    if target.is_empty() {
        return Err(ValidationError::new("target", "不能为空"));
    }
    if target.contains('@') {
        validate_email_address(target).map_err(|e| ValidationError::new("target", e.message))
    } else {
        validate_username(target).map_err(|e| ValidationError::new("target", e.message))
    }
}

// ---------------------------------------------------------------------------
// 用户
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct User {
    pub id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub is_admin: bool,
    pub enabled: bool,
    pub quota_mib: u64,
    pub quota_used_bytes: u64,
    pub created_at: Ts,
    pub updated_at: Ts,
    pub last_login_at: Option<Ts>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewUser {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub quota_mib: Option<u64>,
    #[serde(default)]
    pub is_admin: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserPatch {
    #[serde(default, deserialize_with = "double_option")]
    pub display_name: Option<Option<String>>,
    #[serde(default)]
    pub quota_mib: Option<u64>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub is_admin: Option<bool>,
}

impl UserPatch {
    pub fn is_empty(&self) -> bool {
        self.display_name.is_none()
            && self.quota_mib.is_none()
            && self.enabled.is_none()
            && self.is_admin.is_none()
    }
}

/// 把 JSON `null` 与字段缺失区分开（PATCH 语义）。
fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UserQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

/// 后端列表查询（已归一化）。
#[derive(Debug, Clone, Default)]
pub struct UserListQuery {
    pub search: Option<String>,
    pub enabled: Option<bool>,
    pub paging: Option<Paging>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordChange {
    pub password: String,
}

// ---------------------------------------------------------------------------
// 域名与别名
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainKind {
    /// 配置内置域（`server.domains`），只读。
    Builtin,
    /// 用户自带域名（BYOD，M5 之后才允许写）。
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainStatus {
    Active,
    Pending,
    Unverified,
    /// MVP 的 BYOD 占位状态：模型存在、写入返回 501。
    Planned,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Domain {
    pub name: String,
    pub kind: DomainKind,
    pub status: DomainStatus,
    pub is_primary: bool,
    pub dkim_selector: Option<String>,
    pub dkim_present: bool,
    pub created_at: Ts,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Alias {
    pub id: String,
    pub address: String,
    pub target: String,
    pub enabled: bool,
    pub created_at: Ts,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAlias {
    pub address: String,
    pub target: String,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AliasQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct AliasListQuery {
    pub search: Option<String>,
    pub paging: Option<Paging>,
}

mod audit_filter;
mod byod;
mod queue;
mod stats;

pub use audit_filter::*;
pub use byod::*;
pub use queue::*;
pub use stats::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_rules() {
        assert_eq!(validate_username("Admin").unwrap(), "admin");
        assert_eq!(validate_username("a.b_c-d+e").unwrap(), "a.b_c-d+e");
        for bad in ["", "-admin", ".admin", "a..b", "a/b", "a b", "用户", "a."] {
            assert!(validate_username(bad).is_err(), "{bad:?} 应被拒绝");
        }
        assert!(validate_username(&"x".repeat(65)).is_err());
    }

    #[test]
    fn password_rules() {
        assert!(validate_password("12345678").is_ok());
        assert!(validate_password("1234567").is_err());
        assert!(validate_password(" 12345678").is_err());
        assert!(validate_password("1234\n5678").is_err());
        assert!(validate_password(&"x".repeat(257)).is_err());
    }

    #[test]
    fn domain_rules() {
        assert_eq!(validate_domain_name("Example.COM.").unwrap(), "example.com");
        assert!(validate_domain_name("").is_err());
        assert!(validate_domain_name("-bad.example").is_err());
        assert!(validate_domain_name("bad..example").is_err());
        assert!(validate_domain_name("bad_example").is_err());
        assert!(validate_domain_name(&format!("{}.com", "a".repeat(64))).is_err());
    }

    #[test]
    fn email_and_alias_target() {
        assert_eq!(
            validate_email_address("admin@example.com").unwrap(),
            "admin@example.com"
        );
        assert!(validate_email_address("admin").is_err());
        assert!(validate_email_address("a@b@c").is_err());
        assert!(validate_alias_target("admin").is_ok());
        assert!(validate_alias_target("admin@example.com").is_ok());
        assert!(validate_alias_target("").is_err());
    }

    #[test]
    fn display_name_collapses_whitespace() {
        assert_eq!(
            validate_display_name(Some("  A   B  ")).unwrap().as_deref(),
            Some("A B")
        );
        assert_eq!(validate_display_name(Some("   ")).unwrap(), None);
        assert!(validate_display_name(Some(&"x".repeat(129))).is_err());
    }

    #[test]
    fn patch_tristate_display_name() {
        let patch: UserPatch = serde_json::from_str(r#"{"display_name":null}"#).unwrap();
        assert_eq!(patch.display_name, Some(None));
        let patch: UserPatch = serde_json::from_str(r#"{"display_name":"X"}"#).unwrap();
        assert_eq!(patch.display_name, Some(Some("X".into())));
        let patch: UserPatch = serde_json::from_str("{}").unwrap();
        assert_eq!(patch.display_name, None);
        assert!(patch.is_empty());
    }

    #[test]
    fn stats_range_rules() {
        assert_eq!(StatsRange::parse(None), Some(StatsRange::H1));
        assert_eq!(StatsRange::parse(Some("24h")), Some(StatsRange::D1));
        assert_eq!(StatsRange::parse(Some("7d")), None);
        assert_eq!(StatsRange::H1.max_points(), 62);
        assert_eq!(StatsRange::D1.step_secs(), 900);
    }

    #[test]
    fn connection_total_normalized() {
        let c = ConnectionStats {
            smtp_active: 1,
            smtp_idle: 2,
            imap_active: 3,
            pop3_active: 4,
            total: 0,
        }
        .normalized();
        assert_eq!(c.total, 10);
        let keep = ConnectionStats {
            total: 99,
            ..ConnectionStats::default()
        }
        .normalized();
        assert_eq!(keep.total, 99);
    }
}
