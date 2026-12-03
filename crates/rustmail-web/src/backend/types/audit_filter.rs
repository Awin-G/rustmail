//! 审计与过滤器的数据模型（web-api.md §6.7–§6.8）。

use serde::{Deserialize, Serialize};

use super::{FILTER_TARGET_MAX, FILTER_VALUE_MAX, Paging, ValidationError, double_option};
use crate::timefmt::Ts;

// ---------------------------------------------------------------------------
// 审计
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditResult {
    Success,
    Failure,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: String,
    pub ts: Ts,
    pub actor: String,
    pub action: String,
    pub target: Option<String>,
    pub peer_ip: Option<String>,
    pub result: AuditResult,
    pub detail: Option<String>,
}

/// 审计写入事件（登录、改密、队列人工操作等）。
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub actor: String,
    pub action: String,
    pub target: Option<String>,
    pub peer_ip: Option<String>,
    pub result: AuditResult,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditQuery {
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub result: Option<AuditResult>,
    #[serde(default)]
    pub since: Option<Ts>,
    #[serde(default)]
    pub until: Option<Ts>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct AuditListQuery {
    pub actor: Option<String>,
    pub action: Option<String>,
    pub result: Option<AuditResult>,
    pub since: Option<Ts>,
    pub until: Option<Ts>,
    pub paging: Option<Paging>,
}

// ---------------------------------------------------------------------------
// 过滤器
// ---------------------------------------------------------------------------

/// 匹配字段。
///
/// `Body` / `AttachmentName` 是投递引擎的超集，面板暂不暴露；`Header` 需要
/// 配合 [`Filter::header_name`]（API 契约里 `field=header` 必须带头名）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterField {
    From,
    To,
    Subject,
    Header,
    Size,
    Body,
    #[serde(rename = "attachment-name")]
    AttachmentName,
}

impl FilterField {
    /// 只有 `header` 需要 `header_name`。
    pub fn uses_header_name(self) -> bool {
        matches!(self, Self::Header)
    }

    /// 数值字段（按邮件字节数比较，只接受 `gt` / `lt`）。
    pub fn is_numeric(self) -> bool {
        matches!(self, Self::Size)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterOp {
    Contains,
    Equals,
    StartsWith,
    Regex,
    Gt,
    Lt,
}

impl FilterOp {
    pub fn is_numeric(self) -> bool {
        matches!(self, Self::Gt | Self::Lt)
    }
}

/// 匹配动作：`move`/`copy`/`tag`/`forward`/`redirect` 需要 target；
/// `discard`/`mark-read`/`keep` 不接受 target。面板当前只暴露前四种。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterAction {
    Move,
    Copy,
    #[serde(rename = "mark-read")]
    MarkRead,
    Tag,
    Discard,
    Forward,
    Redirect,
    Keep,
}

impl FilterAction {
    /// 该动作必须带 target（`move/copy/tag/forward/redirect`）。
    pub fn requires_target(self) -> bool {
        matches!(
            self,
            Self::Move | Self::Copy | Self::Tag | Self::Forward | Self::Redirect
        )
    }

    /// 该动作是否接受 target；不接受的会被归一化为 `null`。
    pub fn accepts_target(self) -> bool {
        self.requires_target()
    }
}

/// 过滤器对象（`web-api.md` §9）。
///
/// `user` 是规则归属账号，由服务端按**登录身份**写入，客户端不能指定；
/// 列表/修改/删除都只在当前账号自己的规则空间内可见。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Filter {
    pub id: String,
    pub name: String,
    /// 规则归属账号（登录用户名，小写规范化）。
    pub user: String,
    pub enabled: bool,
    pub priority: u16,
    pub field: FilterField,
    /// `field=header` 时的头名（大小写不敏感）。
    pub header_name: Option<String>,
    /// 字符串匹配是否区分大小写（默认 false）。
    pub case_sensitive: bool,
    pub op: FilterOp,
    pub value: String,
    pub action: FilterAction,
    pub target: Option<String>,
    pub hits: u64,
    pub created_at: Ts,
    pub updated_at: Ts,
}

/// 新建规则输入。**没有 `user` 字段**：归属账号取自会话，客户端指定会被
/// `deny_unknown_fields` 拒绝。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewFilter {
    pub name: String,
    pub field: FilterField,
    pub op: FilterOp,
    pub value: String,
    pub action: FilterAction,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub header_name: Option<String>,
    #[serde(default)]
    pub case_sensitive: Option<bool>,
    #[serde(default)]
    pub priority: Option<u16>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilterPatch {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub priority: Option<u16>,
    #[serde(default)]
    pub field: Option<FilterField>,
    #[serde(default, deserialize_with = "double_option")]
    pub header_name: Option<Option<String>>,
    #[serde(default)]
    pub case_sensitive: Option<bool>,
    #[serde(default)]
    pub op: Option<FilterOp>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub action: Option<FilterAction>,
    #[serde(default, deserialize_with = "double_option")]
    pub target: Option<Option<String>>,
}

impl FilterPatch {
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.enabled.is_none()
            && self.priority.is_none()
            && self.field.is_none()
            && self.header_name.is_none()
            && self.case_sensitive.is_none()
            && self.op.is_none()
            && self.value.is_none()
            && self.action.is_none()
            && self.target.is_none()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FilterQuery {
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

pub const FILTER_PRIORITY_MAX: u16 = 1000;
/// 规则名最大字符数。
pub const FILTER_NAME_MAX: usize = 64;
/// `header_name` 最大字节数。
pub const FILTER_HEADER_NAME_MAX: usize = 64;

/// 可写字段的归一化视图：`NewFilter` 与 `Filter + FilterPatch` 合并后都用它校验。
///
/// 这样 web handler 与 admin 实现共用**同一套**合并/校验逻辑：PATCH 先合并再整体
/// 校验，避免出现"改了 action 但漏给 target"或"改成 header 但漏给头名"的中间态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterDraft {
    pub name: String,
    pub field: FilterField,
    pub header_name: Option<String>,
    pub op: FilterOp,
    pub value: String,
    pub action: FilterAction,
    pub target: Option<String>,
    pub priority: u16,
    pub enabled: bool,
    pub case_sensitive: bool,
}

impl From<&NewFilter> for FilterDraft {
    fn from(req: &NewFilter) -> Self {
        Self {
            name: req.name.clone(),
            field: req.field,
            header_name: normalize_header_name(req.field, req.header_name.clone()),
            op: req.op,
            value: req.value.clone(),
            action: req.action,
            target: normalize_target(req.action, req.target.clone()),
            priority: req.priority.unwrap_or(100),
            enabled: req.enabled.unwrap_or(true),
            case_sensitive: req.case_sensitive.unwrap_or(false),
        }
    }
}

impl From<&Filter> for FilterDraft {
    fn from(filter: &Filter) -> Self {
        Self {
            name: filter.name.clone(),
            field: filter.field,
            header_name: filter.header_name.clone(),
            op: filter.op,
            value: filter.value.clone(),
            action: filter.action,
            target: filter.target.clone(),
            priority: filter.priority,
            enabled: filter.enabled,
            case_sensitive: filter.case_sensitive,
        }
    }
}

impl FilterDraft {
    /// 合入 PATCH（PATCH 语义：字段缺失 = 保持原值；显式 `null` = 清空）。
    pub fn apply(&mut self, patch: &FilterPatch) {
        if let Some(name) = &patch.name {
            self.name = name.clone();
        }
        if let Some(field) = patch.field {
            self.field = field;
            if !field.uses_header_name() {
                self.header_name = None;
            }
        }
        if let Some(header_name) = &patch.header_name {
            self.header_name = normalize_header_name(self.field, header_name.clone());
        }
        if let Some(op) = patch.op {
            self.op = op;
        }
        if let Some(value) = &patch.value {
            self.value = value.clone();
        }
        if let Some(action) = patch.action {
            self.action = action;
        }
        if let Some(target) = &patch.target {
            self.target = normalize_target(self.action, target.clone());
        } else if !self.action.accepts_target() {
            // 动作改成 discard/mark-read/keep 时，旧 target 必须清掉，否则投递引擎
            // 会把整条规则当坏规则跳过。
            self.target = None;
        }
        if let Some(priority) = patch.priority {
            self.priority = priority;
        }
        if let Some(enabled) = patch.enabled {
            self.enabled = enabled;
        }
        if let Some(case_sensitive) = patch.case_sensitive {
            self.case_sensitive = case_sensitive;
        }
    }

    /// 整体校验（会顺带 trim name 并归一化 target/header_name）。
    pub fn validate(&mut self) -> Result<(), ValidationError> {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() || self.name.chars().count() > FILTER_NAME_MAX {
            return Err(ValidationError::new(
                "name",
                format!("长度必须在 1..={FILTER_NAME_MAX} 字符"),
            ));
        }
        if self.value.is_empty() || self.value.len() > FILTER_VALUE_MAX {
            return Err(ValidationError::new(
                "value",
                format!("长度必须在 1..={FILTER_VALUE_MAX} 字节"),
            ));
        }
        if self.value.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ValidationError::new("value", "不能包含控制字符"));
        }
        if self.field.is_numeric() {
            if !self.op.is_numeric() {
                return Err(ValidationError::new("op", "size 字段只支持 gt/lt 比较"));
            }
            if self.value.trim().parse::<u64>().is_err() {
                return Err(ValidationError::new(
                    "value",
                    "size 字段的匹配值必须是整数（字节数）",
                ));
            }
        } else if self.op.is_numeric() {
            return Err(ValidationError::new("op", "gt/lt 只用于 size 字段"));
        }
        if self.field.uses_header_name() {
            let header = self.header_name.as_deref().unwrap_or_default();
            if header.is_empty() {
                return Err(ValidationError::new(
                    "header_name",
                    "field=header 时必须指定 header_name",
                ));
            }
            validate_header_name(header)?;
        } else {
            self.header_name = None;
        }
        if self.action.requires_target() {
            let target = self.target.as_deref().unwrap_or_default();
            if target.is_empty() {
                return Err(ValidationError::new(
                    "target",
                    "move/copy/tag/forward/redirect 动作必须指定 target",
                ));
            }
            if target.len() > FILTER_TARGET_MAX {
                return Err(ValidationError::new(
                    "target",
                    format!("长度不能超过 {FILTER_TARGET_MAX} 字节"),
                ));
            }
            if target.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(ValidationError::new("target", "不能包含控制字符"));
            }
        } else {
            self.target = None;
        }
        if self.priority > FILTER_PRIORITY_MAX {
            return Err(ValidationError::new(
                "priority",
                format!("不能超过 {FILTER_PRIORITY_MAX}"),
            ));
        }
        Ok(())
    }

    /// 转成 admin trait 的 `NewFilter`（web 层校验后调用）。
    pub fn into_new_filter(self) -> NewFilter {
        NewFilter {
            name: self.name,
            field: self.field,
            op: self.op,
            value: self.value,
            action: self.action,
            target: self.target,
            header_name: self.header_name,
            case_sensitive: Some(self.case_sensitive),
            priority: Some(self.priority),
            enabled: Some(self.enabled),
        }
    }

    /// 转成全量 `FilterPatch`（web 层 PATCH 合并校验后调用）。
    pub fn into_patch(self) -> FilterPatch {
        FilterPatch {
            name: Some(self.name),
            enabled: Some(self.enabled),
            priority: Some(self.priority),
            field: Some(self.field),
            header_name: Some(self.header_name),
            case_sensitive: Some(self.case_sensitive),
            op: Some(self.op),
            value: Some(self.value),
            action: Some(self.action),
            target: Some(self.target),
        }
    }
}

/// 只有 `field=header` 才保留头名；其余字段的头名归一化为 `None`。
fn normalize_header_name(field: FilterField, raw: Option<String>) -> Option<String> {
    if !field.uses_header_name() {
        return None;
    }
    let name = raw?.trim().to_string();
    if name.is_empty() { None } else { Some(name) }
}

/// 只有需要 target 的动作才保留 target；`discard/mark-read/keep` 一律清空。
fn normalize_target(action: FilterAction, raw: Option<String>) -> Option<String> {
    if !action.accepts_target() {
        return None;
    }
    let target = raw?.trim().to_string();
    if target.is_empty() {
        None
    } else {
        Some(target)
    }
}

/// 头名：1..=64 字节的可见 ASCII，且不能含 `:`（`header:<name>` 的分隔符）。
fn validate_header_name(name: &str) -> Result<(), ValidationError> {
    if name.is_empty() || name.len() > FILTER_HEADER_NAME_MAX {
        return Err(ValidationError::new(
            "header_name",
            format!("长度必须在 1..={FILTER_HEADER_NAME_MAX} 字节"),
        ));
    }
    if name
        .bytes()
        .any(|b| !(0x21..=0x7e).contains(&b) || b == b':')
    {
        return Err(ValidationError::new(
            "header_name",
            "只允许可见 ASCII 字符且不能包含冒号",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_filter() -> NewFilter {
        NewFilter {
            name: "拦截 spam".to_string(),
            field: FilterField::Subject,
            op: FilterOp::Contains,
            value: "spam".to_string(),
            action: FilterAction::Move,
            target: Some("Junk".to_string()),
            header_name: None,
            case_sensitive: None,
            priority: Some(10),
            enabled: None,
        }
    }

    fn draft() -> FilterDraft {
        let mut draft = FilterDraft::from(&new_filter());
        draft.action = FilterAction::Discard;
        draft.target = None;
        draft
    }

    #[test]
    fn filter_validation() {
        let mut base = draft();
        assert!(base.validate().is_ok(), "discard 无 target 合法");

        let mut bad = draft();
        bad.name = String::new();
        assert!(bad.validate().is_err());

        let mut bad = draft();
        bad.value = String::new();
        assert!(bad.validate().is_err());

        let mut bad = draft();
        bad.action = FilterAction::Move;
        assert!(bad.validate().is_err(), "move 缺 target 必须拒绝");

        let mut good = draft();
        good.action = FilterAction::Move;
        good.target = Some("Junk".to_string());
        assert!(good.validate().is_ok());

        let mut bad = draft();
        bad.value = "a\nb".to_string();
        assert!(bad.validate().is_err());

        let mut bad = draft();
        bad.priority = FILTER_PRIORITY_MAX + 1;
        assert!(bad.validate().is_err());

        let mut trimmed = draft();
        trimmed.name = "  x  ".to_string();
        trimmed.validate().unwrap();
        assert_eq!(trimmed.name, "x");
    }

    #[test]
    fn header_rules() {
        let mut header = draft();
        header.field = FilterField::Header;
        assert!(
            header.validate().is_err(),
            "field=header 没有 header_name 必须拒绝"
        );

        header.header_name = Some("X-Spam".to_string());
        assert!(header.validate().is_ok());
        assert_eq!(header.header_name.as_deref(), Some("X-Spam"));

        for bad in ["Bad:Name", "空格 名称", "换行\n名", ""] {
            let mut draft = draft();
            draft.field = FilterField::Header;
            draft.header_name = Some(bad.to_string());
            assert!(draft.validate().is_err(), "{bad:?} 应被拒绝");
        }

        let mut long = draft();
        long.field = FilterField::Header;
        long.header_name = Some("X".repeat(FILTER_HEADER_NAME_MAX + 1));
        assert!(long.validate().is_err());

        // 非 header 字段附带的头名会被静默清空。
        let mut subject = draft();
        subject.header_name = Some("X-Spam".to_string());
        subject.validate().unwrap();
        assert_eq!(subject.header_name, None);
    }

    #[test]
    fn action_target_rules() {
        for action in [
            FilterAction::Move,
            FilterAction::Copy,
            FilterAction::Tag,
            FilterAction::Forward,
            FilterAction::Redirect,
        ] {
            let mut draft = draft();
            draft.action = action;
            assert!(draft.validate().is_err(), "{action:?} 缺 target 必须拒绝");
            draft.target = Some("Junk".to_string());
            assert!(draft.validate().is_ok(), "{action:?} 带 target 合法");
        }
        for action in [
            FilterAction::Discard,
            FilterAction::MarkRead,
            FilterAction::Keep,
        ] {
            let mut draft = draft();
            draft.action = action;
            draft.target = Some("Junk".to_string());
            assert!(draft.validate().is_ok());
            assert_eq!(draft.target, None, "{action:?} 的 target 必须被清空");
        }
    }

    #[test]
    fn size_field_rules() {
        let mut size = draft();
        size.field = FilterField::Size;
        size.op = FilterOp::Gt;
        size.value = "1024".to_string();
        assert!(size.validate().is_ok());

        let mut wrong_op = draft();
        wrong_op.field = FilterField::Size;
        wrong_op.value = "1024".to_string();
        assert!(wrong_op.validate().is_err(), "size 只支持 gt/lt");

        let mut not_number = draft();
        not_number.field = FilterField::Size;
        not_number.op = FilterOp::Gt;
        not_number.value = "many".to_string();
        assert!(not_number.validate().is_err());

        let mut text_gt = draft();
        text_gt.op = FilterOp::Gt;
        text_gt.value = "10".to_string();
        assert!(text_gt.validate().is_err(), "文本字段不支持 gt");
    }

    #[test]
    fn patch_merge_tracks_header_and_target() {
        let mut draft = FilterDraft::from(&new_filter());
        assert_eq!(draft.target.as_deref(), Some("Junk"));

        let patch = FilterPatch {
            action: Some(FilterAction::Discard),
            ..FilterPatch::default()
        };
        draft.apply(&patch);
        assert_eq!(draft.target, None, "改成 discard 必须清掉 target");

        let mut header_patch = FilterPatch {
            field: Some(FilterField::Header),
            ..FilterPatch::default()
        };
        draft.apply(&header_patch);
        assert!(draft.validate().is_err(), "切到 header 缺头名必须拒绝");

        header_patch.header_name = Some(Some(" X-Spam ".to_string()));
        draft.apply(&header_patch);
        draft.validate().unwrap();
        assert_eq!(draft.header_name.as_deref(), Some("X-Spam"));

        let back = FilterPatch {
            field: Some(FilterField::Subject),
            ..FilterPatch::default()
        };
        draft.apply(&back);
        draft.validate().unwrap();
        assert_eq!(draft.header_name, None, "离开 header 字段必须清掉头名");
    }

    #[test]
    fn superset_enums_and_new_fields_deserialize() {
        let req: NewFilter = serde_json::from_str(
            r#"{"name":"h","field":"header","op":"contains","value":"yes",
                "action":"mark-read","header_name":"X-Spam","case_sensitive":true}"#,
        )
        .unwrap();
        assert_eq!(req.field, FilterField::Header);
        assert_eq!(req.action, FilterAction::MarkRead);
        assert_eq!(req.header_name.as_deref(), Some("X-Spam"));
        assert_eq!(req.case_sensitive, Some(true));

        let field: FilterField = serde_json::from_str(r#""attachment-name""#).unwrap();
        assert_eq!(field, FilterField::AttachmentName);
        let action: FilterAction = serde_json::from_str(r#""redirect""#).unwrap();
        assert_eq!(action, FilterAction::Redirect);

        // 客户端不能自带 user 归属。
        let spoofed = serde_json::from_str::<NewFilter>(
            r#"{"name":"x","field":"subject","op":"contains","value":"y",
                "action":"discard","user":"bob"}"#,
        );
        assert!(spoofed.is_err(), "NewFilter 必须拒绝客户端指定 user");
    }

    #[test]
    fn patch_tristate_header_name() {
        let patch: FilterPatch = serde_json::from_str(r#"{"header_name":null}"#).unwrap();
        assert_eq!(patch.header_name, Some(None));
        let patch: FilterPatch = serde_json::from_str(r#"{"header_name":"X-Spam"}"#).unwrap();
        assert_eq!(patch.header_name, Some(Some("X-Spam".to_string())));
        assert!(!patch.is_empty());
        assert!(FilterPatch::default().is_empty());
    }
}
