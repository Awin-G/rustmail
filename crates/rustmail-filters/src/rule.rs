//! 规则模型：`Rule` / `Condition` / `Action`，以及与 `web-api.md` §9 的字段映射。
//!
//! 内部模型是 web 层 `Filter` 的**超集**（多出 `body`、`attachment-name` 两个匹配字段、
//! `suffix` / `matches-glob` 两个操作符、`copy` / `mark-read` / `add-flag` / `redirect`
//! / `keep` 五个动作），管理库里的 4 种动作（`move` / `tag` / `discard` / `forward`）通过
//! [`Action::from_admin`] 映射进来，见 `crate::store::RuleRow::into_rule`。
//!
//! # 校验闸门（全部在编译期做，坏规则跳过而不是让投递失败）
//!
//! - 值/模式长度：文本操作 ≤ [`MAX_VALUE_BYTES`]，`regex` / `matches-glob` 模式
//!   ≤ [`MAX_PATTERN_BYTES`]（防 ReDoS 的第一道闸门，第二道见 `engine::Limits`）；
//! - 字段与操作符必须相容：`size` 只接受数值比较；`body` 不接受 glob；
//! - 动作的 target 必须存在并合法：邮箱名、IMAP flag、转发地址分别校验。
//!
//! 所有长度上限按**字节**计（与 `web-api.md` §1.2「ID ≤64 字节」一致）。

use std::fmt;

/// `priority` 上限（`web-api.md` §9：0..=1000，数值小的先执行）。
pub const MAX_PRIORITY: u16 = 1000;
/// 文本类匹配值的字节上限（`web-api.md` §9：1..=512）。
pub const MAX_VALUE_BYTES: usize = 512;
/// 正则 / glob 模式的字节上限（硬约束：≤1024）。
pub const MAX_PATTERN_BYTES: usize = 1024;
/// 动作 target（邮箱名 / 地址）的字节上限（`web-api.md` §9：≤256）。
pub const MAX_TARGET_BYTES: usize = 256;
/// 规则 ID 的字节上限（不透明 ID：≤64 字节）。
pub const MAX_ID_BYTES: usize = 64;
/// 规则归属用户的字节上限。
pub const MAX_USER_BYTES: usize = 64;
/// 规则名的字符上限（`web-api.md` §9：1..=64 字符）。
pub const MAX_NAME_CHARS: usize = 64;
/// `header:<name>` 中头名的字节上限。
pub const MAX_HEADER_NAME_BYTES: usize = 64;
/// flag 名（含 keyword）的字节上限，与 `rustmail-store::MAX_KEYWORD_LEN` 一致。
pub const MAX_FLAG_BYTES: usize = 64;
/// 转发地址的字节上限（`RFC 5321 §4.5.3.1.3` 路径上限 256，取 254）。
pub const MAX_ADDRESS_BYTES: usize = 254;

/// 规则校验错误。全部是**可跳过**的规则级错误，不会让投递失败。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    /// 规则 ID 非法（空、超长或含控制字符）。
    #[error("规则 ID 非法：{0}")]
    InvalidId(String),
    /// 规则归属用户非法。
    #[error("规则归属用户非法：{0}")]
    InvalidUser(String),
    /// 规则名非法（空、超长）。
    #[error("规则名非法：{0}")]
    InvalidName(String),
    /// priority 超出 0..=1000。
    #[error("priority 超出 0..=1000：{0}")]
    InvalidPriority(u16),
    /// 未知匹配字段。
    #[error("未知匹配字段：{0}")]
    UnknownField(String),
    /// `header:` 后缺少合法头名。
    #[error("header 字段缺少合法头名：{0}")]
    InvalidHeaderName(String),
    /// 未知操作符。
    #[error("未知操作符：{0}")]
    UnknownOp(String),
    /// 匹配值为空。
    #[error("匹配值不能为空")]
    EmptyValue,
    /// 匹配值超长。
    #[error("匹配值 {len} 字节超过上限 {limit} 字节")]
    ValueTooLong {
        /// 实际长度。
        len: usize,
        /// 上限。
        limit: usize,
    },
    /// 匹配值含控制字符（外部输入不可信）。
    #[error("匹配值含控制字符")]
    ControlCharacter,
    /// 操作符与字段不相容。
    #[error("操作符 {op} 不支持字段 {field}")]
    OpFieldMismatch {
        /// 操作符名。
        op: &'static str,
        /// 字段名。
        field: String,
    },
    /// `size` 字段的值不是整数。
    #[error("size 字段的匹配值不是整数：{0}")]
    InvalidSize(String),
    /// 未知动作。
    #[error("未知动作：{0}")]
    UnknownAction(String),
    /// 未知大小写策略。
    #[error("未知大小写策略：{0}")]
    UnknownCase(String),
    /// 动作缺少 target。
    #[error("动作 {0} 必须带 target")]
    MissingTarget(&'static str),
    /// 动作不接受 target。
    #[error("动作 {0} 不接受 target")]
    UnexpectedTarget(&'static str),
    /// target 为空或超长。
    #[error("动作 target 非法：{0}")]
    InvalidTarget(String),
    /// 邮箱名非法。
    #[error("邮箱名非法：{0}")]
    InvalidMailbox(String),
    /// IMAP flag / keyword 非法。
    #[error("flag 非法：{0}")]
    InvalidFlag(String),
    /// 转发地址非法。
    #[error("转发地址非法：{0}")]
    InvalidAddress(String),
}

/// 规则作用域。
///
/// - [`RuleScope::Global`]：管理员定义的全局规则，对**所有账号**生效，用户不可见/不可禁用；
/// - [`RuleScope::User`]：普通用户规则，只对 `Rule::user` 指定的账号生效（默认）。
///
/// 枚举顺序决定执行顺序：`Global` 排在 `User` 之前（见
/// [`crate::engine::Engine::compile`]），即"全局规则先执行，然后用户规则"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum RuleScope {
    /// 全局规则（管理员维护，所有账号生效）。
    Global,
    /// 用户规则（默认；按会话身份隔离）。
    #[default]
    User,
}

impl RuleScope {
    /// 字符串形式（管理库 `filters.scope` 列的取值：`global` / `user`）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::User => "user",
        }
    }

    /// 解析；未知值返回 `None`（由调用方决定按坏规则跳过还是回退 `user`）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "global" => Some(Self::Global),
            "user" => Some(Self::User),
            _ => None,
        }
    }

    /// 是否全局规则。
    pub fn is_global(self) -> bool {
        matches!(self, Self::Global)
    }
}

impl fmt::Display for RuleScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 大小写策略（默认**不敏感**，可按规则显式改为敏感）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CaseSensitivity {
    /// 不区分大小写（默认）。文本字段按 Unicode 小写折叠；`body` 流式匹配只折叠 ASCII。
    #[default]
    Insensitive,
    /// 区分大小写。
    Sensitive,
}

impl CaseSensitivity {
    /// 是否不敏感。
    pub fn is_insensitive(self) -> bool {
        matches!(self, Self::Insensitive)
    }

    /// 字符串形式（`insensitive` / `sensitive`）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Insensitive => "insensitive",
            Self::Sensitive => "sensitive",
        }
    }

    /// 解析大小写策略；未知值返回 `None`（由调用方决定是否算坏规则）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "insensitive" | "ignore-case" | "i" => Some(Self::Insensitive),
            "sensitive" | "case-sensitive" | "s" => Some(Self::Sensitive),
            _ => None,
        }
    }
}

/// 匹配字段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field {
    /// `From:`（信封或头部，由投递管线填 [`crate::message::MessageContext`]）。
    From,
    /// `To:`。
    To,
    /// `Subject:`。
    Subject,
    /// 任意头（`header:<name>`，头名大小写不敏感）。
    Header(String),
    /// 正文（流式扫描，不整封读入内存）。
    Body,
    /// 邮件字节数（数值比较）。
    Size,
    /// 附件名（由 MIME 解析方提供）。
    AttachmentName,
}

impl Field {
    /// 解析字段字符串。
    ///
    /// - `from` / `to` / `subject` / `body` / `size`；
    /// - `attachment-name`（也接受 `attachment_name`）；
    /// - `header:<name>`（必须带头名；管理库 schema 只有 `header` 无头名，是已知缺口）。
    pub fn parse(raw: &str) -> Result<Self, RuleError> {
        let raw = raw.trim();
        let lowered = raw.to_ascii_lowercase();
        match lowered.as_str() {
            "from" => Ok(Self::From),
            "to" => Ok(Self::To),
            "subject" => Ok(Self::Subject),
            "body" => Ok(Self::Body),
            "size" => Ok(Self::Size),
            "attachment-name" | "attachment_name" | "attachment" => Ok(Self::AttachmentName),
            _ => {
                if let Some(name) = lowered.strip_prefix("header:") {
                    let name = name.trim();
                    validate_header_name(name)?;
                    Ok(Self::Header(name.to_string()))
                } else if lowered == "header" {
                    Err(RuleError::InvalidHeaderName(String::new()))
                } else {
                    Err(RuleError::UnknownField(raw.to_string()))
                }
            }
        }
    }

    /// 字段类别名（与 `web-api.md` §9 的 `field` 枚举一致；`header:<name>` 返回 `header`）。
    pub fn kind(&self) -> &'static str {
        match self {
            Self::From => "from",
            Self::To => "to",
            Self::Subject => "subject",
            Self::Header(_) => "header",
            Self::Body => "body",
            Self::Size => "size",
            Self::AttachmentName => "attachment-name",
        }
    }

    /// 是否 `body` 字段（需要流式扫描）。
    pub fn is_body(&self) -> bool {
        matches!(self, Self::Body)
    }

    /// 是否数值字段（只接受 `gt` / `lt` / `ge` / `le` / `equals`）。
    pub fn is_numeric(&self) -> bool {
        matches!(self, Self::Size)
    }

    /// 字段名（`header` 带具体头名，用于日志）。
    pub fn describe(&self) -> String {
        match self {
            Self::Header(name) => format!("header:{name}"),
            other => other.kind().to_string(),
        }
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}

/// 操作符。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// 包含子串。
    Contains,
    /// 完全相等。
    Equals,
    /// 前缀（`web-api.md` 的 `starts_with`）。
    Prefix,
    /// 后缀。
    Suffix,
    /// 正则（编译期限制长度/体积，见 [`MAX_PATTERN_BYTES`]）。
    Regex,
    /// glob（`*` / `?`，`\` 转义）。
    MatchesGlob,
    /// 数值大于。
    Gt,
    /// 数值小于。
    Lt,
    /// 数值大于等于。
    Ge,
    /// 数值小于等于。
    Le,
}

impl Op {
    /// 解析操作符，接受 `web-api.md` 的别名：`starts_with` → `prefix`。
    pub fn parse(raw: &str) -> Result<Self, RuleError> {
        let raw = raw.trim();
        match raw.to_ascii_lowercase().as_str() {
            "contains" => Ok(Self::Contains),
            "equals" | "eq" => Ok(Self::Equals),
            "prefix" | "starts_with" | "starts-with" | "startswith" => Ok(Self::Prefix),
            "suffix" | "ends_with" | "ends-with" | "endswith" => Ok(Self::Suffix),
            "regex" | "matches-regex" => Ok(Self::Regex),
            "matches-glob" | "matches_glob" | "glob" => Ok(Self::MatchesGlob),
            "gt" | ">" => Ok(Self::Gt),
            "lt" | "<" => Ok(Self::Lt),
            "ge" | ">=" => Ok(Self::Ge),
            "le" | "<=" => Ok(Self::Le),
            _ => Err(RuleError::UnknownOp(raw.to_string())),
        }
    }

    /// 规范名（写回管理库/日志用）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Contains => "contains",
            Self::Equals => "equals",
            Self::Prefix => "prefix",
            Self::Suffix => "suffix",
            Self::Regex => "regex",
            Self::MatchesGlob => "matches-glob",
            Self::Gt => "gt",
            Self::Lt => "lt",
            Self::Ge => "ge",
            Self::Le => "le",
        }
    }

    /// 是否数值比较操作符。
    pub fn is_numeric(self) -> bool {
        matches!(self, Self::Gt | Self::Lt | Self::Ge | Self::Le)
    }

    /// 是否模式类操作符（受 [`MAX_PATTERN_BYTES`] 约束）。
    pub fn is_pattern(self) -> bool {
        matches!(self, Self::Regex | Self::MatchesGlob)
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 动作类别（用于字符串映射与审计；参数在 [`Action`] 里）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    /// 移动到邮箱。
    Move,
    /// 复制到邮箱。
    Copy,
    /// 标记已读（`\Seen`）。
    MarkRead,
    /// 加 flag / keyword（`add-flag:<flag>`）。
    AddFlag,
    /// 丢弃（终止后续规则，不落 INBOX）。
    Discard,
    /// 转发（保留本地投递，终止与否见 [`Action::is_terminal`]）。
    Forward,
    /// 重定向（终止后续规则，不改写信体）。
    Redirect,
    /// 显式保留（记录动作，不终止）。
    Keep,
}

impl ActionKind {
    /// 解析动作种类名。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "move" => Some(Self::Move),
            "copy" => Some(Self::Copy),
            "mark-read" | "markread" | "seen" => Some(Self::MarkRead),
            "add-flag" | "addflag" | "tag" => Some(Self::AddFlag),
            "discard" | "drop" => Some(Self::Discard),
            "forward" => Some(Self::Forward),
            "redirect" => Some(Self::Redirect),
            "keep" => Some(Self::Keep),
            _ => None,
        }
    }

    /// 规范名。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Move => "move",
            Self::Copy => "copy",
            Self::MarkRead => "mark-read",
            Self::AddFlag => "add-flag",
            Self::Discard => "discard",
            Self::Forward => "forward",
            Self::Redirect => "redirect",
            Self::Keep => "keep",
        }
    }
}

impl fmt::Display for ActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 匹配动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// 移动到指定邮箱（Maildir++ 名，如 `Junk` 或 `.Junk` 由 store 规范化）。
    Move(String),
    /// 复制到指定邮箱（源邮件保留）。
    Copy(String),
    /// 标记 `\Seen`。
    MarkRead,
    /// 加系统 flag（`\Flagged` 等）或自定义 keyword（`$Junk`）。
    AddFlag(String),
    /// 丢弃。
    Discard,
    /// 转发（保留本地投递）。
    Forward(String),
    /// 重定向。
    Redirect(String),
    /// 显式保留。
    Keep,
}

impl Action {
    /// 解析 `action` / `add-flag:<flag>` / `move:<mailbox>` 这类字符串形式。
    pub fn parse(raw: &str) -> Result<Self, RuleError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(RuleError::UnknownAction(String::new()));
        }
        let (kind_raw, target) = match raw.split_once(':') {
            Some((kind, target)) => (kind, Some(target.trim())),
            None => (raw, None),
        };
        let kind =
            ActionKind::parse(kind_raw).ok_or_else(|| RuleError::UnknownAction(raw.to_string()))?;
        match (kind, target) {
            (ActionKind::Move, Some(target)) => Ok(Self::Move(target.to_string())),
            (ActionKind::Copy, Some(target)) => Ok(Self::Copy(target.to_string())),
            (ActionKind::AddFlag, Some(target)) => Ok(Self::AddFlag(target.to_string())),
            (ActionKind::Forward, Some(target)) => Ok(Self::Forward(target.to_string())),
            (ActionKind::Redirect, Some(target)) => Ok(Self::Redirect(target.to_string())),
            (ActionKind::Move, None) => Err(RuleError::MissingTarget("move")),
            (ActionKind::Copy, None) => Err(RuleError::MissingTarget("copy")),
            (ActionKind::AddFlag, None) => Err(RuleError::MissingTarget("add-flag")),
            (ActionKind::Forward, None) => Err(RuleError::MissingTarget("forward")),
            (ActionKind::Redirect, None) => Err(RuleError::MissingTarget("redirect")),
            (ActionKind::MarkRead, Some(_)) => Err(RuleError::UnexpectedTarget("mark-read")),
            (ActionKind::Discard, Some(_)) => Err(RuleError::UnexpectedTarget("discard")),
            (ActionKind::Keep, Some(_)) => Err(RuleError::UnexpectedTarget("keep")),
            (ActionKind::MarkRead, None) => Ok(Self::MarkRead),
            (ActionKind::Discard, None) => Ok(Self::Discard),
            (ActionKind::Keep, None) => Ok(Self::Keep),
        }
    }

    /// 动作种类。
    pub fn kind(&self) -> ActionKind {
        match self {
            Self::Move(_) => ActionKind::Move,
            Self::Copy(_) => ActionKind::Copy,
            Self::MarkRead => ActionKind::MarkRead,
            Self::AddFlag(_) => ActionKind::AddFlag,
            Self::Discard => ActionKind::Discard,
            Self::Forward(_) => ActionKind::Forward,
            Self::Redirect(_) => ActionKind::Redirect,
            Self::Keep => ActionKind::Keep,
        }
    }

    /// 动作参数（邮箱名 / flag / 地址）。
    pub fn target(&self) -> Option<&str> {
        match self {
            Self::Move(target)
            | Self::Copy(target)
            | Self::AddFlag(target)
            | Self::Forward(target)
            | Self::Redirect(target) => Some(target),
            Self::MarkRead | Self::Discard | Self::Keep => None,
        }
    }

    /// 是否终止后续规则：`discard` 与 `redirect`。
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Discard | Self::Redirect(_))
    }

    /// 是否产生外部投递目标（`forward` / `redirect`）。
    pub fn is_forwarding(&self) -> bool {
        matches!(self, Self::Forward(_) | Self::Redirect(_))
    }

    /// 从管理库的 4 种动作（`move` / `tag` / `discard` / `forward`）映射。
    pub fn from_admin(kind: &str, target: Option<&str>) -> Result<Self, RuleError> {
        let kind = kind.trim();
        let target = target.map(str::trim).filter(|value| !value.is_empty());
        // 扩展行（`copy:Billing` / `redirect:a@b`）把完整动作写在 kind 列里。
        if kind.contains(':') {
            return Self::parse(kind);
        }
        let kind =
            ActionKind::parse(kind).ok_or_else(|| RuleError::UnknownAction(kind.to_string()))?;
        match (kind, target) {
            (ActionKind::Move, Some(target)) => Ok(Self::Move(target.to_string())),
            (ActionKind::AddFlag, Some(target)) => Ok(Self::AddFlag(target.to_string())),
            (ActionKind::Forward, Some(target)) => Ok(Self::Forward(target.to_string())),
            (ActionKind::Move, None) => Err(RuleError::MissingTarget("move")),
            (ActionKind::AddFlag, None) => Err(RuleError::MissingTarget("tag")),
            (ActionKind::Forward, None) => Err(RuleError::MissingTarget("forward")),
            (_, Some(target)) => Ok(Self::parse(&format!("{}:{target}", kind.as_str()))?),
            (_, None) => Ok(Self::parse(kind.as_str())?),
        }
    }

    /// 校验动作参数（邮箱名 / flag / 地址）。
    pub fn validate(&self) -> Result<(), RuleError> {
        match self {
            Self::Move(mailbox) | Self::Copy(mailbox) => validate_mailbox(mailbox),
            Self::AddFlag(flag) => validate_flag(flag),
            Self::Forward(address) | Self::Redirect(address) => validate_address(address),
            Self::MarkRead | Self::Discard | Self::Keep => Ok(()),
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.target() {
            Some(target) => write!(f, "{}:{target}", self.kind()),
            None => f.write_str(self.kind().as_str()),
        }
    }
}

/// 匹配条件（`match{field, op, value}` 的展开）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    /// 匹配字段。
    pub field: Field,
    /// 操作符。
    pub op: Op,
    /// 匹配值。
    pub value: String,
    /// 大小写策略。
    pub case: CaseSensitivity,
}

impl Condition {
    /// 默认大小写不敏感的条件。
    pub fn new(field: Field, op: Op, value: impl Into<String>) -> Self {
        Self {
            field,
            op,
            value: value.into(),
            case: CaseSensitivity::default(),
        }
    }

    /// 指定大小写策略（builder）。
    pub fn with_case(mut self, case: CaseSensitivity) -> Self {
        self.case = case;
        self
    }

    /// 校验字段/操作符/值的相容性与上限。
    pub fn validate(&self) -> Result<(), RuleError> {
        let value = self.value.as_str();
        if value.is_empty() {
            return Err(RuleError::EmptyValue);
        }
        let limit = if self.op.is_pattern() {
            MAX_PATTERN_BYTES
        } else {
            MAX_VALUE_BYTES
        };
        if value.len() > limit {
            return Err(RuleError::ValueTooLong {
                len: value.len(),
                limit,
            });
        }
        if value.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(RuleError::ControlCharacter);
        }
        if let Field::Header(name) = &self.field {
            validate_header_name(name)?;
        }
        self.validate_field_op()
    }

    fn validate_field_op(&self) -> Result<(), RuleError> {
        let mismatch = || RuleError::OpFieldMismatch {
            op: self.op.as_str(),
            field: self.field.describe(),
        };
        if self.field.is_numeric() {
            if !self.op.is_numeric() && self.op != Op::Equals {
                return Err(mismatch());
            }
            self.value
                .trim()
                .parse::<u64>()
                .map_err(|_| RuleError::InvalidSize(self.value.trim().to_string()))?;
            return Ok(());
        }
        if self.op.is_numeric() {
            return Err(mismatch());
        }
        if self.field.is_body() && self.op == Op::MatchesGlob {
            return Err(mismatch());
        }
        Ok(())
    }

    /// 数值目标值（仅 `size` 字段使用；已通过 [`Self::validate`]）。
    pub fn size_value(&self) -> Option<u64> {
        self.value.trim().parse().ok()
    }
}

/// 一条过滤器规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// 规则 ID（`f_xxx`，≤64 字节）。
    pub id: String,
    /// 归属用户（引擎按用户加载，避免串号；全局规则为空串）。
    pub user: String,
    /// 作用域：全局规则对所有账号生效，用户规则按 `user` 隔离。
    pub scope: RuleScope,
    /// 规则名（`web-api.md` §9：1..=64 字符）。
    pub name: String,
    /// 优先级：0..=1000，小的先执行。
    pub priority: u16,
    /// 是否启用（禁用的规则不编译）。
    pub enabled: bool,
    /// 匹配条件。
    pub condition: Condition,
    /// 命中动作。
    pub action: Action,
}

impl Rule {
    /// 用最小字段构造（`enabled = true`，`name` 缺省为 `id`，作用域 `user`）。
    pub fn new(
        id: impl Into<String>,
        user: impl Into<String>,
        priority: u16,
        condition: Condition,
        action: Action,
    ) -> Self {
        let id = id.into();
        Self {
            name: id.clone(),
            id,
            user: user.into(),
            scope: RuleScope::User,
            priority,
            enabled: true,
            condition,
            action,
        }
    }

    /// 构造**全局规则**（对所有账号生效，`user` 为空串）。
    pub fn global(
        id: impl Into<String>,
        priority: u16,
        condition: Condition,
        action: Action,
    ) -> Self {
        Self::new(id, String::new(), priority, condition, action).with_scope(RuleScope::Global)
    }

    /// 设置作用域（builder）。
    pub fn with_scope(mut self, scope: RuleScope) -> Self {
        self.scope = scope;
        self
    }

    /// 是否全局规则。
    pub fn is_global(&self) -> bool {
        self.scope.is_global()
    }

    /// 设置规则名（builder）。
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// 设置启用状态（builder）。
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// 整体校验（ID / 用户 / 名称 / 优先级 / 条件 / 动作）。
    ///
    /// 全局规则不校验 `user`（它不归属任何账号，映射期固定为空串）。
    pub fn validate(&self) -> Result<(), RuleError> {
        validate_id(&self.id)?;
        if self.scope == RuleScope::User {
            validate_user(&self.user)?;
        }
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
            return Err(RuleError::InvalidName(self.name.clone()));
        }
        if name.chars().any(|ch| ch.is_control()) {
            return Err(RuleError::InvalidName(self.name.clone()));
        }
        if self.priority > MAX_PRIORITY {
            return Err(RuleError::InvalidPriority(self.priority));
        }
        self.condition.validate()?;
        self.action.validate()
    }
}

fn validate_id(id: &str) -> Result<(), RuleError> {
    if id.is_empty() || id.len() > MAX_ID_BYTES || id.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(RuleError::InvalidId(id.to_string()));
    }
    Ok(())
}

fn validate_user(user: &str) -> Result<(), RuleError> {
    if user.is_empty()
        || user.len() > MAX_USER_BYTES
        || user.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(RuleError::InvalidUser(user.to_string()));
    }
    Ok(())
}

/// 校验 `header:<name>` 的头名：非空、≤64 字节、可打印 ASCII 且不含 `:`。
fn validate_header_name(name: &str) -> Result<(), RuleError> {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_BYTES {
        return Err(RuleError::InvalidHeaderName(name.to_string()));
    }
    let ok = name
        .bytes()
        .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b':');
    if !ok {
        return Err(RuleError::InvalidHeaderName(name.to_string()));
    }
    Ok(())
}

/// 校验邮箱名（Maildir++ 名；长度、控制字符、路径分隔符、`..` 穿越）。
pub fn validate_mailbox(mailbox: &str) -> Result<(), RuleError> {
    let mailbox = mailbox.trim();
    if mailbox.is_empty() || mailbox.len() > MAX_TARGET_BYTES {
        return Err(RuleError::InvalidMailbox(mailbox.to_string()));
    }
    if mailbox
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b'/' || byte == b'\\')
    {
        return Err(RuleError::InvalidMailbox(mailbox.to_string()));
    }
    if mailbox.contains("..") || mailbox.starts_with('.') || mailbox.ends_with('.') {
        return Err(RuleError::InvalidMailbox(mailbox.to_string()));
    }
    Ok(())
}

/// 校验 IMAP flag / keyword：已知系统 flag 或合法 atom（与 store 的 `validate_keyword` 同口径）。
pub fn validate_flag(flag: &str) -> Result<(), RuleError> {
    let flag = flag.trim();
    if flag.is_empty() {
        return Err(RuleError::InvalidFlag(String::new()));
    }
    if flag.starts_with('\\') {
        let known = [
            "\\Seen",
            "\\Answered",
            "\\Flagged",
            "\\Deleted",
            "\\Draft",
            "\\Recent",
        ];
        if known.iter().any(|name| name.eq_ignore_ascii_case(flag)) {
            return Ok(());
        }
        return Err(RuleError::InvalidFlag(flag.to_string()));
    }
    if flag.len() > MAX_FLAG_BYTES {
        return Err(RuleError::InvalidFlag(flag.to_string()));
    }
    let ok = flag.bytes().all(|byte| {
        !byte.is_ascii_control()
            && !matches!(
                byte,
                b' ' | b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']'
            )
    });
    if ok {
        Ok(())
    } else {
        Err(RuleError::InvalidFlag(flag.to_string()))
    }
}

/// 校验转发地址：`local@domain` 形式、无空白/控制字符、长度 ≤254。
///
/// 这是**投递期防呆**而不是 RFC 5322 完整解析：真正的地址语法由 SMTP 层负责。
pub fn validate_address(address: &str) -> Result<(), RuleError> {
    // 先拒绝控制字符：`\n` / `\r` 会变成头注入，不能被 trim 悄悄抹掉。
    if address.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(RuleError::InvalidAddress(address.to_string()));
    }
    let address = address.trim();
    if address.is_empty() || address.len() > MAX_ADDRESS_BYTES {
        return Err(RuleError::InvalidAddress(address.to_string()));
    }
    if address.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(RuleError::InvalidAddress(address.to_string()));
    }
    if address
        .bytes()
        .any(|byte| matches!(byte, b'<' | b'>' | b',' | b';' | b'"' | b'\\'))
    {
        return Err(RuleError::InvalidAddress(address.to_string()));
    }
    let Some((local, domain)) = address.split_once('@') else {
        return Err(RuleError::InvalidAddress(address.to_string()));
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(RuleError::InvalidAddress(address.to_string()));
    }
    if local.starts_with('.')
        || local.ends_with('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(RuleError::InvalidAddress(address.to_string()));
    }
    Ok(())
}

/// 被跳过的规则（编译期/映射期拒绝；不影响投递）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// 规则 ID（映射期失败时可能是空串或原始 ID）。
    pub rule_id: String,
    /// 拒绝原因（中文，可进日志）。
    pub reason: String,
}

impl Rejection {
    /// 构造。
    pub fn new(rule_id: &str, reason: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.to_string(),
            reason: reason.into(),
        }
    }
}
