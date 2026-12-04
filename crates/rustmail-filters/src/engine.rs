//! 规则编译与执行：过滤引擎的核心。
//!
//! # 编译期
//!
//! - 先按作用域（全局规则在前）、再按 `priority` 升序（同条件按 `id` 稳定排序）；
//! - 校验 -> 预编译匹配器（正则在这里一次性编译，运行期不再编译）；
//! - **坏规则跳过而非让投递失败**：所有拒绝都进 [`CompileOutcome::skipped`]；
//! - 资源上限：正则程序数（[`Limits::max_regex_programs`]）、正则模式长度
//!   （硬上限 [`crate::rule::MAX_PATTERN_BYTES`] = 1024）、编译后体积
//!   （[`Limits::regex_size_limit`]，默认 1 MiB）、规则总数
//!   （[`Limits::max_rules`]）。`regex` crate 本身是线性时间引擎（无回溯），
//!   这些闸门防的是"编译期/内存"放大而不是 ReDoS。
//!
//! # 运行期
//!
//! - 单条消息的匹配总预算 [`Limits::match_timeout`]（默认 50 ms/消息），
//!   每条规则、每个正文档都检查 deadline，超时后未判定的规则按不匹配处理；
//! - 短路语义：`discard` / `redirect` 终止后续规则；`forward` 只记录不终止；
//! - 正文只流式扫描一次，供所有 `body` 规则共享（见 [`crate::message::BodySource`] 与 body 模块实现）；
//! - 规则按作用域/用户隔离：全局规则对所有账号生效，用户规则只匹配
//!   `rule.user == ctx.user`（防规则串号）。
//!
//! # 线程安全
//!
//! [`Engine`] 只含不可变数据（`Regex` 是 `Send + Sync`），可放进 `Arc` 跨线程
//! 共享并发调用 [`Engine::evaluate`]。

use std::time::{Duration, Instant};

use regex::bytes::Regex as BytesRegex;
use regex::{Regex, RegexBuilder};

use crate::body::{self, BodyProbe, BodySpec};
use crate::glob::GlobPattern;
use crate::message::MessageContext;
use crate::rule::{
    Action, Condition, Field, MAX_PATTERN_BYTES, Op, Rejection, Rule, RuleError, RuleScope,
};

/// 单条消息的默认匹配预算（硬约束：50 ms/消息）。
pub const DEFAULT_MATCH_TIMEOUT: Duration = Duration::from_millis(50);
/// 默认单用户最多编译的规则数。
pub const DEFAULT_MAX_RULES: usize = 256;
/// 默认最多预编译的正则程序数（含正文 `contains` 的字面量搜索器）。
pub const DEFAULT_MAX_REGEX_PROGRAMS: usize = 32;
/// 默认单个正则程序的编译体积上限（1 MiB）。
pub const DEFAULT_REGEX_SIZE_LIMIT: usize = 1024 * 1024;
/// 默认单封邮件正文最多扫描的字节数（64 MiB，覆盖 50 MiB 上限）。
pub const DEFAULT_MAX_BODY_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// 正文流式读块大小（64 KiB，与 store 的流式写盘同量级）。
pub const BODY_CHUNK_BYTES: usize = crate::body::CHUNK_BYTES;
/// 正文窗口式匹配的跨块保留字节数（8 KiB）。
pub const BODY_WINDOW_CARRY_BYTES: usize = crate::body::WINDOW_CARRY_BYTES;

/// 引擎资源上限（可由二进制层按配置覆盖）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// 单用户最多编译的规则数；超出的规则被跳过。
    pub max_rules: usize,
    /// 最多预编译的正则程序数；超出的规则被跳过。
    pub max_regex_programs: usize,
    /// 正则 / glob 模式的字节上限（不得高于 [`MAX_PATTERN_BYTES`]）。
    pub max_pattern_bytes: usize,
    /// 单条消息的匹配总预算。
    pub match_timeout: Duration,
    /// 单个正则程序的编译体积上限（`regex` 的 `size_limit` / `dfa_size_limit`）。
    pub regex_size_limit: usize,
    /// 单封邮件正文最多扫描的字节数。
    pub max_body_scan_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_rules: DEFAULT_MAX_RULES,
            max_regex_programs: DEFAULT_MAX_REGEX_PROGRAMS,
            max_pattern_bytes: MAX_PATTERN_BYTES,
            match_timeout: DEFAULT_MATCH_TIMEOUT,
            regex_size_limit: DEFAULT_REGEX_SIZE_LIMIT,
            max_body_scan_bytes: DEFAULT_MAX_BODY_SCAN_BYTES,
        }
    }
}

/// 一次命中的动作记录（规则 ID + 动作，供审计/统计）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleAction {
    /// 命中的规则 ID。
    pub rule_id: String,
    /// 规则动作。
    pub action: Action,
}

/// 引擎对一封邮件的判定结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterOutcome {
    /// 已命中的动作（按规则优先级顺序）。
    pub actions_applied: Vec<RuleAction>,
    /// 外部投递目标（`forward` 与 `redirect` 的地址，按出现顺序）。
    pub forward_targets: Vec<String>,
    /// 是否命中 `discard`（投递管线据此不落 INBOX）。
    pub discard: bool,
    /// 是否发生 `redirect`（终止后续规则；管线默认不投递本地）。
    pub redirected: bool,
    /// 命中的规则 ID（与 `actions_applied` 顺序一致）。
    pub matched_rules: Vec<String>,
    /// 触发短路的规则 ID。
    pub stopped_by: Option<String>,
    /// 是否因匹配预算耗尽提前结束（未判定规则按不匹配处理）。
    pub timed_out: bool,
    /// 是否实际读取了正文。
    pub body_scanned: bool,
    /// 正文是否因 `max_body_scan_bytes` 被截断。
    pub body_truncated: bool,
    /// 正文读取是否出错（按不匹配处理）。
    pub body_error: bool,
    /// 实际读入的正文字节数（流式扫描会提前结束，通常小于邮件大小）。
    pub body_bytes_read: u64,
}

impl FilterOutcome {
    /// 是否没有任何动作（未命中或只命中 `keep`）。
    pub fn is_noop(&self) -> bool {
        self.actions_applied.is_empty()
    }

    /// 所有动作的种类列表（日志/测试用）。
    pub fn action_kinds(&self) -> Vec<crate::rule::ActionKind> {
        self.actions_applied
            .iter()
            .map(|entry| entry.action.kind())
            .collect()
    }
}

/// 编译结果：可用引擎 + 被跳过的坏规则。
#[derive(Debug)]
pub struct CompileOutcome {
    /// 编译好的引擎（可能为空规则集）。
    pub engine: Engine,
    /// 被跳过的规则及原因。
    pub skipped: Vec<Rejection>,
}

/// 过滤引擎（不可变，可 `Arc` 共享）。
#[derive(Debug)]
pub struct Engine {
    rules: Vec<CompiledRule>,
    body_specs: Vec<BodySpec>,
    limits: Limits,
}

impl Engine {
    /// 编译规则集。坏规则进 `skipped`，其余按作用域（全局在前）+ 优先级排好序。
    pub fn compile(rules: Vec<Rule>, limits: Limits) -> CompileOutcome {
        let mut skipped: Vec<Rejection> = Vec::new();
        let mut enabled: Vec<Rule> = Vec::new();
        for rule in rules {
            if !rule.enabled {
                continue;
            }
            if let Err(err) = rule.validate() {
                skipped.push(Rejection::new(&rule.id, err.to_string()));
                continue;
            }
            enabled.push(rule);
        }
        enabled.sort_by(|left, right| {
            left.scope
                .cmp(&right.scope)
                .then_with(|| left.priority.cmp(&right.priority))
                .then_with(|| left.id.cmp(&right.id))
        });

        let mut engine = Engine {
            rules: Vec::new(),
            body_specs: Vec::new(),
            limits,
        };
        let mut regex_programs = 0usize;
        for rule in enabled {
            if engine.rules.len() >= engine.limits.max_rules {
                skipped.push(Rejection::new(
                    &rule.id,
                    format!("超出规则数上限 {}", engine.limits.max_rules),
                ));
                continue;
            }
            match CompiledRule::compile(&rule, &engine.limits, &mut regex_programs) {
                Ok((compiled, spec)) => {
                    let compiled = match spec {
                        Some(spec) => {
                            let slot = engine.body_specs.len();
                            engine.body_specs.push(spec);
                            compiled.with_body_slot(slot)
                        }
                        None => compiled,
                    };
                    engine.rules.push(compiled);
                }
                Err(reason) => skipped.push(Rejection::new(&rule.id, reason)),
            }
        }
        CompileOutcome { engine, skipped }
    }

    /// 已编译的规则（按作用域全局在前、再按优先级）。
    pub fn rules(&self) -> &[CompiledRule] {
        &self.rules
    }

    /// 规则数量。
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// 是否没有可执行规则。
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// 生效的资源上限。
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// 对一条消息求值。
    ///
    /// 会取走 `ctx.body`（执行后变为 `BodySource::Absent`）。
    pub fn evaluate(&self, ctx: &mut MessageContext<'_>) -> FilterOutcome {
        let mut outcome = FilterOutcome::default();
        if self.rules.is_empty() {
            return outcome;
        }
        let started = Instant::now();
        let deadline = started
            .checked_add(self.limits.match_timeout)
            .unwrap_or(started);
        let mut body_results: Option<Vec<bool>> = None;
        for compiled in &self.rules {
            if Instant::now() >= deadline {
                outcome.timed_out = true;
                break;
            }
            if compiled.rule.scope == RuleScope::User && compiled.rule.user != ctx.user {
                continue;
            }
            let matched = match &compiled.matcher {
                Matcher::Text { field, matcher } => any_text_match(field, ctx, matcher),
                Matcher::Size { op, expected } => compare_size(*op, ctx.size, *expected),
                Matcher::Body(_) => {
                    if body_results.is_none() {
                        let scan = self.scan_body(ctx, deadline);
                        outcome.body_scanned |= scan.scanned;
                        outcome.body_truncated |= scan.truncated;
                        outcome.body_error |= scan.read_error;
                        outcome.body_bytes_read += scan.bytes_read;
                        if scan.timed_out {
                            outcome.timed_out = true;
                        }
                        body_results = Some(scan.matched);
                    }
                    let slot = compiled.body_slot.unwrap_or(usize::MAX);
                    body_results
                        .as_ref()
                        .and_then(|results| results.get(slot).copied())
                        .unwrap_or(false)
                }
            };
            if !matched {
                continue;
            }
            outcome.matched_rules.push(compiled.rule.id.clone());
            outcome.actions_applied.push(RuleAction {
                rule_id: compiled.rule.id.clone(),
                action: compiled.rule.action.clone(),
            });
            if compiled.rule.action.is_forwarding() {
                if let Some(target) = compiled.rule.action.target() {
                    outcome.forward_targets.push(target.to_string());
                }
                if matches!(compiled.rule.action, Action::Redirect(_)) {
                    outcome.redirected = true;
                }
            }
            if matches!(compiled.rule.action, Action::Discard) {
                outcome.discard = true;
            }
            if compiled.rule.action.is_terminal() {
                outcome.stopped_by = Some(compiled.rule.id.clone());
                break;
            }
        }
        outcome
    }

    fn scan_body(&self, ctx: &mut MessageContext<'_>, deadline: Instant) -> BodyScanResult {
        let mut result = BodyScanResult::default();
        if self.body_specs.is_empty() {
            return result;
        }
        let Some(reader) = ctx.body.take_reader() else {
            result.matched = vec![false; self.body_specs.len()];
            return result;
        };
        let mut probes: Vec<BodyProbe> = self.body_specs.iter().map(BodySpec::probe).collect();
        let scan = body::scan(
            reader,
            &mut probes,
            deadline,
            self.limits.max_body_scan_bytes,
        );
        result.scanned = true;
        result.bytes_read = scan.bytes_read;
        result.matched = scan.matched;
        result.timed_out = scan.timed_out;
        result.truncated = scan.truncated;
        result.read_error = scan.read_error;
        result
    }
}

/// 正文扫描的汇总。
#[derive(Debug, Default)]
struct BodyScanResult {
    matched: Vec<bool>,
    scanned: bool,
    bytes_read: u64,
    timed_out: bool,
    truncated: bool,
    read_error: bool,
}

/// 一条编译后的规则。
#[derive(Debug)]
pub struct CompiledRule {
    rule: Rule,
    matcher: Matcher,
    body_slot: Option<usize>,
}

impl CompiledRule {
    fn compile(
        rule: &Rule,
        limits: &Limits,
        regex_programs: &mut usize,
    ) -> Result<(Self, Option<BodySpec>), String> {
        let condition = &rule.condition;
        let matcher = Matcher::compile(condition, limits, regex_programs)?;
        let spec = match &matcher {
            Matcher::Body(spec) => Some(spec.clone()),
            _ => None,
        };

        Ok((
            Self {
                rule: rule.clone(),
                matcher,
                body_slot: None,
            },
            spec,
        ))
    }

    fn with_body_slot(mut self, slot: usize) -> Self {
        self.body_slot = Some(slot);
        self
    }

    /// 原始规则。
    pub fn rule(&self) -> &Rule {
        &self.rule
    }

    /// 是否 `body` 规则（需要正文扫描）。
    pub fn is_body(&self) -> bool {
        self.body_slot.is_some()
    }
}

/// 编译后的匹配器。
#[derive(Debug)]
enum Matcher {
    /// 文本字段（from/to/subject/header:*/attachment-name）。
    Text {
        /// 字段。
        field: Field,
        /// 文本匹配器。
        matcher: TextMatcher,
    },
    /// `size` 数值比较。
    Size {
        /// 比较操作符（gt/lt/ge/le/equals）。
        op: Op,
        /// 目标值。
        expected: u64,
    },
    /// 正文（槽位指向 `Engine::body_specs`）。
    Body(BodySpec),
}

impl Matcher {
    fn compile(
        condition: &Condition,
        limits: &Limits,
        regex_programs: &mut usize,
    ) -> Result<Self, String> {
        let field = condition.field.clone();
        let insensitive = condition.case.is_insensitive();
        let op = condition.op;
        if matches!(field, Field::Body) {
            let spec = compile_body_spec(condition, limits, regex_programs)?;
            return Ok(Self::Body(spec));
        }
        if matches!(field, Field::Size) {
            let expected = condition
                .size_value()
                .ok_or_else(|| RuleError::InvalidSize(condition.value.clone()).to_string())?;
            return Ok(Self::Size { op, expected });
        }
        let matcher = match op {
            Op::Regex => {
                let regex = compile_regex(&condition.value, insensitive, limits)?;
                take_regex_program(regex_programs, limits)?;
                TextMatcher::Regex(regex)
            }
            Op::MatchesGlob => {
                if condition.value.len() > limits.max_pattern_bytes {
                    return Err(format!(
                        "glob 模式 {} 字节超过上限 {} 字节",
                        condition.value.len(),
                        limits.max_pattern_bytes
                    ));
                }
                let glob = GlobPattern::compile(&condition.value, insensitive)?;
                TextMatcher::Glob(glob)
            }
            Op::Contains | Op::Equals | Op::Prefix | Op::Suffix => TextMatcher::Literal {
                op,
                needle: condition.value.clone(),
                insensitive,
            },
            Op::Gt | Op::Lt | Op::Ge | Op::Le => {
                return Err(format!("字段 {field} 不支持数值比较 {}", op.as_str()));
            }
        };
        Ok(Self::Text { field, matcher })
    }
}

/// 文本匹配器。
#[derive(Debug)]
enum TextMatcher {
    /// 字面量比较（含子串/前后缀/全等）。
    Literal {
        /// 操作符。
        op: Op,
        /// 匹配值。
        needle: String,
        /// 是否不区分大小写。
        insensitive: bool,
    },
    /// 正则。
    Regex(Regex),
    /// glob。
    Glob(GlobPattern),
}

impl TextMatcher {
    fn is_match(&self, haystack: &str) -> bool {
        match self {
            Self::Literal {
                op,
                needle,
                insensitive,
            } => literal_match(*op, haystack, needle, *insensitive),
            Self::Regex(regex) => regex.is_match(haystack),
            Self::Glob(glob) => glob.is_match(haystack),
        }
    }
}

fn literal_match(op: Op, haystack: &str, needle: &str, insensitive: bool) -> bool {
    if insensitive {
        let haystack = haystack.to_lowercase();
        let needle = needle.to_lowercase();
        match op {
            Op::Contains => haystack.contains(&needle),
            Op::Equals => haystack == needle,
            Op::Prefix => haystack.starts_with(&needle),
            Op::Suffix => haystack.ends_with(&needle),
            _ => false,
        }
    } else {
        match op {
            Op::Contains => haystack.contains(needle),
            Op::Equals => haystack == needle,
            Op::Prefix => haystack.starts_with(needle),
            Op::Suffix => haystack.ends_with(needle),
            _ => false,
        }
    }
}

fn any_text_match(field: &Field, ctx: &MessageContext<'_>, matcher: &TextMatcher) -> bool {
    match field {
        Field::From => matcher.is_match(ctx.from),
        Field::To => matcher.is_match(ctx.to),
        Field::Subject => matcher.is_match(ctx.subject),
        Field::Header(name) => ctx
            .headers
            .iter()
            .filter(|header| header.is(name))
            .any(|header| matcher.is_match(&header.value)),
        Field::AttachmentName => ctx
            .attachment_names
            .iter()
            .any(|name| matcher.is_match(name)),
        // 编译期已把 body/size 分派到各自分支。
        Field::Body | Field::Size => false,
    }
}

fn compare_size(op: Op, actual: u64, expected: u64) -> bool {
    match op {
        Op::Equals => actual == expected,
        Op::Gt => actual > expected,
        Op::Lt => actual < expected,
        Op::Ge => actual >= expected,
        Op::Le => actual <= expected,
        _ => false,
    }
}

fn compile_body_spec(
    condition: &Condition,
    limits: &Limits,
    regex_programs: &mut usize,
) -> Result<BodySpec, String> {
    let insensitive = condition.case.is_insensitive();
    let needle = condition.value.as_str();
    match condition.op {
        Op::Contains => {
            let pattern = regex::escape(needle);
            let regex = compile_bytes_regex(&pattern, insensitive, limits)?;
            take_regex_program(regex_programs, limits)?;
            Ok(BodySpec::Windowed(regex))
        }
        Op::Regex => {
            let regex = compile_bytes_regex(needle, insensitive, limits)?;
            take_regex_program(regex_programs, limits)?;
            Ok(BodySpec::Windowed(regex))
        }
        Op::Prefix => Ok(BodySpec::Prefix {
            needle: needle.to_string(),
            insensitive,
        }),
        Op::Equals => Ok(BodySpec::Equals {
            needle: needle.to_string(),
            insensitive,
        }),
        Op::Suffix => Ok(BodySpec::Suffix {
            needle: needle.to_string(),
            insensitive,
        }),
        // 规则校验已拒绝 body + glob / 数值比较；这里只是兜底。
        Op::MatchesGlob | Op::Gt | Op::Lt | Op::Ge | Op::Le => {
            Err(format!("字段 body 不支持操作符 {}", condition.op.as_str()))
        }
    }
}

fn compile_regex(pattern: &str, insensitive: bool, limits: &Limits) -> Result<Regex, String> {
    if pattern.len() > limits.max_pattern_bytes {
        return Err(format!(
            "正则模式 {} 字节超过上限 {} 字节",
            pattern.len(),
            limits.max_pattern_bytes
        ));
    }
    RegexBuilder::new(pattern)
        .case_insensitive(insensitive)
        .size_limit(limits.regex_size_limit)
        .dfa_size_limit(limits.regex_size_limit)
        .build()
        .map_err(|err| format!("正则编译失败：{err}"))
}

fn compile_bytes_regex(
    pattern: &str,
    insensitive: bool,
    limits: &Limits,
) -> Result<BytesRegex, String> {
    if pattern.len() > limits.max_pattern_bytes {
        return Err(format!(
            "正则模式 {} 字节超过上限 {} 字节",
            pattern.len(),
            limits.max_pattern_bytes
        ));
    }
    regex::bytes::RegexBuilder::new(pattern)
        .case_insensitive(insensitive)
        .size_limit(limits.regex_size_limit)
        .dfa_size_limit(limits.regex_size_limit)
        .build()
        .map_err(|err| format!("正则编译失败：{err}"))
}

fn take_regex_program(counter: &mut usize, limits: &Limits) -> Result<(), String> {
    if *counter >= limits.max_regex_programs {
        return Err(format!("正则程序数超过上限 {}", limits.max_regex_programs));
    }
    *counter += 1;
    Ok(())
}
