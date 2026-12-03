//! rustmail-filters：**服务端投递期过滤器引擎**（规则模型 + 匹配 + 动作落地）。
//!
//! 本 crate 只做"对一封已经落 spool 的邮件判定该干什么"和"把本地动作落到存储"，
//! **不做 SMTP 接线**（谁在 `DATA` 之后调用它、`discard` 怎么回 250、`forward` 怎么
//! 入队，都是二进制层/投递管线的事，见 [`crate::engine::Engine::evaluate`] 与
//! [`crate::apply::apply`]）。
//!
//! # 分层
//!
//! | 模块 | 职责 |
//! |---|---|
//! | [`config`] | 运行配置（开关、正文扫描上限、匹配预算、缓存上限） |
//! | [`rule`] | 规则模型与校验（`web-api.md` §9 的超集） |
//! | [`message`] | 头部解析 + 正文流式来源（不整封读入内存） |
//! | [`engine`] | 规则编译（预编译正则/大小上限/超时）、按 priority 匹配、短路 |
//! | [`store`] | 规则持久化抽象（[`store::RuleSource`]）+ 管理库行映射 + 有界缓存 |
//! | [`mod@apply`] | `move`/`copy`/`mark-read`/`add-flag` 落到 `rustmail-store`，含回滚策略 |
//!
//! # 接线（投递管线只需三步）
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use std::sync::Arc;
//! use rustmail_filters::{apply, engine::Limits, message::MessageContext, store::RuleCache};
//! # fn run(cache: &RuleCache, store: &rustmail_store::Store, mut ctx: MessageContext<'_>) -> Result<(), Box<dyn std::error::Error>> {
//! let engine = cache.engine_for(ctx.user)?;              // 命中缓存只读内存
//! let outcome = engine.evaluate(&mut ctx);              // 纯内存 + 正文流式扫描
//! let report = apply::apply(store, "INBOX", 42, &outcome, &apply::ApplyOptions::default());
//! # let _ = (report, Limits::default());
//! # Ok(())
//! # }
//! # Ok(())
//! # }
//! ```
//!
//! 注意 `apply` 与 `engine_for` 的未命中路径都是**阻塞**的（SQLite/文件），
//! 在 tokio 上下文里必须放进 `spawn_blocking`。
//!
//! # 与 `web-api.md` §9 `Filter` 的字段映射
//!
//! | web-api `Filter` | 本 crate（[`rule::Rule`]） | 说明 |
//! |---|---|---|
//! | `id` / `name` / `enabled` / `priority` | 同名字段 | 优先级 0..=1000，小的先执行 |
//! | `field` = `from\|to\|subject\|header\|size` | [`rule::Field`] | `header` 需写成 `header:<name>`；管理库 schema v2 的 `header_name` 列由 `RuleSource` 拼成该形式 |
//! | `op` = `contains\|equals\|starts_with\|regex\|gt\|lt` | [`rule::Op`] | `starts_with` 映射为 [`rule::Op::Prefix`] |
//! | `action` = `move\|tag\|discard\|forward` | [`rule::Action`] | `tag` 映射为 [`rule::Action::AddFlag`] |
//! | `target` | 动作参数 | `move`/`tag`/`forward` 必填 |
//! | `hits` / 时间戳 | 不在执行模型内 | 由管理库统计维护 |
//!
//! 超集：`body` / `attachment-name` 字段，`suffix` / `matches-glob` 操作符，
//! `copy` / `mark-read` / `add-flag` / `redirect` / `keep` 动作。
//!
//! # 硬约束（实现保证）
//!
//! - **正则限制**：模式长度硬上限 [`rule::MAX_PATTERN_BYTES`]（1024）、单用户预编译
//!   程序数上限、编译体积上限、单条消息匹配预算
//!   [`engine::DEFAULT_MATCH_TIMEOUT`]（50 ms）；引擎用 `regex`（线性时间，无回溯）。
//! - **流式正文**：读缓冲 64 KiB、窗口 carry 8 KiB，内存与邮件大小无关。
//! - **坏规则跳过**：任何解析/编译失败都进 `skipped`，不影响投递。
//! - **作用域隔离**：全局规则（[`rule::RuleScope::Global`]，管理员维护）对所有账号
//!   生效且用户不可见；用户规则只在 `rule.user == ctx.user` 时参与匹配。
//! - 无 `unsafe`（`#![forbid(unsafe_code)]`）。
//!
//! # 已知缺口（与实现一起演进）
//!
//! - 管理库 `filters` 表在 schema v2 已有 `user` / `header_name` / `case_sensitive` 列
//!   （由 `rustmail-admin` 迁移），但管理面板的 `Filter` 契约还没有头名与大小写字段，
//!   这两列只能由 SQL/后续 API 写入；`header` 无头名的行按坏规则跳过；
//! - 正文 `contains`/`regex` 的跨块匹配只在 8 KiB carry 内可见；`^`/`$` 按窗口边界
//!   解释；正文大小写折叠只覆盖 `prefix`/`equals`/`suffix` 的 Unicode 折叠与
//!   `regex` 的 Unicode 语义；
//! - 附件名只覆盖顶层头部的 `filename`/`name`，`RFC 2231`（`filename*=`）编码不解码；
//! - `forward` 只产出目标地址，实际发信/入队由投递管线负责；`discard` 时不做本地
//!   落盘，但"是否仍然转发"由管线策略决定。

#![forbid(unsafe_code)]

mod body;
pub mod config;
mod glob;

pub mod apply;
pub mod engine;
pub mod message;
pub mod rule;
pub mod store;

pub use apply::{ActionFailure, ActionPlan, ApplyOptions, ApplyReport, MessageRef, apply, plan};
pub use config::FiltersConfig;
pub use engine::{CompileOutcome, CompiledRule, Engine, FilterOutcome, Limits, RuleAction};
pub use message::{
    BodySource, Header, HeaderParse, MAX_HEADER_BYTES, MessageContext,
    attachment_names_from_headers, parse_header_block,
};
pub use rule::{
    Action, ActionKind, CaseSensitivity, Condition, Field, MAX_ADDRESS_BYTES, MAX_FLAG_BYTES,
    MAX_ID_BYTES, MAX_NAME_CHARS, MAX_PATTERN_BYTES, MAX_PRIORITY, MAX_TARGET_BYTES,
    MAX_USER_BYTES, MAX_VALUE_BYTES, Op, Rejection, Rule, RuleError, RuleScope,
};
pub use store::{RuleCache, RuleRow, RuleSource, RuleStoreError, StaticRules, rules_from_rows};
