//! 规则持久化适配：**不硬耦合** `rustmail-admin` / `rusqlite`。
//!
//! 管理库 `admin.db.filters` 的 schema（见 `crates/rustmail-admin/src/filters.rs`）是
//! `(id, name, enabled, priority, field, op, value, action, target, hits, created_at,
//! updated_at)`：**没有 `user` 列，`field` 也只有 `header` 没有头名**。因此本模块：
//!
//! 1. 定义 [`RuleSource`]：二进制层用自己持有的 `AdminDb` 实现 `load_rules(user)`，
//!    本 crate 不依赖 admin / rusqlite；
//! 2. 提供 [`RuleRow`]：把管理库的一行映射成 [`Rule`]，schema 表达不了的部分
//!    （用户、`header:<name>`、`body`、`attachment-name`、`copy`/`redirect` 等）
//!    由二进制层在 SQL/映射层补齐；补不出来的行按**坏规则跳过**并给出原因；
//! 3. 提供 [`RuleCache`]：按用户缓存编译后的 [`Engine`]，发送侧每次投递只做一次
//!    `HashMap` 查找；缓存有上限（`max_users`），规则变更时由管理 API 调用
//!    [`RuleCache::invalidate`] 失效。
//!
//! `load_rules` 是**同步**接口（可能读 SQLite）：调用方在 async 上下文里必须包
//! `spawn_blocking`；[`RuleCache::engine_for`] 命中缓存时只读内存（可以安全地在
//! async 上下文调用），未命中时同样会走 `load_rules`，需要注意调用位置。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::engine::{Engine, Limits};
use crate::rule::{
    Action, CaseSensitivity, Condition, Field, Op, Rejection, Rule, RuleError, RuleScope,
};

/// 规则加载错误（由二进制层的实现构造）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleStoreError {
    /// 读取规则失败（SQLite/IO/权限等）。
    #[error("加载过滤器规则失败：{0}")]
    Load(String),
    /// 规则编译失败（目前编译期错误走 `skipped`，不会让加载失败）。
    #[error("编译过滤器规则失败：{0}")]
    Compile(String),
}

impl RuleStoreError {
    /// 便捷构造。
    pub fn load(message: impl Into<String>) -> Self {
        Self::Load(message.into())
    }
}

/// 规则来源（由二进制层实现）。
pub trait RuleSource: Send + Sync {
    /// 加载某用户的全部规则（含禁用规则，引擎编译时再过滤）。
    ///
    /// 返回集应同时包含该用户自己的规则与**全局规则**（`Rule::scope == Global`）；
    /// 全局规则对所有账号生效，用户规则只对 `Rule::user` 匹配的账号生效。
    fn load_rules(&self, user: &str) -> Result<Vec<Rule>, RuleStoreError>;
}

/// 管理库 `filters` 表的一行（schema 见模块文档）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRow {
    /// 规则 ID。
    pub id: String,
    /// 规则名。
    pub name: String,
    /// 是否启用。
    pub enabled: bool,
    /// 优先级 0..=1000。
    pub priority: u16,
    /// 字段字符串（`from` / `to` / `subject` / `header:<name>` / `body` / `size` /
    /// `attachment-name`）。
    pub field: String,
    /// 操作符字符串（接受 `web-api.md` 的别名）。
    pub op: String,
    /// 匹配值。
    pub value: String,
    /// 动作字符串（`move` / `tag` / `discard` / `forward`，也接受扩展动作）。
    pub action: String,
    /// 动作参数（邮箱名 / flag / 地址）。
    pub target: Option<String>,
    /// 可选的大小写策略（管理库 schema 没有该列 → `None` 表示默认不敏感）。
    pub case: Option<String>,
    /// 规则作用域（管理库 schema v2 起有 `scope` 列，旧行为 `user`）。
    pub scope: RuleScope,
}

impl RuleRow {
    /// 最小字段构造（`enabled = true`，`case = None`，作用域 `user`）。
    pub fn new(
        id: impl Into<String>,
        priority: u16,
        field: impl Into<String>,
        op: impl Into<String>,
        value: impl Into<String>,
        action: impl Into<String>,
        target: Option<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: String::new(),
            enabled: true,
            priority,
            field: field.into(),
            op: op.into(),
            value: value.into(),
            action: action.into(),
            target,
            case: None,
            scope: RuleScope::User,
        }
    }

    /// 设置作用域（builder）。
    pub fn with_scope(mut self, scope: RuleScope) -> Self {
        self.scope = scope;
        self
    }

    /// 映射成 [`Rule`]（不做整体校验，交给引擎编译期的 `validate`）。
    ///
    /// 全局行不归属任何账号，映射出的 `Rule::user` 固定为空串（引擎按 `scope`
    /// 决定是否参与匹配）。
    pub fn into_rule(self, user: &str) -> Result<Rule, RuleError> {
        let field = Field::parse(&self.field)?;
        let op = Op::parse(&self.op)?;
        let case = match self.case.as_deref() {
            None => CaseSensitivity::default(),
            Some(raw) => CaseSensitivity::parse(raw)
                .ok_or_else(|| RuleError::UnknownCase(raw.to_string()))?,
        };
        let condition = Condition {
            field,
            op,
            value: self.value,
            case,
        };
        let action = Action::from_admin(&self.action, self.target.as_deref())?;
        // 管理库允许空 name（schema 只保证 1..=64 字符的主键 ID）；空名回退成 ID。
        let name = if self.name.trim().is_empty() {
            self.id.clone()
        } else {
            self.name
        };
        let owner = if self.scope.is_global() {
            String::new()
        } else {
            user.to_string()
        };
        Ok(Rule {
            id: self.id,
            user: owner,
            scope: self.scope,
            name,
            priority: self.priority,
            enabled: self.enabled,
            condition,
            action,
        })
    }
}

/// 批量映射行；坏行跳过并返回原因（投递期不允许因为一条坏规则失败）。
pub fn rules_from_rows(
    user: &str,
    rows: impl IntoIterator<Item = RuleRow>,
) -> (Vec<Rule>, Vec<Rejection>) {
    let mut rules = Vec::new();
    let mut rejected = Vec::new();
    for row in rows {
        let id = row.id.clone();
        match row.into_rule(user) {
            Ok(rule) => rules.push(rule),
            Err(err) => rejected.push(Rejection::new(&id, err.to_string())),
        }
    }
    (rules, rejected)
}

/// 内存规则源（单测 / 演示 / 只读快照）。
#[derive(Debug, Default)]
pub struct StaticRules {
    rules: RwLock<Vec<Rule>>,
}

impl StaticRules {
    /// 用一批规则构造。
    pub fn new(rules: Vec<Rule>) -> Self {
        Self {
            rules: RwLock::new(rules),
        }
    }

    /// 整体替换。
    pub fn replace(&self, rules: Vec<Rule>) {
        *self.write() = rules;
    }

    /// 追加一条。
    pub fn push(&self, rule: Rule) {
        self.write().push(rule);
    }

    /// 规则数量。
    pub fn len(&self) -> usize {
        self.read().len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<Rule>> {
        self.rules
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Vec<Rule>> {
        self.rules
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl RuleSource for StaticRules {
    fn load_rules(&self, user: &str) -> Result<Vec<Rule>, RuleStoreError> {
        Ok(self
            .read()
            .iter()
            .filter(|rule| rule.is_global() || rule.user == user)
            .cloned()
            .collect())
    }
}

/// 按用户缓存编译后引擎的缓存（有上限，规则变更时失效）。
///
/// 一次投递只需要：`cache.engine_for(user)?` → `engine.evaluate(&mut ctx)`。
///
/// # 失效与代际
///
/// - 用户规则变更：[`RuleCache::invalidate`] 删掉**该用户**的缓存；
/// - 全局规则变更：[`RuleCache::invalidate_all`] 提升内部**代际计数**并清空全部缓存，
///   所有账号的下一次投递都会重新加载（全局规则对每个账号的引擎都生效，不能只失效
///   一个用户）。代际计数同时防止"失效与加载并发"时旧引擎被标成新条目：加载期间
///   发生的失效会让该条目的 `generation` 落后，下一次 `engine_for` 必定重新加载。
pub struct RuleCache {
    source: Arc<dyn RuleSource>,
    limits: Limits,
    max_users: usize,
    /// 全局规则代际：`invalidate_all` 递增，缓存条目记录加载时的代际。
    generation: AtomicU64,
    inner: RwLock<CacheInner>,
}

struct CacheInner {
    entries: HashMap<String, CacheEntry>,
    tick: u64,
}

struct CacheEntry {
    engine: Arc<Engine>,
    skipped: Vec<Rejection>,
    tick: u64,
    /// 加载时的全局代际（与当前代际不等即为过期条目）。
    generation: u64,
}

impl std::fmt::Debug for RuleCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleCache")
            .field("max_users", &self.max_users)
            .field("cached_users", &self.len())
            .finish_non_exhaustive()
    }
}

impl RuleCache {
    /// 构造缓存；`max_users = 0` 时按 1 处理（至少能缓存一个用户）。
    pub fn new(source: Arc<dyn RuleSource>, limits: Limits, max_users: usize) -> Self {
        Self {
            source,
            limits,
            max_users: max_users.max(1),
            generation: AtomicU64::new(0),
            inner: RwLock::new(CacheInner {
                entries: HashMap::new(),
                tick: 0,
            }),
        }
    }

    /// 取某用户编译好的引擎（未命中则加载 + 编译 + 入缓存）。
    ///
    /// 引擎 = 全局规则 + 该用户自己的规则（由 [`RuleSource`] 合并返回）。
    pub fn engine_for(&self, user: &str) -> Result<Arc<Engine>, RuleStoreError> {
        let generation = self.current_generation();
        if let Some(engine) = self.cached_at(user, generation) {
            return Ok(engine);
        }
        let rules = self.source.load_rules(user)?;
        let outcome = Engine::compile(rules, self.limits.clone());
        let engine = Arc::new(outcome.engine);
        if !outcome.skipped.is_empty() {
            tracing::warn!(
                user,
                skipped = outcome.skipped.len(),
                "过滤器规则编译时跳过坏规则"
            );
        }
        self.store(user, Arc::clone(&engine), outcome.skipped, generation);
        Ok(engine)
    }

    /// 只在缓存里查（不触发加载；已因全局规则变更而过期的条目不返回）。
    pub fn cached(&self, user: &str) -> Option<Arc<Engine>> {
        self.cached_at(user, self.current_generation())
    }

    fn cached_at(&self, user: &str, generation: u64) -> Option<Arc<Engine>> {
        let inner = self.read();
        inner
            .entries
            .get(user)
            .filter(|entry| entry.generation == generation)
            .map(|entry| Arc::clone(&entry.engine))
    }

    /// 让某用户的缓存失效（用户规则 CRUD 后调用）。
    pub fn invalidate(&self, user: &str) {
        self.write().entries.remove(user);
    }

    /// 让**所有**用户的缓存失效（全局规则变更后调用）。
    ///
    /// 先提升代际再清空：即使在"加载中"的旧引擎随后写回缓存，它的 `generation`
    /// 也落后于当前代际，下一次 [`Self::engine_for`] 仍会重新加载。
    pub fn invalidate_all(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.write().entries.clear();
    }

    /// 当前全局规则代际（诊断/测试用）。
    pub fn generation(&self) -> u64 {
        self.current_generation()
    }

    /// 清空缓存（同时提升代际，避免并发的旧条目继续被当作有效）。
    pub fn clear(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let mut inner = self.write();
        inner.entries.clear();
        inner.tick = 0;
    }

    /// 已缓存用户数（只统计当前代际的有效条目）。
    pub fn len(&self) -> usize {
        let generation = self.current_generation();
        self.read()
            .entries
            .values()
            .filter(|entry| entry.generation == generation)
            .count()
    }

    /// 是否没有缓存。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 某用户被跳过的坏规则（诊断用；只在该用户引擎被缓存过时可用）。
    pub fn skipped_for(&self, user: &str) -> Vec<Rejection> {
        let generation = self.current_generation();
        self.read()
            .entries
            .get(user)
            .filter(|entry| entry.generation == generation)
            .map(|entry| entry.skipped.clone())
            .unwrap_or_default()
    }

    /// 生效的资源上限。
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    fn store(&self, user: &str, engine: Arc<Engine>, skipped: Vec<Rejection>, generation: u64) {
        // 加载期间发生过全局规则变更：条目已过期，直接不写缓存（本次调用方仍拿到
        // 加载时的引擎；下一次 engine_for 会按新代际重新加载）。
        if generation != self.current_generation() {
            return;
        }
        let mut inner = self.write();
        inner.tick += 1;
        let tick = inner.tick;
        if inner.entries.len() >= self.max_users && !inner.entries.contains_key(user) {
            let oldest = inner
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.tick)
                .map(|(user, _)| user.clone());
            if let Some(oldest) = oldest {
                inner.entries.remove(&oldest);
            }
        }
        inner.entries.insert(
            user.to_string(),
            CacheEntry {
                engine,
                skipped,
                tick,
                generation,
            },
        );
    }

    fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, CacheInner> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, CacheInner> {
        self.inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
