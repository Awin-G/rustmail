//! `FilterAdmin`：服务端邮件过滤器规则的 CRUD。
//!
//! 规则本体存管理库 `admin.db.filters`（[`crate::db::AdminDb`] 的 schema v2），字段与
//! `web-api.md` §9 的 `Filter` 一致。执行语义（匹配/动作落地）属于 SMTP 投递管线，
//! 本模块**只保证规则数据合法**（复用 web 的 [`FilterDraft`]，与 handler 同一套规则）：
//!
//! - 名称 1..=64 字符、值 1..=512 字节且无控制字符；
//! - `size` 字段只接受 `gt`/`lt` 且值为整数；
//! - `field=header` 必须带合法头名；`move/copy/tag/forward/redirect` 必须带 target；
//! - `priority` 0..=1000（`FILTER_PRIORITY_MAX`）。
//!
//! `update` 是**合入语义**：patch 与现有行合并后再整体校验，避免出现
//! 「改了 action 但漏给 target」的非法中间态；非法时返回 400 且不写库。
//!
//! # 归属与隔离（schema v2 + `scope`）
//!
//! - `user`：**写入时取调用方传入的 `actor`**（web 层从会话注入），不再固定为启动期
//!   管理员账号；列表只返回 actor 自己的规则，读/改/删他人规则返回
//!   [`BackendError::Forbidden`]（HTTP 403）；
//! - `scope`：`'user'`（默认）或 `'global'`。全局规则由管理员维护、对**所有账号**生效，
//!   用户列表/读/改/删都看不到也动不了；只有本模块的 `*_global_filter` 管理接口可操作；
//! - `header_name` / `case_sensitive`：随规则一起读写，投递期 `RuleSource` 会拼成
//!   `header:<name>` 与大小写策略；
//! - 用户规则写操作成功后调用 [`rustmail_filters::store::RuleCache::invalidate`]；
//!   全局规则写操作成功后调用 [`rustmail_filters::store::RuleCache::invalidate_all`]
//!   （全局规则进入每个账号的引擎，必须让所有用户缓存失效），保证投递管线立刻看到新规则。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use rusqlite::{Connection, params};
use rustmail_filters::store::RuleCache;
use rustmail_web::backend::types::{
    FILTER_PRIORITY_MAX, Filter, FilterAction, FilterDraft, FilterField, FilterOp, FilterPatch,
    NewFilter, Page, Paging,
};
use rustmail_web::backend::{BackendError, FilterAdmin};

use crate::db::{
    AdminDb, DEFAULT_FILTER_OWNER, FILTER_SCOPE_GLOBAL, FILTER_SCOPE_USER, GLOBAL_FILTER_OWNER,
};
use crate::error::{AdminResult, db_error, invalid, not_found};
use crate::util::{blocking, now_unix};

const COLUMNS: &str = "id, name, enabled, priority, field, op, value, action, target, hits, \
                       created_at, updated_at, \"user\", header_name, case_sensitive, scope";

/// 过滤器后端。
#[derive(Debug, Clone)]
pub struct FilterStore {
    db: Arc<AdminDb>,
    seq: Arc<AtomicU64>,
    /// 启动期解析的默认归属账号：**仅兼容旧装配与日志**，规则写入一律取登录身份。
    owner: String,
    /// 投递期规则缓存；写入后失效，保证"建了规则立刻生效"。
    cache: Option<Arc<RuleCache>>,
}

impl FilterStore {
    pub fn new(db: Arc<AdminDb>) -> Self {
        Self {
            db,
            seq: Arc::new(AtomicU64::new(0)),
            owner: DEFAULT_FILTER_OWNER.to_string(),
            cache: None,
        }
    }

    /// 便捷构造：独立打开管理库（二进制层通常与用户面板共享同一个 `AdminDb`）。
    ///
    /// # 阻塞
    ///
    /// 打开 SQLite 与建 schema，属启动期构造；运行期 CRUD 全部经 `spawn_blocking`。
    pub fn open(db_path: impl Into<std::path::PathBuf>) -> AdminResult<Self> {
        Ok(Self::new(AdminDb::open(db_path)?))
    }

    /// 设置启动期默认归属账号（builder，兼容旧装配）。
    ///
    /// 面板写入的规则归属**不再**取这个值：由 `FilterAdmin` 方法的 `actor` 参数决定。
    pub fn with_owner(mut self, owner: impl Into<String>) -> Self {
        let owner = owner.into();
        if !owner.trim().is_empty() {
            self.owner = owner.trim().to_string();
        }
        self
    }

    /// 挂上规则缓存：CRUD 成功后自动失效对应用户（builder）。
    pub fn with_cache(mut self, cache: Arc<RuleCache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// 启动期解析的默认归属账号（兼容旧装配/日志；不参与面板写入归属）。
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// 规则缓存（未注入为 `None`）。
    pub fn cache(&self) -> Option<&Arc<RuleCache>> {
        self.cache.as_ref()
    }

    fn invalidate(&self, user: &str) {
        if let Some(cache) = &self.cache {
            cache.invalidate(user);
            tracing::debug!(user, "过滤器规则变更，规则缓存已失效");
        }
    }

    /// 全局规则变更：所有账号的引擎都包含全局规则，必须整体失效。
    fn invalidate_all(&self) {
        if let Some(cache) = &self.cache {
            cache.invalidate_all();
            tracing::info!(
                generation = cache.generation(),
                "全局过滤器规则变更，所有账号的规则缓存已失效"
            );
        }
    }

    fn next_id(&self) -> String {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("f_{:x}{seq:04x}", now_unix())
    }

    fn list_sync(&self, actor: &str, paging: Paging) -> Result<Page<Filter>, BackendError> {
        let actor = actor_of(actor)?;
        let conn = self.db.lock();
        let total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filters WHERE \"user\" = ?1 AND scope = 'user'",
                [actor],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        let sql = format!(
            "SELECT {COLUMNS} FROM filters WHERE \"user\" = ?1 AND scope = 'user' \
             ORDER BY priority ASC, name ASC LIMIT ?2 OFFSET ?3"
        );
        let mut stmt = conn.prepare(&sql).map_err(db_error)?;
        let rows = stmt
            .query_map(
                params![
                    actor,
                    i64::from(paging.limit() as u32),
                    paging.offset() as i64
                ],
                filter_row,
            )
            .map_err(db_error)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(into_filter(row.map_err(db_error)?)?);
        }
        Ok(Page::new(
            items,
            paging.page,
            paging.per_page,
            total.max(0) as u64,
        ))
    }

    /// 管理侧全局规则列表（`user` 返回空串）。
    fn list_global_sync(&self, paging: Paging) -> Result<Page<Filter>, BackendError> {
        let conn = self.db.lock();
        let total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filters WHERE scope = 'global'",
                [],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        let sql = format!(
            "SELECT {COLUMNS} FROM filters WHERE scope = 'global' \
             ORDER BY priority ASC, name ASC LIMIT ?1 OFFSET ?2"
        );
        let mut stmt = conn.prepare(&sql).map_err(db_error)?;
        let rows = stmt
            .query_map(
                params![i64::from(paging.limit() as u32), paging.offset() as i64],
                filter_row,
            )
            .map_err(db_error)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(into_filter(row.map_err(db_error)?)?);
        }
        Ok(Page::new(
            items,
            paging.page,
            paging.per_page,
            total.max(0) as u64,
        ))
    }

    fn get_sync(&self, actor: &str, id: &str) -> Result<Option<Filter>, BackendError> {
        let actor = actor_of(actor)?;
        let conn = self.db.lock();
        match fetch_raw(&conn, id)? {
            None => Ok(None),
            Some(raw) => {
                ensure_owner(&raw, actor)?;
                into_filter(raw).map(Some)
            }
        }
    }

    fn create_sync(&self, actor: &str, req: NewFilter) -> Result<Filter, BackendError> {
        let actor = actor_of(actor)?;
        let mut draft = FilterDraft::from(&req);
        draft.validate().map_err(|err| invalid(err.to_string()))?;
        let conn = self.db.lock();
        let created = insert_draft(&conn, &self.next_id(), &draft, actor, FILTER_SCOPE_USER)?;
        drop(conn);
        self.invalidate(actor);
        Ok(created)
    }

    /// 管理侧创建全局规则（对所有账号生效，`user` 列写空占位）。
    fn create_global_sync(&self, req: NewFilter) -> Result<Filter, BackendError> {
        let mut draft = FilterDraft::from(&req);
        draft.validate().map_err(|err| invalid(err.to_string()))?;
        let conn = self.db.lock();
        let created = insert_draft(
            &conn,
            &self.next_id(),
            &draft,
            GLOBAL_FILTER_OWNER,
            FILTER_SCOPE_GLOBAL,
        )?;
        drop(conn);
        self.invalidate_all();
        Ok(created)
    }

    fn update_sync(
        &self,
        actor: &str,
        id: &str,
        patch: FilterPatch,
    ) -> Result<Filter, BackendError> {
        let actor = actor_of(actor)?;
        let updated = self.apply_update_sync(id, patch, FILTER_SCOPE_USER, Some(actor))?;
        self.invalidate(actor);
        Ok(updated)
    }

    /// 管理侧修改全局规则（合入语义；只匹配 `scope='global'` 的行）。
    fn update_global_sync(&self, id: &str, patch: FilterPatch) -> Result<Filter, BackendError> {
        let updated = self.apply_update_sync(id, patch, FILTER_SCOPE_GLOBAL, None)?;
        self.invalidate_all();
        Ok(updated)
    }

    /// 合入 + 整体校验 + 按作用域写回；`actor` 为 `None` 表示管理侧全局操作。
    fn apply_update_sync(
        &self,
        id: &str,
        patch: FilterPatch,
        scope: &'static str,
        actor: Option<&str>,
    ) -> Result<Filter, BackendError> {
        if patch.is_empty() {
            return Err(invalid("请求体为空：至少要修改一个字段"));
        }
        let noun = if scope == FILTER_SCOPE_GLOBAL {
            "全局过滤器"
        } else {
            "过滤器"
        };
        let conn = self.db.lock();
        let raw = fetch_raw(&conn, id)?.ok_or_else(|| not_found(noun))?;
        // 用户接口传全局规则 ID → Forbidden（与应用户越权同一语义）；管理接口传
        // 用户规则 ID → NotFound（不泄露规则是否存在）。
        if let Some(actor) = actor {
            ensure_owner(&raw, actor)?;
        }
        if raw.scope != scope {
            return Err(not_found(noun));
        }
        let existing = into_filter(raw)?;

        let mut draft = FilterDraft::from(&existing);
        draft.apply(&patch);
        draft.validate().map_err(|err| invalid(err.to_string()))?;
        let now = now_unix();

        let changed = conn
            .execute(
                "UPDATE filters SET name = ?2, enabled = ?3, priority = ?4, field = ?5, op = ?6, \
                 value = ?7, action = ?8, target = ?9, updated_at = ?10, header_name = ?11, \
                 case_sensitive = ?12 WHERE id = ?1 AND scope = ?13",
                params![
                    id,
                    draft.name,
                    draft.enabled,
                    i64::from(draft.priority),
                    field_str(draft.field),
                    op_str(draft.op),
                    draft.value,
                    action_str(draft.action),
                    draft.target,
                    now,
                    draft.header_name,
                    i64::from(draft.case_sensitive),
                    scope
                ],
            )
            .map_err(db_error)?;
        if changed == 0 {
            return Err(not_found(noun));
        }
        let updated = fetch_raw(&conn, id)?.ok_or_else(|| not_found(noun))?;
        into_filter(updated)
    }

    fn delete_sync(&self, actor: &str, id: &str) -> Result<(), BackendError> {
        let actor = actor_of(actor)?;
        let conn = self.db.lock();
        let raw = fetch_raw(&conn, id)?.ok_or_else(|| not_found("过滤器"))?;
        ensure_owner(&raw, actor)?;
        let removed = conn
            .execute(
                "DELETE FROM filters WHERE id = ?1 AND scope = 'user'",
                params![id],
            )
            .map_err(db_error)?;
        drop(conn);
        if removed == 0 {
            return Err(not_found("过滤器"));
        }
        self.invalidate(actor);
        Ok(())
    }

    /// 管理侧删除全局规则。
    fn delete_global_sync(&self, id: &str) -> Result<(), BackendError> {
        let conn = self.db.lock();
        let removed = conn
            .execute(
                "DELETE FROM filters WHERE id = ?1 AND scope = 'global'",
                params![id],
            )
            .map_err(db_error)?;
        drop(conn);
        if removed == 0 {
            return Err(not_found("全局过滤器"));
        }
        self.invalidate_all();
        Ok(())
    }
}

/// 归属账号由 web 层从会话注入；缺失/非法时直接拒绝（不能退化成“无主规则”）。
fn actor_of(actor: &str) -> Result<&str, BackendError> {
    let actor = actor.trim();
    if actor.is_empty() || actor.len() > 64 || actor.bytes().any(|b| b.is_ascii_control()) {
        return Err(BackendError::Forbidden("操作者身份非法".to_string()));
    }
    Ok(actor)
}

/// 只允许操作自己名下的**用户规则**；全局规则只能走管理接口。
fn ensure_owner(raw: &RawFilter, actor: &str) -> Result<(), BackendError> {
    if raw.scope == FILTER_SCOPE_GLOBAL {
        return Err(BackendError::Forbidden(
            "全局规则只能由管理员接口操作".to_string(),
        ));
    }
    if raw.user == actor {
        Ok(())
    } else {
        Err(BackendError::Forbidden(
            "无权操作其他账号的过滤器规则".to_string(),
        ))
    }
}

/// 插入一行（用户/全局共用）；`owner` 对全局规则传空占位。
fn insert_draft(
    conn: &Connection,
    id: &str,
    draft: &FilterDraft,
    owner: &str,
    scope: &'static str,
) -> Result<Filter, BackendError> {
    let now = now_unix();
    conn.execute(
        "INSERT INTO filters (id, name, enabled, priority, field, op, value, action, target, hits, \
         created_at, updated_at, \"user\", header_name, case_sensitive, scope) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, ?10, ?11, ?12, ?13, ?14)",
        params![
            id,
            &draft.name,
            draft.enabled,
            i64::from(draft.priority),
            field_str(draft.field),
            op_str(draft.op),
            &draft.value,
            action_str(draft.action),
            draft.target.as_deref(),
            now,
            owner,
            draft.header_name.as_deref(),
            i64::from(draft.case_sensitive),
            scope
        ],
    )
    .map_err(db_error)?;
    let raw = fetch_raw(conn, id)?.ok_or_else(|| not_found("过滤器"))?;
    into_filter(raw)
}

fn fetch_raw(conn: &Connection, id: &str) -> Result<Option<RawFilter>, BackendError> {
    let sql = format!("SELECT {COLUMNS} FROM filters WHERE id = ?1");
    let mut stmt = conn.prepare(&sql).map_err(db_error)?;
    let mut rows = stmt.query(params![id]).map_err(db_error)?;
    match rows.next().map_err(db_error)? {
        Some(row) => Ok(Some(filter_row(row).map_err(db_error)?)),
        None => Ok(None),
    }
}

/// 数据库原始行（枚举以字符串存放，映射时校验）。
#[derive(Clone)]
struct RawFilter {
    id: String,
    name: String,
    enabled: bool,
    priority: i64,
    field: String,
    operator: String,
    value: String,
    action: String,
    target: Option<String>,
    hits: i64,
    created_at: i64,
    updated_at: i64,
    /// 规则归属账号（投递期 `RuleSource` 按它过滤）；全局规则为空串。
    user: String,
    header_name: Option<String>,
    case_sensitive: bool,
    /// 作用域（`user` / `global`）。
    scope: String,
}

fn filter_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawFilter> {
    Ok(RawFilter {
        id: row.get(0)?,
        name: row.get(1)?,
        enabled: row.get::<_, i64>(2)? != 0,
        priority: row.get(3)?,
        field: row.get(4)?,
        operator: row.get(5)?,
        value: row.get(6)?,
        action: row.get(7)?,
        target: row.get(8)?,
        hits: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
        user: row.get(12)?,
        header_name: row.get(13)?,
        case_sensitive: row.get::<_, i64>(14)? != 0,
        scope: row.get(15)?,
    })
}

fn into_filter(raw: RawFilter) -> Result<Filter, BackendError> {
    let field = parse_field(&raw.field)
        .ok_or_else(|| crate::error::format_error(format!("未知 field：{}", raw.field)))?;
    let operator = parse_op(&raw.operator)
        .ok_or_else(|| crate::error::format_error(format!("未知 op：{}", raw.operator)))?;
    let action = parse_action(&raw.action)
        .ok_or_else(|| crate::error::format_error(format!("未知 action：{}", raw.action)))?;
    // 全局规则不归属任何账号：对外统一空串（只读占位）。
    let user = if raw.scope == FILTER_SCOPE_GLOBAL {
        GLOBAL_FILTER_OWNER.to_string()
    } else {
        raw.user
    };
    Ok(Filter {
        id: raw.id,
        name: raw.name,
        user,
        enabled: raw.enabled,
        priority: u16::try_from(raw.priority.max(0)).unwrap_or(FILTER_PRIORITY_MAX),
        field,
        header_name: raw.header_name,
        case_sensitive: raw.case_sensitive,
        op: operator,
        value: raw.value,
        action,
        target: raw.target,
        hits: raw.hits.max(0) as u64,
        created_at: rustmail_web::timefmt::Ts(raw.created_at),
        updated_at: rustmail_web::timefmt::Ts(raw.updated_at),
    })
}

fn field_str(field: FilterField) -> &'static str {
    match field {
        FilterField::From => "from",
        FilterField::To => "to",
        FilterField::Subject => "subject",
        FilterField::Header => "header",
        FilterField::Size => "size",
        FilterField::Body => "body",
        FilterField::AttachmentName => "attachment-name",
    }
}

fn parse_field(raw: &str) -> Option<FilterField> {
    match raw {
        "from" => Some(FilterField::From),
        "to" => Some(FilterField::To),
        "subject" => Some(FilterField::Subject),
        "header" => Some(FilterField::Header),
        "size" => Some(FilterField::Size),
        "body" => Some(FilterField::Body),
        "attachment-name" | "attachment_name" | "attachment" => Some(FilterField::AttachmentName),
        _ => None,
    }
}

fn op_str(operator: FilterOp) -> &'static str {
    match operator {
        FilterOp::Contains => "contains",
        FilterOp::Equals => "equals",
        FilterOp::StartsWith => "starts_with",
        FilterOp::Regex => "regex",
        FilterOp::Gt => "gt",
        FilterOp::Lt => "lt",
    }
}

fn parse_op(raw: &str) -> Option<FilterOp> {
    match raw {
        "contains" => Some(FilterOp::Contains),
        "equals" => Some(FilterOp::Equals),
        "starts_with" => Some(FilterOp::StartsWith),
        "regex" => Some(FilterOp::Regex),
        "gt" => Some(FilterOp::Gt),
        "lt" => Some(FilterOp::Lt),
        _ => None,
    }
}

fn action_str(action: FilterAction) -> &'static str {
    match action {
        FilterAction::Move => "move",
        FilterAction::Copy => "copy",
        FilterAction::MarkRead => "mark-read",
        FilterAction::Tag => "tag",
        FilterAction::Discard => "discard",
        FilterAction::Forward => "forward",
        FilterAction::Redirect => "redirect",
        FilterAction::Keep => "keep",
    }
}

fn parse_action(raw: &str) -> Option<FilterAction> {
    match raw {
        "move" => Some(FilterAction::Move),
        "copy" => Some(FilterAction::Copy),
        "mark-read" | "markread" | "seen" => Some(FilterAction::MarkRead),
        "tag" => Some(FilterAction::Tag),
        "discard" => Some(FilterAction::Discard),
        "forward" => Some(FilterAction::Forward),
        "redirect" => Some(FilterAction::Redirect),
        "keep" => Some(FilterAction::Keep),
        _ => None,
    }
}

#[async_trait]
impl FilterAdmin for FilterStore {
    async fn list_filters(
        &self,
        actor: &str,
        paging: Paging,
    ) -> Result<Page<Filter>, BackendError> {
        let store = self.clone();
        let actor = actor.to_string();
        blocking(move || store.list_sync(&actor, paging)).await
    }

    async fn get_filter(&self, actor: &str, id: &str) -> Result<Option<Filter>, BackendError> {
        let store = self.clone();
        let actor = actor.to_string();
        let id = id.to_string();
        blocking(move || store.get_sync(&actor, &id)).await
    }

    async fn create_filter(&self, actor: &str, req: NewFilter) -> Result<Filter, BackendError> {
        let store = self.clone();
        let actor = actor.to_string();
        blocking(move || store.create_sync(&actor, req)).await
    }

    async fn update_filter(
        &self,
        actor: &str,
        id: &str,
        patch: FilterPatch,
    ) -> Result<Filter, BackendError> {
        let store = self.clone();
        let actor = actor.to_string();
        let id = id.to_string();
        blocking(move || store.update_sync(&actor, &id, patch)).await
    }

    async fn delete_filter(&self, actor: &str, id: &str) -> Result<(), BackendError> {
        let store = self.clone();
        let actor = actor.to_string();
        let id = id.to_string();
        blocking(move || store.delete_sync(&actor, &id)).await
    }
}

/// 管理侧全局规则接口（**不是** [`FilterAdmin`] trait 的一部分：`rustmail-web` 的
/// 面板 trait 只暴露用户自己的规则空间，全局规则的 HTTP 路由由下一阶段接线）。
///
/// 鉴权由调用方（web 层）负责：这里假定调用方已经确认操作者是管理员；本模块只保证
/// 数据合法、作用域隔离与缓存失效。返回的 [`Filter::user`] 对全局规则固定为空串。
impl FilterStore {
    /// 列出全部全局规则（按 `priority, name` 升序）。
    pub async fn list_global_filters(&self, paging: Paging) -> Result<Page<Filter>, BackendError> {
        let store = self.clone();
        blocking(move || store.list_global_sync(paging)).await
    }

    /// 新建全局规则（对所有账号生效，用户不可见/不可禁用）。
    pub async fn create_global_filter(&self, req: NewFilter) -> Result<Filter, BackendError> {
        let store = self.clone();
        blocking(move || store.create_global_sync(req)).await
    }

    /// 修改全局规则（合入语义，与用户规则 PATCH 一致）。
    ///
    /// 非全局规则 ID 返回 [`BackendError::NotFound`]（不泄露用户规则是否存在）。
    pub async fn update_global_filter(
        &self,
        id: &str,
        patch: FilterPatch,
    ) -> Result<Filter, BackendError> {
        let store = self.clone();
        let id = id.to_string();
        blocking(move || store.update_global_sync(&id, patch)).await
    }

    /// 删除全局规则；用户规则 ID → [`BackendError::NotFound`]。
    pub async fn delete_global_filter(&self, id: &str) -> Result<(), BackendError> {
        let store = self.clone();
        let id = id.to_string();
        blocking(move || store.delete_global_sync(&id)).await
    }
}

#[cfg(test)]
mod tests;
