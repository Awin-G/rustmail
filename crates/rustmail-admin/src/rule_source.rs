//! 投递期 **RuleSource 的实现**：从管理库 `admin.db.filters` 读某账号的规则。
//!
//! [`rustmail_filters`] 只定义 [`RuleSource`] 抽象（不依赖 rusqlite），本模块把
//! schema v2 的行映射成 [`RuleRow`]，再交给
//! [`rustmail_filters::store::rules_from_rows`] 做"坏规则跳过"的宽松映射：
//!
//! | 表列 | `RuleRow` | 说明 |
//! |---|---|---|
//! | `id/name/enabled/priority/op/value/action/target` | 同名字段 | |
//! | `field` + `header_name` | `field` | `field='header'` 且有头名 → `header:<name>` |
//! | `case_sensitive` | `case` | `0` → `insensitive`，`1` → `sensitive` |
//! | `scope` | `scope` | `global` 对**所有账号**生效；`user` 只对 `"user"` 匹配的账号生效 |
//! | `"user"` | —— | 用户规则作为查询条件（防规则串号）；全局行 `user=''` |
//!
//! 查询一次返回"全局规则 + 该账号的规则"，并按**全局在前、`priority` 升序**排序
//! （引擎编译时会再按同一口径稳定排序，这里排序便于诊断/测试）。加载错误
//! （SQLite/IO）返回 [`RuleStoreError::Load`]；单条坏规则只记日志并跳过，
//! **绝不**让投递失败（fail-open）。本函数是同步阻塞的，调用方必须放进
//! `spawn_blocking`（[`RuleCache::engine_for`] 的未命中路径会调用它）。

use std::sync::Arc;

use rustmail_filters::FiltersConfig;
use rustmail_filters::rule::{MAX_PRIORITY, RuleScope};
use rustmail_filters::store::{RuleCache, RuleRow, RuleSource, RuleStoreError, rules_from_rows};

use crate::db::AdminDb;

/// 管理库规则来源。
#[derive(Debug)]
pub struct AdminRuleSource {
    db: Arc<AdminDb>,
}

impl AdminRuleSource {
    pub fn new(db: Arc<AdminDb>) -> Self {
        Self { db }
    }

    /// 读某账号生效的规则行（全局规则 + 该账号的用户规则）。
    ///
    /// 公开给单测/诊断使用；投递期只经 [`RuleSource::load_rules`] 访问。
    pub fn load_rows(&self, user: &str) -> rusqlite::Result<Vec<RuleRow>> {
        let conn = self.db.lock();
        let mut stmt = conn.prepare(
            "SELECT id, name, enabled, priority, field, header_name, op, value, action, target, \
             case_sensitive, scope FROM filters \
             WHERE scope = 'global' OR (scope = 'user' AND \"user\" = ?1) \
             ORDER BY CASE scope WHEN 'global' THEN 0 ELSE 1 END, priority ASC, name ASC",
        )?;
        let rows = stmt.query_map([user], |row| {
            let enabled: i64 = row.get(2)?;
            let priority: i64 = row.get(3)?;
            let field: String = row.get(4)?;
            let header_name: Option<String> = row.get(5)?;
            let case_sensitive: i64 = row.get(10)?;
            let scope: String = row.get(11)?;
            Ok(RuleRow {
                id: row.get(0)?,
                name: row.get(1)?,
                enabled: enabled != 0,
                priority: u16::try_from(priority.max(0)).unwrap_or(MAX_PRIORITY),
                field: compose_field(field, header_name),
                op: row.get(6)?,
                value: row.get(7)?,
                action: row.get(8)?,
                target: row.get(9)?,
                case: Some(if case_sensitive != 0 {
                    "sensitive".to_string()
                } else {
                    "insensitive".to_string()
                }),
                // 未知 scope（未来扩展/脏数据）按 `user` 处理：宁可忽略，绝不误当全局规则。
                scope: RuleScope::parse(&scope).unwrap_or(RuleScope::User),
            })
        })?;
        rows.collect()
    }
}

/// `field='header'` + 头名 → `header:<name>`；没有头名时保留 `header`
/// （由 `Field::parse` 拒绝，按坏规则跳过并给出原因）。
fn compose_field(field: String, header_name: Option<String>) -> String {
    if !field.eq_ignore_ascii_case("header") {
        return field;
    }
    match header_name.map(|name| name.trim().to_string()) {
        Some(name) if !name.is_empty() => format!("header:{name}"),
        _ => field,
    }
}

impl RuleSource for AdminRuleSource {
    fn load_rules(&self, user: &str) -> Result<Vec<rustmail_filters::rule::Rule>, RuleStoreError> {
        let rows = self
            .load_rows(user)
            .map_err(|err| RuleStoreError::load(format!("读取 filters 表失败：{err}")))?;
        let (rules, skipped) = rules_from_rows(user, rows);
        for rejection in &skipped {
            tracing::warn!(
                user,
                rule_id = %rejection.rule_id,
                reason = %rejection.reason,
                "跳过无法映射的过滤器规则（不影响投递）"
            );
        }
        Ok(rules)
    }
}

/// 用管理库规则来源构造有界缓存（二进制层装配用）。
pub fn build_rule_cache(db: Arc<AdminDb>, config: &FiltersConfig) -> Arc<RuleCache> {
    let source: Arc<dyn RuleSource> = Arc::new(AdminRuleSource::new(db));
    Arc::new(RuleCache::new(
        source,
        config.limits(),
        config.max_cached_users,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> (tempfile::TempDir, AdminRuleSource) {
        let dir = tempfile::tempdir().unwrap();
        let db = AdminDb::open(dir.path().join("admin.db")).unwrap();
        (dir, AdminRuleSource::new(db))
    }

    /// 直接写一行的参数（避免超长参数表）。
    struct Row<'a> {
        id: &'a str,
        user: &'a str,
        priority: i64,
        field: &'a str,
        header_name: Option<&'a str>,
        op: &'a str,
        value: &'a str,
        action: &'a str,
        target: Option<&'a str>,
        case_sensitive: i64,
    }

    impl Row<'_> {
        fn new<'a>(id: &'a str, user: &'a str, priority: i64) -> Row<'a> {
            Row {
                id,
                user,
                priority,
                field: "subject",
                header_name: None,
                op: "contains",
                value: "x",
                action: "discard",
                target: None,
                case_sensitive: 0,
            }
        }
    }

    fn insert(source: &AdminRuleSource, row: Row<'_>) {
        let conn = source.db.lock();
        conn.execute(
            "INSERT INTO filters (id, name, enabled, priority, field, op, value, action, target, hits, \
             created_at, updated_at, \"user\", header_name, case_sensitive) \
             VALUES (?1, ?1, 1, ?2, ?3, ?5, ?6, ?7, ?8, 0, 1, 1, ?4, ?9, ?10)",
            rusqlite::params![
                row.id,
                row.priority,
                row.field,
                row.user,
                row.op,
                row.value,
                row.action,
                row.target,
                row.header_name,
                row.case_sensitive
            ],
        )
        .unwrap();
    }

    #[test]
    fn loads_only_requested_user_in_priority_order() {
        let (_dir, source) = source();
        insert(
            &source,
            Row {
                header_name: None,
                target: None,
                ..Row::new("a", "alice", 20)
            },
        );
        insert(
            &source,
            Row {
                field: "from",
                header_name: None,
                value: "y",
                target: None,
                ..Row::new("b", "alice", 10)
            },
        );
        insert(
            &source,
            Row {
                header_name: None,
                value: "z",
                target: None,
                ..Row::new("c", "bob", 1)
            },
        );
        let rules = source.load_rules("alice").unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].id, "b", "priority 小的先");
        assert_eq!(rules[1].id, "a");
        assert!(rules.iter().all(|rule| rule.user == "alice"), "不能串号");
        assert_eq!(source.load_rules("bob").unwrap().len(), 1);
        assert!(source.load_rules("carol").unwrap().is_empty());
    }

    #[test]
    fn maps_header_name_and_case_sensitivity() {
        let (_dir, source) = source();
        insert(
            &source,
            Row {
                field: "header",
                header_name: Some("X-Spam"),
                value: "yes",
                action: "move",
                target: Some("Junk"),
                case_sensitive: 1,
                ..Row::new("h", "alice", 1)
            },
        );
        let rules = source.load_rules("alice").unwrap();
        assert_eq!(rules.len(), 1);
        let condition = &rules[0].condition;
        assert_eq!(
            condition.field,
            rustmail_filters::rule::Field::Header("x-spam".to_string())
        );
        assert!(
            !condition.case.is_insensitive(),
            "case_sensitive=1 必须映射成敏感"
        );
    }

    #[test]
    fn header_without_name_is_skipped_as_bad_rule() {
        let (_dir, source) = source();
        insert(
            &source,
            Row {
                field: "header",
                header_name: None,
                target: None,
                ..Row::new("h", "alice", 1)
            },
        );
        insert(
            &source,
            Row {
                header_name: None,
                target: None,
                ..Row::new("ok", "alice", 2)
            },
        );
        let rules = source.load_rules("alice").unwrap();
        assert_eq!(rules.len(), 1, "无头名的 header 规则必须被跳过");
        assert_eq!(rules[0].id, "ok");
    }

    #[test]
    fn invalid_field_or_action_is_skipped_not_fatal() {
        let (_dir, source) = source();
        insert(
            &source,
            Row {
                field: "bogus",
                header_name: None,
                target: None,
                ..Row::new("bad", "alice", 1)
            },
        );
        insert(
            &source,
            Row {
                header_name: None,
                action: "nope",
                target: None,
                ..Row::new("bad2", "alice", 2)
            },
        );
        insert(
            &source,
            Row {
                field: "size",
                header_name: None,
                op: "gt",
                value: "10",
                target: None,
                ..Row::new("ok", "alice", 3)
            },
        );
        let rules = source.load_rules("alice").unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "ok");
    }

    #[test]
    fn build_rule_cache_returns_bounded_cache() {
        let (_dir, source) = source();
        insert(
            &source,
            Row {
                header_name: None,
                target: None,
                ..Row::new("r", "alice", 1)
            },
        );
        let cache = build_rule_cache(
            Arc::clone(&source.db),
            &FiltersConfig {
                max_cached_users: 1,
                ..FiltersConfig::default()
            },
        );
        assert_eq!(cache.limits().max_rules, FiltersConfig::default().max_rules);
        assert_eq!(cache.engine_for("alice").unwrap().len(), 1);
        assert_eq!(cache.engine_for("bob").unwrap().len(), 0);
        assert_eq!(cache.len(), 1, "max_cached_users=1 时只保留一个用户");
    }
}
