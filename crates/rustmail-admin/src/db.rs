//! 管理面板自己的 SQLite（`<data_dir>/admin.db`）：用户展示名、别名启停状态、过滤器。
//!
//! # 为什么独立于 `rustmail-auth` 的库
//!
//! `rustmail-auth` 的 schema（`users` / `aliases`）由协议层共同使用，`PRAGMA user_version`
//! 是它的迁移契约；管理面板的**展示层附加数据**（`display_name`、过滤器规则、别名启停）
//! 不属于认证语义，混进去会让 auth 的 schema 版本语义变模糊。这里使用同目录下的
//! 独立文件 `admin.db`（同样 WAL / `synchronous=NORMAL` / `busy_timeout=5000`），
//! 通过 `username` / `address` 与 auth 库做**逻辑外键**（不跨库 `ATTACH`，
//! 避免两边事务与锁耦合）。
//!
//! # 表
//!
//! | 表 | 归属 | 说明 |
//! |---|---|---|
//! | `user_profiles` | 用户面板 | `display_name`（auth 库里没有这个字段） |
//! | `alias_state` | 别名面板 | auth 的 `aliases` 没有 `enabled` 列，这里补启停状态 |
//! | `filters` | 过滤器面板 | 规则本体（`web-api.md` §9 的 Filter 字段） |
//!
//! 单连接 + `Mutex` 串行化：管理操作是低频人工动作，连接数不值得优化；
//! 所有调用都在 `spawn_blocking` 内，不会阻塞 tokio worker。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::{Connection, params};

use crate::error::{AdminError, AdminResult};
use crate::util::now_unix;

/// 管理库 schema 版本（`PRAGMA user_version`）。
///
/// - v1：`user_profiles` / `alias_state` / `filters`（过滤器没有归属人与头名/大小写列）；
/// - v2：`filters` 增加 `user`（规则归属账号）、`header_name`（`field='header'` 的头名）、
///   `case_sensitive`、`scope`（`'user'` / `'global'`，全局规则对所有账号生效）；
///   旧行由迁移填默认归属人与 `scope='user'`，数据保留。
///
/// # 为什么加 `scope` 不升版本
///
/// `scope` 是**纯增量列**（`NOT NULL DEFAULT 'user'`），旧二进制打开 v2 库时它的
/// `CREATE TABLE IF NOT EXISTS` 不会改动已有表，写入也不带这一列（走默认 `user`），
/// 读取用 `WHERE "user" = ?` 会自然忽略 `user=''` 的全局行，因此**新旧二进制可以
/// 混跑同一份 `admin.db`**。升版本会让旧二进制在 `match` 里直接拒绝打开（见
/// [`AdminDb::open`] 的 `other` 分支），所以这里保持 `user_version = 2`。
pub const SCHEMA_VERSION: i64 = 2;
/// v1 的过滤器行没有归属人；迁移与面板写入都先落到这个默认账号名。
pub const DEFAULT_FILTER_OWNER: &str = "admin";
/// 全局规则在 `filters."user"` 列上的占位值（该列为 `NOT NULL`，无法写 NULL）。
pub const GLOBAL_FILTER_OWNER: &str = "";
/// 规则作用域列的取值。
pub const FILTER_SCOPE_USER: &str = "user";
/// 全局作用域取值。
pub const FILTER_SCOPE_GLOBAL: &str = "global";

/// busy timeout（毫秒），与 auth/store 库保持一致。
const BUSY_TIMEOUT_MS: u64 = 5000;

/// 把数据库文件权限收紧到 `0600`（幂等）。
///
/// 管理库里存 BYOD 的 DKIM 私钥，**文件本身**就是秘密边界；非 Unix 平台 no-op。
fn restrict_file_mode(path: &Path) -> rusqlite::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS user_profiles (
  username TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alias_state (
  address TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS filters (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  priority INTEGER NOT NULL,
  field TEXT NOT NULL,
  op TEXT NOT NULL,
  value TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  hits INTEGER NOT NULL DEFAULT 0 CHECK (hits >= 0),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  "user" TEXT NOT NULL DEFAULT 'admin',
  header_name TEXT,
  case_sensitive INTEGER NOT NULL DEFAULT 0 CHECK (case_sensitive IN (0, 1)),
  scope TEXT NOT NULL DEFAULT 'user' CHECK (scope IN ('user', 'global'))
);

CREATE INDEX IF NOT EXISTS idx_filters_order ON filters (priority, name);
CREATE INDEX IF NOT EXISTS idx_filters_user_order ON filters ("user", priority, name);

-- 自带域名（BYOD）：`docs/architecture/byod.md` §3。增量表，`CREATE TABLE IF NOT EXISTS`
-- 幂等，**不升 `user_version`**（旧二进制打开新库时看不到这张表也不受影响）。
-- 私钥列只由 `byod` 模块写入/读出，任何 `SELECT *` 都不进 API 层。
CREATE TABLE IF NOT EXISTS user_domains (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  domain TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('pending_verify', 'pending_approval', 'active', 'rejected')),
  verify_token TEXT NOT NULL,
  dkim_private_pem TEXT NOT NULL,
  dkim_public_b64 TEXT NOT NULL,
  reject_reason TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_domains_user ON user_domains (user_id);
CREATE INDEX IF NOT EXISTS idx_user_domains_status ON user_domains (status);
"#;

/// v1 → v2：只加列 + 索引，旧行用默认归属人（`'admin'`）填充，不重写任何已有字段。
const MIGRATE_V1_TO_V2: &str = r#"
ALTER TABLE filters ADD COLUMN "user" TEXT NOT NULL DEFAULT 'admin';
ALTER TABLE filters ADD COLUMN header_name TEXT;
ALTER TABLE filters ADD COLUMN case_sensitive INTEGER NOT NULL DEFAULT 0 CHECK (case_sensitive IN (0, 1));
CREATE INDEX IF NOT EXISTS idx_filters_user_order ON filters ("user", priority, name);
PRAGMA user_version = 2;
"#;

/// 幂等补齐 `filters.scope`（v2 的增量列，不升 `user_version`）。
///
/// 旧二进制创建的 v2 库没有这一列；用 `PRAGMA table_info` 判断而不是无条件
/// `ALTER TABLE`，重复打开不会报错。`duplicate column name` 也按成功处理，覆盖
/// "检查与执行之间另一个进程已迁移"的竞态。
fn ensure_filter_scope_column(conn: &Connection) -> rusqlite::Result<()> {
    let columns: Vec<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(filters)")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let present = columns
        .iter()
        .any(|column| column.eq_ignore_ascii_case("scope"));
    if !present {
        match conn.execute_batch(
            "ALTER TABLE filters ADD COLUMN scope TEXT NOT NULL DEFAULT 'user' \
             CHECK (scope IN ('user', 'global'));",
        ) {
            Ok(()) => {}
            Err(err) if err.to_string().contains("duplicate column name") => {}
            Err(err) => return Err(err),
        }
    }
    // 索引必须在列存在之后再建（v1/v2 旧库的 SCHEMA_SQL 执行时还没有 scope 列）。
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_filters_scope_order ON filters (scope, priority, name);",
    )
}

/// 用户展示层资料。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub display_name: String,
    pub updated_at: i64,
}

/// 管理库句柄（线程安全，内部单连接串行化）。
#[derive(Debug)]
pub struct AdminDb {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl AdminDb {
    /// 打开（必要时创建）`admin.db` 并初始化 schema。
    pub fn open(path: impl Into<PathBuf>) -> AdminResult<Arc<Self>> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| AdminError::io(parent, e))?;
        }
        let conn = Connection::open(&path)?;
        // 管理库含 BYOD 域名的 DKIM 私钥（`user_domains.dkim_private_pem`），
        // 文件权限固定 0600（同目录下的 WAL/SHM 由 SQLite 按主库权限创建）。
        // 打开后立刻收紧，避免以默认 0644 暴露哪怕一个事务窗口。
        restrict_file_mode(&path)?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(AdminError::internal(format!(
                "无法为 admin.db 启用 WAL（journal_mode={mode}）"
            )));
        }
        conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        match version {
            0 => {
                conn.execute_batch(SCHEMA_SQL)?;
                conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
            }
            1 => {
                // v1 → v2：加列不重建表，旧行/旧索引原地保留。
                conn.execute_batch(MIGRATE_V1_TO_V2)?;
                conn.execute_batch(SCHEMA_SQL)?;
            }
            SCHEMA_VERSION => conn.execute_batch(SCHEMA_SQL)?,
            other => {
                return Err(AdminError::config(format!(
                    "admin.db schema 版本 {other} 与本程序支持的 {SCHEMA_VERSION} 不一致"
                )));
            }
        }
        // v2 内部的可选增量列：旧二进制建的 v2 库没有 `scope`，这里幂等补齐。
        ensure_filter_scope_column(&conn)?;
        Ok(Arc::new(Self {
            path,
            conn: Mutex::new(conn),
        }))
    }

    /// 数据库文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 全部展示名（一次查询，供用户列表使用）。
    pub fn profiles(&self) -> rusqlite::Result<HashMap<String, Profile>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT username, display_name, updated_at FROM user_profiles")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                Profile {
                    display_name: row.get(1)?,
                    updated_at: row.get(2)?,
                },
            ))
        })?;
        let mut out = HashMap::new();
        for row in rows {
            let (username, profile) = row?;
            out.insert(username, profile);
        }
        Ok(out)
    }

    /// 单个用户的展示名。
    pub fn profile(&self, username: &str) -> rusqlite::Result<Option<Profile>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT display_name, updated_at FROM user_profiles WHERE username = ?1")?;
        let mut rows = stmt.query(params![username])?;
        match rows.next()? {
            Some(row) => Ok(Some(Profile {
                display_name: row.get(0)?,
                updated_at: row.get(1)?,
            })),
            None => Ok(None),
        }
    }

    /// 设置/清除展示名；`None` 删除行（三态语义的落库形态）。
    pub fn set_display_name(
        &self,
        username: &str,
        display_name: Option<&str>,
    ) -> rusqlite::Result<()> {
        let conn = self.lock();
        match display_name {
            Some(name) => {
                conn.execute(
                    "INSERT INTO user_profiles (username, display_name, updated_at) VALUES (?1, ?2, ?3) \
                     ON CONFLICT(username) DO UPDATE SET display_name = excluded.display_name, updated_at = excluded.updated_at",
                    params![username, name, now_unix()],
                )?;
            }
            None => {
                conn.execute(
                    "DELETE FROM user_profiles WHERE username = ?1",
                    params![username],
                )?;
            }
        }
        Ok(())
    }

    /// 用户删除时清掉展示名（逻辑外键的级联）。
    pub fn remove_profile(&self, username: &str) -> rusqlite::Result<()> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM user_profiles WHERE username = ?1",
            params![username],
        )?;
        Ok(())
    }

    /// 全部别名的启停状态（缺省视为启用）。
    pub fn alias_states(&self) -> rusqlite::Result<HashMap<String, bool>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT address, enabled FROM alias_state")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? != 0))
        })?;
        let mut out = HashMap::new();
        for row in rows {
            let (address, enabled) = row?;
            out.insert(address, enabled);
        }
        Ok(out)
    }

    /// 记录别名启停状态。
    pub fn set_alias_enabled(&self, address: &str, enabled: bool) -> rusqlite::Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO alias_state (address, enabled, updated_at) VALUES (?1, ?2, ?3) \
             ON CONFLICT(address) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at",
            params![address, enabled, now_unix()],
        )?;
        Ok(())
    }

    /// 别名删除时清掉状态行。
    pub fn remove_alias_state(&self, address: &str) -> rusqlite::Result<()> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM alias_state WHERE address = ?1",
            params![address],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_temp() -> (tempfile::TempDir, Arc<AdminDb>) {
        let dir = tempfile::tempdir().unwrap();
        let db = AdminDb::open(dir.path().join("admin.db")).unwrap();
        (dir, db)
    }

    #[test]
    fn schema_is_created_and_wal_enabled() {
        let (dir, db) = open_temp();
        assert_eq!(db.path(), dir.path().join("admin.db"));
        let conn = db.lock();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' \
                 AND name IN ('user_profiles','alias_state','filters')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 3);
    }

    #[test]
    fn display_name_round_trips_and_clears() {
        let (_dir, db) = open_temp();
        assert_eq!(db.profile("alice").unwrap(), None);
        db.set_display_name("alice", Some("Alice Zhang")).unwrap();
        assert_eq!(
            db.profile("alice").unwrap().map(|p| p.display_name),
            Some("Alice Zhang".to_string())
        );
        db.set_display_name("alice", Some("Alice Z")).unwrap();
        assert_eq!(
            db.profile("alice").unwrap().map(|p| p.display_name),
            Some("Alice Z".to_string())
        );
        db.set_display_name("alice", None).unwrap();
        assert_eq!(db.profile("alice").unwrap(), None);
        assert!(db.profiles().unwrap().is_empty());
    }

    #[test]
    fn profiles_bulk_read() {
        let (_dir, db) = open_temp();
        db.set_display_name("a", Some("甲")).unwrap();
        db.set_display_name("b", Some("乙")).unwrap();
        let map = db.profiles().unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map["a"].display_name, "甲");
        db.remove_profile("a").unwrap();
        assert_eq!(db.profiles().unwrap().len(), 1);
    }

    #[test]
    fn alias_state_defaults_are_absent_then_persisted() {
        let (_dir, db) = open_temp();
        assert!(db.alias_states().unwrap().is_empty());
        db.set_alias_enabled("*@example.org", false).unwrap();
        assert!(!db.alias_states().unwrap()["*@example.org"]);
        db.set_alias_enabled("*@example.org", true).unwrap();
        assert!(db.alias_states().unwrap()["*@example.org"]);
        db.remove_alias_state("*@example.org").unwrap();
        assert!(db.alias_states().unwrap().is_empty());
    }

    #[test]
    fn reopening_keeps_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.db");
        {
            let db = AdminDb::open(&path).unwrap();
            db.set_display_name("alice", Some("Alice")).unwrap();
        }
        let db = AdminDb::open(&path).unwrap();
        assert_eq!(db.profiles().unwrap().len(), 1);
    }

    /// v1 的 filters 表（没有 user / header_name / case_sensitive）。
    const V1_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS user_profiles (
  username TEXT PRIMARY KEY, display_name TEXT NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alias_state (
  address TEXT PRIMARY KEY, enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS filters (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  priority INTEGER NOT NULL,
  field TEXT NOT NULL,
  op TEXT NOT NULL,
  value TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  hits INTEGER NOT NULL DEFAULT 0 CHECK (hits >= 0),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_filters_order ON filters (priority, name);
PRAGMA user_version = 1;
"#;

    fn filter_columns(db: &AdminDb) -> Vec<String> {
        let conn = db.lock();
        let mut stmt = conn.prepare("PRAGMA table_info(filters)").unwrap();
        stmt.query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .map(|row| row.unwrap())
            .collect()
    }

    #[test]
    fn fresh_admin_db_uses_v2_filter_schema() {
        let (_dir, db) = open_temp();
        let version: i64 = db
            .lock()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let columns = filter_columns(&db);
        for expected in ["user", "header_name", "case_sensitive", "scope"] {
            assert!(
                columns.iter().any(|column| column == expected),
                "缺少 v2 列 {expected}: {columns:?}"
            );
        }
    }

    #[test]
    fn migrates_v1_schema_to_v2_preserving_filter_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(V1_SCHEMA).unwrap();
            conn.execute(
                "INSERT INTO filters (id, name, enabled, priority, field, op, value, action, target, hits, created_at, updated_at) \
                 VALUES ('f_old', '旧规则', 1, 10, 'subject', 'contains', 'spam', 'move', 'Junk', 3, 100, 200)",
                [],
            )
            .unwrap();
        }

        let db = AdminDb::open(&path).unwrap();
        let version: i64 = db
            .lock()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION, "迁移后 user_version 必须是 v2");
        let columns = filter_columns(&db);
        for expected in ["user", "header_name", "case_sensitive", "scope"] {
            assert!(
                columns.iter().any(|column| column == expected),
                "{columns:?}"
            );
        }
        let conn = db.lock();
        let (name, owner, header, case_sensitive, hits, scope): (
            String,
            String,
            Option<String>,
            i64,
            i64,
            String,
        ) = conn
            .query_row(
                "SELECT name, \"user\", header_name, case_sensitive, hits, scope FROM filters WHERE id = 'f_old'",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(name, "旧规则", "旧数据字段必须保留");
        assert_eq!(hits, 3);
        assert_eq!(owner, DEFAULT_FILTER_OWNER, "旧行归属默认管理账号");
        assert_eq!(header, None);
        assert_eq!(case_sensitive, 0, "默认大小写不敏感");
        assert_eq!(scope, FILTER_SCOPE_USER, "旧行一律视为用户作用域");
        // 迁移后仍能继续写新行（含归属人）。
        conn.execute(
            "INSERT INTO filters (id, name, enabled, priority, field, op, value, action, target, hits, created_at, updated_at, \"user\") \
             VALUES ('f_new', '新规则', 1, 1, 'from', 'contains', 'x', 'discard', NULL, 0, 1, 1, 'alice')",
            [],
        )
        .unwrap();
    }

    /// 旧二进制创建的 v2 filters 表：有 user / header_name / case_sensitive，但**没有
    /// scope**（本次增量列）。`user_version` 保持 2。
    const V2_SCHEMA_WITHOUT_SCOPE: &str = r#"
CREATE TABLE IF NOT EXISTS user_profiles (
  username TEXT PRIMARY KEY, display_name TEXT NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alias_state (
  address TEXT PRIMARY KEY, enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS filters (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  priority INTEGER NOT NULL,
  field TEXT NOT NULL,
  op TEXT NOT NULL,
  value TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  hits INTEGER NOT NULL DEFAULT 0 CHECK (hits >= 0),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  "user" TEXT NOT NULL DEFAULT 'admin',
  header_name TEXT,
  case_sensitive INTEGER NOT NULL DEFAULT 0 CHECK (case_sensitive IN (0, 1))
);
CREATE INDEX IF NOT EXISTS idx_filters_order ON filters (priority, name);
CREATE INDEX IF NOT EXISTS idx_filters_user_order ON filters ("user", priority, name);
PRAGMA user_version = 2;
"#;

    #[test]
    fn v2_db_without_scope_gets_column_idempotently_and_keeps_user_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(V2_SCHEMA_WITHOUT_SCOPE).unwrap();
            conn.execute(
                "INSERT INTO filters (id, name, enabled, priority, field, op, value, action, target, hits, \
                 created_at, updated_at, \"user\", header_name, case_sensitive) \
                 VALUES ('f_old', '旧规则', 1, 10, 'subject', 'contains', 'spam', 'move', 'Junk', 3, 100, 200, 'alice', NULL, 0)",
                [],
            )
            .unwrap();
        }

        // 第一次打开：补齐 scope 列，旧行保持原字段并视为 user。
        let db = AdminDb::open(&path).unwrap();
        {
            let conn = db.lock();
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION, "增量列不得提升 user_version");
            let (name, owner, scope, hits): (String, String, String, i64) = conn
                .query_row(
                    "SELECT name, \"user\", scope, hits FROM filters WHERE id = 'f_old'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap();
            assert_eq!(name, "旧规则");
            assert_eq!(owner, "alice");
            assert_eq!(scope, FILTER_SCOPE_USER, "旧数据全部视为 user 作用域");
            assert_eq!(hits, 3);
        }
        let columns = filter_columns(&db);
        assert_eq!(
            columns
                .iter()
                .filter(|column| column.as_str() == "scope")
                .count(),
            1,
            "scope 列只能有一份: {columns:?}"
        );

        // 写入一条全局规则，再次打开（模拟重启）数据与作用域都保留。
        {
            let conn = db.lock();
            conn.execute(
                "INSERT INTO filters (id, name, enabled, priority, field, op, value, action, target, hits, \
                 created_at, updated_at, \"user\", header_name, case_sensitive, scope) \
                 VALUES ('f_global', '全局规则', 1, 1, 'from', 'contains', 'x', 'discard', NULL, 0, 1, 1, '', NULL, 0, 'global')",
                [],
            )
            .unwrap();
        }
        drop(db);

        let reopened = AdminDb::open(&path).unwrap();
        let conn = reopened.lock();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION, "重复打开必须幂等");
        let (scope, owner): (String, String) = conn
            .query_row(
                "SELECT scope, \"user\" FROM filters WHERE id = 'f_global'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(scope, FILTER_SCOPE_GLOBAL);
        assert_eq!(owner, GLOBAL_FILTER_OWNER);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM filters", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2, "两次迁移都不能丢行");
    }

    #[test]
    fn fresh_db_accepts_global_scope_and_rejects_unknown_scope() {
        let (_dir, db) = open_temp();
        let conn = db.lock();
        conn.execute(
            "INSERT INTO filters (id, name, enabled, priority, field, op, value, action, target, hits, \
             created_at, updated_at, \"user\", scope) \
             VALUES ('g', 'g', 1, 1, 'subject', 'contains', 'x', 'discard', NULL, 0, 1, 1, '', 'global')",
            [],
        )
        .unwrap();
        let scope: String = conn
            .query_row("SELECT scope FROM filters WHERE id = 'g'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(scope, FILTER_SCOPE_GLOBAL);
        assert!(
            conn.execute(
                "INSERT INTO filters (id, name, enabled, priority, field, op, value, action, target, hits, \
                 created_at, updated_at, \"user\", scope) \
                 VALUES ('bad', 'bad', 1, 1, 'subject', 'contains', 'x', 'discard', NULL, 0, 1, 1, '', 'bogus')",
                [],
            )
            .is_err(),
            "CHECK 约束必须拒绝未知 scope"
        );
    }

    /// 管理库含 BYOD 的 DKIM 私钥，文件权限必须是 0600（`docs/architecture/byod.md` §5）。
    #[test]
    fn admin_db_file_is_owner_only() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let (dir, db) = open_temp();
            let mode = std::fs::metadata(db.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "admin.db 必须 0600，实际 {mode:o}");
            // 重复打开保持幂等（不会把权限改回来）。
            drop(db);
            let reopened = AdminDb::open(dir.path().join("admin.db")).unwrap();
            let mode = std::fs::metadata(reopened.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    /// `user_domains` 是增量表：旧库打开后自动建表，`user_version` 不变。
    #[test]
    fn user_domains_table_is_created_without_bumping_version() {
        let (_dir, db) = open_temp();
        let conn = db.lock();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION, "增量表不得提升 user_version");
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='user_domains'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(exists, 1);
        // CHECK 约束必须拦住未知状态（状态机只允许 4 个值）。
        assert!(
            conn.execute(
                "INSERT INTO user_domains (id, user_id, domain, status, verify_token, \
                 dkim_private_pem, dkim_public_b64, created_at, updated_at) \
                 VALUES ('d_x', 'alice', 'example.org', 'bogus', 't', 'pem', 'pub', 1, 1)",
                [],
            )
            .is_err(),
            "未知 status 必须被 CHECK 拒绝"
        );
    }

    #[test]
    fn rejects_unknown_future_schema_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(V1_SCHEMA).unwrap();
            conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        }
        let err = AdminDb::open(&path).unwrap_err();
        assert!(
            err.to_string().contains("schema 版本"),
            "未知版本必须拒绝打开: {err}"
        );
    }
}
