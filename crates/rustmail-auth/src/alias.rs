//! 别名与收件地址解析。
//!
//! 表 `aliases(address -> target_user)` 支持三种形态：
//!
//! | 形态 | `address` | `is_catch_all` | 含义 |
//! |---|---|---|---|
//! | 精确别名 | `sales@example.com` | 0 | 该地址投给 `target_user` |
//! | catch-all | `*@example.com` | 1 | 该域下**所有**未命中地址投给 `target_user` |
//! | 转发预留 | 任意 | 0/1 | `forward_to` 非空时由投递层转发（MVP 只存不投） |
//!
//! 解析优先级：精确别名 → catch-all → 同名本地账号 → 未知。
//! 别名先于同名账号，便于"停用某地址改投他人"而不删账号。

use rusqlite::{Connection, params};
use rustmail_core::Mailbox;

use crate::error::{AuthError, Result};
use crate::now_unix;
use crate::store::UserStore;
use crate::user::validate_username;

const SELECT_ALIAS: &str = "SELECT address, target_user, is_catch_all, forward_to, created_at, updated_at FROM aliases WHERE address = ?1";
const SELECT_ALL_ALIASES: &str = "SELECT address, target_user, is_catch_all, forward_to, created_at, updated_at FROM aliases ORDER BY address";
const UPSERT_ALIAS: &str = "INSERT INTO aliases (address, target_user, is_catch_all, forward_to, created_at, updated_at) \
  VALUES (?1, ?2, ?3, ?4, ?5, ?5) \
  ON CONFLICT(address) DO UPDATE SET target_user = excluded.target_user, is_catch_all = excluded.is_catch_all, forward_to = excluded.forward_to, updated_at = excluded.updated_at";
const DELETE_ALIAS: &str = "DELETE FROM aliases WHERE address = ?1";

/// 别名记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    /// 规范化地址；catch-all 为 `*@domain`。
    pub address: String,
    pub target_user: String,
    pub is_catch_all: bool,
    /// 预留：外部转发目标（MVP 不投递）。
    pub forward_to: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// 收件地址解析结果，SMTP 投递层据此决定本地投递还是拒绝。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressResolution {
    /// 地址就是本地账号名（`alice@example.com` → `alice`）。
    Direct { user: String },
    /// 精确别名。
    Alias {
        target_user: String,
        forward_to: Option<String>,
    },
    /// 域名级 catch-all。
    CatchAll {
        target_user: String,
        forward_to: Option<String>,
    },
    /// 既无别名也无对应账号。
    Unknown,
}

/// 把普通别名地址规范化为 `local@domain` 小写形式。
pub fn normalize_alias_address(address: &str) -> Result<String> {
    Mailbox::parse(address)
        .map(|m| m.canonical())
        .map_err(|e| AuthError::InvalidAlias(e.to_string()))
}

/// 把 catch-all 域规范化为 `*@domain` 键。
fn catch_all_key(domain: &str) -> Result<(String, String)> {
    let domain = rustmail_core::normalize_domain(domain)
        .map_err(|e| AuthError::InvalidAlias(e.to_string()))?;
    Ok((format!("*@{domain}"), domain))
}

impl UserStore {
    /// 添加/更新精确别名（无转发）。
    ///
    /// `target_user` 必须已存在（外键约束）。
    ///
    /// # 阻塞
    ///
    /// SQLite 读写，必须 `spawn_blocking`。
    pub fn set_alias(&self, address: &str, target_user: &str) -> Result<()> {
        self.set_alias_with_forward(address, target_user, None)
    }

    /// 添加/更新精确别名，可选转发目标（预留）。
    ///
    /// # 阻塞
    ///
    /// SQLite 读写，必须 `spawn_blocking`。
    pub fn set_alias_with_forward(
        &self,
        address: &str,
        target_user: &str,
        forward_to: Option<&str>,
    ) -> Result<()> {
        let address = normalize_alias_address(address)?;
        self.upsert_alias(&address, target_user, false, forward_to)
    }

    /// 设置域名 catch-all：`*@domain` 的所有未命中地址投给 `target_user`。
    ///
    /// # 阻塞
    ///
    /// SQLite 读写，必须 `spawn_blocking`。
    pub fn set_catch_all(&self, domain: &str, target_user: &str) -> Result<()> {
        let (key, _) = catch_all_key(domain)?;
        self.upsert_alias(&key, target_user, true, None)
    }

    /// 删除别名；返回是否真的存在。
    ///
    /// # 阻塞
    ///
    /// SQLite 写入，必须 `spawn_blocking`。
    pub fn remove_alias(&self, address: &str) -> Result<bool> {
        let trimmed = address.trim();
        let address = match trimmed.strip_prefix("*@") {
            Some(domain) => catch_all_key(domain)?.0,
            None => normalize_alias_address(trimmed)?,
        };
        let conn = self.connect()?;
        Ok(conn.execute(DELETE_ALIAS, params![address])? > 0)
    }

    /// 列出全部别名。
    ///
    /// # 阻塞
    ///
    /// SQLite 读，必须 `spawn_blocking`。
    pub fn list_aliases(&self) -> Result<Vec<Alias>> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(SELECT_ALL_ALIASES)?;
        let rows = stmt.query_map([], alias_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// 解析收件地址：精确别名 → catch-all → 同名账号 → 未知。
    ///
    /// # 阻塞
    ///
    /// SQLite 读，必须 `spawn_blocking`。
    pub fn resolve(&self, address: &str) -> Result<AddressResolution> {
        let mailbox =
            Mailbox::parse(address).map_err(|e| AuthError::InvalidAlias(e.to_string()))?;
        let conn = self.connect()?;
        if let Some(alias) = lookup_alias(&conn, &mailbox.canonical())? {
            return Ok(if alias.is_catch_all {
                AddressResolution::CatchAll {
                    target_user: alias.target_user,
                    forward_to: alias.forward_to,
                }
            } else {
                AddressResolution::Alias {
                    target_user: alias.target_user,
                    forward_to: alias.forward_to,
                }
            });
        }
        let (key, _) = catch_all_key(mailbox.domain())?;
        if let Some(alias) = lookup_alias(&conn, &key)? {
            return Ok(AddressResolution::CatchAll {
                target_user: alias.target_user,
                forward_to: alias.forward_to,
            });
        }
        let local = mailbox.local().to_owned();
        if validate_username(&local).is_ok() && self.find_conn(&conn, &local)?.is_some() {
            return Ok(AddressResolution::Direct { user: local });
        }
        Ok(AddressResolution::Unknown)
    }

    fn upsert_alias(
        &self,
        address: &str,
        target_user: &str,
        is_catch_all: bool,
        forward_to: Option<&str>,
    ) -> Result<()> {
        let target_user = validate_username(target_user)?.to_owned();
        let forward_to = match forward_to {
            Some(dest) => Some(normalize_alias_address(dest)?),
            None => None,
        };
        let now = now_unix();
        let conn = self.connect()?;
        if self.find_conn(&conn, &target_user)?.is_none() {
            return Err(AuthError::UserNotFound(target_user));
        }
        conn.execute(
            UPSERT_ALIAS,
            params![address, target_user, is_catch_all, forward_to, now],
        )
        .map_err(map_fk_error)?;
        tracing::info!(
            event = "alias_updated",
            address,
            target_user,
            is_catch_all,
            "别名已更新"
        );
        Ok(())
    }
}

fn lookup_alias(conn: &Connection, address: &str) -> Result<Option<Alias>> {
    let mut stmt = conn.prepare_cached(SELECT_ALIAS)?;
    let mut rows = stmt.query(params![address])?;
    match rows.next()? {
        Some(row) => Ok(Some(alias_from_row(row)?)),
        None => Ok(None),
    }
}

fn alias_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Alias> {
    Ok(Alias {
        address: row.get(0)?,
        target_user: row.get(1)?,
        is_catch_all: row.get(2)?,
        forward_to: row.get(3)?,
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

/// 外键失败（目标账号已被并发删除）映射为 `UserNotFound`。
fn map_fk_error(err: rusqlite::Error) -> AuthError {
    if let rusqlite::Error::SqliteFailure(e, _) = &err
        && e.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return AuthError::UserNotFound("别名目标账号".into());
    }
    AuthError::Db(err)
}
