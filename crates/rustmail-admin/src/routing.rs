//! `RoutingAdmin` 的真实实现：内置域来自配置（只读）+ 别名落在 `rustmail-auth` 的
//! `aliases` 表（`address → target_user`，含 catch-all `*@domain`）。
//!
//! # 别名 ID
//!
//! `aliases` 的主键是 `address`，没有独立数值 ID；web 契约把别名 ID 定义为不透明
//! 字符串，因此本实现令 `id == address`（`*@domain` 形式同样适用）。地址长度上限
//! 253（DNS），但 web 层对 ID 有 ≤64 字节的入参校验，超长地址只能列出、不能经
//! `/api/aliases/{id}` 删除——见 crate 文档「已知缺口」。
//!
//! # `enabled` / `target`
//!
//! - auth 的 `aliases` 表没有 `enabled` 列；启停状态存在管理库 `alias_state` 表
//!   （见 `crate::db`）。**注意**：投递层目前只读 auth 表，`enabled=false` 的
//!   约束要等投递管线接入管理库后才生效（见 crate 文档「已知缺口」）。
//! - `target` 既可以是本地用户名，也可以是完整邮件地址：后者拆成
//!   `target_user`（本地部分，必须存在）+ `forward_to`（完整地址，auth 的转发预留列）。
//!
//! # BYOD
//!
//! `create_domain` / `delete_domain` 不覆盖，保留 trait 默认实现：
//! `501 not_implemented` 与 `403 read_only_resource`（`web-api.md` §5.3/§5.4）。

use std::sync::Arc;

use async_trait::async_trait;
use rustmail_auth::{AuthError, UserStore};
use rustmail_web::backend::types::{
    Alias, AliasListQuery, Domain, DomainKind, DomainStatus, NewAlias, Page, validate_alias_target,
    validate_domain_name, validate_email_address, validate_username,
};
use rustmail_web::backend::{BackendError, RoutingAdmin};
use rustmail_web::timefmt::Ts;

use crate::db::AdminDb;
use crate::error::{auth_error, db_error, invalid, not_found};
use crate::util::{blocking, contains_ci, resolve_paging, safe_key};

/// 内置域配置（从 `rustmail-core::ServerConfig::domains` 转换）。
#[derive(Debug, Clone, Default)]
pub struct RoutingConfig {
    /// `server.domains`，按配置顺序，第一个默认是主域。
    pub domains: Vec<String>,
    /// 显式主域（不填则取 `domains[0]`）。
    pub primary: Option<String>,
    /// DKIM selector（仅展示；DKIM 私钥加载在 M5 之后接入）。
    pub dkim_selector: Option<String>,
    /// 私钥是否已加载。
    pub dkim_present: bool,
}

impl RoutingConfig {
    pub fn new(domains: Vec<String>) -> Self {
        Self {
            domains,
            ..Self::default()
        }
    }
}

/// 域名与别名后端。
#[derive(Clone)]
pub struct RoutingBackend {
    store: UserStore,
    db: Arc<AdminDb>,
    config: RoutingConfig,
    created_at: Ts,
}

impl std::fmt::Debug for RoutingBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutingBackend")
            .field("domains", &self.config.domains)
            .field("db", &self.db.path())
            .finish_non_exhaustive()
    }
}

impl RoutingBackend {
    pub fn new(store: UserStore, db: Arc<AdminDb>, config: RoutingConfig) -> Self {
        let mut config = config;
        config.domains = config
            .domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        if config.primary.is_none() {
            config.primary = config.domains.first().cloned();
        }
        Self {
            store,
            db,
            config,
            created_at: Ts::now(),
        }
    }

    fn is_local_domain(&self, domain: &str) -> bool {
        self.config.domains.iter().any(|d| d == domain)
    }

    fn list_domains_sync(&self) -> Vec<Domain> {
        let primary = self.config.primary.clone();
        self.config
            .domains
            .iter()
            .map(|name| Domain {
                name: name.clone(),
                kind: DomainKind::Builtin,
                status: DomainStatus::Active,
                is_primary: primary.as_deref() == Some(name.as_str()),
                dkim_selector: self.config.dkim_selector.clone(),
                dkim_present: self.config.dkim_present,
                created_at: self.created_at,
                note: None,
            })
            .collect()
    }

    fn list_aliases_sync(&self, query: &AliasListQuery) -> Result<Page<Alias>, BackendError> {
        let aliases = self.store.list_aliases().map_err(auth_error)?;
        let states = self.db.alias_states().map_err(db_error)?;
        let mut items: Vec<Alias> = aliases
            .into_iter()
            .map(|alias| {
                let enabled = states.get(&alias.address).copied().unwrap_or(true);
                let target = alias
                    .forward_to
                    .clone()
                    .unwrap_or_else(|| alias.target_user.clone());
                Alias {
                    id: alias.address.clone(),
                    address: alias.address,
                    target,
                    enabled,
                    created_at: Ts(alias.created_at),
                }
            })
            .filter(|alias| {
                query.search.as_deref().is_none_or(|needle| {
                    contains_ci(&alias.address, needle) || contains_ci(&alias.target, needle)
                })
            })
            .collect();
        items.sort_by(|a, b| a.address.cmp(&b.address));

        let total = items.len() as u64;
        let (page, per_page, offset, limit) = resolve_paging(query.paging, total);
        let page_items = items.into_iter().skip(offset).take(limit).collect();
        Ok(Page::new(page_items, page, per_page, total))
    }

    /// 目标账号必须已存在（auth 的外键只在 target_user 上，forward_to 不校验）。
    fn require_local_user(&self, username: &str) -> Result<String, BackendError> {
        let username = validate_username(username).map_err(|e| invalid(e.to_string()))?;
        match self.store.find(&username) {
            Ok(Some(_)) => Ok(username),
            Ok(None) => Err(invalid(format!("目标账号不存在：{username}"))),
            Err(AuthError::Username(_)) => Err(invalid(format!("目标账号不存在：{username}"))),
            Err(err) => Err(auth_error(err)),
        }
    }

    fn create_alias_sync(&self, req: NewAlias) -> Result<Alias, BackendError> {
        let address = req.address.trim();
        let enabled = req.enabled.unwrap_or(true);
        let target = req.target.trim();

        // catch-all 扩展：web 的地址校验器不接受 `*@`，但 CLI/测试可以直接构造；
        // 契约 §5.5 明确 别名 支持 `*@domain`，这里做兼容。
        if let Some(catch_all_domain) = address.strip_prefix("*@") {
            let domain =
                validate_domain_name(catch_all_domain).map_err(|e| invalid(e.to_string()))?;
            if !self.is_local_domain(&domain) {
                return Err(invalid(format!("域名不在本机域列表：{domain}")));
            }
            if target.contains('@') {
                return Err(invalid("catch-all 的 target 必须是本地用户名"));
            }
            let target_user = self.require_local_user(target)?;
            let key = format!("*@{domain}");
            self.ensure_alias_absent(&key)?;
            self.store
                .set_catch_all(&domain, &target_user)
                .map_err(|err| match err {
                    AuthError::UserNotFound(_) => invalid("目标账号不存在"),
                    other => auth_error(other),
                })?;
            self.persist_alias_state(&key, enabled)?;
            return Ok(Alias {
                id: key.clone(),
                address: key,
                target: target_user,
                enabled,
                created_at: Ts::now(),
            });
        }

        let address = validate_email_address(address).map_err(|e| invalid(e.to_string()))?;
        let (_, domain) = address
            .split_once('@')
            .ok_or_else(|| invalid("地址必须包含 @"))?;
        if !self.is_local_domain(domain) {
            return Err(invalid(format!("域名不在本机域列表：{domain}")));
        }
        let target = validate_alias_target(target).map_err(|e| invalid(e.to_string()))?;
        self.ensure_alias_absent(&address)?;

        let (target_user, forward_to) = match target.split_once('@') {
            Some((local, _)) => (self.require_local_user(local)?, Some(target.clone())),
            None => (self.require_local_user(&target)?, None),
        };
        self.store
            .set_alias_with_forward(&address, &target_user, forward_to.as_deref())
            .map_err(|err| match err {
                AuthError::UserNotFound(_) => invalid("目标账号不存在"),
                other => auth_error(other),
            })?;
        self.persist_alias_state(&address, enabled)?;
        tracing::info!(event = "admin_alias_created", address = %address, "管理面板创建别名");
        Ok(Alias {
            id: address.clone(),
            address,
            target,
            enabled,
            created_at: Ts::now(),
        })
    }

    fn ensure_alias_absent(&self, address: &str) -> Result<(), BackendError> {
        let aliases = self.store.list_aliases().map_err(auth_error)?;
        if aliases.iter().any(|a| a.address == address) {
            return Err(BackendError::Conflict(format!("别名已存在：{address}")));
        }
        Ok(())
    }

    /// 启用是默认值，只为「停用」保留状态行（表里不含噪声行）。
    fn persist_alias_state(&self, address: &str, enabled: bool) -> Result<(), BackendError> {
        if enabled {
            self.db.remove_alias_state(address).map_err(db_error)
        } else {
            self.db.set_alias_enabled(address, false).map_err(db_error)
        }
    }

    fn delete_alias_sync(&self, id: &str) -> Result<(), BackendError> {
        let key = safe_key(id)?;
        let removed = self.store.remove_alias(&key).map_err(|err| match err {
            AuthError::InvalidAlias(message) => invalid(message),
            other => auth_error(other),
        })?;
        if !removed {
            return Err(not_found("别名"));
        }
        self.db.remove_alias_state(&key).map_err(db_error)?;
        tracing::info!(event = "admin_alias_deleted", address = %key, "管理面板删除别名");
        Ok(())
    }
}

#[async_trait]
impl RoutingAdmin for RoutingBackend {
    async fn list_domains(&self) -> Result<Vec<Domain>, BackendError> {
        Ok(self.list_domains_sync())
    }

    async fn list_aliases(&self, query: &AliasListQuery) -> Result<Page<Alias>, BackendError> {
        let backend = self.clone();
        let query = query.clone();
        blocking(move || backend.list_aliases_sync(&query)).await
    }

    async fn create_alias(&self, req: NewAlias) -> Result<Alias, BackendError> {
        let backend = self.clone();
        blocking(move || backend.create_alias_sync(req)).await
    }

    async fn delete_alias(&self, id: &str) -> Result<(), BackendError> {
        let backend = self.clone();
        let id = id.to_string();
        blocking(move || backend.delete_alias_sync(&id)).await
    }
}
