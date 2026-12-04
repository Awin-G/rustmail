//! `UserAdmin` 的真实实现：基于 `rustmail_auth::UserStore`（argon2id 哈希在 auth 内完成）。
//!
//! # ID 映射
//!
//! web 契约把用户 ID 定义为**不透明字符串 ≤64 字节**；auth 库的主键是自增
//! `users.id`，但对外查询接口全部以 `username` 定位（`find` / `set_password` /
//! `delete_user` …）。本实现因此把 `id == username`（用户名已限定
//! `[a-z0-9._-]{1,64}`，天然满足不透明 ID 的长度与字符集要求）。
//!
//! # 展示名
//!
//! auth 的 `users` 表没有 `display_name` 列（`rustmail-auth` 只存账号与哈希），
//! 展示名落在管理库 `admin.db.user_profiles`（见 `crate::db`）；`updated_at`
//! 取 auth 行与管理行的较大者，保证「只改展示名」也能反映到资源时间。
//!
//! # 阻塞
//!
//! SQLite / argon2 调用全部在 `crate::util::blocking`（`spawn_blocking`）内，
//! 密码明文只在 `authenticate` 的入参与哈希计算中短暂存在，绝不写入日志或错误信息。

use std::sync::Arc;

use async_trait::async_trait;
use rustmail_auth::{AuthError, AuthOutcome, NewUser as AuthNewUser, User as AuthUser, UserStore};
use rustmail_web::backend::types::{
    NewUser, Page, User, UserListQuery, UserPatch, validate_display_name, validate_password,
    validate_quota_mib, validate_username,
};
use rustmail_web::backend::{AuthDecision, BackendError, UserAdmin};
use rustmail_web::timefmt::Ts;

use crate::byod::ByodStore;
use crate::db::{AdminDb, Profile};
use crate::error::{auth_error, db_error, invalid, not_found};
use crate::quota::QuotaCache;
use crate::util::{blocking, contains_ci, resolve_paging};

/// 用户管理后端。
#[derive(Clone)]
pub struct UsersBackend {
    store: UserStore,
    db: Arc<AdminDb>,
    quota: Arc<QuotaCache>,
    default_quota_mib: u64,
    /// 自带域名存储：删除账号时级联清理 `user_domains`（逻辑外键）。
    byod: Option<Arc<ByodStore>>,
}

impl std::fmt::Debug for UsersBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsersBackend")
            .field("db", &self.db.path())
            .field("default_quota_mib", &self.default_quota_mib)
            .finish_non_exhaustive()
    }
}

impl UsersBackend {
    pub fn new(
        store: UserStore,
        db: Arc<AdminDb>,
        quota: Arc<QuotaCache>,
        default_quota_mib: u64,
    ) -> Self {
        Self {
            store,
            db,
            quota,
            default_quota_mib,
            byod: None,
        }
    }

    /// 接线自带域名存储（删除账号时级联清理其自有域名）。
    pub fn with_byod(mut self, byod: Arc<ByodStore>) -> Self {
        self.byod = Some(byod);
        self
    }

    /// auth 用户 + 管理库展示资料 → web `User`。
    fn to_web_user(&self, user: &AuthUser, profile: Option<&Profile>) -> User {
        let updated_at = profile.map(|p| p.updated_at).unwrap_or(user.updated_at);
        User {
            id: user.username.clone(),
            username: user.username.clone(),
            display_name: profile.map(|p| p.display_name.clone()),
            is_admin: user.is_admin,
            enabled: !user.disabled,
            quota_mib: user.quota_mib,
            quota_used_bytes: self.quota.usage(&user.username),
            created_at: Ts(user.created_at),
            updated_at: Ts(updated_at.max(user.updated_at)),
            last_login_at: user.last_login_at.map(Ts),
        }
    }

    fn find_sync(&self, id: &str) -> Result<Option<User>, BackendError> {
        let user = match self.store.find(id) {
            Ok(user) => user,
            // 非法用户名与「不存在」同语义，避免把内部校验细节泄漏成 500。
            Err(AuthError::Username(_)) => return Ok(None),
            Err(err) => return Err(auth_error(err)),
        };
        let Some(user) = user else {
            return Ok(None);
        };
        let profile = self.db.profile(&user.username).map_err(db_error)?;
        Ok(Some(self.to_web_user(&user, profile.as_ref())))
    }

    fn list_sync(&self, query: &UserListQuery) -> Result<Page<User>, BackendError> {
        let mut users = self.store.list().map_err(auth_error)?;
        let profiles = self.db.profiles().map_err(db_error)?;
        users.retain(|user| query.enabled.is_none_or(|want| want != user.disabled));
        if let Some(needle) = query.search.as_deref() {
            users.retain(|user| {
                let display = profiles
                    .get(&user.username)
                    .map(|p| p.display_name.as_str())
                    .unwrap_or_default();
                contains_ci(&user.username, needle) || contains_ci(display, needle)
            });
        }
        users.sort_by(|a, b| a.username.cmp(&b.username));

        let total = users.len() as u64;
        let (page, per_page, offset, limit) = resolve_paging(query.paging, total);
        let items: Vec<User> = users
            .iter()
            .skip(offset)
            .take(limit)
            .map(|user| self.to_web_user(user, profiles.get(&user.username)))
            .collect();
        Ok(Page::new(items, page, per_page, total))
    }

    fn create_sync(&self, req: NewUser) -> Result<User, BackendError> {
        // web 层已校验一轮；后端再校验一次（纵深防御，也方便测试直接调 trait）。
        let username = validate_username(&req.username).map_err(|e| invalid(e.to_string()))?;
        validate_password(&req.password).map_err(|e| invalid(e.to_string()))?;
        let display_name = validate_display_name(req.display_name.as_deref())
            .map_err(|e| invalid(e.to_string()))?;
        let quota_mib = validate_quota_mib(req.quota_mib.unwrap_or(self.default_quota_mib))
            .map_err(|e| invalid(e.to_string()))?;

        let auth_user = self
            .store
            .create_user_full(&AuthNewUser {
                username: &username,
                password: &req.password,
                quota_mib: Some(quota_mib),
                is_admin: req.is_admin.unwrap_or(false),
                disabled: !req.enabled.unwrap_or(true),
            })
            .map_err(auth_error)?;
        self.db
            .set_display_name(&username, display_name.as_deref())
            .map_err(db_error)?;
        tracing::info!(event = "admin_user_created", user = %username, "管理面板创建用户");
        let profile = self.db.profile(&username).map_err(db_error)?;
        Ok(self.to_web_user(&auth_user, profile.as_ref()))
    }

    fn update_sync(&self, id: &str, patch: UserPatch) -> Result<User, BackendError> {
        if patch.is_empty() {
            return Err(invalid("请求体为空：至少要修改一个字段"));
        }
        let existing = match self.store.find(id) {
            Ok(Some(user)) => user,
            Ok(None) | Err(AuthError::Username(_)) => return Err(not_found("用户")),
            Err(err) => return Err(auth_error(err)),
        };
        let username = existing.username.clone();

        // 先完成全部校验，再写库，避免留下「改了一半」的账号。
        let display_update = match &patch.display_name {
            Some(raw) => {
                let normalized =
                    validate_display_name(raw.as_deref()).map_err(|e| invalid(e.to_string()))?;
                Some(normalized)
            }
            None => None,
        };
        let quota_update = match patch.quota_mib {
            Some(quota) => Some(validate_quota_mib(quota).map_err(|e| invalid(e.to_string()))?),
            None => None,
        };
        let disables_admin = existing.is_admin
            && !existing.disabled
            && (patch.enabled == Some(false) || patch.is_admin == Some(false));
        if disables_admin {
            let other_admins = self
                .store
                .list()
                .map_err(auth_error)?
                .into_iter()
                .filter(|u| u.is_admin && !u.disabled && u.username != username)
                .count();
            if other_admins == 0 {
                return Err(BackendError::Conflict(
                    "不能禁用或降级最后一个启用中的管理员".to_string(),
                ));
            }
        }

        if let Some(quota) = quota_update {
            self.store.set_quota(&username, quota).map_err(auth_error)?;
        }
        if let Some(is_admin) = patch.is_admin {
            self.store
                .set_admin(&username, is_admin)
                .map_err(auth_error)?;
        }
        if let Some(enabled) = patch.enabled {
            self.store
                .set_disabled(&username, !enabled)
                .map_err(auth_error)?;
        }
        if let Some(display_name) = display_update {
            self.db
                .set_display_name(&username, display_name.as_deref())
                .map_err(db_error)?;
        }
        self.find_sync(&username)?.ok_or_else(|| not_found("用户"))
    }

    fn delete_sync(&self, id: &str) -> Result<(), BackendError> {
        let existing = match self.store.find(id) {
            Ok(Some(user)) => user,
            Ok(None) | Err(AuthError::Username(_)) => return Err(not_found("用户")),
            Err(err) => return Err(auth_error(err)),
        };
        if existing.is_admin && !existing.disabled {
            let enabled_admins = self
                .store
                .list()
                .map_err(auth_error)?
                .into_iter()
                .filter(|u| u.is_admin && !u.disabled)
                .count();
            if enabled_admins <= 1 {
                return Err(BackendError::Conflict(
                    "不能删除最后一个启用中的管理员".to_string(),
                ));
            }
        }
        let removed = self
            .store
            .delete_user(&existing.username)
            .map_err(auth_error)?;
        if !removed {
            return Err(not_found("用户"));
        }
        self.db
            .remove_profile(&existing.username)
            .map_err(db_error)?;
        // 逻辑外键级联：删账号同时删掉它的自有域名（否则域名被"已删账号"永久占用）。
        if let Some(byod) = &self.byod {
            byod.remove_for_user(&existing.username)
                .map_err(|err| BackendError::Internal(err.to_string()))?;
        }
        self.quota.invalidate(&existing.username);
        tracing::info!(event = "admin_user_deleted", user = %existing.username, "管理面板删除用户");
        Ok(())
    }

    fn set_password_sync(&self, id: &str, password: &str) -> Result<(), BackendError> {
        validate_password(password).map_err(|e| invalid(e.to_string()))?;
        self.store
            .set_password(id, password)
            .map_err(|err| match err {
                AuthError::UserNotFound(_) | AuthError::Username(_) => not_found("用户"),
                other => auth_error(other),
            })?;
        tracing::info!(event = "admin_password_changed", user = %id, "管理面板修改密码");
        Ok(())
    }

    fn authenticate_sync(
        &self,
        username: &str,
        password: &str,
    ) -> Result<AuthDecision, BackendError> {
        let outcome = self
            .store
            .authenticate(username, password)
            .map_err(auth_error)?;
        match outcome {
            // 客户端可能用 `user@domain` 或混合大小写登录（旧邮件客户端习惯）：
            // 后续查库必须用认证结果里的**规范用户名**，否则 `@` 会触发
            // `AuthError::Username`，面板把密码正确的登录误判成 401。
            AuthOutcome::Ok { username, .. } => {
                let user = match self.store.find(&username) {
                    Ok(Some(user)) => user,
                    Ok(None) | Err(AuthError::Username(_)) => return Ok(AuthDecision::Rejected),
                    Err(err) => return Err(auth_error(err)),
                };
                let profile = self.db.profile(&user.username).map_err(db_error)?;
                Ok(AuthDecision::User(
                    self.to_web_user(&user, profile.as_ref()),
                ))
            }
            // 旧密码：不放行登录，但账号级不计失败、不锁号（由 auth 层保证）。
            // 日志只在 web 层打（带 peer_ip，fail2ban 不匹配），这里不重复记。
            AuthOutcome::StalePassword => Ok(AuthDecision::StalePassword),
            // 凭据错误 / 禁用 / 锁定统一拒绝（web 层统一 401，防账号枚举）。
            AuthOutcome::BadCredentials | AuthOutcome::Disabled | AuthOutcome::Locked { .. } => {
                Ok(AuthDecision::Rejected)
            }
        }
    }
}

#[async_trait]
impl UserAdmin for UsersBackend {
    async fn list_users(&self, query: &UserListQuery) -> Result<Page<User>, BackendError> {
        let backend = self.clone();
        let query = query.clone();
        blocking(move || backend.list_sync(&query)).await
    }

    async fn get_user(&self, id: &str) -> Result<Option<User>, BackendError> {
        let backend = self.clone();
        let id = id.to_string();
        blocking(move || backend.find_sync(&id)).await
    }

    async fn create_user(&self, req: NewUser) -> Result<User, BackendError> {
        let backend = self.clone();
        blocking(move || backend.create_sync(req)).await
    }

    async fn update_user(&self, id: &str, patch: UserPatch) -> Result<User, BackendError> {
        let backend = self.clone();
        let id = id.to_string();
        blocking(move || backend.update_sync(&id, patch)).await
    }

    async fn delete_user(&self, id: &str) -> Result<(), BackendError> {
        let backend = self.clone();
        let id = id.to_string();
        blocking(move || backend.delete_sync(&id)).await
    }

    async fn set_password(&self, id: &str, password: &str) -> Result<(), BackendError> {
        let backend = self.clone();
        let id = id.to_string();
        let password = password.to_string();
        blocking(move || backend.set_password_sync(&id, &password)).await
    }

    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<AuthDecision, BackendError> {
        let backend = self.clone();
        let username = username.to_string();
        let password = password.to_string();
        blocking(move || backend.authenticate_sync(&username, &password)).await
    }

    async fn touch_login(&self, _user: &User) -> Result<(), BackendError> {
        // `UserStore::authenticate` 成功时已经原子更新 `last_login_at`，
        // 这里无需重复写库；保留实现是为了让语义显式（并避免默认 no-op 被误读）。
        Ok(())
    }
}
