//! 管理 API 的后端数据源抽象。
//!
//! **本 crate 不依赖 `rustmail-store` / `rustmail-smtp` / `rustmail-auth` 的内部实现**：
//! 二进制层把各子系统的适配器注入 [`Backends`]，web 层只认这组 trait。
//! 这样做的收益：
//! - 协议/存储实现可以独立演进，web 只依赖稳定契约；
//! - 路由层单测用 [`mem::MemoryBackend`] 即可，不需要真实磁盘 / SQLite；
//! - 依赖方向保持 `rustmail → rustmail-web →（trait）`，不存在 web → store 的耦合。
//!
//! # 实现约定
//!
//! - trait 方法都是 `async`（`async_trait`）。实现方**必须**把磁盘 / SQLite / 密码哈希
//!   这类阻塞操作放进 `spawn_blocking` 或专用阻塞池，不得在 async 上下文直接做阻塞 IO
//!   （`AGENTS.md` §3）。
//! - 失败用 [`BackendError`] 表达语义（not found / conflict / read-only / unsupported），
//!   web 层映射为统一错误码；**不要**把 `anyhow`/字符串错误直接穿出来。
//! - 列表查询的分页与过滤条件已归一化（[`Paging`]），实现方只需分页切片。

pub mod mem;
mod traits;
pub mod types;

pub use traits::{
    AuditSource, AuthDecision, ByodAdmin, ByodError, FilterAdmin, GlobalFilterAdmin,
    LoginNameAdmin, LoginNameError, LoginResolver, QueueAdmin, RoutingAdmin, StatsSource,
    UserAdmin,
};
pub use types::*;

/// 后端语义错误（web 层映射见 `src/error.rs`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    NotFound(String),
    Conflict(String),
    Invalid(String),
    /// 资源存在但只读（例如内置域名）。
    ReadOnly(String),
    /// 契约已定义、实现未启用（例如 BYOD）。
    Unsupported(String),
    Forbidden(String),
    /// 内部错误；细节只进日志，不返回客户端。
    Internal(String),
}

impl BackendError {
    pub fn internal(err: impl std::fmt::Display) -> Self {
        Self::Internal(err.to_string())
    }

    pub fn not_found(what: impl Into<String>) -> Self {
        Self::NotFound(what.into())
    }
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendError::NotFound(m)
            | BackendError::Conflict(m)
            | BackendError::Invalid(m)
            | BackendError::ReadOnly(m)
            | BackendError::Unsupported(m)
            | BackendError::Forbidden(m)
            | BackendError::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for BackendError {}

/// 注入到 axum 服务的全部数据源。二进制层在构造 [`crate::AppState`] 时填充。
#[derive(Clone)]
pub struct Backends {
    pub users: std::sync::Arc<dyn UserAdmin>,
    pub routing: std::sync::Arc<dyn RoutingAdmin>,
    pub queue: std::sync::Arc<dyn QueueAdmin>,
    pub stats: std::sync::Arc<dyn StatsSource>,
    pub audit: std::sync::Arc<dyn AuditSource>,
    pub filters: std::sync::Arc<dyn FilterAdmin>,
}

impl std::fmt::Debug for Backends {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Backends { users, routing, queue, stats, audit, filters }")
    }
}
