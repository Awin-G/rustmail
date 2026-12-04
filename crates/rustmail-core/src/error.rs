//! 统一错误类型。
//!
//! 协议层错误必须能映射到 SMTP/IMAP 应答码，因此这里不出现"自由文本错误"，
//! 每个变体都带明确语义（见 docs/protocol/*.md 的应答码总表）。

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("配置错误: {0}")]
    Config(#[from] crate::config::ConfigError),

    #[error("I/O 错误（{path}）: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("地址解析错误: {0}")]
    Address(#[from] crate::address::AddressError),

    #[error("资源超限: {0}")]
    ResourceExhausted(String),

    #[error("权限不足: {0}")]
    Forbidden(String),
}

impl CoreError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
