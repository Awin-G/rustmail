//! rustmail-core：配置、错误、地址规范化、日志与指标基础设施。
//!
//! 本 crate 不依赖任何协议实现，被 store / smtp / imap / pop3 / web 共用。

#![forbid(unsafe_code)]

pub mod address;
pub mod config;
pub mod error;
pub mod logging;

pub use address::{AddressError, Mailbox, normalize_domain};
pub use config::{
    AuthConfig, Config, ConfigError, LimitsConfig, ListenConfig, MemoryConfig, QueueConfig,
    ServerConfig, StorageConfig, TlsConfig,
};
pub use error::CoreError;
pub use logging::init_logging;
