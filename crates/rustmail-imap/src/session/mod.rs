//! IMAP 会话状态机（`RFC 3501 §3`、`imap-core.md` §3）。
//!
//! 设计要点：
//! - **单任务串行执行**：命令按到达顺序执行，untagged 应答只在命令边界/`NOOP`/
//!   `CHECK`/`IDLE` 期间推送（`imap-core.md` §12.3）；`FETCH`/`STORE`/`SEARCH`
//!   执行期间**绝不**推送 `EXPUNGE`（§12.2）。
//! - **类型化状态守卫**：命令 → 状态的合法性集中在 `Session::execute` 的 match 里，
//!   错状态统一 `BAD`（§3.2 S1）。
//! - **内存**：读缓冲 4K→64K（`transport::Io`），FETCH 按 64K 块流式写文件，
//!   邮件正文永不整封进内存。
//! - **存储**：一律经 `rustmail-store`，阻塞调用 `spawn_blocking`（`AGENTS.md` §3）。

mod append;
mod auth;
mod dispatch;
mod fetch;
mod framing_error;
mod idle;
mod mailbox;
mod quota;
mod search;
mod sort;
mod spill;
pub(crate) mod storecmd;
mod sync;

use std::collections::HashSet;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustmail_store::{
    Flags, Keywords, MailboxMeta, Store, StoreError, StoreRegistry, normalize_mailbox_name,
};

use crate::ast::{AString, ParsedCommand, SequenceSet};
use crate::auth::Authenticator;
use crate::error::{ErrorClass, ParseError};
use crate::parser::{CommandParser, Framing, FramingEvent, ParserConfig};
use crate::response::{BadReason, FatalReason, ImapError, NoReason};
use crate::transport::{Io, PlainStream};
use crate::utf7;
pub use spill::SpillBudget;
use spill::{SpillLease, SpillSink};

pub use sync::{EventBus, MailboxEvent, MailboxEventKind, Shutdown};
pub(crate) use sync::{ExistsPolicy, SyncPlan, SyncWatermark};

/// 连接级配置（`docs/architecture/overview.md` §5 `[limits]`）。
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// 问候语里的服务器名（不得泄露版本/内网信息，`imap-extensions.md` §2.7.1）。
    pub server_name: String,
    /// 明文连接是否允许 `LOGIN`（993 由 nginx 终结时后端为信任明文，置 `true`）。
    pub allow_plaintext_login: bool,
    /// 认证失败后的恒定延迟（`imap-core.md` §7.6 S5）。
    pub auth_delay: Duration,
    /// 单连接允许的认证失败次数；达到后 `NO` + `* BYE` 断开。
    pub max_auth_failures: u32,
    /// 空闲自动登出（`RFC 3501 §5.4`：≥ 30 分钟）。
    pub idle_timeout: Duration,
    /// `IDLE` 期间轮询索引的间隔（SMTP/外部投递不经过事件总线，轮询兜底）。
    pub idle_poll_interval: Duration,
    /// 并发连接上限（`serve::Server` 用信号量控制）。
    pub max_connections: usize,
    /// 单个来源 IP 的同时连接上限（[`crate::serve::PerIpLimiter`] 控制，安全审计 M-2）。
    ///
    /// 全局 `max_connections` 仍是硬上限；本项防止单个 IP 占满全部连接。
    /// 默认 64（与 `[limits] max_connections_per_ip` 一致）。
    pub max_connections_per_ip: usize,
    /// `APPEND` 接受的单封上限（与 store 的 `max_message_size` 保持同值）。
    pub append_limit: u64,
    /// 层次分隔符（与 `LIST`/`NAMESPACE`/`CREATE` 三处统一，`imap-extensions.md` §2.3.1）。
    pub delimiter: u8,
    /// 个人命名空间前缀（单用户单域为 `""`）。
    pub namespace_prefix: String,
    /// 头部读取上限（`BODY[HEADER*]`/`ENVELOPE`；`imap-core.md` §13 的近似约束）。
    pub max_header_bytes: u64,
    /// 单次 `SEARCH` 的扫描字节预算（`imap-core.md` §13：256 MiB）。
    pub search_scan_bytes: u64,
    /// 单次 `SEARCH` 的时长预算（§13：10 秒）。
    pub search_time_limit: Duration,
    /// 跨会话通知通道容量（有界，`AGENTS.md` §4）。
    pub event_capacity: usize,
    /// 单连接解析内存预算（KiB，对应 `limits.per_connection_memory_kib`）。
    ///
    /// 用来推导内联字面量上限（见 [`ServerConfig::parser_config`]），并在会话
    /// 读命令时做一次硬预算检查：命令行 + 内联字面量 + 未消费读缓冲超预算即断连。
    /// 默认 256（`docs/architecture/memory-budget.md` §4）。
    pub per_connection_memory_kib: u64,
    /// 全服务器外置字面量落盘预算（跨连接共享，默认 512 MiB，审计 B-2）。
    pub spill_budget: Arc<SpillBudget>,
    /// 外置字面量临时目录；`None` = 系统 `temp_dir()`（测试/运维可指向专用盘）。
    pub spill_dir: Option<std::path::PathBuf>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            server_name: "rustmail".to_string(),
            allow_plaintext_login: true,
            auth_delay: Duration::from_millis(250),
            max_auth_failures: 5,
            idle_timeout: Duration::from_secs(30 * 60),
            idle_poll_interval: Duration::from_secs(1),
            max_connections: 1024,
            max_connections_per_ip: 64,
            append_limit: 50 * 1024 * 1024,
            delimiter: b'/',
            namespace_prefix: String::new(),
            // 单连接活跃内存预算 256 KiB（memory-budget.md §3）：筛选类 section 的缓冲上限。
            max_header_bytes: 256 * 1024,
            search_scan_bytes: 256 * 1024 * 1024,
            search_time_limit: Duration::from_secs(10),
            event_capacity: sync::EVENT_CHANNEL_CAPACITY,
            per_connection_memory_kib: 256,
            spill_budget: Arc::new(SpillBudget::new(512 * 1024 * 1024)),
            spill_dir: None,
        }
    }
}

impl ServerConfig {
    /// 解析层上限：按单连接解析预算（`per_connection_memory_kib`）推导内联字面量上限。
    pub fn parser_config(&self) -> ParserConfig {
        ParserConfig::new(crate::limits::Limits::for_connection(
            self.per_connection_memory_kib,
        ))
    }

    /// 单连接解析内存预算（字节），下限 [`crate::limits::MIN_PARSE_BUDGET`]。
    pub(crate) fn parse_budget_bytes(&self) -> usize {
        usize::try_from(self.per_connection_memory_kib.saturating_mul(1024))
            .unwrap_or(usize::MAX)
            .max(crate::limits::MIN_PARSE_BUDGET)
    }

    /// 外置字面量临时目录（`spill_dir` 兜底到系统 `temp_dir()`）。
    fn spill_root(&self) -> std::path::PathBuf {
        self.spill_dir.clone().unwrap_or_else(std::env::temp_dir)
    }
}

/// 四状态机（`RFC 3501 §3.1`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    NotAuthenticated,
    Authenticated,
    Selected,
    Logout,
}

/// 当前选中的 mailbox 会话状态。
///
/// `meta.uidnext` / `meta.highest_modseq` 同时是增量重同步的水位（见
/// [`sync::SyncWatermark`]）：所有 `uids` 中的 UID 都 `< uidnext`，所有已知删除
/// 的 `modseq` 都 `<= highest_modseq`。invariant 由 `sync` 模块维护。
pub(crate) struct Selected {
    pub(crate) mailbox: String,
    pub(crate) read_only: bool,
    pub(crate) meta: MailboxMeta,
    pub(crate) uids: Vec<u32>,
    pub(crate) recent: HashSet<u32>,
    /// 其他会话删除、待安全点推送的 UID（`imap-core.md` §12.2）：事件合并后的唯一
    /// 逐 UID 状态；新增/flag 变化不需要记账，安全点的水位比较统一发现。
    pub(crate) pending_expunge: Vec<u32>,
    /// 增量水位不可信（事件通道 `Lagged` / `RENAME` / 水位安全阀），下次必须全量重算。
    pub(crate) needs_full_resync: bool,
    /// 上次全量重算的时刻（安全阀见 [`sync::FULL_RESYNC_INTERVAL`]）。
    pub(crate) last_full_sync: Instant,
}

impl Selected {
    fn seq_of(&self, uid: u32) -> Option<u32> {
        self.uids
            .iter()
            .position(|candidate| *candidate == uid)
            .map(|index| index as u32 + 1)
    }

    fn max_uid(&self) -> u32 {
        self.uids.last().copied().unwrap_or(0)
    }
}

/// 一条命令执行后的连接去向。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Continue,
    Close,
}

/// IMAP 会话。
pub struct Session {
    config: Arc<ServerConfig>,
    io: Io,
    framing: Framing,
    parser: CommandParser,
    state: State,
    user: Option<String>,
    store: Option<Arc<Store>>,
    registry: Arc<StoreRegistry>,
    authenticator: Arc<dyn Authenticator>,
    tls_upgrader: Option<Arc<dyn crate::auth::TlsUpgrader>>,
    tls_active: bool,
    selection: Option<Selected>,
    events: tokio::sync::broadcast::Receiver<MailboxEvent>,
    bus: Arc<EventBus>,
    session_id: u64,
    auth_failures: u32,
    shutdown: Arc<Shutdown>,
    peer: String,
    /// 外置字面量（`APPEND` 大邮件）落盘的临时路径。
    spill_path: Option<std::path::PathBuf>,
    /// 本次外置字面量的磁盘预算租约；持有到临时文件被删除（审计 B-2）。
    spill_lease: Option<Arc<SpillLease>>,
    spill_counter: u64,
    /// `ENABLE CONDSTORE` 是否已生效（RFC 5161 §3）。
    condstore_enabled: bool,
    /// `ENABLE QRESYNC` 是否已生效（隐含 CONDSTORE，RFC 7162 §3.2.3）。
    qresync_enabled: bool,
}

/// 进程级 spill 文件序号：会话 id 在单进程内可能重复（每个 EventBus 各自从 1 起，
/// 测试里同一进程有多个 server 实例），仅靠 pid+session_id 会撞名导致并发测试互删临时文件。
static SPILL_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl Session {
    /// 构造会话（由 [`crate::serve::serve_connection`] 调用）。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        stream: Box<dyn PlainStream>,
        config: Arc<ServerConfig>,
        registry: Arc<StoreRegistry>,
        authenticator: Arc<dyn Authenticator>,
        tls_upgrader: Option<Arc<dyn crate::auth::TlsUpgrader>>,
        bus: Arc<EventBus>,
        shutdown: Arc<Shutdown>,
        peer: String,
    ) -> Self {
        // 能力串始终宣告 LITERAL+，解析器/分帧层必须同步开启（RFC 2088 §3）。
        let parser = CommandParser::new(config.parser_config().with_literal_plus(true));
        let mut framing = Framing::new(parser.config().limits.clone());
        framing.set_literal_plus(true);
        let events = bus.subscribe();
        let session_id = bus.next_session_id();
        Self {
            config,
            io: Io::new(stream),
            framing,
            parser,
            state: State::NotAuthenticated,
            user: None,
            store: None,
            registry,
            authenticator,
            tls_upgrader,
            tls_active: false,
            selection: None,
            events,
            bus,
            session_id,
            auth_failures: 0,
            shutdown,
            peer,
            spill_path: None,
            spill_lease: None,
            spill_counter: 0,
            condstore_enabled: false,
            qresync_enabled: false,
        }
    }

    /// 把会话标记为**初始即处于 TLS 保护下**（隐式 TLS 监听器，如 993 端口）。
    ///
    /// 默认 `false`（明文连接；`STARTTLS` 成功后由会话自己置 `true`）。置 `true` 后：
    /// - `capabilities()` 不含 `STARTTLS`、不含 `LOGINDISABLED`，且始终宣告 `AUTH=PLAIN`；
    /// - `LOGIN`/`AUTHENTICATE` 不受 `allow_plaintext_login` 限制（连接已被 TLS 保护）；
    /// - `STARTTLS` 命令回 tagged `BAD`，不会进入第二次 TLS 握手。
    ///
    /// `tls_upgrader` 在隐式 TLS 会话里可以是 `None` 或 `Some`（`Some` 仅由二进制层
    /// 按监听器复用同一份 `ConnectionContext` 时出现，能力串与命令行为不受影响）。
    pub fn with_tls_active(mut self, active: bool) -> Self {
        self.tls_active = active;
        self
    }

    /// 连接主循环：问候 → 读命令 → 执行 → 关闭。
    pub async fn run(&mut self) -> io::Result<()> {
        self.greet().await?;
        tracing::debug!(peer = %self.peer, session = self.session_id, "IMAP 会话开始");
        loop {
            if self.state == State::Logout {
                return Ok(());
            }
            let command = match self.next_command().await {
                Ok(Some(parsed)) => parsed,
                Ok(None) => return Ok(()),
                Err(error) => {
                    self.handle_fatal(&error).await;
                    return Ok(());
                }
            };
            let tag = command.tag_bytes().to_vec();
            let result = self.execute(&command).await;
            self.cleanup_spill();
            self.io.shrink_idle();
            match result {
                Ok(Outcome::Continue) => {}
                Ok(Outcome::Close) => return Ok(()),
                Err(error) => {
                    if self.respond_error(&tag, &error).await? {
                        // 致命错误：respond_error 只写 tagged BAD，BYE 统一由 handle_fatal 发。
                        self.handle_fatal(&error).await;
                        return Ok(());
                    }
                }
            }
        }
    }

    // --------------------------------------------------------------- 问候

    async fn greet(&mut self) -> io::Result<()> {
        let capabilities = self.capabilities();
        self.io.put_str("* OK [CAPABILITY ");
        self.io.put_str(&capabilities);
        self.io.put_str("] ");
        self.io.put_str(&self.config.server_name);
        self.io.put_str(" IMAP4rev1 ready\r\n");
        self.io.flush().await
    }

    /// 能力串由**会话状态**生成（`imap-core.md` §7.1、`imap-extensions.md` §0.3 第 1 条）。
    pub(crate) fn capabilities(&self) -> String {
        let mut capabilities: Vec<&str> = vec![
            "IMAP4rev1",
            "LITERAL+",
            "SASL-IR",
            "IDLE",
            "NAMESPACE",
            "CHILDREN",
            "UNSELECT",
            "UIDPLUS",
            "MOVE",
            "ID",
            "ENABLE",
            // 同步与检索扩展（`imap-extensions.md` §4.1；宣告即实现）。
            "CONDSTORE",
            "QRESYNC",
            "SORT",
            "THREAD=REFERENCES",
            "THREAD=ORDEREDSUBJECT",
            "QUOTA=RES-STORAGE",
        ];
        if !self.tls_active && !self.config.allow_plaintext_login {
            capabilities.push("LOGINDISABLED");
        }
        if self.tls_upgrader.is_some() && !self.tls_active {
            capabilities.push("STARTTLS");
        }
        if self.tls_active || self.config.allow_plaintext_login {
            capabilities.push("AUTH=PLAIN");
        }
        capabilities.join(" ")
    }

    // ------------------------------------------------------------ 命令读取

    /// 读一条完整命令；返回 `None` 表示对端关闭。
    async fn next_command(&mut self) -> Result<Option<ParsedCommand>, ImapError> {
        loop {
            self.install_spill_sink();
            let event = match self.framing.advance(self.io.buffer_mut()) {
                Ok(event) => event,
                Err(error) => {
                    // 分帧错误：先回**带客户端 tag 的 BAD**，再决定连接去向
                    // （`RFC 3501 §4.1`/§7.1.3；细节见 `framing_error` 模块）。
                    match self.handle_framing_error(&error).await? {
                        framing_error::Disposition::Continue => continue,
                        framing_error::Disposition::Close(reason) => {
                            return Err(ImapError::Fatal(reason));
                        }
                    }
                }
            };
            // `per_connection_memory_kib` 的解析缓冲执行点（审计 B-1 / 上次 I-4）：
            // 命令行 + 内联字面量 + 尚未消费的读缓冲超过单连接预算就断开。
            let buffered = self
                .framing
                .buffered_bytes()
                .saturating_add(self.io.buffered_len());
            if buffered > self.config.parse_budget_bytes() {
                tracing::warn!(
                    peer = %self.peer,
                    session = self.session_id,
                    buffered,
                    budget = self.config.parse_budget_bytes(),
                    "IMAP 单连接解析缓冲超预算，断开"
                );
                return Err(ImapError::Fatal(FatalReason::TooLarge("connection buffer")));
            }
            match event {
                FramingEvent::NeedMore { .. } => {
                    if !self.read_some().await? {
                        return Ok(None);
                    }
                }
                FramingEvent::Continuation { .. } => {
                    self.io.put_str("+ Ready for literal data\r\n");
                    self.io
                        .flush()
                        .await
                        .map_err(|error| fatal_io(error, "write continuation"))?;
                }
                FramingEvent::Complete(frame) => {
                    let tag = tag_prefix(&frame.line);
                    // 命令已完整分帧（含全部 literal），语法错误可以安全地回 BAD 后继续。
                    return match self.parser.parse_frame(frame) {
                        Ok(parsed) => Ok(Some(parsed)),
                        Err(error) => {
                            tracing::debug!(
                                peer = %self.peer,
                                session = self.session_id,
                                error = %error,
                                "IMAP 命令解析失败"
                            );
                            let mapped = map_parse_error(&error);
                            self.respond_error(&tag, &mapped)
                                .await
                                .map_err(|error| fatal_io(error, "write parse error response"))?;
                            continue;
                        }
                    };
                }
            }
        }
    }

    /// 从 socket 读一块（带空闲超时与优雅关闭）。
    async fn read_some(&mut self) -> Result<bool, ImapError> {
        tokio::select! {
            biased;
            () = self.shutdown.wait() => {
                Err(ImapError::Fatal(FatalReason::Shutdown("server shutting down")))
            }
            result = tokio::time::timeout(self.config.idle_timeout, self.io.read_more()) => {
                match result {
                    Err(_) => Err(ImapError::Fatal(FatalReason::Timeout)),
                    Ok(Err(error)) => Err(fatal_io(error, "read command")),
                    Ok(Ok(0)) => Ok(false),
                    Ok(Ok(_)) => Ok(true),
                }
            }
        }
    }

    // ------------------------------------------------------------ 命令分发

    pub(crate) fn astring_bytes(&self, command: &ParsedCommand, string: &AString) -> Vec<u8> {
        command.str_cow(string).into_owned()
    }

    /// 邮箱名：modified UTF-7 → UTF-8 内部名（只在边界解码一次）。
    pub(crate) fn decode_mailbox(
        &self,
        command: &ParsedCommand,
        string: &AString,
    ) -> Result<String, ImapError> {
        let raw = self.astring_bytes(command, string);
        let decoded = utf7::decode(&raw).ok_or(ImapError::Bad(BadReason::Syntax(
            "mailbox name is not valid modified UTF-7",
        )))?;
        normalize_mailbox_name(&decoded)
            .map_err(|_| ImapError::No(NoReason::Cannot("invalid mailbox name")))
    }

    pub(crate) fn take_selected(&mut self) -> Result<Selected, ImapError> {
        self.selection
            .take()
            .ok_or(ImapError::Bad(BadReason::WrongState(
                "mailbox not selected",
            )))
    }

    pub(crate) fn restore_selected(&mut self, selected: Selected) {
        if self.state == State::Selected {
            self.selection = Some(selected);
        }
    }

    /// 进入 Selected 状态（`SELECT`/`EXAMINE` 成功后调用）；`read_only` 存在 `Selected` 里。
    pub(crate) fn enter_selected(&mut self, selected: Selected) {
        self.selection = Some(selected);
        self.state = State::Selected;
    }

    pub(crate) fn leave_selected(&mut self) {
        self.selection = None;
        if self.state == State::Selected {
            self.state = State::Authenticated;
        }
    }

    pub(crate) fn is_read_only(&self) -> bool {
        self.selection.as_ref().is_some_and(|sel| sel.read_only)
    }

    pub(crate) fn store(&self) -> Result<Arc<Store>, ImapError> {
        self.store
            .clone()
            .ok_or(ImapError::Bad(BadReason::WrongState("not authenticated")))
    }

    pub(crate) fn bus(&self) -> &Arc<EventBus> {
        &self.bus
    }

    pub(crate) fn session_id(&self) -> u64 {
        self.session_id
    }

    pub(crate) fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// `ENABLE QRESYNC` 是否已生效（决定 `EXPUNGE` 是否改发 `VANISHED`）。
    pub(crate) fn qresync_enabled(&self) -> bool {
        self.qresync_enabled
    }

    /// `ENABLE CONDSTORE` 是否已生效（本实现对未 ENABLE 的客户端也接受
    /// `CHANGEDSINCE`/`UNCHANGEDSINCE`，因为能力串里宣告了 CONDSTORE；
    /// 这里只用于 `* ENABLED` 回显与测试断言）。
    pub(crate) fn condstore_enabled(&self) -> bool {
        self.condstore_enabled
    }

    pub(crate) fn set_enabled(&mut self, condstore: bool, qresync: bool) {
        self.condstore_enabled = condstore;
        self.qresync_enabled = qresync;
    }

    /// 阻塞存储/文件操作统一入口（`AGENTS.md` §3：async 上下文禁止阻塞 IO）。
    pub(crate) async fn store_call<T, F>(&self, work: F) -> Result<T, ImapError>
    where
        F: FnOnce(&Store) -> Result<T, StoreError> + Send + 'static,
        T: Send + 'static,
    {
        let store = self.store()?;
        tokio::task::spawn_blocking(move || work(store.as_ref()))
            .await
            .map_err(|error| ImapError::No(NoReason::ServerBug(join_error(error))))?
            .map_err(map_store_error)
    }

    /// 解析 `sequence set`；返回 `(seqno, uid)` 对（升序、去重）。
    pub(crate) fn resolve_uids(
        selected: &Selected,
        set: &SequenceSet,
        uid_mode: bool,
    ) -> Vec<(u32, u32)> {
        if uid_mode {
            let max_uid = selected.max_uid();
            let mut resolved = Vec::new();
            for (low, high) in set.resolve(max_uid) {
                for (index, uid) in selected.uids.iter().enumerate() {
                    if *uid >= low && *uid <= high {
                        resolved.push((index as u32 + 1, *uid));
                    }
                }
            }
            resolved
        } else {
            let max_seq = selected.uids.len() as u32;
            let mut resolved = Vec::new();
            for (low, high) in set.resolve(max_seq) {
                for seq in low..=high {
                    if let Some(uid) = selected.uids.get(seq as usize - 1) {
                        resolved.push((seq, *uid));
                    }
                }
            }
            resolved
        }
    }

    // ---------------------------------------------------------- 外置字面量

    /// 注册外置字面量 sink（**只在认证后**，审计 B-2）。
    ///
    /// 未认证阶段不注册 sink：`framing` 遇到超过内联阈值（未认证另有 8 KiB 上限）
    /// 的字面量会直接 `NO [TOOBIG]` + 断开，不会在 `temp_dir()` 落任何文件。
    fn install_spill_sink(&mut self) {
        if self.state == State::NotAuthenticated || self.spill_path.is_some() {
            return;
        }
        self.spill_counter += 1;
        let seq = SPILL_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = self.config.spill_root().join(format!(
            "rustmail-imap-{}-{}-{}-{seq}.lit",
            std::process::id(),
            self.session_id,
            self.spill_counter
        ));
        let lease = Arc::new(SpillLease::new(Arc::clone(&self.config.spill_budget)));
        self.spill_path = Some(path.clone());
        self.spill_lease = Some(Arc::clone(&lease));
        self.framing.set_spill_sink(Box::new(SpillSink::new(
            path,
            self.config.append_limit,
            lease,
        )));
    }

    pub(crate) fn spill_path(&self) -> Option<&std::path::Path> {
        self.spill_path.as_deref()
    }

    fn cleanup_spill(&mut self) {
        if let Some(path) = self.spill_path.take() {
            let _ = std::fs::remove_file(path);
        }
        // 文件删掉之后才归还磁盘预算（sink 析构时预算仍被本会话持有）。
        self.spill_lease = None;
    }

    // ------------------------------------------------------------ 原始行读

    /// 读取一条原始行（`AUTHENTICATE` 的 base64 应答）。
    ///
    /// 直接读 `io` 缓冲，不经过 framing；保留未消费字节。`IDLE` 的 `DONE` 走
    /// [`read_raw_line_io`]（它需要和事件通道一起 `select!`）。
    pub(crate) async fn read_auth_line(&mut self) -> Result<Option<Vec<u8>>, ImapError> {
        loop {
            if let Some(line) = try_take_line(&mut self.io) {
                return Ok(Some(line));
            }
            if self.io.buffered_len() > 8 * 1024 {
                return Err(ImapError::Fatal(FatalReason::TooLarge("auth response")));
            }
            tokio::select! {
                biased;
                () = self.shutdown.wait() => {
                    return Err(ImapError::Fatal(FatalReason::Shutdown("server shutting down")));
                }
                result = tokio::time::timeout(self.config.idle_timeout, self.io.read_more()) => {
                    match result {
                        Err(_) => return Err(ImapError::Fatal(FatalReason::Timeout)),
                        Ok(Err(error)) => return Err(fatal_io(error, "read auth line")),
                        Ok(Ok(0)) => return Ok(None),
                        Ok(Ok(_)) => {}
                    }
                }
            }
        }
    }

    /// 流式写文件区间（64 KiB 块，有界通道深度 2；`imap-core.md` §14.5）。
    pub(crate) async fn stream_file_range(
        &mut self,
        path: std::path::PathBuf,
        offset: u64,
        len: u64,
    ) -> Result<(), ImapError> {
        let (sender, mut receiver) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
        let producer = tokio::task::spawn_blocking(move || -> io::Result<()> {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = std::fs::File::open(&path)?;
            file.seek(SeekFrom::Start(offset))?;
            let mut remaining = len;
            let mut buffer = vec![0u8; 64 * 1024];
            while remaining > 0 {
                let take = remaining.min(buffer.len() as u64) as usize;
                let read = file.read(&mut buffer[..take])?;
                if read == 0 {
                    break;
                }
                if sender.blocking_send(buffer[..read].to_vec()).is_err() {
                    break;
                }
                remaining -= read as u64;
            }
            Ok(())
        });
        while let Some(chunk) = receiver.recv().await {
            self.io
                .write_chunk(&chunk)
                .await
                .map_err(|error| fatal_io(error, "write literal"))?;
        }
        producer
            .await
            .map_err(|error| ImapError::Fatal(FatalReason::Protocol(join_error(error))))?
            .map_err(|error| fatal_io(error, "read message"))?;
        Ok(())
    }

    /// 解析 mailbox 文件路径（`cur/` 优先，`new/` 兜底）。
    pub(crate) fn message_path(
        paths: &rustmail_store::MailboxPaths,
        filename: &str,
    ) -> std::path::PathBuf {
        let cur = paths.cur.join(filename);
        if cur.exists() {
            cur
        } else {
            paths.new.join(filename)
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // 连接中途断开时清理外置字面量临时文件（`APPEND` 大邮件）。
        if let Some(path) = self.spill_path.take() {
            let _ = std::fs::remove_file(path);
        }
        // 租约随会话一起释放（最后一个 `Arc` 析构时归还预算）。
        self.spill_lease = None;
    }
}

/// 取命令行前缀里的 tag（**不修改**命令行，解析器还要自己解析 tag）。
fn tag_prefix(line: &[u8]) -> Vec<u8> {
    let end = line
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap_or(line.len());
    if end == 0 {
        // 空行 / 无 tag：按 untagged `*` 回 BAD（RFC 3501 §2.2.1、§4.1）。
        b"*".to_vec()
    } else {
        line[..end].to_vec()
    }
}

fn find_crlf(buffer: &[u8]) -> Option<usize> {
    buffer.windows(2).position(|window| window == b"\r\n")
}

/// 从 `io` 缓冲里取出完整的一行（不含 CRLF）；不足一行返回 `None`。
pub(crate) fn try_take_line(io: &mut Io) -> Option<Vec<u8>> {
    let end = find_crlf(io.buffered())?;
    let mut line = io.buffered()[..end].to_vec();
    io.consume(end + 2);
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Some(line)
}

/// 直接读一条原始行（`IDLE` 的 `DONE`）；不处理超时/关闭，由调用方 `select!` 负责。
pub(crate) async fn read_raw_line_io(io: &mut Io) -> Result<Option<Vec<u8>>, ImapError> {
    loop {
        if let Some(line) = try_take_line(io) {
            return Ok(Some(line));
        }
        if io.buffered_len() > 8 * 1024 {
            return Err(ImapError::Fatal(FatalReason::TooLarge("idle line")));
        }
        match io.read_more().await {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(error) => return Err(fatal_io(error, "read idle line")),
        }
    }
}

pub(crate) fn map_parse_error(error: &ParseError) -> ImapError {
    match error {
        // 资源上限：BAD +（能重同步时）连接继续，而不是 `BYE` 断开
        // （`imap-core.md` §13 的上限表要求 BAD；`RFC 3501 §7.1.3`）。
        ParseError::LineTooLong { .. } => ImapError::Bad(BadReason::Limit("command line too long")),
        ParseError::SequenceSetTooManyEntries { .. } => {
            ImapError::Bad(BadReason::Limit("too many sequence set entries"))
        }
        // 行结束符/字面量协商错误：文本要能定位，否则客户端只看到通用 BAD。
        ParseError::BareLf => ImapError::Bad(BadReason::Protocol(
            "line ending must be CRLF (got bare LF)",
        )),
        ParseError::BareCr => ImapError::Bad(BadReason::Protocol(
            "line ending must be CRLF (got bare CR)",
        )),
        ParseError::LiteralPlusNotAllowed => ImapError::Bad(BadReason::Protocol(
            "non-synchronizing literal requires LITERAL+",
        )),
        ParseError::Literal8NotAllowed => ImapError::Bad(BadReason::Protocol(
            "literal8 requires the BINARY extension",
        )),
        // `NO [TOOBIG]` + 断开是 `imap-core.md` §13 对单字面量超限的规定。
        ParseError::LiteralTooBig { .. } => ImapError::No(NoReason::TooBig),
        _ => match error.class() {
            ErrorClass::BadKeepAlive => ImapError::Bad(BadReason::Syntax("tag too long")),
            ErrorClass::Bad => ImapError::Bad(BadReason::Syntax("malformed command")),
            ErrorClass::NoTooBig => ImapError::No(NoReason::TooBig),
        },
    }
}

pub(crate) fn map_store_error(error: StoreError) -> ImapError {
    match error {
        StoreError::MailboxNotFound(_) => ImapError::No(NoReason::MailboxNotFound),
        StoreError::MailboxExists(_) => ImapError::No(NoReason::AlreadyExists),
        StoreError::CannotDeleteInbox => ImapError::No(NoReason::Cannot("cannot delete INBOX")),
        StoreError::MailboxHasChildren(_) => {
            ImapError::No(NoReason::Cannot("mailbox has inferior hierarchical names"))
        }
        StoreError::InvalidRename(_) => ImapError::No(NoReason::Cannot("invalid rename target")),
        StoreError::InvalidKeyword(_) => ImapError::No(NoReason::Cannot("invalid keyword")),
        StoreError::MessageNotFound { .. } => ImapError::No(NoReason::MessageNotFound),
        StoreError::OverQuota { .. } => ImapError::No(NoReason::OverQuota),
        StoreError::MessageTooLarge { .. } => ImapError::No(NoReason::TooBig),
        StoreError::InvalidMailboxName(_) | StoreError::InvalidUser(_) => {
            ImapError::No(NoReason::Cannot("invalid mailbox name"))
        }
        StoreError::UidExhausted { .. } => ImapError::No(NoReason::ServerBug("UID exhausted")),
        other => {
            tracing::error!(error = %other, "存储操作失败");
            ImapError::No(NoReason::ServerBug("storage failure"))
        }
    }
}

pub(crate) fn fatal_io(error: io::Error, context: &str) -> ImapError {
    if error.kind() == io::ErrorKind::BrokenPipe || error.kind() == io::ErrorKind::ConnectionReset {
        ImapError::Fatal(FatalReason::Protocol("connection closed"))
    } else {
        tracing::debug!(error = %error, context, "连接 I/O 错误");
        ImapError::Fatal(FatalReason::Protocol("connection I/O error"))
    }
}

fn join_error(error: tokio::task::JoinError) -> &'static str {
    tracing::error!(error = %error, "阻塞任务失败");
    "blocking task failed"
}

/// `ast::Flag` → 持久化 store flags（keyword 与 `\Recent` 不落库）。
pub(crate) fn map_ast_flag(flag: &crate::ast::Flag) -> Option<Flags> {
    use crate::ast::Flag;
    match flag {
        Flag::Seen => Some(Flags::SEEN),
        Flag::Answered => Some(Flags::ANSWERED),
        Flag::Flagged => Some(Flags::FLAGGED),
        Flag::Deleted => Some(Flags::DELETED),
        Flag::Draft => Some(Flags::DRAFT),
        Flag::Recent | Flag::OtherSystem(_) | Flag::Keyword(_) => None,
    }
}

/// `FLAGS (...)` 文本（系统 flag + 自定义 keyword + `\Recent` 会话态）。
pub(crate) fn render_flags(io: &mut Io, flags: Flags, keywords: &Keywords, recent: bool) {
    io.put_str("FLAGS (");
    let mut first = true;
    for (flag, name) in [
        (Flags::SEEN, "\\Seen"),
        (Flags::ANSWERED, "\\Answered"),
        (Flags::FLAGGED, "\\Flagged"),
        (Flags::DELETED, "\\Deleted"),
        (Flags::DRAFT, "\\Draft"),
        (Flags::RECENT, "\\Recent"),
    ] {
        let present = flags.contains(flag) || (flag == Flags::RECENT && recent);
        if present {
            if !first {
                io.put_str(" ");
            }
            first = false;
            io.put_str(name);
        }
    }
    for keyword in keywords.iter() {
        if !first {
            io.put_str(" ");
        }
        first = false;
        io.put_str(keyword);
    }
    io.put_str(")");
}

/// `ast::Flag` → 自定义 keyword 名（系统 flag / `\Recent` / 未知 `\Foo` 返回 `None`）。
pub(crate) fn map_ast_keyword(
    flag: &crate::ast::Flag,
    arena: &crate::ast::CommandArena,
) -> Option<String> {
    let crate::ast::Flag::Keyword(raw) = flag else {
        return None;
    };
    let bytes = raw.resolve(arena).as_bytes()?;
    std::str::from_utf8(bytes).ok().map(str::to_string)
}
