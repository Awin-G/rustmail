//! 命令分发与状态守卫（`imap-core.md` §3.2 S1：错状态统一 `BAD`）。
//!
//! 拆出本文件只为满足"单文件 ≤ 900 行"；`execute` 是唯一的命令入口，
//! 状态合法性集中在这一个 match 里，handler 只看自己的语义。

use std::io;

use crate::ast::{Command, ParsedCommand};
use crate::parser::{CommandParser, Framing};
use crate::response::{BadReason, FatalReason, ImapError, NoReason};
use crate::session::{Outcome, Session, State, fatal_io};

/// 这条命令的应答是否要求"当前 mailbox 的一致视图"（seqno 映射 / 消息集合）。
///
/// 只有这些命令（以及 `NOOP`/`CHECK`/`IDLE`，见 [`Session::execute`] 与 `idle` 模块）
/// 会在执行前把合并后的跨会话变更落成 untagged 应答；其余命令的边界只做事件折叠，
/// 不访问索引——这是 APPEND 并发不再被跨会话重同步拖慢的关键（`benchmark.md` §5.7.5）。
fn needs_consistent_view(command: &Command) -> bool {
    matches!(
        command,
        Command::Fetch { .. }
            | Command::Store { .. }
            | Command::Search(_)
            | Command::Sort { .. }
            | Command::Thread { .. }
            | Command::Copy { .. }
            | Command::Move { .. }
            | Command::Expunge
            | Command::UidExpunge { .. }
            | Command::Close
    )
}

impl Session {
    pub(crate) async fn execute(&mut self, command: &ParsedCommand) -> Result<Outcome, ImapError> {
        let tag = command.tag_bytes().to_vec();
        let parsed = command.command();
        // 命令边界只**折叠**事件（O(事件数)，不访问索引）；真正的重同步按命令语义
        // 推迟到需要一致视图的应答之前，或由 `NOOP`/`CHECK`/`IDLE` 显式触发。
        self.drain_events();
        if needs_consistent_view(parsed) {
            self.sync_selected(true).await?;
        }
        match parsed {
            Command::Capability => {
                let capabilities = self.capabilities();
                self.io.put_str("* CAPABILITY ");
                self.io.put_str(&capabilities);
                self.io.put_crlf();
                self.finish_ok(&tag, None, "CAPABILITY completed").await
            }
            Command::Noop => {
                // NOOP 是唯一的新邮件轮询点（RFC 3501 §6.1.2）：无条件与索引核对，
                // 覆盖"SMTP/外部工具直接投递，不走本进程事件总线"的情况。
                self.sync_selected(true).await?;
                self.finish_ok(&tag, None, "NOOP completed").await
            }
            Command::Logout => self.cmd_logout(&tag).await,
            Command::StartTls => {
                self.require_not_authenticated("STARTTLS")?;
                self.cmd_starttls(&tag).await
            }
            Command::Authenticate { .. } => {
                self.require_not_authenticated("AUTHENTICATE")?;
                self.cmd_authenticate(command, &tag).await
            }
            Command::Login { .. } => {
                self.require_not_authenticated("LOGIN")?;
                self.cmd_login(command, &tag).await
            }
            Command::Select { .. } => {
                self.require_authenticated("SELECT/EXAMINE")?;
                self.cmd_select(command, &tag).await
            }
            Command::Sort { .. } => {
                self.require_selected("SORT")?;
                self.cmd_sort(command, &tag).await
            }
            Command::Thread { .. } => {
                self.require_selected("THREAD")?;
                self.cmd_thread(command, &tag).await
            }
            Command::GetQuotaRoot { .. } => {
                self.require_authenticated("GETQUOTAROOT")?;
                self.cmd_getquota_root(command, &tag).await
            }
            Command::GetQuota { .. } => {
                self.require_authenticated("GETQUOTA")?;
                self.cmd_getquota(command, &tag).await
            }
            Command::SetQuota { .. } => {
                self.require_authenticated("SETQUOTA")?;
                self.cmd_setquota(command, &tag).await
            }
            Command::Status { .. } => {
                self.require_authenticated("STATUS")?;
                self.cmd_status(command, &tag).await
            }
            Command::List { .. } => {
                self.require_authenticated("LIST")?;
                self.cmd_list(command, &tag, false).await
            }
            Command::Lsub { .. } => {
                self.require_authenticated("LSUB")?;
                self.cmd_list(command, &tag, true).await
            }
            Command::Create { .. } => {
                self.require_authenticated("CREATE")?;
                self.cmd_create(command, &tag).await
            }
            Command::Delete { .. } => {
                self.require_authenticated("DELETE")?;
                self.cmd_delete(command, &tag).await
            }
            Command::Rename { .. } => {
                self.require_authenticated("RENAME")?;
                self.cmd_rename(command, &tag).await
            }
            Command::Subscribe { .. } => {
                self.require_authenticated("SUBSCRIBE")?;
                self.cmd_subscribe(command, &tag, true).await
            }
            Command::Unsubscribe { .. } => {
                self.require_authenticated("UNSUBSCRIBE")?;
                self.cmd_subscribe(command, &tag, false).await
            }
            Command::Append { .. } => {
                self.require_authenticated("APPEND")?;
                self.cmd_append(command, &tag).await
            }
            Command::Namespace => {
                self.require_authenticated("NAMESPACE")?;
                self.cmd_namespace(&tag).await
            }
            Command::Enable { .. } => {
                self.require_authenticated("ENABLE")?;
                self.cmd_enable(command, &tag).await
            }
            Command::Id { .. } => self.cmd_id(command, &tag).await,
            Command::Compress { .. } => {
                self.require_authenticated("COMPRESS")?;
                Err(ImapError::No(NoReason::Cannot(
                    "COMPRESS is not implemented",
                )))
            }
            Command::Check => {
                self.require_selected("CHECK")?;
                // `CHECK` 是"把内存/索引状态落定"的命令（RFC 3501 §6.4.1），
                // 与 NOOP 一样做一次无条件核对（增量，O(1) 探测）。
                self.sync_selected(true).await?;
                self.finish_ok(&tag, None, "CHECK completed").await
            }
            Command::Close => {
                self.require_selected("CLOSE")?;
                self.cmd_close(&tag).await
            }
            Command::Unselect => {
                self.require_selected("UNSELECT")?;
                self.cmd_unselect(&tag).await
            }
            Command::Expunge => {
                self.require_selected("EXPUNGE")?;
                self.cmd_expunge(None, &tag).await
            }
            Command::UidExpunge { set } => {
                self.require_selected("UID EXPUNGE")?;
                self.cmd_expunge(Some(set), &tag).await
            }
            Command::Fetch {
                uid,
                set,
                items,
                modifiers,
            } => {
                self.require_selected("FETCH")?;
                self.cmd_fetch(command, &tag, *uid, set, items, modifiers)
                    .await
            }
            Command::Store {
                uid,
                set,
                flags,
                unchangedsince,
            } => {
                self.require_selected("STORE")?;
                self.cmd_store(command, &tag, *uid, set, flags, *unchangedsince)
                    .await
            }
            Command::Search(search) => {
                self.require_selected("SEARCH")?;
                self.cmd_search(command, &tag, search).await
            }
            Command::Copy { uid, set, mailbox } => {
                self.require_selected("COPY")?;
                self.cmd_copy(command, &tag, *uid, set, mailbox, false)
                    .await
            }
            Command::Move { uid, set, mailbox } => {
                self.require_selected("MOVE")?;
                self.cmd_copy(command, &tag, *uid, set, mailbox, true).await
            }
            Command::Idle => {
                self.require_authenticated("IDLE")?;
                self.cmd_idle(&tag).await
            }
        }
    }

    // ------------------------------------------------------------ 状态守卫

    fn require_not_authenticated(&self, command: &'static str) -> Result<(), ImapError> {
        if self.state == State::NotAuthenticated {
            Ok(())
        } else {
            Err(ImapError::Bad(BadReason::WrongState(command)))
        }
    }

    fn require_authenticated(&self, command: &'static str) -> Result<(), ImapError> {
        if matches!(self.state, State::Authenticated | State::Selected) {
            Ok(())
        } else {
            Err(ImapError::Bad(BadReason::WrongState(command)))
        }
    }

    fn require_selected(&self, command: &'static str) -> Result<(), ImapError> {
        if self.state == State::Selected {
            Ok(())
        } else {
            Err(ImapError::Bad(BadReason::WrongState(command)))
        }
    }

    // ------------------------------------------------------------ 简单命令

    async fn cmd_logout(&mut self, tag: &[u8]) -> Result<Outcome, ImapError> {
        self.selection = None;
        self.state = State::Logout;
        if let Some(store) = self.store.clone() {
            let _ = tokio::task::spawn_blocking(move || store.checkpoint()).await;
        }
        self.io.put_str("* BYE ");
        self.io.put_str(&self.config.server_name);
        self.io.put_str(" IMAP4rev1 server logging out\r\n");
        self.finish_ok_owned(tag, None, "LOGOUT completed").await?;
        Ok(Outcome::Close)
    }

    async fn cmd_starttls(&mut self, tag: &[u8]) -> Result<Outcome, ImapError> {
        // 隐式 TLS 会话（993）或已升级的连接：先于取升级器拒绝，保证任何情况下
        // 都不会进入第二次 TLS 握手（`RFC 2595 §4`：TLS 内不得再协商 TLS）。
        if self.tls_active {
            return Err(ImapError::Bad(BadReason::WrongState("STARTTLS")));
        }
        let Some(upgrader) = self.tls_upgrader.clone() else {
            return Err(ImapError::Bad(BadReason::Unsupported("STARTTLS")));
        };
        self.io.put_bytes(tag);
        self.io.put_str(" OK Begin TLS negotiation now\r\n");
        self.io
            .flush()
            .await
            .map_err(|error| fatal_io(error, "write STARTTLS response"))?;
        let Some(stream) = self.io.take_stream() else {
            return Err(ImapError::Fatal(FatalReason::Protocol("connection lost")));
        };
        let upgraded = match upgrader.upgrade(stream).await {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!(peer = %self.peer, error = %error, "STARTTLS 握手失败");
                return Err(ImapError::Fatal(FatalReason::Protocol(
                    "TLS handshake failed",
                )));
            }
        };
        self.io.replace_stream(upgraded);
        self.tls_active = true;
        // 🔴 丢弃全部协商状态（RFC 2595 §3.1、imap-extensions.md §2.1.1）。
        self.parser = CommandParser::new(self.config.parser_config().with_literal_plus(true));
        self.framing = Framing::new(self.parser.config().limits.clone());
        self.framing.set_literal_plus(true);
        self.auth_failures = 0;
        tracing::info!(peer = %self.peer, "STARTTLS 升级成功");
        Ok(Outcome::Continue)
    }

    async fn cmd_namespace(&mut self, tag: &[u8]) -> Result<Outcome, ImapError> {
        let delimiter = char::from(self.config.delimiter).to_string();
        self.io.put_str("* NAMESPACE ((\"");
        self.io.put_str(&self.config.namespace_prefix);
        self.io.put_str("\" \"");
        self.io.put_str(&delimiter);
        self.io.put_str("\")) NIL NIL\r\n");
        self.finish_ok(tag, None, "NAMESPACE completed").await
    }

    async fn cmd_enable(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::Enable { extensions } = command.command() else {
            return Err(ImapError::Bad(BadReason::Protocol("not ENABLE")));
        };
        // `* ENABLED` 只列真正生效的扩展（imap-extensions.md §2.4.3）。
        let mut condstore = self.condstore_enabled();
        let mut qresync = self.qresync_enabled();
        let mut enabled: Vec<String> = Vec::new();
        for extension in extensions {
            let raw = self.astring_bytes(command, extension);
            let name = String::from_utf8_lossy(&raw).to_ascii_uppercase();
            match name.as_str() {
                "CONDSTORE" => {
                    condstore = true;
                    enabled.push("CONDSTORE".to_string());
                }
                "QRESYNC" => {
                    qresync = true;
                    // RFC 7162 §3.2.3：QRESYNC 隐含 CONDSTORE。
                    condstore = true;
                    enabled.push("QRESYNC".to_string());
                }
                // 未知/未实现的扩展静默忽略（RFC 5161 §3.1），不回 BAD。
                _ => {
                    tracing::debug!(peer = %self.peer, extension = %name, "ENABLE 请求被忽略");
                }
            }
        }
        self.set_enabled(condstore, qresync);
        self.io.put_str("* ENABLED");
        for name in &enabled {
            self.io.put_str(" ");
            self.io.put_str(name);
        }
        self.io.put_crlf();
        self.finish_ok(tag, None, "ENABLE completed").await
    }

    async fn cmd_id(&mut self, command: &ParsedCommand, tag: &[u8]) -> Result<Outcome, ImapError> {
        if let Command::Id {
            fields: Some(fields),
        } = command.command()
        {
            for (name, value) in fields {
                tracing::debug!(
                    peer = %self.peer,
                    field = %String::from_utf8_lossy(&self.astring_bytes(command, name)),
                    value = %String::from_utf8_lossy(&self.astring_bytes(command, value)),
                    "客户端 ID"
                );
            }
        }
        // 不泄露服务端版本与路径（imap-extensions.md §2.7.1 的坑）。
        self.io.put_str("* ID (\"name\" \"");
        self.io.put_str(&self.config.server_name);
        self.io.put_str("\")\r\n");
        self.finish_ok(tag, None, "ID completed").await
    }

    // ------------------------------------------------------------ 响应写出

    pub(crate) async fn finish_ok(
        &mut self,
        tag: &[u8],
        code: Option<&str>,
        text: &str,
    ) -> Result<Outcome, ImapError> {
        self.put_tagged(tag, "OK", code, text);
        self.io
            .flush()
            .await
            .map_err(|error| fatal_io(error, "write response"))?;
        Ok(Outcome::Continue)
    }

    async fn finish_ok_owned(
        &mut self,
        tag: &[u8],
        code: Option<&str>,
        text: &str,
    ) -> Result<(), ImapError> {
        self.put_tagged(tag, "OK", code, text);
        self.io
            .flush()
            .await
            .map_err(|error| fatal_io(error, "write response"))
    }

    pub(crate) fn put_tagged(&mut self, tag: &[u8], status: &str, code: Option<&str>, text: &str) {
        self.io.put_bytes(tag);
        self.io.put_str(" ");
        self.io.put_str(status);
        if let Some(code) = code {
            self.io.put_str(" [");
            self.io.put_str(code);
            self.io.put_str("]");
        }
        self.io.put_str(" ");
        self.io.put_str(text);
        self.io.put_crlf();
    }

    /// 写出错误应答；返回 `true` 表示需要断开连接。
    pub(crate) async fn respond_error(
        &mut self,
        tag: &[u8],
        error: &ImapError,
    ) -> io::Result<bool> {
        match error {
            ImapError::Bad(reason) => {
                let text = reason.text();
                self.put_tagged(tag, "BAD", None, &text);
            }
            ImapError::No(reason) => {
                let text = reason.text();
                self.put_tagged(tag, "NO", reason.code(), &text);
            }
            ImapError::Fatal(reason) => {
                // BYE 统一由 `handle_fatal` 在响应写完后发出，避免重复 BYE。
                let text = reason.text();
                self.put_tagged(tag, "BAD", None, &text);
            }
        }
        self.io.flush().await?;
        Ok(error.is_fatal())
    }

    pub(crate) fn put_bye(&mut self, text: &str) {
        self.io.put_str("* BYE ");
        self.io.put_str(text);
        self.io.put_crlf();
    }

    pub(crate) async fn handle_fatal(&mut self, error: &ImapError) {
        if error.is_fatal() {
            // 兜底文本用具体原因（`command line too long` / `framing error` …），
            // 不再统一成无法定位的 "protocol error"（`imap-core.md` §14.4）。
            let bye = match error {
                ImapError::Fatal(reason) => reason.bye_text().unwrap_or_else(|| reason.text()),
                ImapError::Bad(reason) => reason.text(),
                ImapError::No(reason) => reason.text(),
            };
            self.put_bye(&bye);
            let _ = self.io.flush().await;
        }
    }

    // -------------------------------------------------------- 字符串 / 状态
}
