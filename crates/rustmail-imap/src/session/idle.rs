//! `IDLE`（`RFC 2177 §3`、`imap-extensions.md` §2.4.4）。
//!
//! `+ idling` 之后客户端只允许发裸行 `DONE`（不带 tag，不能走命令解析）。
//! 期间服务器可以推送任意 untagged 应答——`EXPUNGE` 在 `IDLE` 属于安全点
//! （`imap-core.md` §12.2 安全点 2）。
//!
//! 实现：`select!` 同时等待「事件通道」「`DONE` 行」「空闲超时」「服务器关闭」。
//! 事件到达后先过一个短的**合并窗口**（[`IDLE_COALESCE_WINDOW`]），把同一批
//! `APPEND`/`EXPUNGE`/`STORE` 折叠成一次增量重同步，既及时又不产生"每条事件一次
//! 索引扫描"的开销；轮询兜底走 `NOOP` 同款的 O(1) 水位探测（覆盖不经事件总线的
//! SMTP/外部投递）。

use tokio::sync::broadcast;

use crate::response::ImapError;
use crate::session::sync::IDLE_COALESCE_WINDOW;
use crate::session::{Outcome, Session, read_raw_line_io};

enum IdleSignal {
    Shutdown,
    Event(Result<crate::session::MailboxEvent, broadcast::error::RecvError>),
    Line(Result<Option<Vec<u8>>, ImapError>),
    /// 轮询兜底：SMTP/外部投递不经过进程内事件总线。
    Poll,
    Timeout,
}

impl Session {
    pub(crate) async fn cmd_idle(&mut self, tag: &[u8]) -> Result<Outcome, ImapError> {
        // 进入 IDLE 前先把已合并的变更推完（`+ idling` 之前发 untagged 是合法的，
        // 客户端此时还处于上一条命令的应答流中）。
        self.sync_selected(true).await?;
        // IDLE 期间连接几乎零占用：读缓冲回缩到 4 KiB（memory-budget.md §5.3）。
        self.io.shrink_idle();
        self.io.put_str("+ idling\r\n");
        self.io
            .flush()
            .await
            .map_err(|error| crate::session::fatal_io(error, "write idling"))?;
        loop {
            let idle_timeout = self.config().idle_timeout;
            let poll_interval = self.config().idle_poll_interval;
            let signal = tokio::select! {
                biased;
                () = self.shutdown.wait() => IdleSignal::Shutdown,
                event = self.events.recv() => IdleSignal::Event(event),
                () = tokio::time::sleep(poll_interval) => IdleSignal::Poll,
                line = tokio::time::timeout(idle_timeout, read_raw_line_io(&mut self.io)) => {
                    match line {
                        Ok(result) => IdleSignal::Line(result),
                        Err(_) => IdleSignal::Timeout,
                    }
                }
            };
            match signal {
                IdleSignal::Shutdown => {
                    self.put_bye("server shutting down");
                    let _ = self.io.flush().await;
                    return Ok(Outcome::Close);
                }
                IdleSignal::Timeout => {
                    self.put_bye("autologout; idle for too long");
                    let _ = self.io.flush().await;
                    return Ok(Outcome::Close);
                }
                IdleSignal::Event(Ok(event)) => {
                    // 合并窗口：把随后几毫秒内的同批事件一起折叠，再只重同步一次。
                    self.apply_event(event);
                    self.coalesce_events(IDLE_COALESCE_WINDOW).await;
                    self.sync_selected(true).await?;
                    self.io
                        .flush()
                        .await
                        .map_err(|error| crate::session::fatal_io(error, "flush idle"))?;
                }
                IdleSignal::Event(Err(broadcast::error::RecvError::Lagged(skipped))) => {
                    tracing::warn!(skipped, "IDLE 事件积压，触发全量重同步");
                    self.mark_full_resync();
                    self.sync_selected(true).await?;
                    self.io
                        .flush()
                        .await
                        .map_err(|error| crate::session::fatal_io(error, "flush idle"))?;
                }
                IdleSignal::Event(Err(broadcast::error::RecvError::Closed)) => {
                    return Ok(Outcome::Close);
                }
                IdleSignal::Poll => {
                    if self.selection.is_some() {
                        // 水位探测：没有变化时只多一条 `mailboxes` 行查询。
                        self.sync_selected(true).await?;
                        self.io
                            .flush()
                            .await
                            .map_err(|error| crate::session::fatal_io(error, "flush idle"))?;
                    }
                }
                IdleSignal::Line(Ok(None)) => return Ok(Outcome::Close),
                IdleSignal::Line(Err(error)) => return Err(error),
                IdleSignal::Line(Ok(Some(line))) => {
                    if line.eq_ignore_ascii_case(b"DONE") {
                        return self.finish_ok(tag, None, "IDLE terminated").await;
                    }
                    // `IDLE` 中收到非 `DONE` 行：回 BAD 并结束 IDLE（未定义行为，本实现的选择）。
                    self.put_tagged(tag, "BAD", None, "expected DONE");
                    self.io
                        .flush()
                        .await
                        .map_err(|error| crate::session::fatal_io(error, "write idle BAD"))?;
                    return Ok(Outcome::Continue);
                }
            }
        }
    }
}
