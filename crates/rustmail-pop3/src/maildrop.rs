//! maildrop 会话快照与流式读取（`docs/protocol/pop3.md` §5–§8、§11）。
//!
//! # 快照
//!
//! 进入 TRANSACTION 时对 INBOX 做一次索引查询，得到**编号稳定**的
//! `Vec<(msg_no, uid, size)>`（`msg_no` = 下标 + 1）。会话期间：
//! - 新到达的邮件**不可见**（快照语义，`docs/protocol/pop3.md` §8.1）；
//! - 其他协议（IMAP）删除的邮件按 `uid` 从"当前存在集合"里剔除：
//!   `STAT`/`LIST`/`UIDL` 少一封，引用该编号的命令回 `-ERR`；
//! - 编号**不重排**，避免客户端缓存错位；
//! - `DELE` 只改内存位图，真正的删除在 `QUIT`（UPDATE）时通过
//!   [`rustmail_store::Store::expunge`] 提交（与 IMAP `EXPUNGE` 共用删除核心：
//!   先 unlink 文件再单事务删索引并写墓碑；崩在两步之间由启动校准按索引清理
//!   孤儿文件，语义不变。本 crate 不另建 trash 目录）。
//!
//! # 流式
//!
//! `RETR`/`TOP` 在 `spawn_blocking` 线程里按 64 KiB 块读文件，块级 dot-stuffing
//! 后经**有界** channel 交给 async 写流：内存与邮件大小无关（`AGENTS.md` §4）。
//! `TOP` 在"头部 + n 行正文"后立即停止读文件（§11.2）。

use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind};
use std::sync::Arc;

use rustmail_store::{STREAM_CHUNK_BYTES, Store};
use tokio::sync::mpsc;

use crate::error::SessionError;
use crate::protocol::DotStuffer;

/// POP3 只服务 INBOX（`RFC 1939 §2`：single maildrop）。
pub const INBOX: &str = "INBOX";
/// 快照分批查询的批量（避免一次把几十万条 `MessageMeta` 载入内存）。
const SNAPSHOT_BATCH: usize = 20_000;

/// 快照里的一条邮件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub uid: u32,
    /// CRLF 规范化后的字节数（`RFC 1939 §11`），直接取索引里的 `size`。
    pub size: u64,
}

/// 邮件数与总字节数（`STAT`/`LIST`/`RSET` 应答用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MaildropStats {
    pub messages: u32,
    pub total_size: u64,
}

/// 一个 TRANSACTION 会话的 maildrop 快照。
#[derive(Debug)]
pub struct Maildrop {
    store: Arc<Store>,
    mailbox_id: i64,
    uidvalidity: u32,
    entries: Vec<SnapshotEntry>,
    deleted: BTreeSet<u32>,
}

impl Maildrop {
    /// 打开 INBOX 快照（**阻塞**：SQLite 查询；调用方放进 `spawn_blocking`）。
    ///
    /// 分两段：先取排序后的 UID 列表（`u32`），再按批取 `uid/size`；单批的
    /// `MessageMeta` 在映射成 [`SnapshotEntry`] 后立刻丢弃，峰值只与批量有关。
    pub fn open(store: Arc<Store>, max_entries: usize) -> Result<Self, SessionError> {
        let index = store.index();
        let meta = index
            .mailbox_by_name(INBOX)?
            .ok_or_else(|| rustmail_store::StoreError::MailboxNotFound(INBOX.to_string()))?;
        let uids = index.uids(meta.id)?;
        if uids.len() > max_entries {
            return Err(SessionError::SnapshotTooLarge);
        }
        let mut entries: Vec<SnapshotEntry> = Vec::with_capacity(uids.len());
        for batch in uids.chunks(SNAPSHOT_BATCH) {
            let (Some(first), Some(last)) = (batch.first(), batch.last()) else {
                continue;
            };
            let messages = index.messages_in_range(meta.id, *first, *last)?;
            entries.extend(messages.into_iter().map(|message| SnapshotEntry {
                uid: message.uid,
                size: message.size,
            }));
        }
        if entries.len() != uids.len() {
            // 快照构建期间外部（IMAP）删除了邮件：以索引为准，少一条就少一条。
            tracing::debug!(
                mailbox = INBOX,
                snapshot = entries.len(),
                uids = uids.len(),
                "POP3 快照与 UID 列表不一致（构建期并发删除）"
            );
        }
        Ok(Self {
            store,
            mailbox_id: meta.id,
            uidvalidity: meta.uidvalidity,
            entries,
            deleted: BTreeSet::new(),
        })
    }

    /// 底层 store（会话层做 `message_path` / `expunge` 等阻塞调用时取用）。
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub fn mailbox_id(&self) -> i64 {
        self.mailbox_id
    }

    pub fn uidvalidity(&self) -> u32 {
        self.uidvalidity
    }

    pub fn entries(&self) -> &[SnapshotEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 1 起编号 → 快照条目；编号越界返回 `None`。
    pub fn entry(&self, number: u32) -> Option<&SnapshotEntry> {
        usize::try_from(number)
            .ok()
            .and_then(|number| number.checked_sub(1))
            .and_then(|index| self.entries.get(index))
    }

    /// 标记删除。返回 `false` 表示之前已标记（`-ERR message already deleted`）。
    pub fn mark_deleted(&mut self, uid: u32) -> bool {
        self.deleted.insert(uid)
    }

    pub fn is_deleted(&self, uid: u32) -> bool {
        self.deleted.contains(&uid)
    }

    /// 清除全部删除标记（`RSET`），返回清除数量。
    pub fn restore(&mut self) -> usize {
        let count = self.deleted.len();
        self.deleted.clear();
        count
    }

    /// 待提交删除的 UID（按 UID 升序；`QUIT` 用）。
    pub fn deleted_uids(&self) -> Vec<u32> {
        self.deleted.iter().copied().collect()
    }

    /// `UIDL` 的 unique-id：`<uidvalidity>.<uid>`（`docs/protocol/pop3.md` §6 方案 A）。
    pub fn uid_string(&self, uid: u32) -> String {
        format!("{}.{}", self.uidvalidity, uid)
    }

    /// 快照全量统计（登录时用：此时还没有删除标记）。
    pub fn snapshot_stats(&self) -> MaildropStats {
        let mut stats = MaildropStats::default();
        for entry in &self.entries {
            stats.messages = stats.messages.saturating_add(1);
            stats.total_size = stats.total_size.saturating_add(entry.size);
        }
        stats
    }

    /// 统计**当前存在且未标记删除**的邮件。
    ///
    /// `present` 是本轮索引查询到的现存 UID 集合：外部（IMAP）删除后计数立即减少；
    /// 快照里新到达的邮件不在 `entries`，因此也不会被计入。
    pub fn stats(&self, present: &HashSet<u32>) -> MaildropStats {
        let mut stats = MaildropStats::default();
        for entry in &self.entries {
            if self.deleted.contains(&entry.uid) || !present.contains(&entry.uid) {
                continue;
            }
            stats.messages = stats.messages.saturating_add(1);
            stats.total_size = stats.total_size.saturating_add(entry.size);
        }
        stats
    }
}

/// `RETR`/`TOP` 的读取模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamMode {
    /// 整封邮件（`RETR`）。
    Full,
    /// 头部 + 空行 + 正文前 n 行（`TOP`）。
    Top(u32),
}

/// 在阻塞线程池里流式读取已打开的邮件文件，把已 dot-stuffed 的块送进有界 channel。
///
/// 文件在会话层**先打开**（`RETR`/`TOP` 的 `+OK` 之前），这样打开失败的邮件
/// 能干净地回 `-ERR no such message`，而不是在应答头之后断流。
/// 最后一个块**包含**终止符 `.\r\n`；接收端只需要按序写流。
pub fn spawn_stream_file(
    file: File,
    mode: StreamMode,
    tx: mpsc::Sender<Vec<u8>>,
) -> tokio::task::JoinHandle<std::io::Result<()>> {
    tokio::task::spawn_blocking(move || {
        stream_reader(
            BufReader::with_capacity(STREAM_CHUNK_BYTES, file),
            mode,
            &tx,
        )
    })
}

/// 同步流式实现（单测直接调用；生产在 `spawn_blocking` 里跑）。
#[cfg(test)]
fn stream_file(
    path: &std::path::Path,
    mode: StreamMode,
    tx: &mpsc::Sender<Vec<u8>>,
) -> std::io::Result<()> {
    let file = File::open(path)?;
    stream_reader(BufReader::with_capacity(STREAM_CHUNK_BYTES, file), mode, tx)
}

fn stream_reader<R: BufRead>(
    mut reader: R,
    mode: StreamMode,
    tx: &mpsc::Sender<Vec<u8>>,
) -> std::io::Result<()> {
    let mut stuffer = DotStuffer::new();
    let mut limiter = TopLimiter::new(mode);
    let mut out: Vec<u8> = Vec::with_capacity(STREAM_CHUNK_BYTES);
    loop {
        let (consumed, stop) = {
            let chunk = match reader.fill_buf() {
                Ok(chunk) => chunk,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if chunk.is_empty() {
                break;
            }
            let (consumed, stop) = limiter.advance(chunk);
            stuffer.write_chunk(&chunk[..consumed], &mut out);
            (consumed, stop)
        };
        reader.consume(consumed);
        if stop || out.len() >= STREAM_CHUNK_BYTES {
            // 接收端断开（客户端中途退订）→ 立刻停止读文件。
            if tx.blocking_send(std::mem::take(&mut out)).is_err() {
                return Ok(());
            }
            out = Vec::with_capacity(STREAM_CHUNK_BYTES);
        }
        if stop {
            break;
        }
    }
    stuffer.finish(&mut out);
    let _ = tx.blocking_send(out);
    Ok(())
}

/// `TOP` 的提前终止状态机（`RFC 1939 §7`、`docs/protocol/pop3.md` §11.2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Headers,
    Body,
    Done,
}

struct TopLimiter {
    top: Option<u32>,
    phase: Phase,
    body_lines: u32,
    line_has_content: bool,
}

impl TopLimiter {
    fn new(mode: StreamMode) -> Self {
        match mode {
            StreamMode::Full => Self {
                top: None,
                phase: Phase::Done,
                body_lines: 0,
                line_has_content: false,
            },
            StreamMode::Top(lines) => Self {
                top: Some(lines),
                phase: Phase::Headers,
                body_lines: 0,
                line_has_content: false,
            },
        }
    }

    /// 消费尽量多的字节：返回 `(已消费字节数, 是否在此停止)`。
    fn advance(&mut self, chunk: &[u8]) -> (usize, bool) {
        let Some(top) = self.top else {
            return (chunk.len(), false);
        };
        if self.phase == Phase::Done {
            return (0, true);
        }
        let mut index = 0usize;
        while index < chunk.len() {
            let byte = chunk[index];
            if byte == b'\n' {
                let blank_line = !self.line_has_content;
                self.line_has_content = false;
                index += 1;
                match self.phase {
                    Phase::Headers if blank_line => {
                        // 头部结束：空行本身属于输出（header + 空行）。
                        self.phase = Phase::Body;
                        if top == 0 {
                            self.phase = Phase::Done;
                            return (index, true);
                        }
                    }
                    Phase::Body => {
                        self.body_lines += 1;
                        if self.body_lines >= top {
                            self.phase = Phase::Done;
                            return (index, true);
                        }
                    }
                    _ => {}
                }
            } else {
                if byte != b'\r' {
                    self.line_has_content = true;
                }
                index += 1;
            }
        }
        (chunk.len(), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn collect(bytes: &[u8], mode: StreamMode) -> Vec<u8> {
        let dir = tempfile::tempdir().expect("临时目录");
        let path = dir.path().join("message.eml");
        std::fs::File::create(&path)
            .and_then(|mut file| file.write_all(bytes))
            .expect("写临时邮件");
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
        stream_file(&path, mode, &tx).expect("流式读取");
        drop(tx);
        let mut output = Vec::new();
        while let Ok(chunk) = rx.try_recv() {
            output.extend_from_slice(&chunk);
        }
        output
    }

    #[test]
    fn full_stream_dot_stuffs_and_terminates() {
        let output = collect(
            b"Subject: hi\r\n\r\n.line\r\n..double\r\n",
            StreamMode::Full,
        );
        assert_eq!(
            output,
            b"Subject: hi\r\n\r\n..line\r\n...double\r\n.\r\n".to_vec()
        );
    }

    #[test]
    fn top_zero_only_headers_and_blank_line() {
        let output = collect(
            b"A: 1\r\nB: 2\r\n\r\nbody1\r\nbody2\r\n",
            StreamMode::Top(0),
        );
        assert_eq!(output, b"A: 1\r\nB: 2\r\n\r\n.\r\n".to_vec());
    }

    #[test]
    fn top_limits_body_lines_and_stops_early() {
        let output = collect(
            b"A: 1\r\n\r\nline1\r\nline2\r\nline3\r\n",
            StreamMode::Top(2),
        );
        assert_eq!(output, b"A: 1\r\n\r\nline1\r\nline2\r\n.\r\n".to_vec());
    }

    #[test]
    fn top_returns_whole_message_when_body_shorter() {
        let output = collect(b"A: 1\r\n\r\nonly\r\n", StreamMode::Top(100));
        assert_eq!(output, b"A: 1\r\n\r\nonly\r\n.\r\n".to_vec());
    }

    #[test]
    fn top_handles_missing_headers_and_missing_trailing_crlf() {
        let output = collect(b"\r\nbody", StreamMode::Top(0));
        assert_eq!(output, b"\r\n.\r\n".to_vec());
        let output = collect(b"\r\nbody", StreamMode::Top(1));
        assert_eq!(output, b"\r\nbody\r\n.\r\n".to_vec());
    }

    #[test]
    fn top_limiter_crosses_chunk_boundaries() {
        let mut limiter = TopLimiter::new(StreamMode::Top(1));
        // 第一块在空行中间断开：'\r' 与 '\n' 分属两块。
        assert_eq!(limiter.advance(b"A: 1\r\n\r"), (7, false));
        assert_eq!(limiter.advance(b"\nbody\r"), (6, false));
        assert_eq!(limiter.advance(b"\nmore\r\n"), (1, true));
    }
}
