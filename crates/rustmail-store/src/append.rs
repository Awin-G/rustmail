//! APPEND / MULTIAPPEND 的三段式写路径：**A 写盘 → B 持锁提交 → C 锁外持久化**。
//!
//! # 为什么拆三段
//!
//! 原先 APPEND 全程持每用户写锁（`Store::write_lock`），把最慢的两步 —— 写入正文与
//! `fsync(file)` —— 也关在锁里，同一用户的并发 APPEND 因此退化成单连接串行
//! （实测见 `docs/reports/benchmark.md` §5.6、§5.7）。现在：
//!
//! | 段 | 锁 | 操作 | 典型耗时（NVMe） |
//! |---|---|---|---|
//! | A | 仅「解析名字 + 建 tmp 文件」持锁（微秒级） | 建 `tmp/` 文件、写内容、`fsync(file)` | 每封独立 tmp，写盘与 fsync 并发重叠 |
//! | B | 持写锁 | 配额校验、分配 UID、`rename(tmp → new/)`、索引事务 | 微秒级 |
//! | C | **锁外** | 目录 fsync（`Always` 本线程做；`Batched` 交给组提交） | 每封/每批一次 |
//!
//! 不变量：
//!
//! 1. **A 段不可见**：消息只存在于 `tmp/`，索引与 `new/` 都没有，任何并发读都看不到；
//! 2. **B 段串行**：UID 分配与索引事务仍由同一把写锁保护，UID 单调唯一、索引行与
//!    文件名一一对应；`rename` 与索引事务之间不释放锁，因此不存在「索引行指向
//!    半成品文件」的窗口；
//! 3. **C 段才 ack**：`Always` 的目录 fsync 与 `Batched` 的组提交都在锁外完成，
//!    返回成功前覆盖本请求的目录 fsync 必须已落盘；失败则回滚文件 + 索引行 + 配额。
//!
//! A 段唯一需要的校验是「邮箱存在」与「配额软校验」—— 两者都是只读查询（WAL 读连接），
//! 不需要写锁；权威配额校验仍在 B 段索引事务里。但**「名字 → 邮箱目录」这一小步必须与
//! `RENAME` 互斥**（见 [`Store::stage_begin`]）：`RENAME` 的「磁盘目录改名」与「索引
//! 改名」无法原子完成，不互斥就会出现「索引里还有名字、目录已经搬走」的撕裂窗口，
//! A 段的 `open(O_CREAT|O_EXCL)` 直接 `ENOENT`（改动前实测：并发改名期间大量 APPEND
//! 以 I/O 错误失败）。真正耗时的写正文与 `fsync(file)` 仍在锁外（`tests/append_pipeline.rs`
//! 的 `append_phase_a_file_fsync_is_concurrent_*` 守住这一点）。
//!
//! A→B 之间邮箱被并发 `RENAME` 时，B 段按 A 段记下的 `mailbox_id` 重新解析（`RENAME`
//! 保留 id），APPEND 落到同一个邮箱的新名字；被 `DELETE` 才报 `MailboxNotFound` 并丢弃
//! A 段产物（见 [`Store::discard_staged`] 与 `commit.rs` 的 `Staged::rebind`）。

use std::fs;
use std::io::Read;
use std::path::PathBuf;

use crate::commit::{CommittedBatch, PendingCommit, Staged};
use crate::error::{Result, StoreError};
use crate::flags::Flags;
use crate::index::MailboxMeta;
use crate::lock_unpoison;
use crate::maildir::{MaildirWriter, PendingFile, normalize_mailbox_name};
use crate::store::{AppendRequest, STREAM_CHUNK_BYTES, Store, StoredMessage, normalize_keywords};

impl Store {
    // ------------------------------------------------------------- 单封 APPEND

    /// 追加一封邮件（默认无 flags、INTERNALDATE = 当前 UTC 秒）。
    pub fn append(&self, mailbox: &str, bytes: &[u8]) -> Result<StoredMessage> {
        self.append_with(mailbox, bytes, Flags::empty(), crate::now_unix(), None)
    }

    /// 追加一封邮件并指定 flags / INTERNALDATE / `Message-ID`。
    pub fn append_with(
        &self,
        mailbox: &str,
        bytes: &[u8],
        flags: Flags,
        internaldate: i64,
        msgid: Option<&str>,
    ) -> Result<StoredMessage> {
        self.append_with_keywords(mailbox, bytes, flags, &[], internaldate, msgid)
    }

    /// 同上，并写入自定义 keyword（`APPEND ... (flags)` 里的非 `\` 项）。
    pub fn append_with_keywords(
        &self,
        mailbox: &str,
        bytes: &[u8],
        flags: Flags,
        keywords: &[String],
        internaldate: i64,
        msgid: Option<&str>,
    ) -> Result<StoredMessage> {
        let _inflight = self.inflight();
        let keywords = normalize_keywords(keywords)?;
        let mailbox = normalize_mailbox_name(mailbox)?;
        if bytes.len() as u64 > self.options.max_message_size {
            return Err(StoreError::MessageTooLarge {
                limit: self.options.max_message_size,
                actual: bytes.len() as u64,
            });
        }
        // A 段（写盘与 fsync(file) 无锁）：写入 tmp 并 fsync(file)。
        let staged = self.stage_bytes(&mailbox, bytes, internaldate)?;
        // B 段（写锁）+ C 段（锁外）。
        self.commit_single(&mailbox, staged, flags, &keywords, internaldate, msgid)
    }

    /// 从任意 [`Read`] 流式落盘（SMTP DATA / IMAP literal 用）。
    ///
    /// 内存占用恒为 [`STREAM_CHUNK_BYTES`]，不随邮件大小增长；A 段的写盘与 `fsync(file)` 不持写锁，
    /// 大邮件的写入与 `fsync(file)` 不再阻塞其它会话的 APPEND。
    pub fn append_from_reader<R: Read>(
        &self,
        mailbox: &str,
        reader: R,
        flags: Flags,
        internaldate: i64,
    ) -> Result<StoredMessage> {
        self.append_from_reader_keywords(mailbox, reader, flags, &[], internaldate)
    }

    /// 流式落盘并保留源邮件的 keyword（`COPY`/`MOVE` 用）。
    pub fn append_from_reader_keywords<R: Read>(
        &self,
        mailbox: &str,
        mut reader: R,
        flags: Flags,
        keywords: &[String],
        internaldate: i64,
    ) -> Result<StoredMessage> {
        let _inflight = self.inflight();
        let keywords = normalize_keywords(keywords)?;
        let mailbox = normalize_mailbox_name(mailbox)?;
        // A 段（写盘与 fsync(file) 不持锁）：先按名字解析邮箱并建 tmp 文件，再流式写入。
        let (meta, mut writer) = self.stage_begin(&mailbox, None)?;
        let tmp_path = writer.path().to_path_buf();
        let result = (|| {
            let mut buffer = [0u8; STREAM_CHUNK_BYTES];
            loop {
                let read = reader.read(&mut buffer).map_err(StoreError::Stream)?;
                if read == 0 {
                    break;
                }
                writer.write_chunk(&buffer[..read])?;
            }
            writer.finish(Some(internaldate))
        })();
        let staged = Self::finish_stage(result, tmp_path, meta.id)?;
        self.commit_single(&mailbox, staged, flags, &keywords, internaldate, None)
    }

    // ------------------------------------------------------------- MULTIAPPEND

    /// MULTIAPPEND：整批共享一次目录 fsync；任一步失败则整批回滚索引。
    pub fn append_batch(
        &self,
        mailbox: &str,
        requests: &[AppendRequest],
    ) -> Result<Vec<StoredMessage>> {
        self.append_batch_with_keywords(mailbox, requests, &[])
    }

    /// 批量追加并逐封写入 keyword（`keywords` 与 `requests` 等长时按位置对应）。
    pub fn append_batch_with_keywords(
        &self,
        mailbox: &str,
        requests: &[AppendRequest],
        keywords: &[Vec<String>],
    ) -> Result<Vec<StoredMessage>> {
        let _inflight = self.inflight();
        let owned_keywords: Vec<Vec<String>> = (0..requests.len())
            .map(|index| match keywords.get(index) {
                Some(keywords) => normalize_keywords(keywords),
                None => Ok(Vec::new()),
            })
            .collect::<Result<_>>()?;
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let mailbox = normalize_mailbox_name(mailbox)?;
        if let Some(request) = requests
            .iter()
            .find(|request| request.bytes.len() as u64 > self.options.max_message_size)
        {
            return Err(StoreError::MessageTooLarge {
                limit: self.options.max_message_size,
                actual: request.bytes.len() as u64,
            });
        }
        let total_size: u64 = requests
            .iter()
            .map(|request| request.bytes.len() as u64)
            .sum();
        // A 段（写盘无锁）：逐封写 tmp + fsync(file)。
        let staged = self.stage_batch(&mailbox, requests, total_size)?;
        self.commit_batch_and_finalize(&mailbox, staged, requests, &owned_keywords, total_size)
    }

    // --------------------------------- A 段（名字解析与建 tmp 文件持锁，写盘在锁外）

    /// A 段前置：解析邮箱（名字 → 当前目录）+ 配额软校验 + 在 `tmp/` 建暂存文件。
    ///
    /// **只有这一段持写锁**（一次只读查索引 + 一次 `open(O_CREAT|O_EXCL)`，微秒级）；
    /// 写正文与 `fsync(file)` 在拿到 writer 之后、**锁外**完成，并发 APPEND 仍然重叠。
    ///
    /// 为什么必须持锁：`RENAME` 是「先把磁盘目录原子改名、再改索引」两步，两步之间
    /// 必然存在「索引里还是旧名字、目录已经搬走」的窗口。A 段不互斥就会按旧名字去
    /// 建 tmp 文件，撞上已搬走的目录（`ENOENT`），并发改名期间大量 APPEND 因此失败。
    ///
    /// 返回 A 段解析出的邮箱元数据（含 `mailbox_id`，B 段据此扛并发改名）。
    fn stage_begin(
        &self,
        mailbox: &str,
        additional: Option<u64>,
    ) -> Result<(MailboxMeta, MaildirWriter)> {
        let _guard = lock_unpoison(&self.write_lock);
        // 邮箱不存在 / 超配额都要在写盘前失败；权威校验（索引事务内的 check_quota）仍在 B 段。
        let meta = self.require_mailbox(mailbox)?;
        let writer = self.open_staged(&meta, additional)?;
        Ok((meta, writer))
    }

    /// 同 [`Store::stage_begin`]，但按 `mailbox_id` 重新解析当前名字。
    ///
    /// `MULTIAPPEND` 的后续封用：整批绑定同一个邮箱 id，中途被 `RENAME` 也只换名字、
    /// 不整批失败。邮箱已被 `DELETE` 时报 `MailboxNotFound`。
    fn stage_begin_at(
        &self,
        mailbox_id: i64,
        mailbox: &str,
        additional: Option<u64>,
    ) -> Result<MaildirWriter> {
        let _guard = lock_unpoison(&self.write_lock);
        let meta = self.current_mailbox(mailbox_id, mailbox)?;
        self.open_staged(&meta, additional)
    }

    /// 调用方持写锁时使用：配额软校验 + 在邮箱（当前名字）的 `tmp/` 建暂存文件。
    fn open_staged(&self, meta: &MailboxMeta, additional: Option<u64>) -> Result<MaildirWriter> {
        if let Some(additional) = additional {
            self.ensure_quota(additional)?;
        }
        let paths = self.layout.mailbox_paths(&meta.name)?;
        let (_, writer) = self.create_tmp(&paths)?;
        Ok(writer)
    }

    /// A 段：一次性写入字节并 `fsync(file)`（锁外）。
    fn stage_bytes(&self, mailbox: &str, bytes: &[u8], internaldate: i64) -> Result<Staged> {
        let (meta, mut writer) = self.stage_begin(mailbox, Some(bytes.len() as u64))?;
        let tmp_path = writer.path().to_path_buf();
        let result = writer
            .write_all(bytes)
            .and_then(|()| writer.finish(Some(internaldate)));
        Self::finish_stage(result, tmp_path, meta.id)
    }

    /// A 段收尾：`fsync(file)` 失败时删掉 tmp 残文件（`finish` 已取走文件句柄，Drop 不再删）。
    fn finish_stage(
        result: Result<PendingFile>,
        tmp_path: PathBuf,
        mailbox_id: i64,
    ) -> Result<Staged> {
        match result {
            Ok(pending) => Ok(Staged::new(pending, mailbox_id)),
            Err(error) => {
                let _ = fs::remove_file(&tmp_path);
                Err(error)
            }
        }
    }

    /// MULTIAPPEND 的 A 段：逐封写 tmp，任一封失败就清掉本批已写的 tmp 文件。
    ///
    /// 整批绑定同一个 `mailbox_id`；中途被 `RENAME` 时后续封按 id 重新解析当前名字。
    fn stage_batch(
        &self,
        mailbox: &str,
        requests: &[AppendRequest],
        total_size: u64,
    ) -> Result<Vec<Staged>> {
        let mailbox_id = {
            let _guard = lock_unpoison(&self.write_lock);
            let meta = self.require_mailbox(mailbox)?;
            self.ensure_quota(total_size)?;
            meta.id
        };
        let mut staged = Vec::with_capacity(requests.len());
        for request in requests {
            let mut writer = match self.stage_begin_at(mailbox_id, mailbox, None) {
                Ok(writer) => writer,
                Err(error) => {
                    crate::commit::remove_staged(&staged);
                    return Err(error);
                }
            };
            let tmp_path = writer.path().to_path_buf();
            let result = writer
                .write_all(&request.bytes)
                .and_then(|()| writer.finish(Some(request.internaldate)));
            match Self::finish_stage(result, tmp_path, mailbox_id) {
                Ok(item) => staged.push(item),
                Err(error) => {
                    crate::commit::remove_staged(&staged);
                    return Err(error);
                }
            }
        }
        Ok(staged)
    }

    // --------------------------------------------------- B 段（写锁）+ C 段（锁外）

    /// 单封：持锁提交，释放锁后等持久化。
    ///
    /// B 段按 A 段记下的 `mailbox_id` 重新解析邮箱（`RENAME` 保留 id、只改名字）：
    /// - A→B 之间被**改名** → 落到同一个邮箱的新名字，暂存文件由
    ///   [`Staged::rebind`] 带到新目录，APPEND 照常 ack；
    /// - A→B 之间被**删除** → 丢弃 A 段产物并报 `MailboxNotFound`（`NO [NONEXISTENT]`，
    ///   客户端重试会拿到 `[TRYCREATE]` 语义；这是可重试的明确错误，不是静默失败）。
    fn commit_single(
        &self,
        mailbox: &str,
        staged: Staged,
        flags: Flags,
        keywords: &[String],
        internaldate: i64,
        msgid: Option<&str>,
    ) -> Result<StoredMessage> {
        let guard = lock_unpoison(&self.write_lock);
        let meta = match self.current_mailbox(staged.mailbox_id, mailbox) {
            Ok(meta) => meta,
            Err(error) => {
                drop(guard);
                self.discard_staged(staged);
                return Err(error);
            }
        };
        let committed = self.commit_pending(
            &meta.name,
            &meta,
            PendingCommit {
                staged,
                flags,
                keywords,
                internaldate,
                msgid,
            },
        );
        // C 段的目录 fsync 必须在锁外：并发 APPEND 才能重叠/共享批次。
        drop(guard);
        self.finalize_append(mailbox, &meta, committed?)
    }

    fn commit_batch_and_finalize(
        &self,
        mailbox: &str,
        staged: Vec<Staged>,
        requests: &[AppendRequest],
        keywords: &[Vec<String>],
        total_size: u64,
    ) -> Result<Vec<StoredMessage>> {
        let Some(first) = staged.first() else {
            return Ok(Vec::new());
        };
        let mailbox_id = first.mailbox_id;
        let guard = lock_unpoison(&self.write_lock);
        let meta = match self.current_mailbox(mailbox_id, mailbox) {
            Ok(meta) => meta,
            Err(error) => {
                drop(guard);
                self.discard_staged_batch(staged);
                return Err(error);
            }
        };
        let committed: Result<CommittedBatch> =
            self.commit_batch(&meta.name, &meta, staged, requests, keywords, total_size);
        drop(guard);
        self.finalize_batch(mailbox, &meta, committed?)
    }
}
