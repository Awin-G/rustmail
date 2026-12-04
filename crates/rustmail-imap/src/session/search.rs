//! `SEARCH` / `UID SEARCH`（`RFC 3501 §6.4.4`、`imap-core.md` §9）。
//!
//! 两阶段求值（§9.1）：
//! 1. **元数据键**（flag / UID / seqno / size / internaldate）直接看索引行，零 IO；
//! 2. **内容键**（`BODY`/`TEXT`/`HEADER`/`FROM…SUBJECT`/`SENT*`）才读文件，且只对
//!    已按批取出的候选邮件流式扫描，命中即早退。
//!
//! DoS 护栏（`imap-core.md` §13）：单次 SEARCH 的扫描字节预算 256 MiB + 10 秒，
//! 超限回 `NO [LIMIT]`。
//!
//! 已知偏差：存储层没有自定义 keyword 列，`KEYWORD` 恒不命中、`UNKEYWORD` 恒命中；
//! 存储层没有 `Date:` 头缓存，`SENT*` 每次现场解析头部。

use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

use rustmail_store::{Flags, Keywords, MailboxPaths, MessageMeta, StoreError};

use crate::ast::{ImapDate, ParsedCommand, SearchCommand, SearchKey, SequenceSet};
use crate::datetime;
use crate::mime;
use crate::response::{ImapError, NoReason};
use crate::session::{Outcome, Selected, Session, map_store_error};

/// 每批搜索的元数据 + keyword：`(索引行, uid → keywords)`。
type SearchBatch = (
    Vec<Option<MessageMeta>>,
    std::collections::HashMap<u32, Vec<String>>,
);

impl Session {
    /// `SEARCH` / `UID SEARCH`。
    pub(crate) async fn cmd_search(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
        search: &SearchCommand,
    ) -> Result<Outcome, ImapError> {
        if let Some(charset) = search.charset() {
            let charset = self.astring_bytes(command, &charset);
            if !is_supported_charset(&charset) {
                return Err(ImapError::No(NoReason::BadCharset));
            }
        }
        let keys = own_keys(command, search.keys());
        let mut selected = self.take_selected()?;
        let result = self.search_into(&mut selected, &keys, search.uid()).await;
        self.restore_selected(selected);
        let matches = result?;
        self.io.put_str("* SEARCH");
        for id in &matches {
            self.io.put_str(" ");
            self.io.put_u32(*id);
        }
        self.io.put_crlf();
        self.finish_ok(tag, None, "SEARCH completed").await
    }

    pub(crate) async fn search_into(
        &mut self,
        selected: &mut Selected,
        keys: &[OwnedKey],
        uid_mode: bool,
    ) -> Result<Vec<u32>, ImapError> {
        let mailbox = selected.mailbox.clone();
        let mailbox_id = selected.meta.id;
        let uids = selected.uids.clone();
        let max_seq = uids.len() as u32;
        let max_uid = selected.max_uid();
        let recent = selected.recent.clone();
        let store = self.store()?;
        let paths = {
            let mailbox_for_paths = mailbox.clone();
            let store = store.clone();
            tokio::task::spawn_blocking(move || store.layout().mailbox_paths(&mailbox_for_paths))
                .await
                .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
                .map_err(map_store_error)?
        };
        let mut budget = Budget::new(
            self.config().search_scan_bytes,
            self.config().search_time_limit,
        );
        const BATCH: usize = 128;
        let mut matches = Vec::new();
        for (batch_index, batch) in uids.chunks(BATCH).enumerate() {
            let batch_uids = batch.to_vec();
            let store = store.clone();
            let (metas, keyword_map) =
                tokio::task::spawn_blocking(move || -> Result<SearchBatch, StoreError> {
                    let index = store.index();
                    let mut metas = Vec::with_capacity(batch_uids.len());
                    for uid in &batch_uids {
                        metas.push(index.message(mailbox_id, *uid)?);
                    }
                    let keyword_map = index.keywords_for(mailbox_id, &batch_uids)?;
                    Ok((metas, keyword_map))
                })
                .await
                .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
                .map_err(map_store_error)?;

            for (offset, meta) in metas.into_iter().enumerate() {
                let Some(meta) = meta else {
                    continue;
                };
                let mut keywords = Keywords::new();
                if let Some(names) = keyword_map.get(&meta.uid) {
                    for name in names {
                        let _ = keywords.insert(name);
                    }
                }
                let absolute = batch_index * BATCH + offset;
                let seq = absolute as u32 + 1;
                let is_recent = recent.contains(&uids[absolute]);
                let mut context = SearchContext {
                    paths: paths.clone(),
                    meta,
                    keywords,
                    seq,
                    is_recent,
                    max_seq,
                    max_uid,
                    budget: &mut budget,
                };
                if context.matches(keys).await? {
                    matches.push(if uid_mode { context.meta.uid } else { seq });
                }
            }
        }
        Ok(matches)
    }
}

/// 单封邮件的搜索上下文（内容键的 IO 都在这里发生）。
struct SearchContext<'ctx> {
    paths: MailboxPaths,
    meta: MessageMeta,
    keywords: Keywords,
    seq: u32,
    is_recent: bool,
    max_seq: u32,
    max_uid: u32,
    budget: &'ctx mut Budget,
}

impl<'ctx> SearchContext<'ctx> {
    fn matches<'b>(
        &'b mut self,
        keys: &'b [OwnedKey],
    ) -> Pin<Box<dyn Future<Output = Result<bool, ImapError>> + Send + 'b>> {
        Box::pin(async move {
            for key in keys {
                if !self.eval(key).await? {
                    return Ok(false);
                }
            }
            Ok(true)
        })
    }

    fn eval<'b>(
        &'b mut self,
        key: &'b OwnedKey,
    ) -> Pin<Box<dyn Future<Output = Result<bool, ImapError>> + Send + 'b>> {
        Box::pin(async move {
            match key {
                OwnedKey::Not(inner) => Ok(!self.eval(inner).await?),
                OwnedKey::Or(left, right) => {
                    if self.eval(left).await? {
                        Ok(true)
                    } else {
                        self.eval(right).await
                    }
                }
                OwnedKey::And(keys) => {
                    for key in keys {
                        if !self.eval(key).await? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                leaf => self.eval_leaf(leaf).await,
            }
        })
    }

    async fn eval_leaf(&mut self, key: &OwnedKey) -> Result<bool, ImapError> {
        match key {
            OwnedKey::All => Ok(true),
            OwnedKey::Answered => Ok(self.flag(Flags::ANSWERED)),
            OwnedKey::Unanswered => Ok(!self.flag(Flags::ANSWERED)),
            OwnedKey::Deleted => Ok(self.flag(Flags::DELETED)),
            OwnedKey::Undeleted => Ok(!self.flag(Flags::DELETED)),
            OwnedKey::Draft => Ok(self.flag(Flags::DRAFT)),
            OwnedKey::Undraft => Ok(!self.flag(Flags::DRAFT)),
            OwnedKey::Flagged => Ok(self.flag(Flags::FLAGGED)),
            OwnedKey::Unflagged => Ok(!self.flag(Flags::FLAGGED)),
            OwnedKey::Seen => Ok(self.flag(Flags::SEEN)),
            OwnedKey::Unseen => Ok(!self.flag(Flags::SEEN)),
            OwnedKey::Recent => Ok(self.is_recent),
            OwnedKey::Old => Ok(!self.is_recent),
            OwnedKey::New => Ok(self.is_recent && !self.flag(Flags::SEEN)),
            OwnedKey::Keyword(name) => Ok(self.keywords.contains(name)),
            OwnedKey::Unkeyword(name) => Ok(!self.keywords.contains(name)),
            OwnedKey::Larger(size) => Ok(self.meta.size > u64::from(*size)),
            OwnedKey::Smaller(size) => Ok(self.meta.size < u64::from(*size)),
            OwnedKey::Before(date) => Ok(self.day() < date_day(*date)),
            OwnedKey::On(date) => Ok(self.day() == date_day(*date)),
            OwnedKey::Since(date) => Ok(self.day() >= date_day(*date)),
            OwnedKey::Uid(set) => Ok(set.contains(self.max_uid, self.meta.uid)),
            OwnedKey::ModSeq(value) => Ok(self.meta.modseq >= *value),
            OwnedKey::Sequence(set) => Ok(set.contains(self.max_seq, self.seq)),
            OwnedKey::From(needle) => self.header_contains("from", needle).await,
            OwnedKey::To(needle) => self.header_contains("to", needle).await,
            OwnedKey::Cc(needle) => self.header_contains("cc", needle).await,
            OwnedKey::Bcc(needle) => self.header_contains("bcc", needle).await,
            OwnedKey::Subject(needle) => self.header_contains("subject", needle).await,
            OwnedKey::Header { field, value } => self.header_field_matches(field, value).await,
            OwnedKey::SentBefore(date) => Ok(self
                .sent_day()
                .await?
                .is_some_and(|day| day < date_day(*date))),
            OwnedKey::SentOn(date) => Ok(self.sent_day().await? == Some(date_day(*date))),
            OwnedKey::SentSince(date) => Ok(self
                .sent_day()
                .await?
                .is_some_and(|day| day >= date_day(*date))),
            OwnedKey::Body(needle) => {
                let Some(header) = self.header().await? else {
                    return Ok(false);
                };
                let start = header.end();
                let len = self.meta.size.saturating_sub(start);
                self.scan(start, len, needle).await
            }
            OwnedKey::Text(needle) => self.scan(0, self.meta.size, needle).await,
            // 组合键由 `eval` 处理。
            OwnedKey::Not(_) | OwnedKey::Or(..) | OwnedKey::And(_) => Ok(false),
        }
    }

    fn flag(&self, flag: Flags) -> bool {
        self.meta.flags.contains(flag)
    }

    fn day(&self) -> i64 {
        datetime::utc_day(self.meta.internaldate)
    }

    async fn header(&mut self) -> Result<Option<mime::HeaderBlock>, ImapError> {
        let paths = self.paths.clone();
        let filename = self.meta.filename.clone();
        let limit = mime::MAX_HEADER_BYTES;
        tokio::task::spawn_blocking(move || read_header_block(&paths, &filename, limit))
            .await
            .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
    }

    async fn header_contains(&mut self, field: &str, needle: &[u8]) -> Result<bool, ImapError> {
        let Some(header) = self.header().await? else {
            return Ok(false);
        };
        Ok(header
            .get_all(field)
            .any(|entry| needle.is_empty() || contains_ci(&entry.value, needle)))
    }

    async fn header_field_matches(
        &mut self,
        field: &[u8],
        value: &[u8],
    ) -> Result<bool, ImapError> {
        let field = String::from_utf8_lossy(field).into_owned();
        let Some(header) = self.header().await? else {
            return Ok(false);
        };
        Ok(header
            .get_all(&field)
            .any(|entry| value.is_empty() || contains_ci(&entry.value, value)))
    }

    async fn sent_day(&mut self) -> Result<Option<i64>, ImapError> {
        let Some(header) = self.header().await? else {
            return Ok(None);
        };
        let Some(value) = header.value("date") else {
            return Ok(None);
        };
        Ok(datetime::parse_rfc5322_date(&String::from_utf8_lossy(value)).map(datetime::utc_day))
    }

    /// 流式扫描 `[start, start+len)`，受预算约束。
    async fn scan(&mut self, start: u64, len: u64, needle: &[u8]) -> Result<bool, ImapError> {
        if needle.is_empty() {
            return Ok(true);
        }
        let paths = self.paths.clone();
        let filename = self.meta.filename.clone();
        let needle = needle.to_vec();
        let budget_left = self.budget.bytes_left;
        let outcome = tokio::task::spawn_blocking(move || {
            scan_file(&paths, &filename, start, len, &needle, budget_left)
        })
        .await
        .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?;
        let (found, consumed) = match outcome {
            Ok(value) => value,
            Err(ScanError::Budget) => {
                return Err(ImapError::No(NoReason::Limit(
                    "SEARCH scan budget exceeded",
                )));
            }
            Err(ScanError::Io(error)) => {
                tracing::error!(error = %error, "SEARCH 读取邮件失败");
                return Err(ImapError::No(NoReason::ServerBug("message read failed")));
            }
        };
        self.budget.spend(consumed)?;
        Ok(found)
    }
}

fn date_day(date: ImapDate) -> i64 {
    datetime::utc_day(datetime::utc_midnight_from_civil(
        i64::from(date.year()),
        u32::from(date.month()),
        u32::from(date.day()),
    ))
}

fn read_header_block(
    paths: &MailboxPaths,
    filename: &str,
    limit: u64,
) -> Result<Option<mime::HeaderBlock>, ImapError> {
    let path = Session::message_path(paths, filename);
    let mut file =
        std::fs::File::open(&path).map_err(|_| ImapError::No(NoReason::MessageNotFound))?;
    let mut reader = mime::LineReader::new(&mut file, 0);
    match mime::headers::read_header(&mut reader, limit) {
        Ok(header) => Ok(header),
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => Err(ImapError::No(
            NoReason::Limit("message header exceeds limit"),
        )),
        Err(_) => Err(ImapError::No(NoReason::ServerBug("message read failed"))),
    }
}

enum ScanError {
    Io(std::io::Error),
    Budget,
}

/// 流式扫描文件区间找子串（ASCII 大小写不敏感；非 ASCII 按字节精确匹配）。
///
/// 返回 `(是否命中, 扫描字节数)`。
fn scan_file(
    paths: &MailboxPaths,
    filename: &str,
    start: u64,
    len: u64,
    needle: &[u8],
    budget: u64,
) -> Result<(bool, u64), ScanError> {
    use std::io::{Read, Seek, SeekFrom};
    if budget == 0 {
        return Err(ScanError::Budget);
    }
    let path = Session::message_path(paths, filename);
    let mut file = std::fs::File::open(&path).map_err(ScanError::Io)?;
    file.seek(SeekFrom::Start(start)).map_err(ScanError::Io)?;
    let overlap = needle.len().saturating_sub(1);
    let mut buffer = vec![0u8; 64 * 1024];
    let mut carry: Vec<u8> = Vec::new();
    let mut remaining = len;
    let mut consumed = 0u64;
    while remaining > 0 {
        if consumed >= budget {
            return Err(ScanError::Budget);
        }
        let take = remaining.min(buffer.len() as u64) as usize;
        let read = file.read(&mut buffer[..take]).map_err(ScanError::Io)?;
        if read == 0 {
            break;
        }
        consumed += read as u64;
        remaining -= read as u64;
        let mut haystack = Vec::with_capacity(carry.len() + read);
        haystack.extend_from_slice(&carry);
        haystack.extend_from_slice(&buffer[..read]);
        if contains_ci(&haystack, needle) {
            return Ok((true, consumed));
        }
        let keep_from = haystack.len().saturating_sub(overlap);
        carry = haystack[keep_from..].to_vec();
    }
    Ok((false, consumed))
}

/// 子串匹配：ASCII 大小写不敏感；含非 ASCII 时按字节精确匹配。
fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let ascii = needle.iter().all(u8::is_ascii);
    haystack
        .windows(needle.len())
        .any(|window| window_matches(window, needle, ascii))
}

fn window_matches(window: &[u8], needle: &[u8], ascii_case_insensitive: bool) -> bool {
    if ascii_case_insensitive {
        window
            .iter()
            .zip(needle)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
    } else {
        window == needle
    }
}

/// SEARCH 扫描预算（`imap-core.md` §13）。
struct Budget {
    bytes_left: u64,
    deadline: Instant,
}

impl Budget {
    fn new(bytes: u64, duration: std::time::Duration) -> Self {
        Self {
            bytes_left: bytes,
            deadline: Instant::now() + duration,
        }
    }

    fn spend(&mut self, bytes: u64) -> Result<(), ImapError> {
        if bytes > self.bytes_left {
            return Err(ImapError::No(NoReason::Limit(
                "SEARCH scan budget exceeded",
            )));
        }
        self.bytes_left -= bytes;
        if Instant::now() > self.deadline {
            return Err(ImapError::No(NoReason::Limit(
                "SEARCH time budget exceeded",
            )));
        }
        Ok(())
    }
}

fn is_supported_charset(charset: &[u8]) -> bool {
    charset.eq_ignore_ascii_case(b"US-ASCII") || charset.eq_ignore_ascii_case(b"UTF-8")
}

// ------------------------------------------------------------ 所有权化键

/// `'static` 的搜索键（搜索串从命令 arena 复制一次）。
#[derive(Debug, Clone)]
pub(crate) enum OwnedKey {
    All,
    Answered,
    Unanswered,
    Deleted,
    Undeleted,
    Draft,
    Undraft,
    Flagged,
    Unflagged,
    Seen,
    Unseen,
    New,
    Old,
    Recent,
    Keyword(String),
    Unkeyword(String),
    From(Vec<u8>),
    To(Vec<u8>),
    Cc(Vec<u8>),
    Bcc(Vec<u8>),
    Subject(Vec<u8>),
    Before(ImapDate),
    On(ImapDate),
    Since(ImapDate),
    SentBefore(ImapDate),
    SentOn(ImapDate),
    SentSince(ImapDate),
    Larger(u32),
    Smaller(u32),
    Header {
        field: Vec<u8>,
        value: Vec<u8>,
    },
    Body(Vec<u8>),
    Text(Vec<u8>),
    Uid(SequenceSet),
    Sequence(SequenceSet),
    /// CONDSTORE：`MODSEQ >= value`。
    ModSeq(u64),
    Not(Box<OwnedKey>),
    Or(Box<OwnedKey>, Box<OwnedKey>),
    And(Vec<OwnedKey>),
}

pub(crate) fn own_keys(command: &ParsedCommand, keys: &[SearchKey]) -> Vec<OwnedKey> {
    keys.iter().map(|key| own_key(command, key)).collect()
}

fn own_key(command: &ParsedCommand, key: &SearchKey) -> OwnedKey {
    let text = |value: &crate::ast::AString| command.str_cow(value).into_owned();
    let keyword_name = |flag: &crate::ast::Flag| {
        flag.raw()
            .and_then(|span| span.resolve(command.arena()).as_bytes())
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .unwrap_or_default()
    };
    match key {
        SearchKey::All => OwnedKey::All,
        SearchKey::Answered => OwnedKey::Answered,
        SearchKey::Unanswered => OwnedKey::Unanswered,
        SearchKey::Deleted => OwnedKey::Deleted,
        SearchKey::Undeleted => OwnedKey::Undeleted,
        SearchKey::Draft => OwnedKey::Draft,
        SearchKey::Undraft => OwnedKey::Undraft,
        SearchKey::Flagged => OwnedKey::Flagged,
        SearchKey::Unflagged => OwnedKey::Unflagged,
        SearchKey::Seen => OwnedKey::Seen,
        SearchKey::Unseen => OwnedKey::Unseen,
        SearchKey::New => OwnedKey::New,
        SearchKey::Old => OwnedKey::Old,
        SearchKey::Recent => OwnedKey::Recent,
        SearchKey::Keyword(flag) => OwnedKey::Keyword(keyword_name(flag)),
        SearchKey::Unkeyword(flag) => OwnedKey::Unkeyword(keyword_name(flag)),
        SearchKey::From(value) => OwnedKey::From(text(value)),
        SearchKey::To(value) => OwnedKey::To(text(value)),
        SearchKey::Cc(value) => OwnedKey::Cc(text(value)),
        SearchKey::Bcc(value) => OwnedKey::Bcc(text(value)),
        SearchKey::Subject(value) => OwnedKey::Subject(text(value)),
        SearchKey::Before(date) => OwnedKey::Before(*date),
        SearchKey::On(date) => OwnedKey::On(*date),
        SearchKey::Since(date) => OwnedKey::Since(*date),
        SearchKey::SentBefore(date) => OwnedKey::SentBefore(*date),
        SearchKey::SentOn(date) => OwnedKey::SentOn(*date),
        SearchKey::SentSince(date) => OwnedKey::SentSince(*date),
        SearchKey::Larger(size) => OwnedKey::Larger(*size),
        SearchKey::Smaller(size) => OwnedKey::Smaller(*size),
        SearchKey::Header { field, value } => OwnedKey::Header {
            field: text(field),
            value: text(value),
        },
        SearchKey::Body(value) => OwnedKey::Body(text(value)),
        SearchKey::Text(value) => OwnedKey::Text(text(value)),
        SearchKey::ModSeq(value) => OwnedKey::ModSeq(*value),
        SearchKey::Uid(set) => OwnedKey::Uid(set.clone()),
        SearchKey::Sequence(set) => OwnedKey::Sequence(set.clone()),
        SearchKey::Not(inner) => OwnedKey::Not(Box::new(own_key(command, inner))),
        SearchKey::Or(left, right) => OwnedKey::Or(
            Box::new(own_key(command, left)),
            Box::new(own_key(command, right)),
        ),
        SearchKey::And(keys) => {
            OwnedKey::And(keys.iter().map(|key| own_key(command, key)).collect())
        }
    }
}
