//! `FETCH`（`RFC 3501 §6.4.5`、`imap-core.md` §8）。
//!
//! 两条路径：
//! - **纯索引项**（`FLAGS`/`UID`/`INTERNALDATE`/`RFC822.SIZE`）：不碰文件，可整批先生成；
//! - **需要读文件的项**（`ENVELOPE`/`BODYSTRUCTURE`/`BODY[...]`/`RFC822*`）：每封邮件
//!   在 `spawn_blocking` 里只解析头部/按需 MIME 树，正文以 64 KiB 块流式写入连接。
//!
//! 每个请求项都先转成 `'static` 的 [`RequestItem`]（字段名从命令 arena 复制一次），
//! 因为阻塞闭包不能借用命令缓冲。

use std::collections::HashSet;
use std::path::PathBuf;

use rustmail_store::{Flags, Keywords, MailboxPaths, StoreError, SummaryKind};

use crate::ast::{FetchItem, FetchModifiers, ParsedCommand, Partial, SequenceSet};
use crate::datetime;
use crate::mime::tree::MimeDocument;
use crate::mime::{self, MimeError, SectionSource, SectionSpecOwned, TailOwned, own_section};
use crate::response::{ImapError, NoReason};
use crate::session::{Outcome, Selected, Session, map_store_error, render_flags};

/// `RFC822`/`BODY[...]` 的三种固定区段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimpleKind {
    Full,
    Header,
    Text,
}

/// 可跨阻塞池的 FETCH 请求项。
#[derive(Debug, Clone)]
enum RequestItem {
    Flags,
    Uid,
    ModSeq,
    InternalDate,
    Rfc822Size,
    Envelope,
    Structure {
        extensible: bool,
    },
    Simple {
        name: &'static str,
        kind: SimpleKind,
        sets_seen: bool,
    },
    Section {
        name: Vec<u8>,
        spec: SectionSpecOwned,
        partial: Option<Partial>,
        peek: bool,
    },
}

impl RequestItem {
    fn needs_file(&self) -> bool {
        matches!(
            self,
            Self::Envelope | Self::Structure { .. } | Self::Simple { .. } | Self::Section { .. }
        )
    }

    fn sets_seen(&self) -> bool {
        match self {
            Self::Simple { sets_seen, .. } => *sets_seen,
            Self::Section { peek, .. } => !peek,
            _ => false,
        }
    }
}

/// 已渲染的单项（`Static` 直接写缓冲，`Literal` 流式写）。
enum PreparedItem {
    Flags,
    Uid(u32),
    ModSeq(u64),
    InternalDate(String),
    Rfc822Size(u64),
    Envelope(Vec<u8>),
    Structure {
        extensible: bool,
        bytes: Vec<u8>,
    },
    Literal {
        name: Vec<u8>,
        source: SectionSource,
        path: Option<PathBuf>,
    },
}

struct PreparedMessage {
    seq: u32,
    uid: u32,
    flags: Flags,
    keywords: Keywords,
    seen_changed: bool,
    items: Vec<PreparedItem>,
}

impl Session {
    /// `FETCH` / `UID FETCH`。
    pub(crate) async fn cmd_fetch(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
        uid_mode: bool,
        set: &SequenceSet,
        items: &[FetchItem],
        modifiers: &FetchModifiers,
    ) -> Result<Outcome, ImapError> {
        let mut selected = self.take_selected()?;
        let result = self
            .fetch_into(&mut selected, command, uid_mode, set, items, modifiers)
            .await;
        self.restore_selected(selected);
        result?;
        self.finish_ok(tag, None, "FETCH completed").await
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_into(
        &mut self,
        selected: &mut Selected,
        command: &ParsedCommand,
        uid_mode: bool,
        set: &SequenceSet,
        items: &[FetchItem],
        modifiers: &FetchModifiers,
    ) -> Result<(), ImapError> {
        if modifiers.vanished && !uid_mode {
            return Err(ImapError::Bad(crate::response::BadReason::Protocol(
                "VANISHED requires UID FETCH",
            )));
        }
        if modifiers.vanished && !self.qresync_enabled() {
            return Err(ImapError::Bad(crate::response::BadReason::Protocol(
                "VANISHED requires ENABLE QRESYNC",
            )));
        }
        if modifiers.vanished && modifiers.changed_since.is_none() {
            return Err(ImapError::Bad(crate::response::BadReason::Protocol(
                "VANISHED requires CHANGEDSINCE",
            )));
        }
        let mut targets = Self::resolve_uids(selected, set, uid_mode);

        // QRESYNC：`VANISHED (EARLIER)` 必须在 FETCH 应答之前发出（RFC 7162 §3.2.6）。
        if modifiers.vanished
            && let Some(since) = modifiers.changed_since
        {
            let ranges = set.resolve(selected.max_uid());
            let mailbox_id = selected.meta.id;
            let store = self.store()?;
            let vanished = tokio::task::spawn_blocking(move || -> Result<Vec<u32>, StoreError> {
                Ok(store
                    .index()
                    .vanished_since(mailbox_id, since)?
                    .into_iter()
                    .filter(|uid| ranges.iter().any(|(low, high)| uid >= low && uid <= high))
                    .collect())
            })
            .await
            .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
            .map_err(map_store_error)?;
            self.emit_vanished(&vanished, true);
        }

        // CONDSTORE：只保留 modseq > CHANGEDSINCE 的邮件。
        if let Some(since) = modifiers.changed_since {
            let uids: Vec<u32> = targets.iter().map(|(_, uid)| *uid).collect();
            let mailbox_id = selected.meta.id;
            let store = self.store()?;
            let changed = tokio::task::spawn_blocking(
                move || -> Result<std::collections::HashSet<u32>, StoreError> {
                    let index = store.index();
                    let mut changed = std::collections::HashSet::new();
                    for uid in uids {
                        if index
                            .message(mailbox_id, uid)?
                            .is_some_and(|message| message.modseq > since)
                        {
                            changed.insert(uid);
                        }
                    }
                    Ok(changed)
                },
            )
            .await
            .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
            .map_err(map_store_error)?;
            targets.retain(|(_, uid)| changed.contains(uid));
        }
        if targets.is_empty() {
            return Ok(());
        }
        let force_modseq = modifiers.changed_since.is_some();
        let requests = build_requests(command, items, uid_mode, force_modseq);
        if requests.is_empty() {
            return Ok(());
        }
        let has_flags_request = requests
            .iter()
            .any(|item| matches!(item, RequestItem::Flags));
        let needs_file = requests.iter().any(RequestItem::needs_file);
        let chunk_size = if needs_file { 8 } else { 64 };

        let mailbox = selected.mailbox.clone();
        let mailbox_id = selected.meta.id;
        let paths = {
            let store = self.store()?;
            let mailbox_for_paths = mailbox.clone();
            tokio::task::spawn_blocking(move || store.layout().mailbox_paths(&mailbox_for_paths))
                .await
                .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
                .map_err(map_store_error)?
        };
        let recent = selected.recent.clone();
        let config_header_limit = self.config().max_header_bytes;

        for chunk in targets.chunks(chunk_size) {
            let chunk_targets = chunk.to_vec();
            let requests = requests.clone();
            let paths = paths.clone();
            let recent = recent.clone();
            let mailbox = mailbox.clone();
            let store = self.store()?;
            let prepared = tokio::task::spawn_blocking(move || {
                prepare_chunk(
                    store.as_ref(),
                    &mailbox,
                    mailbox_id,
                    &paths,
                    &chunk_targets,
                    &requests,
                    config_header_limit,
                )
            })
            .await
            .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?
            .map_err(map_mime_error)?;

            for message in prepared {
                self.write_fetch_message(message, &recent, has_flags_request)
                    .await?;
            }
        }
        self.io
            .flush()
            .await
            .map_err(|error| crate::session::fatal_io(error, "flush FETCH"))?;
        Ok(())
    }

    async fn write_fetch_message(
        &mut self,
        prepared: PreparedMessage,
        recent: &HashSet<u32>,
        has_flags_request: bool,
    ) -> Result<(), ImapError> {
        let PreparedMessage {
            seq,
            uid,
            flags,
            keywords,
            seen_changed,
            items,
        } = prepared;
        let recent_flag = recent.contains(&uid);
        self.io.put_str("* ");
        self.io.put_u32(seq);
        self.io.put_str(" FETCH (");
        let mut first = true;
        for item in items {
            if !first {
                self.io.put_str(" ");
            }
            first = false;
            match item {
                PreparedItem::Flags => {
                    render_flags(&mut self.io, flags, &keywords, recent_flag);
                }
                PreparedItem::ModSeq(modseq) => {
                    self.io.put_str("MODSEQ (");
                    self.io.put_u64(modseq);
                    self.io.put_str(")");
                }
                PreparedItem::Uid(uid) => {
                    self.io.put_str("UID ");
                    self.io.put_u32(uid);
                }
                PreparedItem::InternalDate(date) => {
                    self.io.put_str("INTERNALDATE \"");
                    self.io.put_str(&date);
                    self.io.put_str("\"");
                }
                PreparedItem::Rfc822Size(size) => {
                    self.io.put_str("RFC822.SIZE ");
                    self.io.put_u64(size);
                }
                PreparedItem::Envelope(bytes) => {
                    self.io.put_str("ENVELOPE ");
                    self.io.put_bytes(&bytes);
                }
                PreparedItem::Structure { extensible, bytes } => {
                    self.io.put_str(if extensible {
                        "BODYSTRUCTURE "
                    } else {
                        "BODY "
                    });
                    self.io.put_bytes(&bytes);
                }
                PreparedItem::Literal { name, source, path } => {
                    self.io.put_bytes(&name);
                    self.io.put_str(" {");
                    self.io.put_u64(source.len());
                    self.io.put_str("}\r\n");
                    match source {
                        SectionSource::Buffer(bytes) => self.io.put_bytes(&bytes),
                        SectionSource::File { offset, len } => {
                            let Some(path) = path else {
                                return Err(ImapError::No(NoReason::ServerBug(
                                    "missing message path",
                                )));
                            };
                            self.stream_file_range(path, offset, len).await?;
                        }
                    }
                }
            }
        }
        if seen_changed && !has_flags_request {
            self.io.put_str(" ");
            render_flags(&mut self.io, flags, &keywords, recent_flag);
        }
        self.io.put_str(")\r\n");
        self.io
            .flush_if_needed()
            .await
            .map_err(|error| crate::session::fatal_io(error, "write FETCH"))?;
        Ok(())
    }
}

/// `FetchItem` → `'static` 请求项（宏展开 + `UID` 隐式注入）。
fn build_requests(
    command: &ParsedCommand,
    items: &[FetchItem],
    uid_mode: bool,
    force_modseq: bool,
) -> Vec<RequestItem> {
    let expanded = expand_macros(items);
    let mut requests: Vec<RequestItem> = Vec::with_capacity(expanded.len() + 2);
    if uid_mode && !expanded.iter().any(|item| matches!(item, FetchItem::Uid)) {
        requests.push(RequestItem::Uid);
    }
    if force_modseq
        && !expanded
            .iter()
            .any(|item| matches!(item, FetchItem::ModSeq))
    {
        // CONDSTORE：`CHANGEDSINCE` 的响应必须带上 MODSEQ，即使客户端没请求。
        requests.push(RequestItem::ModSeq);
    }
    for item in expanded {
        match item {
            FetchItem::Flags => requests.push(RequestItem::Flags),
            FetchItem::Uid => requests.push(RequestItem::Uid),
            FetchItem::ModSeq => requests.push(RequestItem::ModSeq),
            FetchItem::InternalDate => requests.push(RequestItem::InternalDate),
            FetchItem::Rfc822Size => requests.push(RequestItem::Rfc822Size),
            FetchItem::Envelope => requests.push(RequestItem::Envelope),
            FetchItem::Body => requests.push(RequestItem::Structure { extensible: false }),
            FetchItem::BodyStructure => {
                requests.push(RequestItem::Structure { extensible: true });
            }
            FetchItem::Rfc822 => requests.push(RequestItem::Simple {
                name: "RFC822",
                kind: SimpleKind::Full,
                sets_seen: true,
            }),
            FetchItem::Rfc822Header => requests.push(RequestItem::Simple {
                name: "RFC822.HEADER",
                kind: SimpleKind::Header,
                sets_seen: false,
            }),
            FetchItem::Rfc822Text => requests.push(RequestItem::Simple {
                name: "RFC822.TEXT",
                kind: SimpleKind::Text,
                sets_seen: true,
            }),
            FetchItem::BodySection(body) => {
                let spec = own_section(body.section().spec(), command.arena());
                let name = section_response_name(&spec, body.section().partial());
                requests.push(RequestItem::Section {
                    name,
                    spec,
                    partial: body.section().partial(),
                    peek: body.peek(),
                });
            }
            FetchItem::All | FetchItem::Fast | FetchItem::Full => {
                // expand_macros 已展开；防御性忽略。
            }
        }
    }
    requests
}

fn expand_macros(items: &[FetchItem]) -> Vec<FetchItem> {
    match items {
        [FetchItem::All] => vec![
            FetchItem::Flags,
            FetchItem::InternalDate,
            FetchItem::Rfc822Size,
            FetchItem::Envelope,
        ],
        [FetchItem::Fast] => vec![
            FetchItem::Flags,
            FetchItem::InternalDate,
            FetchItem::Rfc822Size,
        ],
        [FetchItem::Full] => vec![
            FetchItem::Flags,
            FetchItem::InternalDate,
            FetchItem::Rfc822Size,
            FetchItem::Envelope,
            FetchItem::Body,
        ],
        other => other.to_vec(),
    }
}

/// 响应回显的 section 名：`BODY[<section>]` / `BODY[<section>]<origin>`。
fn section_response_name(spec: &SectionSpecOwned, partial: Option<Partial>) -> Vec<u8> {
    let mut name = b"BODY[".to_vec();
    match spec {
        SectionSpecOwned::Full => {}
        SectionSpecOwned::Header => name.extend_from_slice(b"HEADER"),
        SectionSpecOwned::Text => name.extend_from_slice(b"TEXT"),
        SectionSpecOwned::HeaderFields { not, fields } => {
            push_header_fields_name(&mut name, *not, fields);
        }
        SectionSpecOwned::Part { path, tail } => {
            for (index, part) in path.iter().enumerate() {
                if index > 0 {
                    name.push(b'.');
                }
                name.extend_from_slice(part.to_string().as_bytes());
            }
            match tail {
                TailOwned::Content => {}
                TailOwned::Mime => name.extend_from_slice(b".MIME"),
                TailOwned::Header => name.extend_from_slice(b".HEADER"),
                TailOwned::Text => name.extend_from_slice(b".TEXT"),
                TailOwned::HeaderFields { not, fields } => {
                    push_header_fields_name(&mut name, *not, fields);
                }
            }
        }
    }
    name.push(b']');
    if let Some(partial) = partial {
        name.push(b'<');
        name.extend_from_slice(partial.origin().to_string().as_bytes());
        name.push(b'>');
    }
    name
}

fn push_header_fields_name(name: &mut Vec<u8>, not: bool, fields: &[Vec<u8>]) {
    name.extend_from_slice(if not {
        b"HEADER.FIELDS.NOT ("
    } else {
        b"HEADER.FIELDS ("
    });
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            name.push(b' ');
        }
        name.extend_from_slice(field);
    }
    name.push(b')');
}

/// 在阻塞池里逐封准备（`None` 表示邮件已消失，跳过）。
#[allow(clippy::too_many_arguments)]
fn prepare_chunk(
    store: &rustmail_store::Store,
    mailbox: &str,
    mailbox_id: i64,
    paths: &MailboxPaths,
    targets: &[(u32, u32)],
    requests: &[RequestItem],
    header_limit: u64,
) -> Result<Vec<PreparedMessage>, MimeError> {
    let index = store.index();
    let target_uids: Vec<u32> = targets.iter().map(|(_, uid)| *uid).collect();
    let keyword_map = index
        .keywords_for(mailbox_id, &target_uids)
        .map_err(store_mime_error)?;
    let mut prepared = Vec::with_capacity(targets.len());
    let needs_seen = requests.iter().any(RequestItem::sets_seen);
    // 只读文件项（RFC822* / BODY[...]）必须现场读；ENVELOPE/BODYSTRUCTURE 可能命中缓存。
    let needs_raw_file = requests.iter().any(|request| {
        matches!(
            request,
            RequestItem::Simple { .. } | RequestItem::Section { .. }
        )
    });

    for (seq, uid) in targets {
        let Some(meta) = index.message(mailbox_id, *uid).map_err(store_mime_error)? else {
            continue;
        };
        let mut flags = meta.flags.persistent();
        let mut filename = meta.filename.clone();
        let mut seen_changed = false;
        if needs_seen && !flags.contains(Flags::SEEN) {
            flags |= Flags::SEEN;
            let stored = store
                .set_flags(mailbox, *uid, flags)
                .map_err(store_mime_error)?;
            // flag 变更会 rename 文件；后续读文件必须用新文件名。
            filename = stored.filename;
            seen_changed = true;
        }
        let summary = index
            .summary(mailbox_id, *uid)
            .map_err(store_mime_error)?
            .unwrap_or_default();
        let cached_envelope = summary.envelope;
        let cached_structure = |extensible: bool| {
            if extensible {
                summary.bodystructure.clone()
            } else {
                summary.body.clone()
            }
        };
        let needs_document_now = requests.iter().any(|request| match request {
            RequestItem::Structure { extensible } => cached_structure(*extensible).is_none(),
            // `BODY[1]` / `BODY[2.1.MIME]` 需要完整 MIME 树。
            RequestItem::Section { spec, .. } => matches!(spec, SectionSpecOwned::Part { .. }),
            _ => false,
        });
        let needs_header_now = needs_document_now
            || requests.iter().any(|request| match request {
                RequestItem::Envelope => cached_envelope.is_none(),
                RequestItem::Simple { kind, .. } => {
                    matches!(kind, SimpleKind::Header | SimpleKind::Text)
                }
                RequestItem::Section { spec, .. } => !matches!(spec, SectionSpecOwned::Full),
                _ => false,
            });
        let needs_file_now = needs_raw_file || needs_document_now || needs_header_now;

        let path = Session::message_path(paths, &filename);
        let mut file_len = meta.size;
        let mut document: Option<MimeDocument> = None;
        if needs_file_now {
            let mut file = std::fs::File::open(&path).map_err(MimeError::Io)?;
            file_len = file
                .metadata()
                .map(|metadata| metadata.len())
                .unwrap_or(meta.size);
            if needs_document_now {
                document = Some(MimeDocument::parse(&mut file, file_len)?);
            } else if needs_header_now {
                let header = read_header_block(&mut file, header_limit)?;
                document = Some(MimeDocument::header_only(header, file_len));
            }
        }

        let mut keywords = Keywords::new();
        if let Some(names) = keyword_map.get(uid) {
            for name in names {
                // 索引里的名字已校验；历史脏数据忽略即可。
                let _ = keywords.insert(name);
            }
        }
        let mut items = Vec::with_capacity(requests.len());
        for request in requests {
            let item = match request {
                RequestItem::Flags => PreparedItem::Flags,
                RequestItem::Uid => PreparedItem::Uid(*uid),
                RequestItem::ModSeq => PreparedItem::ModSeq(meta.modseq),
                RequestItem::InternalDate => {
                    PreparedItem::InternalDate(datetime::format_internal_date(meta.internaldate))
                }
                RequestItem::Rfc822Size => PreparedItem::Rfc822Size(meta.size),
                RequestItem::Envelope => match cached_envelope.as_ref() {
                    Some(bytes) => PreparedItem::Envelope(bytes.clone()),
                    None => {
                        let Some(document) = document.as_ref() else {
                            return Err(MimeError::SectionNotFound);
                        };
                        let envelope = mime::Envelope::from_headers(&document.part.header);
                        let mut bytes = Vec::new();
                        envelope.render(&mut bytes);
                        cache_summary(index, mailbox_id, *uid, SummaryKind::Envelope, &bytes);
                        PreparedItem::Envelope(bytes)
                    }
                },
                RequestItem::Structure { extensible } => {
                    let cached = cached_structure(*extensible);
                    match cached {
                        Some(bytes) => PreparedItem::Structure {
                            extensible: *extensible,
                            bytes,
                        },
                        None => {
                            let Some(document) = document.as_ref() else {
                                return Err(MimeError::SectionNotFound);
                            };
                            let mut file = std::fs::File::open(&path).map_err(MimeError::Io)?;
                            let mut bytes = Vec::new();
                            mime::render_bodystructure(
                                &mut file,
                                &document.part,
                                *extensible,
                                &mut bytes,
                            )?;
                            cache_summary(
                                index,
                                mailbox_id,
                                *uid,
                                if *extensible {
                                    SummaryKind::Bodystructure
                                } else {
                                    SummaryKind::Body
                                },
                                &bytes,
                            );
                            PreparedItem::Structure {
                                extensible: *extensible,
                                bytes,
                            }
                        }
                    }
                }
                RequestItem::Simple { name, kind, .. } => {
                    let (offset, len) = match kind {
                        SimpleKind::Full => (0, file_len),
                        SimpleKind::Header => {
                            let Some(document) = document.as_ref() else {
                                return Err(MimeError::SectionNotFound);
                            };
                            (0, document.part.location.body_start.min(file_len))
                        }
                        SimpleKind::Text => {
                            let Some(document) = document.as_ref() else {
                                return Err(MimeError::SectionNotFound);
                            };
                            let start = document.part.location.body_start.min(file_len);
                            (start, file_len.saturating_sub(start))
                        }
                    };
                    PreparedItem::Literal {
                        name: name.as_bytes().to_vec(),
                        source: SectionSource::File { offset, len },
                        path: Some(path.clone()),
                    }
                }
                RequestItem::Section {
                    name,
                    spec,
                    partial,
                    ..
                } => {
                    let source = if matches!(spec, SectionSpecOwned::Full) {
                        SectionSource::File {
                            offset: 0,
                            len: file_len,
                        }
                    } else {
                        let document_ref = document.as_ref().ok_or(MimeError::SectionNotFound)?;
                        mime::resolve_section_owned(document_ref, file_len, spec)?
                    };
                    let source = apply_partial(source, *partial);
                    PreparedItem::Literal {
                        name: name.clone(),
                        source,
                        path: Some(path.clone()),
                    }
                }
            };
            items.push(item);
        }
        prepared.push(PreparedMessage {
            seq: *seq,
            uid: *uid,
            flags,
            keywords,
            seen_changed,
            items,
        });
    }
    Ok(prepared)
}

fn read_header_block(
    file: &mut std::fs::File,
    header_limit: u64,
) -> Result<mime::HeaderBlock, MimeError> {
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(0)).map_err(MimeError::Io)?;
    let mut reader = mime::LineReader::new(file, 0);
    match mime::headers::read_header(&mut reader, header_limit) {
        Ok(Some(header)) => Ok(header),
        Ok(None) => Ok(mime::HeaderBlock {
            start: 0,
            raw: Vec::new(),
            fields: Vec::new(),
        }),
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
            Err(MimeError::HeaderTooLarge {
                limit: header_limit,
            })
        }
        Err(error) => Err(MimeError::Io(error)),
    }
}

/// 部分取 `<origin.octets>`：起点越界回空内容；响应名已带 `<origin>`。
fn apply_partial(source: SectionSource, partial: Option<Partial>) -> SectionSource {
    let Some(partial) = partial else {
        return source;
    };
    let total = source.len();
    let origin = u64::from(partial.origin());
    let octets = u64::from(partial.octets());
    let len = if origin >= total {
        0
    } else {
        octets.min(total - origin)
    };
    match source {
        SectionSource::File { offset, .. } => SectionSource::File {
            offset: offset.saturating_add(origin.min(total)),
            len,
        },
        SectionSource::Buffer(bytes) => {
            let start = usize::try_from(origin)
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            let end = usize::try_from(origin.saturating_add(len))
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            SectionSource::Buffer(bytes[start..end].to_vec())
        }
    }
}

/// 写摘要缓存（失败只告警：缓存是优化，不能影响 FETCH 正确性）。
fn cache_summary(
    index: &rustmail_store::Index,
    mailbox_id: i64,
    uid: u32,
    kind: rustmail_store::SummaryKind,
    bytes: &[u8],
) {
    if let Err(error) = index.store_summary(mailbox_id, uid, kind, bytes) {
        tracing::warn!(uid, error = %error, "写入 ENVELOPE/BODYSTRUCTURE 摘要缓存失败");
    }
}

fn store_mime_error(error: StoreError) -> MimeError {
    tracing::error!(error = %error, "FETCH 读取索引失败");
    MimeError::Io(std::io::Error::other(error.to_string()))
}

fn map_mime_error(error: MimeError) -> ImapError {
    match error {
        MimeError::HeaderTooLarge { .. } => {
            ImapError::No(NoReason::Limit("message header exceeds limit"))
        }
        MimeError::TooDeep | MimeError::TooManyParts => {
            ImapError::No(NoReason::Limit("message MIME structure is too complex"))
        }
        MimeError::SectionNotFound => ImapError::No(NoReason::MessageNotFound),
        MimeError::Missing(_) => ImapError::No(NoReason::MessageNotFound),
        MimeError::Io(error) if error.kind() == std::io::ErrorKind::NotFound => {
            ImapError::No(NoReason::MessageNotFound)
        }
        MimeError::Io(error) => {
            tracing::error!(error = %error, "FETCH 读取邮件失败");
            ImapError::No(NoReason::ServerBug("message read failed"))
        }
    }
}
