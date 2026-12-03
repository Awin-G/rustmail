//! `SORT` / `THREAD`（`RFC 5256`）：服务器端排序与会话视图。
//!
//! 实现要点：
//! - 先跑 `SEARCH` 得到候选 UID 集合（复用 `search::search_into`），再计算排序/线程键；
//! - `ARRIVAL`/`SIZE` 只用索引；`DATE`/`FROM`/`TO`/`CC`/`SUBJECT` 需要读头部，
//!   按**候选集合**流式读（不是全邮箱），读失败降级为 INTERNALDATE / 空串；
//! - 排序结果按 `uid` 升序兜底，保证同键邮件顺序稳定（客户端列表不会来回跳）；
//! - `THREAD REFERENCES` 对环路、缺失父节点、重复 Message-ID 全部容错，
//!   绝不递归死循环（显式深度/步数上限）。

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use rustmail_store::{MailboxPaths, MessageMeta};

use crate::ast::{Command, ParsedCommand, SortCriterion, SortKey, ThreadAlgorithm};
use crate::datetime;
use crate::mime::{self, HeaderBlock};
use crate::response::{BadReason, ImapError, NoReason};
use crate::session::search::own_keys;
use crate::session::{Outcome, Selected, Session, map_store_error};

/// 单次 `SORT`/`THREAD` 处理的最大邮件数（内存护栏，`imap-core.md` §13 精神）。
const MAX_SORT_MESSAGES: usize = 50_000;

/// 一条邮件的排序键。
struct SortRecord {
    uid: u32,
    arrival: i64,
    size: u64,
    date: i64,
    from: String,
    to: String,
    cc: String,
    subject: String,
}

impl Session {
    /// `SORT` / `UID SORT`（`RFC 5256 §2`）。
    pub(crate) async fn cmd_sort(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::Sort {
            uid,
            criteria,
            charset,
            search,
        } = command.command()
        else {
            return Err(ImapError::Bad(BadReason::Protocol("not SORT")));
        };
        check_charset(&self.astring_bytes(command, charset))?;
        let keys = own_keys(command, search.keys());
        let criteria = criteria.clone();
        let uid_mode = *uid;
        let mut selected = self.take_selected()?;
        let result = self
            .sort_matches(&mut selected, &keys, &criteria, uid_mode)
            .await;
        self.restore_selected(selected);
        let ordered = result?;
        self.io.put_str("* SORT");
        for id in &ordered {
            self.io.put_str(" ");
            self.io.put_u32(*id);
        }
        self.io.put_crlf();
        self.finish_ok(tag, None, "SORT completed").await
    }

    async fn sort_matches(
        &mut self,
        selected: &mut Selected,
        keys: &[crate::session::search::OwnedKey],
        criteria: &[SortCriterion],
        uid_mode: bool,
    ) -> Result<Vec<u32>, ImapError> {
        let matched = self.search_into(selected, keys, true).await?;
        if matched.len() > MAX_SORT_MESSAGES {
            return Err(ImapError::No(NoReason::Limit(
                "SORT result set exceeds limit",
            )));
        }
        let mailbox = selected.mailbox.clone();
        let mailbox_id = selected.meta.id;
        let order: Vec<u32> = selected.uids.clone();
        let store = self.store()?;
        let criteria_owned = criteria.to_vec();
        let records = tokio::task::spawn_blocking(move || -> Result<Vec<SortRecord>, ImapError> {
            let index = store.index();
            let paths = store
                .layout()
                .mailbox_paths(&mailbox)
                .map_err(map_store_error)?;
            let needs_header = criteria_owned.iter().any(|criterion| {
                matches!(
                    criterion.key,
                    SortKey::Date | SortKey::From | SortKey::To | SortKey::Cc | SortKey::Subject
                )
            });
            let mut records = Vec::with_capacity(matched.len());
            for uid in matched {
                let Some(meta) = index.message(mailbox_id, uid).map_err(map_store_error)? else {
                    continue;
                };
                records.push(build_record(&paths, &meta, needs_header));
            }
            records.sort_by(|left, right| {
                compare_records(left, right, &criteria_owned).then(left.uid.cmp(&right.uid))
            });
            Ok(records)
        })
        .await
        .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))??;

        let mut output = Vec::with_capacity(records.len());
        for record in records {
            output.push(if uid_mode {
                record.uid
            } else {
                match order.binary_search(&record.uid) {
                    Ok(position) => position as u32 + 1,
                    Err(_) => continue,
                }
            });
        }
        Ok(output)
    }

    /// `THREAD` / `UID THREAD`（`RFC 5256 §3`）。
    pub(crate) async fn cmd_thread(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::Thread {
            uid,
            algorithm,
            charset,
            search,
        } = command.command()
        else {
            return Err(ImapError::Bad(BadReason::Protocol("not THREAD")));
        };
        check_charset(&self.astring_bytes(command, charset))?;
        let algorithm = *algorithm;
        let keys = own_keys(command, search.keys());
        let uid_mode = *uid;
        let mut selected = self.take_selected()?;
        let result = self
            .thread_matches(&mut selected, &keys, algorithm, uid_mode)
            .await;
        self.restore_selected(selected);
        let rendered = result?;
        self.io.put_str("* THREAD");
        if !rendered.is_empty() {
            self.io.put_str(" ");
            self.io.put_str(&rendered);
        }
        self.io.put_crlf();
        self.finish_ok(tag, None, "THREAD completed").await
    }

    async fn thread_matches(
        &mut self,
        selected: &mut Selected,
        keys: &[crate::session::search::OwnedKey],
        algorithm: ThreadAlgorithm,
        uid_mode: bool,
    ) -> Result<String, ImapError> {
        let matched = self.search_into(selected, keys, true).await?;
        if matched.len() > MAX_SORT_MESSAGES {
            return Err(ImapError::No(NoReason::Limit(
                "THREAD result set exceeds limit",
            )));
        }
        let mailbox = selected.mailbox.clone();
        let mailbox_id = selected.meta.id;
        let order: Vec<u32> = selected.uids.clone();
        let store = self.store()?;
        let tree = tokio::task::spawn_blocking(move || -> Result<Vec<ThreadNode>, ImapError> {
            let index = store.index();
            let paths = store
                .layout()
                .mailbox_paths(&mailbox)
                .map_err(map_store_error)?;
            let mut messages = Vec::with_capacity(matched.len());
            for uid in matched {
                let Some(meta) = index.message(mailbox_id, uid).map_err(map_store_error)? else {
                    continue;
                };
                messages.push(build_thread_source(&paths, &meta));
            }
            Ok(match algorithm {
                ThreadAlgorithm::References => build_references_tree(&messages),
                ThreadAlgorithm::OrderedSubject => build_subject_tree(&messages),
            })
        })
        .await
        .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))??;

        let mut rendered = String::new();
        for node in &tree {
            render_thread_node(node, &order, uid_mode, &mut rendered);
        }
        Ok(rendered)
    }
}

fn check_charset(charset: &[u8]) -> Result<(), ImapError> {
    if charset.eq_ignore_ascii_case(b"US-ASCII") || charset.eq_ignore_ascii_case(b"UTF-8") {
        Ok(())
    } else {
        Err(ImapError::No(NoReason::BadCharset))
    }
}

fn build_record(paths: &MailboxPaths, meta: &MessageMeta, needs_header: bool) -> SortRecord {
    let mut record = SortRecord {
        uid: meta.uid,
        arrival: meta.internaldate,
        size: meta.size,
        date: meta.internaldate,
        from: String::new(),
        to: String::new(),
        cc: String::new(),
        subject: String::new(),
    };
    if !needs_header {
        return record;
    }
    let Some(header) = read_header(paths, &meta.filename) else {
        return record;
    };
    record.date = header
        .value("date")
        .and_then(|value| datetime::parse_rfc5322_date(&String::from_utf8_lossy(value)))
        .unwrap_or(meta.internaldate);
    record.from = lower_value(&header, "from");
    record.to = lower_value(&header, "to");
    record.cc = lower_value(&header, "cc");
    record.subject = base_subject(&header.value_str("subject").unwrap_or_default());
    record
}

fn lower_value(header: &HeaderBlock, name: &str) -> String {
    header
        .value(name)
        .map(|value| String::from_utf8_lossy(value).trim().to_ascii_lowercase())
        .unwrap_or_default()
}

fn compare_records(left: &SortRecord, right: &SortRecord, criteria: &[SortCriterion]) -> Ordering {
    for criterion in criteria {
        let ordering = match criterion.key {
            SortKey::Arrival => left.arrival.cmp(&right.arrival),
            SortKey::Size => left.size.cmp(&right.size),
            SortKey::Date => left.date.cmp(&right.date),
            SortKey::From => left.from.cmp(&right.from),
            SortKey::To => left.to.cmp(&right.to),
            SortKey::Cc => left.cc.cmp(&right.cc),
            SortKey::Subject => left.subject.cmp(&right.subject),
        };
        let ordering = if criterion.reverse {
            ordering.reverse()
        } else {
            ordering
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    Ordering::Equal
}

/// `base-subject`：剥离 `Re:`/`Fwd:`/`[tag]` 前缀、折叠空白、转小写（RFC 5256 §4.1）。
pub(crate) fn base_subject(raw: &str) -> String {
    let mut text = raw.trim();
    loop {
        let lower = text.to_ascii_lowercase();
        if lower.starts_with("re:") {
            text = text[3..].trim_start();
            continue;
        }
        if lower.starts_with("fwd:") {
            text = text[4..].trim_start();
            continue;
        }
        if text.starts_with('[')
            && let Some(end) = text.find(']')
        {
            text = text[end + 1..].trim_start();
            continue;
        }
        break;
    }
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// 读邮件头（失败返回 `None`，排序/线程按"无该头"处理）。
fn read_header(paths: &MailboxPaths, filename: &str) -> Option<HeaderBlock> {
    let path = Session::message_path(paths, filename);
    let mut file = std::fs::File::open(path).ok()?;
    let mut reader = mime::LineReader::new(&mut file, 0);
    mime::headers::read_header(&mut reader, mime::MAX_HEADER_BYTES)
        .ok()
        .flatten()
}

/// 线程计算输入。
struct ThreadSource {
    uid: u32,
    msgid: Option<String>,
    parent: Option<String>,
    date: i64,
    subject: String,
}

fn build_thread_source(paths: &MailboxPaths, meta: &MessageMeta) -> ThreadSource {
    let mut source = ThreadSource {
        uid: meta.uid,
        msgid: None,
        parent: None,
        date: meta.internaldate,
        subject: String::new(),
    };
    let Some(header) = read_header(paths, &meta.filename) else {
        return source;
    };
    source.date = header
        .value("date")
        .and_then(|value| datetime::parse_rfc5322_date(&String::from_utf8_lossy(value)))
        .unwrap_or(meta.internaldate);
    source.subject = base_subject(&header.value_str("subject").unwrap_or_default());
    source.msgid = header.value("message-id").and_then(normalize_message_id);
    let references: Vec<String> = header
        .value("references")
        .map(normalize_message_ids)
        .unwrap_or_default();
    source.parent = references
        .last()
        .cloned()
        .or_else(|| header.value("in-reply-to").and_then(normalize_message_id));
    if source.parent.is_some() && source.parent == source.msgid {
        // 自己引用自己：当作根，避免自环。
        source.parent = None;
    }
    source
}

fn normalize_message_id(raw: &[u8]) -> Option<String> {
    normalize_message_ids(raw).into_iter().next()
}

fn normalize_message_ids(raw: &[u8]) -> Vec<String> {
    let mut ids = Vec::new();
    let mut current = String::new();
    for byte in raw {
        match *byte {
            b'<' => current.clear(),
            b'>' => {
                push_id(&mut ids, &current);
                current.clear();
            }
            byte if byte.is_ascii_whitespace() || byte == b',' || byte == b';' => {
                push_id(&mut ids, &current);
                current.clear();
            }
            byte => {
                if !byte.is_ascii_control() {
                    current.push(char::from(byte));
                }
            }
        }
    }
    push_id(&mut ids, &current);
    ids
}

fn push_id(ids: &mut Vec<String>, candidate: &str) {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return;
    }
    let normalized = trimmed.to_ascii_lowercase();
    if !ids.iter().any(|existing| existing == &normalized) {
        ids.push(normalized);
    }
}

/// 线程树节点：同一 Message-ID 的多封邮件是**同一容器的兄弟**（RFC 5256 §3）。
#[derive(Debug, Clone)]
struct ThreadNode {
    uids: Vec<u32>,
    children: Vec<ThreadNode>,
}

/// 构建过程中的容器。
struct Container {
    uids: Vec<u32>,
    children: Vec<String>,
    date: i64,
    min_uid: u32,
}

fn build_references_tree(messages: &[ThreadSource]) -> Vec<ThreadNode> {
    let mut containers: HashMap<String, Container> = HashMap::new();
    let mut key_of: Vec<(usize, String)> = Vec::with_capacity(messages.len());
    for (index, message) in messages.iter().enumerate() {
        let key = message
            .msgid
            .clone()
            .unwrap_or_else(|| format!("#{}", message.uid));
        let container = containers.entry(key.clone()).or_insert(Container {
            uids: Vec::new(),
            children: Vec::new(),
            date: message.date,
            min_uid: message.uid,
        });
        container.uids.push(message.uid);
        container.date = container.date.min(message.date);
        container.min_uid = container.min_uid.min(message.uid);
        key_of.push((index, key));
    }

    let mut parent_of: HashMap<String, String> = HashMap::new();
    for (index, key) in &key_of {
        let Some(parent) = messages[*index].parent.as_ref() else {
            continue;
        };
        if !containers.contains_key(parent) || parent == key {
            // 父节点不在本结果集内：按根处理（RFC 5256 §3 容错要求）。
            continue;
        }
        parent_of.insert(key.clone(), parent.clone());
    }
    // 环路检测：沿父链最多走 N 步，遇到自己就断开（不能死循环）。
    let keys: Vec<String> = parent_of.keys().cloned().collect();
    for key in keys {
        let mut cursor = key.clone();
        let mut steps = 0usize;
        let mut seen: HashSet<String> = HashSet::new();
        let mut cyclic = false;
        while let Some(parent) = parent_of.get(&cursor) {
            if parent == &key || !seen.insert(parent.clone()) {
                cyclic = true;
                break;
            }
            steps += 1;
            if steps > 1024 {
                cyclic = true;
                break;
            }
            cursor = parent.clone();
        }
        if cyclic {
            parent_of.remove(&key);
        }
    }

    let mut has_parent: HashSet<String> = HashSet::new();
    for (key, parent) in &parent_of {
        if let Some(container) = containers.get_mut(parent) {
            container.children.push(key.clone());
            has_parent.insert(key.clone());
        }
    }

    let mut roots: Vec<String> = containers
        .keys()
        .filter(|key| !has_parent.contains(*key))
        .cloned()
        .collect();
    sort_keys(&mut roots, &containers);
    let mut visited = HashSet::new();
    let mut tree = Vec::new();
    for root in roots {
        tree.extend(expand_container(&root, &containers, &mut visited, 0));
    }
    tree
}

fn sort_keys(keys: &mut [String], containers: &HashMap<String, Container>) {
    keys.sort_by(|left, right| {
        let left_container = &containers[left];
        let right_container = &containers[right];
        left_container
            .date
            .cmp(&right_container.date)
            .then(left_container.min_uid.cmp(&right_container.min_uid))
    });
}

/// 把容器展开成 `ThreadNode`；空容器（只有子节点）被扁平化，避免输出空括号。
fn expand_container(
    key: &str,
    containers: &HashMap<String, Container>,
    visited: &mut HashSet<String>,
    depth: usize,
) -> Vec<ThreadNode> {
    if depth > 1024 || !visited.insert(key.to_string()) {
        return Vec::new();
    }
    let Some(container) = containers.get(key) else {
        return Vec::new();
    };
    let mut children: Vec<String> = container.children.clone();
    sort_keys(&mut children, containers);
    let mut child_nodes = Vec::new();
    for child in &children {
        child_nodes.extend(expand_container(child, containers, visited, depth + 1));
    }
    if container.uids.is_empty() {
        // 占位容器：不输出自己，把子线程提升到父级。
        return child_nodes;
    }
    vec![ThreadNode {
        uids: container.uids.clone(),
        children: child_nodes,
    }]
}

/// `THREAD ORDEREDSUBJECT`：按 base subject 聚合，组内按日期排序。
fn build_subject_tree(messages: &[ThreadSource]) -> Vec<ThreadNode> {
    let mut groups: Vec<(String, Vec<(i64, u32)>)> = Vec::new();
    for message in messages {
        match groups
            .iter_mut()
            .find(|(subject, _)| subject == &message.subject)
        {
            Some((_, entries)) => entries.push((message.date, message.uid)),
            None => groups.push((message.subject.clone(), vec![(message.date, message.uid)])),
        }
    }
    for (_, entries) in &mut groups {
        entries.sort_unstable();
    }
    groups.sort_by(|left, right| match (left.1.first(), right.1.first()) {
        (Some(left), Some(right)) => left.cmp(right),
        _ => Ordering::Equal,
    });
    groups
        .into_iter()
        .map(|(_, entries)| ThreadNode {
            uids: entries.into_iter().map(|(_, uid)| uid).collect(),
            children: Vec::new(),
        })
        .collect()
}

/// 渲染 `* THREAD` 的数据部分（uid → seq/uid 的映射由调用方给出）。
fn render_thread_node(node: &ThreadNode, order: &[u32], uid_mode: bool, out: &mut String) {
    out.push('(');
    for (index, uid) in node.uids.iter().enumerate() {
        if index > 0 {
            out.push(' ');
        }
        let id = if uid_mode {
            *uid
        } else {
            match order.binary_search(uid) {
                Ok(position) => position as u32 + 1,
                Err(_) => continue,
            }
        };
        out.push_str(&id.to_string());
    }
    for child in &node.children {
        out.push(' ');
        render_thread_node(child, order, uid_mode, out);
    }
    out.push(')');
}
