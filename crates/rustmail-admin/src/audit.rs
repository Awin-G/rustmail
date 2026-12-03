//! `AuditSource`：append-only JSON Lines 审计文件（默认 `/var/log/rustmail/audit.jsonl`）。
//!
//! # 写入
//!
//! 每次 `record` 追加一行 JSON（`serde_json` 转义所有控制字符，天然防日志注入），
//! 追加后 `sync_data()`。轮转**不归本模块**：交给 logrotate（`create 0640`），
//! 进程只保持 `O_APPEND` 打开/关闭，不持有长生命周期 fd。
//!
//! # 读取
//!
//! 单文件顺序流式扫描（不整文件读入内存），安全上限：
//!
//! - 只读文件**末尾** [`MAX_SCAN_BYTES`]（64 MiB），更早的记录交给归档文件；
//! - 单行 > [`MAX_LINE_BYTES`]（64 KiB）直接跳过（坏行/截断行）；
//! - 只保留**最后 `offset + per_page` 条匹配**（`VecDeque`），`total` 仍然精确计数，
//!   因此翻页语义与内存后端一致（按时间倒序），内存占用与文件大小无关。
//!
//! 行序即追加序（时间升序），列表按文件序反转得到倒序；同一秒内多条记录顺序稳定。

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use rustmail_web::backend::types::{AuditEntry, AuditEvent, AuditListQuery, AuditResult, Page};
use rustmail_web::backend::{AuditSource, BackendError};
use rustmail_web::timefmt::Ts;
use serde::Deserialize;

use crate::error::{format_error, io_error};
use crate::util::{blocking, cap_chars, cap_opt, now_unix};

/// 生产默认审计文件路径（`deploy/` 的 tmpfiles 负责建目录）。
pub const DEFAULT_AUDIT_PATH: &str = "/var/log/rustmail/audit.jsonl";
/// 列表最多回扫的字节数。
pub const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// 单行上限（坏行跳过）。
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// 一次扫描最多保留的匹配条数（无分页参数时）。
pub const MAX_SCAN_MATCHES: usize = 10_000;

/// 审计日志句柄。
#[derive(Debug, Clone)]
pub struct AuditLog {
    path: Arc<PathBuf>,
    seq: Arc<AtomicU64>,
}

impl AuditLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Arc::new(path.into()),
            seq: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn next_id(&self, ts: i64) -> String {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("e_{ts:x}{seq:04x}")
    }

    /// 同步追加一条审计（[`AuditSource::record`] 的阻塞实现）。
    pub fn record_sync(&self, event: &AuditEvent) -> Result<AuditEntry, BackendError> {
        let ts = now_unix();
        let entry = AuditEntry {
            id: self.next_id(ts),
            ts: Ts(ts),
            actor: cap_chars(event.actor.trim(), 64),
            action: cap_chars(event.action.trim(), 64),
            target: cap_opt(event.target.clone(), 128),
            peer_ip: cap_opt(event.peer_ip.clone(), 64),
            result: event.result,
            detail: cap_opt(event.detail.clone(), 512),
        };
        let mut line = serde_json::to_vec(&entry).map_err(|e| format_error(e.to_string()))?;
        if line.len() > MAX_LINE_BYTES {
            return Err(format_error("审计条目序列化后超过单行上限"));
        }
        line.push(b'\n');
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| io_error(parent, e))?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.path.as_path())
            .map_err(|e| io_error(&self.path, e))?;
        file.write_all(&line).map_err(|e| io_error(&self.path, e))?;
        file.sync_data().map_err(|e| io_error(&self.path, e))?;
        Ok(entry)
    }

    /// 同步列出审计（[`AuditSource::list_audit`] 的阻塞实现）。
    pub fn list_sync(&self, query: &AuditListQuery) -> Result<Page<AuditEntry>, BackendError> {
        let path = self.path.as_path();
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let (page, per_page) = page_meta(query, 0);
                return Ok(Page::new(Vec::new(), page, per_page, 0));
            }
            Err(err) => return Err(io_error(path, err)),
        };

        let (offset, limit) = match query.paging {
            Some(paging) => (paging.offset(), paging.limit()),
            None => (0, MAX_SCAN_MATCHES),
        };
        let keep = offset.saturating_add(limit).min(MAX_SCAN_MATCHES);

        let mut file = File::open(path).map_err(|e| io_error(path, e))?;
        let skip = metadata.len().saturating_sub(MAX_SCAN_BYTES);
        if skip > 0 {
            file.seek(SeekFrom::Start(skip))
                .map_err(|e| io_error(path, e))?;
        }
        let mut reader = BufReader::new(file);
        if skip > 0 {
            // 丢掉可能被截断的首行。
            let mut discarded = String::new();
            reader
                .read_line(&mut discarded)
                .map_err(|e| io_error(path, e))?;
        }

        let mut total: u64 = 0;
        let mut kept: VecDeque<AuditEntry> = VecDeque::new();
        let mut line_no: u64 = 0;
        loop {
            let mut line = String::new();
            let read = reader.read_line(&mut line).map_err(|e| io_error(path, e))?;
            if read == 0 {
                break;
            }
            line_no += 1;
            if line.len() > MAX_LINE_BYTES {
                tracing::warn!(line = line_no, "跳过超长审计行");
                continue;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let stored: StoredAudit = match serde_json::from_str(trimmed) {
                Ok(stored) => stored,
                Err(err) => {
                    tracing::warn!(line = line_no, error = %err, "跳过无法解析的审计行");
                    continue;
                }
            };
            let entry = stored.into_entry(line_no);
            if !matches_query(&entry, query) {
                continue;
            }
            total = total.saturating_add(1);
            if keep > 0 {
                if kept.len() == keep {
                    kept.pop_front();
                }
                kept.push_back(entry);
            }
        }

        let (page, per_page) = page_meta(query, total);
        let mut entries: Vec<AuditEntry> = kept.into_iter().rev().collect();
        let items: Vec<AuditEntry> = entries.drain(..).skip(offset).take(limit).collect();
        Ok(Page::new(items, page, per_page, total))
    }
}

/// 分页元信息：`per_page` 在无分页参数时取过滤后总数。
fn page_meta(query: &AuditListQuery, total: u64) -> (u32, u32) {
    match query.paging {
        Some(paging) => (paging.page, paging.per_page),
        None => (1, total.min(u64::from(u32::MAX)) as u32),
    }
}

fn matches_query(entry: &AuditEntry, query: &AuditListQuery) -> bool {
    query
        .actor
        .as_deref()
        .is_none_or(|actor| entry.actor == actor)
        && query
            .action
            .as_deref()
            .is_none_or(|action| entry.action == action)
        && query.result.is_none_or(|result| entry.result == result)
        && query.since.is_none_or(|since| entry.ts >= since)
        && query.until.is_none_or(|until| entry.ts <= until)
}

/// 磁盘上的审计行；`id` 允许缺失（兼容手工/旧格式），回退为行号。
#[derive(Debug, Deserialize)]
struct StoredAudit {
    #[serde(default)]
    id: Option<String>,
    ts: Ts,
    actor: String,
    action: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    peer_ip: Option<String>,
    result: AuditResult,
    #[serde(default)]
    detail: Option<String>,
}

impl StoredAudit {
    fn into_entry(self, line_no: u64) -> AuditEntry {
        AuditEntry {
            id: self.id.unwrap_or_else(|| format!("e_line{line_no}")),
            ts: self.ts,
            actor: self.actor,
            action: self.action,
            target: self.target,
            peer_ip: self.peer_ip,
            result: self.result,
            detail: self.detail,
        }
    }
}

#[async_trait]
impl AuditSource for AuditLog {
    async fn list_audit(&self, query: &AuditListQuery) -> Result<Page<AuditEntry>, BackendError> {
        let log = self.clone();
        let query = query.clone();
        blocking(move || log.list_sync(&query)).await
    }

    async fn record(&self, event: AuditEvent) -> Result<(), BackendError> {
        let log = self.clone();
        blocking(move || log.record_sync(&event).map(|_| ())).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(actor: &str, action: &str, result: AuditResult) -> AuditEvent {
        AuditEvent {
            actor: actor.to_string(),
            action: action.to_string(),
            target: Some("u_1".to_string()),
            peer_ip: Some("198.51.100.7".to_string()),
            result,
            detail: Some("测试".to_string()),
        }
    }

    #[test]
    fn record_appends_one_line_per_event() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/audit.jsonl");
        let log = AuditLog::new(&path);
        assert!(
            log.record_sync(&event("admin", "login", AuditResult::Success))
                .is_ok()
        );
        assert!(
            log.record_sync(&event("admin", "logout", AuditResult::Success))
                .is_ok()
        );
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.ends_with('\n'));
        let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first["actor"], "admin");
        assert_eq!(first["action"], "login");
        assert!(first["id"].as_str().unwrap().starts_with("e_"));
    }

    #[test]
    fn missing_file_lists_empty_page() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path().join("none.jsonl"));
        let page = log.list_sync(&AuditListQuery::default()).unwrap();
        assert_eq!(page.total, 0);
        assert!(page.items.is_empty());
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::new(&path);
        log.record_sync(&event("admin", "login", AuditResult::Success))
            .unwrap();
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("{not json}\n\n");
        fs::write(&path, text).unwrap();
        log.record_sync(&event("admin", "logout", AuditResult::Success))
            .unwrap();
        let page = log.list_sync(&AuditListQuery::default()).unwrap();
        assert_eq!(page.total, 2);
        assert_eq!(page.items.len(), 2);
    }
}
