//! `QueueAdmin` 的真实实现：直接读写 spool 目录（文件格式见 `docs/architecture/queue.md` §1/§2）。
//!
//! ```text
//! <spool>/
//! ├── tmp/        写入中（本模块只用作 meta 重写的临时区）
//! ├── queue/      <id>.eml + <id>.meta.json（待投递）
//! ├── active/     投递中（状态 delivering）
//! ├── deferred/   等待重试
//! └── failed/     永久失败 / 人工删除的归档区
//! ```
//!
//! # 只读扫描 + 谨慎变更
//!
//! - 列表：读四个目录的 `*.meta.json`，`state` 由目录推导，按 `created_at` 倒序；
//!   主题从 `<id>.eml` 的头部块里读（最多 16 KiB，不解码 MIME）。
//! - 重投：**不重建邮件**，只把 meta 的 `next_attempt_at` 置 0、`last_error` 清空，
//!   原子写回后把 `.eml` 移回 `queue/`。
//! - 删除：**不 unlink**，把 `.eml` + `.meta.json` 一起移到 `failed/`（留证据、由
//!   `failed/` 的 TTL 清理任务负责最终删除）。
//!
//! # 并发
//!
//! SMTP worker 也会 rename 这些文件，本模块不假设独占：所有「查找 → rename」
//! 都以文件是否仍存在为准，失败按 `404` 返回；meta 重写走 `tmp/ → rename`，
//! 读者永远看不到半个 JSON。

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use rustmail_web::backend::types::{Page, QueueItem, QueueListQuery, QueueState, QueueStats};
use rustmail_web::backend::{BackendError, QueueAdmin};
use rustmail_web::timefmt::Ts;
use serde::Deserialize;

use crate::error::{format_error, io_error, not_found};
use crate::util::{blocking, cap_chars, contains_ci, id_from_stem, now_unix, safe_key};

/// 待投递目录。
pub const QUEUE_DIR: &str = "queue";
/// 投递中目录。
pub const ACTIVE_DIR: &str = "active";
/// 延迟重试目录。
pub const DEFERRED_DIR: &str = "deferred";
/// 永久失败 / 人工删除目录。
pub const FAILED_DIR: &str = "failed";
/// 写入中目录（meta 原子重写的中转区）。
pub const TMP_DIR: &str = "tmp";

const META_SUFFIX: &str = ".meta.json";
const EML_SUFFIX: &str = ".eml";
/// 读取主题时最多读的头部字节数。
const SUBJECT_READ_LIMIT: u64 = 16 * 1024;
/// 主题展示上限（字符）。
const SUBJECT_MAX_CHARS: usize = 200;
/// `last_error` 展示上限（字符）。
const LAST_ERROR_MAX_CHARS: usize = 256;
/// 无分页参数时一次最多返回的队列项数（与审计列表同量级的上限）。
const MAX_LIST_ITEMS: usize = 10_000;

/// spool 目录句柄（`Copy` 级廉价结构，可跨模块共享）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spool {
    root: PathBuf,
}

impl Spool {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// 流式遍历某目录下的 `*.meta.json`（不收集路径，避免大队列时分配尖峰）。
    fn for_each_meta(&self, dir_name: &str, mut visit: impl FnMut(&Path)) {
        let dir = self.dir(dir_name);
        let Ok(read_dir) = fs::read_dir(&dir) else {
            return;
        };
        for entry in read_dir.flatten() {
            let path = entry.path();
            let is_meta = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| id_from_stem(name, META_SUFFIX))
                .is_some();
            if is_meta {
                visit(&path);
            }
        }
    }

    fn count_metas(&self, dir_name: &str) -> u64 {
        let mut count = 0u64;
        self.for_each_meta(dir_name, |_| count = count.saturating_add(1));
        count
    }

    /// 在所有目录里找队列项，返回 `(meta 路径, 所在目录路径)`。
    fn find(&self, id: &str) -> Option<(PathBuf, PathBuf)> {
        for dir_name in [QUEUE_DIR, DEFERRED_DIR, FAILED_DIR, ACTIVE_DIR] {
            let dir = self.dir(dir_name);
            let meta = dir.join(format!("{id}{META_SUFFIX}"));
            if meta.is_file() {
                return Some((meta, dir));
            }
        }
        None
    }

    /// 仪表盘用的队列计数（`queue.md` §2 的三种状态 + active）。
    ///
    /// `depth` = `queue/` + `active/`；`oldest_secs` 取这两类里最久等待的项。
    /// 只解析 `queue/`、`active/` 的 meta，`deferred/`、`failed/` 只数文件。
    pub fn queue_stats(&self) -> QueueStats {
        let now = now_unix();
        let mut stats = QueueStats::default();
        let mut oldest = 0u64;
        for dir_name in [QUEUE_DIR, ACTIVE_DIR] {
            self.for_each_meta(dir_name, |meta_path| {
                stats.depth = stats.depth.saturating_add(1);
                if let Some(created_at) = read_created_at(meta_path) {
                    oldest = oldest.max((now - created_at).max(0) as u64);
                }
            });
        }
        stats.deferred = self.count_metas(DEFERRED_DIR);
        stats.failed = self.count_metas(FAILED_DIR);
        stats.oldest_secs = oldest;
        stats
    }
}

/// `*.meta.json` 的反序列化形态（允许缺字段，未知字段忽略）。
#[derive(Debug, Deserialize)]
struct MetaFile {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    mail_from: Option<String>,
    #[serde(default)]
    rcpt_to: Option<Vec<String>>,
    #[serde(default)]
    attempts: Option<u32>,
    #[serde(default)]
    next_attempt_at: Option<i64>,
    #[serde(default)]
    last_error: Option<String>,
    #[serde(default)]
    created_at: Option<i64>,
    #[serde(default)]
    size: Option<u64>,
}

/// 扫描结果：队列项 + 它所在的 spool 子目录（用于补主题、移动文件）。
struct RawItem {
    item: QueueItem,
    dir: PathBuf,
}

/// 列表排序：入队时间倒序，同一秒内按 ID 升序（稳定、可翻页）。
fn sort_recent(items: &mut [RawItem]) {
    items.sort_by(|a, b| {
        b.item
            .created_at
            .cmp(&a.item.created_at)
            .then_with(|| a.item.id.cmp(&b.item.id))
    });
}

fn matches_query(raw: &RawItem, query: &QueueListQuery) -> bool {
    query.state.is_none_or(|want| raw.item.state == want)
        && query.search.as_deref().is_none_or(|needle| {
            contains_ci(&raw.item.from, needle) || contains_ci(&raw.item.to, needle)
        })
}

fn read_created_at(meta_path: &Path) -> Option<i64> {
    let text = fs::read_to_string(meta_path).ok()?;
    let meta: MetaFile = serde_json::from_str(&text).ok()?;
    meta.created_at
}

fn strip_angle(value: &str) -> String {
    value
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_string()
}

fn to_item(meta: MetaFile, fallback_id: &str, state: QueueState) -> QueueItem {
    let id = meta
        .id
        .filter(|id| safe_key(id).is_ok())
        .unwrap_or_else(|| fallback_id.to_string());
    let from = meta.mail_from.map(|v| strip_angle(&v)).unwrap_or_default();
    let to = meta
        .rcpt_to
        .and_then(|list| list.into_iter().next())
        .unwrap_or_default();
    QueueItem {
        id,
        from,
        to,
        subject: None,
        size_bytes: meta.size.unwrap_or(0),
        attempts: meta.attempts.unwrap_or(0),
        state,
        created_at: Ts(meta.created_at.unwrap_or(0)),
        next_attempt_at: meta.next_attempt_at.filter(|secs| *secs > 0).map(Ts),
        last_error: meta.last_error.map(|e| cap_chars(&e, LAST_ERROR_MAX_CHARS)),
    }
}

/// 从 `<id>.eml` 的头部块读取 `Subject`（不解码 MIME 编码，只做折叠与截断）。
fn read_subject(eml: &Path) -> Option<String> {
    let file = File::open(eml).ok()?;
    let mut buffer = Vec::with_capacity(SUBJECT_READ_LIMIT as usize);
    file.take(SUBJECT_READ_LIMIT)
        .read_to_end(&mut buffer)
        .ok()?;
    let text = String::from_utf8_lossy(&buffer);
    let mut subject: Option<String> = None;
    let mut folding = false;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if folding && let Some(current) = subject.as_mut() {
                let piece = line.trim();
                if !piece.is_empty() {
                    current.push(' ');
                    current.push_str(piece);
                }
            }
            continue;
        }
        folding = false;
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("subject")
        {
            subject = Some(value.trim().to_string());
            folding = true;
        }
    }
    let raw = subject?;
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    Some(cap_chars(&collapsed, SUBJECT_MAX_CHARS))
}

fn fsync_dir(dir: &Path) -> Result<(), BackendError> {
    File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|e| io_error(dir, e))
}

/// 队列后端。
#[derive(Debug, Clone)]
pub struct QueueBackend {
    spool: Spool,
}

impl QueueBackend {
    pub fn new(spool: Spool) -> Self {
        Self { spool }
    }

    pub fn spool(&self) -> &Spool {
        &self.spool
    }

    /// 扫描 + 过滤 + **有界保留**：只留排序后最靠前 `keep` 条（`total` 仍精确计数）。
    ///
    /// 队列上限是 `queue.max_queue_items`（默认 10 万），不能把全部项映射成
    /// `QueueItem` 再排序（会按队列规模线性吃内存）。这里每积到 `keep × 2`
    /// 就排序截断一次，内存与 `offset + per_page` 成正比（`AGENTS.md` §4）。
    fn collect_matching(
        &self,
        query: &QueueListQuery,
        keep: usize,
    ) -> Result<(Vec<RawItem>, u64), BackendError> {
        let keep = keep.max(1);
        let prune_at = keep.saturating_mul(2).max(64);
        let mut total = 0u64;
        let mut kept: Vec<RawItem> = Vec::with_capacity(prune_at.min(1024));
        for (dir_name, state) in [
            (QUEUE_DIR, QueueState::Queued),
            (ACTIVE_DIR, QueueState::Delivering),
            (DEFERRED_DIR, QueueState::Deferred),
            (FAILED_DIR, QueueState::Failed),
        ] {
            let dir = self.spool.dir(dir_name);
            self.spool.for_each_meta(dir_name, |meta_path| {
                let Some(name) = meta_path.file_name().and_then(|n| n.to_str()) else {
                    return;
                };
                let Some(fallback_id) = id_from_stem(name, META_SUFFIX) else {
                    return;
                };
                let parsed = fs::read_to_string(meta_path)
                    .map_err(|e| io_error(meta_path, e))
                    .and_then(|text| {
                        serde_json::from_str::<MetaFile>(&text).map_err(|e| {
                            format_error(format!("{}: {e}", meta_path.display()))
                        })
                    });
                let meta = match parsed {
                    Ok(meta) => meta,
                    Err(err) => {
                        // 单个坏 meta 不应让整个面板 500；跳过并留日志。
                        tracing::warn!(path = %meta_path.display(), error = %err, "跳过无法解析的队列 meta");
                        return;
                    }
                };
                let raw = RawItem {
                    item: to_item(meta, &fallback_id, state),
                    dir: dir.clone(),
                };
                if !matches_query(&raw, query) {
                    return;
                }
                total = total.saturating_add(1);
                kept.push(raw);
                if kept.len() >= prune_at {
                    sort_recent(&mut kept);
                    kept.truncate(keep);
                }
            });
        }
        sort_recent(&mut kept);
        kept.truncate(keep);
        Ok((kept, total))
    }

    fn list_sync(&self, query: &QueueListQuery) -> Result<Page<QueueItem>, BackendError> {
        let keep = match query.paging {
            Some(paging) => paging.offset().saturating_add(paging.limit()),
            None => MAX_LIST_ITEMS,
        };
        let (items, total) = self.collect_matching(query, keep)?;
        let (page, per_page, offset, limit) = match query.paging {
            Some(paging) => (
                paging.page,
                paging.per_page,
                paging.offset(),
                paging.limit(),
            ),
            None => {
                let per_page = total.min(MAX_LIST_ITEMS as u64) as u32;
                (1, per_page, 0, usize::MAX)
            }
        };
        let page_items: Vec<QueueItem> = items
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|raw| {
                let mut item = raw.item;
                // 只给当前页补主题：大队列下避免读全部 `.eml`。
                item.subject = read_subject(&raw.dir.join(format!("{}{EML_SUFFIX}", item.id)));
                item
            })
            .collect();
        Ok(Page::new(page_items, page, per_page, total))
    }

    /// 原子重写 meta 到 `queue/`：写 `tmp/` → `fsync` → `rename` → `fsync(queue/)`。
    fn publish_meta(&self, id: &str, value: &serde_json::Value) -> Result<(), BackendError> {
        let tmp_dir = self.spool.dir(TMP_DIR);
        let queue_dir = self.spool.dir(QUEUE_DIR);
        fs::create_dir_all(&tmp_dir).map_err(|e| io_error(&tmp_dir, e))?;
        fs::create_dir_all(&queue_dir).map_err(|e| io_error(&queue_dir, e))?;

        let tmp_path = tmp_dir.join(format!("{id}.{}.rewrite", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| io_error(&tmp_path, e))?;
        let body = serde_json::to_vec_pretty(value).map_err(|e| format_error(e.to_string()))?;
        file.write_all(&body).map_err(|e| io_error(&tmp_path, e))?;
        file.write_all(b"\n").map_err(|e| io_error(&tmp_path, e))?;
        file.sync_all().map_err(|e| io_error(&tmp_path, e))?;
        drop(file);

        let dest = queue_dir.join(format!("{id}{META_SUFFIX}"));
        fs::rename(&tmp_path, &dest).map_err(|e| io_error(&dest, e))?;
        fsync_dir(&queue_dir)
    }

    fn move_eml_to_queue(&self, id: &str, src_dir: &Path) -> Result<(), BackendError> {
        let queue_dir = self.spool.dir(QUEUE_DIR);
        if src_dir == queue_dir {
            return Ok(());
        }
        let src = src_dir.join(format!("{id}{EML_SUFFIX}"));
        if !src.is_file() {
            return Ok(());
        }
        let dest = queue_dir.join(format!("{id}{EML_SUFFIX}"));
        fs::rename(&src, &dest).map_err(|e| io_error(&dest, e))?;
        fsync_dir(&queue_dir)
    }

    fn retry_sync(&self, id: &str) -> Result<(), BackendError> {
        let id = safe_key(id)?;
        let Some((meta_path, src_dir)) = self.spool.find(&id) else {
            return Err(not_found("队列项"));
        };
        let text = fs::read_to_string(&meta_path).map_err(|e| io_error(&meta_path, e))?;
        let mut value: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format_error(e.to_string()))?;
        let Some(object) = value.as_object_mut() else {
            return Err(format_error(format!(
                "{} 不是 JSON 对象",
                meta_path.display()
            )));
        };
        object.insert("id".to_string(), serde_json::Value::String(id.clone()));
        object.insert("next_attempt_at".to_string(), serde_json::json!(0));
        object.insert("last_error".to_string(), serde_json::Value::Null);

        self.publish_meta(&id, &value)?;
        // 新 meta 已落到 queue/；把原目录里的那份删掉（deferred/failed → queue 是移动语义）。
        let queue_dir = self.spool.dir(QUEUE_DIR);
        if src_dir != queue_dir && meta_path.exists() {
            fs::remove_file(&meta_path).map_err(|e| io_error(&meta_path, e))?;
            fsync_dir(&src_dir)?;
        }
        self.move_eml_to_queue(&id, &src_dir)?;
        tracing::info!(queue_id = %id, "人工重投：meta 已回到 queue/");
        Ok(())
    }

    fn delete_sync(&self, id: &str) -> Result<(), BackendError> {
        let id = safe_key(id)?;
        let Some((meta_path, src_dir)) = self.spool.find(&id) else {
            return Err(not_found("队列项"));
        };
        let failed_dir = self.spool.dir(FAILED_DIR);
        fs::create_dir_all(&failed_dir).map_err(|e| io_error(&failed_dir, e))?;
        if src_dir == failed_dir {
            return Ok(());
        }
        let meta_dest = failed_dir.join(format!("{id}{META_SUFFIX}"));
        fs::rename(&meta_path, &meta_dest).map_err(|e| io_error(&meta_dest, e))?;
        let src_eml = src_dir.join(format!("{id}{EML_SUFFIX}"));
        if src_eml.is_file() {
            let eml_dest = failed_dir.join(format!("{id}{EML_SUFFIX}"));
            fs::rename(&src_eml, &eml_dest).map_err(|e| io_error(&eml_dest, e))?;
        }
        fsync_dir(&failed_dir)?;
        fsync_dir(&src_dir)?;
        tracing::info!(queue_id = %id, from = %src_dir.display(), "人工删除：队列项已移入 failed/");
        Ok(())
    }
}

#[async_trait]
impl QueueAdmin for QueueBackend {
    async fn list_queue(&self, query: &QueueListQuery) -> Result<Page<QueueItem>, BackendError> {
        let backend = self.clone();
        let query = query.clone();
        blocking(move || backend.list_sync(&query)).await
    }

    async fn retry_queue_item(&self, id: &str) -> Result<(), BackendError> {
        let backend = self.clone();
        let id = id.to_string();
        blocking(move || backend.retry_sync(&id)).await
    }

    async fn delete_queue_item(&self, id: &str) -> Result<(), BackendError> {
        let backend = self.clone();
        let id = id.to_string();
        blocking(move || backend.delete_sync(&id)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_meta(dir: &Path, id: &str, created_at: i64) {
        fs::create_dir_all(dir).unwrap();
        let value = serde_json::json!({
            "id": id,
            "mail_from": "<a@example.org>",
            "rcpt_to": ["b@example.net"],
            "attempts": 2,
            "first_attempt_at": created_at,
            "next_attempt_at": created_at,
            "last_error": "451 4.4.1 timeout",
            "bounce_depth": 0,
            "created_at": created_at,
            "size": 2048
        });
        fs::write(
            dir.join(format!("{id}{META_SUFFIX}")),
            serde_json::to_vec_pretty(&value).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn queue_stats_count_directories() {
        let dir = tempfile::tempdir().unwrap();
        write_meta(&dir.path().join(QUEUE_DIR), "q1", 100);
        write_meta(&dir.path().join(DEFERRED_DIR), "q2", 200);
        write_meta(&dir.path().join(DEFERRED_DIR), "q3", 300);
        write_meta(&dir.path().join(FAILED_DIR), "q4", 400);
        let spool = Spool::new(dir.path());
        let stats = spool.queue_stats();
        assert_eq!(stats.depth, 1);
        assert_eq!(stats.deferred, 2);
        assert_eq!(stats.failed, 1);
        assert!(
            stats.oldest_secs > 1_000_000,
            "created_at 是过去时间，应算出等待秒数"
        );
    }

    #[test]
    fn read_subject_handles_folding_and_stops_at_body() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.eml");
        fs::write(
            &path,
            b"From: a@b\r\nSubject: hello\r\n world\r\nX-Other: 1\r\n\r\nSubject: body-not-header\r\n",
        )
        .unwrap();
        assert_eq!(read_subject(&path).as_deref(), Some("hello world"));
        fs::write(&path, b"From: a@b\r\n\r\nno subject\r\n").unwrap();
        assert_eq!(read_subject(&path), None);
        assert_eq!(read_subject(&dir.path().join("missing.eml")), None);
    }

    #[test]
    fn to_item_strips_angle_brackets_and_picks_first_rcpt() {
        let meta = MetaFile {
            id: Some("../evil".into()),
            mail_from: Some("<a@example.org>".into()),
            rcpt_to: Some(vec!["b@example.net".into(), "c@example.net".into()]),
            attempts: None,
            next_attempt_at: Some(0),
            last_error: None,
            created_at: None,
            size: None,
        };
        let item = to_item(meta, "fallback-id", QueueState::Queued);
        assert_eq!(item.id, "fallback-id", "非法 id 必须回退到文件名主干");
        assert_eq!(item.from, "a@example.org");
        assert_eq!(item.to, "b@example.net");
        assert_eq!(item.next_attempt_at, None);
        assert_eq!(item.created_at, Ts(0));
    }
}
