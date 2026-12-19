//! 投递期过滤器接线：本地投递成功（已拿到 INBOX uid）后求值规则、落动作、转发入队。
//!
//! # 时序（每封本地邮件、每个本地收件人）
//!
//! ```text
//! store.append_from_reader(INBOX) -> StoredMessage{uid,size}
//!   ├─ 规则缓存已缓存空规则集：直接返回（不读 spool、不进 spawn_blocking，零成本）
//!   └─ spawn_blocking {
//!         cache.engine_for(user)              // 未命中才读 admin.db（同步 SQLite）
//!         读 spool 头部块（≤64 KiB）           // 不整封读入内存
//!         engine.evaluate(&mut ctx)           // 纯内存 + 正文流式扫描（body = spool 路径）
//!         apply::apply(store, "INBOX", uid)   // move/copy/mark-read/add-flag
//!         discard/redirect -> store.expunge   // 本地副本删除（净效果：不落 INBOX）
//!       }
//!   ├─ forward/redirect 目标：把 spool 复制一份再 spool::enqueue（原文件留给外部收件人）
//!   └─ 失败/超时：只记结构化日志 + 指标，**仍然回 250**（fail-open）
//! ```
//!
//! # 语义
//!
//! - 规则集 = **全局规则**（管理员维护，对每个账号生效；见
//!   `docs/architecture/global-filters.md`）+ 该账号的用户规则。全局规则先执行，
//!   全局 `discard`/`redirect` 短路后用户规则不再执行；全局 `forward` 不短路；
//! - `discard`：删除已落盘到 INBOX 的副本，答复仍是 `250 2.0.0`（不向上游报错，
//!   否则会触发重试/退信）；`forward` 目标已在 discard 之前命中时仍会入队
//!   （规则按 priority 顺序执行，`discard` 只终止后续规则，不撤销已记录的动作）；
//! - `redirect`：与 `discard` 一样删除本地副本（`docs/architecture` 语义：重定向不投本地），
//!   同时把原邮件入队到目标地址；
//! - `move` 到不存在的邮箱由 `apply` 自动创建（Sieve 语义），失败只记 warning；
//! - 所有过滤器动作都发生在"邮件已持久化"之后，过滤器出错不会丢信。
//!
//! # 阻塞纪律
//!
//! 规则加载（SQLite）、动作落地（文件/SQLite）、spool 复制与入队全部在
//! `spawn_blocking` 内；async 上下文只做一次缓存查找（`RwLock`，无 IO）。
//!
//! # 已知边界
//!
//! - `discard` 的净效果是"不落 INBOX"，但实现是**先投递拿 uid 再 expunge**（这样
//!   `move`/`copy` 等动作与 `apply` 使用同一份已落盘邮件）：两步之间进程被杀会留下
//!   一封未被删除的邮件，属于可接受的崩溃窗口（丢失过滤动作 ≠ 丢信）；
//! - `local_delivered` 指标包含随后被 discard/redirect 删除的邮件（它统计的是
//!   "写入 Maildir 的次数"，不是最终留存数）；
//! - 过滤器动作在 SMTP `DATA` 应答前执行，慢动作会延后 250；匹配预算由
//!   `[filters].timeout_ms` 限制，动作 IO 由存储层等待，不做额外超时截断。

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rustmail_filters::apply::{self, ApplyOptions, ApplyReport};
use rustmail_filters::engine::FilterOutcome;
use rustmail_filters::message::{
    BodySource, MAX_HEADER_BYTES, MessageContext, attachment_names_from_headers, parse_header_block,
};
use rustmail_filters::store::RuleCache;
use rustmail_store::{INBOX, StoreRegistry};

use super::{DeliveryService, spool};

/// 单封邮件最多转发到几个地址（防动作爆炸，与 `apply` 的复制上限同量级）。
pub const MAX_FORWARD_TARGETS: usize = 8;

/// 一封待过滤邮件的全部输入（owned：要跨 `spawn_blocking`）。
#[derive(Debug, Clone)]
pub(super) struct FilterInput {
    /// 事务 ID（日志与转发队列项命名）。
    pub tx_id: String,
    /// 收件账号（`RuleCache` 的分区键；引擎内同时包含全局规则与该账号规则）。
    pub user: String,
    /// 信封发件人（`MAIL FROM`，空字符串表示 `<>`）。
    pub envelope_from: String,
    /// 队列 meta 的 `mail_from`（带角括号，与 `queue.md §2` 一致）。
    pub queue_from: String,
    /// 本次投递的 `RCPT TO` 地址（规范化）。
    pub to: String,
    /// spool 临时文件（含 `Received:`，不含 `Return-Path:`）。
    pub spool: PathBuf,
    /// 邮件字节数（`RFC822.SIZE` 口径，含 `Return-Path:`）。
    pub size: u64,
    /// 刚写入 INBOX 的 UID。
    pub uid: u32,
    /// 投递时间（Unix 秒，转发队列项的 `created_at`）。
    pub internaldate: i64,
}

/// 一次求值的完整结果（`spawn_blocking` 返回值）。
struct FilterRun {
    outcome: FilterOutcome,
    report: ApplyReport,
    /// 本地副本是否已按 discard/redirect 删除。
    local_removed: bool,
}

/// 转发入队结果（逐目标收集，单个失败不影响其他目标）。
#[derive(Debug, Default)]
struct ForwardQueueReport {
    queued: Vec<String>,
    failed: Vec<(String, String)>,
}

impl DeliveryService {
    /// 对一封刚写入 INBOX 的本地邮件执行过滤器。
    ///
    /// 失败全部吞掉（fail-open）：投递管线只在日志/指标里看到 `filter_errors`，
    /// 不会改变 SMTP 应答。调用方已在 `deliver_to_targets` 的本地投递循环里。
    pub(super) async fn apply_filters(&self, input: FilterInput) {
        let Some(runtime) = self.filters.as_deref() else {
            return;
        };
        // 快路径：该用户规则集已被缓存且为空 —— 不读 spool、不进 spawn_blocking。
        if runtime
            .cache
            .cached(&input.user)
            .is_some_and(|engine| engine.is_empty())
        {
            return;
        }
        let cache = Arc::clone(&runtime.cache);
        let stores = Arc::clone(&self.stores);
        let job = input.clone();
        let joined = tokio::task::spawn_blocking(move || run_blocking(&stores, &cache, &job)).await;
        let run = match joined {
            Ok(Ok(Some(run))) => run,
            Ok(Ok(None)) => return, // 规则集为空（首次加载后才知道）
            Ok(Err(err)) => {
                self.metrics.filter_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    event = "filter_error",
                    user = %input.user,
                    uid = input.uid,
                    tx_id = %input.tx_id,
                    error = %err,
                    "过滤器求值失败，按 fail-open 继续投递（仍回 250）"
                );
                return;
            }
            Err(join) => {
                self.metrics.filter_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    event = "filter_error",
                    user = %input.user,
                    uid = input.uid,
                    tx_id = %input.tx_id,
                    error = %join,
                    "过滤器任务异常退出，按 fail-open 继续投递（仍回 250）"
                );
                return;
            }
        };
        self.record_filter_metrics(&run);
        self.log_filter_run(&input, &run);
        if !run.outcome.forward_targets.is_empty() {
            self.queue_forwards(&input, &run.outcome.forward_targets)
                .await;
        }
    }

    fn record_filter_metrics(&self, run: &FilterRun) {
        self.metrics.filtered.fetch_add(1, Ordering::Relaxed);
        if !run.outcome.matched_rules.is_empty() {
            self.metrics.filter_matched.fetch_add(1, Ordering::Relaxed);
        }
        if run.outcome.discard {
            self.metrics
                .filter_discarded
                .fetch_add(1, Ordering::Relaxed);
        }
        if run.outcome.redirected {
            self.metrics
                .filter_redirected
                .fetch_add(1, Ordering::Relaxed);
        }
        if run.outcome.timed_out {
            self.metrics
                .filter_timed_out
                .fetch_add(1, Ordering::Relaxed);
        }
        if !run.report.failures.is_empty() {
            self.metrics
                .filter_errors
                .fetch_add(run.report.failures.len() as u64, Ordering::Relaxed);
        }
        if (run.outcome.discard || run.outcome.redirected) && !run.local_removed {
            self.metrics.filter_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn log_filter_run(&self, input: &FilterInput, run: &FilterRun) {
        let actions = run
            .outcome
            .actions_applied
            .iter()
            .map(|entry| format!("{}:{}", entry.rule_id, entry.action))
            .collect::<Vec<_>>()
            .join(",");
        let failures = run
            .report
            .failures
            .iter()
            .map(|failure| format!("{}={}", failure.action, failure.error))
            .collect::<Vec<_>>()
            .join(";");
        if run.outcome.is_noop() {
            tracing::debug!(
                event = "filter_noop",
                user = %input.user,
                uid = input.uid,
                tx_id = %input.tx_id,
                matched = run.outcome.matched_rules.len(),
                "过滤器执行完成（无动作）"
            );
            return;
        }
        tracing::info!(
            event = "filter_applied",
            user = %input.user,
            uid = input.uid,
            tx_id = %input.tx_id,
            matched = run.outcome.matched_rules.len(),
            actions = %actions,
            moved = run.report.moved.as_ref().map(|entry| entry.mailbox.as_str()).unwrap_or(""),
            copies = run.report.copies.len(),
            discard = run.outcome.discard,
            redirect = run.outcome.redirected,
            local_removed = run.local_removed,
            forward_targets = run.outcome.forward_targets.len(),
            timed_out = run.outcome.timed_out,
            failures = %failures,
            "过滤器已执行"
        );
    }

    async fn queue_forwards(&self, input: &FilterInput, targets: &[String]) {
        let mut unique: Vec<String> = Vec::new();
        for target in targets {
            let target = target.trim();
            if target.is_empty() || unique.iter().any(|known| known == target) {
                continue;
            }
            unique.push(target.to_string());
        }
        if unique.len() > MAX_FORWARD_TARGETS {
            tracing::warn!(
                targets = unique.len(),
                limit = MAX_FORWARD_TARGETS,
                "过滤器转发目标超过上限，多余目标被丢弃"
            );
            unique.truncate(MAX_FORWARD_TARGETS);
        }
        if unique.is_empty() {
            return;
        }
        // 安全审计 M-8：转发副本同样计入 spool 磁盘预算（每目标一份）。预算不足的
        // 目标跳过并记失败；原邮件已投递成功，不影响 250（fail-open）。
        let size = input.size;
        let budget = Arc::clone(self.spool_budget());
        let mut admitted: Vec<String> = Vec::with_capacity(unique.len());
        for target in unique {
            if budget.try_charge_direct(size) {
                admitted.push(target);
            } else {
                self.metrics
                    .rejected_spool_full
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics.filter_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    event = "filter_forward_spool_full",
                    tx_id = %input.tx_id,
                    target = %target,
                    size,
                    limit = budget.limit_bytes(),
                    "spool 磁盘占用达到上限，跳过过滤器转发目标"
                );
            }
        }
        if admitted.is_empty() {
            return;
        }
        let charged = (admitted.len() as u64).saturating_mul(size);
        let start = self.seq.fetch_add(admitted.len() as u64, Ordering::Relaxed);
        let spool_dir = self.config.spool_dir.clone();
        let source = input.spool.clone();
        let base_id = input.tx_id.clone();
        let mail_from = input.queue_from.clone();
        let created_at = input.internaldate;
        let joined = tokio::task::spawn_blocking(move || {
            enqueue_forwards(ForwardJob {
                spool_dir: &spool_dir,
                source: &source,
                base_id: &base_id,
                mail_from: &mail_from,
                targets: &admitted,
                created_at,
                size,
                start,
            })
        })
        .await;
        let report = match joined {
            Ok(report) => report,
            Err(join) => {
                budget.release_deleted(charged, 0);
                self.metrics.filter_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    event = "filter_forward_error",
                    tx_id = %input.tx_id,
                    error = %join,
                    "过滤器转发任务异常退出（原邮件已投递，不影响 250）"
                );
                return;
            }
        };
        // 未成功入队的转发副本已删除：归还对应预算；成功入队的保留记账。
        let failed = report.failed.len() as u64;
        if failed > 0 {
            budget.release_deleted(failed.saturating_mul(size), 0);
        }
        self.metrics
            .filter_forwarded
            .fetch_add(report.queued.len() as u64, Ordering::Relaxed);
        for (target, error) in &report.failed {
            self.metrics.filter_errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                event = "filter_forward_error",
                tx_id = %input.tx_id,
                target = %target,
                error = %error,
                "过滤器转发入队失败（原邮件已投递，不影响 250）"
            );
        }
        if !report.queued.is_empty() {
            tracing::info!(
                event = "filter_forwarded",
                tx_id = %input.tx_id,
                queued = report.queued.len(),
                ids = %report.queued.join(","),
                "过滤器转发邮件已入队"
            );
        }
    }
}

/// `spawn_blocking` 内的同步部分：加载规则 -> 读头部 -> 求值 -> 落动作 -> 删本地副本。
fn run_blocking(
    stores: &Arc<StoreRegistry>,
    cache: &Arc<RuleCache>,
    input: &FilterInput,
) -> Result<Option<FilterRun>, String> {
    let engine = cache
        .engine_for(&input.user)
        .map_err(|err| format!("加载过滤器规则失败：{err}"))?;
    if engine.is_empty() {
        return Ok(None);
    }
    let store = stores
        .get(&input.user)
        .map_err(|err| format!("打开用户存储失败：{err}"))?;
    let header_bytes = read_header_block(&input.spool)?;
    let parsed = parse_header_block(&header_bytes);
    let subject = parsed
        .headers
        .iter()
        .find(|header| header.is("subject"))
        .map(|header| header.value.as_str())
        .unwrap_or_default();
    let attachment_names = attachment_names_from_headers(&parsed.headers);
    let mut ctx = MessageContext {
        user: &input.user,
        from: &input.envelope_from,
        to: &input.to,
        subject,
        headers: &parsed.headers,
        size: input.size,
        attachment_names: &attachment_names,
        // 正文流式扫描：引擎按需打开 spool，不整封读入内存。
        body: BodySource::path(&input.spool),
    };
    let outcome = engine.evaluate(&mut ctx);
    let report = apply::apply(&store, INBOX, input.uid, &outcome, &ApplyOptions::default());
    let mut local_removed = false;
    if outcome.discard || outcome.redirected {
        match store.expunge(INBOX, &[input.uid]) {
            Ok(_) => local_removed = true,
            Err(err) => {
                tracing::error!(
                    user = %input.user,
                    uid = input.uid,
                    discard = outcome.discard,
                    redirect = outcome.redirected,
                    error = %err,
                    "过滤器删除本地副本失败（邮件仍在 INBOX，不影响 250）"
                );
            }
        }
    }
    Ok(Some(FilterRun {
        outcome,
        report,
        local_removed,
    }))
}

/// 读 spool 的头部块（≤ [`MAX_HEADER_BYTES`]）；正文仍留在文件里给引擎流式扫描。
fn read_header_block(path: &Path) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path)
        .map_err(|err| format!("打开 spool 失败（{}）：{err}", path.display()))?;
    let mut buffer = Vec::with_capacity(8 * 1024);
    file.take(MAX_HEADER_BYTES as u64)
        .read_to_end(&mut buffer)
        .map_err(|err| format!("读取 spool 失败（{}）：{err}", path.display()))?;
    Ok(buffer)
}

/// 转发入队的参数（避免超长参数表）。
struct ForwardJob<'a> {
    spool_dir: &'a Path,
    source: &'a Path,
    base_id: &'a str,
    mail_from: &'a str,
    targets: &'a [String],
    created_at: i64,
    size: u64,
    /// 队列项编号起点（同一事务内的多个转发不撞名）。
    start: u64,
}

/// 复制 spool 并逐目标入队（同步阻塞；调用方在 `spawn_blocking` 内）。
///
/// 用**副本**入队：原 spool 还要服务同事务的其他本地收件人/外部收件人。
fn enqueue_forwards(job: ForwardJob<'_>) -> ForwardQueueReport {
    let ForwardJob {
        spool_dir,
        source,
        base_id,
        mail_from,
        targets,
        created_at,
        size,
        start,
    } = job;
    let tmp_dir = spool_dir.join("tmp");
    let mut report = ForwardQueueReport::default();
    for (index, target) in targets.iter().enumerate() {
        let id = format!("{base_id}-f{}", start + index as u64);
        let copy_path = tmp_dir.join(format!("{id}.eml"));
        let copied = std::fs::copy(source, &copy_path);
        if let Err(err) = copied {
            report
                .failed
                .push((target.clone(), format!("复制 spool 失败：{err}")));
            continue;
        }
        let meta = spool::QueueMeta {
            id: id.clone(),
            mail_from: mail_from.to_string(),
            rcpt_to: vec![target.clone()],
            size,
            created_at,
        };
        let file = spool::SpoolFile {
            path: copy_path.clone(),
            size,
        };
        match spool::enqueue(spool_dir, &file, &meta) {
            Ok(_) => report.queued.push(id),
            Err(err) => {
                let _ = std::fs::remove_file(&copy_path);
                report.failed.push((target.clone(), err.to_string()));
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_block_read_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.eml");
        let body = vec![b'a'; MAX_HEADER_BYTES * 2];
        std::fs::write(&path, &body).unwrap();
        let block = read_header_block(&path).unwrap();
        assert_eq!(block.len(), MAX_HEADER_BYTES);
    }

    #[test]
    fn enqueue_forwards_copies_then_moves_into_queue() {
        let dir = tempfile::tempdir().unwrap();
        let spool_dir = dir.path().join("spool");
        spool::ensure_spool_dirs(&spool_dir).unwrap();
        let source = spool_dir.join("tmp/origin.eml");
        std::fs::write(&source, b"Subject: x\r\n\r\nbody\r\n").unwrap();
        let report = enqueue_forwards(ForwardJob {
            spool_dir: &spool_dir,
            source: &source,
            base_id: "tx1",
            mail_from: "<a@example.org>",
            targets: &[
                "ops@example.net".to_string(),
                "admin@example.net".to_string(),
            ],
            created_at: 123,
            size: 24,
            start: 0,
        });
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(report.queued.len(), 2);
        assert!(source.exists(), "原 spool 必须保留给本地/外部投递路径");
        let mut queue: Vec<String> = std::fs::read_dir(spool_dir.join("queue"))
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        queue.sort();
        assert_eq!(
            queue,
            vec![
                "tx1-f0.eml",
                "tx1-f0.meta.json",
                "tx1-f1.eml",
                "tx1-f1.meta.json"
            ]
        );
        let meta: serde_json::Value = serde_json::from_slice(
            &std::fs::read(spool_dir.join("queue/tx1-f1.meta.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(meta["rcpt_to"][0], "admin@example.net");
        assert_eq!(meta["mail_from"], "<a@example.org>");
        assert_eq!(meta["size"], 24);
    }

    #[test]
    fn enqueue_forwards_reports_missing_source() {
        let dir = tempfile::tempdir().unwrap();
        let spool_dir = dir.path().join("spool");
        spool::ensure_spool_dirs(&spool_dir).unwrap();
        let report = enqueue_forwards(ForwardJob {
            spool_dir: &spool_dir,
            source: &dir.path().join("missing.eml"),
            base_id: "tx2",
            mail_from: "<>",
            targets: &["ops@example.net".to_string()],
            created_at: 1,
            size: 10,
            start: 0,
        });
        assert!(report.queued.is_empty());
        assert_eq!(report.failed.len(), 1);
        assert!(report.failed[0].1.contains("复制 spool 失败"));
    }
}
