//! APPEND 组提交对比基准（store 层，不经过网络 / 协议栈）。
//!
//! 对比两种 [`FsyncPolicy`] 的落盘吞吐与 fsync 次数：
//!
//! ```text
//! cargo run --release -p rustmail-store --example append_bench -- \
//!     --policy always  --threads 1  --per-thread 500 --dir target/bench
//! cargo run --release -p rustmail-store --example append_bench -- \
//!     --policy batched --threads 16 --per-thread 500 --dir target/bench
//! # 本机无机械盘时用 --fsync-latency-us 模拟 HDD 的 fsync 延迟（仅计数，不落真实盘）
//! cargo run --release -p rustmail-store --example append_bench -- \
//!     --policy batched --threads 16 --per-thread 200 --fsync-latency-us 5000
//! ```
//!
//! 每个指标：
//! - `msg/s`：并发 `threads` 条连接各自串行 APPEND 的总吞吐；
//! - `file_syncs` / `dir_syncs`：Store 计数器（`dir_syncs < appends` 即组提交生效）；
//! - `group_commits`：组提交批次 flush 次数；
//! - `p50` / `p99`：单次 APPEND 延迟（含等待目录 fsync 的时间）。
//!
//! `--fsync-latency-us` 用 [`FsyncOps`] 注入"每次 fsync 睡 N 微秒"，用来模拟机械盘
//! （HDD 单次 fsync ≈ 1–10 ms）而无需真的找一台 HDD 机器；数值只用于比较两种策略的
//! fsync 次数差异，不代表真实盘吞吐。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use rustmail_store::{FsyncOps, FsyncPolicy, INBOX, Store, StoreOptions};

/// 注入固定 fsync 延迟并让所有 fsync 串行（模拟单块机械盘的寻道/刷盘排队），
/// 其余走真实系统调用（落真实目录，保证不把"等待"当成绩）。
#[derive(Debug)]
struct SlowFsync {
    latency: Duration,
    /// 单盘只有一条 fsync 队列：并发线程的 fsync 必须排队，否则会高估吞吐。
    gate: std::sync::Mutex<()>,
    file_syncs: AtomicU64,
    dir_syncs: AtomicU64,
}

impl FsyncOps for SlowFsync {
    fn sync_file(&self, file: &fs::File, _path: &Path) -> io::Result<()> {
        self.file_syncs.fetch_add(1, Ordering::Relaxed);
        // 忽略 poison：基准里 panic 只会让结果失真，不该让注入点崩掉。
        let _gate = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::thread::sleep(self.latency);
        file.sync_all()
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        self.dir_syncs.fetch_add(1, Ordering::Relaxed);
        let _gate = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::thread::sleep(self.latency);
        fs::File::open(path)?.sync_all()
    }
}

struct Args {
    dir: Option<PathBuf>,
    threads: usize,
    per_thread: usize,
    size: usize,
    /// `always` | `batched`
    policy_name: String,
    max_batch: usize,
    max_delay_ms: u64,
    /// >1 时每个线程打开**独立 Store**（模拟跨用户并发：不同用户 = 不同写锁 / 不同组提交协调器）。
    users: usize,
    latency: Option<Duration>,
    keep: bool,
}

impl Args {
    fn policy(&self) -> FsyncPolicy {
        match self.policy_name.as_str() {
            "batched" => FsyncPolicy::Batched {
                max_batch: self.max_batch,
                max_delay: Duration::from_millis(self.max_delay_ms),
            },
            _ => FsyncPolicy::Always,
        }
    }
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        dir: None,
        threads: 8,
        per_thread: 200,
        size: 1024,
        policy_name: "always".to_string(),
        max_batch: 128,
        max_delay_ms: 5,
        users: 1,
        latency: None,
        keep: false,
    };
    let mut iter = std::env::args().skip(1);
    while let Some(flag) = iter.next() {
        let mut value = |name: &str| iter.next().ok_or_else(|| format!("{name} 缺少取值"));
        match flag.as_str() {
            "--dir" => args.dir = Some(PathBuf::from(value("--dir")?)),
            "--threads" => {
                args.threads = value("--threads")?.parse().map_err(|_| "threads 非数字")?
            }
            "--per-thread" => {
                args.per_thread = value("--per-thread")?
                    .parse()
                    .map_err(|_| "per-thread 非数字")?
            }
            "--size" => args.size = value("--size")?.parse().map_err(|_| "size 非数字")?,
            "--policy" => {
                let raw = value("--policy")?;
                match raw.as_str() {
                    "always" | "batched" => args.policy_name = raw,
                    other => return Err(format!("未知策略 {other}（always|batched）")),
                }
            }
            "--max-batch" => {
                args.max_batch = value("--max-batch")?
                    .parse()
                    .map_err(|_| "max-batch 非数字")?
            }
            "--max-delay-ms" => {
                args.max_delay_ms = value("--max-delay-ms")?
                    .parse()
                    .map_err(|_| "max-delay-ms 非数字")?
            }
            "--fsync-latency-us" => {
                let us: u64 = value("--fsync-latency-us")?
                    .parse()
                    .map_err(|_| "fsync-latency-us 非数字")?;
                args.latency = Some(Duration::from_micros(us));
            }
            "--users" => {
                args.users = value("--users")?.parse().map_err(|_| "users 非数字")?;
            }
            "--keep" => args.keep = true,
            other => return Err(format!("未知参数 {other}")),
        }
    }
    if args.threads == 0 || args.per_thread == 0 {
        return Err("--threads / --per-thread 必须 ≥ 1".to_string());
    }
    Ok(args)
}

fn main() {
    let args = match parse_args() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("参数错误: {error}");
            std::process::exit(2);
        }
    };
    if let Err(error) = run(args) {
        eprintln!("基准失败: {error}");
        std::process::exit(1);
    }
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let owns_dir = args.dir.is_none();
    let dir = match &args.dir {
        Some(dir) => {
            fs::create_dir_all(dir)?;
            dir.clone()
        }
        None => {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0);
            let dir = PathBuf::from("target")
                .join("append-bench")
                .join(format!("run-{}-{stamp}", std::process::id()));
            fs::create_dir_all(&dir)?;
            dir
        }
    };
    let (slow, ops): (Option<Arc<SlowFsync>>, Option<Arc<dyn FsyncOps>>) = match args.latency {
        Some(latency) => {
            let slow = Arc::new(SlowFsync {
                latency,
                gate: std::sync::Mutex::new(()),
                file_syncs: AtomicU64::new(0),
                dir_syncs: AtomicU64::new(0),
            });
            let ops: Arc<dyn FsyncOps> = Arc::clone(&slow) as Arc<dyn FsyncOps>;
            (Some(slow), Some(ops))
        }
        None => (None, None),
    };
    let policy = args.policy();
    let options = StoreOptions {
        fsync_policy: policy,
        fsync_ops: ops,
        ..StoreOptions::default()
    };
    // `--users N` 时线程数取 N，每个线程一个独立 Store（独立目录 / SQLite / 写锁 / 组提交协调器）。
    let users = if args.users > 1 { args.users } else { 1 };
    let threads = if users > 1 { users } else { args.threads };
    let shared: Option<Arc<Store>> = if users == 1 {
        Some(Arc::new(Store::open_with(&dir, "bench", options.clone())?))
    } else {
        None
    };
    let payload = vec![b'x'; args.size];
    let barrier = Arc::new(Barrier::new(threads));
    let started = Instant::now();
    let handles: Vec<_> = (0..threads)
        .map(|index| {
            let shared = shared.clone();
            let barrier = Arc::clone(&barrier);
            let payload = payload.clone();
            let options = options.clone();
            let dir = dir.clone();
            std::thread::spawn(move || {
                let store = match shared {
                    Some(store) => store,
                    None => Arc::new(
                        Store::open_with(dir.join(format!("user-{index}")), "bench", options)
                            .expect("打开 Store"),
                    ),
                };
                let mut latencies = Vec::with_capacity(args.per_thread);
                barrier.wait();
                for _ in 0..args.per_thread {
                    let at = Instant::now();
                    store.append(INBOX, &payload).expect("APPEND 失败");
                    latencies.push(at.elapsed().as_micros() as u64);
                }
                (latencies, store.metrics())
            })
        })
        .collect();
    let mut latencies = Vec::with_capacity(threads * args.per_thread);
    let mut metrics = rustmail_store::StoreMetrics::default();
    for handle in handles {
        let (thread_latencies, thread_metrics) = handle.join().expect("基准线程正常结束");
        latencies.extend(thread_latencies);
        if users > 1 {
            metrics.file_syncs += thread_metrics.file_syncs;
            metrics.dir_syncs += thread_metrics.dir_syncs;
            metrics.group_commits += thread_metrics.group_commits;
            metrics.appends += thread_metrics.appends;
        }
    }
    if let Some(store) = &shared {
        metrics = store.metrics();
    }
    let elapsed = started.elapsed();
    let total = (threads * args.per_thread) as f64;
    latencies.sort_unstable();
    let percentile = |p: f64| latencies[((latencies.len() - 1) as f64 * p) as usize];
    println!(
        "policy={:?} threads={} users={} per_thread={} size={} total={} seconds={:.3} msg_per_s={:.1} \
file_syncs={} dir_syncs={} group_commits={} p50_us={} p99_us={}",
        policy,
        threads,
        users,
        args.per_thread,
        args.size,
        total as u64,
        elapsed.as_secs_f64(),
        total / elapsed.as_secs_f64(),
        metrics.file_syncs,
        metrics.dir_syncs,
        metrics.group_commits,
        percentile(0.50),
        percentile(0.99),
    );
    if let Some(slow) = &slow {
        println!(
            "injected_fsync file_syncs={} dir_syncs={} latency_us={}",
            slow.file_syncs.load(Ordering::Relaxed),
            slow.dir_syncs.load(Ordering::Relaxed),
            slow.latency.as_micros(),
        );
    }
    drop(shared);
    if owns_dir && !args.keep {
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}
