//! 正文**流式**匹配：单次顺序读，边读边喂给各规则的定长状态机。
//!
//! 内存上限与邮件大小无关：
//!
//! - 读缓冲固定 [`CHUNK_BYTES`]（64 KiB）；
//! - `contains` / `regex` 的滑动窗口 carry 固定 [`WINDOW_CARRY_BYTES`]（8 KiB），
//!   窗口内用 `regex`（线性时间，无回溯爆炸）搜索；
//! - `prefix` / `equals` / `suffix` 只保留定长头部/尾部（≤ 2×模式长度+16 字节）。
//!
//! 已知语义边界（写进 crate 文档的缺口清单）：
//!
//! - `contains` / `regex` 跨窗口的长匹配只在 8 KiB carry 内可见；超过 carry 的
//!   跨边界匹配可能漏判；
//! - `^` / `$` 在窗口语境下按窗口边界理解（不保证整封语义）；
//! - 非 ASCII 大小写折叠：`prefix` / `equals` / `suffix` 走 Unicode 小写折叠；
//!   窗口式 `contains` 由 `regex` 的 `unicode` 语义决定。

use std::io::Read;
use std::time::Instant;

use regex::bytes::Regex;

/// 流式读块大小（与 `rustmail-store::STREAM_CHUNK_BYTES` 同量级）。
pub(crate) const CHUNK_BYTES: usize = 64 * 1024;
/// 窗口式匹配的跨块保留字节数（覆盖长匹配的跨块部分）。
pub(crate) const WINDOW_CARRY_BYTES: usize = 8 * 1024;

/// 单条正文规则的匹配方式（编译期决定）。
#[derive(Debug, Clone)]
pub(crate) enum BodySpec {
    /// `contains` / `regex`：窗口式正则（线性时间）。
    Windowed(Regex),
    /// `prefix`：比较正文开头。
    Prefix {
        /// 模式（不敏感时是小写折叠后的形式）。
        needle: String,
        /// 是否大小写不敏感。
        insensitive: bool,
    },
    /// `equals`：整封正文与模式相等（需要读到底）。
    Equals {
        /// 模式。
        needle: String,
        /// 是否大小写不敏感。
        insensitive: bool,
    },
    /// `suffix`：比较正文结尾（需要读到底）。
    Suffix {
        /// 模式。
        needle: String,
        /// 是否大小写不敏感。
        insensitive: bool,
    },
}

impl BodySpec {
    /// 新建探测状态（每个引擎实例可重复调用，`Regex` 克隆是廉价的引用计数）。
    pub(crate) fn probe(&self) -> BodyProbe {
        match self.clone() {
            Self::Windowed(regex) => BodyProbe::Windowed {
                regex,
                carry: Vec::new(),
                hit: false,
            },
            Self::Prefix {
                needle,
                insensitive,
            } => BodyProbe::Head {
                keep: head_cap(&needle, insensitive),
                needle,
                insensitive,
                exact: false,
                buf: Vec::new(),
                total: 0,
                hit: false,
                settled: false,
            },
            Self::Equals {
                needle,
                insensitive,
            } => BodyProbe::Head {
                keep: head_cap(&needle, insensitive),
                needle,
                insensitive,
                exact: true,
                buf: Vec::new(),
                total: 0,
                hit: false,
                settled: false,
            },
            Self::Suffix {
                needle,
                insensitive,
            } => BodyProbe::Tail {
                keep: head_cap(&needle, insensitive),
                needle,
                insensitive,
                buf: Vec::new(),
                hit: false,
            },
        }
    }
}

/// 头部/尾部比较需要的字节数（不敏感时留 2 倍余量给 Unicode 折叠）。
fn head_cap(needle: &str, insensitive: bool) -> usize {
    let base = needle.len().saturating_mul(if insensitive { 2 } else { 1 });
    base.saturating_add(16)
}

/// 一条正文规则的增量状态机。
#[derive(Debug)]
pub(crate) enum BodyProbe {
    /// 窗口式（contains / regex）。
    Windowed {
        /// 已编译正则。
        regex: Regex,
        /// 跨块保留的尾部字节。
        carry: Vec<u8>,
        /// 是否已命中。
        hit: bool,
    },
    /// 头部定长比较（prefix / equals）。
    Head {
        /// 需要保留的字节数。
        keep: usize,
        /// 模式。
        needle: String,
        /// 是否大小写不敏感。
        insensitive: bool,
        /// `true` = equals（要求总长度等于模式），`false` = prefix。
        exact: bool,
        /// 已保留的头部字节。
        buf: Vec<u8>,
        /// 累计读入的字节数。
        total: u64,
        /// 命中结果。
        hit: bool,
        /// 是否已有确定结论（后续块不再需要喂入）。
        settled: bool,
    },
    /// 尾部定长比较（suffix）。
    Tail {
        /// 需要保留的字节数。
        keep: usize,
        /// 模式。
        needle: String,
        /// 是否大小写不敏感。
        insensitive: bool,
        /// 已保留的尾部字节。
        buf: Vec<u8>,
        /// 命中结果。
        hit: bool,
    },
}

impl BodyProbe {
    /// 是否已有确定结论（用于提前结束读取）。
    pub(crate) fn settled(&self) -> bool {
        match self {
            Self::Windowed { hit, .. } => *hit,
            Self::Head { settled, .. } => *settled,
            Self::Tail { .. } => false,
        }
    }

    /// 喂入一块正文。
    pub(crate) fn feed(&mut self, chunk: &[u8]) {
        match self {
            Self::Windowed { regex, carry, hit } => {
                if *hit {
                    return;
                }
                let mut window: Vec<u8> = Vec::with_capacity(carry.len() + chunk.len());
                window.extend_from_slice(carry);
                window.extend_from_slice(chunk);
                if regex.is_match(&window) {
                    *hit = true;
                    carry.clear();
                    return;
                }
                let keep = window.len().min(WINDOW_CARRY_BYTES);
                let start = window.len() - keep;
                if start == 0 {
                    *carry = window;
                } else {
                    carry.clear();
                    carry.extend_from_slice(&window[start..]);
                }
            }
            Self::Head {
                keep,
                needle,
                insensitive,
                exact,
                buf,
                total,
                hit,
                settled,
            } => {
                if *settled {
                    return;
                }
                *total += chunk.len() as u64;
                let room = keep.saturating_sub(buf.len());
                if room > 0 {
                    buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
                }
                if *exact && *total > *keep as u64 {
                    *hit = false;
                    *settled = true;
                    return;
                }
                if !*exact && buf.len() >= *keep {
                    *hit = head_matches(buf, needle, *insensitive, false);
                    *settled = true;
                }
            }
            Self::Tail {
                keep,
                needle,
                insensitive,
                buf,
                hit,
            } => {
                *hit = false;
                buf.extend_from_slice(chunk);
                if buf.len() > *keep {
                    let drain = buf.len() - *keep;
                    buf.drain(..drain);
                }
                let _ = (needle, insensitive);
            }
        }
    }

    /// 读完后给出最终结论（`total` 为全文字节数）。
    pub(crate) fn finish(&mut self, total: u64) -> bool {
        match self {
            Self::Windowed { hit, .. } => *hit,
            Self::Head {
                keep,
                needle,
                insensitive,
                exact,
                buf,
                total: seen,
                hit,
                settled,
            } => {
                if *settled {
                    return *hit;
                }
                *seen = total;
                if *exact {
                    *hit = total <= *keep as u64 && head_matches(buf, needle, *insensitive, true);
                } else {
                    *hit = head_matches(buf, needle, *insensitive, false);
                }
                *settled = true;
                *hit
            }
            Self::Tail {
                needle,
                insensitive,
                buf,
                hit,
                ..
            } => {
                *hit = tail_matches(buf, needle, *insensitive);
                *hit
            }
        }
    }
}

/// 头部比较：`exact` 时要求等长且相等，否则比较前缀。
fn head_matches(buf: &[u8], needle: &str, insensitive: bool, exact: bool) -> bool {
    if insensitive {
        let text = String::from_utf8_lossy(buf).to_lowercase();
        let folded = needle.to_lowercase();
        if exact {
            text == folded
        } else {
            text.starts_with(&folded)
        }
    } else if exact {
        buf == needle.as_bytes()
    } else {
        buf.starts_with(needle.as_bytes())
    }
}

/// 尾部比较。
fn tail_matches(buf: &[u8], needle: &str, insensitive: bool) -> bool {
    if insensitive {
        String::from_utf8_lossy(buf)
            .to_lowercase()
            .ends_with(&needle.to_lowercase())
    } else {
        buf.ends_with(needle.as_bytes())
    }
}

/// 一轮正文扫描的结论。
#[derive(Debug, Default)]
pub(crate) struct BodyScan {
    /// 每条 probe 的命中结果（顺序与传入的 probe 一致）。
    pub(crate) matched: Vec<bool>,
    /// 实际读入的字节数。
    pub(crate) bytes_read: u64,
    /// 是否因超时提前结束（未读完的部分按不匹配处理）。
    pub(crate) timed_out: bool,
    /// 是否因 `max_body_scan_bytes` 提前结束。
    pub(crate) truncated: bool,
    /// 读取正文出错（按不匹配处理，记 warn 日志）。
    pub(crate) read_error: bool,
}

/// 顺序扫描正文，喂给所有 probe 直到全部有结论或无更多数据。
pub(crate) fn scan(
    mut reader: Box<dyn Read + Send>,
    probes: &mut [BodyProbe],
    deadline: Instant,
    max_bytes: u64,
) -> BodyScan {
    let mut report = BodyScan::default();
    if probes.is_empty() {
        report.matched = Vec::new();
        return report;
    }
    let mut buffer = vec![0u8; CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        if probes.iter().all(|probe| probe.settled()) {
            break;
        }
        if total >= max_bytes {
            report.truncated = true;
            break;
        }
        if Instant::now() >= deadline {
            report.timed_out = true;
            break;
        }
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) => {
                tracing::warn!(error = %err, "过滤器读取正文失败，正文规则按不匹配处理");
                report.read_error = true;
                break;
            }
        };
        total += read as u64;
        for probe in probes.iter_mut() {
            probe.feed(&buffer[..read]);
        }
    }
    report.bytes_read = total;
    report.matched = probes.iter_mut().map(|probe| probe.finish(total)).collect();
    report
}
