//! RCPT 未知本地收件人探测计数（安全审计 M-3）。
//!
//! 问题：25 端口对未知本地收件人回 `550 5.1.1`、对存在的账号回 `250`，攻击者可逐个
//! 枚举本地账号；且失败 RCPT 不计协议错误、无上限。
//!
//! 缓解（不改变正常投递语义）：
//! - 按**来源 IP** 记录每个固定窗口内"未知本地收件人"的次数；
//! - 未达阈值前：未知仍回 `550 5.1.1`、已知仍正常 `250`（行为与接入前一致）；
//! - 同一 IP 的未知次数达到 `rcpt_probe_threshold`（默认 10）后，该 IP 在本窗口剩余
//!   时间内**所有** `RCPT` 一律回 `450 4.7.1`（不再区分已知/未知，避免继续枚举，
//!   同时保护后端查询）；窗口滚动后自动恢复；
//! - 表大小有上限（[`MAX_TRACKED_IPS`]），满了先清过期项、再淘汰最早开始的窗口，
//!   防止海量源 IP 撑爆内存。
//!
//! 残留风险：慢速探测（每窗口 ≤ 阈值）或多 IP 分布式探测仍可区分已知/未知收件人；
//! 这属于 25 端口 SMTP 的固有语义，本项只提高枚举成本（见 `docs/internal/security-fixes-0.2.md`）。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 同时跟踪的来源 IP 上限（每个约几十字节；超出后淘汰最旧窗口）。
pub const MAX_TRACKED_IPS: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct Entry {
    window_start: Instant,
    unknown: u32,
}

/// 每来源 IP 的未知收件人计数与临时限速状态（进程内单例，由 `DeliveryService` 持有）。
#[derive(Debug)]
pub struct RcptProbeTracker {
    threshold: u32,
    window: Duration,
    entries: Mutex<HashMap<IpAddr, Entry>>,
}

impl RcptProbeTracker {
    /// `threshold` 至少为 1；`window` 至少为 1 毫秒（配置校验已保证 ≥ 1 秒）。
    pub fn new(threshold: u32, window: Duration) -> Self {
        Self {
            threshold: threshold.max(1),
            window: window.max(Duration::from_millis(1)),
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    pub fn window(&self) -> Duration {
        self.window
    }

    /// 该 IP 当前是否处于探测限速期（窗口内未知次数已达阈值）。
    pub fn is_limited(&self, ip: IpAddr) -> bool {
        self.is_limited_at(ip, Instant::now())
    }

    /// 记录一次未知本地收件人；返回本窗口内累计未知次数（含本次）。
    pub fn record_unknown(&self, ip: IpAddr) -> u32 {
        self.record_unknown_at(ip, Instant::now())
    }

    /// 当前窗口内该 IP 的未知次数（诊断/测试；过期项视为 0）。
    pub fn unknown_count(&self, ip: IpAddr) -> u32 {
        self.unknown_count_at(ip, Instant::now())
    }

    fn is_limited_at(&self, ip: IpAddr, now: Instant) -> bool {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match entries.get(&ip) {
            Some(entry) if self.expired(entry, now) => {
                entries.remove(&ip);
                false
            }
            Some(entry) => entry.unknown >= self.threshold,
            None => false,
        }
    }

    fn record_unknown_at(&self, ip: IpAddr, now: Instant) -> u32 {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // 窗口过期 → 从头开始。
        if let Some(entry) = entries.get(&ip)
            && self.expired(entry, now)
        {
            entries.remove(&ip);
        }
        if !entries.contains_key(&ip) && entries.len() >= MAX_TRACKED_IPS {
            self.evict_locked(&mut entries, now);
        }
        let entry = entries.entry(ip).or_insert(Entry {
            window_start: now,
            unknown: 0,
        });
        entry.unknown = entry.unknown.saturating_add(1);
        entry.unknown
    }

    fn unknown_count_at(&self, ip: IpAddr, now: Instant) -> u32 {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match entries.get(&ip) {
            Some(entry) if !self.expired(entry, now) => entry.unknown,
            _ => 0,
        }
    }

    fn expired(&self, entry: &Entry, now: Instant) -> bool {
        now.saturating_duration_since(entry.window_start) >= self.window
    }

    /// 表满时：先清所有过期窗口；仍满则淘汰 `window_start` 最早的项（最旧）。
    fn evict_locked(&self, entries: &mut HashMap<IpAddr, Entry>, now: Instant) {
        entries.retain(|_, entry| !self.expired(entry, now));
        if entries.len() < MAX_TRACKED_IPS {
            return;
        }
        if let Some(oldest) = entries
            .iter()
            .min_by_key(|(_, entry)| entry.window_start)
            .map(|(ip, _)| *ip)
        {
            entries.remove(&oldest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(last: u8) -> IpAddr {
        Ipv4Addr::new(198, 51, 100, last).into()
    }

    #[test]
    fn threshold_blocks_only_after_reaching_limit() {
        let tracker = RcptProbeTracker::new(3, Duration::from_secs(60));
        let client = ip(1);
        let base = Instant::now();

        assert!(!tracker.is_limited_at(client, base));
        for expected in 1..=3 {
            assert_eq!(tracker.record_unknown_at(client, base), expected);
            // 达到阈值前不阻塞（第 3 次未知本身仍按 550 处理）。
            if expected < 3 {
                assert!(!tracker.is_limited_at(client, base));
            }
        }
        // 达到阈值后，窗口内后续所有 RCPT 都被限速（不再区分已知/未知）。
        assert!(tracker.is_limited_at(client, base));
        assert!(tracker.is_limited_at(client, base + Duration::from_secs(30)));
        assert_eq!(tracker.unknown_count_at(client, base), 3);
    }

    #[test]
    fn other_ip_is_unaffected() {
        let tracker = RcptProbeTracker::new(2, Duration::from_secs(60));
        let base = Instant::now();
        let attacker = ip(1);
        let legit = ip(2);
        tracker.record_unknown_at(attacker, base);
        tracker.record_unknown_at(attacker, base);
        assert!(tracker.is_limited_at(attacker, base));
        assert!(!tracker.is_limited_at(legit, base));
        assert_eq!(tracker.unknown_count_at(legit, base), 0);
        assert_eq!(tracker.record_unknown_at(legit, base), 1);
        assert!(
            !tracker.is_limited_at(legit, base),
            "阈值 2 只记 1 次不应限速"
        );
    }

    #[test]
    fn window_rollover_clears_limit() {
        let tracker = RcptProbeTracker::new(2, Duration::from_secs(60));
        let base = Instant::now();
        let client = ip(1);
        tracker.record_unknown_at(client, base);
        tracker.record_unknown_at(client, base + Duration::from_secs(10));
        assert!(tracker.is_limited_at(client, base + Duration::from_secs(20)));
        // 窗口从第一次未知开始计时（base + 60s 到期）。
        assert!(tracker.is_limited_at(client, base + Duration::from_secs(59)));
        assert!(!tracker.is_limited_at(client, base + Duration::from_secs(60)));
        assert_eq!(
            tracker.unknown_count_at(client, base + Duration::from_secs(60)),
            0
        );
        // 新窗口重新计数。
        assert_eq!(
            tracker.record_unknown_at(client, base + Duration::from_secs(61)),
            1
        );
        assert!(!tracker.is_limited_at(client, base + Duration::from_secs(61)));
    }

    #[test]
    fn table_is_bounded_and_evicts_expired_then_oldest() {
        let tracker = RcptProbeTracker::new(5, Duration::from_secs(60));
        let base = Instant::now();
        for index in 0..MAX_TRACKED_IPS {
            let addr: IpAddr =
                Ipv4Addr::new(10, (index >> 16) as u8, (index >> 8) as u8, index as u8).into();
            tracker.record_unknown_at(addr, base + Duration::from_millis(index as u64));
        }
        assert_eq!(
            tracker.entries.lock().unwrap().len(),
            MAX_TRACKED_IPS,
            "表大小不得超过上限"
        );
        // 再插入一个新 IP：淘汰最早的窗口，表仍不超上限。
        let newcomer = ip(250);
        tracker.record_unknown_at(newcomer, base + Duration::from_secs(30));
        let entries = tracker.entries.lock().unwrap();
        assert_eq!(entries.len(), MAX_TRACKED_IPS);
        assert!(entries.contains_key(&newcomer));
        let oldest: IpAddr = Ipv4Addr::new(10, 0, 0, 0).into();
        assert!(!entries.contains_key(&oldest), "应淘汰最早开始的窗口");
    }
}
