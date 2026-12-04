//! 出站并发控制（`OutboundConfig::global_concurrency` / `per_destination_concurrency`）。
//!
//! 两级限流：
//! - **全局**：主循环先向 `tokio::sync::Semaphore` 取令牌，拿到才认领并 `JoinSet::spawn`，
//!   因此同时存在的投递任务 ≤ `global_concurrency`（有界 spawn，`AGENTS.md` §4）。
//! - **目标域**：每个目标域一个计数信号量，同域同时在飞投递 ≤ `per_destination_concurrency`，
//!   避免对同一 MX 粗暴并发触发对端限流（`queue.md` §7 同类问题）。
//!
//! 一个条目可能跨多个目标域，[`DestinationLimiter::acquire_all`] 按**域名字典序**依次取槽位：
//! 所有任务使用同一全序，不会形成等待环（资源有序分配 ⇒ 死锁自由）。
//! 域表按需增长，每轮结束 [`DestinationLimiter::prune_idle`] 丢弃空闲域，内存有界。
//!
//! # 每在飞单元的内存预算
//!
//! 正文始终流式发送，单个在飞单元的常驻缓冲上限见 [`MAX_IN_FLIGHT_BUFFER`]（64 KiB）：
//! `client::DATA_CHUNK` 流式块 + `client::READ_BUFFER` 读缓冲，应答行另有总字节预算。
//! `BDAT` 分块必须整块驻留，worker 在 `open` 时把超过预算的 `bdat_chunk_size` 钳制到该上限。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// 单个在飞投递单元的缓冲上限（64 KiB）。
///
/// 投递正文按 `client::DATA_CHUNK` 分块流式读写，内存占用与邮件大小无关；
/// `BDAT` 分块的整块缓冲由 worker 在初始化时钳制到本上限（见 `clamp_in_flight_buffer`）。
pub const MAX_IN_FLIGHT_BUFFER: usize = 64 * 1024;

// 编译期约束（`AGENTS.md` §4）：单个在飞单元的缓冲都不得超过 64 KiB 预算。
const _: () = assert!(crate::outbound::client::DATA_CHUNK == MAX_IN_FLIGHT_BUFFER);
const _: () = assert!(crate::outbound::client::READ_BUFFER <= MAX_IN_FLIGHT_BUFFER);
const _: () = assert!(crate::outbound::client::MAX_REPLY_LINE <= MAX_IN_FLIGHT_BUFFER);
const _: () = assert!(crate::outbound::client::MAX_REPLY_BYTES <= MAX_IN_FLIGHT_BUFFER);

/// 把 `BDAT` 分块大小钳制到在飞单元缓冲预算内。
///
/// 返回 `true` 表示发生了钳制（调用方负责告警）。`0` 表示禁用 BDAT（走 DATA），保持不变。
pub fn clamp_in_flight_buffer(bdat_chunk_size: &mut usize) -> bool {
    if *bdat_chunk_size > MAX_IN_FLIGHT_BUFFER {
        *bdat_chunk_size = MAX_IN_FLIGHT_BUFFER;
        return true;
    }
    false
}

/// 目标域级限流器：每个目标域独立计数信号量。
#[derive(Debug)]
pub struct DestinationLimiter {
    per_destination: usize,
    slots: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl DestinationLimiter {
    /// `per_destination` 为 0 时按 1 处理（配置校验已拒绝 0，这里兜底）。
    pub fn new(per_destination: usize) -> Self {
        Self {
            per_destination: per_destination.max(1),
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub fn per_destination(&self) -> usize {
        self.per_destination
    }

    /// 当前该域在飞条数（测试用；生产读 [`Self::used_slots`] 汇总值）。
    #[cfg(test)]
    pub fn in_flight(&self, domain: &str) -> usize {
        let slots = self.slots.lock().unwrap_or_else(|err| err.into_inner());
        slots
            .get(domain)
            .map_or(0, |sem| self.per_destination - sem.available_permits())
    }

    /// 已占用的槽位总数（各域之和，指标 `outbound_destination_slots_used`）。
    pub fn used_slots(&self) -> u64 {
        let slots = self.slots.lock().unwrap_or_else(|err| err.into_inner());
        slots
            .values()
            .map(|sem| (self.per_destination - sem.available_permits()) as u64)
            .sum()
    }

    /// 当前跟踪的目标域数量（空闲域在 [`Self::prune_idle`] 后会被丢弃）。
    #[cfg(test)]
    pub fn tracked_destinations(&self) -> usize {
        let slots = self.slots.lock().unwrap_or_else(|err| err.into_inner());
        slots.len()
    }

    /// 取一个目标域槽位；同域已满时等待（不阻塞 tokio worker 线程）。
    pub async fn acquire(&self, domain: &str) -> DestinationSlot {
        let semaphore = {
            let mut slots = self.slots.lock().unwrap_or_else(|err| err.into_inner());
            Arc::clone(
                slots
                    .entry(domain.to_string())
                    .or_insert_with(|| Arc::new(Semaphore::new(self.per_destination))),
            )
        };
        // 信号量只在域表被丢弃时才可能关闭；`prune_idle` 只丢空闲项，因此不会关闭。
        let permit = semaphore
            .acquire_owned()
            .await
            .expect("目标域限流信号量不会关闭");
        DestinationSlot { _permit: permit }
    }

    /// 为一个条目的**全部**目标域取槽位（`domains` 必须是已排序去重的域列表）。
    pub async fn acquire_all(&self, domains: &[String]) -> Vec<DestinationSlot> {
        debug_assert!(
            domains.windows(2).all(|pair| pair[0] < pair[1]),
            "目标域列表必须排序去重，否则可能死锁"
        );
        let mut guards = Vec::with_capacity(domains.len());
        for domain in domains {
            guards.push(self.acquire(domain).await);
        }
        guards
    }

    /// 丢弃完全空闲的域（**只能在本轮全部投递结束后调用**，见模块注释）。
    pub fn prune_idle(&self) {
        let mut slots = self.slots.lock().unwrap_or_else(|err| err.into_inner());
        slots.retain(|_, sem| sem.available_permits() < self.per_destination);
    }
}

/// 一个目标域槽位；drop 时归还（`OwnedSemaphorePermit` 的作用）。
#[derive(Debug)]
pub struct DestinationSlot {
    _permit: OwnedSemaphorePermit,
}

#[cfg(test)]
#[path = "concurrency_tests.rs"]
mod tests;
