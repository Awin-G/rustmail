//! 集成测试公共工具。
#![allow(dead_code)]

use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustmail_store::{DiskEntry, Store, StoreOptions};

/// 临时目录 + 已打开的用户 Store（用户 `alice`）。
pub fn temp_store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().expect("创建临时目录");
    let store = Store::open(dir.path(), "alice").expect("打开 Store");
    (dir, store)
}

/// 用自定义 quota / max message size 打开 Store。
pub fn temp_store_with(options: StoreOptions) -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().expect("创建临时目录");
    let store = Store::open_with(dir.path(), "alice", options).expect("打开 Store");
    (dir, store)
}

pub fn open_store(base: &Path) -> Store {
    Store::open(base, "alice").expect("重新打开 Store")
}

/// 确定性载荷（内容随 seed 变化，大小固定）。
pub fn payload(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|index| (index as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// 一次流式扫描收集到的磁盘条目（测试用；实现内部始终分批，不整批收集）。
pub fn scan_all(store: &Store, mailbox: &str) -> Vec<DiskEntry> {
    let mut entries = Vec::new();
    store
        .layout()
        .scan_batched(mailbox, |batch| {
            entries.extend_from_slice(batch);
            Ok(())
        })
        .expect("扫描 Maildir");
    entries
}

pub fn disk_count(store: &Store, mailbox: &str) -> usize {
    scan_all(store, mailbox).len()
}

/// 记录每次 `read` 的缓冲区长度，用于验证流式路径的内存上限。
#[derive(Clone)]
pub struct TrackingReader {
    data: Arc<Vec<u8>>,
    pos: usize,
    max_buffer: Arc<AtomicUsize>,
}

impl TrackingReader {
    pub fn new(data: Vec<u8>) -> (Self, Arc<AtomicUsize>) {
        let max_buffer = Arc::new(AtomicUsize::new(0));
        (
            Self {
                data: Arc::new(data),
                pos: 0,
                max_buffer: Arc::clone(&max_buffer),
            },
            max_buffer,
        )
    }
}

impl Read for TrackingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.max_buffer.fetch_max(buf.len(), Ordering::Relaxed);
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let bytes = (self.data.len() - self.pos).min(buf.len());
        buf[..bytes].copy_from_slice(&self.data[self.pos..self.pos + bytes]);
        self.pos += bytes;
        Ok(bytes)
    }
}

/// FNV-1a：只用于"内容是否被改写"的断言。
pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}
