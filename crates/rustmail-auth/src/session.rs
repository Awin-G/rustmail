//! 管理面板会话令牌（内存 + 过期）。
//!
//! 安全设计 §2：**不落盘**，进程重启即全部失效；令牌是 32 字节 CSPRNG
//! 随机数的十六进制表示（64 字符），`Debug` 输出脱敏。
//!
//! 容量有界（[`SessionStore::capacity`]），防止被无限签发拖垮内存
//! （AGENTS.md §4：禁止无界缓存）。容量满时先回收过期会话，再按签发顺序
//! 淘汰最旧的会话。

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use crate::now_unix;

/// 令牌随机字节数。
pub const TOKEN_BYTES: usize = 32;
/// 默认会话有效期（秒）：12 小时。
pub const DEFAULT_SESSION_TTL_SECS: i64 = 12 * 60 * 60;
/// 默认最大会话数。
pub const DEFAULT_MAX_SESSIONS: usize = 1024;

/// 发放出去的令牌。`Debug` 不打印令牌本体。
#[derive(Clone)]
pub struct SessionToken {
    token: String,
    pub expires_at: i64,
}

impl SessionToken {
    /// 令牌字符串（放进 Cookie / `Authorization: Bearer`）。
    pub fn as_str(&self) -> &str {
        &self.token
    }

    /// 消耗为 `String`（调用方负责不落日志）。
    pub fn into_inner(self) -> String {
        self.token
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionToken")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// 已认证的会话。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Session {
    pub user_id: i64,
    pub created_at: i64,
    pub expires_at: i64,
}

struct Entry {
    session: Session,
    /// 签发序号：容量淘汰时用它判定"最旧"（同一秒签发的令牌也能区分）。
    seq: u64,
}

#[derive(Default)]
struct Inner {
    map: BTreeMap<String, Entry>,
    next_seq: u64,
}

/// 内存会话表（管理面板用）。可跨线程共享。
pub struct SessionStore {
    ttl_secs: i64,
    capacity: usize,
    inner: Mutex<Inner>,
}

impl SessionStore {
    /// 用默认 TTL（12h）与容量（1024）构造。
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_SESSION_TTL_SECS, DEFAULT_MAX_SESSIONS)
    }

    /// 指定 TTL 与容量。`ttl_secs <= 0` 表示签发即过期（测试用）。
    pub fn with_limits(ttl_secs: i64, capacity: usize) -> Self {
        Self {
            ttl_secs,
            capacity: capacity.max(1),
            inner: Mutex::new(Inner::default()),
        }
    }

    /// 会话有效期（秒）。
    pub fn ttl_secs(&self) -> i64 {
        self.ttl_secs
    }

    /// 容量上限。
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// 签发新令牌；容量满时先清过期，再淘汰最旧会话。
    ///
    /// 令牌来自 `rand::rng()`（ChaCha，CSPRNG）；纯内存操作，**不阻塞**。
    pub fn issue(&self, user_id: i64) -> SessionToken {
        let now = now_unix();
        let expires_at = now.saturating_add(self.ttl_secs);
        let mut guard = lock_unpoison(&self.inner);
        if guard.map.len() >= self.capacity {
            guard.map.retain(|_, entry| entry.session.expires_at > now);
            while guard.map.len() >= self.capacity {
                let Some(oldest) = guard
                    .map
                    .iter()
                    .min_by_key(|(_, entry)| entry.seq)
                    .map(|(token, _)| token.clone())
                else {
                    break;
                };
                guard.map.remove(&oldest);
            }
        }
        let token = random_token();
        let seq = guard.next_seq;
        guard.next_seq = seq.wrapping_add(1);
        guard.map.insert(
            token.clone(),
            Entry {
                session: Session {
                    user_id,
                    created_at: now,
                    expires_at,
                },
                seq,
            },
        );
        SessionToken { token, expires_at }
    }

    /// 校验令牌；过期即删除并返回 `None`。
    pub fn validate(&self, token: &str) -> Option<Session> {
        let now = now_unix();
        let mut guard = lock_unpoison(&self.inner);
        match guard.map.get(token) {
            Some(entry) if entry.session.expires_at > now => Some(entry.session),
            Some(_) => {
                guard.map.remove(token);
                None
            }
            None => None,
        }
    }

    /// 吊销令牌；返回是否存在。
    pub fn revoke(&self, token: &str) -> bool {
        lock_unpoison(&self.inner).map.remove(token).is_some()
    }

    /// 吊销某用户全部会话；返回吊销数量。
    pub fn revoke_user(&self, user_id: i64) -> usize {
        let mut guard = lock_unpoison(&self.inner);
        let before = guard.map.len();
        guard
            .map
            .retain(|_, entry| entry.session.user_id != user_id);
        before - guard.map.len()
    }

    /// 清理已过期会话；返回清理数量。
    pub fn purge_expired(&self) -> usize {
        let now = now_unix();
        let mut guard = lock_unpoison(&self.inner);
        let before = guard.map.len();
        guard.map.retain(|_, entry| entry.session.expires_at > now);
        before - guard.map.len()
    }

    /// 当前会话数（含已过期但尚未回收的）。
    pub fn len(&self) -> usize {
        lock_unpoison(&self.inner).map.len()
    }

    /// 是否没有任何会话。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

fn random_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    rand::fill(&mut bytes[..]);
    const HEX: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut out = String::with_capacity(TOKEN_BYTES * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize]);
        out.push(HEX[(byte & 0x0f) as usize]);
    }
    out
}

fn lock_unpoison<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_and_validate() {
        let store = SessionStore::with_limits(3600, 8);
        let token = store.issue(7);
        assert_eq!(token.as_str().len(), TOKEN_BYTES * 2);
        assert!(token.as_str().bytes().all(|b| b.is_ascii_hexdigit()));
        let session = store.validate(token.as_str()).unwrap();
        assert_eq!(session.user_id, 7);
        assert!(session.expires_at > now_unix() - 1);
    }

    #[test]
    fn expired_token_rejected() {
        let store = SessionStore::with_limits(0, 8);
        let token = store.issue(1);
        assert!(store.validate(token.as_str()).is_none());
        assert!(store.is_empty(), "过期令牌应被回收");
    }

    #[test]
    fn revoke_and_revoke_user() {
        let store = SessionStore::new();
        let a = store.issue(1);
        let b = store.issue(1);
        let c = store.issue(2);
        assert!(store.revoke(a.as_str()));
        assert!(!store.revoke(a.as_str()));
        assert_eq!(store.revoke_user(1), 1);
        assert!(store.validate(b.as_str()).is_none());
        assert!(store.validate(c.as_str()).is_some());
    }

    #[test]
    fn capacity_evicts_oldest() {
        let store = SessionStore::with_limits(3600, 2);
        let a = store.issue(1);
        let b = store.issue(2);
        let c = store.issue(3);
        assert_eq!(store.len(), 2);
        assert!(store.validate(a.as_str()).is_none(), "最旧会话应被淘汰");
        assert!(store.validate(b.as_str()).is_some());
        assert!(store.validate(c.as_str()).is_some());
    }

    #[test]
    fn tokens_are_unique_and_debug_redacts() {
        let store = SessionStore::new();
        let tokens: Vec<_> = (0..64).map(|i| store.issue(i)).collect();
        let unique: std::collections::HashSet<_> =
            tokens.iter().map(|t| t.as_str().to_owned()).collect();
        assert_eq!(unique.len(), tokens.len());
        let dbg = format!("{:?}", tokens[0]);
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(tokens[0].as_str()));
    }

    #[test]
    fn purge_expired_counts() {
        let store = SessionStore::with_limits(0, 8);
        store.issue(1);
        store.issue(2);
        assert_eq!(store.purge_expired(), 2);
    }
}
